"""APK Shield — Telegram bot.

User uploads an .apk, the bot encrypts its code + re-signs it with a real
keystore (v1+v2+v3) and sends back a protected, installable .apk.
"""

import logging
import os
import re
import sys
import tempfile
import time
import asyncio
import shutil

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from telegram import Update
from telegram.constants import ChatAction
from telegram.ext import (
    Application,
    CommandHandler,
    MessageHandler,
    ContextTypes,
    filters,
)

from protect import protect_apk, verify_token

logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    level=logging.INFO,
)
# httpx logs every Telegram API request at INFO — and the URL embeds the bot
# token. Quiet it so the token never lands in logs.
logging.getLogger("httpx").setLevel(logging.WARNING)
log = logging.getLogger("apkshield-bot")

TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN")
# Telegram bots can only download files up to 20 MB via the Bot API.
MAX_BYTES = 20 * 1024 * 1024

WELCOME = (
    "*APK Shield*\n\n"
    "Send your Android APK as a file. Your app will be protected and sent "
    "back to you.\n\n"
    "After you send the APK, you will be asked to enter a *name* for your "
    "app. That name is used for both the app and the installer file.\n\n"
    "You will receive *one installer APK*. Install it, open it and tap "
    "Install — it sets up your protected app automatically. No extra app "
    "is required.\n\n"
    "*Please note:*\n"
    "- The APK size must be under *20 MB*.\n"
    "- You must allow *Unknown sources / Install anyway* on your phone.\n\n"
    "To begin, send your APK."
)

# Max length for a user-supplied app name (keeps labels/filenames sane).
MAX_NAME_LEN = 30


async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    _discard_pending(context)
    await update.message.reply_text(WELCOME, parse_mode="Markdown")


def _human_size(n: int) -> str:
    mb = n / (1024 * 1024)
    return f"{mb:.1f} MB"


def _clean_app_name(s: str) -> str:
    """Normalise a user-supplied app name (collapse whitespace, cap length)."""
    s = " ".join((s or "").split())
    if len(s) > MAX_NAME_LEN:
        s = s[:MAX_NAME_LEN].strip()
    return s


def _safe_filename(name: str) -> str:
    """Turn an app name into a safe `<name>.apk` Telegram filename."""
    base = re.sub(r"[^A-Za-z0-9 ._-]+", "_", name).strip(" ._") or "app"
    return f"{base}.apk"


def _discard_pending(context: ContextTypes.DEFAULT_TYPE) -> None:
    """Drop (and clean up) any APK that is waiting for a name from this user."""
    pending = context.user_data.pop("pending_apk", None)
    if pending:
        shutil.rmtree(pending.get("workdir", ""), ignore_errors=True)


async def handle_document(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    doc = update.message.document
    name = (doc.file_name or "app.apk").strip()
    log.info("document received: %s (%s)", name, _human_size(doc.file_size or 0))

    if not name.lower().endswith(".apk"):
        await update.message.reply_text(
            "This does not look like an APK file. Please send a `.apk` file (as a document)."
        )
        return

    if doc.file_size and doc.file_size > MAX_BYTES:
        await update.message.reply_text(
            f"This APK is *{_human_size(doc.file_size)}*. Only files up to "
            f"*20 MB* are accepted. Please send a smaller APK.",
            parse_mode="Markdown",
        )
        return

    # Quick acknowledgement right away so the user knows the upload is being
    # received while we download it from Telegram. This same status message is
    # then reused for the verification step below.
    status = await update.message.reply_text("APK uploading, please wait...")

    # Two-step flow: download the APK now, then ask the user for the name to use
    # before any processing starts. The actual protection runs once the user
    # replies with a name (handled in handle_message).
    _discard_pending(context)
    workdir = tempfile.mkdtemp(prefix="apkshield-")
    in_path = os.path.join(workdir, "input.apk")
    try:
        tg_file = await context.bot.get_file(doc.file_id)
        await tg_file.download_to_drive(in_path)
    except Exception:  # noqa: BLE001 - surface a friendly message
        log.exception("download failed: %s", name)
        shutil.rmtree(workdir, ignore_errors=True)
        try:
            await status.edit_text("Could not download the file. Please send the APK again.")
        except Exception:  # noqa: BLE001 - fall back to a new message
            await update.message.reply_text(
                "Could not download the file. Please send the APK again."
            )
        return

    # Ownership gate: only APKs built from our own source carry the MrRobotApi
    # token. Verify it before doing anything else; reject everything else.
    try:
        await status.edit_text("Verifying token...")
    except Exception:  # noqa: BLE001 - non-fatal
        pass
    if not verify_token(in_path):
        log.info("token verification failed: %s", name)
        shutil.rmtree(workdir, ignore_errors=True)
        try:
            await status.edit_text("Invalid token.")
        except Exception:  # noqa: BLE001 - fall back to a new message
            await update.message.reply_text("Invalid token.")
        return
    try:
        await status.edit_text("Token verified successfully.")
    except Exception:  # noqa: BLE001 - non-fatal
        pass

    context.user_data["pending_apk"] = {
        "in_path": in_path,
        "workdir": workdir,
        "orig_name": name,
    }
    await update.message.reply_text(
        "APK received. Now send the *name* you want for your app.\n\n"
        "This name is used both inside (the app's name) and outside (the "
        "installer file name).",
        parse_mode="Markdown",
    )


async def _process_and_send(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    pending: dict,
    app_name: str,
) -> None:
    """Run the protection pipeline on a pending APK and send back the installer."""
    in_path = pending["in_path"]
    workdir = pending["workdir"]
    orig_name = pending.get("orig_name", "app.apk")

    status = await update.message.reply_text(
        "Your APK is being processed. This usually takes about *2 minutes* "
        "(up to *5 minutes*). The file will be sent as soon as it is ready.",
        parse_mode="Markdown",
    )
    try:
        await context.bot.send_chat_action(
            chat_id=update.effective_chat.id, action=ChatAction.UPLOAD_DOCUMENT
        )

        # Internal stages user ko nahi dikhane — single wait message hi rahega.
        # Only the installer is sent; the other artifacts are still produced.
        # `app_name` brands the installer (inside name) with the user's choice.
        _signed_path, _dex_count, new_pkg, _apks_path, installer_path = (
            await asyncio.to_thread(protect_apk, in_path, workdir, None, app_name)
        )

        await status.edit_text("Processing complete. Sending your file.")

        # The user only receives the installer APK (the .apks is bundled inside
        # it). The protected .apk and standalone .apks are still produced by the
        # backend but are no longer sent. The file name (outside) is the user's
        # chosen app name.
        inst_size = os.path.getsize(installer_path)
        fname = _safe_filename(app_name)
        caption = (
            "*Protected App Installer*\n"
            f"Size: {_human_size(inst_size)}\n\n"
            "Install this file, open it and tap Install. It will install your "
            "protected app automatically. You may need to allow "
            "'Install unknown apps' the first time."
        )

        log.info("sending %s (%s)", fname, _human_size(inst_size))
        sent_ok = False
        try:
            with open(installer_path, "rb") as fh:
                await update.message.reply_document(
                    document=fh,
                    filename=fname,
                    caption=caption,
                    parse_mode="Markdown",
                    read_timeout=300,
                    write_timeout=300,
                    connect_timeout=60,
                )
            sent_ok = True
        except Exception:  # noqa: BLE001 - surface a friendly message
            log.exception("sending %s failed", fname)
            await status.edit_text(
                "Could not send the file. Please send the APK again to retry."
            )

        if sent_ok:
            log.info(
                "done: %s -> installer sent as %s (pkg=%s)", orig_name, fname, new_pkg
            )
            # Clean up the status message; a delete failure here is harmless and
            # must not be reported as a send failure.
            try:
                await status.delete()
            except Exception:  # noqa: BLE001 - best-effort cleanup
                pass
    except Exception as exc:  # noqa: BLE001 - surface a friendly message
        log.exception("protection failed")
        msg = str(exc).splitlines()[0] if str(exc).strip() else "something went wrong"
        if len(msg) > 300:
            msg = msg[:300] + "…"
        try:
            await status.edit_text(f"Processing failed:\n`{msg}`", parse_mode="Markdown")
        except Exception:
            await update.message.reply_text(f"Processing failed: {msg}")
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


async def handle_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle plain text/photos.

    If an uploaded APK is waiting for a name, treat the text as that name and
    start processing. Otherwise nudge the user to send an APK file.
    """
    pending = context.user_data.get("pending_apk")
    text = (update.message.text or "").strip() if update.message.text else ""

    if pending:
        if not text:
            await update.message.reply_text(
                "Please send the app *name* as text to continue.",
                parse_mode="Markdown",
            )
            return
        app_name = _clean_app_name(text)
        if not app_name:
            await update.message.reply_text(
                f"Please send a valid app name (1–{MAX_NAME_LEN} characters)."
            )
            return
        # Consume the pending upload before processing so a second message
        # cannot start it twice.
        context.user_data.pop("pending_apk", None)
        await _process_and_send(update, context, pending, app_name)
        return

    await update.message.reply_text(
        "Please send the APK as a *file / document* (attach → file). "
        "Photos or text cannot be processed.",
        parse_mode="Markdown",
    )


def _sweep_stale_temp(max_age_s: int = 3600) -> None:
    """Remove leftover apkshield-* temp dirs from crashed/killed runs.

    The per-request finally block cleans up on a normal exit, but a hard kill
    (SIGKILL on restart) mid-process skips it and leaks that request's temp dir.
    Sweep anything older than max_age_s at startup so disk/load stays bounded.
    """
    base = tempfile.gettempdir()
    now = time.time()
    try:
        entries = os.listdir(base)
    except OSError:
        return
    for nm in entries:
        if not nm.startswith("apkshield-"):
            continue
        p = os.path.join(base, nm)
        try:
            if now - os.path.getmtime(p) > max_age_s:
                shutil.rmtree(p, ignore_errors=True)
                log.info("swept stale temp dir: %s", nm)
        except OSError:
            pass


def main() -> None:
    if not TOKEN:
        raise SystemExit("TELEGRAM_BOT_TOKEN env var set nahi hai.")

    _sweep_stale_temp()

    # Generous timeouts: this sandbox uploads multi-MB APKs to Telegram, and the
    # default write_timeout (~20s) is too short for the larger .apks/installer
    # files -> they silently fail and the user only gets the smallest file.
    app = (
        Application.builder()
        .token(TOKEN)
        .read_timeout(300)
        .write_timeout(300)
        .connect_timeout(60)
        .pool_timeout(300)
        .build()
    )
    app.add_handler(CommandHandler(["start", "help"], cmd_start))
    app.add_handler(MessageHandler(filters.Document.ALL, handle_document))
    app.add_handler(
        MessageHandler(
            (filters.TEXT & ~filters.COMMAND) | filters.PHOTO, handle_message
        )
    )

    log.info("APK Shield bot starting (polling)...")
    app.run_polling(allowed_updates=Update.ALL_TYPES, drop_pending_updates=True)


if __name__ == "__main__":
    main()
