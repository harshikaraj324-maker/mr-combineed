---
name: Telegram bot multi-file delivery
description: Why a Telegram bot that sends several APKs only delivers the smallest one, and how it must be hosted.
---

# Telegram bot delivery gotchas (APK Shield bot)

## "Only 1 of N files arrives" = upload timeout, not a packing bug
- python-telegram-bot's **default `write_timeout` is ~20s**, which is too short to upload a multi-MB document from this sandbox. When the bot replies with several files (protected `.apk`, `.apks`, installer `.apk`), the **smallest uploads in time and the bigger ones silently time out** → the user gets only the first/smallest file.
- The `.apks` and especially the installer are LARGER than the bare protected apk (they embed the apk plus extra), so they are exactly the ones that fail first. Symptom looks like "process completed but only 1 file came".
- Fix: set generous timeouts BOTH on the `Application.builder()` (`read_timeout`/`write_timeout`/`connect_timeout`/`pool_timeout`, e.g. 300s) AND per `reply_document` call (`write_timeout=300`, etc.). The builder default does not make large uploads reliable on its own.
- Make the send loop send each file independently (try/except per file) and **log each filename + size before sending** so a partial delivery is diagnosable from logs.

## Hosting: a long-poll bot must be DEPLOYED, not left on the dev workflow
- The dev workflow that runs `python3 bot/...py` is not an always-on host — when the environment idles the workflow stops, so a real user messaging the bot sees it "keep going down" and their upload is lost. For 24/7 uptime the bot needs a Reserved VM deployment (always-on background process, not request-driven).
- `run_polling(drop_pending_updates=True)` means every restart DROPS whatever the user sent while the bot was down — combined with a sleeping dev workflow, messages sent during downtime never get processed.
