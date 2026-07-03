"""APK Shield protection pipeline (Python).

Replicates the original Node pipeline:
  apktool d -s  -> AES-encrypt every classes*.dex into assets/apkshield/
  -> drop in the loader stub as classes.dex -> repoint manifest <application>
  -> apktool b -> sign (v1+v2+v3) with a real generated keystore.

The AES key/IV MUST stay identical to the constants compiled into the loader
stub (tools/stub-src/.../ProxyApplication.java -> tools/stub.dex).
"""

import os
import re
import secrets
import shutil
import struct
import subprocess
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape as _xml_escape, unescape as _xml_unescape

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "artifacts" / "api-server" / "tools"
APKTOOL = TOOLS / "apktool.jar"
SIGNER = TOOLS / "uber-apk-signer.jar"
STUB = TOOLS / "stub.dex"
# Prebuilt, unsigned installer shell (AndroidManifest + resources.arsc +
# classes.dex). Per build we only drop the protected payload into its assets,
# zipalign and sign. Rebuild from tools/installer-src/ only if the installer's
# Java/manifest changes (see replit.md).
INSTALLER_BASE = TOOLS / "installer-base.apk"
INSTALLER_SRC = TOOLS / "installer-src"
SAMPLE = TOOLS / "sample.apk"
KEYSTORE = TOOLS / "apkshield.jks"
KS_PASS = "apkshield123"
KS_ALIAS = "apkshield"

KEY = b"ApkShieldKey1234"
IV = b"ApkShieldIV00001"
PROXY = "com.apkshield.loader.ProxyApplication"


def _encrypt_dex(data: bytes) -> bytes:
    """AES-128-CBC encrypt one DEX blob (key/IV match the loader stub)."""
    cipher = AES.new(KEY, AES.MODE_CBC, IV)
    return cipher.encrypt(pad(data, AES.block_size))


def _java(args, cwd=None):
    proc = subprocess.run(
        ["java", *[str(a) for a in args]],
        cwd=cwd,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout or "java step failed").strip())
    return proc


def _resolve_app_name(raw: str, pkg: str) -> str:
    if raw.startswith("."):
        return pkg + raw
    if "." not in raw:
        return pkg + "." + raw
    return raw


ANDROID_NS = "http://schemas.android.com/apk/res/android"


def _rename_package(path: Path) -> str:
    """Give the APK a brand-new, unique application id (package name).

    Why: the protected APK is self-signed, so it can't be installed *over* the
    original (different certificate -> "App not installed"). By also changing the
    package name, the protected build becomes a *separate* app that installs
    alongside the original, so the user no longer has to uninstall between tests.

    The catch: the real Java classes still live in the OLD package, so every
    component <activity/service/receiver/provider> name (and the <application>
    name + activity-alias targetActivity) must be FULLY-QUALIFIED against the old
    package before we change the manifest's `package` attribute -- otherwise aapt
    would resolve a relative ".Foo" against the new package and the class would be
    missing at runtime. Provider authorities and custom permissions that are
    prefixed with the old package are re-prefixed with the new one so two clones
    don't collide on install (duplicate authority/permission -> install fails).

    Returns the new package name (or "" if the manifest had none).
    """
    text = path.read_text(encoding="utf-8")
    # Preserve every xmlns prefix (android, tools, ...) across the ET round-trip.
    for prefix, uri in re.findall(r'xmlns:(\w+)="([^"]+)"', text):
        ET.register_namespace(prefix, uri)

    tree = ET.parse(path)
    root = tree.getroot()
    old = root.get("package")
    if not old:
        return ""
    new = f"{old}.c{secrets.token_hex(4)}"

    name_attr = f"{{{ANDROID_NS}}}name"
    auth_attr = f"{{{ANDROID_NS}}}authorities"
    target_attr = f"{{{ANDROID_NS}}}targetActivity"

    def fq(val: str) -> str:
        # Fully-qualify a component class name against the OLD package.
        if val.startswith("."):
            return old + val
        if "." not in val:
            return old + "." + val
        return val

    def reprefix(val: str) -> str:
        # Swap a leading old-package prefix for the new one (authority/perm).
        if val == old or val.startswith(old + "."):
            return new + val[len(old):]
        return val

    app = root.find("application")
    if app is not None:
        anm = app.get(name_attr)
        if anm:
            app.set(name_attr, fq(anm))
        for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
            for el in app.iter(tag):
                nm = el.get(name_attr)
                if nm:
                    el.set(name_attr, fq(nm))
                tgt = el.get(target_attr)
                if tgt:
                    el.set(target_attr, fq(tgt))
                auth = el.get(auth_attr)
                if auth:
                    el.set(auth_attr, ";".join(reprefix(a.strip()) for a in auth.split(";")))

    for tag in ("permission", "uses-permission", "permission-group", "permission-tree"):
        for el in root.iter(tag):
            nm = el.get(name_attr)
            if nm:
                el.set(name_attr, reprefix(nm))

    # Re-point permission *references* too, so a renamed custom permission stays
    # consistent with the components that enforce it (otherwise a provider could
    # reference the old, now-nonexistent permission name).
    perm_ref_attrs = [
        f"{{{ANDROID_NS}}}permission",
        f"{{{ANDROID_NS}}}readPermission",
        f"{{{ANDROID_NS}}}writePermission",
    ]
    for el in root.iter():
        for ref in perm_ref_attrs:
            val = el.get(ref)
            if val:
                el.set(ref, reprefix(val))

    root.set("package", new)
    tree.write(path, encoding="utf-8", xml_declaration=True)
    return new


def _patch_manifest(path: Path) -> None:
    manifest = path.read_text(encoding="utf-8")
    pkg_m = re.search(r'<manifest[^>]*\spackage="([^"]+)"', manifest)
    pkg = pkg_m.group(1) if pkg_m else ""

    # Ensure INTERNET permission so the loader's runtime crash report can be
    # uploaded. Most apps already declare it; add it only if missing.
    if "android.permission.INTERNET" not in manifest:
        man_open = re.search(r"<manifest\b[^>]*>", manifest)
        if man_open:
            perm = '\n    <uses-permission android:name="android.permission.INTERNET"/>'
            insert_at = man_open.end()
            manifest = manifest[:insert_at] + perm + manifest[insert_at:]

    # Matches a normal opening tag (<application ...>) or a self-closing one
    # (<application ... />). Group 1 = attributes, group 2 = "/" if self-closing.
    app = re.search(r"<application\b([^>]*?)(/?)>", manifest)
    if not app:
        raise RuntimeError("APK manifest has no <application> element")

    attrs = app.group(1)
    self_closing = app.group(2) == "/"

    # Force extractNativeLibs="true". With "false" (the default for apps
    # targeting API 30+), the installer mmaps .so files straight out of the APK
    # and REQUIRES them to be uncompressed AND page-aligned. We can't run the
    # native zipalign in this sandbox, so a rebuilt APK ends up misaligned and
    # the OS rejects it ("package appears to be invalid" / install failure).
    # Setting it to "true" makes the installer extract the libs at install time,
    # so alignment no longer matters.
    if re.search(r'android:extractNativeLibs="[^"]*"', attrs):
        attrs = re.sub(
            r'android:extractNativeLibs="[^"]*"',
            'android:extractNativeLibs="true"',
            attrs,
        )
    else:
        attrs = ' android:extractNativeLibs="true"' + attrs

    # Strip android:appComponentFactory. The framework instantiates this factory
    # class BEFORE our ProxyApplication runs (and thus before the real DEX is
    # injected). If the declared factory (e.g. androidx CoreComponentFactory)
    # lives in the now-encrypted original DEX, it is unresolvable at that point
    # and the app crashes on launch with ClassNotFoundException. Removing it
    # falls back to the framework's default factory, which needs no app class.
    attrs = re.sub(r'\s*android:appComponentFactory="[^"]*"', "", attrs)

    name_m = re.search(r'android:name="([^"]*)"', attrs)
    original_app = ""
    if name_m:
        original_app = _resolve_app_name(name_m.group(1), pkg)
        attrs = re.sub(r'android:name="[^"]*"', f'android:name="{PROXY}"', attrs)
    else:
        attrs = f' android:name="{PROXY}"' + attrs

    meta = f'<meta-data android:name="apkshield.app" android:value="{original_app}"/>'
    if self_closing:
        replacement = f"<application{attrs}>\n        {meta}\n    </application>"
    else:
        replacement = f"<application{attrs}>\n        {meta}"

    manifest = manifest.replace(app.group(0), replacement, 1)
    path.write_text(manifest, encoding="utf-8")


def _zipalign(src: Path, dst: Path) -> None:
    """Pure-Python zipalign (no native binary needed).

    Android's installer mmaps uncompressed (STORED) entries straight from the
    APK, so they must start at an aligned file offset. In particular
    `resources.arsc` MUST be 4-byte aligned on Android 11+ or the package is
    rejected as "invalid"; native `.so` are page-aligned (4096). We achieve this
    the same way the AOSP `zipalign` tool does: by padding each entry's local
    header *extra* field so the entry data lands on the right boundary.

    Compressed (DEFLATE) entries are copied untouched. Central directory records
    are copied verbatim except for the updated local-header offset; the EOCD is
    rewritten with the new central-directory location/size. Must run BEFORE
    signing (apksigner preserves alignment, zipalign must not run after it).
    """
    raw = src.read_bytes()

    # Locate the End Of Central Directory record. A plain rfind for the magic is
    # unsafe because the archive comment could itself contain those bytes, so we
    # scan candidates from the end and accept only the one whose declared comment
    # length runs exactly to end-of-file.
    eocd = -1
    scan_start = max(0, len(raw) - (22 + 0xFFFF))
    for i in range(len(raw) - 22, scan_start - 1, -1):
        if raw[i:i + 4] == b"PK\x05\x06":
            comment_len = struct.unpack_from("<H", raw, i + 20)[0]
            if i + 22 + comment_len == len(raw):
                eocd = i
                break
    if eocd < 0:
        raise RuntimeError("zipalign: EOCD not found")

    cd_size = struct.unpack_from("<I", raw, eocd + 12)[0]
    cd_off = struct.unpack_from("<I", raw, eocd + 16)[0]
    total = struct.unpack_from("<H", raw, eocd + 10)[0]
    # Zip64 uses sentinel values that don't fit these 16/32-bit fields. We don't
    # parse the Zip64 records, so bail out rather than risk corrupting the APK.
    if 0xFFFFFFFF in (cd_size, cd_off) or total == 0xFFFF:
        raise RuntimeError("zipalign: zip64 archives are not supported")

    # Parse the central directory into (offset, raw_record) pairs.
    records = []  # (local_header_offset, record_bytes)
    p = cd_off
    end_cd = cd_off + cd_size
    while p < end_cd and raw[p:p + 4] == b"PK\x01\x02":
        n = struct.unpack_from("<H", raw, p + 28)[0]
        m = struct.unpack_from("<H", raw, p + 30)[0]
        k = struct.unpack_from("<H", raw, p + 32)[0]
        rec_len = 46 + n + m + k
        rec = raw[p:p + rec_len]
        lho = struct.unpack_from("<I", raw, p + 42)[0]
        records.append([lho, rec])
        p += rec_len

    # Local entries, ordered by their position in the file. Each entry's raw span
    # (header + data + optional data-descriptor) runs up to the next entry's
    # header, or up to the central directory for the last one.
    starts = sorted(r[0] for r in records)
    bounds = {}
    for i, s in enumerate(starts):
        bounds[s] = starts[i + 1] if i + 1 < len(starts) else cd_off

    out = bytearray()
    new_off = {}  # old local-header offset -> new local-header offset
    for s in starts:
        if raw[s:s + 4] != b"PK\x03\x04":
            raise RuntimeError("zipalign: bad local header")
        method = struct.unpack_from("<H", raw, s + 8)[0]
        n = struct.unpack_from("<H", raw, s + 26)[0]
        m = struct.unpack_from("<H", raw, s + 28)[0]
        fixed = bytearray(raw[s:s + 30])
        name = raw[s + 30:s + 30 + n]
        extra = raw[s + 30 + n:s + 30 + n + m]
        rest = raw[s + 30 + n + m:bounds[s]]  # data (+ data descriptor)

        if method == 0:  # STORED
            align = 4096 if name.endswith(b".so") else 4
        else:
            align = 1
        data_pos = len(out) + 30 + n + m
        pad = (align - (data_pos % align)) % align
        if pad:
            extra = extra + (b"\x00" * pad)
            struct.pack_into("<H", fixed, 28, m + pad)

        new_off[s] = len(out)
        out += fixed + name + extra + rest

    new_cd_start = len(out)
    for lho, rec in records:
        rec = bytearray(rec)
        struct.pack_into("<I", rec, 42, new_off[lho])
        out += rec
    new_cd_size = len(out) - new_cd_start

    new_eocd = bytearray(raw[eocd:])
    struct.pack_into("<I", new_eocd, 12, new_cd_size)
    struct.pack_into("<I", new_eocd, 16, new_cd_start)
    out += new_eocd

    dst.write_bytes(out)


def _is_resource_entry(name: str) -> bool:
    """Entries we must NOT pseudo-flag inside the runnable protected app.

    The protected app actually runs on the device, so Android's resource loader
    reads ``resources.arsc`` and ``res/*`` at runtime. Setting the bogus
    "encrypted" bit on those can make stricter ZIP/resource parsers reject them
    (install/launch crash), so we leave the resource table and resource files
    untouched. The dex, assets, libs and manifest still get flagged, which is
    already enough to break apktool/jadx.
    """
    return name == "resources.arsc" or name.startswith("res/")


def _set_pseudo_flag(src: Path, dst: Path, encrypt: bool, skip=None) -> int:
    """NP Manager-style ZIP pseudo-encryption toggle (伪加密 / 去伪加密).

    APKs are ZIP files. Each Central Directory record (signature ``PK\\x01\\x02``)
    carries a 2-byte "General Purpose Bit Flag" at offset +8 whose bit 0 means
    "this entry is encrypted". This flips that bit on every Central Directory
    entry WITHOUT touching the actual file data:

      * ``encrypt=True``  -> set bit 0   (apk pseudo:  flag says "encrypted")
      * ``encrypt=False`` -> clear bit 0 (apk anti-pseudo: clean the flag)

    ``skip`` is an optional ``name -> bool`` predicate; when ``encrypt=True`` and
    ``skip(entry_name)`` is truthy that entry is left CLEAN (bit 0 cleared) instead
    of flagged. Used to keep resource entries unflagged inside the runnable app
    (see ``_is_resource_entry``); the installer passes no ``skip`` so it flags all.

    It is a *lie*: Android's PackageManager ignores the bit and installs/runs the
    app normally, but PC zip tools and decompilers (apktool/jadx) see the
    "encrypted" flag and refuse to open the APK. Like NP Manager, we run this
    right BEFORE signing so the v2/v3 signature is computed over (and preserves)
    the modified bytes. Returns the number of entries touched.
    """
    raw = bytearray(src.read_bytes())

    # Locate the EOCD record (same robust scan as _zipalign).
    eocd = -1
    scan_start = max(0, len(raw) - (22 + 0xFFFF))
    for i in range(len(raw) - 22, scan_start - 1, -1):
        if raw[i:i + 4] == b"PK\x05\x06":
            comment_len = struct.unpack_from("<H", raw, i + 20)[0]
            if i + 22 + comment_len == len(raw):
                eocd = i
                break
    if eocd < 0:
        raise RuntimeError("pseudo: EOCD not found")

    total_entries = struct.unpack_from("<H", raw, eocd + 10)[0]
    cd_size = struct.unpack_from("<I", raw, eocd + 12)[0]
    cd_off = struct.unpack_from("<I", raw, eocd + 16)[0]
    if 0xFFFFFFFF in (cd_size, cd_off) or total_entries == 0xFFFF:
        raise RuntimeError("pseudo: zip64 archives are not supported")

    p = cd_off
    end_cd = cd_off + cd_size
    count = 0
    while p < end_cd and raw[p:p + 4] == b"PK\x01\x02":
        n = struct.unpack_from("<H", raw, p + 28)[0]
        m = struct.unpack_from("<H", raw, p + 30)[0]
        k = struct.unpack_from("<H", raw, p + 32)[0]
        flag = struct.unpack_from("<H", raw, p + 8)[0]
        if encrypt:
            name = raw[p + 46:p + 46 + n].decode("utf-8", "replace") if skip else None
            if skip and skip(name):
                flag &= ~0x0001  # keep this entry CLEAN (e.g. resources)
            else:
                flag |= 0x0001
        else:
            flag &= ~0x0001
        struct.pack_into("<H", raw, p + 8, flag)
        count += 1
        p += 46 + n + m + k

    # Fail loud instead of silently half-toggling a malformed archive: the walk
    # must consume exactly the declared Central Directory and every declared entry.
    if p != end_cd or count != total_entries:
        raise RuntimeError(
            f"pseudo: central directory parse mismatch "
            f"(entries {count}/{total_entries}, end {p}/{end_cd})"
        )

    dst.write_bytes(raw)
    return count


def verify_token(apk_path) -> bool:
    """Ownership gate: only APKs built from our own source are processed.

    Our app carries a Kotlin class ``MrRobotApi`` in a ``network`` package. In a
    compiled APK that class is NOT present as a ``.kt`` source file, but its type
    descriptor (e.g. ``Lcom/.../network/MrRobotApi;``) lives as a plain MUTF-8
    string inside ``classes*.dex``. We require the FULL ``network/MrRobotApi``
    marker (package + class), not the bare class name, to avoid coincidental
    matches. The upload is VERIFIED if either:

      * a ZIP entry path ends with ``network/MrRobotApi.kt`` (source bundled as an
        asset), or
      * a ``classes*.dex`` contains the bytes ``network/MrRobotApi`` (the compiled
        class in its network package).

    Returns False for anything else (and for a corrupt / non-ZIP upload). Note:
    this is a lightweight ownership marker (it can be spoofed by a determined
    attacker who injects the same marker) — consistent with the project's stated
    "casual, not determined attacker" threat model, not a cryptographic proof.
    """
    try:
        with zipfile.ZipFile(apk_path) as z:
            names = z.namelist()
            for n in names:
                if n.replace("\\", "/").endswith("network/MrRobotApi.kt"):
                    return True
            for n in names:
                base = n.rsplit("/", 1)[-1]
                if base.startswith("classes") and base.endswith(".dex"):
                    try:
                        data = z.read(n)
                    except Exception:  # noqa: BLE001 - skip unreadable entry
                        continue
                    if b"network/MrRobotApi" in data:
                        return True
    except (zipfile.BadZipFile, OSError):
        return False
    return False


def _dex_index(name: str) -> int:
    # classes.dex, classes2.dex ... classes10.dex must sort numerically.
    if name == "classes.dex":
        return 1
    return int(name[len("classes"):-len(".dex")])


def _make_apks(apk: Path, out: Path) -> None:
    """Bundle a single signed APK into a SAI-style `.apks` archive.

    A `.apks` is just a ZIP whose members are the split APKs. This app has a
    single base split, so the archive holds one `base.apk`. SAI / MT Manager
    accept this layout. Stored (not deflated) because the APK is already a
    compressed ZIP -- re-deflating only burns CPU for no size win.
    """
    with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as z:
        z.write(apk, "base.apk")


_RASTER_EXT = (".png", ".webp", ".jpg", ".jpeg")


def _app_attr(decoded: Path, name: str) -> str:
    """Read an android:<name> attribute off the decoded original's <application>."""
    man = (decoded / "AndroidManifest.xml").read_text(encoding="utf-8")
    app = re.search(r"<application\b([^>]*)>", man)
    attrs = app.group(1) if app else ""
    m = re.search(rf'android:{name}="([^"]*)"', attrs)
    if not m:
        return ""
    return _xml_unescape(m.group(1).strip(), {"&quot;": '"', "&apos;": "'"})


def _android_unescape(s: str) -> str:
    """Undo Android string-resource escaping for plain display text."""
    s = s.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        s = s[1:-1]
    s = (s.replace("\\n", "\n").replace("\\t", "\t")
          .replace("\\'", "'").replace('\\"', '"').replace("\\\\", "\\"))
    return s.strip()


def _resolve_label(decoded: Path, raw: str) -> str:
    """Resolve the original app's android:label to a real display string.

    apktool decodes references to their names, so a label is either a literal
    string or `@string/<name>` -> look that up in res/values/strings.xml. We
    parse the XML (not regex) so entities like `&amp;` decode to real characters
    exactly once; the installer re-escapes them when writing its own strings.xml.
    """
    if not raw:
        return "App"
    if raw.startswith("@"):
        m = re.match(r"@(?:[\w.]+:)?(\w+)/(\w+)", raw)
        if m and m.group(1) == "string":
            sp = decoded / "res" / "values" / "strings.xml"
            if sp.exists():
                try:
                    root = ET.parse(sp).getroot()
                except ET.ParseError:
                    root = None
                if root is not None:
                    for el in root.findall("string"):
                        if el.get("name") == m.group(2):
                            txt = _android_unescape("".join(el.itertext()))
                            if txt:
                                return txt
        return "App"
    return _android_unescape(raw)


_REF_RE = re.compile(r"@(\w+:)?(\w+)/(\w+)")


def _find_res_files(res: Path, rtype: str, rname: str):
    """Every file backing a resource type/name across all qualifier folders."""
    out = []
    if res.is_dir():
        for folder in sorted(res.iterdir()):
            if not folder.is_dir() or folder.name.split("-")[0] != rtype:
                continue
            for f in folder.iterdir():
                if f.is_file() and f.stem == rname:
                    out.append((folder.name, f.name, f.read_bytes()))
    return out


def _find_color(res: Path, name: str):
    """Look up a <color name=...> value in any res/values*/ XML."""
    for vfile in sorted(res.glob("values*/*.xml")) if res.is_dir() else []:
        try:
            root = ET.parse(vfile).getroot()
        except ET.ParseError:
            continue
        for el in root.findall("color"):
            if el.get("name") == name:
                return (el.text or "").strip()
    return None


def _collect_closure(res: Path, rtype: str, rname: str):
    """Collect a drawable/mipmap resource and everything it references.

    Handles adaptive icons (anydpi XML -> foreground/background/monochrome ->
    nested vector drawables and @color refs). Returns (files, colors) where
    files is [(folder, filename, bytes), ...] and colors is {name: value}.
    Frameworks refs (`@android:...`) are left to the platform.
    """
    files = []
    colors = {}
    seen = set()
    stack = [(rtype, rname)]
    while stack:
        t, n = stack.pop()
        if (t, n) in seen:
            continue
        seen.add((t, n))
        if t == "color":
            # A color can be file-backed (res/color/<name>.xml, e.g. a selector)
            # or a simple value (<color name=...> in res/values*/). Handle both.
            cfiles = _find_res_files(res, "color", n)
            if cfiles:
                for folder, fname, data in cfiles:
                    files.append((folder, fname, data))
                    if fname.lower().endswith(".xml"):
                        for pkg, rt, rn in _REF_RE.findall(data.decode("utf-8", "ignore")):
                            if pkg != "android:":
                                stack.append((rt, rn))
                continue
            val = _find_color(res, n)
            if val is not None:
                colors[n] = val
                rm = _REF_RE.match(val)
                if rm and rm.group(1) != "android:":
                    stack.append((rm.group(2), rm.group(3)))
            continue
        for folder, fname, data in _find_res_files(res, t, n):
            files.append((folder, fname, data))
            if fname.lower().endswith(".xml"):
                for pkg, rt, rn in _REF_RE.findall(data.decode("utf-8", "ignore")):
                    if pkg != "android:":
                        stack.append((rt, rn))
    return files, colors


def _collect_icon(decoded: Path, raw: str):
    """Collect the original launcher icon for the installer.

    Returns (icon_ref, files, colors). Prefers plain raster density variants
    (png/webp/jpg) of the referenced resource -- simplest and most reliable. If
    the icon is adaptive-only (no raster fallback), pulls the full adaptive
    closure instead so the icon still renders. Returns (None, [], {}) only when
    nothing usable exists, in which case the installer keeps the default icon.
    """
    m = re.match(r"@(?:[\w.]+:)?(\w+)/(\w+)", raw or "")
    if not m:
        return None, [], {}
    rtype, rname = m.group(1), m.group(2)
    res = decoded / "res"
    raster = []
    if res.is_dir():
        for folder in sorted(res.iterdir()):
            if not folder.is_dir() or "anydpi" in folder.name:
                continue
            if folder.name.split("-")[0] != rtype:
                continue
            for f in folder.iterdir():
                if f.is_file() and f.stem == rname and f.suffix.lower() in _RASTER_EXT:
                    raster.append((folder.name, f.name, f.read_bytes()))
    if raster:
        return f"@{rtype}/{rname}", raster, {}
    files, colors = _collect_closure(res, rtype, rname)
    if files:
        return f"@{rtype}/{rname}", files, colors
    return None, [], {}


def _extract_app_identity(decoded: Path):
    """Return (label, icon_ref, icon_files, colors) of the original app."""
    label = _resolve_label(decoded, _app_attr(decoded, "label"))
    raw_icon = _app_attr(decoded, "icon") or _app_attr(decoded, "roundIcon")
    icon_ref, icon_files, colors = _collect_icon(decoded, raw_icon)
    return label, icon_ref, icon_files, colors


def _build_installer(apks: Path, work: Path, target_pkg: str, identity) -> str:
    """Wrap a `.apks` payload into a standalone, signed installer APK.

    To make the installer look like the app it installs, it is built per-request
    with apktool so it carries the ORIGINAL app's launcher icon + display name.
    `identity` is the `(label, icon_ref, icon_files, colors)` tuple captured up
    front from the pristine APK (BEFORE any protection step touches the
    manifest/resources). We inherit a valid apktool.yml by decoding
    sample.apk, strip it to a shell, drop in the installer's manifest, the
    original app's `app_name` string + icon resources, then `apktool b`.

    The installer is itself PROTECTED like a normal app: it gets a fresh random
    package id (so each generated installer is a separate app and never has to be
    uninstalled between tests) and its own code is AES-encrypted behind the loader
    stub. The precompiled installer `classes.dex` (committed inside INSTALLER_BASE)
    is encrypted into assets/apkshield/ and the stub becomes classes.dex -- there
    is no smali, so apktool never emits a dex and we inject everything by hand. On
    launch its MainActivity uses the PackageInstaller session API to install
    every APK inside the payload -- no SAI / MT Manager needed on the phone.

    The payload is STORED (already a compressed ZIP) so the loader can stream it
    straight out of the APK at runtime.

    `target_pkg` (the protected app's package id, which is randomised per build)
    is written to `assets/target_pkg.txt` so the installer can detect whether the
    app is already installed and, if so, open it directly instead of showing the
    installer UI again.
    """
    # Inherit a valid apktool.yml from sample.apk, then strip to a bare shell
    # project (no dex, no res) -- same trick as tools/build-installer.sh.
    proj = work / "installer_proj"
    _java(["-jar", APKTOOL, "d", "-s", "-f", SAMPLE, "-o", proj])
    for dex in proj.glob("*.dex"):
        dex.unlink()
    for d in ("assets", "lib", "original", "unknown", "kotlin", "res"):
        shutil.rmtree(proj / d, ignore_errors=True)
    shutil.copyfile(INSTALLER_SRC / "AndroidManifest.xml", proj / "AndroidManifest.xml")

    # Give the installer the original app's name + icon (captured up front).
    label, icon_ref, icon_files, icon_colors = identity
    values = proj / "res" / "values"
    values.mkdir(parents=True, exist_ok=True)
    (values / "strings.xml").write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n<resources>\n'
        f'    <string name="app_name">{_xml_escape(label or "App")}</string>\n'
        "</resources>\n",
        encoding="utf-8",
    )
    if icon_ref and icon_files:
        for folder, fname, data in icon_files:
            dst = proj / "res" / folder
            dst.mkdir(parents=True, exist_ok=True)
            (dst / fname).write_bytes(data)
        # Adaptive icons reference @color/... entries -> recreate them.
        if icon_colors:
            rows = "".join(
                f'    <color name="{n}">{_xml_escape(v)}</color>\n'
                for n, v in icon_colors.items()
            )
            (values / "colors.xml").write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n<resources>\n'
                f"{rows}</resources>\n",
                encoding="utf-8",
            )
        man_path = proj / "AndroidManifest.xml"
        man_path.write_text(
            re.sub(
                r"<application\b",
                f'<application android:icon="{icon_ref}"',
                man_path.read_text(encoding="utf-8"),
                count=1,
            ),
            encoding="utf-8",
        )

    # Protect the installer itself, exactly like a normal app:
    #   * _rename_package gives it a fresh random package id so every generated
    #     installer is a SEPARATE app -- installing a new one no longer overwrites
    #     (or requires uninstalling) the previous installer on the test device.
    #     The installer's components are already fully-qualified
    #     (com.apkshield.installer.MainActivity), so they keep resolving after the
    #     package attribute changes.
    #   * _patch_manifest repoints <application> at the loader stub (the installer
    #     has no custom Application, so the loader just injects the decrypted dex).
    # Must run after every manifest text write above and before apktool b.
    man_path = proj / "AndroidManifest.xml"
    _rename_package(man_path)
    _patch_manifest(man_path)

    shell = work / "installer_shell.apk"
    _java(["-jar", APKTOOL, "b", proj, "-o", shell])

    # Encrypt the installer's OWN code the same way the protected app is packed:
    # the loader stub becomes classes.dex and the real installer dex (committed in
    # INSTALLER_BASE) is AES-encrypted into assets/apkshield/. The manifest was
    # already repointed at the stub above. Then drop in the protected payload.
    # apktool emits no dex (there is no smali), so we inject everything here.
    with zipfile.ZipFile(INSTALLER_BASE) as z:
        real_dexes = sorted(
            n for n in z.namelist() if re.fullmatch(r"classes\d*\.dex", n)
        )
        dex_bytes = [z.read(n) for n in real_dexes]
    if not dex_bytes:
        raise RuntimeError("INSTALLER_BASE has no classes*.dex to encrypt")
    pre = work / "installer_pre.apk"
    shutil.copyfile(shell, pre)
    with zipfile.ZipFile(pre, "a", zipfile.ZIP_DEFLATED) as z:
        z.writestr("classes.dex", STUB.read_bytes())
        names = []
        for i, raw in enumerate(dex_bytes):
            name = f"d{i}"
            z.writestr(f"assets/apkshield/{name}", _encrypt_dex(raw))
            names.append(name)
        z.writestr("assets/apkshield/list.txt", "".join(n + "\n" for n in names))
        payload_info = zipfile.ZipInfo("assets/payload.apks")
        payload_info.compress_type = zipfile.ZIP_STORED
        z.writestr(payload_info, apks.read_bytes())
        z.writestr("assets/target_pkg.txt", target_pkg or "")

    aligned = work / "installer_aligned.apk"
    _zipalign(pre, aligned)

    # NP Manager-style ZIP pseudo-encryption, applied right BEFORE signing so the
    # v2/v3 signature covers (and preserves) the modified flag bytes. First run
    # ANTI-pseudo to normalise any stray "encrypted" flags to a clean state, then
    # PSEUDO to set the flag. Android ignores the flag and installs/runs the app,
    # but PC zip tools and decompilers (apktool/jadx) treat it as password-locked.
    antipseudo = work / "installer_antipseudo.apk"
    _set_pseudo_flag(aligned, antipseudo, encrypt=False)
    pseudo = work / "installer_pseudo.apk"
    _set_pseudo_flag(antipseudo, pseudo, encrypt=True)

    out_dir = work / "installer_signed"
    out_dir.mkdir(exist_ok=True)
    _java([
        "-jar", SIGNER,
        "-a", pseudo,
        "-o", out_dir,
        "--ks", KEYSTORE,
        "--ksAlias", KS_ALIAS,
        "--ksPass", KS_PASS,
        "--ksKeyPass", KS_PASS,
        "--skipZipAlign",
    ])
    signed = next((p for p in out_dir.iterdir() if p.suffix == ".apk"), None)
    if signed is None:
        raise RuntimeError("Installer signing produced no APK")
    return str(signed)


def protect_apk(input_apk: str, workdir: str, progress=None, app_name=None):
    """Run the full protection pipeline.

    Returns (signed_apk_path, dex_encrypted_count, new_package, apks_path,
    installer_apk_path):
      * signed_apk_path     - the protected, directly-installable APK
      * apks_path           - the same APK wrapped as a SAI-style `.apks`
      * installer_apk_path  - a standalone installer APK with the `.apks` baked
                              in, which installs the app on its own
    `progress` (optional) is called with a human-readable stage string.
    `app_name` (optional) overrides the display name shown by the installer; when
    given, the installer is branded with this exact name instead of the original
    app's label (its icon is still inherited from the original app).
    """
    work = Path(workdir)
    decoded = work / "decoded"

    def step(msg: str) -> None:
        if progress:
            progress(msg)

    step("Unpacking APK")
    _java(["-jar", APKTOOL, "d", "-s", "-f", input_apk, "-o", decoded])

    # STEP 1 (must run first): capture the original app's name + launcher icon
    # from the PRISTINE manifest/resources, before any later step renames the
    # package, repoints <application>, or otherwise touches the decoded tree.
    # The installer is later branded with exactly this identity.
    step("Reading app name & icon")
    app_identity = _extract_app_identity(decoded)
    # The user can override the installer's display name; keep the original icon.
    if app_name:
        _label, icon_ref, icon_files, icon_colors = app_identity
        app_identity = (app_name, icon_ref, icon_files, icon_colors)

    dex_files = sorted(
        [f for f in os.listdir(decoded) if re.fullmatch(r"classes\d*\.dex", f)],
        key=_dex_index,
    )
    if not dex_files:
        raise RuntimeError("No DEX (code) files found in this APK")

    step("Encrypting code")
    asset_dir = decoded / "assets" / "apkshield"
    asset_dir.mkdir(parents=True, exist_ok=True)
    names = []
    for i, dex in enumerate(dex_files):
        data = (decoded / dex).read_bytes()
        cipher = AES.new(KEY, AES.MODE_CBC, IV)
        enc = cipher.encrypt(pad(data, AES.block_size))
        name = f"d{i}"
        (asset_dir / name).write_bytes(enc)
        names.append(name)
        (decoded / dex).unlink()
    (asset_dir / "list.txt").write_text("\n".join(names) + "\n")

    step("Injecting loader")
    shutil.copyfile(STUB, decoded / "classes.dex")
    # Give every build a fresh package id so it installs alongside the original
    # (and previous protected builds) without an uninstall. Must run BEFORE
    # _patch_manifest, which then reads the (now fully-qualified) original
    # application class to wire up the loader's delegate.
    new_pkg = _rename_package(decoded / "AndroidManifest.xml")
    _patch_manifest(decoded / "AndroidManifest.xml")

    step("Repackaging")
    built = work / "built.apk"
    _java(["-jar", APKTOOL, "b", decoded, "-o", built])

    step("Aligning")
    # zipalign BEFORE signing. apktool's output is not aligned, which makes the
    # installer reject the package as invalid (resources.arsc must be 4-byte
    # aligned on Android 11+). The native zipalign binary is blocked in this
    # sandbox, so we align in pure Python instead.
    unsigned = work / "unsigned.apk"
    _zipalign(built, unsigned)

    # NP Manager-style ZIP pseudo-encryption on the protected app itself, applied
    # right BEFORE signing so v2/v3 covers (and preserves) the flag bytes. Same
    # anti-pseudo -> pseudo pass the installer uses, but here we SKIP resource
    # entries (resources.arsc / res/*) via _is_resource_entry: this APK actually
    # runs on the device, and flagging its resource table can crash stricter
    # parsers. Dex/assets/libs/manifest still get flagged -> breaks apktool/jadx.
    antipseudo = work / "antipseudo.apk"
    _set_pseudo_flag(unsigned, antipseudo, encrypt=False)
    pseudo = work / "pseudo.apk"
    _set_pseudo_flag(antipseudo, pseudo, encrypt=True, skip=_is_resource_entry)

    step("Signing")
    signed_dir = work / "signed"
    signed_dir.mkdir(exist_ok=True)
    # uber-apk-signer signs with v1 + v2 + v3 schemes. --skipZipAlign because we
    # already aligned above (apksigner preserves the alignment we set).
    _java([
        "-jar", SIGNER,
        "-a", pseudo,
        "-o", signed_dir,
        "--ks", KEYSTORE,
        "--ksAlias", KS_ALIAS,
        "--ksPass", KS_PASS,
        "--ksKeyPass", KS_PASS,
        "--skipZipAlign",
    ])

    signed = next((p for p in signed_dir.iterdir() if p.suffix == ".apk"), None)
    if signed is None:
        raise RuntimeError("Signing step produced no APK")

    step("Building .apks")
    apks_path = work / "protected.apks"
    _make_apks(signed, apks_path)

    step("Building installer")
    installer = _build_installer(apks_path, work, new_pkg, app_identity)

    return str(signed), len(names), new_pkg, str(apks_path), installer
