#!/usr/bin/env bash
# Rebuild tools/installer-base.apk from tools/installer-src/.
# Run ONLY when the installer's MainActivity.java / AndroidManifest.xml / res
# change -- the result is committed and reused for every protected build.
#
# Needs: java on PATH + this dir's android.jar, r8.jar, apktool.jar, apksig.jar,
# sample.apk.
set -euo pipefail
cd "$(dirname "$0")"

BLD="$(mktemp -d)"
TPL="$(mktemp -d)"
trap 'rm -rf "$BLD" "$TPL"' EXIT

echo "[1/4] javac"
# apksig.jar is the on-device APK (re)signer used by OnDeviceSigner.java; it must
# be on the classpath to compile and bundled into the dex below.
javac -source 8 -target 8 -cp android.jar:apksig.jar -d "$BLD" \
  installer-src/java/com/apkshield/installer/*.java

echo "[2/4] d8 -> classes.dex"
# Bundle the installer classes AND the whole apksig library into the dex so the
# on-device signer works without any extra runtime dependency.
# shellcheck disable=SC2046
java -cp r8.jar com.android.tools.r8.D8 --min-api 24 --lib android.jar \
  --output "$BLD" apksig.jar $(find "$BLD" -name '*.class')

echo "[3/4] apktool shell (manifest + resources.arsc)"
# Decode any APK just to inherit a valid apktool.yml, then strip it to a shell.
# IMPORTANT: keep a res/values/ so aapt2 emits resources.arsc (an APK with no
# resource table can fail to install on modern Android).
java -jar apktool.jar d -s -f sample.apk -o "$TPL" >/dev/null
rm -f "$TPL"/*.dex
rm -rf "$TPL"/assets "$TPL"/lib "$TPL"/original "$TPL"/unknown "$TPL"/kotlin "$TPL"/res
cp installer-src/AndroidManifest.xml "$TPL"/AndroidManifest.xml
mkdir -p "$TPL"/res/values
cp installer-src/res/values/strings.xml "$TPL"/res/values/strings.xml
java -jar apktool.jar b "$TPL" -o "$BLD"/shell.apk >/dev/null

echo "[4/4] inject classes*.dex -> installer-base.apk"
cp "$BLD"/shell.apk installer-base.apk
python3 - "$BLD" <<'PY'
import sys, glob, os, zipfile
bld = sys.argv[1]
dexes = sorted(glob.glob(os.path.join(bld, "classes*.dex")))
assert dexes, f"d8 produced no classes*.dex in {bld}"
with zipfile.ZipFile("installer-base.apk", "a", zipfile.ZIP_DEFLATED) as z:
    for d in dexes:
        z.write(d, os.path.basename(d))
z = zipfile.ZipFile("installer-base.apk")
need = ["AndroidManifest.xml", "resources.arsc", "classes.dex"]
missing = [n for n in need if n not in z.namelist()]
assert not missing, f"installer-base.apk missing {missing}; entries={z.namelist()}"
print("dex injected:", [os.path.basename(d) for d in dexes])
print("OK ->", z.namelist())
PY
echo "Done: installer-base.apk rebuilt."
