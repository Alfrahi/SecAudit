#!/usr/bin/env bash
# Build a deliberately vulnerable synthetic APK used to smoke-test the audit
# pipeline.  Output: audit/fixtures/sec-fixture-vuln.apk
# No network, no gradle, no Android Studio required.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
SRC="$HERE"
BUILD="$HERE/build"
# Build straight into the APKs directory so `audit` picks it up automatically.
OUT="$ROOT/apks/sec-fixture-vuln.apk"

SDK="${ANDROID_HOME:-$ANDROID_SDK_ROOT}"
# Bundle a real known-vulnerable library so the SCA stage has something to find.
ASSETS="$SRC/assets"
BT="$SDK/build-tools/36.0.0"
PLATFORM="$SDK/platforms/android-35/android.jar"
JAVAC="/usr/lib64/jvm/java-21-openjdk-21/bin/javac"
KEYTOOL="/usr/lib64/jvm/java-21-openjdk-21/bin/keytool"

[ -f "$PLATFORM" ] || { echo "android.jar not found at $PLATFORM" >&2; exit 1; }
[ -x "$BUILD" ] || rm -rf "$BUILD"
mkdir -p "$BUILD/r-gen" "$BUILD/classes" "$BUILD/dex"

echo "[1/7] aapt2 compile"
"$BT/aapt2" compile --dir "$SRC/res" -o "$BUILD/res.zip"

echo "[2/7] aapt2 link"
"$BT/aapt2" link -o "$BUILD/base.apk" -I "$PLATFORM" \
    --manifest "$SRC/AndroidManifest.xml" \
    --java "$BUILD/r-gen" --min-sdk-version 24 --target-sdk-version 30 \
    -A "$ASSETS" "$BUILD/res.zip" >/dev/null

echo "[3/7] javac"
"$JAVAC" --release 17 -nowarn -d "$BUILD/classes" \
    -classpath "$PLATFORM:$BUILD/classes" \
    "$BUILD/r-gen/com/secaudit/fixture/R.java" \
    "$SRC/VulnApp.java" "$SRC"/MainActivity.java "$SRC"/SecretActivity.java \
    "$SRC"/SyncService.java "$SRC"/BootReceiver.java "$SRC"/LeakyProvider.java \
    2>&1 | grep -v "^Note:" || true

echo "[4/7] d8"
"$BT/d8" --release --min-api 24 --lib "$PLATFORM" \
    --output "$BUILD/dex" $(find "$BUILD/classes" -name '*.class')

echo "[5/7] package dex"
( cd "$BUILD" && cp dex/classes.dex . && zip -q -X base.apk classes.dex && rm classes.dex )

echo "[6/7] zipalign"
"$BT/zipalign" -f -p 4 "$BUILD/base.apk" "$BUILD/aligned.apk"

echo "[7/7] sign"
KS="$BUILD/debug.keystore"
[ -f "$KS" ] || "$KEYTOOL" -genkeypair -keystore "$KS" -storepass android \
    -alias androiddebugkey -keypass android -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=SecAudit Fixture, O=SecAudit, C=US" >/dev/null 2>&1
"$BT/apksigner" sign --ks "$KS" --ks-pass pass:android --key-pass pass:android \
    --out "$OUT" "$BUILD/aligned.apk"

echo "built: $OUT ($(stat -c%s "$OUT") bytes)"
"$BT/apksigner" verify --print-certs "$OUT" | head -3
