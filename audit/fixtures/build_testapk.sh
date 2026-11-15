#!/usr/bin/env bash
# Build synthetic APKs used to smoke-test and benchmark the audit pipeline.
# Supports both vulnerable test fixture and clean baseline fixture.
# Resolves build tools dynamically from the environment.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
cd "$ROOT"
export PYTHONPATH="$ROOT"

PYTHON="${ROOT}/.venv/bin/python"
if [ ! -x "$PYTHON" ]; then
    echo "Virtual environment python not found at $PYTHON" >&2
    exit 1
fi

SDK="$($PYTHON -c "from audit.lib.common import get_android_sdk; p = get_android_sdk(); print(str(p) if p else '')")"
if [ -z "$SDK" ]; then
    SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
fi

AAPT2="$($PYTHON -c "from audit.lib.common import find_sdk_tool; print(find_sdk_tool('aapt2') or '')")"
D8="$($PYTHON -c "from audit.lib.common import find_sdk_tool; print(find_sdk_tool('d8') or '')")"
ZIPALIGN="$($PYTHON -c "from audit.lib.common import find_sdk_tool; print(find_sdk_tool('zipalign') or '')")"
APKSIGNER="$($PYTHON -c "from audit.lib.common import find_sdk_tool; print(find_sdk_tool('apksigner') or '')")"

JAVA="$($PYTHON -c "from audit.lib.common import java_bin; print(java_bin() or '')")"
JAVA_DIR="$(dirname "$JAVA")"
JAVAC="$JAVA_DIR/javac"
if [ ! -x "$JAVAC" ]; then
    JAVAC="$(command -v javac || true)"
fi
KEYTOOL="$JAVA_DIR/keytool"
if [ ! -x "$KEYTOOL" ]; then
    KEYTOOL="$(command -v keytool || true)"
fi

PLATFORM="$(ls -d "$SDK"/platforms/android-*/android.jar 2>/dev/null | sort -V | tail -1 || true)"

for bin in "$AAPT2" "$D8" "$ZIPALIGN" "$APKSIGNER" "$JAVAC" "$KEYTOOL"; do
    if [ -z "$bin" ] || [ ! -x "$bin" ]; then
        echo "Required build tool not found or not executable: $bin" >&2
        exit 1
    fi
done

if [ -z "$PLATFORM" ] || [ ! -f "$PLATFORM" ]; then
    echo "android.jar not found under SDK platforms" >&2
    exit 1
fi

build_one() {
    local target="$1"
    local src="$2"
    local build="$3"
    local out="$4"
    local min_sdk="$5"
    local target_sdk="$6"

    echo "=== Building $target fixture APK -> $out ==="
    [ -d "$build" ] && rm -rf "$build"
    mkdir -p "$build/r-gen" "$build/classes" "$build/dex"

    echo "[1/7] aapt2 compile"
    "$AAPT2" compile --dir "$src/res" -o "$build/res.zip"

    echo "[2/7] aapt2 link"
    local aapt2_link_args=(
        link
        -o "$build/base.apk"
        -I "$PLATFORM"
        --manifest "$src/AndroidManifest.xml"
        --java "$build/r-gen"
        --min-sdk-version "$min_sdk"
        --target-sdk-version "$target_sdk"
    )
    if [ -d "$src/assets" ] && [ "$(ls -A "$src/assets" 2>/dev/null)" ]; then
        aapt2_link_args+=(-A "$src/assets")
    fi
    aapt2_link_args+=("$build/res.zip")
    "$AAPT2" "${aapt2_link_args[@]}" >/dev/null

    echo "[3/7] javac"
    local r_java
    r_java="$(find "$build/r-gen" -name 'R.java')"
    local src_java
    src_java="$(find "$src" -maxdepth 1 -name '*.java')"
    "$JAVAC" --release 17 -nowarn -d "$build/classes" \
        -classpath "$PLATFORM:$build/classes" \
        $r_java $src_java \
        2>&1 | grep -v "^Note:" || true

    echo "[4/7] d8"
    "$D8" --release --min-api "$min_sdk" --lib "$PLATFORM" \
        --output "$build/dex" $(find "$build/classes" -name '*.class')

    echo "[5/7] package dex"
    ( cd "$build" && cp dex/classes.dex . && zip -q -X base.apk classes.dex && rm classes.dex )

    echo "[6/7] zipalign"
    "$ZIPALIGN" -f -p 4 "$build/base.apk" "$build/aligned.apk"

    echo "[7/7] sign"
    local ks="$HERE/debug.keystore"
    [ -f "$ks" ] || "$KEYTOOL" -genkeypair -keystore "$ks" -storepass android \
        -alias androiddebugkey -keypass android -keyalg RSA -keysize 2048 -validity 10000 \
        -dname "CN=SecAudit Fixture, O=SecAudit, C=US" >/dev/null 2>&1
    "$APKSIGNER" sign --ks "$ks" --ks-pass pass:android --key-pass pass:android \
        --out "$out" "$build/aligned.apk"

    echo "built: $out ($(stat -c%s "$out") bytes)"
    "$APKSIGNER" verify --print-certs "$out" | head -3
}

TARGET="${1:-vuln}"

case "$TARGET" in
    vuln)
        build_one "vuln" "$HERE" "$HERE/build/vuln" "$ROOT/apks/sec-fixture-vuln.apk" 24 30
        ;;
    clean)
        build_one "clean" "$HERE/clean" "$HERE/build/clean" "$ROOT/apks/sec-fixture-clean.apk" 24 35
        ;;
    all)
        build_one "vuln" "$HERE" "$HERE/build/vuln" "$ROOT/apks/sec-fixture-vuln.apk" 24 30
        build_one "clean" "$HERE/clean" "$HERE/build/clean" "$ROOT/apks/sec-fixture-clean.apk" 24 35
        ;;
    *)
        echo "Unknown target: $TARGET (supported: vuln, clean, all)" >&2
        exit 1
        ;;
esac
