#!/bin/sh
# Hand-build debug APK (aapt2+javac+d8+apksigner) — Gradle daemon socket
# is blocked on this VM; Capacitor project in android/android builds on a
# normal machine. Debug-signed, pre-audit testnet/regtest, NO REAL FUNDS.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SDK="${ANDROID_HOME:-$HOME/android-sdk}"
BT="$SDK/build-tools/35.0.0"
export JAVA_HOME="${JAVA_HOME:-$HOME/jdk17}"
export PATH="$JAVA_HOME/bin:$PATH"
node "$ROOT/tools/build-shell-www.mjs"
WORK="$ROOT/android/native-shell/build"
rm -rf "$WORK"; mkdir -p "$WORK/classes" "$WORK/assets"
cp -r "$ROOT/android/www" "$WORK/assets/www"
"$BT/aapt2" compile --dir "$ROOT/android/native-shell/res" -o "$WORK/res.zip"
"$BT/aapt2" link -o "$WORK/unsigned.apk" -I "$SDK/platforms/android-35/android.jar" \
  --manifest "$ROOT/android/native-shell/AndroidManifest.xml" \
  -A "$WORK/assets" "$WORK/res.zip" --min-sdk-version 26 --target-sdk-version 35
javac -source 17 -target 17 -cp "$SDK/platforms/android-35/android.jar" \
  -d "$WORK/classes" "$ROOT/android/native-shell/src/xyz/rtbnxh/katordinals/wallet/MainActivity.java"
"$BT/d8" --lib "$SDK/platforms/android-35/android.jar" --min-api 26 \
  --output "$WORK" "$WORK/classes/xyz/rtbnxh/katordinals/wallet/MainActivity.class"
cd "$WORK" && zip -q unsigned.apk classes.dex
"$BT/zipalign" -f 4 unsigned.apk aligned.apk
KS="$ROOT/android/native-shell/debug.keystore"
[ -f "$KS" ] || keytool -genkeypair -keystore "$KS" -storepass android -keypass android \
  -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 \
  -dname "CN=KATORDINALS Debug,O=RTBNXH,C=US" >/dev/null 2>&1
mkdir -p "$ROOT/android/dist"
"$BT/apksigner" sign --ks "$KS" --ks-pass pass:android --key-pass pass:android \
  --out "$ROOT/android/dist/katordinals-wallet-0.4.0-debug.apk" aligned.apk
"$BT/apksigner" verify --verbose "$ROOT/android/dist/katordinals-wallet-0.4.0-debug.apk" | head -3
ls -la "$ROOT/android/dist/"
