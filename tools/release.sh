#!/bin/sh
# KATORDINALS WALLET local release pipeline.
# Builds the exact three release artifacts, verifies them strict
# (secrets / debug symbols / node-RPC isolation), writes checksums.
# Unsigned, pre-audit, testnet/regtest only — NO REAL FUNDS.
#
#   tools/release.sh              full build + verify -> release/
#   tools/release.sh --verify-only  verify current artifacts only
#   tools/release.sh --skip-tests   build without npm test
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:$PATH"
# Never leak build-machine paths into binaries.
export RUSTFLAGS="--remap-path-prefix=$HOME=/build --remap-path-prefix=$ROOT=/src ${RUSTFLAGS:-}"

VERIFY_ONLY=0; SKIP_TESTS=0
for a in "$@"; do
  case "$a" in
    --verify-only) VERIFY_ONLY=1 ;;
    --skip-tests) SKIP_TESTS=1 ;;
    *) echo "unknown flag: $a" >&2; exit 2 ;;
  esac
done

echo "== pre-commit verification (source) =="
node tools/release-verify.mjs --source --precommit

if [ "$VERIFY_ONLY" = 1 ]; then
  echo "== verify current artifacts =="
  node tools/release-verify.mjs --default-artifacts
  exit 0
fi

if [ "$SKIP_TESTS" = 0 ]; then
  echo "== test suite =="
  npm test
fi

DESKTOP_VERSION="$(node -p "require('./desktop/package.json').version")"
EXT_VERSION="$(node -p "require('./extension/manifest.json').version")"
mkdir -p release
rm -f release/*.zip release/*.apk release/SHA256SUMS.txt release/release-manifest.json

echo "== browser extension v$EXT_VERSION =="
node tools/package-extension.mjs
cp dist/katordinals-wallet-extension.zip \
   "release/katordinals-wallet-extension-v$EXT_VERSION.zip"

echo "== Android APK =="
tools/build-android-apk.sh
cp android/dist/katordinals-wallet-*-debug.apk release/

echo "== desktop Windows zip v$DESKTOP_VERSION (exe + WebView2Loader.dll, never bare exe) =="
node tools/build-shell-www.mjs
# Build from a neutral staging path: Tauri embeds CARGO_MANIFEST_DIR in
# the exe, and the verifier rejects build-machine home paths.
STAGE_SRC="$(mktemp -d /tmp/kat-build.XXXXXX)"
trap 'rm -rf "$STAGE_SRC"' EXIT
tar --exclude=./desktop/src-tauri/target --exclude=./desktop/node_modules \
    --exclude=./android/node_modules --exclude=./android/android \
    --exclude=./dist --exclude=./desktop/dist --exclude=./android/dist \
    --exclude=./release -cf - . | (cd "$STAGE_SRC" && tar -xf -)
(cd "$STAGE_SRC/desktop/src-tauri" && cargo build --release --target x86_64-pc-windows-gnu)
EXE="$STAGE_SRC/desktop/src-tauri/target/x86_64-pc-windows-gnu/release/katordinals-wallet.exe"
DLL="$(find "$STAGE_SRC/desktop/src-tauri/target/x86_64-pc-windows-gnu/release" -maxdepth 2 -name WebView2Loader.dll | head -1)"
[ -f "$EXE" ] || { echo "exe not built: $EXE" >&2; exit 1; }
[ -n "$DLL" ] || { echo "WebView2Loader.dll not found in build output" >&2; exit 1; }
STAGE="release/katordinals-wallet-$DESKTOP_VERSION-windows"
mkdir -p "$STAGE"
cp "$EXE" "$STAGE/katordinals-wallet-$DESKTOP_VERSION-windows-x86_64.exe"
cp "$DLL" "$STAGE/WebView2Loader.dll"
cat > "$STAGE/README.txt" <<'EOF'
KATORDINALS WALLET desktop — pre-audit, testnet/regtest only, NO REAL FUNDS.
Unsigned build: Windows SmartScreen will warn (More info -> Run anyway).
Keep the .exe and WebView2Loader.dll together in this folder.
Requires Microsoft WebView2 Runtime. Verify SHA256SUMS.txt from the release.
Never share your recovery words — nobody from RTBNXH will ever ask for them.
EOF
(cd release && zip -qr "katordinals-wallet-$DESKTOP_VERSION-windows.zip" \
  "katordinals-wallet-$DESKTOP_VERSION-windows")
rm -rf "$STAGE"

echo "== strict artifact verification + checksums =="
node tools/release-verify.mjs --artifacts release --write-manifest release
ls -la release/
echo "Release tree ready in release/ — attach these exact files to the GitHub Release."
