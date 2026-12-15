# Android release manifest — v0.4.0 (2026-12-14)

Pre-audit, testnet/regtest only, NO REAL FUNDS. Debug-signed APK,
not a Play Store release. Binary local in `dist/` for GitHub Release
attachment (push tool rejects binaries); checksum is the record.

| File | Size | SHA-256 |
|---|---|---|
| katordinals-wallet-0.4.0-debug.apk | 138,040 | fcf59708a1b6856eef29ba38c5962a5bd1e4d1365a1038801b221df13a6cd583 |

Package xyz.rtbnxh.katordinals.wallet, versionCode 400, minSdk 26
(Android 8+), targetSdk 35, no INTERNET permission, APK Signature
Scheme v2 verified. Native WebView shell (`native-shell/`) hand-built
with aapt2/d8/apksigner (`tools/build-android-apk.sh`) because the
Gradle daemon socket is blocked on the build VM; Capacitor project in
`android/` builds on a normal machine. Final design: Capacitor +
Keystore-wrapped storage + biometric gate. Not run on a real phone
yet — DeWayn's device is the proof.
