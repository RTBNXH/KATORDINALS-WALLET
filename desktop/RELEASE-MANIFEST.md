# Desktop release manifest — v0.4.0 (2026-12-14)

Pre-audit, testnet/regtest only, NO REAL FUNDS. Unsigned builds.
Binaries are local in `dist/` for GitHub Release attachment
(push tool rejects binaries); checksums below are the record.

| File | Size | SHA-256 |
|---|---|---|
| katordinals-wallet-0.4.0-linux-x86_64 | 7,262,048 | 5bf420e6f7cd02554b05b57743f284e4e15bb195819725b7b7b8e73f39404418 |
| katordinals-wallet-0.4.0-windows-x86_64.exe | 12,717,056 | 4411266f692466beb898499eb1317fff9315bfd4fd33d1a6bf7d333fa5baef3a |

Tauri 2 shell wrapping shared wallet UI (`tools/build-shell-www.mjs`).
Windows exe cross-compiled (mingw), needs WebView2 runtime, unsigned —
SmartScreen will warn. Signing certificate is DeWayn's procurement step.
Vault-behind-Rust-boundary is the final design; v0 runs vault logic
in-webview behind the platform shim. Not run on real Windows/Linux
desktop yet — DeWayn's machine is the proof.
