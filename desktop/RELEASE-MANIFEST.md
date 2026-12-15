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

## v0.4.2 desktop connect (2026-12-14)
- katordinals-wallet-0.4.2-windows-x86_64.exe · 12,863,488 B ·
  SHA-256 bd2714afc5da94430cd132f0a7f9db715351165d21dd58b074871c9ead49053c
- Portal Connect → Desktop wallet app opens katordinals://connect
  (exact origin 8ie8ieengine.xyz / rtbnxh.github.io, single-use nonce,
  5-min expiry). Approve in desktop app; only public address+network
  returns via 127.0.0.1:17331 loopback callback or copy-paste code.
  No seed/key/password crosses. Windows protocol registers HKCU on
  first run. Unsigned, WebView2, SmartScreen warns. Not run on real
  Windows yet — DeWayn's machine is proof.
- Balance display: 0.00000000 KAT testnet starting balance, gateway
  not connected note; no amount beyond zero claimed.

## v0.4.3 Windows DLL bundle fix (2026-12-15)
- Bug: bare v0.4.2 .exe failed "WebView2Loader.dll was not found" —
  exe imports WebView2Loader.dll, DLL was not shipped beside it.
- Fix: ship zip, never bare exe. katordinals-wallet-0.4.3-windows.zip
  (4,784,086 B, SHA-256
  88dbad10d85458653119003afa7fbc2d984a8b38d8ef724fdf5e04a25e432769)
  contains folder with exe + WebView2Loader.dll + README.txt.
  - exe 12,863,488 B SHA-256
    e6217394b2a3ff4ad6684ec28704b83fa7cb969063bae8e30e3999c85da3c694
  - WebView2Loader.dll (x64, from webview2-com-sys build output)
    160,880 B SHA-256
    86545b66cdb0603bc26b626fb9ad610cb6e71f28d468f5ea66df23b03dda96d5
- Verified: PE32+ x86-64 exe imports WebView2Loader.dll (objdump);
  DLL PE32+ x86-64 present in zip listing. Unsigned, SmartScreen
  warns, WebView2 Runtime still required. Not run on real Windows
  yet — DeWayn's machine is proof. Unzip whole folder, keep exe+dll
  together.

## v0.4.3 verified rebuild (2026-12-15)
- Release-pipeline verification caught build-machine home paths in
  the first v0.4.3 exe strings. Rebuilt path-remapped from neutral
  staging; zero /home/ strings, strict verify PASS (secrets, debug
  symbols/state, node-RPC isolation).
- katordinals-wallet-0.4.3-windows.zip 4,782,877 B SHA-256
  d4d2d0b788777dd13c3c9a2d3b8e6ebfdb9f54f12e18e5fd4203c8e3406b889e
- exe SHA-256 59492839ca705c0136c5e524f0c777726c9dfbdb0a041418bb3d07b6cbf0f1db
- Supersedes the 88dbad10... zip above. Unsigned, pre-audit.
