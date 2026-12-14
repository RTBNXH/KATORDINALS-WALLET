# Extension sideload + provider injection — 2026-12-14

Pre-audit, testnet/regtest only, NO real funds. Mainnet/store NO-GO
until external audit.

## Zero-build sideload
`npm run package` -> `dist/katordinals-wallet-extension/` (load-unpacked
folder) + `dist/katordinals-wallet-extension.zip`. User: unzip ->
chrome://extensions -> Developer mode -> Load unpacked -> select folder.
No build, no terminal. Package is self-contained (extension + core
keystore modules), verified by tests/extension-package.mjs: every
relative import resolves inside the package, manifest MV3.

## Onboarding (popup)
Create test wallet (passphrase 12+, confirm) -> 32-byte test recovery
code shown once -> encrypted at rest PBKDF2-HMAC-SHA256 600k ->
AES-256-GCM in chrome.storage.local. Restore from recovery code +
new passphrase. Unlock operator-confirmed in popup; material in
KeystoreUnlock private memory, zero-fill lock/timeout (5 min).
Signer is HMAC-labelled SIMULATED; public id `kat1test...`.

## Provider injection (window.cat)
Content bridge injects inpage.js at document_start on exactly
https://8ie8ieengine.xyz/* and https://rtbnxh.github.io/*.
`window.__katordinalsPresent` signals install; Connect Wallet calls
`window.__katordinalsConnect(chains)` -> origin allowlist + HMAC
challenge-response (isolated bridge) -> consent in extension popup ->
bridge polls single-delivery decision -> frozen provider exposed as
`window.cat` and `window.katordinals`. Session id never page-visible.
No external relay involved.

## Audit fixes closed
- Blind-sign paths removed: kat_signMessage/kat_signTransaction
  deleted from IPC, bridge, provider, vault, portal; kat_signPsbt
  structured packet through PSBT barrier is the only signing method.
- Node Buffer removed from all browser/MV3 code (core/hal/walletconnect/
  extension/provider) via core/src/bytes.js codecs; regression-scanned
  in the packaged output.
- Extension dead-end fixed: popup onboarding/unlock/consent/sign prompts
  wired to background state polling.

## Still BLOCKED
Real-browser sideload test on DeWayn's machine, real KAT signing
(audit-gated), Reown relay, physical WebHID, external audit.
