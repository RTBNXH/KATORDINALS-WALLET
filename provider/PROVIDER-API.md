# KATORDINALS Provider API

Extension injects `inpage.js` on exactly two origins:
`https://8ie8ieengine.xyz` and `https://rtbnxh.github.io`.
Presence: `window.__katordinalsPresent === true` (grants nothing).
Connect: `await window.__katordinalsConnect(['kat:regtest'])` — handshake
+ user consent in the extension popup; only then the frozen provider is
exposed as both `window.cat` and `window.katordinals` (same object),
and `katordinals#initialized` fires.

- `getAccounts()` -> `{ accounts: [publicId] }`
- `lockStatus()` -> `{ locked: boolean }`
- `signPsbt({ packet })` -> ONLY signing method. Packet:
  `{version:1, chainId:'kat-regtest'|'kat-testnet',
    inputs:[{txid,vout,amountSat}], outputs:[{address,amountSat}],
    feeSat, nonce, expiresAt}` with inputs = outputs + fee.
  Validated by the PSBT packet barrier; summary derived from the packet;
  resolves only after extension-popup confirmation.
- `request(method, params)` with method in
  `kat_getAccounts | kat_signPsbt | kat_lockStatus`.

Removed 2026-12-14 (audit blind-signing finding): `kat_signMessage`,
`kat_signTransaction` — rejected everywhere, zero fallback.
Origin is background-derived from the sender, never trusted from params.
Confirmation fields from the page are rejected. Pre-audit, testnet/regtest
only, no real funds; signatures are labelled SIMULATED until external audit.
