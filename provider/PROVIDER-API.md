# KATORDINALS Provider API

Full architecture + walkthrough:
`docs/WALLET-DAPP-CONNECTION-2026-12-14.md`.

Extension injects `inpage.js` on exactly two origins:
`https://8ie8ieengine.xyz` and `https://rtbnxh.github.io`.
`window.cat` === `window.katordinals` (same frozen request-only proxy).
Exposure grants nothing: before consent `getAccounts()` is `[]` and
signing rejects `UNAUTHORIZED`. Background derives origin from the
browser sender and revalidates session+origin+chain on every request.

- `requestAccounts(chains?)` -> `[activeAddress]`; triggers handshake +
  CONNECT approval in the extension popup if the origin is not trusted.
  Chains: `kat:regtest`, `kat:testnet` only.
- `getAccounts()` -> `[activeAddress]` if connected, else `[]` (silent
  auto-reconnect probe; bridge session resume, background revalidates).
- `disconnect()` -> revokes this origin's session; fires
  `accountsChanged []`.
- `getNetwork()` -> `'testnet'` (default) | `'regtest'`; mainnet (incl. legacy `mainnet-address-only`) is rejected.
- `getBalance()` -> `{confirmed:null, unconfirmed:null, total:null,
  unknown:true}` — UNKNOWN, never invented (no gateway connected).
- `signPsbt({ packet })` -> ONLY signing method. Packet:
  `{version:1, chainId:'kat-regtest'|'kat-testnet',
    inputs:[{txid,vout,amountSat,inscribed?,locked?}],
    outputs:[{address,amountSat}], feeSat, nonce, expiresAt}` with
  inputs = outputs + fee. Barrier-validated; SIGN_TX approval shows
  send/inputs/fee from packet bytes + inscribed-UTXO warning.
- `signMessage()` -> rejects `KAT_SIGN_MESSAGE_LOCKED` (blind-signing
  paths deleted 2026-12-14; returns only after external audit).
- `sendKat()` / `sendBitcoin()` -> reject `KAT_SEND_UNAVAILABLE`
  (no gateway/broadcast yet; never faked).
- `on/removeListener`: `accountsChanged`, `networkChanged`.
- `request(method, params)`: `kat_getAccounts | kat_signPsbt |
  kat_lockStatus | kat_getNetwork | kat_getBalance | kat_disconnect`.

Confirmation fields from the page are rejected. Pre-audit,
testnet/regtest only, no real funds; signature bytes are SIMULATED
until external audit; nothing is broadcast.
