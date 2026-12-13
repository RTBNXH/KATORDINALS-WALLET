# KATORDINALS Provider API (portal integration stub)

Portal `index.html` (kat-five-guardians, post-freeze) now detects the
injected `window.katordinals` provider and wires Connect/signing
request-only; the extension content bridge performs injection.
Exposes frozen `window.katordinals`:

- `getAccounts()` → `{ accounts: [publicId] }` (locked vault rejects)
- `lockStatus()` → `{ locked: boolean }`
- `signMessage(params)` / `signTransaction(params)` → resolves only after
  extension-UI confirmation; rejects with deterministic error code otherwise.

Required `params` (unblinded; missing fields rejected):
`domain: "KATORDINALS-WALLET"`, `chainId`, `action`, `summary` (8–280 chars,
shown verbatim in prompt), `recipient`, `amount`, `nonce` (≥16 chars,
single-use), `expiresAt` (epoch ms). Origin is derived by the extension from
the sender, never trusted from params. Confirmation fields from the page are
rejected. Requests time out after 120s. The portal never sees keys.

## Authorization handshake (2026-12-13)

`window.katordinals` is exposed only after: exact-origin whitelist
match (background-derived sender origin), HMAC nonce challenge-response
by the isolated content bridge, and explicit user consent in the
extension permission modal (exact origin/chains/PSBT shown).
`window.__katordinalsConnect(chains)` starts the flow;
`window.__katordinalsState` is the frozen `UNAUTHORIZED` / `LOCKED` /
`AUTHORIZED` fallback state with no error traces. postMessage is not
encrypted; background revalidates origin+session per request. Bypass
probes emit `NEXUS_TREASURY_SYNC_BREAK` (treasury stasis, visual only).
Chains: `kat:regtest` / `kat:testnet` only; mainnet rejected.
