# KATORDINALS Provider API (portal integration stub)

Inject `katordinals-provider.js` into portal `index.html` (not yet integrated).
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
