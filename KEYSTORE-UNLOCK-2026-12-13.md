# Keystore Unlock + Legacy EVM Prune — 2026-12-13

Scope: wallet half only (`~/workspace/katordinals-wallet`). No push.
No real keys/seeds/passphrases anywhere — ephemeral test material only.
Guardians repo not edited (sibling-owned; dependency below).

## 1. Production keystore unlock (`core/src/keystore-unlock.js`, new)

- **Explicit operator unlock only:** `unlock({ passphrase, operatorConfirmed })`
  requires `operatorConfirmed === true` (boolean; truthy strings/numbers/
  objects reject). No confirmation, short passphrase, missing/tampered blob,
  or wrong passphrase all return the same frozen `KEYSTORE_UNAUTHORIZED_STATE`
  — no error strings, no stack traces, nothing distinguishing the failure.
  Any failed attempt also locks/zeroizes any prior session (fail closed).
- **Pinned KDF:** PBKDF2-HMAC-SHA256 at **exactly 600,000 iterations**
  (`PRODUCTION_PBKDF2_ITERATIONS`, cross-checked against
  `DEFAULT_PBKDF2_ITERATIONS` at module load). The stored blob's schema /
  kdf / cipher / iteration count are validated **before** any derivation:
  downgrade (599,999 / 100,000 / 1,000, including a genuinely valid 100k
  blob) and upgrade (600,001 / 2,000,000) tamper are rejected fail-closed.
  Note `core/src/vault-storage.js` decrypt still accepts 100k–2M for the
  storage layer; the production pin lives in the unlock layer above it.
- **Storage boundary:** blob is loaded only through a
  `chrome.storage.local` adapter (`areaName` enforced in constructor);
  callers cannot inject a blob. Decrypt is AES-256-GCM via existing
  `decryptVaultMaterial` (schema-bound AAD).
- **Material handling:** decrypted master material lives only in a private
  field (`#material`). Raw material is never exported — the sole use path is
  `withUnlockedMaterial(fn)`, which passes `fn` a **copy** and zeroizes that
  copy in a finally path (return, throw, or retained reference; returning
  the copy itself yields zeros). Locked use returns frozen
  `KEYSTORE_LOCKED_STATE` without invoking `fn`. Callback exception ends
  the session (lock + `UNAUTHORIZED`); lock/timeout landing mid-callback
  discards the result (`LOCKED`). Generation counter also discards an
  unlock that completes after a lock landed during KDF.
- **Lock / auto-lock:** `lock()` zero-fills the master buffer, clears the
  timer, returns frozen `KEYSTORE_LOCKED_STATE`. Session timeout defaults
  to 5 min (max 30 min), with injectable `now` / `setTimer` / `clearTimer`;
  both timer fire and clock expiry on next touch auto-lock + zero-fill.
  Optional `onLock` notice (e.g. to lock the handshake alongside).
- **Observable zeroization without exposure:** `materialStateForTest()`
  reports `{ unlocked, bufferLength, bufferAllZero, expiresAt }` computed
  inside the class — no bytes, no buffer reference leave the object. The
  zeroed buffer is retained after lock so the probe is meaningful.
- **Honest limits:** passphrase is a JS string (immutable, cannot be
  zeroized — caller must drop the reference; it is never stored here).
  `withUnlockedMaterial` callbacks are trusted extension-context code: a
  callback that deliberately copies bytes out cannot be stopped by this
  layer, which is why it must never be reachable from page/IPC. This module
  is **not yet wired** to popup passphrase UI or a signer in
  `extension/background.js` (comment updated to say so); that wiring plus
  the external audit gate any real-key use. Mainnet remains gated.

## 2. Legacy EVM prune (`walletconnect/src/session.js`)

- `WC_CHAINS = ['kat:regtest', 'kat:testnet']` (Sepolia removed; no mainnet).
- `WC_METHODS = ['kat_signPsbt']` only.
- `translateRequest` EVM translation branches deleted; any non-`kat_signPsbt`
  method rejects `WC_METHOD_NOT_ALLOWED` before params are inspected —
  zero fallback, readable message or not.
- Grep-verified: no `personal_sign` / `eth_sendTransaction` / `eip155`
  anywhere in `core/src`, `hal/src`, `walletconnect/src`, `extension`,
  `provider`, `web-wallet/src`, `tools` (tests name them only as rejected
  vectors; historical reports still mention them as history).

## 3. Tests

- New `tests/keystore-unlock.mjs` (**9/9**), wired into `npm test` before
  `final-audit`: pinned 600k + frozen states + adapter boundary; happy
  unlock + copy zeroized + copy-return yields zeros; no-operator-confirm
  (incl. truthy impostors) + locked use; wrong passphrase / tamper / empty
  storage; iteration downgrade+upgrade (field tamper and genuine 100k
  blob) + schema/kdf/cipher tamper; lock zero-fill; timeout auto-lock via
  injectable timer and via clock expiry; callback exception and
  lock-during-use; EVM rejection + src-wide EVM-string scan.
- `tests/core-hal-walletconnect.mjs` updated (**7/7**): WC flow now
  `kat_signPsbt` packet end-to-end; Sepolia/EVM-method proposals and EVM
  translation assert `WC_CHAIN_NOT_ALLOWED` / `WC_METHOD_NOT_ALLOWED`.
- `tests/final-audit.mjs` updated (**3/3**): forged-pending vector isolated
  to `kat_signPsbt`; explicit EVM chain/method/translation rejection,
  zero sign.
- `tests/portal-integration.mjs` updated to the new expectation: portal
  prompt must read `Permissions (methods): kat_signPsbt` with no
  `personal_sign` / `eth_sendTransaction`; WC model asserts KAT-only
  chains/methods and EVM proposal rejection.

## 4. Dependency — guardians sibling (portal prompt) — RESOLVED

The wallet test was updated to assert the new expectation
(`Permissions (methods): kat_signPsbt`, no EVM methods in the prompt)
while `kat-five-guardians/website/index.html` still contained
`methods:["kat_signPsbt","personal_sign"]`, and it failed that assertion
until the sibling regenerated the portal. The sibling change then landed
(no `personal_sign` left in the portal index), after which the full
`npm test` was re-run end-to-end: **green, exit 0**, portal-integration
included. Guardians repo was not edited from this half.

## 5. Still gated

- Popup passphrase UI + signer wiring for keystore unlock (background).
- External audit before any real keys / mainnet (standing rule).
