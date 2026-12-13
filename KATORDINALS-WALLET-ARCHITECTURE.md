# KATORDINALS WALLET — Architecture

Status: pre-audit scaffold, 2026-12-13. Local only; no GitHub repo created.
**Mainnet strictly gated pending external audit sign-off.** No real keys or seeds
exist anywhere in this codebase; tests use ephemeral in-memory signers only.

## 1. Extension Architecture (The Vault)
- Manifest V3. Background service worker (`extension/background.js`) is the ONLY
  context that may hold keys or sign. Keys live in private fields of the `Vault`
  class (`extension/src/vault.js`), never exported, never persisted in scaffold,
  never sent over IPC, never present in page DOM.
- Production unlock (passphrase → KDF → decrypt keystore in-memory only,
  auto-lock 5 min) is design-gated pending audit; not implemented in scaffold.
- Content bridge (`extension/content-bridge.js`) is an unprivileged relay:
  top-frame only, holds no keys, makes no trust decisions. Background derives
  sender origin from the browser, never from message body.
- Confirmation UI is extension popup only, `textContent`-only rendering,
  CSP `default-src 'none'`, no web-accessible resources, exact host allowlist
  (no `<all_urls>`).

## 2. Portal Provider (The Bridge)
- `provider/katordinals-provider.js` is the unprivileged injection stub for
  portal `index.html` integration (portal not modified yet). Portal may only
  request (`kat_getAccounts`, `kat_signMessage`, `kat_signTransaction`,
  `kat_lockStatus`); it never stores/processes keys and **cannot confirm** —
  page-supplied confirmation fields are rejected (`PAGE_CANNOT_CONFIRM`).
- Origin allowlist is byte-exact HTTPS (`https://rtbnxh.github.io`,
  `https://8ie8ieengine.xyz`); subdomain/suffix/http/credential/unicode spoofs
  rejected. See `provider/PROVIDER-API.md`.

## 3. Ephemeral Web Wallet (Optional, design)
- Session blinding: random session id, 5-minute TTL, wipe on expiry/lock.
- Randomized DOM element IDs per session and per element (scraping selectors break).
- Explicit user validation: summary/recipient/amount/origin each individually
  acknowledged; blind (hash-only) signing refused.
- No persistence: no localStorage/sessionStorage/IndexedDB/cookies anywhere.
- CSP `default-src 'none'; frame-ancestors 'none'; connect-src 'none'`.
- Keys never written to DOM/attributes/dataset/input values.

## 4. Adversarial Test Mandate
`tests/run.mjs` pre-packages: 500+ malformed IPC fuzz cases (fail closed,
deterministic errors), origin spoofing, clickjacking (embedded frame, frame
origin mismatch, page self-confirmation), signature replay (single-use nonce
burned before signing), blind-signing refusal, expiry, locked-vault refusal,
DOM exfiltration source invariants (no innerHTML/eval/persistence/key-export),
session hijack surface (blinded session, wipe, expiry, explicit validation).
All anomalous behavior fails closed: UNKNOWN/rejected, never optimistic.

## Security invariants (audit targets; violation = Critical)
1. Keys exist only in extension background memory; never DOM, IPC, disk plaintext, or logs.
2. Page can request, never confirm; confirmation only in extension UI.
3. Exact-origin allowlist; embedded frames cannot prompt.
4. Every signature is domain-separated, unblinded, nonce-single-use, expiry-bound.
5. Locked/expired/unknown state signs nothing.
6. Web wallet persists nothing and blinds session + DOM ids.

## Open / gated
- Production keystore/KDF design, hardware-wallet path, operator recovery.
- Portal integration of provider stub (separate change, DeWayn approval).
- GitHub repo creation (DeWayn's call), external audit, mainnet.
