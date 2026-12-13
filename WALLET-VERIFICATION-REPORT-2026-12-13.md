# KATORDINALS WALLET — Verification Report 2026-12-13

Baseline: `e4ca3f8` (RTBNXH/KATORDINALS-WALLET). Frozen KAT-Five-Guardians
baseline `183fd3c` untouched — not imported, not modified.
Posture: fail-closed, zero key exposure in web contexts, no real keys/seeds
anywhere (ephemeral in-memory test signers only), mainnet/store release gated
pending external audit and DeWayn sign-off.

## Adversarial matrix — 8 scenarios × 2 surfaces: 16/16 PASS

| # | Scenario | Extension Vault | Web/Portal Wallet |
|---|---|---|---|
| 1 | Malformed IPC/postMessage | PASS — 600 fuzz cases rejected | PASS — unknown method, key-material, oversized, page-confirm rejected pre-bridge; 0 messages posted |
| 2 | Origin/domain spoofing | PASS — suffix, subdomain, http, credential-embedded, null rejected | PASS — cross-origin and forged-id responses ignored, request never settles |
| 3 | Clickjacking/frame spoofing | PASS — FRAME_EMBEDDED_REJECTED, ORIGIN_FRAME_MISMATCH | PASS — content bridge top-frame only; web-wallet CSP `frame-ancestors 'none'` |
| 4 | DOM/memory/storage exfiltration | PASS — only signature + canonical leave vault; keys in private fields | PASS — no localStorage/sessionStorage/indexedDB/cookie/innerHTML/eval on web surfaces (source scan) |
| 5 | Session hijack | PASS — lock wipes pending; hijacked confirm signs nothing | PASS — one-time validation token bound to exact displayed fields; recipient swap after ack rejected; token reuse rejected |
| 6 | Signature/payload replay | PASS — burned nonce NONCE_REPLAY; duplicate pending nonce rejected | PASS — response id consumed once; replayed response ignored |
| 7 | Concurrent races / origin switch / mid-prompt cancel | PASS — double-confirm signs exactly once; duplicate request id, UI cancel, origin-switch mismatch all fail closed | PASS — pending flood capped at 8 of 12, rest rejected |
| 8 | Fail-closed errors/timeouts | PASS — signer throw → SIGNER_FAILED_FAIL_CLOSED; confirm-time expiry rejected; no signature | PASS — provider timeout rejects WALLET_TIMEOUT |

100% fail-closed containment in harness: no attack case produced a signature
or leaked state.

## Gaps found and hardened this pass

- Payload type strictness (`extension/src/ipc.js`): chainId allowlist
  (kat-regtest/kat-testnet only — mainnet domain rejected), action allowlist,
  recipient/amount/nonce strict formats. Object/array coercion into canonical
  string (blind-signing ambiguity) eliminated.
- Confirm-time expiry re-check; signer exception wrapped fail-closed;
  lock/signer-swap during async signing discards signature; bad signer output
  rejected (`extension/src/vault.js`).
- Duplicate request id and duplicate pending nonce rejected; UI-only
  mid-prompt cancellation (`cancelFromExtensionUi`, background
  `KAT_CANCEL_FROM_UI` gated to extension UI sender).
- Background derives top-frame origin from `sender.tab.url` and passes it for
  frame-mismatch checks (`extension/background.js`).
- Content bridge: exact-origin check, method allowlist, 16 KB cap,
  lastError fail-closed response (`extension/content-bridge.js`).
- Provider: method/params/key-material/confirm-field/oversize validation,
  pending cap 8, timer cleanup, strict response shape
  (`provider/katordinals-provider.js`).
- Web session: one-time validation token bound to exact displayed fields,
  consumed at signing; swap/reuse/expired all fail closed
  (`web-wallet/src/session.js`).

## Node/broadcast simulation (gated, local deterministic regtest model)

`tools/node-broadcast-simulation.mjs` — model node only: no real node,
network, funds, or keys. Serialization is deterministic length-prefixed;
signature is ephemeral Ed25519 through the real vault request→confirm flow;
nullifier = sha256(chainId|nonce|canonical); UTXO spend-set enforced.

| Case | Result |
|---|---|
| Honest broadcast | ACCEPT (mempool=1, nullifiers=1) |
| Exact replay | REJECT NULLIFIER_REPLAY |
| Double-spend consumed UTXO | REJECT UTXO_SPENT_OR_UNKNOWN |
| Tampered amount after signing | REJECT BAD_SERIALIZATION |
| Forged signature | REJECT BAD_SIGNATURE |
| Wrong-chain (mainnet) domain | REJECT PAYLOAD_BAD_CHAIN at vault |

## Commands / artifacts

- `node tests/run.mjs` — 8/8 baseline tests passed
- `node tests/adversarial.mjs` — matrix 16/16 PASS
- `node tools/node-broadcast-simulation.mjs` — simulation PASS
- `npm test` runs all three. Secret scan clean (only the SECURITY.md
  seed-phrase warning text matches).

New/changed: `tests/adversarial.mjs`, `tools/node-broadcast-simulation.mjs`,
`extension/src/ipc.js`, `extension/src/vault.js`, `extension/background.js`,
`extension/content-bridge.js`, `provider/katordinals-provider.js`,
`web-wallet/src/session.js`, `package.json`, this report. Not pushed.

## Blockers / sign-off required

- Production keystore/KDF/passphrase unlock design — not built, audit-gated.
- Portal `index.html` provider integration — stub only, not wired into portal.
- Real node/regtest broadcast — simulation is a model; live integration needs
  gateway deployment authorization + host call.
- External security audit — gates mainnet and any store release.
- Known residual: same-origin page script can forge provider responses only
  for request ids it can observe; it still cannot confirm or sign — vault
  origin/frame/nonce/confirmation checks are the authority. Real-browser
  extension test (popup, service worker lifecycle) not yet run.
