# WalletConnect v2 Transport Integration — 2026-12-13

Simulated relay only. **No Reown projectId, no network, no real keys, no
mainnet.** WalletConnect is integrated strictly as a non-custodial encrypted
messenger for UTXO/Bitcoin-based assets; core ledger and BIP-174 parsing
logic are unaltered — this layer only carries envelopes to the existing
deterministic parser barrier and HAL.

## 1. Transport layer (`walletconnect/src/transport.js`)

- **Session scoping:** proposal → approval prompt (exact dApp, origin, chains,
  methods) → user approval → session with expiry. Chains scoped to
  `kat:regtest` / `kat:testnet`; method scoped to `kat_signPsbt`. Kill switch
  revokes all sessions + pending proposals immediately.
- **Encrypted channel model:** ephemeral ECDH P-256 → AES-256-GCM per
  session, AAD binds topic+origin+sequence, envelope replay rejected,
  tampered ciphertext fails closed and latches. Session keys live in private
  fields — never exported, never in session snapshots/storage. (Real WC v2
  uses X25519/ChaChaPoly through the relay; this models the same boundary
  locally until an operator-supplied projectId exists.)
- **Relay gate:** `SimulatedRelay` is in-memory and explicit. A non-simulated
  relay without a projectId returns `RELAY_NOT_CONFIGURED` rather than
  pretending to connect. ProjectId must come from environment/build config,
  never hardcoded public source.
- **Origin verification:** byte-exact allowlist `https://rtbnxh.github.io`,
  `https://8ie8ieengine.xyz` on every handshake (reuses
  `extension/src/origin.js`). Spoofed, subdomain, suffix, credentialed, http,
  and null origins block immediately and trip the latched fail-lock.
  Proposer URL origin must exactly match connection origin. Mid-session
  origin change terminates the session and latches.

## 2. Deterministic payload translation

- **BIP-174 interception:** JSON-RPC `kat_signPsbt` payloads are stripped of
  dApp wrappers (`params`, `params.request.params`, `params.params`,
  `params.request`). Exactly one PSBT candidate is required — ambiguous
  wrappers reject. dApp-supplied confirmation fields
  (`userApproved`/`confirmed`/`confirmationToken`) reject: the dApp can
  request, never confirm. Base64 must be canonical; hex strictly validated;
  size capped.
- Raw bytes feed the existing deterministic BIP-174 parser via
  `Hal.prepareRawPsbt` — magic/structure/script/semantic/fee/change/dust
  rules unchanged. Mainnet and incompatible chain IDs reject before parsing.
- **Human-readable rendering:** inputs, outputs, exact satoshis, change,
  fee — plain text, never raw hex scripts (asserted in tests).
- **Hash-bound UI display:** signing re-parses exact bytes against the
  UI-confirmed display inside the HAL; a single-bit shift post-render aborts,
  latches the fail-lock, and signals Nexus treasury stasis. RPC request IDs
  are single-use (burned before signing); envelope sequences are single-use.

## 3. Vault security & web boundary (`core/src/key-generation.js`)

- Key generation is modeled strictly inside the extension background context
  (`extension-background`); web-page context is refused outright.
- Seed generation requires offline mode + explicit user confirmation; material
  lives only in a private field (secure memory model).
- No export API exists: `exportSeed`/`exportPrivateKey` always return
  `KEY_EXPORT_FORBIDDEN`. Raw Bitcoin private keys never reach the web layer,
  DOM, IPC, or WalletConnect transport.
- Only exits: a public fingerprint id, and an AES-256-GCM encrypted vault
  blob (PBKDF2-HMAC-SHA256, existing `core/src/vault-storage.js`) for
  `chrome.storage.local` — after which in-memory material is wiped.
- Production BIP39/derivation remains audit-gated design, not implemented.

## Verification

New suite `tests/walletconnect-transport.mjs` — **8/8**, wired into `npm test`:

1. Honest flow: encrypted relay → wrapper strip → BIP-174 render → hash-bound
   sign (simulated Ledger adapter); no key material in session state.
2. Origin allowlist: 8 spoof shapes blocked + latched; both allowlisted
   origins accepted; provenance mismatch blocked.
3. Encrypted channel: ciphertext tamper fail-closed, envelope replay
   rejected, origin switch terminates + latches.
4. Payload interception: mainnet, ambiguous wrapper, dApp-confirm, bad
   JSON-RPC version, non-canonical base64 rejected.
5. Parser barrier via transport: dust PSBT latches + Nexus stasis, zero sign.
6. Bit-shift post-render aborts; RPC replay rejected; kill switch revokes.
7. Relay gate: unconfigured real relay refuses (`RELAY_NOT_CONFIGURED`).
8. Key generation: web-layer refusal, offline/confirmation gates, export
   forbidden, encrypted-blob-only exit, wipe verified.

Full `npm test` green across all suites (existing 8/8, adversarial matrix
16/16, core/HAL/WC 7/7, broadcast simulation PASS, portal-integration 4/4,
WebHID 6/6, handshake 6/6, PSBT barrier 9/9, PSBT+WebHID stress, transport
8/8). Secret scan clean.

## Blockers / sign-off

- Reown/WalletConnect projectId (operator account; build config + origin
  allowlist in dashboard) before any real relay connection.
- Real WC v2 SDK session/pairing flow + real-browser extension test.
- Production keystore/BIP39 derivation design review.
- External audit gates mainnet and store release.
