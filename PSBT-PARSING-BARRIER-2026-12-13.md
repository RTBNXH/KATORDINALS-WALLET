# PSBT Parsing & Verification Barrier — 2026-12-13

Immutable barrier between raw transaction data and the hardware signing
interface. Raw PSBT bytes are parsed and semantically verified **before**
any HAL adapter sees them. Any anomaly: parser throws, HAL is blocked,
fail-lock latches, Nexus treasury stasis signal fires. Zero signing, zero
partial state. No real keys, no mainnet.

## Built

- `hal/src/psbt-parser.js` — deterministic BIP-174 v0 strict-subset parser.
- `hal/src/hash.js` — dependency-free SHA-256 + RIPEMD-160 (published
  vectors verified), so the barrier runs identically in extension/browser.
- `hal/src/psbt-builder.js` — deterministic serializer for regtest test
  vectors only (production PSBT creation stays with node/wallet core).
- `hal/src/hal.js` — `prepareRawPsbt` / `signRawPsbt`: barrier + render
  binding + Nexus sync-break callback integrated into the HAL.

## 1. Deterministic decoding (zero loose parsing)

Magic `psbt\xff`, canonical compact sizes only (non-canonical encodings
rejected), exact lengths everywhere, trailing bytes rejected, duplicate
and unknown map keys rejected (strict allowlists per global/input/output
map), PSBT version must be 0, unsigned tx must carry no scriptSig and no
segwit marker/witness, tx version 1–2, caps: 512 KB, 256 inputs/outputs.
Semantic analysis maps every input to its source UTXO (witness UTXO or
non-witness previous tx — the latter's txid is recomputed via double
SHA-256 and must match the outpoint; both present must agree) and every
output to its destination. Net fee computed in satoshis with sat/vB rate
(vsize model per input script type); negative fee and absurd fee rate
(>500 sat/vB default cap) rejected. Sighash, if present, must be
SIGHASH_ALL. Duplicate outpoints rejected.

## 2. Human-readable translation + render binding

Display lines are plain text only — asset, exact satoshis (+KAT), recipient
address, script type, fee sat/vB, input count/total. Raw hex scripts and
byte arrays are never rendered (asserted in tests). The display is bound
to `renderHash = SHA256("KAT-PSBT-RENDER-v1|<chainId>|<psbtHash>")`.
Signing re-parses the exact presented bytes and re-verifies the binding:
a single-bit shift after render, or replaying a display under another
chain, aborts and latches.

## 3. Domain separation + standard scripts

Chain ID is mandatory: `kat-regtest` / `kat-testnet` only; any mainnet
chain ID rejected as `PSBT_MAINNET_REJECTED`, incompatible networks as
`PSBT_CHAIN_NOT_ALLOWED` — cross-chain/cross-fork replay has no path.
Standard ScriptPubKeys only (P2PKH, P2SH, P2WPKH, P2WSH, P2TR outputs):
bare multisig, OP_RETURN and nonstandard opcodes rejected. Redeem/witness
scripts must hash-bind to their scriptPubKey and classify as single-sig or
bounded multisig (m≤n≤3, compressed keys) — unexpected multisig extraction
has no path. Dust outputs rejected per script type. P2TR inputs rejected
as unsupported (audit-gated) rather than half-handled. Change outputs must
carry a derivation under the active account path (`m/86'/3001'/0'`,
branch 1); foreign fingerprint, wrong account, or unverified self-send
change is a derivation anomaly.

## 4. Fail-closed + latch escalation

Every anomaly throws `PsbtParseError` with a deterministic code. The HAL
catches it, trips the latched fail-lock (`PSBT_BARRIER:<code>`), emits
`NEXUS_TREASURY_SYNC_BREAK` (stasis-locked), and audit-logs the rejection.
Recovery traffic never clears the latch — authenticated operator reset
only. The adapter is never invoked on a rejected payload.

## Verification (`npm test`, all suites green)

New `tests/psbt-barrier.mjs` — **9/9**:

- Hash vectors (SHA-256, RIPEMD-160 published values)
- Semantic analysis: UTXO mapping, destinations, fee sat/vB, change verified
- Domain separation: mainnet/incompatible rejected, cross-chain render
  replay and one-bit shift abort
- Structural: bad magic, truncation, trailing bytes, unknown keys,
  oversized, PSBT v2 rejected
- Semantic: missing/mismatched UTXO, negative fee, dust, duplicate input,
  non-ALL sighash, legacy non-witness path accepted when txid matches
- Scripts: bare multisig/OP_RETURN rejected; bounded 2-of-2 P2WSH and
  P2SH-nested-segwit accepted only hash-bound
- Change derivation anomalies rejected
- HAL barrier: honest sign OK; bit-shift abort + latch + Nexus signal;
  HAL blocked until operator reset; audit chain verifies
- **Fuzz: 1,000 deterministic mutations — 531 rejected, 468 accepted only
  with a different render hash, 0 crashes, 0 silent hash retention.**
  Accepted mutations land in semantically-free fields (recipient program,
  derivation index, sequence); the render binding is what makes
  post-render substitution abort.

Existing suites unchanged and green: 8/8, adversarial matrix 16/16,
core/HAL/WalletConnect 7/7, broadcast simulation PASS, portal-integration
4/4, WebHID 6/6, handshake 6/6. Secret scan clean.

## Honest limits / blockers

- Address HRP/version bytes (`katrt`/`katt`, testnet-style base58) are
  **model parameters** pending KAT chain-parameter confirmation.
- Witness-UTXO amount/script are creator-asserted (inherent to BIP-174);
  the non-witness path verifies against the previous tx. Hardware display
  remains the final check.
- PSBT v2 (BIP-370), taproot inputs, and partial signatures are rejected,
  not supported — deliberate fail-closed scope for pre-audit.
- Real-device PSBT flow, production PSBT creation, and external audit
  still gate mainnet/store. Not pushed.
