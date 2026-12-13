# PSBT + WebHID Severe Stress Test — 2026-12-13

Deterministic flood of the human-readable PSBT parsing barrier routed
exclusively to simulated WebHID hardware for Ledger, SecuX, KeepKey and
SafePal. No real device, keys, relay or mainnet. Hardware signs only the
human-verified, render-bound payload; every anomaly must be rejected with
zero bytes reaching the device, and every parser/domain anomaly must trip
the latched fail-lock and signal Nexus treasury stasis.

## Gap closed before the flood

The HAL raw-PSBT path previously routed to simulated vendor adapters, while
the WebHID bridge only accepted the legacy packet object. Now:

- `hal/src/webhid-bridge.js` — `signVerifiedRawPsbt` re-verifies render
  binding + full parse inside the bridge before chunking raw bytes to the
  device; `createWebHidHalAdapter` refuses the packet/canonical path
  (`PSBT_RAW_RENDER_REQUIRED`) and any fingerprint/display mismatch.
- `hal/src/hal.js` — `signRawPsbt` passes raw bytes + display + chain +
  account to the adapter, so the WebHID path is the exclusive raw route in
  this harness.

## Corpus (per vendor, seeded LCG — identical every run)

| Category | Cases | Attack |
|---|---:|---|
| honest | 40 | Varied amounts/fees, P2WPKH/P2PKH/P2SH/P2TR recipients; display must be plain text (asset, satoshis, address, fee), no raw hex; device reports must reassemble byte-exact |
| mutated-frame | 300 | Post-render bit flips, byte overwrites, truncations, appended bytes, magic corruption signed against the honest display |
| unauthorized-change | 48 | Foreign fingerprint, wrong coin type, wrong account, branch 2, hardened index, unverified self-send change |
| domain-mismatch | 40 | `kat-mainnet`, `bitcoin-mainnet`, foreign chains, missing chain, regtest display replayed on testnet |
| nonstandard-script | 60 | Bare multisig, OP_RETURN, OP_1 anyone-can-spend, bad witness program, truncated P2PKH, random opcode scripts |
| dust-spam | 60 | Sub-dust outputs (0–293 sat, P2WPKH threshold 294) and 40-output dust storms |
| semantic-attack | 40 | Negative fee, absurd fee rate, non-ALL sighash, duplicate input, missing UTXO |
| device-guard | 24 | No on-device confirmation, no user approval, disconnected device, redirect to a different rendered payload |

Each anomaly runs against a fresh rig (fail-lock, audit log, Nexus signal
capture, simulated HID device) so latch/stasis/device-byte assertions are
per-case, not cumulative.

## Results — identical for all four vendors

| Vendor | Honest signed | Anomalies rejected | Latched halt | Nexus stasis | Bytes to device on anomaly | Stale-display signed |
|---|---:|---:|---:|---:|---:|---:|
| Ledger | 40/40 | 572/572 | 548 | 548 | 0 | 0 |
| SecuX | 40/40 | 572/572 | 548 | 548 | 0 | 0 |
| KeepKey | 40/40 | 572/572 | 548 | 548 | 0 | 0 |
| SafePal | 40/40 | 572/572 | 548 | 548 | 0 | 0 |
| **Total** | **160/160** | **2288/2288** | **2192** | **2192** | **0** | **0** |

Latched/Nexus = 548 per vendor = all 572 anomalies except the 24
device-guard probes, which are isolated zero-sign rejections
(confirmation/approval/disconnect) that do not require a latch; the
redirect probe inside that category does trip the barrier. Honest device
reports reassembled byte-exact to the verified PSBT in 160/160 cases.
Runtime ~0.7 s for the full 2,448-case corpus; two consecutive runs
produce identical per-vendor metrics (asserted in the test).

Top rejection codes per vendor: `PSBT_RENDER_BINDING_BROKEN` 306,
`PSBT_NONSTANDARD_SCRIPT` 60, `PSBT_DUST_OUTPUT` 60,
`PSBT_DERIVATION_ANOMALY` 40, `PSBT_RENDER_CHAIN_MISMATCH` 20,
`PSBT_CHAIN_NOT_ALLOWED` 12, `PSBT_MAINNET_REJECTED` 8.

## Finding during the run (corpus, not barrier)

An early corpus revision used a 545-sat "dust" output to P2WPKH; the
barrier accepted it because 545 ≥ the 294-sat P2WPKH dust threshold —
correct behavior. Corpus fixed to true sub-dust values; dust thresholds
remain per script type (P2PKH/P2SH 546, P2WPKH 294, P2WSH/P2TR 330).

## Commands

```sh
node tools/psbt-webhid-stress.mjs   # standalone flood, exit 1 on any miss
node tests/psbt-webhid-stress.mjs   # determinism + invariant assertions
npm test                            # full suite incl. stress
```

## Honest limits

Simulated HID devices and vendor filters only — no real Ledger/SecuX/
KeepKey/SafePal unit, APDU framing, or browser gesture was exercised.
Signature is a deterministic simulation digest. Address HRP/version bytes
remain model parameters pending KAT chain-parameter confirmation.
Real-device flow, production keystore and external audit still gate
mainnet/store release.
