# KAT Full Audit — 2026-12-14

Scope: chain source (`~/workspace/rtbnxh-chain/build/core`, Core v29.0 fork),
Guardians/portal (`kat-five-guardians`), KATORDINALS WALLET
(`katordinals-wallet`), explorer/markets/pool/faucet constants, docs/memory
claims vs source. Hypotheses verified against source; tests rerun where
feasible. **No push. No mainnet claim.**

## Verdict

**GO pre-audit freeze / local+regtest simulation. NO-GO mainnet, live
network, store, real funds.** The portal/wallet scaffold is fail-closed and
its headline numbers reproduce. The chain binary on disk is the superseded
AuxPoW design, premine beneficiary is unlocked, and reproducibility is not
yet auditor-grade. Outside audit still gates everything live.

## Tests rerun 2026-12-14 (exact)

| Suite | Result |
|---|---|
| Guardians `node tests/run.mjs` | 128/128 passed |
| Portal `website/check-site.mjs` | 147/147 ok |
| UI navigation regression | 165 interaction checks |
| RC super stress | 2,008/2,008 rejected/contained, 0 accepted, 0 crashes |
| Sovereign cross-layer | 182/182 contained |
| Faucet stress | PASS — Sybil 500 → 9 dispensed/491 window-cap; replay/mainnet 0 |
| Wallet `npm test` (15 suites) | exit 0 — incl. PSBT fuzz 1,000 (0 silent-hash), PSBT+WebHID anomalies 2,288/2,288 rejected 0 device bytes, keystore 9/9, handshake 6/6, WC transport 8/8, siege 7/7 |
| Chain C++ suites | NOT rerun (17 GB tree); Dec 1 claims (consensus 13/13, AuxPoW 8/8) unverified today |

Portal `website/index.html` = `docs/index.html` = lite copy: 275,453 B,
md5 `b35dfbe6872a65efc35a38d59aec140a`.

## Chain: claims vs source

- **Subsidy/halving confirmed:** 12.375 KAT/block
  (`validation.cpp:1952`), halving every 840,000 all 5 networks, no tail
  (0 from era 31). DigiShield implemented (`pow.cpp:14-96`, 150 s spacing,
  clamp −24.7%/+50% per block; docs round to −25%).
- **Genesis confirmed independently:** line at `chainparams.cpp:89`, hash
  `0000000009997312…f4d878` recomputed SHA256d exactly; regtest variant
  `52244eff…a08ccce4` also reproduces. Genesis pays 12.5 KAT unspendable
  to a discarded key.
- **Supply accounting corrected:** idealised 12.375×840,000×2+210,000 =
  21,000,000, but integer-shift truncation + unspendable genesis means
  **true spendable max = 20,999,987.541 KAT** (12.459 under cap), not
  "21M exactly / 0.084 under" as docs state. `MAX_MONEY=21M`
  (`amount.h:31`) is a per-output sanity cap, not a supply counter.
- **CRITICAL — RandomX lock not implemented:** `grep -ri randomx` = 0 hits
  across core, docs, explorer/markets/pool/faucet/wallet. Source is
  SHA256d AuxPoW merged-mining from day one (`auxpow.cpp`, chain ID
  0x4B41 strict, start height 0, legacy blocks rejected ≥1) — exactly what
  DeWayn's 2026-12-13 RandomX standalone lock superseded. Switching is a
  consensus rewrite, not a flag flip. Do not deploy this binary as "the
  KAT node" publicly.
- **CRITICAL — premine beneficiary unlocked:** +210,000 KAT at height 1
  only (`validation.cpp:1965-1967`), no beneficiary address/script in
  core; whoever mines block 1 captures it, spendable after 100-block
  maturity, no slow-drip in consensus. Option A (consensus-locked payout)
  decided 2026-12-01, still unbuilt; needs DeWayn's confirmed `kat1…`
  address + D13. **Never mine mainnet block 1 before this lands.**
- **HIGH — reproducibility:** upstream pinned (Core v29.0 `f490f556…`, ord
  0.29.1 + Cargo.lock), but KAT diff is a dirty tree on upstream HEAD,
  `CORE-DIFF.patch` stale vs AuxPoW, Core deps manual apt (unpinned), no
  signed tag/release hash. Outside auditor cannot yet rebuild-and-compare.
- **HIGH/MEDIUM — liveness:** mainnet has no seeds (`vSeeds.clear()`,
  empty seed arrays — manual addnode only) and no min-difficulty escape
  (`fPowAllowMinDifficultyBlocks=false`); hashrate collapse stalls until a
  block is found at old difficulty. Block 1 is harder than genesis.
- **MEDIUM — signet dead by default:** default challenge pays discarded
  genesis key, "no signer exists, cannot advance past genesis"
  (`chainparams.cpp:401-410`); custom signet also requires AuxPoW.
  Test/testnet4/signet share genesis + `tkat` HRP (cross-network address
  ambiguity). Repair or remove before any public testnet.
- SLIP-0044 coin type 3001 confirmed in `kat-wallet/src/core.js` only;
  registration PR merge status unverified locally.
- `RTBNXH-Chain-triage` is a different chain (Arbitrum Orbit EVM); do not
  conflate its 21M token with KAT Core supply.

## Guardians / portal

Verified: reflex visual-only (`consensusTouched:false`), Nexus stasis
latches all five ministries, inventory 7 chains incl. Robinhood
EXPLORATION ONLY `deployed:false`, read-only worker-isolated UNKNOWN
balances, faucet caps exact in `src/faucet.js` (drip 10,000+500 fee,
supply 1,000,000, window 100,000/hr, cooldowns), 0 injection sinks / EVM
methods / secrets in portal+src, only signing string `kat_signPsbt`,
eligibility nulls + Princess reserved untouched.

Defects:
- **MEDIUM:** bridge `reset()` methods take no authorization argument
  despite "operator-only" comments; operator reset is modelled
  (`operatorAuthorized===true`), not bound to a production key. Bind
  before live wiring.
- **MEDIUM:** legacy `portal/index.html` (11,469 B, CDN Babylon,
  broad connect-src) still referenced by DEPLOYMENT-GUIDE — retire/quarantine.
- **LOW/MEDIUM:** inline portal faucet doesn't mirror src caps (global
  cooldown, hardcoded cap, reload resets state) — simulation only, but
  doc parity claim overstates.
- **LOW:** gateway host check misses 169.254.*/0.*/*.local/credentials
  (operator-configured only); CSP `unsafe-inline` + `connect-src https:`
  broad single-file tradeoff.
- **LOW:** stale mid-document numbers (READINESS 127/127, RC-SIGNOFF
  124/124 superseded same-day); README final state is exact. Local tree
  is not a git checkout — commit/tag claims unverifiable from disk.

## Wallet

Verified: BIP-174 barrier (strict subset, render-hash bound, HAL re-parse,
single-use), keystore PBKDF2 pinned 600,000 + AES-256-GCM + zero-fill,
EVM excised (0 grep hits in src), origin byte-exact allowlist, recursive
IPC forbidden-key scan, WebHID gesture/vendor guards, WC
`RELAY_NOT_CONFIGURED` without projectId, no seed/key export path,
secrets scan clean. `kat-wallet` is a distinct older BIP39 web wallet —
needs its own audit if in scope.

Defects:
- **MEDIUM:** extension is a dead-end scaffold — background never unlocks
  vault/handshake, provider never injected, popup discards result. Safe
  (can never sign) but "extension built" overstates; modules, not a
  working extension.
- **MEDIUM:** Node `Buffer` used in vault/HAL/transport — absent in MV3
  service worker/page; fails closed, but cannot run where meant to live.
  Node tests mask this.
- **MEDIUM:** extension `kat_signMessage/kat_signTransaction` bypass PSBT
  barrier (page-supplied summary signing) — harmless while locked,
  blind-signing if wired as-is. "kat_signPsbt only" true for WC, false
  for extension. Delete or gate before wiring.
- **MEDIUM-LOW:** any string projectId (even empty) flips relay
  "configured" while staying simulated in-memory.
- **LOW:** PSBT render omits locktime/sequence/input addresses; Taproot
  inputs unsupported; unbounded used-hash/nonce sets; test hooks in prod
  code; stale FINAL-AUDIT/README suite counts.

## BLOCKED gates (confirmed, fail-closed, nothing faked)

RandomX consensus implementation; premine beneficiary lock (kat1 + D13);
live daemon binary/boot; gateway hosting + provenance deployment; Reown
projectId/mobile pairing; physical WebHID devices; keystore popup/signer/
BIP39 wiring; real-browser extension test; DeWayn phone playthrough;
final 3D lions; eligibility/Princess/65-vs-365 KB decisions; seed nodes/
DNS seed; signed reproducible release; **external audit sign-off**.

## Priority order

1. Decide RandomX implementation path vs AuxPoW binary retirement —
   nothing public until resolved.
2. Premine beneficiary lock before any mainnet block 1.
3. Reproducible signed release (clean diff, pinned toolchain, hashes).
4. Seeds + difficulty liveness for launch hashrate.
5. Signet repair-or-remove; supply wording correction (20,999,987.541).
6. Wallet: Buffer removal, extension signing-path deletion/gating,
   popup wiring — then real-browser test.
7. Guardians: operator-key-bound reset, legacy portal retirement,
   faucet parity.
8. External audit. Mainnet stays NO-GO until then + DeWayn go-ahead.
