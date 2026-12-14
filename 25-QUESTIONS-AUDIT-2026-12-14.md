# KAT 25 Critical Questions Audit — 2026-12-14

Evidence-based answers across chain source (`rtbnxh-chain/build/core`,
Core v29.0 fork), Guardians/portal, KATORDINALS WALLET, node-starter.
Grades: **PASS** proven in source/tests · **PARTIAL** built/modelled but
unproven live or incomplete · **FAIL** not built / contradicted ·
**BLOCKED** cannot verify without a missing dependency.
Standing verdict unchanged: **GO pre-audit freeze / regtest. NO-GO
mainnet, live network, real funds.** Chain binary on disk is AuxPoW-era;
RandomX standalone lock (2026-12-13) is not implemented. **.cat domains
are not built** — no registration, covenant, burn, or treasury routing
exists in source (grep clean across guardians `src/`, wallet core/extension).

Tally: PASS 2 · PARTIAL 19 · FAIL 4 · BLOCKED 0 as a headline grade
(several PARTIALs contain BLOCKED live-proof gates, named inline).
No question is mainnet-proven.

## 1. Consensus & State Divergence

**Q1 Block & UTXO validation — PARTIAL.** Core v29 fork validates headers,
scripts, UTXO transitions itself; `defaultAssumeValid = uint256{}`
(none) on main/test/regtest (`kernel/chainparams.cpp:146,247,558`), so
no checkpoint trust shortcut. But chain C++ suites were not rerun
2026-12-14 (17 GB tree; Dec 1 claims unverified today) and no live node
runs here — KAT-FULL-AUDIT-2026-12-14.md.

**Q2 Reorg handling — PARTIAL.** Core reorg/mempool resurrection inherited;
local sims: bridge replay/reorg 110/110, chaos 240 episodes converged,
sovereign 182/182. Covenants/domain state do not exist to track (Q13/14);
deep-reorg behaviour on a live KAT network unproven (no seeds, Q18).

**Q3 Rule upgrades — PARTIAL.** Buried deployments at height 1
(BIP34/65/66/CSV/Segwit), Taproot ALWAYS_ACTIVE, BIP9 window present but
inert — TESTDUMMY NEVER_ACTIVE, "no active BIP9 deployments"
(`chainparams.cpp:122-136`). No upgrade activation policy, signalling
plan, or governance process defined; a future rule change today would be
a flag day with split risk. Eligibility/Princess/D13 decisions open.

**Q4 Deterministic replay — PARTIAL.** Genesis hashes recomputed exact
(main `0000000009997312…`, regtest `52244eff…`); regtest proof reached
height 121 deterministically. No verified snapshot/assumeUTXO data
(`m_assumeutxo_data` empty), no state-root or domain/asset index to
compare — KATORDINALS indexer is a portal model, UNKNOWN without gateway.

**Q5 Regtest/testnet isolation — PARTIAL.** Distinct magic
(KAT!/KATt/KAT4/KATr), P2P ports 29333/19333/49333/19444, HRPs kat/tkat,
separate datadirs, starter refuses mainnet/testnet/signet flags. Gaps:
test/testnet4/signet share genesis + `tkat` HRP (address ambiguity),
signet dead by default (no signer, cannot pass genesis). Repair-or-remove
owed before public testnet.

## 2. Key Management & Node Wallet Security

**Q6 Key generation & entropy — PARTIAL.** On-device
`crypto.getRandomValues` 32-byte seed (`core/src/key-generation.js:23`),
salt/IV likewise (`vault-storage.js:33-34`); no key export path, secrets
scan clean, IPC recursive forbidden-key scan. But this is a test recovery
code, not production BIP39; signer is simulated HMAC, id `kat1test…`.

**Q7 Node wallet vs sovereign vault — PARTIAL.** Extension vault isolated
in background, provider request-only, portal web wallet ephemeral
UNAUTHORIZED with signing refused. Treasury dual-tier is design-only, no
wallet code, no hot-fund/fee/payout boundary implemented; node built-in
wallet separation untested (no live daemon).

**Q8 Encryption at rest — PARTIAL.** PBKDF2-HMAC-SHA256 pinned 600,000
(downgrade/upgrade tamper rejected pre-KDF), AES-256-GCM
chrome.storage.local, wrong passphrase collapses to frozen UNAUTHORIZED,
keystore tests 9/9. Popup create/restore/unlock wired 2026-12-14;
real-browser proof and production keystore audit still BLOCKED.

**Q9 Backup & recovery — PARTIAL.** Recovery code shown once, restore
path in popup, sandbox 14/14 create→connect→sign→lock. No node-wallet
backup/restore drill, no disk-failure/OS-reinstall test, no BIP39
mnemonic standard yet.

**Q10 Lock & session hygiene — PARTIAL.** 5-minute auto-lock, zero-fill on
lock/timeout, copy zeroized in `finally`, generation counter discards
late unlock. JavaScript cannot guarantee against memory/swap dumping by a
local attacker; no OS keychain/hardware-backed storage yet.

## 3. Signing, Covenants & .cat Domain / Fee Logic

**Q11 Non-blind signing — PARTIAL.** `kat_signPsbt` only; blind-sign
methods deleted 2026-12-14 (PROVIDER-API.md:22-23); BIP-174 barrier
render-hash bound, summary derived from packet, fake-change and
pending-overwrite HIGHs fixed in sovereign siege. Render omits
locktime/sequence/input addresses; Taproot inputs unsupported; signer
simulated, so no real signature has ever been produced.

**Q12 window.cat scoping — PARTIAL.** Injection only on
8ie8ieengine.xyz + rtbnxh.github.io (manifest-scoped), presence grants
nothing, origin allowlist byte-exact, HMAC challenge-response, consent in
extension popup, spoofed provider → disabled + Nexus sync-break. Sandbox
14/14; real-browser sideload on operator machine unproven.

**Q13 Covenant enforcement — FAIL.** Taproot is active in consensus, but
no covenant scripts, opcodes, or policy exist. Nothing enforces
conditions on-chain today; any covenant claim would be UI-only. Taproot
script trees also cannot hard-code supply cap (emission is consensus).

**Q14 .cat domain edge cases — FAIL (not built).** No registration,
update, transfer, expiry, fee, race, or congestion logic exists in any
repo. .kat/.cat domains are a concept in a video ad, not a protocol.

**Q15 Burn & treasury routing — FAIL (not built).** No burn address,
treasury script, or fee split in source. Premine beneficiary itself is
unlocked (block-1 miner captures 210,000 KAT) pending kat1 + D13 —
treasury routing cannot be verified until that lands.

## 4. Networking, RPC & Host Hardening

**Q16 RPC loopback — PASS (starter/config).** Node-starter and daemon
provisioning bind RPC/ZMQ 127.0.0.1 only, cookie/rpcauth 0600 outside
repo, non-loopback refused exit 3, tested. Caveat: live daemon boot
BLOCKED (no binary here), so proven at config/argv level, not runtime.

**Q17 Port forwarding / P2P — PASS (starter).** Beginner default
`listen=0`, `upnp=0` written into config
(`node-starter/linux/start-kat-node.sh:177,180`); inbound is opt-in
advanced only; Pi track says no port forwarding. Mainnet P2P policy
undefined until launch design.

**Q18 Peer & eclipse resistance — FAIL.** `vSeeds.clear()`, empty seed
arrays, manual addnode only (`chainparams.cpp:173,265`); no DNS seeds,
fixed seeds, or peer-diversity policy. A fresh mainnet node cannot find
peers, let alone resist eclipse. Seed infrastructure is a launch gate.

**Q19 DoS & resource limits — PARTIAL.** Core connection/mempool/message
limits inherited; mempool flood sim shed 20/20 peers, native 50/50
confirmed, fuzz 640/640 malformed rejected, RC stress 2,008/2,008.
No live load test; no min-difficulty escape — hashrate collapse stalls
mainnet (`fPowAllowMinDifficultyBlocks=false`).

**Q20 Disk preflight — PARTIAL.** Starter preflight: OS/arch, disk
≥500 MB block, already-running pidfile, RPC port free; reset moves to
timestamped backup, never deletes. No runtime free-space monitor or
graceful disk-full stop; chain-size growth guidance unwritten.

## 5. Packaging, Updates & Operator Readiness

**Q21 Artifact integrity — PARTIAL.** Extension zip + node-starter zip
carry SHA-256 manifests, deterministic rebuilds verified byte-identical,
per-file hashes test-gated. No cryptographic signatures, no macOS
notarization / Windows Authenticode, chain build not reproducible
(dirty tree, stale CORE-DIFF.patch, unpinned deps, no signed release).

**Q22 Rookie vs advanced — PARTIAL.** Beginner automated regtest,
device picker (Windows/macOS/Linux/Pi), REGTEST/no-value labels,
advanced allowlisted overrides, mainnet refused both modes; tests
130/130, UI regression 175 checks. Windows `.bat`/macOS `.command`
untested on real devices; operator run is the proof.

**Q23 Update safety — PARTIAL.** No auto-update mechanism exists, so
nothing auto-mutates a node — notify-only by absence. No signed update
manifest, version check, or rollback channel designed yet.

**Q24 Logs, telemetry, privacy — PARTIAL.** Zero telemetry/analytics/
fetch in extension + node-starter (grep clean); audit log hash-chained,
write-only, no secrets; secret scans clean. Log redaction for operator
diagnostics is partial; portal CSP `unsafe-inline` single-file tradeoff
noted in full audit.

**Q25 Incident & rollback — PARTIAL.** Stop kills recorded pid only,
reset = timestamped backup move refusing while running, stasis latch
operator-reset only, recovery docs (AUDIT-FREEZE-PLAYBOOK). No signed
last-known-good rollback, no bad-build recall process, bridge reset not
bound to a production operator key.

## Bottom line

The fail-closed scaffold (wallet barrier, window.cat, starter, stasis)
is real and tested. The chain layer is not launch-ready: RandomX not
implemented, premine unlocked, no seeds/eclipse defence, no upgrade
policy, signet dead. Covenants, .cat domains, and burn/treasury routing
**do not exist** and must not be marketed as built. External audit gates
mainnet, store, and real funds.
