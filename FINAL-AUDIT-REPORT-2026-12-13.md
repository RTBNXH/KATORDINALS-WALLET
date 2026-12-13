# Final Audit Report — KATORDINALS WALLET + KAT-Five-Guardians
Date: 2026-12-13 · Auditor role: Principal Blockchain Security Auditor (internal)
Baselines: wallet b7dca92, guardians portal post-freeze (frozen baseline 183fd3c untouched)
Scope: WalletConnect v2 transport, BIP-174 parser/hash-bound UI, vault isolation,
WebHID (simulated), daemon binding (simulation), stasis drills, both repos.

**Honesty rule applied:** live Reown relay, physical hardware, and live daemon
were unavailable in this environment. Those items are **BLOCKED**, not PASS.
No result below fabricates live proof. This internal audit does not replace
the external audit gating mainnet/store.

## Executive verdict per subsystem
| Subsystem | Verdict | Basis |
|---|---|---|
| WalletConnect v2 transport (simulated relay) | PASS after fixes | Origin probes, tamper/replay, wrapper strip; 2 HIGH fixed below |
| Live Reown relay wiring | **BLOCKED** | No projectId/relay credentials; `RELAY_NOT_CONFIGURED` fail-closed verified |
| BIP-174 parser + hash-bound UI | PASS | 2,000-mutation audit fuzz + suite 1,000; 0 crashes, 0 silent substitutions |
| Vault isolation / key generation | PASS (scaffold) | No export path, no web-layer keys, storage boundary; production keystore design-gated |
| WebHID hardware (simulated) | PASS (simulated) | 2,448-case stress, 0 anomaly bytes to device |
| Physical Ledger/SecuX/KeepKey/SafePal | **BLOCKED** | No physical units/browser gesture/APDU exercised |
| Daemon binding + Five Guardians IPC (simulation) | PASS (simulation) | Loopback/regtest-only config, broadcast gate, telemetry guardrails; rpcauth format fixed |
| Live regtest daemon RPC/ZMQ | **BLOCKED** | No daemon binary on this machine; simulation harness only |
| Stasis latch + operator reset drills | PASS | Unauthenticated reset rejected; latch survives recovery; authenticated reset only |
| Mainnet / store readiness | **FAIL — gated** | External audit + live items above required |

## Findings fixed during this audit
### HIGH-1 — Legacy WalletConnectSessions accepted any HTTPS origin + forged pending
`walletconnect/src/session.js` had no allowlist (any https origin proposed OK)
and `approve()` accepted a caller-supplied pending object, allowing a forged
session to sign (reproduced: evil.example.com propose → forged approve → SIG).
Fix: byte-exact allowlist (`rtbnxh.github.io`, `8ie8ieengine.xyz`) in
propose; pending registry issued only by propose(), approve consumes the
exact issued object; kill switch clears pending. Regression: tests/final-audit.mjs.

### HIGH-2 — WalletConnect transport honored approval flags on the wire envelope
`#receive` read `_opts.userApproved/userConfirmedOnDevice/confirmedDisplay`
from the relay envelope — a dApp could self-approve signing. Fix: wire
approval flags ignored/stripped; signing only via `confirmFromExtensionUi`
local call against stored pending render; harness UI simulation separated
from wire. Regression: wire `_opts` envelope returns PENDING, zero signature.

### MEDIUM-1 — sessionId leaked to page in expose postMessage
Content bridge posted sessionId to page context. Fix: sessionId stays in
isolated bridge; provider no longer requires/receives it.

### MEDIUM-2 — Daemon rpcauth HMAC format wrong
`sha256(salt+password)` instead of Bitcoin Core `HMAC_SHA256(key=salt,msg=password)`
— a live daemon would reject auth (fail-closed but broken). Fixed to createHmac.
Also: datadir config-injection charset tightened; partial ports object now
validated for all required keys; Nexus telemetry ministry field cannot be
overridden by event payload.

### LOW-1 — Unauthenticated KAT_SYNC_BREAK_STATUS
Any sender could read sync-break state. Fix: extension-UI only.

## Vulnerability & edge-case matrix (audit probes, exact inputs)
| Vector | Input | Observed | Severity |
|---|---|---|---|
| Origin spoof | rtbnxh.github.io.evil.com, sub., :8443, trailing dot, credentialed, null, http, punycode lookalike | All rejected; only byte-exact allowlist + :443/case/trailing-slash normalize to allowlisted origin | — PASS |
| Origin normalization | %2e host, backslash, tab/space, path/query full URL | Normalize to true origin; transport/handshake additionally require normalize===origin, so non-origin strings rejected there | Low (documented) |
| Legacy WC origin | https://evil.example.com propose | Was ACCEPTED → fixed WC_ORIGIN_NOT_ALLOWLISTED | High (fixed) |
| Forged pending | approve() without propose() | Was ACCEPTED + signed → fixed WC_BAD_SESSION, 0 sign | High (fixed) |
| Wire self-approval | envelope + _opts userApproved | Was signing path → fixed PENDING, 0 signature | High (fixed) |
| Channel tamper/replay | mutated ciphertext, envelope replay, origin switch | Fail-closed + latch, session terminated | — PASS |
| Parser fuzz | 2,000 seeded 1-bit mutations | 666 rejected, 1,334 accepted only with different render hash, 0 silent, 0 crashes | — PASS |
| Parser structure | empty/truncated/1MiB/string/null/array | Deterministic PsbtParseError codes, no crash | — PASS |
| Hash-bound UI | 1-bit post-render shift, cross-chain display replay | Abort + latch + Nexus stasis | — PASS |
| Vault channels/storage | grep innerHTML/eval/localStorage/sessionStorage/key export both repos | None in wallet; portal no innerHTML; keys private-field only | — PASS |
| Secret scan | AWS/GitHub/OpenAI/private-key/mnemonic patterns both repos | Clean | — PASS |
| WebHID simulated | 4 vendors, gesture/mainnet/key-material/chunking | Fail-closed; stress 2,288 anomalies, 0 device bytes | — PASS (sim) |
| Daemon config | mainnet/testnet/0.0.0.0/LAN bind/bad port | All rejected fail-closed | — PASS (sim) |
| Broadcast gate | non-allowlisted origin, unauthorized state mutation | Reject + latch, operator reset only | — PASS (sim) |
| FailLock reset | unauthenticated/false-auth reset | OPERATOR_AUTH_REQUIRED, stays halted | — PASS |
| Live Reown relay | projectId pairing/reconnect | Not available | **BLOCKED** |
| Physical hardware | Ledger/SecuX/KeepKey/SafePal WebHID | Not available | **BLOCKED** |
| Live daemon | RPC/ZMQ heartbeat, stasis under live node | No binary | **BLOCKED** |

## Remaining risks / observations (not fixed, by design or gate)
- Medium: production unlock/keystore flow not wired in background
  (handshake.unlock never called in scaffold) — fail-closed LOCKED, but
  real extension cannot authorize until unlock design lands + audit.
- Medium: provider expose message is forgeable by same-origin page script
  (UI state spoof only; background session+origin revalidation means zero
  signing capability). Documented in code.
- Medium: address HRP/version bytes and finality/threshold constants are
  model parameters pending KAT chain-parameter confirmation.
- Low: EVM methods (personal_sign/eth_sendTransaction, Sepolia) remain in
  legacy session model; transport path is kat_signPsbt only. Consider
  removing EVM surface before store packaging.
- Low: witness-UTXO amount/script creator-asserted (BIP-174 inherent);
  non-witness path verifies prev-tx.

## Remediation & mainnet gate checklist
- [x] HIGH-1 legacy WC allowlist + pending registry (regression test)
- [x] HIGH-2 wire approval flags removed; UI-only confirm (regression test)
- [x] MEDIUM sessionId page leak, rpcauth format, datadir/ports validation
- [x] All tests green both repos (below)
- [ ] Reown projectId via build config + live relay pairing/reconnect test
- [ ] Physical device WebHID sign-off, all four vendors, screen-vs-summary match
- [ ] Live regtest daemon boot, RPC/ZMQ heartbeat, stasis drill on live node
- [ ] Production keystore/unlock design + implementation review
- [ ] Real-browser extension test (unpacked Chromium, gesture, popup consent)
- [ ] External independent audit sign-off (0 unfixed Critical/High)
- [ ] Only then: mainnet enablement / store packaging decision by DeWayn

## Verification commands & results (this audit)
- Wallet: `npm test` — 8/8 + adversarial 16/16 + core/HAL/WC 7/7 +
  broadcast PASS + portal-integration 4/4 + WebHID 6/6 + handshake 6/6 +
  PSBT barrier 9/9 (1,000 fuzz) + PSBT-WebHID stress (2,448 cases) +
  WC transport 8/8 + final-audit 3/3 — ALL GREEN
- Guardians: `node tests/run.mjs` 118/118; `node website/check-site.mjs` 143/143
- Independent probes: origin matrix (27 inputs), legacy WC exploit repro
  before/after fix, 2,000-mutation parser fuzz, FailLock reset, daemon
  config probes, secret-pattern scan both repos
