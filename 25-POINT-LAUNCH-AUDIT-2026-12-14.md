# KAT 25-Point Launch Audit — 2026-12-14 (second audit)

Extension injection, fallback web wallet, node automation, signing,
covenants, host hardening. Grades: **PASS** proven in source/tests ·
**PARTIAL** built/modelled, incomplete or unproven live · **FAIL** not
built. Standing verdict unchanged: **GO pre-audit freeze / regtest.
NO-GO mainnet, live network, real funds.** **.cat domains, covenant
enforcement, and atomic treasury fee routing are not built** — concept
only, zero code. Easy confirmed gaps found by this audit were fixed
with regression tests (listed at end); nothing pushed by this audit.

**Tally: PASS 10 · PARTIAL 12 · FAIL 3.** Suites after fixes:
Guardians 131/131, site 148 ok; Wallet `npm test` exit 0
(sandbox 14/14).

## 1. Extension & Provider Injection (window.cat)

1. **Detection — PARTIAL.** Content script at `document_start` on the
   allowlist only; portal `present()`/`openModal()` synchronous,
   fail-closed, no polling hang. But inpage.js loads async — a click
   before it lands reads false-absent; no `detected` event (only
   post-consent `katordinals#initialized`); `window.cat` exists only
   after consent, by design.
2. **Fallback handover — PARTIAL.** Modal offers extension vs built-in
   web wallet, honestly labelled ephemeral/no-keys/signing-unavailable.
   No handover either direction: no account/session transfer, web
   "account" is a random session id, switching modes overwrites.
3. **Permission scope — PASS.** Manifest matches/host_permissions/
   web_accessible_resources = exactly `https://rtbnxh.github.io/*` +
   `https://8ie8ieengine.xyz/*`, `permissions:["storage"]` only, no
   `<all_urls>`; origin match byte-exact (subdomain/wildcard/`:443`/
   credentials/unicode rejected). Scope is the whole
   `rtbnxh.github.io` subdomain; `www.8ie8ieengine.xyz` not included.
4. **Promise resolution — PARTIAL (improved).** Provider 120s timeout,
   max-8 pending (connect now capped too), lock rejects in-flight;
   portal connect timeout + double-click guard; expired vault pendings
   pruned. Remaining: `kat_signPsbt` resolves
   `PENDING_USER_CONFIRMATION` and never delivers the eventual
   signature/rejection to the portal — no completion channel.
5. **Lock/account reactivity — PARTIAL (improved).** Bridge now
   propagates `katordinals#lockChanged`; provider collapses state and
   rejects pending; portal clears account; create/restore revokes
   sessions before replacing material. Remaining: no push on
   popup-lock/auto-lock itself (no `tabs` permission by design) —
   portal stale until next request; no `accountsChanged` (single
   account).

## 2. Fallback Web Wallet & Key Hygiene

6. **Entropy — PASS.** CSPRNG everywhere (`crypto.getRandomValues`,
   bounds enforced), 128-bit session id, portal nonce, 32-byte
   extension material. Caveat: web wallet generates no keys;
   BIP39/derivation not implemented, test material only.
7. **Encryption at rest — PARTIAL.** Extension PASS: PBKDF2-HMAC-SHA256
   600k → AES-256-GCM, AAD-bound, downgrade/tamper fail-closed. Web
   wallet: none — nothing stored by design, no encrypted web vault.
8. **Covenant UI parity — FAIL.** Zero covenant code/UI in extension,
   web wallet, or portal. Parity only by absence.
9. **Auto-lock — PARTIAL.** Extension 5-min keystore session,
   zeroize on lock, not re-armed by page activity; web session 5-min
   TTL; portal web mode now expires after 5 min (fixed).
10. **Storage isolation — PASS.** `chrome.storage.local` only,
    adapter-enforced; no localStorage/sessionStorage/IndexedDB/cookies
    in wallet or portal wallet code (source-scan test); extension CSP
    `default-src 'none'`, `connect-src 'none'`.

## 3. Node Automation & Sizing

11. **Silent default hardening — PASS** (config/argv level). Beginner
    one command, zero decisions; `regtest=1, listen=0`,
    RPC/ZMQ/bind 127.0.0.1, cookie/rpcauth 0600 outside repo. Live
    daemon boot BLOCKED — no katd binary here.
12. **Preflight storage — PASS** (was PARTIAL). Blocks <500 MB,
    pidfile, RPC port; fixed: df walks to nearest existing ancestor,
    write-access probe, dry-run no longer deletes stale pidfile,
    `kat-node-setup.sh` gained the whole preflight.
13. **Checksum/signature verify — PARTIAL** (was FAIL). Fixed:
    SHA-256 gate in starter + setup + daemon init — expected hash from
    `KAT_DAEMON_SHA256` or `katd.sha256` sidecar; mismatch/malformed
    halts exit 2 before config write or execution (test-proven).
    Still PARTIAL: no published katd hash and **no signature scheme
    exists**, so absence = loud `UNVERIFIED` warning, not fail-closed.
14. **Advanced isolation — PASS.** Beginner refuses manual flags
    exit 3; advanced allowlist-only; mainnet/testnet/signet and every
    non-loopback bind refused in both modes. Fixed: existing-config
    reuse gate also rejects `listen=1/upnp=1/natpmp=1`, other-network
    sections, non-loopback bind/rpcallowip/externalip/ZMQ.
15. **SBC/ARM — PASS** (was PARTIAL). Fixed: detects arm64/aarch64 or
    Pi device-tree (`KAT_SBC` override) → `-dbcache=100 -par=2
    -maxconnections=8 -maxmempool=50`. No arm64 katd build published —
    BLOCKED, not faked.

## 4. Signing, Covenants & State Verification

16. **PSBT readability — PARTIAL.** HAL parser display strong
    (destinations, change-verified, fee sat/vB, render-hash binding;
    locktime/sequence now shown). But the live extension path signs a
    JSON packet with a thinner summary — no input addresses/change
    ID/fee rate. Raw-PSBT parser not yet wired into extension path.
17. **Blind-signing eradication — PASS.** `kat_signPsbt` only signing
    method at every layer; `kat_signMessage`/`kat_signTransaction`
    absent; page cannot confirm; summary derived from packet. Caveat:
    signer is simulated HMAC over canonical JSON, not a real PSBT
    sighash — pre-audit.
18. **Covenant execution guard — FAIL.** Plainly: **.cat covenant not
    built.** Guard exists only by rejection — unknown packet fields
    and nonstandard scripts rejected.
19. **Atomic fee routing — FAIL.** **Not built.** Only value
    conservation `in = out + feeSat`; no treasury output, no split.
20. **Replay protection — PARTIAL.** Replay PASS: single-use nonce
    burned pre-sign, expiry, duplicate-pending rejection, render-hash
    binding. Locktime/sequence parsed and now displayed, but no policy
    validation; packet path has no locktime/sequence fields.

## 5. Host Hardening & Risk Mitigation

21. **RPC isolation — PASS.** Zero `0.0.0.0` in starter/setup/
    daemon-binding. Fixed: daemon-binding `listen=1`→`listen=0`;
    starter `bind=127.0.0.1:19444` so advanced `-listen=1` still
    cannot bind P2P on all interfaces.
22. **UPnP/NAT prohibition — PASS** (was PARTIAL). `upnp=0` everywhere
    generated, plus `natpmp=0 discover=0 dnsseed=0` (fixed).
23. **DoS throttling — PARTIAL** (was FAIL in generated configs).
    Fixed: `maxconnections=8, maxmempool=50, maxorphantx=20`, buffer
    caps, `mempoolexpiry=24, rpcworkqueue=8, rpcthreads=2,
    maxuploadtarget=100`. Config-level only — no live load test, no
    per-IP RPC rate limiter (RPC loopback-only mitigates).
24. **Log hygiene — PARTIAL.** Zero telemetry/analytics/network calls
    in starter/setup; rpcauth never logged. Fixed: log scripts and
    failure-tail redact secret-pattern values (test-proven). Redaction
    is display-time pattern-based; `debug.log` on disk unredacted, may
    contain local paths/IPs.
25. **Disaster recovery — PARTIAL.** Reset = timestamped backup move,
    refuses while running, typed confirm; stop signals recorded pid
    only. Fixed: reset refuses `/`/`$HOME`/system roots, backup-name
    collision suffix, pid-reuse guard. No signed last-known-good
    rollback or bad-build recall channel.

## Fixes applied by this audit (regression-tested, not pushed)

Wallet/portal: vault stale-pending prune; lockChanged propagation
(provider/inpage/bridge/portal); connect pending cap; portal connect
timeout + in-flight guard; portal web-wallet 5-min expiry;
create/restore session revocation; PSBT locktime/sequence display;
packet summary input-total/expiry; randomBytes bounds; extension
repackaged (zip sha256 `f0e069b5…`).

Node/host: SHA-256 daemon gate (starter/setup/init, halt on
mismatch); preflight write-probe + ancestor df + setup preflight;
SBC/ARM flags; listen=0 + loopback bind; upnp/natpmp/discover/dnsseed
off; DoS caps in all generated configs; existing-config reuse gate;
log redaction; reset root-refusal + collision suffix; pid-reuse
guard; node-starter zip rebuilt (sha256 `0b020bd3…`, SHA256SUMS
verifies). Windows `.bat` changes syntax-reviewed only, untested on
Windows. Core option names are inherited-Core assumptions, unproven
against a real katd.

## Top remaining launch gaps

Sign-completion channel to portal; push lock/account events;
raw-PSBT parser wired into extension path; covenant + atomic treasury
fee + .cat domains (unbuilt); locktime/sequence policy; published
katd hash + signature scheme; signed rollback; real-browser and
real-device (Windows/macOS/Pi) proof; external audit. Mainnet NO-GO
until audit + DeWayn go-ahead.
