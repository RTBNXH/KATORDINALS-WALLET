# Sandbox verification + one-click node setup — 2026-12-14

Pre-audit, testnet/regtest only, NO REAL FUNDS. Mainnet NO-GO pending
premine lock + D13 + external audit. Not pushed by the builder —
parent verifies and pushes.

## 1. Sandbox / extension UI verification

**Headless Chromium: BLOCKED on this machine.** `/opt/meta-chromium/chrome`
(158.0.8127.123) refuses startup: "Hatch WebGL domain policy is
required for browser startup". No real-browser load is claimed.

**Substitute, honestly labelled:** `tools/sandbox-verify.mjs` (wallet
repo) executes the actual packaged files from
`dist/katordinals-wallet-extension/` in separate vm contexts —
`background.js` (real ESM import), `content-bridge.js`, `inpage.js`,
`popup.js` — wired with chrome.*/DOM/postMessage stubs, page origin
`https://8ie8ieengine.xyz`. Full flow: popup one-click create →
recovery code shown once → page `__katordinalsConnect` → consent in
popup only → frozen `window.cat`/`window.katordinals` →
`kat_getAccounts` → `kat_signPsbt` pending → popup summary derived
from packet → approve → nonce replay rejected → popup lock →
UNAUTHORIZED. Blind signing (`kat_signMessage`) and page
self-confirmation rejected; forged foreign-origin expose ignored;
provider absent before consent. Wired into `npm test`
(`tests/sandbox-verify.mjs`); standalone `npm run sandbox`.
This proves packaged-code message flow, NOT MV3 loading in a real
browser — DeWayn's sideload remains the proof.

**Bug found and fixed by the sandbox (the point of running it):**
`extension/background.js` treated `withUnlockedMaterial()`'s frozen
`{ ok, result }` wrapper as the raw result, so signer activation
always failed and create/unlock dead-ended fail-closed. Both call
sites now unwrap `.result` and fail closed on LOCKED/UNAUTHORIZED.

**Beginner UX:** popup now carries a 3-step hint (passphrase → tap
Create → write down recovery code), `aria-live` status, 44px button
targets. Wallet README documents GUI install (unzip → Load unpacked
→ create) and terminal install (`npm run package`, `npm test`).

**GitHub asset audit:** packaged zip exists locally
(`dist/katordinals-wallet-extension.zip`, 16 files, sha256 `51d71c9a…`) and rebuilds
deterministically via `npm run package`. It is a binary: it cannot
ride a text-only push-files commit, so attaching it to the latest
GitHub release is a manual release-asset step for the parent/DeWayn
— not done here, not claimed. README says so plainly.

## 2. One-click node deployment wrapper (guardians repo)

- `kat-node-setup.sh` / `kat-node-setup.bat` at repo root.
  Beginner: run it — finds katd (`$KAT_DAEMON_BIN`, `./katd`, PATH),
  generates loopback-only regtest config + rpcauth (0600, outside
  repo, never printed) via the tested `tools/daemon-regtest-init.mjs`
  when Node exists, else writes equivalent `kat.conf` (cookie auth),
  then launches `-regtest -server=1` with RPC/ZMQ on 127.0.0.1 only.
  Zero manual file editing.
- Power users: `--dry-run` plan, `--daemon` and allowlisted flags
  after `--` (`-regtest`, `-daemon`, `-printtoconsole`, `-debug=*`,
  `-rpcport=*`, `-port=*`) pass through; init tool re-validates the
  allowlist (`validateExtraDaemonFlags`) before spawn (shell:false).
  `-mainnet/-testnet/-signet/-chain/-rpcbind/-bind/-rpcallowip/
  -externalip/-datadir` refused exit 3 — wrapper cannot expose node.
- Re-running setup preserves existing valid credentials (no silent
  rpcauth rotation); `KAT_ROTATE_AUTH=1` forces fresh auth.
- No binary: config written, honest `BLOCKED`, exit 2 — never a
  fake running node, no simulation dressed as live in setup mode.
- Verified here: dry-run, mainnet/non-loopback refusal exit 3,
  config+cookie 0600 with 6 loopback bindings, credential
  preservation across re-runs (identical md5), fake-binary launch
  argv exactly `-regtest -server=1 -datadir=… -rpcbind=127.0.0.1 …
  -daemon`. Real katd boot remains BLOCKED (no binary here; proven
  binary is AuxPoW-era, testnet/regtest label only under the
  2026-12-13 RandomX standalone lock). `.bat` untested on Windows.

## Suites

Guardians tests 129/129 (new wrapper test), site 147/147.
Wallet `npm test` exit 0 incl. sandbox gate 14/14.
