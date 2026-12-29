# KATORDINALS WALLET

> **Status — 2026-12-29:** KAT testnet is live; check current height/peers at https://gateway.8ie8ieengine.xyz/api/status and explore at https://8ie8ieengine.xyz. Testnet KAT has no value. KAT mainnet is NOT live and remains NO-GO until independent review. CPU-only RandomX; AuxPoW inert; 12.375 KAT/block; 150-second target. Build functional technology that lasts.


## Platforms — start here

Plain-language guides for each version of the wallet:

- [browser-extension/](browser-extension/README.md) — the working
  wallet today (code in `extension/`, zip in `dist/`). Testnet/regtest,
  pre-audit, no real funds.
- [desktop/](desktop/README.md) — planned desktop app (Windows first),
  not built yet.
- [android/](android/README.md) — planned Android app, not built yet.
- [ios/](ios/README.md), [macos/](macos/README.md),
  [linux/](linux/README.md) — future placeholders only; nothing is
  being built for these right now.

One wallet on every device: the same recovery words open the same
wallet everywhere. Seeds/vaults never sync between devices.

## Latest — newest first

- **2026-12-29 — KATRUNES rename + asset selector:** KAT Runes display
  as **KATRUNES** / KatRune (Forge a KatRune = etch sublabel);
  internal/API names (`runes`, `runeBalances`, `runeId`, `/runes`),
  runestone encoding and Bitcoin Runes labels are unchanged. Katoshi
  display (1 KAT = 100,000,000 Katoshi; BTC keeps sat). Assets tab
  opens with inventory cards and Send offers a selector for KAT,
  KATRUNES, Katordinals, KATLAS plots, characters and domains
  (.kat/.kom/.rom/.8ie); categories the gateway does not index show
  UNKNOWN — NOT INDEXED, never zero. Protected-UTXO categories
  without a verified single-asset PSBT builder are blocked
  fail-closed (never spent as plain KAT, no fake transfers); KAT and
  KatRune sends keep the existing review/sign PSBT safety. Declutter
  caps retained (paged lists, bounded panel). Test:
  `tests/asset-selector.mjs`. Hardware verification pending.

- **Rare KATs (2026-12-29):** Rare Satoshis display as **Rare KATs** (unit Katoshi) — milestone moments are Rare KATs. API/internal aliases (`rare-sat`, `rareSats`, `/rare-sats`) are kept for compatibility; Rare KAT UTXOs stay protected, never spent as plain KAT.
- **2026-12-26 — network selector on every surface (v0.5.0):** the header network pill (extension popup + side panel, desktop, Android — one shared UI) opens a **Select Network** modal, and switching actually works: address, balance, unit, assets, history, send validation and explorer all follow the network; UTXOs are never mixed; the choice persists in prefs; switching mid-send cancels the draft with a notice. **KAT Testnet** LIVE (default). **Bitcoin Testnet** LIVE: same seed, BIP86 coin 1 → tb1p; balance/UTXOs/history via keyless Esplora (mempool.space testnet primary, blockstream.info fallback, provider named in the UI); Receive QR (KAT + BTC); tBTC send built/BIP341-signed/broadcast with the same 3-step review flow; Ordinals/Runes on BTC testnet are UNKNOWN — NOT INDEXED (no indexer configured, nothing faked). **Fractal Bitcoin Testnet** shown NOT CONFIGURED, disabled (no keyless CORS route verified). **Bitcoin, Fractal Bitcoin and KAT mainnets** visible but LOCKED "NOT LIVE — PRE-AUDIT / Phase 2 gate", not selectable, and no mainnet signer or address can be constructed in this build. **Coin types:** KAT testnet primary is now coin **1** for NEW vaults (matches web/paper wallet); existing vaults keep their legacy coin **3001** address — detected, derived, and labelled "LEGACY coin 3001", never silently switched (their FORGE/transfer signer and stored path are byte-for-byte unchanged; coin-1 vaults sign FORGE from the primary path). Extension version 0.4.2 → **0.5.0** (no new tag created; v0.4.3 tag untouched). Tests: `tests/network-selector.mjs` (derivation vectors from the public BIP39 test phrase, network model, mocked Esplora, full mocked BTC send with witness-signature verification) plus the full regression suite. See `NETWORK-SELECTOR-2026-12-26.md`.

- **2026-12-22 — previews, rune Send, two-step approve-then-sign:**
  Inscriptions tab renders real previews (image/audio/video via
  blob:, HTML in a sandboxed opaque-origin iframe with injected
  no-network CSP, text via textContent; content fetched from the
  validated gateway because its `frame-ancestors 'self'` blocks
  direct framing) with tap-to-open detail; Runes tab shows symbol
  tiles with Send. Send runes from extension/desktop shared UI
  (packet v5 barrier: wallet re-derived runestone edict, remainder
  + other runes return via rune-change, inscribed-UTXO and
  unknown-outpoints refusals, exact fee). All signing (internal
  KAT/rune Send, dApp send/etch/inscribe/market, desktop market
  overlay) is two-step UniSat-style: Step 1 Review & approve signs
  nothing, Step 2 Signature signs. Testnet only; not pushed;
  real-browser/Windows proof is DeWayn's sideload test.

- **2026-12-22 — unlock persistence without seed caching:** unlocked material is memory-only in the background worker — the sealed `chrome.storage.session` record from 2026-12-16 is REMOVED (legacy record wiped on worker start, never read back), so a worker/browser restart asks for the password again. Popup close/reopen inside the auto-lock window (pref `autoLockMinutes`, default 15) still needs no password while the worker lives; signer/prepare errors no longer lock the session; idle auto-lock is touched across approve → sign → final and driven by `chrome.alarms` (manifest permission) + heartbeat + timestamp validation. Not pushed; real-browser proof is DeWayn's sideload test.

- **2026-12-16 — unlocked session persists + side panel:** sealed session record in trusted-only chrome.storage.session (memory-only, wiped on lock/OS-lock/expiry/browser close; auto-lock 0 never seals) so popup reopen / MV3 worker restart inside the auto-lock window needs no password again; restore never extends idle time. Settings → Display: Popup or Side panel/sidebar (chrome.sidePanel, approvals open beside the page — sign without leaving YouTube; unsupported browsers/desktop/Android fall back to popup/window, setting disabled there). Bridge resume ids are background-mediated (content scripts cannot read session storage). Tests: session-sidepanel 7/7, sandbox 40/40. No push/tag; real-browser side-panel + reopen proof is DeWayn's sideload test.

- **2026-12-16 — vault lifecycle, auto-lock + disconnect:** timestamp-first boot, auto-lock selector 0/1/5/15/60/never (15 default), Lock Now, locked request queue unlock-then-approve, connected-sites per-site/Disconnect All incl. while locked, revocation kills in-flight consents. Tests: lifecycle 14/14, disconnect 9/9, sandbox 37/37. signMessage stays locked, no real funds.

- **2026-12-14 — UTXO protection + atomic-swap mechanics (DoggyMarket-style, for KAT):** core/src/kat-utxo-swaps.js — cardinal/protected partitioning (inscribed UTXOs never selected for fees), inscription transfer, Runes two-step plan, SIGHASH_SINGLE|ANYONECANPAY listing/buy at 1.5% marketplace fee; tests/utxo-swaps.mjs 13/13. Signatures simulation/audit-gated, nothing broadcast. See docs/KAT-EMBEDDED-DRAWER-UTXO-SWAPS-2026-12-14.md.
- **2026-12-14 — Extension v0.4.0: wallet setup redesign + window.cat provider:** UniSat-style KAT onboarding for new/returning users (BIP39 create/verify/import, coin type 3001, kat1/tkat/bcrt Taproot, legacy 64-hex restore preserved, emblem icons); full provider API (requestAccounts, silent getAccounts, disconnect, getNetwork, UNKNOWN getBalance, accountsChanged/networkChanged), CONNECT + PSBT approval screens, signMessage locked, send unavailable until gateway. Sandbox 24/24. See docs/WALLET-DAPP-CONNECTION-2026-12-14.md. Pre-audit testnet/regtest only, no real funds.

Dual-layer wallet: extension vault (keys isolated in background) + unprivileged
portal provider bridge + optional ephemeral web wallet design.
Pre-audit scaffold — **mainnet gated pending external audit**. No real keys/seeds.

- Architecture: `KATORDINALS-WALLET-ARCHITECTURE.md`
- Security policy: `SECURITY.md`
- Provider API: `provider/PROVIDER-API.md`
- Tests: `node tests/run.mjs`
- Core/HAL/WalletConnect report: `WALLET-CORE-HAL-WALLETCONNECT-2026-12-13.md`
- Authorization handshake report: `WALLET-AUTHORIZATION-HANDSHAKE-2026-12-13.md`
- PSBT parsing barrier report: `PSBT-PARSING-BARRIER-2026-12-13.md`
- PSBT + WebHID stress report: `PSBT-WEBHID-STRESS-2026-12-13.md`
- WalletConnect transport report: `WALLETCONNECT-TRANSPORT-2026-12-13.md`
- Sovereign siege report: `SOVEREIGN-SIEGE-2026-12-13.md`
- Full tests: `npm test`
- Portal integration: `tests/portal-integration.mjs` (cross-repo, simulated WC, RELAY_NOT_CONFIGURED)

## RC super stress (2026-12-13)
Cross-repo harness in kat-five-guardians `tools/rc-super-stress.mjs`
(2,008 cases, zero accepted/crashes) wired into `npm test` via
`tests/rc-super-stress.mjs` (skips if sibling absent). Fixes: strict
serialized-origin shape, recursive IPC/provider forbidden-key scan.
Sign-off: kat-five-guardians `RC-SIGNOFF-2026-12-13.md` — GO pre-audit
freeze, NO-GO mainnet/store until BLOCKED live gates clear.

Faucet signing boundary (simulated): `hal/src/faucet-signer.js`, tests `tests/faucet.mjs`; see kat-five-guardians `FAUCET-2026-12-13.md`.

Total-coverage readiness audit (2026-12-13): GO final sovereign threat
simulation (local/regtest/model), NO-GO live/mainnet/store — BLOCKED gates
explicit. See [READINESS-AUDIT-2026-12-13.md](READINESS-AUDIT-2026-12-13.md);
cross-repo copy in `RTBNXH/KAT-Five-Guardians`.

- [KAT Full Audit 2026-12-14](KAT-FULL-AUDIT-2026-12-14.md) — whole-project audit: GO pre-audit freeze, NO-GO mainnet/live.
- [25 Questions Audit 2026-12-14](25-QUESTIONS-AUDIT-2026-12-14.md) — PASS 2 / PARTIAL 19 / FAIL 4; .cat domains, covenants, burn/treasury not built.
- [25-Point Launch Audit 2026-12-14](25-POINT-LAUNCH-AUDIT-2026-12-14.md) — PASS 10 / PARTIAL 12 / FAIL 3; .cat covenant + treasury fee not built; easy gaps fixed.
- [Sideload + injection 2026-12-14](SIDELOAD-AND-INJECTION-2026-12-14.md) — zero-build package (`npm run package` -> dist folder+zip), popup create/restore/unlock onboarding, window.cat provider injection on 8ie8ieengine.xyz + rtbnxh.github.io, kat_signPsbt only, no Buffer in MV3 code.

## Install the extension (pre-audit, testnet/regtest only — NO REAL FUNDS)

### GUI way (beginners, no terminal)
1. Download `katordinals-wallet-extension.zip` from the latest GitHub
   release (or unzip the copy you were handed) and unzip it.
2. Open `chrome://extensions` in Chrome/Edge/Brave, turn on
   **Developer mode** (top-right), click **Load unpacked**, and select
   the unzipped `katordinals-wallet-extension` folder.
3. Click the KATORDINALS WALLET icon. Step 1: set a passphrase
   (12+ characters). Step 2: tap **Create new test wallet**. Step 3:
   write down the recovery code shown once. That is the whole setup.
4. Visit https://8ie8ieengine.xyz or
   https://rtbnxh.github.io/KAT-Five-Guardians/, click **Connect
   Wallet**, then approve in the extension popup. Signing requests
   (`kat_signPsbt` / `kat_signMarketPsbt` structured packets only —
   no blind signing; MARKET list/buy/cancel is packet v4, testnet
   only, see provider/PROVIDER-API.md) are approved in the popup.

### Terminal way (power users)
```sh
git clone https://github.com/RTBNXH/KATORDINALS-WALLET
cd KATORDINALS-WALLET
npm run package   # -> dist/katordinals-wallet-extension/ + .zip, zero-build
npm test          # full suite incl. sandbox E2E of the packaged files
npm run sandbox   # packaged-extension flow only (vm/DOM stub)
```
Then Load unpacked `dist/katordinals-wallet-extension` as above.
The zip is a binary release asset: it cannot ride a text-only repo
push, so it must be attached to the GitHub release by hand (or built
locally with `npm run package` — deterministic, no dependencies).
Current asset: v0.2.0 built from Wallet `5e94b91` / Guardians
`5f0410a`. Verify before loading: `dist/release-manifest.json`
(also `RELEASE-MANIFEST.json` inside the zip) pins version, source
commits, per-file SHA-256, and the zip SHA-256 —
`sha256sum katordinals-wallet-extension.zip` must match it.
On the portal, **Connect Wallet** opens a choice: browser extension
(`window.cat`, detected fail-closed) or the built-in ephemeral web
wallet (session-only, no keys in the page, signing stays in the
extension).
Real-browser sideload on your own machine is the proof; the sandbox
harness executes the packaged files but is not a browser.
- [Sandbox + node setup 2026-12-14](SANDBOX-AND-NODE-SETUP-2026-12-14.md)
- [Release asset + modal + node modes 2026-12-14](RELEASE-ASSET-AND-MODAL-2026-12-14.md)
