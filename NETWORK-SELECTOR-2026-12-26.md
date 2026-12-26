# Network selector — 2026-12-26 (v0.5.0)

DeWayn's ask: like UniSat's network pill (the circled "Fractal"
selector), our wallets must let the user pick the blockchain from
the header pill — and the switch must actually work — on the web
browser wallet, the browser extension, desktop and Android. KAT
mainnet is NOT live yet. The web wallet (kat-five-guardians) is
built separately with the identical network model; this repo
covers the extension (popup + side panel), desktop and Android,
which all share the one UI in `extension/` via
`tools/build-shell-www.mjs`.

## Network model (`extension/src/networks.js`)

| Network | Status | Behaviour |
|---|---|---|
| KAT Testnet | LIVE, default | unchanged gateway/indexer flow |
| Bitcoin Testnet | LIVE | Esplora (mempool.space testnet, blockstream.info fallback) |
| Fractal Bitcoin Testnet | NOT CONFIGURED | listed, disabled — no keyless CORS route verified |
| Bitcoin | LOCKED "NOT LIVE — PRE-AUDIT" | not selectable; no mainnet signer exists |
| Fractal Bitcoin | LOCKED "NOT LIVE — PRE-AUDIT" | not selectable |
| KAT Mainnet | LOCKED "NOT LIVE — Phase 2 gate" | not selectable |

Switching swaps address / balance / unit / assets / history /
send validation / explorer links, persists in prefs
(`uiNetwork`, non-secret), never mixes UTXOs across networks, and
cancels any in-progress send draft (KAT or BTC) with a notice.
Locked networks are refused in the background
(`NETWORK_NOT_SELECTABLE`), not just greyed in the UI; a stored
locked value coerces back to KAT Testnet.

## Bitcoin Testnet (`extension/src/esplora.js`, `btc-send.js`)

- Same seed, BIP86 coin 1 → `tb1p…` (derivation vectors in
  `tests/network-selector.mjs` from the public BIP39 test phrase).
- Balance / UTXOs / history from keyless Esplora; the provider
  that answered is named in the UI. UNKNOWN on failure — never 0.
- Receive shows the address + a locally rendered QR (vendored
  MIT qrcode-generator, same copy as the portal; KAT receive got
  the same QR).
- Send tBTC: confirmed UTXOs only, tb1p/tb1q destinations,
  bc1 mainnet rejected, exact-fee key-path BIP341 signing via the
  closure-only signer, Esplora broadcast; same Enter → Review →
  Signature 3-step flow as KAT sends.
- Ordinals/Runes on Bitcoin Testnet: **UNKNOWN — NOT INDEXED**
  (no indexer configured; nothing shown, counted or protected).

## Coin types — exactly what changed

- `extension/src/kat-core.js` gained a generic BIP86 derivation /
  signer (`walletNetworkAddresses`, `createTaprootSigner`,
  `parseBip86Path`) over an allowlist with **no mainnet entry**:
  KAT coin 1 (tkat), KAT coin 3001 (tkat), BTC testnet coin 1 (tb).
- NEW vaults: primary KAT address is **coin 1** (`m/86'/1'/0'/0/0`),
  stored as `coinType: 1` in the vault material.
- EXISTING vaults (no `coinType` in material): keep unlocking to
  their **legacy coin 3001** address — same address, same stored
  path, same FORGE/transfer signer. The coin-1 address is also
  derived and shown, labelled PRIMARY, and the active one labelled
  LEGACY coin 3001 in the dashboard and Settings. Nothing was
  silently flipped.
- Coin-1 vaults sign FORGE/transfers from the primary path via the
  generic signer (identical closure-only Schnorr code path).

## Versions / packages

- Extension + root package: 0.4.2 → **0.5.0**. Desktop
  package/Tauri config: 0.4.3 → 0.5.0. **No tag created**;
  v0.4.3 tag untouched.
- Extension zip: `dist/katordinals-wallet-extension.zip`
  (contents listed in `dist/release-manifest.json`).
- Android debug APK: `android/dist/katordinals-wallet-0.5.0-debug.apk`
  (hand-built aapt2/d8 pipeline, v2 signature verified; contains
  the new www assets).
- Desktop: shared www rebuilt; Tauri bundle build attempted on
  this VM — see the run report for the exact result/blocker.

## Proof steps for DeWayn

Extension: unzip the new zip over the SAME folder the browser
loads the extension from (copy-over), then chrome://extensions →
KATORDINALS WALLET → **Reload**. Unlock: the header pill now says
the network name with ▾. Tap it → Select Network → Bitcoin
Testnet: address becomes tb1p…, balance/history load from Esplora
(provider named), Send offers tBTC. KAT Testnet returns to the
exact same KAT address as before this update (legacy vaults keep
their coin-3001 address, labelled).
