// Network selector model — identical on every KATORDINALS WALLET
// surface (browser extension popup + side panel, desktop, Android;
// the web wallet in kat-five-guardians carries the same list).
// DeWayn 2026-12-26: the header network pill opens a Select Network
// modal and switching must ACTUALLY work — address, balance, unit,
// assets, history, send validation and explorer all follow the
// selected network, UTXOs are never mixed across networks, and the
// choice persists (non-secret) across restarts.
//
// LIVE means selectable and functional today. LOCKED rows are
// visible but NOT selectable: KAT mainnet waits on the Phase 2
// gate, Bitcoin/Fractal mainnet on the pre-audit NO-GO (no
// real-funds signing exists in this build). Fractal Bitcoin
// Testnet has no keyless CORS API route verified, so it is shown
// NOT CONFIGURED and disabled — never faked.
export const UI_NETWORKS = Object.freeze([
  Object.freeze({
    id: 'katTest', kind: 'kat', label: 'KAT Testnet', short: 'KAT Testnet',
    status: 'live', selectable: true, unit: 'KAT', hrp: 'tkat',
    coinType: 1, legacyCoinType: 3001,
    note: 'LIVE · default · testnet coins have no value',
    explorerTx: (txid) => 'https://8ie8ieengine.xyz/#tx/' + txid,
    explorerAddress: (a) => 'https://8ie8ieengine.xyz/#address/' + a,
  }),
  Object.freeze({
    id: 'btcTest', kind: 'btc', label: 'Bitcoin Testnet', short: 'Bitcoin Testnet',
    status: 'live', selectable: true, unit: 'tBTC', hrp: 'tb',
    coinType: 1, legacyCoinType: null,
    note: 'LIVE · same seed, BIP86 coin 1 · data: Esplora (mempool.space testnet, blockstream.info fallback)',
    explorerTx: (txid) => 'https://mempool.space/testnet/tx/' + txid,
    explorerAddress: (a) => 'https://mempool.space/testnet/address/' + a,
  }),
  Object.freeze({
    id: 'fractalTest', kind: 'fractal', label: 'Fractal Bitcoin Testnet',
    short: 'Fractal Testnet',
    status: 'not-configured', selectable: false, unit: 'tFB', hrp: 'tb',
    coinType: 1, legacyCoinType: null,
    note: 'NOT CONFIGURED — no keyless CORS API route verified; disabled, not faked',
    explorerTx: () => null, explorerAddress: () => null,
  }),
  Object.freeze({
    id: 'btcMain', kind: 'btc', label: 'Bitcoin', short: 'Bitcoin',
    status: 'locked', selectable: false, unit: 'BTC', hrp: 'bc',
    coinType: 0, legacyCoinType: null,
    note: 'NOT LIVE — PRE-AUDIT · mainnet signing does not exist in this build',
    explorerTx: () => null, explorerAddress: () => null,
  }),
  Object.freeze({
    id: 'fractalMain', kind: 'fractal', label: 'Fractal Bitcoin', short: 'Fractal',
    status: 'locked', selectable: false, unit: 'FB', hrp: 'bc',
    coinType: 0, legacyCoinType: null,
    note: 'NOT LIVE — PRE-AUDIT · mainnet signing does not exist in this build',
    explorerTx: () => null, explorerAddress: () => null,
  }),
  Object.freeze({
    id: 'katMain', kind: 'kat', label: 'KAT Mainnet', short: 'KAT Mainnet',
    status: 'locked', selectable: false, unit: 'KAT', hrp: 'kat',
    coinType: 3001, legacyCoinType: null,
    note: 'NOT LIVE — Phase 2 gate · mainnet has not launched',
    explorerTx: () => null, explorerAddress: () => null,
  }),
]);
export const UI_NETWORK_IDS = Object.freeze(UI_NETWORKS.map((n) => n.id));
export const DEFAULT_UI_NETWORK = 'katTest';
export function uiNetwork(id) {
  return UI_NETWORKS.find((n) => n.id === id) || null;
}
// Only LIVE networks may ever become the active selection. Any
// stored/locked/unknown value coerces to the KAT Testnet default —
// a locked network can never be smuggled in via saved prefs.
export function normalizeUiNetwork(id) {
  const n = uiNetwork(id);
  return n && n.selectable ? n.id : DEFAULT_UI_NETWORK;
}
export function isSelectableNetwork(id) {
  const n = uiNetwork(id);
  return !!(n && n.selectable);
}
