// Injected into allowlisted pages by content-bridge.js (web-accessible).
// Identical to provider/katordinals-provider.js; package script verifies.
// KATORDINALS portal provider (unprivileged, UniSat-shaped, KAT-honest).
// window.cat is a frozen request-only proxy: exposure grants nothing.
// Every request is revalidated background-side against the authorized
// session (exact-origin allowlist + bridge challenge-response + user
// consent in the extension popup). Before consent, getAccounts() is []
// and signing rejects UNAUTHORIZED. The page never stores/processes
// keys and cannot confirm. postMessage is not encrypted; forging
// messages grants no capability because the background derives origin
// from the browser sender and checks the isolated-bridge session.
//
// Honest limits (pre-audit, testnet/regtest, no real funds):
// - signPsbt FORGE v2 packets (etch/inscribe) are KAT TESTNET ONLY:
//   tkat1p destinations/change, sighash DEFAULT/ALL only, approval
//   popup shows action/destination/change/inputs/outputs/fee, and
//   the signed PSBT/txHex resolve only after explicit approval
//   (reject -> USER_REJECTED). Mainnet kat1 is rejected.
// - signMarketPsbt (list/buy/cancel) is KAT TESTNET ONLY packet v4:
//   seller list signs SINGLE|ANYONECANPAY (0x83) committing only to
//   the price output; buyer signs the completed sale (market fee
//   exactly ceil(1.5% price) to the wallet-pinned recipient, seller
//   signature verified in-wallet); cancel signs a canonical BIP340
//   ownership proof for the seller's own listing. Popup approval
//   shows asset/price/fee/total. Requires unlocked + connected.
// - signMessage is LOCKED: blind-signing paths were deleted by design.
// - sendKat/sendBitcoin are UNAVAILABLE: no gateway/broadcast exists.
// - getBalance returns UNKNOWN (nulls), never invented numbers.
// - getNetwork is 'testnet' (default) | 'regtest'; mainnet rejected.
(() => {
  if (window.katordinals) return;
  const METHODS = new Set(['kat_getAccounts', 'kat_signPsbt', 'kat_signMarketPsbt', 'kat_lockStatus',
    'kat_getNetwork', 'kat_getBalance', 'kat_disconnect']);
  const CHAINS = Object.freeze(['kat:regtest', 'kat:testnet']);
  const EVENTS = new Set(['accountsChanged', 'networkChanged', 'vaultLocked']);
  const MAX_PENDING = 8;
  const pending = new Map();
  const listeners = new Map(); // event -> Set<fn>
  let exposed = false; // true only after consent / session resume
  let wasExposed = false; // had consent this page load (queue-after-lock)
  window.__katordinalsState = Object.freeze({ state: 'UNAUTHORIZED', authorized: false });
  window.__katordinalsPresent = true; // injected by extension; presence != authorization
  const rid = () => [...crypto.getRandomValues(new Uint8Array(16))]
    .map((b) => b.toString(16).padStart(2, '0')).join('');
  function emit(event, payload) {
    const set = listeners.get(event);
    if (!set) return;
    for (const fn of [...set]) { try { fn(payload); } catch { /* listener fault isolated */ } }
  }
  window.addEventListener('message', (event) => {
    if (event.source !== window || event.origin !== window.location.origin) return;
    const d = event.data;
    if (!d) return;
    if (d.__katordinalsExpose === true
      && d.origin === window.location.origin
      && Array.isArray(d.chains) && d.chains.every((c) => CHAINS.includes(c))) {
      exposed = true; wasExposed = true;
      window.__katordinalsState = Object.freeze({ state: 'AUTHORIZED', authorized: true,
        origin: d.origin, chains: Object.freeze([...d.chains]) });
      window.dispatchEvent(new Event('katordinals#initialized'));
      return;
    }
    if (d.__katordinalsEvent === true && EVENTS.has(d.event)) {
      // Events originate in the background, relayed by the isolated
      // bridge. A forged same-origin event can only mislead this page's
      // own UI; it grants no signing capability.
      if (d.event === 'accountsChanged' && Array.isArray(d.payload)
        && d.payload.every((a) => typeof a === 'string')) {
        if (d.payload.length === 0) {
          exposed = false;
          // Disconnect (not lock): the site is revoked, so the
          // queue-after-lock PSBT path dies too. Lock keeps wasExposed
          // so a still-connected site may queue for unlock approval.
          if (d.locked !== true) wasExposed = false;
          window.__katordinalsState = Object.freeze({ state: 'UNAUTHORIZED', authorized: false });
        }
        emit('accountsChanged', Object.freeze([...d.payload]));
      } else if (d.event === 'networkChanged'
        && ['testnet', 'regtest'].includes(d.payload)) { // mainnet-address-only dropped
        emit('networkChanged', d.payload);
      } else if (d.event === 'vaultLocked') {
        exposed = false;
        window.__katordinalsState = Object.freeze({ state: 'LOCKED', authorized: false });
        emit('vaultLocked', Object.freeze({ locked: true }));
        emit('accountsChanged', Object.freeze([]));
      }
      return;
    }
    if (d.__katordinalsLockChanged === true) {
      exposed = false;
      window.__katordinalsState = Object.freeze({ state: 'LOCKED', authorized: false });
      for (const [pid, entry] of pending) {
        pending.delete(pid); clearTimeout(entry.timer);
        entry.reject(new Error('LOCKED'));
      }
      emit('accountsChanged', Object.freeze([]));
      window.dispatchEvent(new Event('katordinals#lockChanged'));
      return;
    }
    if (d.__katordinalsResponse !== true || typeof d.id !== 'string') return;
    const entry = pending.get(d.id);
    if (!entry) return; // unsolicited/forged response id ignored
    pending.delete(d.id);
    clearTimeout(entry.timer);
    if (d.response && d.response.ok === true) entry.resolve(d.response.result);
    else entry.reject(new Error((d.response && typeof d.response.error === 'string'
      && /^[A-Z][A-Z0-9_]{2,60}$/.test(d.response.error) && d.response.error) || 'UNAUTHORIZED'));
  });
  function request(method, params) {
    return new Promise((resolve, reject) => {
      // After a lock, a previously-consented site may still queue one
      // PSBT for unlock -> popup approval. Never-consented sites and
      // every other method stay UNAUTHORIZED while locked.
      if (!exposed && !(method === 'kat_signPsbt' && wasExposed)) {
        return reject(new Error('UNAUTHORIZED'));
      }
      if (!METHODS.has(method)) return reject(new Error('WALLET_UNKNOWN_METHOD'));
      if (params !== undefined) {
        if (!params || typeof params !== 'object' || Array.isArray(params)) return reject(new Error('WALLET_BAD_PARAMS'));
        // Recursive bounded scan: nested key-material / self-confirmation
        // / pollution keys reject at any depth.
        let nodes = 0;
        const scan = (v, depth) => {
          if (depth > 8 || ++nodes > 512) return 'WALLET_PARAMS_TOO_DEEP';
          if (Array.isArray(v)) {
            for (const x of v) { const r = scan(x, depth + 1); if (r) return r; }
            return null;
          }
          if (!v || typeof v !== 'object') return null;
          for (const k of Object.keys(v)) {
            if (k === '__proto__' || k === 'constructor' || k === 'prototype') return 'WALLET_FORBIDDEN_KEY';
            if (/private|seed|mnemonic|secret/i.test(k)) return 'WALLET_KEY_MATERIAL_FORBIDDEN';
            if (k === 'confirmed' || k === 'confirmationToken' || k === 'userApproved' || k === 'fromExtensionUi') return 'WALLET_PAGE_CANNOT_CONFIRM';
            const r = scan(v[k], depth + 1); if (r) return r;
          }
          return null;
        };
        const scanErr = scan(params, 0);
        if (scanErr) return reject(new Error(scanErr));
        let bytes = 0;
        try { bytes = JSON.stringify(params).length; } catch { return reject(new Error('WALLET_UNSERIALIZABLE')); }
        if (bytes > (method === 'kat_signPsbt' || method === 'kat_signMarketPsbt' ? 131072 : 16384)) return reject(new Error('WALLET_OVERSIZED'));
      }
      if (pending.size >= MAX_PENDING) return reject(new Error('WALLET_TOO_MANY_PENDING'));
      const id = rid();
      const timer = setTimeout(() => { if (pending.delete(id)) reject(new Error('UNAUTHORIZED')); }, 120000);
      pending.set(id, { resolve, reject, timer });
      window.postMessage({ __katordinals: true, id, method, params }, window.location.origin);
    });
  }
  // Handshake entry: extension validates sender origin, runs
  // challenge-response with the isolated bridge, opens the Connect
  // approval in the popup. Resolves only after user consent.
  function connect(chains) {
    return new Promise((resolve, reject) => {
      const wanted = Array.isArray(chains) ? chains : ['kat:testnet']; // testnet default
      if (wanted.some((c) => !CHAINS.includes(c))) return reject(new Error('UNAUTHORIZED'));
      if (pending.size >= MAX_PENDING) return reject(new Error('WALLET_TOO_MANY_PENDING'));
      const id = rid();
      const timer = setTimeout(() => { if (pending.delete(id)) reject(new Error('UNAUTHORIZED')); }, 120000);
      pending.set(id, { resolve, reject, timer });
      window.postMessage({ __katordinalsConnect: true, id,
        claimedOrigin: window.location.origin, chains: wanted }, window.location.origin);
    });
  }
  window.__katordinalsConnect = connect;
  async function getAccounts() {
    if (!exposed) return []; // silent: not connected (auto-reconnect probe)
    try {
      const r = await request('kat_getAccounts');
      return r && Array.isArray(r.accounts) ? r.accounts : [];
    } catch { return []; }
  }
  const provider = Object.freeze({
    isKatordinalsWallet: true,
    chains: CHAINS,
    request,
    // UniSat-shaped surface, KAT-honest semantics (see header).
    requestAccounts: async (chains) => {
      if (!exposed) await connect(chains);
      const accounts = await getAccounts();
      if (!accounts.length) throw new Error('UNAUTHORIZED');
      return accounts;
    },
    getAccounts,
    disconnect: async () => {
      wasExposed = false; // revoked here: no queue-after-lock either
      if (!exposed) return;
      try { await request('kat_disconnect'); } finally {
        exposed = false;
        window.__katordinalsState = Object.freeze({ state: 'UNAUTHORIZED', authorized: false });
        emit('accountsChanged', Object.freeze([]));
      }
    },
    getNetwork: async () => {
      const r = await request('kat_getNetwork');
      if (r && ['testnet', 'regtest'].includes(r.network)) return r.network;
      throw new Error('MAINNET_REJECTED'); // incl. legacy mainnet-address-only
    },
    getBalance: () => request('kat_getBalance'),
    lockStatus: () => request('kat_lockStatus'),
    signPsbt: (params) => request('kat_signPsbt', params),
    // MARKET list/buy/cancel (packet v4, testnet only). nonce and
    // expiresAt default here (freshness only; background revalidates
    // expiry <= 10 min and every market field before the popup).
    signMarketPsbt: (params) => {
      if (!params || typeof params !== 'object' || Array.isArray(params)) {
        return Promise.reject(new Error('WALLET_BAD_PARAMS'));
      }
      return request('kat_signMarketPsbt', {
        chainId: 'kat-testnet',
        nonce: [...crypto.getRandomValues(new Uint8Array(16))]
          .map((b) => b.toString(16).padStart(2, '0')).join(''),
        expiresAt: Date.now() + 300000,
        ...params,
      });
    },
    // Locked by design: message signing was deleted as a blind-signing
    // risk. Ownership proof returns only after external audit.
    signMessage: () => Promise.reject(new Error('KAT_SIGN_MESSAGE_LOCKED')),
    // No gateway/broadcast exists yet; sends are never faked.
    sendKat: () => Promise.reject(new Error('KAT_SEND_UNAVAILABLE')),
    sendBitcoin: () => Promise.reject(new Error('KAT_SEND_UNAVAILABLE')),
    on: (event, fn) => {
      if (!EVENTS.has(event) || typeof fn !== 'function') return;
      if (!listeners.has(event)) listeners.set(event, new Set());
      listeners.get(event).add(fn);
    },
    removeListener: (event, fn) => { listeners.get(event)?.delete(fn); },
  });
  // window.cat is the short alias; both names, same frozen provider.
  Object.defineProperty(window, 'katordinals', { value: provider, writable: false, configurable: false });
  Object.defineProperty(window, 'cat', { value: provider, writable: false, configurable: false });
})();
