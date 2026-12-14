// Injected into allowlisted pages by content-bridge.js (web-accessible).
// Identical to provider/katordinals-provider.js; package script verifies.
// KATORDINALS portal provider (unprivileged). The provider object is NOT
// exposed until the authorization handshake completes: exact-origin
// allowlist + HMAC challenge-response by the isolated content bridge +
// explicit user consent in the extension permission modal. Before that,
// only a frozen fallback state exists. The portal may ONLY request; it
// never stores/processes keys and cannot confirm. postMessage is not
// encrypted — background revalidates origin+session on every request,
// so forging an expose message grants no signing capability.
(() => {
  if (window.katordinals) return;
  const METHODS = new Set(['kat_getAccounts', 'kat_signPsbt', 'kat_lockStatus']);
  const CHAINS = Object.freeze(['kat:regtest', 'kat:testnet']);
  const MAX_PENDING = 8;
  const pending = new Map();
  let exposed = false;
  // Immutable fallback: locked/uninstalled/revoked, no error traces.
  window.__katordinalsState = Object.freeze({ state: 'UNAUTHORIZED', authorized: false });
  window.__katordinalsPresent = true; // injected by extension; presence != authorization
  const rid = () => [...crypto.getRandomValues(new Uint8Array(16))]
    .map((b) => b.toString(16).padStart(2, '0')).join('');
  window.addEventListener('message', (event) => {
    if (event.source !== window || event.origin !== window.location.origin) return;
    const d = event.data;
    if (!d) return;
    if (d.__katordinalsExpose === true && !exposed
      && d.origin === window.location.origin
      && Array.isArray(d.chains) && d.chains.every((c) => CHAINS.includes(c))) {
      exposed = true;
      window.__katordinalsState = Object.freeze({ state: 'AUTHORIZED', authorized: true,
        origin: d.origin, chains: Object.freeze([...d.chains]) });
      const provider = Object.freeze({
          isKatordinalsWallet: true,
          chains: window.__katordinalsState.chains,
          request,
          getAccounts: () => request('kat_getAccounts'),
          lockStatus: () => request('kat_lockStatus'),
          signPsbt: (params) => request('kat_signPsbt', params),
        });
      // window.cat is the short alias; both names, same frozen provider.
      // Re-expose after a lock must not throw on the non-configurable
      // properties defined by the first expose (same frozen shape).
      if (!window.katordinals) Object.defineProperty(window, 'katordinals', { value: provider, writable: false, configurable: false });
      if (!window.cat) Object.defineProperty(window, 'cat', { value: provider, writable: false, configurable: false });
      window.dispatchEvent(new Event('katordinals#initialized'));
      return;
    }
    if (d.__katordinalsLockChanged === true) {
      // Lock/revoke reactivity: state collapses, in-flight promises
      // reject instead of hanging to the 120s timeout, and a later
      // re-consent may re-expose. Provider object itself is frozen/
      // non-configurable and stays, but request() fails closed until
      // re-exposed and background revalidates every request anyway.
      exposed = false;
      window.__katordinalsState = Object.freeze({ state: 'LOCKED', authorized: false });
      for (const [pid, entry] of pending) {
        pending.delete(pid); clearTimeout(entry.timer);
        entry.reject(new Error('LOCKED'));
      }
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
      if (!exposed) return reject(new Error('UNAUTHORIZED'));
      if (!METHODS.has(method)) return reject(new Error('WALLET_UNKNOWN_METHOD'));
      if (params !== undefined) {
        if (!params || typeof params !== 'object' || Array.isArray(params)) return reject(new Error('WALLET_BAD_PARAMS'));
        // Recursive bounded scan (RC hardening): nested key-material /
        // self-confirmation / pollution keys reject at any depth.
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
        if (bytes > 16384) return reject(new Error('WALLET_OVERSIZED'));
      }
      if (pending.size >= MAX_PENDING) return reject(new Error('WALLET_TOO_MANY_PENDING'));
      const id = rid();
      const timer = setTimeout(() => { if (pending.delete(id)) reject(new Error('UNAUTHORIZED')); }, 120000);
      pending.set(id, { resolve, reject, timer });
      window.postMessage({ __katordinals: true, id, method, params }, window.location.origin);
    });
  }
  // Handshake entry: portal passes its verified origin + requested chains;
  // extension validates sender origin, runs challenge-response with the
  // isolated bridge, and opens the permission modal. Resolves AUTHORIZED
  // only after user consent; otherwise rejects UNAUTHORIZED / LOCKED.
  window.__katordinalsConnect = (chains) => new Promise((resolve, reject) => {
    const wanted = Array.isArray(chains) ? chains : ['kat:regtest'];
    if (wanted.some((c) => !CHAINS.includes(c))) return reject(new Error('UNAUTHORIZED'));
    if (pending.size >= MAX_PENDING) return reject(new Error('WALLET_TOO_MANY_PENDING'));
    const id = rid();
    const timer = setTimeout(() => { if (pending.delete(id)) reject(new Error('UNAUTHORIZED')); }, 120000);
    pending.set(id, { resolve, reject, timer });
    window.postMessage({ __katordinalsConnect: true, id,
      claimedOrigin: window.location.origin, chains: wanted }, window.location.origin);
  });
})();
