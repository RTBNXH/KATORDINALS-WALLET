// KATORDINALS portal provider (unprivileged). Stub for portal index.html integration:
// the portal may ONLY request; it never stores/processes keys and cannot confirm.
// Signing confirmation happens exclusively in extension UI. Fail closed:
// unknown methods, key-material params, oversized payloads, pending floods rejected locally.
(() => {
  if (window.katordinals) return;
  const METHODS = new Set(['kat_getAccounts', 'kat_signMessage', 'kat_signTransaction', 'kat_lockStatus']);
  const MAX_PENDING = 8;
  const pending = new Map();
  window.addEventListener('message', (event) => {
    if (event.source !== window || event.origin !== window.location.origin) return;
    const d = event.data;
    if (!d || d.__katordinalsResponse !== true || typeof d.id !== 'string') return;
    const entry = pending.get(d.id);
    if (!entry) return; // unsolicited/forged response id ignored
    pending.delete(d.id);
    clearTimeout(entry.timer);
    if (d.response && d.response.ok === true) entry.resolve(d.response.result);
    else entry.reject(new Error((d.response && typeof d.response.error === 'string' && d.response.error) || 'WALLET_REJECTED'));
  });
  function request(method, params) {
    return new Promise((resolve, reject) => {
      if (!METHODS.has(method)) return reject(new Error('WALLET_UNKNOWN_METHOD'));
      if (params !== undefined) {
        if (!params || typeof params !== 'object' || Array.isArray(params)) return reject(new Error('WALLET_BAD_PARAMS'));
        for (const k of Object.keys(params)) {
          if (k === '__proto__' || k === 'constructor' || k === 'prototype') return reject(new Error('WALLET_FORBIDDEN_KEY'));
          if (/private|seed|mnemonic|secret/i.test(k)) return reject(new Error('WALLET_KEY_MATERIAL_FORBIDDEN'));
          if (k === 'confirmed' || k === 'confirmationToken' || k === 'userApproved') return reject(new Error('WALLET_PAGE_CANNOT_CONFIRM'));
        }
        let bytes = 0;
        try { bytes = JSON.stringify(params).length; } catch { return reject(new Error('WALLET_UNSERIALIZABLE')); }
        if (bytes > 16384) return reject(new Error('WALLET_OVERSIZED'));
      }
      if (pending.size >= MAX_PENDING) return reject(new Error('WALLET_TOO_MANY_PENDING'));
      const id = [...crypto.getRandomValues(new Uint8Array(16))]
        .map((b) => b.toString(16).padStart(2, '0')).join('');
      const timer = setTimeout(() => { if (pending.delete(id)) reject(new Error('WALLET_TIMEOUT')); }, 120000);
      pending.set(id, { resolve, reject, timer });
      window.postMessage({ __katordinals: true, id, method, params }, window.location.origin);
    });
  }
  Object.defineProperty(window, 'katordinals', {
    value: Object.freeze({
      isKatordinalsWallet: true,
      request,
      getAccounts: () => request('kat_getAccounts'),
      lockStatus: () => request('kat_lockStatus'),
      // params must include unblinded summary/recipient/amount/nonce/expiresAt (see PROVIDER-API.md)
      signMessage: (params) => request('kat_signMessage', params),
      signTransaction: (params) => request('kat_signTransaction', params),
    }),
    writable: false, configurable: false,
  });
})();
