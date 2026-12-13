// KATORDINALS portal provider (unprivileged). Stub for portal index.html integration:
// the portal may ONLY request; it never stores/processes keys and cannot confirm.
// Signing confirmation happens exclusively in extension UI.
(() => {
  if (window.katordinals) return;
  const pending = new Map();
  window.addEventListener('message', (event) => {
    if (event.source !== window || event.origin !== window.location.origin) return;
    const d = event.data;
    if (!d || d.__katordinalsResponse !== true) return;
    const entry = pending.get(d.id);
    if (!entry) return;
    pending.delete(d.id);
    if (d.response && d.response.ok) entry.resolve(d.response.result);
    else entry.reject(new Error((d.response && d.response.error) || 'WALLET_REJECTED'));
  });
  function request(method, params) {
    return new Promise((resolve, reject) => {
      const id = [...crypto.getRandomValues(new Uint8Array(16))]
        .map((b) => b.toString(16).padStart(2, '0')).join('');
      pending.set(id, { resolve, reject });
      setTimeout(() => { if (pending.delete(id)) reject(new Error('WALLET_TIMEOUT')); }, 120000);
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
