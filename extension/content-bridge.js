// Content bridge: unprivileged relay. Holds no keys, makes no trust decisions.
// Forwards page provider requests to background; background derives origin itself.
(() => {
  if (window.top !== window) return; // never inject into embedded frames (clickjacking surface)
  const METHODS = new Set(['kat_getAccounts', 'kat_signMessage', 'kat_signTransaction', 'kat_lockStatus']);
  window.addEventListener('message', (event) => {
    if (event.source !== window || event.origin !== window.location.origin) return;
    const data = event.data;
    if (!data || data.__katordinals !== true || typeof data.id !== 'string') return;
    if (!METHODS.has(data.method)) return;
    let bytes = 0;
    try { bytes = JSON.stringify(data).length; } catch { return; }
    if (bytes > 16384) return;
    chrome.runtime.sendMessage({ id: data.id, method: data.method, params: data.params }, (response) => {
      if (chrome.runtime.lastError) {
        window.postMessage({ __katordinalsResponse: true, id: data.id, response: { ok: false, error: 'WALLET_UNAVAILABLE' } }, window.location.origin);
        return;
      }
      window.postMessage({ __katordinalsResponse: true, id: data.id, response }, window.location.origin);
    });
  });
})();
