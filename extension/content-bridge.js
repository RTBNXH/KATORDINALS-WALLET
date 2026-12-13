// Content bridge: unprivileged relay. Holds no keys, makes no trust decisions.
// Forwards page provider requests to background; background derives origin itself.
(() => {
  if (window.top !== window) return; // never inject into embedded frames (clickjacking surface)
  window.addEventListener('message', (event) => {
    if (event.source !== window) return;
    const data = event.data;
    if (!data || data.__katordinals !== true || typeof data.id !== 'string') return;
    chrome.runtime.sendMessage({ id: data.id, method: data.method, params: data.params }, (response) => {
      window.postMessage({ __katordinalsResponse: true, id: data.id, response }, window.location.origin);
    });
  });
})();
