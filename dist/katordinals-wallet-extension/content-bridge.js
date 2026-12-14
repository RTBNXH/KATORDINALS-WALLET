// Content bridge: isolated world relay + handshake client. Holds the
// ephemeral session key (never page-visible), makes no trust decisions:
// background derives origin from the browser sender and requires user
// consent in popup.html before this bridge exposes the provider proxy.
// postMessage is NOT encrypted; the HMAC challenge-response authenticates
// this isolated bridge to the background, and every request is
// revalidated background-side, so a forged page message gains nothing.
(() => {
  if (window.top !== window) return; // never inject into embedded frames
  // Inject the unprivileged inpage provider (window.cat / window.katordinals
  // after consent; presence flag + connect entry before it).
  try {
    const s = document.createElement('script');
    s.src = chrome.runtime.getURL('inpage.js');
    s.onload = () => s.remove();
    (document.head || document.documentElement).appendChild(s);
  } catch { /* fail closed: no provider */ }
  const METHODS = new Set(['kat_getAccounts', 'kat_signPsbt', 'kat_lockStatus']);
  const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
  let sessionId = null; // set only after AUTHORIZED consent decision
  const send = (msg) => new Promise((resolve) => {
    try {
      chrome.runtime.sendMessage(msg, (response) => {
        resolve(chrome.runtime.lastError ? { state: 'UNAUTHORIZED', authorized: false } : response);
      });
    } catch { resolve({ state: 'UNAUTHORIZED', authorized: false }); }
  });
  async function handshake(chains) {
    // Ephemeral bridge key generated in the isolated world and registered
    // with the background at BEGIN (chrome.runtime channel only, never
    // page-visible); the ANSWER carries only the proof.
    const keyBytes = crypto.getRandomValues(new Uint8Array(32));
    const begin = await send({ type: 'KAT_HANDSHAKE_BEGIN',
      claimedOrigin: window.location.origin, chains,
      sessionKeyHex: hex(keyBytes) });
    if (!begin || begin.state !== 'CHALLENGE') return begin; // LOCKED / UNAUTHORIZED
    const key = await crypto.subtle.importKey('raw', keyBytes,
      { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const proof = hex(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(
      `KAT-HANDSHAKE|${begin.origin}|${begin.chains.join(',')}|${begin.nonce}`)));
    const answer = await send({ type: 'KAT_HANDSHAKE_ANSWER',
      challengeId: begin.challengeId, proofHex: proof });
    if (!answer || answer.state !== 'PENDING_USER_CONSENT') return answer;
    // Consent is decided in the extension popup (user clicks Connect on
    // the site, then approves in the popup). Poll the single-delivery
    // decision channel; sessionId reaches only this isolated bridge.
    const deadline = Date.now() + 110000;
    while (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 700));
      const polled = await send({ type: 'KAT_CONSENT_POLL', consentId: answer.consentId });
      if (polled && polled.state === 'AUTHORIZED') return polled;
      if (polled && polled.state !== 'PENDING_USER_CONSENT') return polled;
    }
    return { state: 'UNAUTHORIZED', authorized: false };
  }
  // Lock/revoke propagation: any LOCKED/UNAUTHORIZED verdict from the
  // background kills the bridge session and notifies the page, so the
  // portal drops its account instead of showing stale AUTHORIZED.
  const noteLock = (response) => {
    const code = response && (response.state || response.error);
    if (code === 'LOCKED' || code === 'UNAUTHORIZED' || code === 'VAULT_LOCKED') {
      sessionId = null;
      window.postMessage({ __katordinalsLockChanged: true }, window.location.origin);
    }
  };
  window.addEventListener('message', (event) => {
    if (event.source !== window || event.origin !== window.location.origin) return;
    const data = event.data;
    if (!data || typeof data.id !== 'string') return;
    if (data.__katordinalsConnect === true) {
      handshake(Array.isArray(data.chains) ? data.chains : ['kat:regtest']).then((result) => {
        if (result && result.state === 'AUTHORIZED' && typeof result.sessionId === 'string') {
          sessionId = result.sessionId;
          window.postMessage({ __katordinalsExpose: true, // sessionId never leaves isolated bridge (audit fix)
            origin: result.origin, chains: result.chains }, window.location.origin);
        }
        if (!result || result.state !== 'AUTHORIZED') noteLock(result);
        window.postMessage({ __katordinalsResponse: true, id: data.id,
          response: result && result.state === 'AUTHORIZED'
            ? { ok: true, result: { state: 'AUTHORIZED', origin: result.origin, chains: result.chains } }
            : { ok: false, error: (result && result.state) || 'UNAUTHORIZED' } },
          window.location.origin);
      });
      return;
    }
    if (data.__katordinals !== true) return;
    if (!METHODS.has(data.method)) return;
    let bytes = 0;
    try { bytes = JSON.stringify(data).length; } catch { return; }
    if (bytes > 16384) return;
    if (!sessionId) { // provider not authorized: immutable fallback, no traces
      window.postMessage({ __katordinalsResponse: true, id: data.id,
        response: { ok: false, error: 'UNAUTHORIZED' } }, window.location.origin);
      return;
    }
    chrome.runtime.sendMessage(
      { id: data.id, method: data.method, params: data.params, sessionId },
      (response) => {
        if (chrome.runtime.lastError || !response) {
          window.postMessage({ __katordinalsResponse: true, id: data.id,
            response: { ok: false, error: 'UNAUTHORIZED' } }, window.location.origin);
          return;
        }
        noteLock(response);
        window.postMessage({ __katordinalsResponse: true, id: data.id, response },
          window.location.origin);
      });
  });
})();
