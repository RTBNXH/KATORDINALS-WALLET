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
  const METHODS = new Set(['kat_getAccounts', 'kat_signPsbt', 'kat_signMarketPsbt', 'kat_lockStatus',
    'kat_getNetwork', 'kat_getBalance', 'kat_disconnect']);
  const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
  let sessionId = null; // set only after AUTHORIZED consent decision
  let lockNotified = false; // dedupe lock fan-out (no notify loops)
  const send = (msg) => new Promise((resolve) => {
    try {
      chrome.runtime.sendMessage(msg, (response) => {
        resolve(chrome.runtime.lastError ? { state: 'UNAUTHORIZED', authorized: false } : response);
      });
    } catch { resolve({ state: 'UNAUTHORIZED', authorized: false }); }
  });
  // Session resume (auto-reconnect on refresh): the session id is kept
  // by the BACKGROUND in trusted-only chrome.storage.session (content
  // scripts cannot read that store; it holds ONLY bridge resume ids,
  // never seed/material). This bridge loads/stores its own origin's id through
  // origin-validated background messages; never page-visible, cleared
  // on disconnect/lock/browser restart. Background revalidates
  // session + origin before the provider is re-exposed silently.
  const storeSession = async (id) => {
    try { await send({ type: 'KAT_BRIDGE_SESSION_STORE', sessionId: id || null }); }
    catch { /* resume is best-effort; manual connect still works */ }
  };
  (async () => {
    try {
      const got = await send({ type: 'KAT_BRIDGE_SESSION_LOAD' });
      const saved = got && got.ok && got.result && got.result.sessionId;
      if (typeof saved !== 'string' || !saved) return;
      const resumed = await send({ type: 'KAT_SESSION_RESUME', sessionId: saved });
      if (resumed && resumed.state === 'AUTHORIZED') {
        sessionId = saved; lockNotified = false;
        window.postMessage({ __katordinalsExpose: true,
          origin: resumed.origin, chains: resumed.chains }, window.location.origin);
      } else {
        await storeSession(null);
      }
    } catch { /* fail closed: stay unauthorized */ }
  })();
  // Provider events from the background (accountsChanged/networkChanged)
  // relay to the page; payloads are public addresses/network names only.
  try {
    chrome.runtime.onMessage.addListener((msg) => {
      if (!msg || msg.type !== 'KAT_PROVIDER_EVENT') return;
      if (msg.origin !== window.location.origin) return;
      if ((msg.event === 'accountsChanged' && Array.isArray(msg.payload)
        && msg.payload.length === 0) || msg.event === 'vaultLocked') {
        if (sessionId !== null) storeSession(null);
        sessionId = null;
      }
      window.postMessage({ __katordinalsEvent: true,
        event: msg.event, payload: msg.payload,
        locked: msg.locked === true }, window.location.origin);
      if (msg.locked === true) {
        window.postMessage({ __katordinalsLockChanged: true }, window.location.origin);
      }
    });
  } catch { /* no event relay; requests still fail closed */ }
  async function handshake(chains) {
    // Ephemeral bridge key generated in the isolated world and registered
    // with the background at BEGIN (chrome.runtime channel only, never
    // page-visible); the ANSWER carries only the proof.
    // LOCKED: background opened the unlock window; retry BEGIN for up to
    // ~100s so unlock -> consent happens in one flow, no second click.
    let keyBytes, begin;
    const unlockDeadline = Date.now() + 100000;
    for (;;) {
      keyBytes = crypto.getRandomValues(new Uint8Array(32));
      begin = await send({ type: 'KAT_HANDSHAKE_BEGIN',
        claimedOrigin: window.location.origin, chains,
        sessionKeyHex: hex(keyBytes) });
      if (!begin || begin.state !== 'LOCKED' || Date.now() >= unlockDeadline) break;
      await new Promise((r) => setTimeout(r, 1000));
    }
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
      if (sessionId !== null) storeSession(null);
      sessionId = null;
      if (!lockNotified) {
        lockNotified = true;
        window.postMessage({ __katordinalsLockChanged: true }, window.location.origin);
      }
    }
  };
  window.addEventListener('message', (event) => {
    if (event.source !== window || event.origin !== window.location.origin) return;
    const data = event.data;
    if (!data || typeof data.id !== 'string') return;
    if (data.__katordinalsConnect === true) {
      handshake(Array.isArray(data.chains) ? data.chains : ['kat:testnet']).then((result) => { // testnet default
        if (result && result.state === 'AUTHORIZED' && typeof result.sessionId === 'string') {
          sessionId = result.sessionId; lockNotified = false; storeSession(sessionId);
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
    if (bytes > (data.method === 'kat_signPsbt' || data.method === 'kat_signMarketPsbt' ? 131072 : 16384)) return; // inscribe payload b64 cap
    if (!sessionId && data.method !== 'kat_signPsbt') {
      // Provider not authorized: immutable fallback, no traces. Only a
      // PSBT request may reach the background while locked, where it
      // is validated and queued for unlock -> popup approval.
      window.postMessage({ __katordinalsResponse: true, id: data.id,
        response: { ok: false, error: 'UNAUTHORIZED' } }, window.location.origin);
      return;
    }
    chrome.runtime.sendMessage(
      { id: data.id, method: data.method, params: data.params, sessionId },
      async (response) => {
        if (chrome.runtime.lastError || !response) {
          window.postMessage({ __katordinalsResponse: true, id: data.id,
            response: { ok: false, error: 'UNAUTHORIZED' } }, window.location.origin);
          return;
        }
        // Queued while locked, or pending popup approval while
        // unlocked: poll for the single-use decision (approve ->
        // signed PSBT/txHex, reject -> USER_REJECTED) like consent.
        // The page never sees a signed result before explicit
        // approval in the extension popup.
        const pollId = response.queued === true && typeof response.queueId === 'string'
          ? response.queueId
          : response.result && response.result.status === 'PENDING_USER_CONFIRMATION'
            && typeof response.result.requestId === 'string'
            ? response.result.requestId : null;
        if (pollId !== null) {
          const deadline = Date.now() + 110000;
          let decided = null;
          while (Date.now() < deadline) {
            await new Promise((r) => setTimeout(r, 700));
            const polled = await send({ type: 'KAT_QUEUED_POLL', queueId: pollId });
            if (polled && polled.state === 'PENDING') continue;
            decided = polled; break;
          }
          response = decided && typeof decided.ok === 'boolean'
            ? decided : { ok: false, error: 'VAULT_LOCKED' };
        }
        noteLock(response);
        if (data.method === 'kat_disconnect' && response.ok === true) {
          sessionId = null; storeSession(null);
        }
        window.postMessage({ __katordinalsResponse: true, id: data.id, response },
          window.location.origin);
      });
  });
})();
