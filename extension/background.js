// Background service worker: the ONLY context that may hold keys / sign.
// Page messages arrive via content bridge; confirmation only from extension UI.
// Provider exposure is gated by the authorization handshake: exact origin
// allowlist + nonce challenge-response HMAC (isolated bridge) + explicit
// user consent in popup.html. Locked/revoked => immutable LOCKED /
// UNAUTHORIZED, no error traces. Bypass probes emit a Nexus treasury
// sync-break signal (stasis visual only; consensus untouched).
import { Vault } from './src/vault.js';
import { HandshakeAuthority, LOCKED_STATE, UNAUTHORIZED_STATE } from './src/handshake.js';

const vault = new Vault();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const unhex = (h) => new Uint8Array(h.match(/../g).map((b) => parseInt(b, 16)));
let lastSyncBreak = null;
const handshake = new HandshakeAuthority({
  mac: async (keyHex, message) => {
    const key = await crypto.subtle.importKey('raw', unhex(keyHex),
      { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return hex(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(message)));
  },
  randomHex: (bytes) => hex(crypto.getRandomValues(new Uint8Array(bytes))),
  onSyncBreak: (signal) => { lastSyncBreak = signal; },
});
const AUTO_LOCK_MS = 5 * 60 * 1000;
let lockTimer = null;
function armAutoLock() {
  clearTimeout(lockTimer);
  lockTimer = setTimeout(() => { vault.lock(); handshake.lockAll(); }, AUTO_LOCK_MS);
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      const fromExtensionUi = sender.id === chrome.runtime.id && !sender.tab;
      const senderOrigin = sender.origin || (sender.url ? new URL(sender.url).origin : null);
      let topOrigin;
      try { topOrigin = sender.tab?.url ? new URL(sender.tab.url).origin : undefined; } catch { topOrigin = 'invalid'; }
      const embedded = sender.frameId !== 0;

      // Handshake steps arrive via the isolated content bridge only.
      if (msg && msg.type === 'KAT_HANDSHAKE_BEGIN') {
        return sendResponse(handshake.beginHandshake({
          claimedOrigin: msg.claimedOrigin, senderOrigin,
          chains: msg.chains, embedded,
          sessionKeyHex: msg.sessionKeyHex }));
      }
      if (msg && msg.type === 'KAT_HANDSHAKE_ANSWER') {
        return sendResponse(await handshake.answerChallenge({
          challengeId: msg.challengeId,
          proofHex: msg.proofHex, senderOrigin, psbt: msg.psbt }));
      }
      if (msg && msg.type === 'KAT_CONSENT_FROM_UI') {
        if (!fromExtensionUi) return sendResponse(UNAUTHORIZED_STATE);
        armAutoLock();
        return sendResponse(handshake.decideConsent(msg.consentId,
          { userApproved: msg.userApproved === true, fromExtensionUi }));
      }
      if (msg && msg.type === 'KAT_CONFIRM_FROM_UI') {
        if (!fromExtensionUi) return sendResponse({ ok: false, error: 'CONFIRM_UI_ONLY' });
        armAutoLock();
        return sendResponse(await vault.confirmFromExtensionUi(msg.requestId, { userApproved: msg.userApproved === true }));
      }
      if (msg && msg.type === 'KAT_CANCEL_FROM_UI') {
        if (!fromExtensionUi) return sendResponse({ ok: false, error: 'CANCEL_UI_ONLY' });
        return sendResponse(vault.cancelFromExtensionUi(msg.requestId));
      }
      if (msg && msg.type === 'KAT_LOCK') {
        if (!fromExtensionUi) return sendResponse({ ok: false, error: 'LOCK_UI_ONLY' });
        handshake.lockAll();
        return sendResponse(vault.lock());
      }
      if (msg && msg.type === 'KAT_SYNC_BREAK_STATUS') {
        if (!fromExtensionUi) return sendResponse(UNAUTHORIZED_STATE);
        return sendResponse({ ok: true, result: { syncBreak: lastSyncBreak } });
      }
      // Provider request: authorized session required before anything else.
      const auth = handshake.authorizeRequest({
        sessionId: msg && msg.sessionId, senderOrigin,
        chain: msg && msg.params && msg.params.chainId
          ? String(msg.params.chainId).replace('kat-', 'kat:') : undefined });
      if (!auth.authorized) return sendResponse(auth); // LOCKED / UNAUTHORIZED, no traces
      const result = await vault.handlePageMessage(
        { id: msg.id, method: msg.method, params: msg.params },
        { origin: senderOrigin, topOrigin, frameId: sender.frameId, embedded });
      sendResponse(result);
    } catch {
      sendResponse(UNAUTHORIZED_STATE);
    }
  })();
  return true; // async response
});

// Production unlock flow lives in core/src/keystore-unlock.js (operator-
// confirmed, PBKDF2-HMAC-SHA256 pinned at 600,000, AES-256-GCM blob from
// chrome.storage.local, material in private-field memory only, zero-fill
// on lock/timeout). It is NOT yet wired to popup passphrase UI or a signer
// here — that wiring plus external audit gate any real-key use. When wired,
// handshake.unlock() is called alongside keystore unlock, extension UI only.
