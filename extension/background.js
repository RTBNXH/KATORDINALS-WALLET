// Background service worker: the ONLY context that may hold keys / sign.
// Pre-audit, testnet/regtest only, NO real funds. Onboarding creates or
// restores a TEST recovery code, encrypted at rest (PBKDF2 600k ->
// AES-256-GCM, chrome.storage.local). Unlock is operator-confirmed from
// popup only; material lives in KeystoreUnlock private memory, zero-fill
// on lock/timeout. Signing method is kat_signPsbt only (PSBT packet
// barrier in vault). Provider exposure gated by handshake + popup consent.
import { Vault } from './src/vault.js';
import { HandshakeAuthority, UNAUTHORIZED_STATE } from './src/handshake.js';
import { KeystoreUnlock } from '../core/src/keystore-unlock.js';
import {
  createChromeStorageLocalAdapter, encryptVaultMaterial, zeroize,
} from '../core/src/vault-storage.js';
import { bytesToHex, hexToBytes } from '../core/src/bytes.js';

const vault = new Vault();
const hex = (buf) => bytesToHex(new Uint8Array(buf));
let lastSyncBreak = null;
const handshake = new HandshakeAuthority({
  mac: async (keyHex, message) => {
    const key = await crypto.subtle.importKey('raw', hexToBytes(keyHex),
      { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return hex(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(message)));
  },
  randomHex: (bytes) => hex(crypto.getRandomValues(new Uint8Array(bytes))),
  onSyncBreak: (signal) => { lastSyncBreak = signal; },
});
const adapter = createChromeStorageLocalAdapter(chrome);
let keystore = null;
function getKeystore() {
  if (!keystore) {
    keystore = new KeystoreUnlock({
      storageAdapter: adapter,
      onLock: () => { vault.lock(); handshake.lockAll(); },
    });
  }
  return keystore;
}
const AUTO_LOCK_MS = 5 * 60 * 1000;
let lockTimer = null;
function armAutoLock() {
  clearTimeout(lockTimer);
  lockTimer = setTimeout(() => lockAll(), AUTO_LOCK_MS);
}
function lockAll() {
  try { keystore?.lock(); } catch { /* fail closed below */ }
  vault.lock(); handshake.lockAll();
  return { ok: true };
}
// Signer derived from unlocked material: HMAC over the PSBT canonical,
// labelled simulated. Real KAT signing is audit-gated; no mainnet.
async function activateSigner() {
  const ks = getKeystore();
  // withUnlockedMaterial returns a frozen { ok, result } wrapper (or a
  // LOCKED/UNAUTHORIZED state) — unwrap, never treat it as the result.
  const idOut = await ks.withUnlockedMaterial(async (material) => {
    const digest = await crypto.subtle.digest('SHA-256', material);
    return 'kat1test' + hex(digest).slice(0, 32);
  });
  const publicId = idOut && idOut.ok === true ? idOut.result : null;
  if (!publicId || typeof publicId !== 'string') return false;
  const signer = {
    publicId,
    sign: async (canonical) => {
      const sigOut = await ks.withUnlockedMaterial(async (material) => {
        const key = await crypto.subtle.importKey('raw', material,
          { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
        return 'SIMULATED-' + hex(await crypto.subtle.sign(
          'HMAC', key, new TextEncoder().encode(canonical)));
      });
      const sig = sigOut && sigOut.ok === true ? sigOut.result : null;
      if (typeof sig !== 'string') throw new Error('LOCKED');
      return sig;
    },
  };
  if (!vault.unlockWithEphemeralSigner(signer).ok) return false;
  handshake.unlock();
  armAutoLock();
  return true;
}
async function createOrRestore({ passphrase, recoveryCodeHex }) {
  // Account switch: replacing the vault material revokes every existing
  // dApp session + pending sign first, so a session authorized for the
  // old account can never read/sign with the new signer.
  lockAll();
  let material;
  if (recoveryCodeHex) {
    try { material = hexToBytes(String(recoveryCodeHex).replace(/[\s-]/g, '')); }
    catch { return { ok: false, error: 'BAD_RECOVERY_CODE' }; }
    if (material.length !== 32) { zeroize(material); return { ok: false, error: 'BAD_RECOVERY_CODE' }; }
  } else {
    material = crypto.getRandomValues(new Uint8Array(32));
  }
  const enc = await encryptVaultMaterial(passphrase, material);
  if (!enc.ok) { zeroize(material); return { ok: false, error: enc.error }; }
  await adapter.saveBlob(enc.blob);
  const code = bytesToHex(material);
  zeroize(material);
  const unlocked = await getKeystore().unlock({ passphrase, operatorConfirmed: true });
  if (!unlocked || unlocked.state !== 'UNLOCKED') return { ok: false, error: 'UNLOCK_FAILED' };
  if (!(await activateSigner())) { lockAll(); return { ok: false, error: 'UNLOCK_FAILED' }; }
  // Recovery code returned once, extension UI only. TEST material:
  // never fund it, never reuse elsewhere.
  return { ok: true, result: { recoveryCode: code, testOnly: true } };
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      const fromExtensionUi = sender.id === chrome.runtime.id && !sender.tab;
      const senderOrigin = sender.origin || (sender.url ? new URL(sender.url).origin : null);
      let topOrigin;
      try { topOrigin = sender.tab?.url ? new URL(sender.tab.url).origin : undefined; } catch { topOrigin = 'invalid'; }
      const embedded = sender.frameId !== 0;

      if (msg && msg.type === 'KAT_HANDSHAKE_BEGIN') {
        return sendResponse(handshake.beginHandshake({
          claimedOrigin: msg.claimedOrigin, senderOrigin,
          chains: msg.chains, embedded, sessionKeyHex: msg.sessionKeyHex }));
      }
      if (msg && msg.type === 'KAT_HANDSHAKE_ANSWER') {
        return sendResponse(await handshake.answerChallenge({
          challengeId: msg.challengeId,
          proofHex: msg.proofHex, senderOrigin, psbt: msg.psbt }));
      }
      if (msg && msg.type === 'KAT_CONSENT_POLL') {
        if (fromExtensionUi) return sendResponse(UNAUTHORIZED_STATE);
        return sendResponse(handshake.pollConsent({
          consentId: msg.consentId, senderOrigin }));
      }
      const uiTypes = ['KAT_UI_STATE', 'KAT_UI_CREATE', 'KAT_UI_RESTORE',
        'KAT_UI_UNLOCK', 'KAT_CONSENT_FROM_UI', 'KAT_CONFIRM_FROM_UI',
        'KAT_CANCEL_FROM_UI', 'KAT_LOCK', 'KAT_SYNC_BREAK_STATUS'];
      if (msg && uiTypes.includes(msg.type)) {
        if (!fromExtensionUi) return sendResponse(UNAUTHORIZED_STATE);
        switch (msg.type) {
          case 'KAT_UI_STATE': {
            const blob = await adapter.loadBlob().catch(() => null);
            return sendResponse({ ok: true, result: {
              hasWallet: !!blob, unlocked: !vault.locked,
              pendingConsents: handshake.pendingConsentsForUi(),
              pendingSigns: vault.pendingForUi(), testOnly: true } });
          }
          case 'KAT_UI_CREATE':
            return sendResponse(await createOrRestore({ passphrase: msg.passphrase }));
          case 'KAT_UI_RESTORE':
            return sendResponse(await createOrRestore({
              passphrase: msg.passphrase, recoveryCodeHex: msg.recoveryCode }));
          case 'KAT_UI_UNLOCK': {
            const unlocked = await getKeystore().unlock({
              passphrase: msg.passphrase, operatorConfirmed: true });
            if (!unlocked || unlocked.state !== 'UNLOCKED') {
              return sendResponse({ ok: false, error: 'UNLOCK_FAILED' });
            }
            if (!(await activateSigner())) { lockAll(); return sendResponse({ ok: false, error: 'UNLOCK_FAILED' }); }
            return sendResponse({ ok: true });
          }
          case 'KAT_CONSENT_FROM_UI':
            armAutoLock();
            return sendResponse(handshake.decideConsent(msg.consentId,
              { userApproved: msg.userApproved === true, fromExtensionUi }));
          case 'KAT_CONFIRM_FROM_UI':
            armAutoLock();
            return sendResponse(await vault.confirmFromExtensionUi(msg.requestId,
              { userApproved: msg.userApproved === true }));
          case 'KAT_CANCEL_FROM_UI':
            return sendResponse(vault.cancelFromExtensionUi(msg.requestId));
          case 'KAT_LOCK':
            return sendResponse(lockAll());
          case 'KAT_SYNC_BREAK_STATUS':
            return sendResponse({ ok: true, result: { syncBreak: lastSyncBreak } });
          default:
            return sendResponse(UNAUTHORIZED_STATE);
        }
      }
      const auth = handshake.authorizeRequest({
        sessionId: msg && msg.sessionId, senderOrigin,
        chain: msg && msg.params && msg.params.packet && msg.params.packet.chainId
          ? String(msg.params.packet.chainId).replace('kat-', 'kat:') : undefined });
      if (!auth.authorized) return sendResponse(auth);
      const result = await vault.handlePageMessage(
        { id: msg.id, method: msg.method, params: msg.params },
        { origin: senderOrigin, topOrigin, frameId: sender.frameId, embedded });
      sendResponse(result);
    } catch {
      sendResponse(UNAUTHORIZED_STATE);
    }
  })();
  return true;
});
