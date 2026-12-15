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
import { validateMnemonic, normalizeMnemonic, katAddressesForMnemonic, parseKatPath } from './src/kat-core.js';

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
let walletInfo = null;
const PREFS_KEY='katordinals.prefs.v1';
async function loadPrefs(){try{const o=await chrome.storage.local.get(PREFS_KEY);const v=o?.[PREFS_KEY];return {network:['katMain','katTest','katRegtest'].includes(v?.network)?v.network:'katTest',account:Number.isInteger(v?.account)&&v.account>=0&&v.account<1000?v.account:0};}catch{return {network:'katTest',account:0};}}
async function savePrefs(prefs){await chrome.storage.local.set({[PREFS_KEY]:prefs});}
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
const NETWORK_NAMES = { katRegtest: 'regtest', katTest: 'testnet', katMain: 'mainnet-address-only' };
// Provider events fan out to connected tabs only. Payloads carry public
// addresses/network names, never keys or session ids.
function notifyTabs(event, payload, extra = {}) {
  for (const t of handshake.sessionTabs()) {
    try {
      const r = chrome.tabs?.sendMessage(t.tabId,
        { type: 'KAT_PROVIDER_EVENT', event, payload, origin: t.origin, ...extra });
      if (r && typeof r.catch === 'function') r.catch(() => {});
    } catch { /* tab gone; session expiry cleans up */ }
  }
}
function lockAll() {
  notifyTabs('accountsChanged', [], { locked: true }); // before sessions die
  walletInfo = null;
  try { keystore?.lock(); } catch { /* fail closed below */ }
  vault.lock(); handshake.lockAll();
  return { ok: true };
}
// Content scripts may read chrome.storage.session (bridge session
// resume); the session id stays in the isolated world, never the page.
try { chrome.storage.session?.setAccessLevel?.({ accessLevel: 'TRUSTED_AND_UNTRUSTED_CONTEXTS' }); } catch { /* resume degrades to manual connect */ }
// Approval window: MV3 action popups cannot be opened programmatically
// reliably (chrome.action.openPopup is Chrome 127+ and needs a user
// gesture context), so consent/unlock/sign approvals open popup.html in
// a focused chrome.windows popup. Without this the pending consent sat
// invisible until the user happened to click the toolbar icon (live bug
// 2026-12-14). One window, reused+focused; closing it never approves.
let approvalWindowId = null;
try { chrome.windows?.onRemoved?.addListener((id) => { if (id === approvalWindowId) approvalWindowId = null; }); } catch { /* dedupe degrades */ }
async function openApprovalWindow(reason) {
  const url = chrome.runtime.getURL('popup.html?approval=' + encodeURIComponent(reason || 'connect'));
  try {
    if (approvalWindowId !== null && chrome.windows?.update) {
      await chrome.windows.update(approvalWindowId, { focused: true });
      return true;
    }
  } catch { approvalWindowId = null; }
  try {
    const win = await chrome.windows.create({ url, type: 'popup', width: 420, height: 680, focused: true });
    approvalWindowId = win && Number.isInteger(win.id) ? win.id : null;
    return true;
  } catch { /* fall through to action popup */ }
  try { await chrome.action?.openPopup?.(); return true; } catch { return false; }
}
// Signer identity is the real derived KAT Taproot address for BIP39
// vaults. PSBT signature bytes remain simulated/audit-gated in this
// pre-audit test build; kat_signPsbt is still the only signing path.
async function describeMaterial(material) {
  const prefs = await loadPrefs();
  try {
    const parsed = JSON.parse(new TextDecoder().decode(material));
    if (parsed && parsed.v === 2 && parsed.kind === 'bip39' && typeof parsed.mnemonic === 'string') {
      const account = prefs.account;
      const network = prefs.network;
      const addresses = await katAddressesForMnemonic(parsed.mnemonic, {
        passphrase: parsed.bip39Passphrase || '', account, path: parsed.path ? parsed.path.replace(/m\/86'\/3001'\/\d+'/, `m/86'/3001'/${account}'`) : null });
      return { kind:'bip39', network, account, path: addresses[network].path,
        addresses: Object.fromEntries(Object.entries(addresses).map(([k,v])=>[k,v.address])),
        balance:'UNKNOWN' };
    }
  } catch { /* legacy raw material below */ }
  if (material.length === 32) {
    const digest = await crypto.subtle.digest('SHA-256', material);
    return { kind:'legacy-recovery-code', network:'katTest', account:0,
      path:'legacy', addresses:{ katTest:'kat1test' + hex(digest).slice(0,32) }, balance:'UNKNOWN' };
  }
  return null;
}
async function activateSigner() {
  const ks = getKeystore();
  const infoOut = await ks.withUnlockedMaterial(async (material) => describeMaterial(material));
  const info = infoOut && infoOut.ok === true ? infoOut.result : null;
  if (!info) return false;
  walletInfo = info;
  const publicId = info.addresses[info.network];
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
async function saveMaterialAndUnlock({ passphrase, material, replaceExisting }) {
  const existing = await adapter.loadBlob().catch(() => null);
  if (existing && replaceExisting !== true) { zeroize(material); return { ok:false, error:'WALLET_EXISTS' }; }
  lockAll();
  const enc = await encryptVaultMaterial(passphrase, material);
  zeroize(material);
  if (!enc.ok) return { ok:false, error:enc.error };
  await adapter.saveBlob(enc.blob);
  const unlocked = await getKeystore().unlock({ passphrase, operatorConfirmed:true });
  if (!unlocked || unlocked.state !== 'UNLOCKED') return { ok:false, error:'UNLOCK_FAILED' };
  if (!(await activateSigner())) { lockAll(); return { ok:false, error:'UNLOCK_FAILED' }; }
  return { ok:true, result:{ wallet:walletInfo, testOnly:true } };
}
async function createOrImportBip39({ passphrase, mnemonic, bip39Passphrase='', account=0, network='katTest', path=null, replaceExisting }) {
  const phrase = normalizeMnemonic(mnemonic);
  if (!(await validateMnemonic(phrase))) return { ok:false, error:'INVALID_MNEMONIC' };
  let parsedPath;
  try { parsedPath = parseKatPath(path || `m/86'/3001'/${account}'/0/0`); }
  catch { return { ok:false, error:'BAD_DERIVATION_PATH' }; }
  if (!['katMain','katTest','katRegtest'].includes(network)) return { ok:false, error:'BAD_NETWORK' };
  const material = new TextEncoder().encode(JSON.stringify({
    v:2, kind:'bip39', mnemonic:phrase, bip39Passphrase:String(bip39Passphrase||''),
    account:parsedPath.account, network, path:parsedPath.path }));
  await savePrefs({ network, account:parsedPath.account });
  return saveMaterialAndUnlock({ passphrase, material, replaceExisting });
}
async function restoreLegacy({ passphrase, recoveryCodeHex, replaceExisting }) {
  let material;
  try { material = hexToBytes(String(recoveryCodeHex).replace(/[\s-]/g,'')); }
  catch { return { ok:false, error:'BAD_RECOVERY_CODE' }; }
  if (material.length !== 32) { zeroize(material); return { ok:false, error:'BAD_RECOVERY_CODE' }; }
  const out = await saveMaterialAndUnlock({ passphrase, material, replaceExisting });
  if (out.ok) out.result.legacy = true;
  return out;
}
async function createLegacyForCompatibility({ passphrase, replaceExisting }) {
  const material = crypto.getRandomValues(new Uint8Array(32));
  const code = bytesToHex(material);
  const out = await saveMaterialAndUnlock({ passphrase, material, replaceExisting });
  if (out.ok) out.result.recoveryCode = code;
  return out;
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      // Extension UI = our own extension page (toolbar popup OR approval
      // window, which DOES carry sender.tab). Content scripts report the
      // page URL, so the extension-origin URL check is the real gate.
      const fromExtensionUi = sender.id === chrome.runtime.id
        && typeof sender.url === 'string'
        && sender.url.startsWith(chrome.runtime.getURL(''));
      const senderOrigin = sender.origin || (sender.url ? new URL(sender.url).origin : null);
      let topOrigin;
      try { topOrigin = sender.tab?.url ? new URL(sender.tab.url).origin : undefined; } catch { topOrigin = 'invalid'; }
      const embedded = sender.frameId !== 0;

      if (msg && msg.type === 'KAT_HANDSHAKE_BEGIN') {
        const begin = handshake.beginHandshake({
          claimedOrigin: msg.claimedOrigin, senderOrigin,
          chains: msg.chains, embedded, sessionKeyHex: msg.sessionKeyHex,
          tabId: sender.tab?.id });
        // Locked vault: pop the unlock window now; the bridge retries
        // BEGIN while the user unlocks, then consent shows in-window.
        if (begin && begin.state === 'LOCKED' && !embedded) await openApprovalWindow('unlock');
        return sendResponse(begin);
      }
      if (msg && msg.type === 'KAT_HANDSHAKE_ANSWER') {
        const answer = await handshake.answerChallenge({
          challengeId: msg.challengeId,
          proofHex: msg.proofHex, senderOrigin, psbt: msg.psbt });
        if (answer && answer.state === 'PENDING_USER_CONSENT') await openApprovalWindow('connect');
        return sendResponse(answer);
      }
      if (msg && msg.type === 'KAT_SESSION_RESUME') {
        if (fromExtensionUi || embedded) return sendResponse(UNAUTHORIZED_STATE);
        return sendResponse(handshake.touchSession(msg.sessionId, senderOrigin, sender.tab?.id));
      }
      if (msg && msg.type === 'KAT_CONSENT_POLL') {
        if (fromExtensionUi) return sendResponse(UNAUTHORIZED_STATE);
        return sendResponse(handshake.pollConsent({
          consentId: msg.consentId, senderOrigin }));
      }
      const uiTypes = ['KAT_UI_STATE', 'KAT_UI_CREATE', 'KAT_UI_RESTORE',
        'KAT_UI_UNLOCK', 'KAT_UI_IMPORT', 'KAT_UI_SET_PREFS', 'KAT_UI_VIEW_PHRASE', 'KAT_CONSENT_FROM_UI', 'KAT_CONFIRM_FROM_UI',
        'KAT_CANCEL_FROM_UI', 'KAT_LOCK', 'KAT_SYNC_BREAK_STATUS'];
      if (msg && uiTypes.includes(msg.type)) {
        if (!fromExtensionUi) return sendResponse(UNAUTHORIZED_STATE);
        switch (msg.type) {
          case 'KAT_UI_STATE': {
            const blob = await adapter.loadBlob().catch(() => null);
            return sendResponse({ ok: true, result: {
              hasWallet: !!blob, unlocked: !vault.locked,
              pendingConsents: handshake.pendingConsentsForUi(),
              pendingSigns: vault.pendingForUi(), wallet: walletInfo, prefs: await loadPrefs(), testOnly: true } });
          }
          case 'KAT_UI_CREATE':
            return sendResponse(msg.mnemonic
              ? await createOrImportBip39(msg)
              : await createLegacyForCompatibility(msg));
          case 'KAT_UI_IMPORT':
            return sendResponse(await createOrImportBip39(msg));
          case 'KAT_UI_RESTORE':
            return sendResponse(await restoreLegacy({
              passphrase: msg.passphrase, recoveryCodeHex: msg.recoveryCode,
              replaceExisting: msg.replaceExisting }));
          case 'KAT_UI_SET_PREFS': {
            if (vault.locked || !walletInfo || walletInfo.kind !== 'bip39') return sendResponse({ ok:false, error:'VAULT_LOCKED' });
            const prefs = { network: msg.network, account: msg.account };
            if (!['katMain','katTest','katRegtest'].includes(prefs.network)
              || !Number.isInteger(prefs.account) || prefs.account < 0 || prefs.account >= 1000) {
              return sendResponse({ ok:false, error:'BAD_PREFS' });
            }
            const prevNetwork = walletInfo.network;
            await savePrefs(prefs);
            vault.lock(); // signer swap; sessions survive regtest<->testnet
            if (!(await activateSigner())) { lockAll(); return sendResponse({ ok:false, error:'UNLOCK_FAILED' }); }
            if (prefs.network === 'katMain') {
              // Consent covered regtest/testnet only: mainnet address
              // display revokes dApp sessions, accountsChanged [] fires.
              notifyTabs('networkChanged', 'mainnet-address-only');
              notifyTabs('accountsChanged', []);
              handshake.lockAll(); handshake.unlock();
            } else {
              if (prefs.network !== prevNetwork) {
                notifyTabs('networkChanged', NETWORK_NAMES[prefs.network]);
              }
              notifyTabs('accountsChanged', [walletInfo.addresses[walletInfo.network]]);
            }
            return sendResponse({ ok:true, result:{ wallet:walletInfo } });
          }
          case 'KAT_UI_VIEW_PHRASE': {
            const unlocked = await getKeystore().unlock({
              passphrase: msg.passphrase, operatorConfirmed:true });
            if (!unlocked || unlocked.state !== 'UNLOCKED') return sendResponse({ ok:false, error:'UNLOCK_FAILED' });
            const out = await getKeystore().withUnlockedMaterial(async (material) => {
              try {
                const parsed = JSON.parse(new TextDecoder().decode(material));
                if (parsed?.kind === 'bip39') return { kind:'bip39', mnemonic:parsed.mnemonic };
              } catch { /* legacy below */ }
              if (material.length === 32) return { kind:'legacy-recovery-code', recoveryCode:bytesToHex(material) };
              return null;
            });
            if (!out?.ok || !out.result) return sendResponse({ ok:false, error:'UNLOCK_FAILED' });
            if (!(await activateSigner())) { lockAll(); return sendResponse({ ok:false, error:'UNLOCK_FAILED' }); }
            return sendResponse({ ok:true, result:out.result });
          }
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
      if (msg.method === 'kat_getNetwork') {
        return sendResponse({ ok: true, result: {
          network: NETWORK_NAMES[walletInfo?.network] ?? 'testnet' } });
      }
      if (msg.method === 'kat_getBalance') {
        // No gateway/indexer is connected: UNKNOWN, never invented.
        return sendResponse({ ok: true, result: {
          confirmed: null, unconfirmed: null, total: null, unknown: true } });
      }
      if (msg.method === 'kat_disconnect') {
        const out = handshake.revokeSession(msg.sessionId, senderOrigin);
        return sendResponse(out.authorized === false && out.state === 'DISCONNECTED'
          ? { ok: true, result: { disconnected: true, origin: out.origin } }
          : { ok: false, error: 'UNAUTHORIZED' });
      }
      const result = await vault.handlePageMessage(
        { id: msg.id, method: msg.method, params: msg.params },
        { origin: senderOrigin, topOrigin, frameId: sender.frameId, embedded });
      if (result && result.result && result.result.status === 'PENDING_USER_CONFIRMATION') {
        await openApprovalWindow('sign');
      }
      sendResponse(result);
    } catch {
      sendResponse(UNAUTHORIZED_STATE);
    }
  })();
  return true;
});
