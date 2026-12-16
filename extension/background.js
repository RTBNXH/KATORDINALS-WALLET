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
import {
  AUTO_LOCK_ALARM, AUTO_LOCK_OPTIONS, HEARTBEAT_MS, PendingRequestQueue,
  autoLockDeadline, autoLockLabel, autoLockTimeoutMs, bootRoute,
  createTouchDebouncer, isExpired, normalizeAutoLock, sanitizePublicState,
} from './src/vault-lifecycle.js';
import { validatePsbtPacket } from './src/psbt-packet.js';
import { isOriginAllowed } from './src/origin.js';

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
const CONNECTED_SITES_KEY='katordinals.connectedSites.v1';
// Lifecycle state (memory only; a service-worker restart starts locked).
// autoLockMinutes persists in prefs (default 15; existing vaults/prefs
// without the field normalize to the default, nothing is wiped).
let autoLockMinutes=15;
let lastActiveAt=null;
const pendingQueue=new PendingRequestQueue();
const touchDebouncer=createTouchDebouncer({});
// Separated state: a legacy katMain pref is coerced to KAT Testnet
// (tkat1, the default) and rewritten; no mainnet state is carried over.
async function loadPrefs(){try{const o=await chrome.storage.local.get(PREFS_KEY);const v=o?.[PREFS_KEY];const prefs={network:['katTest','katRegtest'].includes(v?.network)?v.network:'katTest',account:Number.isInteger(v?.account)&&v.account>=0&&v.account<1000?v.account:0,autoLockMinutes:normalizeAutoLock(v?.autoLockMinutes)};autoLockMinutes=prefs.autoLockMinutes;if(v&&(v.network!==prefs.network||v.autoLockMinutes!==prefs.autoLockMinutes))await chrome.storage.local.set({[PREFS_KEY]:prefs}).catch(()=>{});return prefs;}catch{return {network:'katTest',account:0,autoLockMinutes};}}
async function savePrefs(patch){const prefs={...(await loadPrefs()),...patch};prefs.autoLockMinutes=normalizeAutoLock(prefs.autoLockMinutes);autoLockMinutes=prefs.autoLockMinutes;await chrome.storage.local.set({[PREFS_KEY]:prefs});return prefs;}
// Connected sites persist separately from sessions: the list survives
// lock (so Settings can show/disconnect them) while live sessions die
// on lock. Origins+chains only, never session ids or account data.
async function loadConnectedSites(){try{const o=await chrome.storage.local.get(CONNECTED_SITES_KEY);const v=o?.[CONNECTED_SITES_KEY];return Array.isArray(v)?v.filter(x=>x&&typeof x.origin==='string').map(x=>({origin:x.origin,chains:Array.isArray(x.chains)?x.chains:[],connectedAt:x.connectedAt??null,lastConnectedAt:x.lastConnectedAt??null})):[];}catch{return[];}}
async function saveConnectedSites(sites){await chrome.storage.local.set({[CONNECTED_SITES_KEY]:sites});}
async function recordConnectedSite(origin,chains){const sites=await loadConnectedSites();const now=Date.now();const found=sites.find(x=>x.origin===origin);if(found){found.chains=chains;found.lastConnectedAt=now;}else sites.push({origin,chains,connectedAt:now,lastConnectedAt:now});await saveConnectedSites(sites);}
async function removeConnectedSite(origin){await saveConnectedSites((await loadConnectedSites()).filter(x=>x.origin!==origin));}
// Kill the bridge session-resume key for an origin (same key the
// content bridge stores), so a refresh can never resurrect a revoked
// site even if its tab missed the accountsChanged [] event.
async function clearBridgeSession(origin){try{await chrome.storage.session?.remove('katordinals.session.'+origin);}catch{/* shell */}}
loadPrefs().catch(()=>{});
function getKeystore() {
  if (!keystore) {
    keystore = new KeystoreUnlock({
      storageAdapter: adapter,
      onLock: () => lockVault('keystore-timeout'),
    });
  }
  return keystore;
}
// --- Auto-lock transports (dual redundancy) ---
// Extension: chrome.alarms deadline + chrome.idle OS-lock hook, plus
// timestamp validation first on every message (below). Shells without
// alarms (desktop/Android): 5s heartbeat interval here + the popup's
// visibilitychange revalidation. 0 = lock on wallet-window close
// (popup port disconnect / shell hidden); 'never' = manual/OS lock only.
let heartbeatTimer=null;
function scheduleAutoLockAlarm(){
  try{
    if(!chrome.alarms?.create) return;
    const deadline=autoLockDeadline(lastActiveAt,autoLockMinutes);
    if(deadline===null||vault.locked){chrome.alarms.clear?.(AUTO_LOCK_ALARM);return;}
    chrome.alarms.create(AUTO_LOCK_ALARM,{when:deadline});
  }catch{/* heartbeat + timestamp validation still apply */}
}
function startHeartbeat(){
  if(heartbeatTimer!==null) return;
  heartbeatTimer=setInterval(()=>{validateExpiryFirst();},HEARTBEAT_MS);
  if(heartbeatTimer&&typeof heartbeatTimer.unref==='function')heartbeatTimer.unref();
}
function stopHeartbeat(){if(heartbeatTimer!==null){clearInterval(heartbeatTimer);heartbeatTimer=null;}}
// User activity extends the session (debounced 5s). dApp polling and
// popup state polls deliberately do NOT touch: only unlock, approvals,
// settings changes and real UI interaction count.
function touchSession(force=false){
  if(vault.locked) return false;
  if(!force&&!touchDebouncer.touch()) return false;
  lastActiveAt=Date.now();
  try{getKeystore().applyAutoLock(autoLockTimeoutMs(autoLockMinutes),lastActiveAt);}catch{/* lock paths fail closed */}
  scheduleAutoLockAlarm();startHeartbeat();
  return true;
}
// Timestamp validation FIRST: an expired session locks before any
// account data, consent, or signing path can run.
function validateExpiryFirst(){
  if(!vault.locked&&isExpired(Date.now(),lastActiveAt,autoLockMinutes)){
    lockVault('auto-lock-expired');return true;
  }
  return false;
}
try{chrome.alarms?.onAlarm?.addListener((alarm)=>{if(alarm?.name===AUTO_LOCK_ALARM)validateExpiryFirst();});}catch{/* no alarms in shell */}
try{chrome.idle?.onStateChanged?.addListener((state)=>{if(state==='locked')lockVault('os-locked');});}catch{/* no idle in shell */}
// 0-minute setting: lock when the last wallet window closes.
const uiPorts=new Set();
try{chrome.runtime?.onConnect?.addListener((port)=>{
  if(port?.name!=='kat-ui')return;
  uiPorts.add(port);
  port.onDisconnect?.addListener(()=>{uiPorts.delete(port);
    if(uiPorts.size===0&&autoLockMinutes===0&&!vault.locked)lockVault('window-closed');});
});}catch{/* no ports in shell/sandbox */}
const NETWORK_NAMES = { katRegtest: 'regtest', katTest: 'testnet' }; // no mainnet name exists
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
function lockVault(reason='manual') {
  // dApps hear vaultLocked + accountsChanged [] before sessions die.
  notifyTabs('vaultLocked', { locked: true, reason }, { locked: true });
  notifyTabs('accountsChanged', [], { locked: true });
  walletInfo = null;
  lastActiveAt = null;
  touchDebouncer.reset();
  stopHeartbeat();
  try { chrome.alarms?.clear?.(AUTO_LOCK_ALARM); } catch { /* shell */ }
  // Queued (not yet approved) requests survive lock to be approved
  // after unlock; one already awaiting approval is decided locked.
  pendingQueue.failAwaitingApproval({ ok:false, error:'VAULT_LOCKED' });
  try { keystore?.lock(); } catch { /* fail closed below */ }
  vault.lock(); handshake.lockAll();
  // Session storage holds bridge session ids: clear it on every lock.
  try { const r=chrome.storage.session?.clear?.(); if(r&&r.catch)r.catch(()=>{}); } catch { /* shell shim separates session store */ }
  return { ok: true };
}
function lockAll() { return lockVault('manual'); }
// After unlock, queued dApp requests route to their approval screen:
// connect entries clear (the bridge retry raises the consent prompt),
// PSBT entries replay into the vault pending-sign prompt and their
// confirm/reject result is delivered single-use via KAT_QUEUED_POLL.
async function processQueueAfterUnlock(){
  for(const entry of pendingQueue.drainForApproval()){
    if(entry.kind==='connect'){pendingQueue.remove(entry.id);continue;}
    const replay=await vault.handlePageMessage(
      {id:entry.id,method:'kat_signPsbt',params:{packet:entry.packet}},
      {origin:entry.origin,topOrigin:entry.origin,frameId:0,embedded:false});
    if(!(replay&&replay.ok&&replay.result?.status==='PENDING_USER_CONFIRMATION')){
      pendingQueue.decide(entry.id,replay&&replay.ok?replay:{ok:false,error:replay?.error||'VAULT_LOCKED'});
    }
  }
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
      path:'legacy', addresses:{ katTest:'tkat1test' + hex(digest).slice(0,32) }, balance:'UNKNOWN' };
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
  touchSession(true);
  await processQueueAfterUnlock();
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
  if (!['katTest','katRegtest'].includes(network)) return { ok:false, error:'BAD_NETWORK' }; // katMain rejected on create/import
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
      validateExpiryFirst(); // expired -> lock before any account data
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
        if (vault.locked) {
          // Queue the connect (allowlisted top-frame origins only) and
          // open Unlock with the pending badge; the bridge retries
          // BEGIN, so unlock routes straight to the consent approval.
          const claimed = msg.claimedOrigin;
          if (!embedded && claimed && claimed === senderOrigin
            && isOriginAllowed(senderOrigin)
            && Array.isArray(msg.chains) && msg.chains.length
            && msg.chains.every((c) => ['kat:regtest','kat:testnet'].includes(c))) {
            const q = pendingQueue.enqueue({ id: 'connect:' + senderOrigin,
              kind: 'connect', origin: senderOrigin, chains: msg.chains });
            await openApprovalWindow('unlock');
            return sendResponse({ state: 'LOCKED', authorized: false,
              queued: q.ok === true, pendingCount: pendingQueue.count });
          }
          return sendResponse({ state: 'LOCKED', authorized: false });
        }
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
      if (msg && msg.type === 'KAT_QUEUED_POLL') {
        if (fromExtensionUi || embedded) return sendResponse(UNAUTHORIZED_STATE);
        return sendResponse(pendingQueue.poll(msg.queueId, senderOrigin));
      }
      if (msg && msg.type === 'KAT_CONSENT_POLL') {
        if (fromExtensionUi) return sendResponse(UNAUTHORIZED_STATE);
        return sendResponse(handshake.pollConsent({
          consentId: msg.consentId, senderOrigin }));
      }
      const uiTypes = ['KAT_UI_STATE', 'KAT_UI_CREATE', 'KAT_UI_RESTORE',
        'KAT_UI_UNLOCK', 'KAT_UI_IMPORT', 'KAT_UI_SET_PREFS', 'KAT_UI_VIEW_PHRASE', 'KAT_CONSENT_FROM_UI', 'KAT_CONFIRM_FROM_UI',
        'KAT_CANCEL_FROM_UI', 'KAT_LOCK', 'KAT_SYNC_BREAK_STATUS',
        'KAT_UI_TOUCH', 'KAT_UI_SET_AUTOLOCK', 'KAT_UI_DISCONNECT_ALL',
        'KAT_UI_DISCONNECT_SITE', 'KAT_UI_RECORD_DESKTOP_SITE'];
      if (msg && uiTypes.includes(msg.type)) {
        if (!fromExtensionUi) return sendResponse(UNAUTHORIZED_STATE);
        switch (msg.type) {
          case 'KAT_UI_STATE': {
            // Sanitized public state only: no secrets ever reach UI state.
            const blob = await adapter.loadBlob().catch(() => null);
            const prefs = await loadPrefs();
            return sendResponse({ ok: true, result: sanitizePublicState({
              hasWallet: !!blob, unlocked: !vault.locked,
              route: bootRoute({ hasVault: !!blob, unlocked: !vault.locked }),
              pendingConsents: handshake.pendingConsentsForUi(),
              pendingSigns: vault.pendingForUi(),
              pendingRequests: pendingQueue.listForUi(),
              pendingRequestCount: pendingQueue.count,
              wallet: vault.locked ? null : walletInfo, prefs,
              autoLockMinutes, autoLockLabel: autoLockLabel(autoLockMinutes),
              lastActiveAt, autoLockDeadline: autoLockDeadline(lastActiveAt, autoLockMinutes),
              connectedSites: await loadConnectedSites(), testOnly: true }) });
          }
          case 'KAT_UI_TOUCH': {
            if (vault.locked) return sendResponse({ ok:false, error:'VAULT_LOCKED' });
            touchSession();
            return sendResponse({ ok:true, result:{ lastActiveAt,
              autoLockDeadline: autoLockDeadline(lastActiveAt, autoLockMinutes) } });
          }
          case 'KAT_UI_SET_AUTOLOCK': {
            if (!AUTO_LOCK_OPTIONS.includes(msg.autoLockMinutes)) {
              return sendResponse({ ok:false, error:'BAD_AUTOLOCK' });
            }
            await savePrefs({ autoLockMinutes: msg.autoLockMinutes });
            if (!vault.locked) touchSession(true); // new deadline from now
            return sendResponse({ ok:true, result:{ autoLockMinutes,
              autoLockLabel: autoLockLabel(autoLockMinutes),
              autoLockDeadline: autoLockDeadline(lastActiveAt, autoLockMinutes) } });
          }
          case 'KAT_UI_DISCONNECT_ALL': {
            notifyTabs('accountsChanged', [], { locked: false });
            handshake.disconnectAll();
            pendingQueue.clear();
            await saveConnectedSites([]);
            try { const r=chrome.storage.session?.clear?.(); if(r&&r.catch)r.catch(()=>{}); } catch { /* shell */ }
            return sendResponse({ ok:true, result:{ connectedSites: [] } });
          }
          case 'KAT_UI_DISCONNECT_SITE': {
            const origin = typeof msg.origin === 'string' ? msg.origin : null;
            if (!origin) return sendResponse({ ok:false, error:'BAD_ORIGIN' });
            // Revocation never requires unlock: this runs locked too
            // (sessions already dead then; the persisted site list,
            // queued requests and bridge resume key still die here).
            for (const t of handshake.sessionTabs().filter((x) => x.origin === origin)) {
              try { const r=chrome.tabs?.sendMessage(t.tabId,
                { type:'KAT_PROVIDER_EVENT', event:'accountsChanged', payload:[], origin, locked:false });
                if (r&&r.catch) r.catch(()=>{}); } catch { /* tab gone */ }
            }
            handshake.revoke(origin);
            pendingQueue.removeOrigin(origin);
            await clearBridgeSession(origin);
            await removeConnectedSite(origin);
            return sendResponse({ ok:true, result:{ connectedSites: await loadConnectedSites() } });
          }
          case 'KAT_UI_RECORD_DESKTOP_SITE': {
            // Desktop-connect approval (shared shell): record the exact
            // allowlisted origin so Settings lists it and Disconnect
            // revokes it like any extension-connected site.
            const origin = typeof msg.origin === 'string' ? msg.origin : null;
            const chains = Array.isArray(msg.chains) ? msg.chains : [];
            if (!origin || !isOriginAllowed(origin) || !chains.length
              || chains.some((c) => !['kat:regtest','kat:testnet'].includes(c))) {
              return sendResponse({ ok:false, error:'BAD_ORIGIN' });
            }
            await recordConnectedSite(origin, chains);
            return sendResponse({ ok:true, result:{ connectedSites: await loadConnectedSites() } });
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
            if (!['katTest','katRegtest'].includes(prefs.network) // katMain rejected on set
              || !Number.isInteger(prefs.account) || prefs.account < 0 || prefs.account >= 1000) {
              return sendResponse({ ok:false, error:'BAD_PREFS' });
            }
            const prevNetwork = walletInfo.network;
            await savePrefs(prefs);
            vault.lock(); // signer swap; sessions survive regtest<->testnet
            if (!(await activateSigner())) { lockAll(); return sendResponse({ ok:false, error:'UNLOCK_FAILED' }); }
            if (prefs.network !== prevNetwork) {
              notifyTabs('networkChanged', NETWORK_NAMES[prefs.network]);
            }
            notifyTabs('accountsChanged', [walletInfo.addresses[walletInfo.network]]);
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
          case 'KAT_CONSENT_FROM_UI': {
            touchSession(true);
            const decided = handshake.decideConsent(msg.consentId,
              { userApproved: msg.userApproved === true, fromExtensionUi });
            if (decided && decided.state === 'AUTHORIZED') {
              await recordConnectedSite(decided.origin, [...decided.chains]);
            }
            return sendResponse(decided);
          }
          case 'KAT_CONFIRM_FROM_UI': {
            touchSession(true);
            const confirmed = await vault.confirmFromExtensionUi(msg.requestId,
              { userApproved: msg.userApproved === true });
            if (pendingQueue.get(msg.requestId)) pendingQueue.decide(msg.requestId, confirmed);
            return sendResponse(confirmed);
          }
          case 'KAT_CANCEL_FROM_UI': {
            const cancelled = vault.cancelFromExtensionUi(msg.requestId);
            if (pendingQueue.get(msg.requestId)) {
              pendingQueue.decide(msg.requestId, { ok:false, error:'USER_REJECTED' });
            }
            return sendResponse(cancelled);
          }
          case 'KAT_LOCK':
            return sendResponse(lockAll());
          case 'KAT_SYNC_BREAK_STATUS':
            return sendResponse({ ok: true, result: { syncBreak: lastSyncBreak } });
          default:
            return sendResponse(UNAUTHORIZED_STATE);
        }
      }
      if (msg && msg.method === 'kat_signPsbt' && vault.locked) {
        // Queue a validated PSBT while locked (connect/PSBT only;
        // message-signing/send methods never queue). Packet is
        // validated now and again on replay after unlock; approval
        // still happens in the popup, result polls single-use.
        if (embedded || !isOriginAllowed(senderOrigin)
          || (topOrigin !== undefined && topOrigin !== senderOrigin)) {
          return sendResponse(UNAUTHORIZED_STATE);
        }
        // Queue-after-lock is for previously consented sites only: a
        // disconnected (or never-connected) origin cannot queue, so
        // revocation holds even while the vault is locked.
        if (!(await loadConnectedSites()).some((x) => x.origin === senderOrigin)) {
          return sendResponse(UNAUTHORIZED_STATE);
        }
        const payload = validatePsbtPacket(msg.params && msg.params.packet, Date.now());
        if (!payload.ok) return sendResponse(payload);
        const q = pendingQueue.enqueue({ id: msg.id, kind: 'psbt',
          origin: senderOrigin, packet: msg.params.packet,
          summary: payload.fields.summary });
        if (!q.ok) return sendResponse({ ok:false, error:q.error });
        await openApprovalWindow('unlock');
        return sendResponse({ ok:false, error:'VAULT_LOCKED', queued:true,
          queueId: msg.id, pendingCount: pendingQueue.count });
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
        if (out && out.state === 'DISCONNECTED') {
          pendingQueue.removeOrigin(out.origin);
          await clearBridgeSession(out.origin);
          await removeConnectedSite(out.origin);
        }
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
