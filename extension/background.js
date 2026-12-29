// Background service worker: the ONLY context that may hold keys / sign.
// Pre-audit, testnet/regtest only, NO real funds. Onboarding creates or
// restores a TEST recovery code, encrypted at rest (PBKDF2 600k ->
// AES-256-GCM, chrome.storage.local). Unlock is operator-confirmed from
// popup only; material lives in KeystoreUnlock private memory, zero-fill
// on lock/timeout. Signing method is kat_signPsbt only (PSBT packet
// barrier in vault). Provider exposure gated by handshake + popup consent.
import { Vault, marketParamsToPacket } from './src/vault.js';
import { HandshakeAuthority, UNAUTHORIZED_STATE } from './src/handshake.js';
import { KeystoreUnlock } from '../core/src/keystore-unlock.js';
import {
  createChromeStorageLocalAdapter, encryptVaultMaterial, zeroize,
} from '../core/src/vault-storage.js';
import { bytesToHex, hexToBytes } from '../core/src/bytes.js';
import { validateMnemonic, normalizeMnemonic, katAddressesForMnemonic, parseKatPath, parseBip86Path, bip86Path, createKatTestnetTaprootSigner, walletNetworkAddresses, createTaprootSigner } from './src/kat-core.js';
import { normalizeUiNetwork, isSelectableNetwork, uiNetwork } from './src/networks.js';
import { fetchEsploraAddressState, broadcastEsploraTx } from './src/esplora.js';
import { buildBtcTestnetSend, signBtcTestnetSend } from './src/btc-send.js';
import { signForgePsbt, prepareForgePsbt, signTransferPsbt, prepareTransferPsbt, signRuneTransferPsbt, prepareRuneTransferPsbt } from './src/forge-psbt.js';
import { signMarketPsbt, prepareMarketPsbt } from './src/market-psbt.js';
import { buildTransferPacket, parseKatAmount, buildRuneTransferPacket, parseRuneDisplayAmount } from './src/transfer.js';
import { fetchGatewayPortfolio, broadcastSignedTx, requireValueGate } from './src/gateway.js';
import { classifyUtxo, hasClassificationEvidence } from '../core/src/kat-utxo-swaps.js';
import {
  AUTO_LOCK_ALARM, AUTO_LOCK_OPTIONS, DEFAULT_AUTO_LOCK_MINUTES,
  HEARTBEAT_MS, PendingRequestQueue,
  autoLockDeadline, autoLockLabel, autoLockTimeoutMs, bootRoute,
  createTouchDebouncer, isExpired, normalizeAutoLock, normalizeDisplayMode,
  sanitizePublicState, sidePanelSupported,
} from './src/vault-lifecycle.js';
import { validatePsbtPacket, isTestnetTaprootAddress } from './src/psbt-packet.js';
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
let activeSignerFns = null; // internal Send signer (memory only)
let activeBtcSignerFns = null; // Bitcoin Testnet send signer (memory only)
let pendingBtcSend = null; // {id,built,account,expiresAt} — single-use
let pendingInternalSend = null; // {id,packet,summary,account,expiresAt}
let pendingInternalMarket = null; // desktop sign-market {id,fields,summary,account,expiresAt}
const PREFS_KEY='katordinals.prefs.v1';
const CONNECTED_SITES_KEY='katordinals.connectedSites.v1';
// Lifecycle state (memory only; a service-worker restart starts locked).
// autoLockMinutes persists in prefs (default 15; existing vaults/prefs
// without the field normalize to the default, nothing is wiped).
let autoLockMinutes=DEFAULT_AUTO_LOCK_MINUTES; // pref default: 15
let displayMode='popup';
let lastActiveAt=null;
const pendingQueue=new PendingRequestQueue();
const touchDebouncer=createTouchDebouncer({});
// Separated state: a legacy katMain pref is coerced to KAT Testnet
// (tkat1, the default) and rewritten; no mainnet state is carried over.

// KAT-2026-011/022: fresh witness-bound gate before any KAT signing
// (send / market buy-list-cancel / dapp PSBT). Broadcast re-gates
// inside broadcastSignedTx. Blocked = nothing signed.
async function valueGateBlock() {
  if (walletInfo?.network !== 'katTest') return null; // regtest: no gateway
  try {
    const { gate } = await requireValueGate({});
    return gate.allowed ? null : gate.reason;
  } catch (e) { return 'gateway probe failed: ' + (e?.message || e); }
}


// KAT-2026-015: packet cardinal inputs cross-checked against the
// indexer portfolio. Unflagged inputs that are Rare KAT (API: rare-sat)/KatRune/domain/
// inscription-bearing, unclassified (no classification evidence), or
// unknown to the indexer block signing. Flagged inscribed/locked
// inputs are the intentional asset/rune inputs and stay exempt.
async function packetProtectedBlock(inputs, account) {
  const cardinal = (Array.isArray(inputs) ? inputs : [])
    .filter((i) => i && !i.inscribed && !i.locked);
  if (!cardinal.length) return null;
  const pf = await fetchGatewayPortfolio({ address: account })
    .catch(() => null);
  if (!pf?.ok || !pf.portfolio)
    return 'indexer portfolio unreachable — UTXO classification unknown';
  if (pf.portfolio.utxosTruncated)
    return 'indexer UTXO list truncated — classification incomplete';
  const byOutpoint = new Map((pf.portfolio.utxos || [])
    .filter((u) => u && /^[0-9a-f]{64}$/.test(u.txid ?? ''))
    .map((u) => [u.txid + ':' + u.vout, u]));
  const assetOutpoints = new Set([
    ...(pf.portfolio.runeOutpoints || []).map((o) => o.txid + ':' + o.vout),
    ...(pf.portfolio.inscriptions || [])
      .filter((i) => i.location)
      .map((i) => i.location.txid + ':' + i.location.vout),
  ]);
  for (const i of cardinal) {
    const op = i.txid + ':' + i.vout;
    if (assetOutpoints.has(op))
      return 'input ' + op + ' carries a rune/inscription';
    const u = byOutpoint.get(op);
    if (!u) return 'input ' + op + ' unknown to indexer (unclassified)';
    if (!hasClassificationEvidence(u))
      return 'input ' + op + ' unclassified by indexer';
    if (classifyUtxo({ ...u, amountSat: u.valueSat }) !== 'cardinal')
      return 'input ' + op + ' is protected (Rare KAT/asset/unclassified)';
  }
  return null;
}

async function loadPrefs(){try{const o=await chrome.storage.local.get(PREFS_KEY);const v=o?.[PREFS_KEY];const prefs={network:['katTest','katRegtest'].includes(v?.network)?v.network:'katTest',account:Number.isInteger(v?.account)&&v.account>=0&&v.account<1000?v.account:0,autoLockMinutes:normalizeAutoLock(v?.autoLockMinutes),displayMode:normalizeDisplayMode(v?.displayMode),uiNetwork:normalizeUiNetwork(v?.uiNetwork),katCoin:[1,3001].includes(v?.katCoin)?v.katCoin:null};autoLockMinutes=prefs.autoLockMinutes;displayMode=prefs.displayMode;if(v&&(v.network!==prefs.network||v.autoLockMinutes!==prefs.autoLockMinutes||v.displayMode!==prefs.displayMode||v.uiNetwork!==prefs.uiNetwork))await chrome.storage.local.set({[PREFS_KEY]:prefs}).catch(()=>{});return prefs;}catch{return {network:'katTest',account:0,autoLockMinutes,displayMode,uiNetwork:'katTest',katCoin:null};}}
async function savePrefs(patch){const prefs={...(await loadPrefs()),...patch};prefs.autoLockMinutes=normalizeAutoLock(prefs.autoLockMinutes);prefs.displayMode=normalizeDisplayMode(prefs.displayMode);autoLockMinutes=prefs.autoLockMinutes;displayMode=prefs.displayMode;await chrome.storage.local.set({[PREFS_KEY]:prefs});return prefs;}
// Display mode: 'popup' (toolbar popup) or 'sidepanel' (sidebar stays
// open beside the page — sign without leaving YouTube/the dApp).
// Unsupported browsers (no chrome.sidePanel) fall back to popup.
async function applyDisplayMode(){
  if(!sidePanelSupported(chrome))return false;
  try{
    await chrome.sidePanel.setOptions?.({path:'popup.html',enabled:true});
    await chrome.sidePanel.setPanelBehavior({openPanelOnActionClick:displayMode==='sidepanel'});
    return true;
  }catch{return false;}
}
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
loadPrefs().then(()=>applyDisplayMode()).catch(()=>{});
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
// User activity extends the idle auto-lock deadline (UI touches
// debounced 5s; approve/sign/final touches are forced). dApp polling,
// site-triggered prepare, and popup state polls deliberately do NOT
// touch: only unlock, user approvals/decisions, settings changes and
// real UI interaction count. Each touch re-arms the keystore timer
// and reschedules the chrome.alarms deadline (manifest: "alarms").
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
// --- No seed/material caching in chrome.storage.session ---
// Unlocked material lives ONLY in this worker's memory. A worker
// restart therefore starts locked and asks for the password again;
// that is the accepted security tradeoff (a sealed record with its
// key beside it in session storage is not a real boundary).
// Migration: older builds sealed material under this key — wipe any
// leftover record on every worker start, never read it back.
const LEGACY_SESSION_VAULT_KEY='katordinals.sessionVault.v1';
try{const r=chrome.storage.session?.remove?.(LEGACY_SESSION_VAULT_KEY);
  if(r&&r.catch)r.catch(()=>{});}catch{/* shell */}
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
  activeSignerFns = null;
  activeBtcSignerFns = null;
  pendingBtcSend = null;
  pendingInternalSend = null;
  pendingInternalMarket = null;
  lastActiveAt = null;
  touchDebouncer.reset();
  stopHeartbeat();
  try { chrome.alarms?.clear?.(AUTO_LOCK_ALARM); } catch { /* shell */ }
  // Queued (not yet approved) requests survive lock to be approved
  // after unlock; one already awaiting approval is decided locked.
  pendingQueue.failAwaitingApproval({ ok:false, error:'VAULT_LOCKED' });
  try { keystore?.lock(); } catch { /* fail closed below */ }
  vault.lock(); handshake.lockAll();
  // Session storage holds bridge session ids (never seed/material):
  // clear it on every lock, legacy sealed record included.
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
// chrome.storage.session holds ONLY bridge session-resume ids (never
// seed/material), and is TRUSTED contexts only: content scripts/pages
// can never read it. Bridge ids move through background messages
// (KAT_BRIDGE_SESSION_LOAD/STORE), origin-validated below.
try { chrome.storage.session?.setAccessLevel?.({ accessLevel: 'TRUSTED_CONTEXTS' }); } catch { /* older browser: bridge resume degrades, vault unaffected */ }
// Approval window: MV3 action popups cannot be opened programmatically
// reliably (chrome.action.openPopup is Chrome 127+ and needs a user
// gesture context), so consent/unlock/sign approvals open popup.html in
// a focused chrome.windows popup. Without this the pending consent sat
// invisible until the user happened to click the toolbar icon (live bug
// 2026-12-14). One window, reused+focused; closing it never approves.
let approvalWindowId = null;
try { chrome.windows?.onRemoved?.addListener((id) => { if (id === approvalWindowId) approvalWindowId = null; }); } catch { /* dedupe degrades */ }
async function openApprovalWindow(reason, tabId) {
  // Side-panel mode: approvals open in the sidebar beside the current
  // page (no leaving YouTube/the dApp). chrome.sidePanel.open needs a
  // tab/window id and may require a user gesture — any failure falls
  // back to the approval popup window below, never to silent approval.
  if (displayMode === 'sidepanel' && sidePanelSupported(chrome)
    && typeof chrome.sidePanel.open === 'function') {
    try {
      await chrome.sidePanel.open(Number.isInteger(tabId) ? { tabId } : {});
      return true;
    } catch { /* fall through to popup window */ }
  }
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
// vaults. FORGE v2 packets get real testnet Taproot key-path PSBT
// signatures (explicit popup approval only, never broadcast here);
// legacy v1 packet signatures remain simulated/audit-gated.
// kat_signPsbt is still the only signing path.
async function describeMaterial(material) {
  const prefs = await loadPrefs();
  try {
    const parsed = JSON.parse(new TextDecoder().decode(material));
    if (parsed && parsed.v === 2 && parsed.kind === 'bip39' && typeof parsed.mnemonic === 'string') {
      const account = prefs.account;
      const network = prefs.network;
      // katAddressesForMnemonic speaks coin-3001 paths only; a stored
      // coin-1 path must not be passed to it (it would throw and lock
      // the vault out) — account-only derivation covers that map,
      // and the coin-1 addresses come from walletNetworkAddresses.
      const legacyPath = parsed.path && /\/3001'\//.test(parsed.path)
        ? parsed.path.replace(/m\/86'\/3001'\/\d+'/, `m/86'/3001'/${account}'`) : null;
      const addresses = await katAddressesForMnemonic(parsed.mnemonic, {
        passphrase: parsed.bip39Passphrase || '', account, path: legacyPath });
      // Network selector addresses (2026-12-26): KAT coin 1 primary,
      // KAT coin 3001 legacy (detected/labelled), Bitcoin Testnet
      // coin 1 — all from the same seed. The ACTIVE KAT testnet
      // address follows the vault's own coin type: vaults created
      // before coin-1 (no coinType in material) keep their legacy
      // 3001 address — never silently switched; new vaults store
      // coinType 1 and open on the primary address.
      let stored = null;
      try { stored = parsed.path ? parseBip86Path(parsed.path) : null; } catch { stored = null; }
      const change = stored?.change ?? 0, index = stored?.index ?? 0;
      const netAddrs = await walletNetworkAddresses(parsed.mnemonic, {
        passphrase: parsed.bip39Passphrase || '', account, change, index });
      // Active KAT coin (hotfix 0.5.1): the user's account-switcher
      // choice in prefs wins over the vault's stored coin type, so a
      // restored legacy wallet can open on coin 1 (and back) without
      // rewriting the encrypted material. No pref = the vault's own
      // coin type: pre-0.5.0 vaults (no coinType) stay legacy 3001,
      // new vaults stay coin 1 — byte-for-byte as before.
      const activeCoin = prefs.katCoin ?? (parsed.coinType === 1 ? 1 : 3001);
      const activeKat = activeCoin === 1 ? netAddrs.katTestPrimary : netAddrs.katTestLegacy;
      const out = { kind:'bip39', network, account,
        path: network === 'katTest' ? activeKat.path : addresses[network].path,
        addresses: Object.fromEntries(Object.entries(addresses).map(([k,v])=>[k,v.address])),
        balance:'UNKNOWN' };
      out.addresses.katTest = activeKat.address;
      out.addresses.btcTest = netAddrs.btcTest.address;
      out.katCoin = { activeCoinType: activeCoin,
        primary: { address: netAddrs.katTestPrimary.address, path: netAddrs.katTestPrimary.path, coinType: 1 },
        legacy: { address: netAddrs.katTestLegacy.address, path: netAddrs.katTestLegacy.path, coinType: 3001 } };
      out.btcTest = { address: netAddrs.btcTest.address, path: netAddrs.btcTest.path, coinType: 1 };
      out.uiNetwork = prefs.uiNetwork;
      return out;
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
    // FORGE etch/inscribe commit/reveal: real Taproot signing, KAT
    // TESTNET ONLY. Only a BIP39 vault on the testnet account gets
    // this function at all; regtest/legacy signers fail closed in
    // the vault before any approval prompt. The mnemonic is read
    // inside withUnlockedMaterial and the derived key lives only in
    // the kat-core signer closure, destroyed after one signature.
    ...(info.kind === 'bip39' && info.network === 'katTest' ? (() => {
      // prepare (pre-prompt commit derivation/economics) and sign
      // share the one-shot signer closure; keys destroyed after each.
      const withForgeSigner = async (fn) => {
        const out = await ks.withUnlockedMaterial(async (material) => {
          const parsed = JSON.parse(new TextDecoder().decode(material));
          if (!parsed || parsed.kind !== 'bip39' || typeof parsed.mnemonic !== 'string') {
            throw new Error('FORGE_SIGNER_UNAVAILABLE');
          }
          // Coin-1 vaults sign with the generic signer at their
          // primary path; legacy vaults keep the original coin-3001
          // signer and stored path, byte for byte.
          const forgeSigner = info.katCoin?.activeCoinType === 1
            ? await createTaprootSigner(parsed.mnemonic, {
                passphrase: parsed.bip39Passphrase || '',
                derivation: 'katTestPrimary', account: info.account,
                change: parseBip86Path(info.katCoin.primary.path).change,
                index: parseBip86Path(info.katCoin.primary.path).index })
            : await createKatTestnetTaprootSigner(parsed.mnemonic, {
                passphrase: parsed.bip39Passphrase || '', account: info.account,
                path: info.path });
          try {
            if (forgeSigner.address !== publicId) throw new Error('FORGE_SIGNER_UNAVAILABLE');
            return await fn(forgeSigner);
          } catch (e) {
            // Prepare AND sign errors are refused operations with a
            // specific code — neither locks the session. Prepare is
            // site-triggerable before approval (a bad packet must
            // not DoS the unlock); a failed sign after approval must
            // not demand the password again either. The error is
            // returned, not thrown through withUnlockedMaterial.
            const code = e && /^[A-Z][A-Z0-9_]{2,60}$/.test(e.message ?? '')
              ? e.message : 'FORGE_SIGNER_FAILED';
            return { __forgeError: code };
          } finally { forgeSigner.destroy(); }
        });
        if (!out || out.ok !== true) throw new Error('FORGE_SIGNER_UNAVAILABLE');
        if (out.result && out.result.__forgeError) {
          throw new Error(out.result.__forgeError);
        }
        return out.result;
      };
      const fns = {
        prepareForgePsbt: (fields) => withForgeSigner(
          (s) => prepareForgePsbt(fields, s)),
        signForgePsbt: (fields) =>
          withForgeSigner((s) => signForgePsbt(fields, s)),
        prepareTransferPsbt: (fields) => withForgeSigner(
          (s) => prepareTransferPsbt(fields, s)),
        signTransferPsbt: (fields) =>
          withForgeSigner((s) => signTransferPsbt(fields, s)),
        prepareRuneTransferPsbt: (fields) => withForgeSigner(
          (s) => prepareRuneTransferPsbt(fields, s)),
        signRuneTransferPsbt: (fields) =>
          withForgeSigner((s) => signRuneTransferPsbt(fields, s)),
        prepareMarketPsbt: (fields) => withForgeSigner(
          (s) => prepareMarketPsbt(fields, s)),
        signMarketPsbt: (fields) =>
          withForgeSigner((s) => signMarketPsbt(fields, s)),
      };
      activeSignerFns = fns;
      return fns;
    })() : {}),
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
  // Bitcoin Testnet signer (network selector): same seed, BIP86
  // coin 1, tb1p. One-shot closure per sign; keys destroyed after.
  // Available for every BIP39 vault regardless of the KAT network
  // pref — the UI network (prefs.uiNetwork) decides which surface
  // the popup shows, never which keys exist.
  activeBtcSignerFns = info.kind === 'bip39' && info.btcTest ? {
    signBtcTestnetSend: async (built) => {
      const out = await getKeystore().withUnlockedMaterial(async (material) => {
        const parsed = JSON.parse(new TextDecoder().decode(material));
        if (!parsed || parsed.kind !== 'bip39' || typeof parsed.mnemonic !== 'string') {
          throw new Error('BTC_SIGNER_UNAVAILABLE');
        }
        const btcSigner = await createTaprootSigner(parsed.mnemonic, {
          passphrase: parsed.bip39Passphrase || '', derivation: 'btcTest',
          account: info.account,
          change: parseBip86Path(info.btcTest.path).change,
          index: parseBip86Path(info.btcTest.path).index });
        try {
          if (btcSigner.address !== info.btcTest.address) {
            throw new Error('BTC_SIGNER_UNAVAILABLE');
          }
          return await signBtcTestnetSend(built, btcSigner);
        } finally { btcSigner.destroy(); }
      });
      if (!out || out.ok !== true) throw new Error('BTC_SIGNER_UNAVAILABLE');
      return out.result;
    },
  } : null;
  if (!vault.unlockWithEphemeralSigner(signer).ok) return false;
  handshake.unlock();
  // Unlock persists in worker memory only (no storage.session seed
  // cache): popup close/reopen keeps it inside the auto-lock window,
  // a worker restart starts locked.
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
async function createOrImportBip39({ passphrase, mnemonic, bip39Passphrase='', account=0, network='katTest', path=null, coinType=null, replaceExisting }) {
  const phrase = normalizeMnemonic(mnemonic);
  if (!(await validateMnemonic(phrase))) return { ok:false, error:'INVALID_MNEMONIC' };
  let parsedPath;
  // New wallets default to the coin-1 PRIMARY path. An explicitly
  // supplied coin-3001 path is a legacy import: it is honoured and
  // stored as coinType 3001, so the vault opens on its legacy
  // address (labelled) instead of being silently switched. The
  // restore picker (0.5.1) passes coinType when no explicit path is
  // given — a restored phrase opens on the account the user picked.
  try { parsedPath = parseBip86Path(path
    || bip86Path([1,3001].includes(coinType) ? coinType : 1, account)); }
  catch { return { ok:false, error:'BAD_DERIVATION_PATH' }; }
  if (!['katTest','katRegtest'].includes(network)) return { ok:false, error:'BAD_NETWORK' }; // katMain rejected on create/import
  const material = new TextEncoder().encode(JSON.stringify({
    v:2, kind:'bip39', mnemonic:phrase, bip39Passphrase:String(bip39Passphrase||''),
    account:parsedPath.account, network, path:parsedPath.path,
    coinType:parsedPath.coinType }));
  await savePrefs({ network, account:parsedPath.account,
    katCoin:parsedPath.coinType });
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
      // No session restore: a restarted worker is locked (material
      // is never cached in storage.session). Expiry validation runs
      // first on the live in-memory session.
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
            await openApprovalWindow('unlock', sender.tab?.id);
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
        if (begin && begin.state === 'LOCKED' && !embedded) await openApprovalWindow('unlock', sender.tab?.id);
        return sendResponse(begin);
      }
      if (msg && msg.type === 'KAT_HANDSHAKE_ANSWER') {
        const answer = await handshake.answerChallenge({
          challengeId: msg.challengeId,
          proofHex: msg.proofHex, senderOrigin, psbt: msg.psbt });
        if (answer && answer.state === 'PENDING_USER_CONSENT') await openApprovalWindow('connect', sender.tab?.id);
        return sendResponse(answer);
      }
      if (msg && (msg.type === 'KAT_BRIDGE_SESSION_LOAD'
        || msg.type === 'KAT_BRIDGE_SESSION_STORE')) {
        // Bridge resume ids are background-mediated now that
        // storage.session is trusted-only. Origin is derived from the
        // browser sender, allowlisted top-frame only; an origin can
        // only ever load/store its OWN resume id.
        if (fromExtensionUi || embedded || !isOriginAllowed(senderOrigin)
          || (topOrigin !== undefined && topOrigin !== senderOrigin)) {
          return sendResponse(UNAUTHORIZED_STATE);
        }
        const key = 'katordinals.session.' + senderOrigin;
        if (msg.type === 'KAT_BRIDGE_SESSION_LOAD') {
          const got = await chrome.storage.session?.get(key).catch(() => null);
          const saved = got?.[key];
          return sendResponse({ ok: true, result: {
            sessionId: typeof saved === 'string' && saved ? saved : null } });
        }
        if (typeof msg.sessionId === 'string' && msg.sessionId) {
          await chrome.storage.session?.set({ [key]: msg.sessionId });
        } else {
          await chrome.storage.session?.remove(key);
        }
        return sendResponse({ ok: true });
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
        'KAT_UI_TOUCH', 'KAT_UI_SET_AUTOLOCK', 'KAT_UI_SET_DISPLAY_MODE', 'KAT_UI_DISCONNECT_ALL',
        'KAT_UI_DISCONNECT_SITE', 'KAT_UI_RECORD_DESKTOP_SITE',
        'KAT_UI_SEND_PREPARE', 'KAT_UI_SEND_CONFIRM', 'KAT_UI_SEND_CANCEL',
        'KAT_UI_SET_UI_NETWORK',
        'KAT_UI_SET_KAT_ACCOUNT',
        'KAT_UI_BTC_SEND_PREPARE', 'KAT_UI_BTC_SEND_CONFIRM', 'KAT_UI_BTC_SEND_CANCEL',
        'KAT_UI_MARKET_PREPARE', 'KAT_UI_MARKET_CONFIRM', 'KAT_UI_MARKET_CANCEL'];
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
              displayMode, sidePanelSupported: sidePanelSupported(chrome),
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
          case 'KAT_UI_SET_DISPLAY_MODE': {
            if (!['popup','sidepanel'].includes(msg.displayMode)) {
              return sendResponse({ ok:false, error:'BAD_DISPLAY_MODE' });
            }
            if (msg.displayMode === 'sidepanel' && !sidePanelSupported(chrome)) {
              return sendResponse({ ok:false, error:'SIDEPANEL_UNSUPPORTED',
                result:{ displayMode, sidePanelSupported:false } });
            }
            await savePrefs({ displayMode: msg.displayMode });
            const applied = await applyDisplayMode();
            touchSession(true);
            return sendResponse({ ok:true, result:{ displayMode,
              sidePanelSupported: sidePanelSupported(chrome), applied } });
          }
          case 'KAT_UI_DISCONNECT_ALL': {
            touchSession(true);
            notifyTabs('accountsChanged', [], { locked: false });
            handshake.disconnectAll();
            pendingQueue.clear();
            const priorSites = await loadConnectedSites();
            await saveConnectedSites([]);
            // Remove bridge resume ids only: disconnect-all must not
            // lock the vault (in-memory unlock stays open).
            for (const site of priorSites) await clearBridgeSession(site.origin);
            return sendResponse({ ok:true, result:{ connectedSites: [] } });
          }
          case 'KAT_UI_DISCONNECT_SITE': {
            touchSession(true);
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
          case 'KAT_UI_SET_UI_NETWORK': {
            // Network selector (DeWayn 2026-12-26): switching must
            // actually work. Only LIVE networks are selectable —
            // locked/not-configured rows are refused here, not just
            // greyed in the UI. The choice persists in prefs
            // (non-secret). A switch cancels any in-flight send
            // draft on either network, with the cancellation
            // reported so the UI can show the notice.
            if (!isSelectableNetwork(msg.uiNetwork)) {
              return sendResponse({ ok:false, error:'NETWORK_NOT_SELECTABLE',
                detail:'That network is NOT LIVE in this build and cannot be selected.' });
            }
            const prev = await loadPrefs();
            const changed = prev.uiNetwork !== msg.uiNetwork;
            const cancelledDrafts = [];
            if (changed && pendingInternalSend) { pendingInternalSend = null; cancelledDrafts.push('kat'); }
            if (changed && pendingBtcSend) { pendingBtcSend = null; cancelledDrafts.push('btc'); }
            await savePrefs({ uiNetwork: msg.uiNetwork });
            if (walletInfo) walletInfo.uiNetwork = msg.uiNetwork;
            touchSession(true);
            return sendResponse({ ok:true, result:{ uiNetwork: msg.uiNetwork,
              changed, cancelledDrafts,
              network: uiNetwork(msg.uiNetwork) } });
          }
          case 'KAT_UI_SET_KAT_ACCOUNT': {
            // KAT account switcher (hotfix 0.5.1): both derivations
            // of the vault's seed always exist (coin 1 primary +
            // coin 3001 legacy); the switcher picks which one is
            // ACTIVE — address, balance, portfolio and the signing
            // path all follow it. Stored as a prefs override, so
            // the encrypted material is never rewritten and a
            // pre-0.5.0 vault keeps working byte-for-byte. Signer
            // is rebuilt exactly like a prefs change.
            if (vault.locked || !walletInfo || walletInfo.kind !== 'bip39'
                || !walletInfo.katCoin) {
              return sendResponse({ ok:false, error:'VAULT_LOCKED' });
            }
            if (![1, 3001].includes(msg.coinType)) {
              return sendResponse({ ok:false, error:'BAD_COIN_TYPE' });
            }
            if (msg.coinType === walletInfo.katCoin.activeCoinType) {
              return sendResponse({ ok:true, result:{ wallet:walletInfo,
                changed:false } });
            }
            await savePrefs({ katCoin: msg.coinType });
            vault.lock(); // signer swap; sessions survive
            if (!(await activateSigner())) { lockAll(); return sendResponse({ ok:false, error:'UNLOCK_FAILED' }); }
            notifyTabs('accountsChanged', [walletInfo.addresses[walletInfo.network]]);
            touchSession(true);
            return sendResponse({ ok:true, result:{ wallet:walletInfo,
              changed:true } });
          }
          case 'KAT_UI_BTC_SEND_PREPARE': {
            // Bitcoin Testnet send: build from LIVE Esplora UTXOs
            // for the tb1p address only. Nothing signed here — the
            // popup reviews the exact send, a separate CONFIRM
            // signs + broadcasts. KAT UTXOs are never consulted.
            if (vault.locked || !walletInfo || walletInfo.kind !== 'bip39'
                || !walletInfo.btcTest || !activeBtcSignerFns) {
              return sendResponse({ ok:false, error:'VAULT_LOCKED' });
            }
            touchSession(true);
            const account = walletInfo.btcTest.address;
            const amountSat = parseKatAmount(msg.amountBtc);
            if (amountSat === null) {
              return sendResponse({ ok:false, error:'BAD_AMOUNT',
                detail:'Enter an amount like 0.001 (max 8 decimals).' });
            }
            const feeRateSatPerVb = Number(msg.feeRateSatPerVb ?? 1);
            const st = await fetchEsploraAddressState({ address: account });
            if (!st.ok || !st.utxos) {
              return sendResponse({ ok:false, error:'ESPLORA_UNREACHABLE',
                detail:'Bitcoin Testnet data unreachable (' + (st.error || 'UNKNOWN')
                  + ') — nothing signed.' });
            }
            let built;
            try {
              built = buildBtcTestnetSend({ account,
                destination: String(msg.destination || '').trim(),
                amountSat, feeRateSatPerVb, utxos: st.utxos });
            } catch (e) {
              return sendResponse({ ok:false,
                error: e.code || 'BTC_SEND_PREPARE_FAILED',
                detail: e.detail || 'Send preparation failed — nothing signed.' });
            }
            const id = hex(crypto.getRandomValues(new Uint8Array(16)));
            pendingBtcSend = { id, built, account,
              expiresAt: Date.now() + 300000 };
            touchSession(true);
            return sendResponse({ ok:true, result: {
              sendId: id, network: 'btcTest',
              destination: built.destination, amountSat: built.amountSat,
              feeSat: built.feeSat, vsize: built.vsize,
              feeRateSatPerVb: built.feeRateSatPerVb,
              changeSat: built.changeSat, expiresAt: pendingBtcSend.expiresAt,
              balanceSat: st.balanceSat, providerLabel: st.providerLabel } });
          }
          case 'KAT_UI_BTC_SEND_CANCEL': {
            touchSession(true);
            if (pendingBtcSend && msg.sendId === pendingBtcSend.id) {
              pendingBtcSend = null;
            }
            return sendResponse({ ok:true, result:{ cancelled:true } });
          }
          case 'KAT_UI_BTC_SEND_CONFIRM': {
            const pending = pendingBtcSend;
            pendingBtcSend = null; // single-use, whatever happens
            if (!pending || msg.sendId !== pending.id) {
              return sendResponse({ ok:false, error:'NO_PENDING_SEND' });
            }
            if (vault.locked || !activeBtcSignerFns || !walletInfo
                || walletInfo.btcTest?.address !== pending.account) {
              return sendResponse({ ok:false, error:'VAULT_LOCKED' });
            }
            if (pending.expiresAt <= Date.now()) {
              return sendResponse({ ok:false, error:'PAYLOAD_EXPIRED' });
            }
            touchSession(true);
            let signed;
            try {
              signed = await activeBtcSignerFns.signBtcTestnetSend(pending.built);
            } catch (e) {
              touchSession(true);
              return sendResponse({ ok:false,
                error: /^[A-Z][A-Z0-9_]{2,60}$/.test(e.message ?? '')
                  ? e.message : 'SIGNER_FAILED_FAIL_CLOSED' });
            }
            touchSession(true);
            const bc = await broadcastEsploraTx({ txHex: signed.txHex });
            touchSession(true);
            if (!bc.ok) {
              return sendResponse({ ok:false, error:'BROADCAST_FAILED',
                detail:'Signed tx ' + signed.txid + ' was not relayed ('
                  + bc.error + '). Nothing is in the mempool yet.',
                result:{ txid: signed.txid, broadcast:false } });
            }
            return sendResponse({ ok:true, result: {
              txid: bc.txid, broadcast:true, provider: bc.provider,
              network: 'btcTest', destination: signed.destination,
              amountSat: signed.amountSat, feeSat: signed.feeSat } });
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
            touchSession(true); // approve: idle timer restarts
            const decided = handshake.decideConsent(msg.consentId,
              { userApproved: msg.userApproved === true, fromExtensionUi });
            if (decided && decided.state === 'AUTHORIZED') {
              await recordConnectedSite(decided.origin, [...decided.chains]);
            }
            touchSession(true); // final: decision counts as activity
            return sendResponse(decided);
          }
          case 'KAT_CONFIRM_FROM_UI': {
            if (msg.userApproved === true) {
              const blocked = await valueGateBlock();
              if (blocked) return sendResponse({ ok:false,
                error:'GATEWAY_VALUE_GATE_BLOCKED',
                detail:'Gateway check failed: ' + blocked
                  + ' — nothing signed.' });
            }
            // Touch across approve -> sign -> final: approve restarts
            // the idle window so a slow sign cannot expire mid-sign,
            // final restarts it from completion (signer error too —
            // the session stays unlocked, see keystore).
            touchSession(true); // approve
            const confirmed = await vault.confirmFromExtensionUi(msg.requestId,
              { userApproved: msg.userApproved === true }); // sign
            touchSession(true); // final
            if (pendingQueue.get(msg.requestId)) pendingQueue.decide(msg.requestId, confirmed);
            return sendResponse(confirmed);
          }
          case 'KAT_CANCEL_FROM_UI': {
            touchSession(true);
            const cancelled = vault.cancelFromExtensionUi(msg.requestId);
            if (pendingQueue.get(msg.requestId)) {
              pendingQueue.decide(msg.requestId, { ok:false, error:'USER_REJECTED' });
            }
            return sendResponse(cancelled);
          }
          case 'KAT_UI_SEND_PREPARE': {
            // Internal Send (extension/desktop/Android UI): build a
            // transfer packet v3 from live gateway UTXOs. Nothing
            // is signed here — the UI shows the exact summary and
            // a separate CONFIRM with this id signs + broadcasts.
            if (vault.locked || !walletInfo || walletInfo.kind !== 'bip39'
                || walletInfo.network !== 'katTest' || !activeSignerFns) {
              return sendResponse({ ok:false, error:'VAULT_LOCKED' });
            }
            touchSession(true); // prepare start (approve flow)
            const account = walletInfo.addresses.katTest;
            const isRune = msg.kind === 'rune';
            const amountSat = isRune ? null : parseKatAmount(msg.amountKat);
            if (!isRune && amountSat === null) {
              return sendResponse({ ok:false, error:'BAD_AMOUNT',
                detail:'Enter an amount like 1.5 (max 8 decimals).' });
            }
            const feeRateSatPerVb = Number(msg.feeRateSatPerVb ?? 1);
            const pf = await fetchGatewayPortfolio({ address: account });
            if (!pf.ok || !pf.portfolio) {
              return sendResponse({ ok:false, error:'GATEWAY_UNREACHABLE',
                detail:'Gateway unreachable (' + (pf.error || 'UNKNOWN')
                  + ') — nothing signed.' });
            }
            let packet, review = null;
            try {
              if (isRune) {
                // Rune send: amount is display units; divisibility and
                // name come from the live indexer balance, never the UI.
                const bal = (pf.portfolio.runeBalances || [])
                  .find((r) => r.id === msg.runeId);
                if (!bal) {
                  return sendResponse({ ok:false, error:'RUNE_NOT_HELD',
                    detail:'That rune balance is not at this address '
                      + '(indexer height ' + (pf.portfolio.height ?? 'UNKNOWN')
                      + ') — nothing signed.' });
                }
                const amountRaw = parseRuneDisplayAmount(
                  msg.amountRune, bal.divisibility ?? 0);
                if (amountRaw === null) {
                  return sendResponse({ ok:false, error:'BAD_AMOUNT',
                    detail:'Enter a rune amount with at most '
                      + (bal.divisibility ?? 0) + ' decimals.' });
                }
                packet = buildRuneTransferPacket({ account,
                  destination: String(msg.destination || '').trim(),
                  runeId: bal.id, amountRaw,
                  name: bal.spacedName || bal.name || null,
                  feeRateSatPerVb,
                  utxos: pf.portfolio.utxos,
                  runeOutpoints: pf.portfolio.runeOutpoints,
                  runeOutpointsKnown: pf.portfolio.runeOutpointsKnown,
                  inscriptions: pf.portfolio.inscriptions });
                review = packet._review; delete packet._review;
                review = { ...review, runeName: bal.spacedName || bal.name,
                  symbol: bal.symbol, divisibility: bal.divisibility ?? 0,
                  amountRaw, balanceRaw: bal.amount };
              } else {
                packet = buildTransferPacket({ account,
                  destination: String(msg.destination || '').trim(),
                  amountSat, feeRateSatPerVb,
                  utxos: pf.portfolio.utxos,
                  // Portfolio-known protected outpoints, excluded
                  // from plain selection even if UTXO objects are
                  // unmarked (rune-bearing / inscribed).
                  runeOutpoints: pf.portfolio.runeOutpoints,
                  inscriptions: pf.portfolio.inscriptions });
              }
            } catch (e) {
              return sendResponse({ ok:false,
                error: e.code || 'SEND_PREPARE_FAILED',
                detail: e.detail || 'Send preparation failed — nothing signed.' });
            }
            const validated = validatePsbtPacket(packet, Date.now());
            if (!validated.ok) return sendResponse(validated);
            let prep;
            try {
              prep = isRune
                ? await activeSignerFns.prepareRuneTransferPsbt(validated.fields)
                : await activeSignerFns.prepareTransferPsbt(validated.fields);
            } catch (e) {
              return sendResponse({ ok:false,
                error: /^[A-Z][A-Z0-9_]{2,60}$/.test(e.message ?? '')
                  ? e.message : 'TRANSFER_PREPARE_FAILED' });
            }
            const id = hex(crypto.getRandomValues(new Uint8Array(16)));
            pendingInternalSend = { id, packet, fields: validated.fields,
              kind: isRune ? 'rune' : 'kat',
              summary: validated.fields.summary, account,
              gateway: pf.gateway, expiresAt: packet.expiresAt };
            touchSession(true);
            return sendResponse({ ok:true, result: {
              sendId: id, kind: isRune ? 'rune' : 'kat',
              summary: validated.fields.summary,
              destination: prep.destination,
              amountSat: prep.amountSat ?? null,
              runeId: prep.runeId ?? null, amountRaw: prep.amount ?? null,
              review,
              feeSat: prep.feeSat, vsize: prep.vsize,
              feeRateSatPerVb: prep.feeRateSatPerVb,
              changeSat: prep.changeSat, expiresAt: packet.expiresAt,
              balanceKat: pf.portfolio.balanceKat,
              spendableSat: pf.portfolio.spendableSat } });
          }
          case 'KAT_UI_SEND_CANCEL': {
            touchSession(true);
            if (pendingInternalSend && msg.sendId === pendingInternalSend.id) {
              pendingInternalSend = null;
            }
            return sendResponse({ ok:true, result:{ cancelled:true } });
          }
          case 'KAT_UI_SEND_CONFIRM': {
            const pending = pendingInternalSend;
            pendingInternalSend = null; // single-use, whatever happens
            if (!pending || msg.sendId !== pending.id) {
              return sendResponse({ ok:false, error:'NO_PENDING_SEND' });
            }
            if (vault.locked || !activeSignerFns || !walletInfo
                || walletInfo.addresses.katTest !== pending.account) {
              return sendResponse({ ok:false, error:'VAULT_LOCKED' });
            }
            if (pending.expiresAt <= Date.now()) {
              return sendResponse({ ok:false, error:'PAYLOAD_EXPIRED' });
            }
            touchSession(true); // approve
            const sendBlocked = await valueGateBlock();
            if (sendBlocked) {
              return sendResponse({ ok:false,
                error:'GATEWAY_VALUE_GATE_BLOCKED',
                detail:'Gateway check failed: ' + sendBlocked
                  + ' — nothing signed, nothing broadcast.' });
            }
            let signed;
            try {
              signed = pending.kind === 'rune'
                ? await activeSignerFns.signRuneTransferPsbt(pending.fields)
                : await activeSignerFns.signTransferPsbt(pending.fields);
            } // sign
            catch (e) {
              touchSession(true); // final (signer error: session stays unlocked)
              return sendResponse({ ok:false,
                error: /^[A-Z][A-Z0-9_]{2,60}$/.test(e.message ?? '')
                  ? e.message : 'SIGNER_FAILED_FAIL_CLOSED' });
            }
            touchSession(true); // signed: restart idle before broadcast wait
            const bc = await broadcastSignedTx(
              { txHex: signed.txHex, gateway: pending.gateway });
            touchSession(true); // final
            if (!bc.ok) {
              // Signed but not relayed: report honestly with txid.
              // The tx is NOT in the mempool until a gateway
              // accepts it; retrying Send rebuilds from live UTXOs.
              return sendResponse({ ok:false, error:'BROADCAST_FAILED',
                detail:'Signed tx ' + signed.txid + ' was not relayed ('
                  + bc.error + '). Nothing is in the mempool yet.',
                result:{ txid: signed.txid, broadcast:false } });
            }
            return sendResponse({ ok:true, result: {
              txid: bc.txid, broadcast:true, gateway: bc.gateway,
              kind: pending.kind || 'kat',
              destination: signed.destination,
              amountSat: signed.amountSat ?? null,
              runeId: signed.runeId ?? null,
              amountRaw: signed.amount ?? null,
              feeSat: signed.feeSat } });
          }
          case 'KAT_UI_MARKET_PREPARE': {
            // Desktop sign-market (deep link from portal): same packet
            // v4 barrier + own-side + prepare checks as the extension
            // kat_signMarketPsbt path. Nothing is signed here — the
            // desktop overlay shows this summary and a separate
            // CONFIRM with this id signs. TESTNET ONLY.
            if (vault.locked || !walletInfo || walletInfo.kind !== 'bip39'
                || walletInfo.network !== 'katTest' || !activeSignerFns
                || typeof activeSignerFns.prepareMarketPsbt !== 'function') {
              return sendResponse({ ok:false, error:'VAULT_LOCKED' });
            }
            touchSession(true); // prepare start (approve flow)
            const account = walletInfo.addresses.katTest;
            if (!isTestnetTaprootAddress(account)) {
              return sendResponse({ ok:false, error:'PSBT_MARKET_TESTNET_ONLY' });
            }
            const translated = marketParamsToPacket(msg.params);
            if (!translated.ok) return sendResponse(translated);
            const validated = validatePsbtPacket(translated.packet, Date.now());
            if (!validated.ok) return sendResponse(validated);
            const m = validated.fields.market;
            if (!m) return sendResponse({ ok:false, error:'PSBT_BAD_MARKET' });
            const protBlocked = await packetProtectedBlock(
              validated.fields.inputs, account);
            if (protBlocked) return sendResponse({ ok:false,
              error:'PSBT_PROTECTED_INPUT',
              detail: protBlocked + ' — nothing signed.' });
            if ((m.action === 'list' || m.action === 'cancel') && m.seller !== account) {
              return sendResponse({ ok:false, error:'PSBT_MARKET_NOT_SELLER' });
            }
            if (m.action === 'buy' && m.buyer !== account) {
              return sendResponse({ ok:false, error:'PSBT_MARKET_NOT_BUYER' });
            }
            let prep;
            try { prep = await activeSignerFns.prepareMarketPsbt(validated.fields); }
            catch (e) {
              return sendResponse({ ok:false,
                error: /^[A-Z][A-Z0-9_]{2,60}$/.test(e.message ?? '')
                  ? e.message : 'MARKET_PREPARE_FAILED' });
            }
            if (!prep || prep.phase !== 'market' || prep.action !== m.action
                || prep.assetId !== m.asset.id || prep.priceSat !== m.priceSat
                || prep.marketFeeSat !== m.marketFeeSat
                || prep.totalSat !== m.totalSat) {
              return sendResponse({ ok:false, error:'MARKET_PREPARE_FAILED' });
            }
            const id = hex(crypto.getRandomValues(new Uint8Array(16)));
            pendingInternalMarket = { id, fields: validated.fields,
              summary: validated.fields.summary, account,
              expiresAt: validated.fields.expiresAt };
            touchSession(true);
            return sendResponse({ ok:true, result: {
              marketId: id, summary: validated.fields.summary,
              action: prep.action, assetKind: prep.assetKind,
              assetId: prep.assetId, seller: prep.seller, buyer: prep.buyer,
              priceSat: prep.priceSat, marketFeeSat: prep.marketFeeSat,
              totalSat: prep.totalSat, feeSat: prep.feeSat,
              expiresAt: validated.fields.expiresAt, account } });
          }
          case 'KAT_UI_MARKET_CANCEL': {
            touchSession(true);
            if (pendingInternalMarket && msg.marketId === pendingInternalMarket.id) {
              pendingInternalMarket = null;
            }
            return sendResponse({ ok:true, result:{ cancelled:true } });
          }
          case 'KAT_UI_MARKET_CONFIRM': {
            const pending = pendingInternalMarket;
            pendingInternalMarket = null; // single-use, whatever happens
            if (!pending || msg.marketId !== pending.id) {
              return sendResponse({ ok:false, error:'NO_PENDING_MARKET' });
            }
            if (vault.locked || !activeSignerFns || !walletInfo
                || walletInfo.addresses.katTest !== pending.account) {
              return sendResponse({ ok:false, error:'VAULT_LOCKED' });
            }
            if (pending.expiresAt <= Date.now()) {
              return sendResponse({ ok:false, error:'PAYLOAD_EXPIRED' });
            }
            touchSession(true); // approve
            const marketBlocked = await valueGateBlock();
            if (marketBlocked) {
              return sendResponse({ ok:false,
                error:'GATEWAY_VALUE_GATE_BLOCKED',
                detail:'Gateway check failed: ' + marketBlocked
                  + ' — nothing signed.' });
            }
            try {
              const signed = await activeSignerFns.signMarketPsbt(pending.fields); // sign
              touchSession(true); // final
              return sendResponse({ ok:true, result: signed });
            } catch (e) {
              touchSession(true); // final (signer error: session stays unlocked)
              return sendResponse({ ok:false,
                error: /^[A-Z][A-Z0-9_]{2,60}$/.test(e.message ?? '')
                  ? e.message : 'SIGNER_FAILED_FAIL_CLOSED' });
            }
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
        await openApprovalWindow('unlock', sender.tab?.id);
        return sendResponse({ ok:false, error:'VAULT_LOCKED', queued:true,
          queueId: msg.id, pendingCount: pendingQueue.count });
      }
      const auth = handshake.authorizeRequest({
        sessionId: msg && msg.sessionId, senderOrigin,
        chain: msg && msg.params && (msg.params.packet?.chainId || msg.params.chainId)
          ? String(msg.params.packet?.chainId || msg.params.chainId).replace('kat-', 'kat:') : undefined });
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
      if (msg.method === 'kat_signPsbt'
          || msg.method === 'kat_signMarketPsbt') {
        let pkt = msg.params?.packet;
        if (msg.method === 'kat_signMarketPsbt') {
          const tr = marketParamsToPacket(msg.params);
          if (!tr.ok) return sendResponse(tr);
          pkt = tr.packet;
        }
        const acct = walletInfo?.addresses?.katTest;
        if (!acct) return sendResponse(UNAUTHORIZED_STATE);
        const protBlocked = pkt?.chainId === 'kat-testnet'
          ? await packetProtectedBlock(pkt?.inputs, acct) : null;
        if (protBlocked) return sendResponse({ ok:false,
          error:'PSBT_PROTECTED_INPUT',
          detail: protBlocked + ' — nothing signed.' });
      }
      const result = await vault.handlePageMessage(
        { id: msg.id, method: msg.method, params: msg.params },
        { origin: senderOrigin, topOrigin, frameId: sender.frameId, embedded });
      if (result && result.result && result.result.status === 'PENDING_USER_CONFIRMATION') {
        // Decision channel: approve/reject in the popup is delivered
        // single-use to this origin via KAT_QUEUED_POLL (bridge polls).
        pendingQueue.trackDecision(msg.id, senderOrigin);
        await openApprovalWindow('sign', sender.tab?.id);
      }
      sendResponse(result);
    } catch {
      sendResponse(UNAUTHORIZED_STATE);
    }
  })();
  return true;
});
