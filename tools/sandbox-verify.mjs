// End-to-end sandbox verification of the PACKAGED extension
// (dist/katordinals-wallet-extension), executing the actual shipped
// files: background.js (ESM import), content-bridge.js, inpage.js and
// popup.js, wired together with chrome.* / DOM / postMessage stubs.
//
// Honest scope: this machine's Chromium refuses startup under its
// domain policy ("Hatch WebGL domain policy is required"), so a real
// headless-browser load is BLOCKED here and this vm harness is the
// substitute. It proves message-flow behaviour of the packaged code,
// NOT real-browser MV3 loading — that remains DeWayn's sideload test.
// Pre-audit, testnet/regtest only, no real funds.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import vm from 'node:vm';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const pkg = join(root, 'dist', 'katordinals-wallet-extension');
const ORIGIN = 'https://8ie8ieengine.xyz';
const EXT_ID = 'sandboxextensionid0000000000000';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(fn, label, ms = 15000) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) { if (fn()) return; await sleep(50); }
  throw new Error('sandbox timeout: ' + label);
}

export async function runSandboxVerification() {
  execFileSync(process.execPath, [join(root, 'tools/package-extension.mjs')],
    { stdio: 'pipe' });
  const checks = [];
  const check = (name, cond) => {
    checks.push({ name, pass: cond === true });
    if (cond !== true) throw new Error('sandbox check failed: ' + name);
  };

  // --- chrome.* stub: one background listener, per-context senders ---
  const storage = new Map();
  const sessionStorage = new Map();
  // Legacy sealed unlocked-session record from older builds: the
  // worker must wipe it on start and never recreate it (no seed
  // caching in chrome.storage.session).
  sessionStorage.set('katordinals.sessionVault.v1',
    { v: 1, kind: 'kat-session-vault', data: 'LEGACY-SEALED' });
  const alarms = new Map();
  let bgListener = null;
  const bridgeListeners = [];
  const deliver = (msg, sender, cb) => {
    if (!bgListener) return cb(undefined);
    bgListener(structuredClone(msg), sender, (r) => cb(structuredClone(r)));
  };
  const approvalWindows=[];
  const chromeFor = (sender) => ({
    windows: { create: async (opts) => { approvalWindows.push(opts); return { id: 99 }; },
      update: async () => ({}), onRemoved: { addListener: () => {} } },
    action: { openPopup: async () => {} },
    runtime: {
      id: EXT_ID, lastError: null,
      getURL: (p) => `chrome-extension://${EXT_ID}/${p}`,
      onMessage: { addListener: (fn) => {
        if (sender.tab) bridgeListeners.push(fn); else bgListener = fn;
      } },
      sendMessage: (msg, cb) => deliver(msg, sender, cb),
    },
    tabs: { sendMessage: async (tabId, msg) => {
      for (const fn of bridgeListeners) fn(structuredClone(msg), { id: EXT_ID }, () => {});
    } },
    alarms: {
      create: (name, info) => { alarms.set(name, info); },
      clear: (name) => { alarms.delete(name); },
      onAlarm: { addListener: () => {} },
    },
    idle: { onStateChanged: { addListener: () => {} } },
    storage: { local: {
      get: async (k) => ({ [k]: storage.get(k) }),
      set: async (obj) => { for (const [k, v] of Object.entries(obj)) storage.set(k, v); },
    }, session: {
      get: async (k) => ({ [k]: sessionStorage.get(k) }),
      set: async (obj) => { for (const [k, v] of Object.entries(obj)) sessionStorage.set(k, v); },
      remove: async (k) => { sessionStorage.delete(k); },
      clear: async () => { sessionStorage.clear(); },
      setAccessLevel: async () => {},
    } },
  });

  // Background service worker: import the packaged module for real.
  globalThis.chrome = chromeFor({ id: EXT_ID });
  await import(pathToFileURL(join(pkg, 'background.js')).href
    + '?sandbox=' + Date.now());
  check('background listener registered', typeof bgListener === 'function');
  check('legacy sealed session record wiped on worker start, never read',
    !sessionStorage.has('katordinals.sessionVault.v1'));

  // --- page + isolated bridge: separate vm globals, shared postMessage ---
  const listeners = { page: [], bridge: [] };
  const post = (data, origin) => {
    const ev = { data: structuredClone(data), origin, source: null };
    for (const side of ['page', 'bridge']) {
      ev.source = windows[side];
      for (const fn of listeners[side]) fn(ev);
    }
  };
  const makeWindow = (side) => {
    const w = {
      location: { origin: ORIGIN, href: ORIGIN + '/' },
      addEventListener: (type, fn) => { if (type === 'message') listeners[side].push(fn); },
      postMessage: (data, origin) => post(data, origin),
      dispatchEvent: () => true,
    };
    w.top = w; w.window = w;
    return w;
  };
  const windows = { page: makeWindow('page'), bridge: makeWindow('bridge') };
  const pageCtx = vm.createContext({
    window: windows.page, crypto, TextEncoder, Event, console,
    setTimeout, clearTimeout,
  });
  windows.page.self = windows.page;
  const bridgeCtx = vm.createContext({
    window: windows.bridge, crypto, TextEncoder, Event, console,
    setTimeout, clearTimeout,
    chrome: chromeFor({ id: EXT_ID, frameId: 0, origin: ORIGIN,
      url: ORIGIN + '/', tab: { id: 7, url: ORIGIN + '/' } }),
    document: {
      createElement: () => ({}),
      head: { appendChild: (s) => {
        // The bridge injects inpage.js; run the packaged file in page.
        if (String(s.src).endsWith('/inpage.js')) {
          vm.runInContext(readFileSync(join(pkg, 'inpage.js'), 'utf8'), pageCtx);
          if (s.onload) s.onload();
        }
      } },
      documentElement: { appendChild: () => {} },
    },
  });
  vm.runInContext(readFileSync(join(pkg, 'content-bridge.js'), 'utf8'), bridgeCtx);
  check('provider exposed frozen pre-consent, grants nothing',
    windows.page.__katordinalsPresent === true && !!windows.page.cat
    && Object.isFrozen(windows.page.cat)
    && windows.page.__katordinalsState.authorized === false);
  check('getAccounts silent [] before consent',
    Array.isArray(await windows.page.cat.getAccounts())
    && (await windows.page.cat.getAccounts()).length === 0);
  let preSignErr = null;
  try { await windows.page.cat.signPsbt({ packet: {} }); }
  catch (e) { preSignErr = e.message; }
  check('signPsbt rejects UNAUTHORIZED before consent', preSignErr === 'UNAUTHORIZED');
  // Forged expose from a foreign origin grants nothing.
  post({ __katordinalsExpose: true, origin: 'https://evil.example',
    chains: ['kat:regtest'] }, 'https://evil.example');
  check('forged foreign-origin expose ignored',
    windows.page.__katordinalsState.authorized === false
    && (await windows.page.cat.getAccounts()).length === 0);

  // --- popup: DOM stub built from the packaged popup.html ids ---
  const html = readFileSync(join(pkg, 'popup.html'), 'utf8');
  class El {
    constructor(id='') { this.id=id; this.hidden=false; this.value=''; this.textContent='';
      this.children=[]; this.style={}; this.dataset={}; this.checked=false;
      this._classes=new Set(); this._click=[]; this._listeners={};
      this.classList={add:(c)=>this._classes.add(c),remove:(c)=>this._classes.delete(c),
        contains:(c)=>this._classes.has(c),toggle:(c,force)=>{const on=force===undefined?!this._classes.has(c):!!force;
          if(on)this._classes.add(c);else this._classes.delete(c);return on;}}; }
    set className(v){this._classes=new Set(String(v).split(/\s+/).filter(Boolean));}
    get className(){return [...this._classes].join(' ');}
    addEventListener(t,fn){(this._listeners[t]??=[]).push(fn);}
    append(...kids){this.children.push(...kids);}
    replaceChildren(...kids){this.children=kids;}
    click(){ if(this.onclick)this.onclick(); for(const fn of this._click)fn(); for(const fn of this._listeners.click||[])fn(); }
  }
  const els={};
  for(const m of html.matchAll(/id="([^"]+)"/g)) els[m[1]]=new El(m[1]);
  for(const m of html.matchAll(/id="([^"]+)"[^>]*\bhidden\b/g)) els[m[1]].hidden=true;
  const navEls=[new El(),new El()]; navEls[0].dataset.nav='dashboard'; navEls[1].dataset.nav='settings';
  let popupTick=null;
  globalThis.document={
    getElementById:(id)=>els[id],
    createElement:()=>new El(),
    querySelectorAll:(sel)=>sel==='[data-nav]'?navEls:sel==='.verify-word'?[]:[],
  };
  globalThis.chrome=chromeFor({id:EXT_ID,url:`chrome-extension://${EXT_ID}/popup.html?approval=connect`,tab:{id:99,url:`chrome-extension://${EXT_ID}/popup.html`}});
  const realSetInterval=setInterval;
  globalThis.setInterval=(fn)=>{popupTick=fn;return 1;};
  await import(pathToFileURL(join(pkg,'popup.js')).href+'?sandbox='+Date.now());
  globalThis.setInterval=realSetInterval;
  await until(()=>els.status.textContent.includes('No wallet yet'),'popup welcome state');
  check('popup welcome: create/import visible, dashboard hidden',
    els['screen-welcome'].hidden===false && els['screen-dashboard'].hidden===true);

  // Import a known BIP39 phrase through the real popup flow.
  els['welcome-import'].click();
  els['import-phrase'].value='abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
  els['import-path'].value="m/86'/3001'/0'/0/0";
  els['import-network'].value='katTest';
  els['import-pass'].value='sandbox-passphrase-1';
  els['import-pass2'].value='sandbox-passphrase-1';
  els['import-local-ack'].checked=true;
  els['import-finish'].click();
  await until(()=>els.status.textContent.startsWith('Unlocked'),'unlocked after import');
  check('import derives real tkat account and clears secrets',
    els['receive-full'].textContent.startsWith('tkat1p')
    && els['import-phrase'].value==='' && els['import-pass'].value==='');

  // Connect: requestAccounts triggers, consent decided in popup only.
  const connectP = windows.page.cat.requestAccounts(['kat:regtest']);
  await until(() => { popupTick(); return els.permission.hidden === false; },
    'consent prompt in popup');
  check('approval window opened by background on consent',
    approvalWindows.some(w=>String(w.url).includes('popup.html?approval=connect')&&w.type==='popup'));
  check('consent prompt shows exact origin + chains + checklist',
    els['perm-origin'].textContent === ORIGIN
    && els['perm-host'].textContent === '8ie8ieengine.xyz'
    && els['perm-chains'].textContent.includes('kat:regtest'));
  els['perm-approve'].click();
  const connected = await connectP;
  check('requestAccounts returns derived tkat address after consent',
    Array.isArray(connected) && connected[0].startsWith('tkat1p')
    && windows.page.cat === windows.page.katordinals);
  const accounts = await windows.page.cat.getAccounts();
  check('getAccounts returns derived tkat address',
    Array.isArray(accounts) && accounts[0].startsWith('tkat1p'));
  check('getNetwork honest testnet', await windows.page.cat.getNetwork() === 'testnet');
  const bal = await windows.page.cat.getBalance();
  check('getBalance UNKNOWN, never invented',
    bal.unknown === true && bal.confirmed === null && bal.total === null);
  let msgErr = null;
  try { await windows.page.cat.signMessage('hello'); } catch (e) { msgErr = e.message; }
  check('signMessage locked by design', msgErr === 'KAT_SIGN_MESSAGE_LOCKED');
  let sendErr = null;
  try { await windows.page.cat.sendKat('tkat1x', 1000); } catch (e) { sendErr = e.message; }
  check('sendKat unavailable, never faked', sendErr === 'KAT_SEND_UNAVAILABLE');

  // Blind signing does not exist on any surface.
  let blindErr = null;
  try { await windows.page.cat.request('kat_signMessage', {}); }
  catch (e) { blindErr = e.message; }
  check('kat_signMessage rejected (no blind signing)', blindErr === 'WALLET_UNKNOWN_METHOD');
  let selfConfirmErr = null;
  try {
    await windows.page.cat.signPsbt({ packet: {}, userApproved: true });
  } catch (e) { selfConfirmErr = e.message; }
  check('page self-confirmation rejected', selfConfirmErr === 'WALLET_PAGE_CANNOT_CONFIRM');

  // kat_signPsbt: packet -> pending -> popup summary -> approve.
  const packet = { version: 1, chainId: 'kat-regtest',
    inputs: [{ txid: 'a'.repeat(64), vout: 0, amountSat: 50000 }],
    outputs: [{ address: 'bcrt1testsandboxdest000000', amountSat: 49000 }],
    feeSat: 1000, nonce: 'sandbox-nonce-0001', expiresAt: Date.now() + 60000 };
  // signPsbt resolves only after explicit popup approval (signed
  // result delivery); before that it stays pending and signs nothing.
  const pendingP = windows.page.cat.signPsbt({ packet });
  await until(() => { popupTick(); return els.prompt.hidden === false; },
    'sign prompt in popup');
  check('popup summary matches packet (origin + amount + fee)',
    els.summary.textContent.includes(ORIGIN)
    && els.summary.textContent.includes('49000')
    && els.summary.textContent.includes('Fee: 1000')
    && els['sign-origin'].textContent === ORIGIN
    && els['sign-warning'].hidden === true);
  // Two-step: Approve advances to Signature and signs nothing yet.
  els.approve.click();
  check('approve step signs nothing, signature step shown',
    els['sign-step-sign'].hidden === false
    && els['sign-step-approve'].hidden === true);
  els['sign-confirm'].click();
  const pending = await pendingP;
  check('signPsbt signature delivered only after approve + sign',
    typeof pending.signature === 'string' && pending.signature.startsWith('SIMULATED-'));
  await until(() => { popupTick(); return els.prompt.hidden === true; },
    'prompt consumed after approve');
  // Replay of the same nonce is rejected after approval burned it.
  let replayErr = null;
  try { await windows.page.cat.signPsbt({ packet }); }
  catch (e) { replayErr = e.message; }
  check('nonce replay rejected', replayErr === 'NONCE_REPLAY');

  // Inscribed UTXO in inputs -> red warning in approval, then reject.
  const packet2 = { version: 1, chainId: 'kat-regtest',
    inputs: [{ txid: 'b'.repeat(64), vout: 1, amountSat: 20000, inscribed: true }],
    outputs: [{ address: 'bcrt1testsandboxdest000000', amountSat: 19500 }],
    feeSat: 500, nonce: 'sandbox-nonce-0002', expiresAt: Date.now() + 60000 };
  const rejectedP = windows.page.cat.signPsbt({ packet: packet2 })
    .then(() => 'SIGNED', (e) => e.message);
  await until(() => { popupTick(); return els.prompt.hidden === false; },
    'inscribed sign prompt in popup');
  check('inscribed UTXO warning shown before signing',
    els['sign-warning'].hidden === false
    && /inscribed\/locked UTXO/.test(els['sign-warning'].textContent));
  els.reject.click();
  check('reject delivers USER_REJECTED and signs nothing',
    await rejectedP === 'USER_REJECTED');
  await until(() => { popupTick(); return els.prompt.hidden === true; },
    'inscribed prompt rejected');

  // Events: network switch in popup fires networkChanged + accountsChanged.
  const events = [];
  const onAccounts = (a) => events.push(['accountsChanged', a]);
  windows.page.cat.on('accountsChanged', onAccounts);
  windows.page.cat.on('networkChanged', (n) => events.push(['networkChanged', n]));
  // KAT chain switch lives in Settings since the header pill became
  // the cross-network selector (2026-12-26): drive the real controls.
  els['settings-network'].value = 'katRegtest';
  els['settings-apply'].onclick();
  await until(() => events.some(([e]) => e === 'networkChanged'), 'networkChanged event');
  check('network/account switch events reach the page',
    events.some(([e, v]) => e === 'networkChanged' && v === 'regtest')
    && events.some(([e, v]) => e === 'accountsChanged'
      && Array.isArray(v) && v[0].startsWith('bcrt1p')));
  windows.page.cat.removeListener('accountsChanged', onAccounts);

  // Mainnet lockout: katMain set/create rejected; a legacy stored
  // katMain pref is coerced to KAT Testnet (separated state).
  const uiSender = { id: EXT_ID, url: `chrome-extension://${EXT_ID}/popup.html`,
    tab: { id: 99, url: `chrome-extension://${EXT_ID}/popup.html` } };
  const ui = (msg) => new Promise((res) => deliver(msg, uiSender, res));
  const setMain = await ui({ type: 'KAT_UI_SET_PREFS', network: 'katMain', account: 0 });
  check('katMain set-prefs rejected', setMain.ok === false && setMain.error === 'BAD_PREFS');
  const createMain = await ui({ type: 'KAT_UI_CREATE',
    passphrase: 'sandbox-passphrase-1', network: 'katMain', account: 0,
    mnemonic: 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about' });
  check('katMain create rejected, wallet untouched',
    createMain.ok === false && createMain.error === 'BAD_NETWORK');
  storage.set('katordinals.prefs.v1', { network: 'katMain', account: 0 });
  const coerced = await ui({ type: 'KAT_UI_STATE' });
  check('legacy katMain pref coerced to katTest and rewritten',
    coerced.result.prefs.network === 'katTest'
    && storage.get('katordinals.prefs.v1').network === 'katTest');
  const back = await ui({ type: 'KAT_UI_SET_PREFS', network: 'katRegtest', account: 0 });
  check('regtest explicit switch still works after coercion', back.ok === true);

  // Lock from popup: accountsChanged [] + LOCKED state reach the page.
  els.lock.click();
  await until(() => els.status.textContent.startsWith('Locked'), 'locked');
  await until(() => windows.page.__katordinalsState.state === 'LOCKED', 'page LOCKED');
  check('locked vault: getAccounts silent [], state LOCKED',
    (await windows.page.cat.getAccounts()).length === 0);

  // Unlock + reconnect (fresh consent), then disconnect revokes session.
  els['unlock-pass'].value = 'sandbox-passphrase-1';
  els.unlock.click();
  await until(() => els.status.textContent.startsWith('Unlocked'), 'unlocked again');
  const reconnectP = windows.page.cat.requestAccounts(['kat:regtest']);
  await until(() => { popupTick(); return els.permission.hidden === false; },
    're-consent prompt in popup');
  els['perm-approve'].click();
  const reconnected = await reconnectP;
  check('reconnect after lock returns account',
    Array.isArray(reconnected) && reconnected[0].startsWith('bcrt1p'));
  await windows.page.cat.disconnect();
  check('disconnect revokes session, getAccounts []',
    (await windows.page.cat.getAccounts()).length === 0
    && windows.page.__katordinalsState.authorized === false);

  // --- lifecycle: auto-lock setting, connected sites, queue, disconnect-all ---
  const setAuto = await ui({ type: 'KAT_UI_SET_AUTOLOCK', autoLockMinutes: 5 });
  check('auto-lock setting persists (5) and rejects bad values',
    setAuto.ok === true && setAuto.result.autoLockMinutes === 5
    && (await ui({ type: 'KAT_UI_SET_AUTOLOCK', autoLockMinutes: 7 })).ok === false
    && (await ui({ type: 'KAT_UI_STATE' })).result.autoLockMinutes === 5);
  await ui({ type: 'KAT_UI_SET_AUTOLOCK', autoLockMinutes: 15 });
  const lifecycleConnect = windows.page.cat.requestAccounts(['kat:regtest']);
  await until(() => { popupTick(); return els.permission.hidden === false; },
    'lifecycle consent prompt');
  els['perm-approve'].click();
  await lifecycleConnect;
  const stateWithSite = await ui({ type: 'KAT_UI_STATE' });
  check('connected site persisted separately from session',
    stateWithSite.result.connectedSites.some((x) => x.origin === ORIGIN)
    && stateWithSite.result.route === 'dashboard'
    && !JSON.stringify(stateWithSite.result).includes('sessionId'));
  // Lock, then connect queues with a pending badge on Unlock.
  els.lock.click();
  await until(() => els.status.textContent.startsWith('Locked'), 'lifecycle locked');
  const queuedConnect = windows.page.cat.requestAccounts(['kat:regtest']);
  await until(() => { popupTick(); return els['pending-badge'].hidden === false; },
    'pending badge on unlock screen');
  check('queued connect shows 1 Pending Request badge while locked',
    els['pending-badge'].textContent.includes('1 Pending Request')
    && els['screen-unlock'].hidden === false);
  els['unlock-pass'].value = 'sandbox-passphrase-1';
  els.unlock.click();
  await until(() => { popupTick(); return els.permission.hidden === false; },
    'unlock routes queued connect to consent approval');
  els['perm-approve'].click();
  check('queued connect completes after unlock + consent',
    (await queuedConnect)[0].startsWith('bcrt1p'));
  // Lock again; a PSBT from the previously-consented site queues.
  els.lock.click();
  await until(() => windows.page.__katordinalsState.state === 'LOCKED',
    'page LOCKED before queued psbt');
  const packet3 = { version: 1, chainId: 'kat-regtest',
    inputs: [{ txid: 'c'.repeat(64), vout: 0, amountSat: 30000 }],
    outputs: [{ address: 'bcrt1testsandboxdest000000', amountSat: 29500 }],
    feeSat: 500, nonce: 'sandbox-nonce-0003', expiresAt: Date.now() + 60000 };
  const queuedSign = windows.page.cat.signPsbt({ packet: packet3 });
  await until(() => { popupTick(); return els['pending-badge'].hidden === false; },
    'pending badge for queued psbt');
  check('queued PSBT shows pending badge, not signed while locked',
    els['pending-badge'].textContent.includes('1 Pending Request')
    && els['pending-badge'].textContent.includes('psbt'));
  els['unlock-pass'].value = 'sandbox-passphrase-1';
  els.unlock.click();
  await until(() => { popupTick(); return els.prompt.hidden === false; },
    'unlock routes queued PSBT to sign approval');
  check('queued PSBT approval shows origin + amount',
    els.summary.textContent.includes('29500')
    && els['sign-origin'].textContent === ORIGIN);
  els.approve.click();
  els['sign-confirm'].click();
  const queuedResult = await queuedSign;
  check('queued PSBT signature delivered to dApp after unlock + approve',
    typeof queuedResult.signature === 'string'
    && queuedResult.signature.startsWith('SIMULATED-'));
  // Disconnect All Sites from Settings revokes session + persisted list.
  const finalConnect = windows.page.cat.requestAccounts(['kat:regtest']);
  await until(() => { popupTick(); return els.permission.hidden === false; },
    'final consent prompt');
  els['perm-approve'].click();
  await finalConnect;
  els['disconnect-all'].click();
  await until(() => els.status.textContent.includes('All sites disconnected'),
    'disconnect all status');
  check('disconnect-all revokes session and clears connected sites',
    (await windows.page.cat.getAccounts()).length === 0
    && (await ui({ type: 'KAT_UI_STATE' })).result.connectedSites.length === 0
    && (await ui({ type: 'KAT_UI_STATE' })).result.unlocked === true);

  // Unlock persistence WITHOUT seed caching: while unlocked there is
  // NO sealed record / seed in session storage (bridge ids only);
  // the idle auto-lock deadline is armed via chrome.alarms at the
  // autoLockMinutes pref (15 default, restored above); side panel
  // setting fails closed where chrome.sidePanel is absent (this stub).
  check('no seed/material cached in session storage while unlocked',
    !sessionStorage.has('katordinals.sessionVault.v1')
    && ![...sessionStorage.values()].some((v) =>
      JSON.stringify(v).includes('abandon')
      || JSON.stringify(v).includes('sandbox-passphrase')));
  const alarm = alarms.get('VAULT_AUTO_LOCK');
  check('chrome.alarms auto-lock deadline armed ~15m from last touch',
    !!alarm && alarm.when > Date.now() + 14 * 60_000
    && alarm.when <= Date.now() + 15 * 60_000 + 5_000);
  check('autoLockMinutes pref is 15 (default restored)',
    (await ui({ type: 'KAT_UI_STATE' })).result.autoLockMinutes === 15
    && storage.get('katordinals.prefs.v1').autoLockMinutes === 15);
  const dmBad = await ui({ type: 'KAT_UI_SET_DISPLAY_MODE', displayMode: 'sidepanel' });
  check('sidepanel fails closed when unsupported, popup mode ok',
    dmBad.ok === false && dmBad.error === 'SIDEPANEL_UNSUPPORTED'
    && (await ui({ type: 'KAT_UI_SET_DISPLAY_MODE', displayMode: 'popup' })).ok === true
    && (await ui({ type: 'KAT_UI_STATE' })).result.displayMode === 'popup');
  els.lock.click();
  await until(() => els.status.textContent.startsWith('Locked'), 'final locked');
  check('manual lock: no session record, alarm cleared, locked',
    !sessionStorage.has('katordinals.sessionVault.v1')
    && !alarms.has('VAULT_AUTO_LOCK')
    && (await ui({ type: 'KAT_UI_STATE' })).result.unlocked === false);

  return { ok: true, mode: 'vm-dom-stub (headless Chromium BLOCKED on this machine)',
    checks, passed: checks.filter((c) => c.pass).length };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const r = await runSandboxVerification();
  for (const c of r.checks) console.log((c.pass ? 'PASS' : 'FAIL') + ' ' + c.name);
  console.log(`sandbox-verify: ${r.passed}/${r.checks.length} — ${r.mode}`);
  process.exit(r.passed === r.checks.length ? 0 : 1); // auto-lock timers pending
}
