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
  let bgListener = null;
  const deliver = (msg, sender, cb) => {
    if (!bgListener) return cb(undefined);
    bgListener(structuredClone(msg), sender, (r) => cb(structuredClone(r)));
  };
  const chromeFor = (sender) => ({
    runtime: {
      id: EXT_ID, lastError: null,
      getURL: (p) => `chrome-extension://${EXT_ID}/${p}`,
      onMessage: { addListener: (fn) => { bgListener = fn; } },
      sendMessage: (msg, cb) => deliver(msg, sender, cb),
    },
    storage: { local: {
      get: async (k) => ({ [k]: storage.get(k) }),
      set: async (obj) => { for (const [k, v] of Object.entries(obj)) storage.set(k, v); },
    } },
  });

  // Background service worker: import the packaged module for real.
  globalThis.chrome = chromeFor({ id: EXT_ID });
  await import(pathToFileURL(join(pkg, 'background.js')).href
    + '?sandbox=' + Date.now());
  check('background listener registered', typeof bgListener === 'function');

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
      url: ORIGIN + '/', tab: { url: ORIGIN + '/' } }),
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
  check('presence flag set, provider not exposed pre-consent',
    windows.page.__katordinalsPresent === true && windows.page.cat === undefined);
  // Forged expose from a foreign origin grants nothing.
  post({ __katordinalsExpose: true, origin: 'https://evil.example',
    chains: ['kat:regtest'] }, 'https://evil.example');
  check('forged foreign-origin expose ignored', windows.page.cat === undefined);

  // --- popup: DOM stub built from the packaged popup.html ids ---
  const html = readFileSync(join(pkg, 'popup.html'), 'utf8');
  const els = {};
  for (const m of html.matchAll(/id="([^"]+)"/g)) {
    els[m[1]] = { id: m[1], hidden: false, value: '', textContent: '',
      _click: [], addEventListener(t, fn) { if (t === 'click') this._click.push(fn); },
      click() { for (const fn of this._click) fn(); } };
  }
  for (const m of html.matchAll(/id="([^"]+)"[^>]*\bhidden\b/g)) els[m[1]].hidden = true;
  let popupTick = null;
  const popupCtx = vm.createContext({
    document: { getElementById: (id) => els[id] },
    chrome: chromeFor({ id: EXT_ID }), console,
    setInterval: (fn) => { popupTick = fn; return 1; },
    clearInterval: () => {}, setTimeout, clearTimeout,
  });
  vm.runInContext(readFileSync(join(pkg, 'popup.js'), 'utf8'), popupCtx);
  await until(() => els.status.textContent.includes('No wallet yet'), 'popup onboard state');
  check('popup beginner state: create/restore visible, unlock hidden',
    els.create.hidden === false && els.restore.hidden === false
    && els.unlock.hidden === true && els.onboard.hidden === false);

  // One-click create (passphrase + confirm, single button).
  els.pass.value = 'sandbox-passphrase-1';
  els.pass2.value = 'sandbox-passphrase-1';
  els.create.click();
  if (process.env.SANDBOX_DEBUG) {
    await sleep(4000);
    console.log('DEBUG status:', els.status.textContent,
      'recovery hidden:', els['recovery-out'].hidden,
      'storage keys:', [...storage.keys()]);
  }
  await until(() => !els['recovery-out'].hidden
    && els['recovery-out'].textContent.includes('RECOVERY CODE'), 'wallet created');
  check('create shows recovery code once, passphrase fields cleared',
    els.pass.value === '' && els.pass2.value === ''
    && /[0-9a-f]{64}/.test(els['recovery-out'].textContent));
  await until(() => els.status.textContent.startsWith('Unlocked'), 'unlocked after create');

  // Connect: page triggers, consent decided in popup only.
  const connectP = windows.page.__katordinalsConnect(['kat:regtest']);
  await until(() => { popupTick(); return els.permission.hidden === false; },
    'consent prompt in popup');
  check('consent prompt shows exact origin + chains',
    els['perm-origin'].textContent === ORIGIN
    && els['perm-chains'].textContent.includes('kat:regtest')
    && windows.page.cat === undefined);
  els['perm-approve'].click();
  const connected = await connectP;
  check('window.cat exposed frozen after popup consent',
    connected.state === 'AUTHORIZED' && !!windows.page.cat
    && windows.page.cat === windows.page.katordinals
    && Object.isFrozen(windows.page.cat));
  const accounts = await windows.page.cat.getAccounts();
  check('getAccounts returns test id only',
    Array.isArray(accounts.accounts) && accounts.accounts[0].startsWith('kat1test'));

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
    outputs: [{ address: 'kat1testsandboxdest000000', amountSat: 49000 }],
    feeSat: 1000, nonce: 'sandbox-nonce-0001', expiresAt: Date.now() + 60000 };
  const pending = await windows.page.cat.signPsbt({ packet });
  check('signPsbt pending user confirmation, summary from packet',
    pending.status === 'PENDING_USER_CONFIRMATION'
    && pending.summary.includes('49000') && pending.summary.includes('Fee: 1000'));
  await until(() => { popupTick(); return els.prompt.hidden === false; },
    'sign prompt in popup');
  check('popup summary matches packet (origin + amount + fee)',
    els.summary.textContent.includes(ORIGIN)
    && els.summary.textContent.includes('49000'));
  els.approve.click();
  await until(() => { popupTick(); return els.prompt.hidden === true; },
    'prompt consumed after approve');
  // Replay of the same nonce is rejected after approval burned it.
  let replayErr = null;
  try { await windows.page.cat.signPsbt({ packet }); }
  catch (e) { replayErr = e.message; }
  check('nonce replay rejected', replayErr === 'NONCE_REPLAY');

  // Lock from popup: signing surface dies, status honest.
  els.lock.click();
  await until(() => els.status.textContent.startsWith('Locked'), 'locked');
  let lockedErr = null;
  try { await windows.page.cat.getAccounts(); } catch (e) { lockedErr = e.message; }
  check('locked vault refuses accounts (' + lockedErr + ')', lockedErr === 'LOCKED'); // lock propagation rejects pending as LOCKED

  return { ok: true, mode: 'vm-dom-stub (headless Chromium BLOCKED on this machine)',
    checks, passed: checks.filter((c) => c.pass).length };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const r = await runSandboxVerification();
  for (const c of r.checks) console.log((c.pass ? 'PASS' : 'FAIL') + ' ' + c.name);
  console.log(`sandbox-verify: ${r.passed}/${r.checks.length} — ${r.mode}`);
  process.exit(r.passed === r.checks.length ? 0 : 1); // auto-lock timers pending
}
