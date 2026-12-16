// Disconnect-from-site on every surface (DeWayn directive 2026-12-16):
// revocation is immediate, refresh/session-resume never resurrects a
// revoked origin, reconnect requires fresh approval, disconnect-all
// and locked-state disconnect work without unlock.
import assert from 'node:assert';
import { createHmac, randomBytes } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import vm from 'node:vm';
import { HandshakeAuthority } from '../extension/src/handshake.js';
import { PendingRequestQueue } from '../extension/src/vault-lifecycle.js';

const A = 'https://8ie8ieengine.xyz';
const B = 'https://rtbnxh.github.io';
let passed = 0;
const test = async (name, fn) => { await fn(); passed++; console.log('ok', name); };
const tick = async () => { await new Promise((r) => setImmediate(r)); await new Promise((r) => setImmediate(r)); };

function authority() {
  const hs = new HandshakeAuthority({
    mac: async (k, m) => createHmac('sha256', Buffer.from(k, 'hex')).update(m).digest('hex'),
    randomHex: (n) => randomBytes(n).toString('hex'),
  });
  hs.unlock();
  return hs;
}
// Full connect flow; returns { sessionId, consentId } after approval.
async function connect(hs, origin, tabId = 1) {
  const key = randomBytes(32).toString('hex');
  const begin = hs.beginHandshake({ claimedOrigin: origin, senderOrigin: origin,
    chains: ['kat:testnet'], embedded: false, sessionKeyHex: key, tabId });
  assert.equal(begin.state, 'CHALLENGE');
  const proof = createHmac('sha256', Buffer.from(key, 'hex'))
    .update(`KAT-HANDSHAKE|${origin}|kat:testnet|${begin.nonce}`).digest('hex');
  const answer = await hs.answerChallenge({ challengeId: begin.challengeId,
    proofHex: proof, senderOrigin: origin });
  assert.equal(answer.state, 'PENDING_USER_CONSENT', 'consent prompt required');
  const decided = hs.decideConsent(answer.consentId,
    { userApproved: true, fromExtensionUi: true });
  assert.equal(decided.state, 'AUTHORIZED');
  const session = hs.pollConsent({ consentId: answer.consentId, senderOrigin: origin });
  assert.equal(session.state, 'AUTHORIZED');
  return session;
}
const auth = (hs, sessionId, origin) =>
  hs.authorizeRequest({ sessionId, senderOrigin: origin }).authorized;

await test('per-site disconnect revokes only that origin; reconnect needs fresh consent', async () => {
  const hs = authority();
  const sa = await connect(hs, A, 1);
  const sb = await connect(hs, B, 2);
  assert.ok(auth(hs, sa.sessionId, A) && auth(hs, sb.sessionId, B));
  hs.revoke(A); // popup Settings > Disconnect
  assert.equal(auth(hs, sa.sessionId, A), false, 'revoked session dead immediately');
  assert.equal(hs.touchSession(sa.sessionId, A, 1).authorized, false,
    'session resume cannot resurrect revoked origin');
  assert.ok(auth(hs, sb.sessionId, B), 'other site untouched');
  // Reconnect: a new handshake must sit at PENDING_USER_CONSENT and
  // grants nothing until the user approves in the popup.
  const key = randomBytes(32).toString('hex');
  const begin = hs.beginHandshake({ claimedOrigin: A, senderOrigin: A,
    chains: ['kat:testnet'], embedded: false, sessionKeyHex: key, tabId: 1 });
  const proof = createHmac('sha256', Buffer.from(key, 'hex'))
    .update(`KAT-HANDSHAKE|${A}|kat:testnet|${begin.nonce}`).digest('hex');
  const answer = await hs.answerChallenge({ challengeId: begin.challengeId,
    proofHex: proof, senderOrigin: A });
  assert.equal(answer.state, 'PENDING_USER_CONSENT');
  assert.equal(auth(hs, sa.sessionId, A), false, 'still dead before approval');
  hs.decideConsent(answer.consentId, { userApproved: false, fromExtensionUi: true });
  assert.equal(hs.pollConsent({ consentId: answer.consentId, senderOrigin: A }).authorized,
    false, 'rejected reconnect grants nothing');
  const sa2 = await connect(hs, A, 1);
  assert.ok(auth(hs, sa2.sessionId, A), 'fresh approval reconnects');
  assert.notEqual(sa2.sessionId, sa.sessionId, 'new session id');
});

await test('disconnect kills in-flight challenge/consent for the origin', async () => {
  const hs = authority();
  const key = randomBytes(32).toString('hex');
  const begin = hs.beginHandshake({ claimedOrigin: A, senderOrigin: A,
    chains: ['kat:testnet'], embedded: false, sessionKeyHex: key, tabId: 1 });
  const proof = createHmac('sha256', Buffer.from(key, 'hex'))
    .update(`KAT-HANDSHAKE|${A}|kat:testnet|${begin.nonce}`).digest('hex');
  const answer = await hs.answerChallenge({ challengeId: begin.challengeId,
    proofHex: proof, senderOrigin: A });
  assert.equal(answer.state, 'PENDING_USER_CONSENT');
  hs.revoke(A); // disconnect while consent on screen
  assert.equal(hs.decideConsent(answer.consentId,
    { userApproved: true, fromExtensionUi: true }).authorized, false,
    'pre-disconnect consent cannot mint a session after disconnect');
  assert.notEqual(hs.pollConsent({ consentId: answer.consentId, senderOrigin: A }).authorized, true);
  // Challenge begun before disconnect is dead too.
  const begin2 = hs.beginHandshake({ claimedOrigin: A, senderOrigin: A,
    chains: ['kat:testnet'], embedded: false, sessionKeyHex: key, tabId: 1 });
  hs.revoke(A);
  const proof2 = createHmac('sha256', Buffer.from(key, 'hex'))
    .update(`KAT-HANDSHAKE|${A}|kat:testnet|${begin2.nonce}`).digest('hex');
  assert.equal((await hs.answerChallenge({ challengeId: begin2.challengeId,
    proofHex: proof2, senderOrigin: A })).authorized, false);
});

await test('kat_disconnect (revokeSession) revokes; wrong origin cannot', async () => {
  const hs = authority();
  const sa = await connect(hs, A, 1);
  assert.equal(hs.revokeSession(sa.sessionId, B).authorized, false);
  assert.ok(auth(hs, sa.sessionId, A), 'cross-origin disconnect attempt ignored');
  const out = hs.revokeSession(sa.sessionId, A);
  assert.equal(out.state, 'DISCONNECTED');
  assert.equal(auth(hs, sa.sessionId, A), false);
  assert.equal(hs.touchSession(sa.sessionId, A, 1).authorized, false, 'no resume');
});

await test('disconnect-all revokes every site, vault stays unlocked', async () => {
  const hs = authority();
  const sa = await connect(hs, A, 1);
  const sb = await connect(hs, B, 2);
  const out = hs.disconnectAll();
  assert.deepEqual([...out.origins].sort(), [A, B].sort());
  assert.equal(hs.locked, false);
  assert.equal(auth(hs, sa.sessionId, A), false);
  assert.equal(auth(hs, sb.sessionId, B), false);
  assert.equal(hs.touchSession(sa.sessionId, A, 1).authorized, false);
  const sa2 = await connect(hs, A, 1); // fresh consent reconnects
  assert.ok(auth(hs, sa2.sessionId, A));
});

await test('locked-state disconnect: revocation needs no unlock, survives unlock', async () => {
  const hs = authority();
  const sa = await connect(hs, A, 1);
  hs.lockAll();
  assert.equal(hs.locked, true);
  hs.revoke(A); // popup unlock-screen Disconnect while locked
  hs.disconnectAll();
  hs.unlock();
  assert.equal(auth(hs, sa.sessionId, A), false, 'old session never resurrects');
  assert.equal(hs.touchSession(sa.sessionId, A, 1).authorized, false);
  const sa2 = await connect(hs, A, 1);
  assert.ok(auth(hs, sa2.sessionId, A), 'reconnect after fresh consent');
});

await test('queued requests for a disconnected origin die with it', () => {
  const q = new PendingRequestQueue();
  q.enqueue({ id: 'c1', kind: 'connect', origin: A, chains: ['kat:testnet'] });
  q.enqueue({ id: 'p1', kind: 'psbt', origin: A, packet: {}, summary: 'x' });
  q.enqueue({ id: 'p2', kind: 'psbt', origin: B, packet: {}, summary: 'x' });
  assert.equal(q.removeOrigin(A), 2);
  assert.equal(q.count, 1);
  assert.equal(q.poll('p1', A).authorized, false);
  assert.equal(q.get('p2').origin, B, 'other origin queue untouched');
});

await test('inpage: disconnect accountsChanged [] -> getAccounts [], no PSBT queue; lock keeps queue', async () => {
  const src = readFileSync(new URL('../extension/inpage.js', import.meta.url), 'utf8');
  const listeners = [];
  const posted = [];
  const sandbox = { console, crypto: globalThis.crypto, setTimeout: () => 0, clearTimeout: () => {}, Event };
  sandbox.window = {
    location: { origin: A },
    addEventListener: (ev, fn) => { if (ev === 'message') listeners.push(fn); },
    dispatchEvent: () => {},
    postMessage: (msg) => posted.push(msg),
  };
  sandbox.window.window = sandbox.window;
  vm.createContext(sandbox);
  vm.runInContext(src, sandbox);
  const cat = sandbox.window.cat;
  const fire = (data) => listeners.forEach((fn) =>
    fn({ source: sandbox.window, origin: A, data }));
  assert.deepEqual(await cat.getAccounts(), [], 'not connected: []');
  fire({ __katordinalsExpose: true, origin: A, chains: ['kat:testnet'] });
  // Lock: queue-after-lock PSBT path still reaches the bridge.
  fire({ __katordinalsEvent: true, event: 'vaultLocked', payload: { locked: true }, locked: true });
  fire({ __katordinalsEvent: true, event: 'accountsChanged', payload: [], locked: true });
  const queued = cat.request('kat_signPsbt', { packet: {} }).catch((e) => e.message);
  await tick();
  assert.ok(posted.some((m) => m.__katordinals === true && m.method === 'kat_signPsbt'),
    'locked-but-connected site may queue PSBT for unlock approval');
  // Disconnect (unlocked revocation): queue path dies, accounts [].
  fire({ __katordinalsExpose: true, origin: A, chains: ['kat:testnet'] });
  fire({ __katordinalsEvent: true, event: 'accountsChanged', payload: [], locked: false });
  assert.deepEqual(await cat.getAccounts(), [], 'after disconnect: [] immediately');
  await assert.rejects(cat.request('kat_signPsbt', { packet: {} }), /UNAUTHORIZED/,
    'disconnected site cannot queue/sign');
  // disconnect() itself also clears the queue path.
  fire({ __katordinalsExpose: true, origin: A, chains: ['kat:testnet'] });
  const disc = cat.disconnect();
  await tick();
  const req = posted.find((m) => m.__katordinals === true && m.method === 'kat_disconnect');
  assert.ok(req, 'disconnect() sends kat_disconnect');
  fire({ __katordinalsResponse: true, id: req.id,
    response: { ok: true, result: { disconnected: true, origin: A } } });
  await disc;
  assert.deepEqual(await cat.getAccounts(), []);
  await assert.rejects(cat.request('kat_signPsbt', { packet: {} }), /UNAUTHORIZED/);
  void queued;
});

await test('wiring: locked popup list, background revocation, desktop record+clear', () => {
  const read = (p) => readFileSync(new URL('../' + p, import.meta.url), 'utf8');
  const html = read('extension/popup.html');
  for (const needle of ['id="connected-sites"', 'id="connected-sites-locked"',
    'id="disconnect-all"', 'id="disconnect-all-locked"',
    'never requires unlocking']) {
    assert.ok(html.includes(needle), `popup.html: ${needle}`);
  }
  const popup = read('extension/popup.js');
  for (const needle of ['renderConnectedSites(); // locked too',
    "send({type:'KAT_UI_DISCONNECT_SITE',origin})",
    "send({type:'KAT_UI_DISCONNECT_ALL'})",
    "$('disconnect-all-locked').onclick=disconnectAllSites",
    "invoke('disconnect_connect')"]) {
    assert.ok(popup.includes(needle), `popup.js: ${needle}`);
  }
  const bg = read('extension/background.js');
  for (const needle of ['KAT_UI_DISCONNECT_SITE', 'KAT_UI_DISCONNECT_ALL',
    'KAT_UI_RECORD_DESKTOP_SITE', 'clearBridgeSession',
    "'katordinals.session.'+origin", 'pendingQueue.removeOrigin',
    'Queue-after-lock is for previously consented sites only',
    'Revocation never requires unlock']) {
    assert.ok(bg.includes(needle), `background: ${needle}`);
  }
  const bridge = read('extension/content-bridge.js');
  assert.ok(bridge.includes('locked: msg.locked === true'), 'bridge forwards locked flag');
  assert.ok(bridge.includes('storeSession(null)'), 'bridge clears resume key');
  const dc = read('desktop/desktop-connect.js');
  assert.ok(dc.includes('KAT_UI_RECORD_DESKTOP_SITE'), 'desktop approval recorded as connected site');
  const rust = read('desktop/src-tauri/src/main.rs');
  assert.ok(rust.includes('fn disconnect_connect') && rust.includes('clear_connect'),
    'desktop Rust disconnect clears pending+result');
  // Standalone: honest no-dApp note, no fake disconnect button.
  const standalone = readFileSync(
    new URL('../../kat-wallet/app/index.html', import.meta.url), 'utf8');
  assert.ok(standalone.includes('no dApp connection feature'),
    'standalone no-dApp note present');
  assert.ok(!/>[^<]*Disconnect/.test(standalone), 'standalone has no fake disconnect');
});

await test('portal: pill disconnect revokes, no auto-reconnect, reconnect = fresh approval', async () => {
  const portalPath = new URL('../../kat-five-guardians/website/index.html', import.meta.url);
  if (!existsSync(portalPath)) { console.log('skip portal (sibling absent)'); return; }
  const idx = readFileSync(portalPath, 'utf8');
  assert.ok(idx.includes('data-kw-pop="disconnect"'), 'pill dropdown Disconnect present');
  const script = idx.match(/BEGIN GENERATED KATORDINALS WALLET JS[\s\S]*?<script>([\s\S]*?)<\/script>/)[1];
  const mk = (attrs = {}) => ({ hidden: true, textContent: '', value: 'kat:testnet',
    _l: {}, _a: attrs, addEventListener(ev, fn) { this._l[ev] = fn; },
    getAttribute(k) { return this._a[k]; },
    click() { return this._l.click && this._l.click({ target: this }); },
    contains: () => false, append() {}, setAttribute() {} });
  const els = {};
  for (const id of ['kw', 'kw-status', 'kw-prompt', 'kw-approve', 'kw-chain',
    'hm-connect', 'kw-pop', 'kw-toast', 'kw-banner', 'kw-modal',
    'kw-modal-status', 'kw-pop-addr', 'kw-pop-net', 'kw-pop-note']) els[id] = mk();
  const kwBtns = ['ext', 'sign', 'wc', 'approve', 'reject', 'kill']
    .map((a) => mk({ 'data-kw': a }));
  const popBtns = ['copy', 'explorer', 'format', 'verify', 'disconnect']
    .map((a) => mk({ 'data-kw-pop': a }));
  const choiceBtns = ['ext', 'desktop', 'desktop-code', 'web', 'close']
    .map((a) => mk({ 'data-kw-choice': a }));
  const calls = { disconnect: 0, requestAccounts: 0, getAccounts: 0 };
  const listeners = {};
  const provider = { isKatordinalsWallet: true,
    on: (ev, fn) => { listeners[ev] = fn; },
    getAccounts: async () => { calls.getAccounts++; return ['tkat1testnetaccount000']; },
    requestAccounts: async () => { calls.requestAccounts++; return ['tkat1testnetaccount000']; },
    getNetwork: async () => 'testnet',
    disconnect: async () => { calls.disconnect++;
      if (listeners.accountsChanged) listeners.accountsChanged([]); },
    request: async () => { throw new Error('WALLET_UNKNOWN_METHOD'); } };
  const sandbox = { console, crypto: globalThis.crypto, setTimeout: () => 0, clearTimeout: () => {},
    setInterval: () => 0, clearInterval: () => {},
    document: { getElementById: (id) => els[id] || null,
      querySelector: () => null,
      querySelectorAll: (sel) => sel === '[data-kw]' ? kwBtns
        : sel === '[data-kw-pop]' ? popBtns
        : sel === '[data-kw-choice]' ? choiceBtns : [],
      createElement: () => mk(), addEventListener: () => {} } };
  sandbox.window = { location: { protocol: 'https:', origin: B, search: '', hostname: 'rtbnxh.github.io' },
    cat: provider, addEventListener: () => {} };
  vm.createContext(sandbox);
  vm.runInContext(script, sandbox);
  const W = sandbox.window.__katWallet;
  await tick(); // autoReconnect session resume
  assert.equal(W.account(), 'tkat1testnetaccount000', 'session resumed on load');
  assert.ok(els['hm-connect'].textContent.includes('0 KAT') ||
    W.account(), 'pill shows connected account');
  // Pill dropdown Disconnect.
  await popBtns[4].click(); await tick();
  assert.equal(calls.disconnect, 1, 'window.cat disconnect() called');
  assert.equal(W.account(), null, 'account cleared');
  assert.equal(els['hm-connect'].textContent, 'Connect', 'pill reverts to Connect');
  assert.equal(els['kw-toast'].textContent, 'Wallet disconnected', 'toast shown');
  assert.equal(els['kw-toast'].hidden, false);
  assert.ok(els['kw-status'].textContent.includes('Site revoked'), 'revocation reported');
  // Refresh/auto-reconnect must NOT resurrect, even though the stub
  // provider would still answer getAccounts (revoke-failed worst case).
  const before = calls.getAccounts;
  await W.autoReconnect(); await tick();
  assert.equal(W.account(), null, 'no silent reconnect after disconnect');
  assert.equal(calls.getAccounts, before, 'auto-reconnect probe suppressed');
  assert.equal(W.disconnected(), true);
  // Reconnect is user-initiated and goes through requestAccounts
  // (fresh approval popup in the extension).
  kwBtns[0].click(); await tick(); await tick();
  assert.equal(calls.requestAccounts, 1, 'reconnect requires fresh approval');
  assert.equal(W.account(), 'tkat1testnetaccount000');
  // Popup-initiated disconnect arrives as accountsChanged [].
  listeners.accountsChanged([]); await tick();
  assert.equal(W.account(), null, 'accountsChanged [] handled');
  assert.equal(els['hm-connect'].textContent, 'Connect');
  await W.autoReconnect(); await tick();
  assert.equal(W.account(), null, 'revoked origin not resurrected');
});

console.log(`disconnect: ${passed} tests passed`);
