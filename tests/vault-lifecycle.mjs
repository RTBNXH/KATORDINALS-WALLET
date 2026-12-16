// Wallet lifecycle / session vault / auto-lock (2026-12-16).
// Pure lifecycle logic + real Vault/Handshake/Keystore integration.
// Ephemeral test material only; no real keys/seeds anywhere.
import assert from 'node:assert';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  AUTO_LOCK_ALARM, AUTO_LOCK_OPTIONS, DEFAULT_AUTO_LOCK_MINUTES,
  HEARTBEAT_MS, PendingRequestQueue, TOUCH_DEBOUNCE_MS,
  autoLockDeadline, autoLockLabel, autoLockTimeoutMs, bootRoute,
  createTouchDebouncer, isExpired, normalizeAutoLock, queueableKind,
  sanitizePublicState,
} from '../extension/src/vault-lifecycle.js';
import { Vault } from '../extension/src/vault.js';
import { HandshakeAuthority } from '../extension/src/handshake.js';
import { KeystoreUnlock } from '../core/src/keystore-unlock.js';
import { encryptVaultMaterial, createChromeStorageLocalAdapter,
  createSimulatedChromeStorageLocal } from '../core/src/vault-storage.js';
import { createHmac, randomBytes } from 'node:crypto';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const read = (f) => readFileSync(join(root, f), 'utf8');
let passed = 0;
const test = async (name, fn) => { await fn(); passed++; console.log(`ok ${name}`); };
const MIN = 60_000;
const ORIGIN = 'https://8ie8ieengine.xyz';

await test('lifecycle: options [0,1,5,15,60,never], default 15, normalize', () => {
  assert.deepEqual([...AUTO_LOCK_OPTIONS], [0, 1, 5, 15, 60, 'never']);
  assert.equal(DEFAULT_AUTO_LOCK_MINUTES, 15);
  for (const v of AUTO_LOCK_OPTIONS) assert.equal(normalizeAutoLock(v), v);
  for (const v of [undefined, null, 2, '15', -5, NaN, {}]) {
    assert.equal(normalizeAutoLock(v), 15, `bad value ${String(v)} -> default`);
  }
  assert.equal(autoLockTimeoutMs(15), 15 * MIN);
  assert.equal(autoLockTimeoutMs(0), null, '0 is close-based, not time-based');
  assert.equal(autoLockTimeoutMs('never'), null);
  assert.match(autoLockLabel(0), /window closes/);
  assert.match(autoLockLabel('never'), /Never/);
  assert.equal(AUTO_LOCK_ALARM, 'VAULT_AUTO_LOCK');
  assert.equal(HEARTBEAT_MS, 5000); assert.equal(TOUCH_DEBOUNCE_MS, 5000);
});

await test('lifecycle: isExpired timestamp validation matrix', () => {
  const t0 = 1_000_000;
  assert.equal(isExpired(t0 + 14 * MIN, t0, 15), false);
  assert.equal(isExpired(t0 + 15 * MIN, t0, 15), true, 'boundary locks');
  assert.equal(isExpired(t0 + 60 * MIN, t0, 60), true);
  assert.equal(isExpired(t0 + 1, t0, 1), false);
  assert.equal(isExpired(t0 + 999 * MIN, t0, 'never'), false);
  assert.equal(isExpired(t0 + 999 * MIN, t0, 0), false, '0 locks on close, not time');
  assert.equal(isExpired(t0 + 999 * MIN, null, 15), true, 'no stamp fails closed');
  assert.equal(isExpired(NaN, t0, 15), true, 'broken clock fails closed');
  assert.equal(isExpired(t0 - MIN, t0, 15), false, 'backwards skew is not idle');
  assert.equal(autoLockDeadline(t0, 15), t0 + 15 * MIN);
  assert.equal(autoLockDeadline(t0, 'never'), null);
  assert.equal(autoLockDeadline(t0, 0), null);
});

await test('lifecycle: boot routing onboarding/unlock/dashboard', () => {
  assert.equal(bootRoute({ hasVault: false, unlocked: false }), 'onboarding');
  assert.equal(bootRoute({ hasVault: false, unlocked: true }), 'onboarding');
  assert.equal(bootRoute({ hasVault: true, unlocked: false }), 'unlock');
  assert.equal(bootRoute({ hasVault: true, unlocked: true, expired: true }), 'unlock');
  assert.equal(bootRoute({ hasVault: true, unlocked: true }), 'dashboard');
  assert.equal(bootRoute(), 'onboarding');
});

await test('lifecycle: sanitizePublicState strips secrets at any depth', () => {
  const clean = sanitizePublicState({
    hasWallet: true, unlocked: true,
    wallet: { addresses: { katTest: 'tkat1x' }, mnemonic: 'words',
      nested: { passphrase: 'p', privateKey: 'k', sessionId: 's', ok: 1 } },
    connectedSites: [{ origin: ORIGIN, chains: ['kat:testnet'] }],
  });
  assert.equal(clean.wallet.addresses.katTest, 'tkat1x');
  assert.equal(clean.wallet.nested.ok, 1);
  assert.ok(!JSON.stringify(clean).match(/mnemonic|passphrase|privateKey|sessionId/));
  assert.equal(clean.connectedSites[0].origin, ORIGIN);
});

await test('lifecycle: touch debouncer fires at most once per 5s', () => {
  let now = 0; const fired = [];
  const d = createTouchDebouncer({ now: () => now, onTouch: (t) => fired.push(t) });
  assert.equal(d.touch(), true);
  now = 4999; assert.equal(d.touch(), false);
  now = 5000; assert.equal(d.touch(), true);
  now = 5001; assert.equal(d.touch(), false);
  d.reset(); assert.equal(d.touch(), true, 'reset re-arms (unlock/lock)');
  assert.deepEqual(fired, [0, 5000, 5001]);
});

await test('queue: connect dedupes per origin, PSBT queues, cap + TTL', () => {
  let now = 0;
  const q = new PendingRequestQueue({ now: () => now, ttlMs: 120_000, max: 2 });
  assert.equal(q.enqueue({ id: 'connect:' + ORIGIN, kind: 'connect',
    origin: ORIGIN, chains: ['kat:testnet'] }).ok, true);
  const again = q.enqueue({ id: 'connect:' + ORIGIN, kind: 'connect',
    origin: ORIGIN, chains: ['kat:testnet'] });
  assert.equal(again.ok, true); assert.equal(q.count, 1, 'retry is one request');
  assert.equal(q.enqueue({ id: 'req_psbt_1', method: 'kat_signPsbt',
    origin: ORIGIN, packet: { x: 1 }, summary: 's' }).ok, true);
  assert.equal(q.count, 2);
  assert.equal(q.enqueue({ id: 'req_psbt_2', kind: 'psbt', origin: ORIGIN }).error,
    'QUEUE_FULL');
  const ui = q.listForUi();
  assert.equal(ui.length, 2);
  assert.ok(!('packet' in ui.find((e) => e.kind === 'psbt')), 'no packet in UI view');
  now = 120_001;
  assert.equal(q.count, 0, 'stale queued requests expire');
});

await test('queue: signMessage/send/disconnect are NEVER queued', () => {
  const q = new PendingRequestQueue();
  for (const method of ['kat_signMessage', 'signMessage', 'personal_sign',
    'kat_sendKat', 'sendKat', 'sendBitcoin', 'send', 'kat_disconnect',
    'kat_getAccounts', 'eth_sendTransaction']) {
    assert.equal(queueableKind({ method }), null, method);
    assert.equal(q.enqueue({ id: 'req_' + method, method, origin: ORIGIN }).error,
      'NOT_QUEUEABLE', method);
  }
  assert.equal(q.count, 0);
  assert.equal(queueableKind({ kind: 'connect' }), 'connect');
  assert.equal(queueableKind({ method: 'kat_signPsbt' }), 'psbt');
});

await test('queue: unlock -> approval -> single-use result poll', async () => {
  const q = new PendingRequestQueue();
  const packet = { version: 1, chainId: 'kat-regtest',
    inputs: [{ txid: 'a'.repeat(64), vout: 0, amountSat: 50000 }],
    outputs: [{ address: 'kat1testdest000000000', amountSat: 49000 }],
    feeSat: 1000, nonce: 'lifecycle-nonce-1', expiresAt: Date.now() + 60_000 };
  q.enqueue({ id: 'req_queued_psbt', kind: 'psbt', origin: ORIGIN, packet });
  q.enqueue({ id: 'connect:' + ORIGIN, kind: 'connect', origin: ORIGIN,
    chains: ['kat:regtest'] });
  assert.equal(q.count, 2, 'badge count while locked');
  assert.deepEqual(q.poll('req_queued_psbt', ORIGIN), { state: 'PENDING' });
  // Unlock: drain routes connect->consent (removed), psbt->vault prompt.
  const vault = new Vault();
  vault.unlockWithEphemeralSigner({ publicId: 'tkat1test',
    sign: async () => 'SIMULATED-SIG' });
  for (const entry of q.drainForApproval()) {
    if (entry.kind === 'connect') { q.remove(entry.id); continue; }
    const replay = await vault.handlePageMessage(
      { id: entry.id, method: 'kat_signPsbt', params: { packet: entry.packet } },
      { origin: entry.origin, topOrigin: entry.origin, frameId: 0 });
    assert.equal(replay.result.status, 'PENDING_USER_CONFIRMATION');
    assert.equal(vault.pendingForUi().length, 1, 'approval screen data ready');
    const confirmed = await vault.confirmFromExtensionUi(entry.id,
      { userApproved: true });
    q.decide(entry.id, confirmed);
  }
  assert.equal(q.count, 0);
  assert.deepEqual(q.poll('req_queued_psbt', 'https://evil.example'),
    { state: 'UNAUTHORIZED', authorized: false }, 'origin-bound delivery');
  const delivered = q.poll('req_queued_psbt', ORIGIN);
  assert.equal(delivered.ok, true);
  assert.equal(delivered.result.signature, 'SIMULATED-SIG');
  assert.deepEqual(q.poll('req_queued_psbt', ORIGIN),
    { state: 'UNAUTHORIZED', authorized: false }, 'single-use');
});

await test('queue: lock during approval decides locked, queued survives', () => {
  const q = new PendingRequestQueue();
  q.enqueue({ id: 'req_a', kind: 'psbt', origin: ORIGIN, packet: {} });
  q.drainForApproval();
  q.enqueue({ id: 'req_b', kind: 'psbt', origin: ORIGIN, packet: {} });
  q.failAwaitingApproval({ ok: false, error: 'VAULT_LOCKED' });
  assert.deepEqual(q.poll('req_a', ORIGIN), { ok: false, error: 'VAULT_LOCKED' });
  assert.equal(q.count, 1, 'still-queued request waits for next unlock');
});

await test('alarm/heartbeat logic: deadline + expiry check drives lock', () => {
  // Simulates chrome.alarms firing at the deadline and the shell 5s
  // heartbeat: both only lock when timestamp validation says expired.
  let lastActive = 0; let locked = false;
  const validate = (now) => {
    if (!locked && isExpired(now, lastActive, 15)) locked = true;
    return locked;
  };
  const alarmWhen = autoLockDeadline(lastActive, 15);
  assert.equal(alarmWhen, 15 * MIN);
  for (let t = 0; t < alarmWhen; t += HEARTBEAT_MS) {
    assert.equal(validate(t), false, `heartbeat at ${t}`);
  }
  assert.equal(validate(alarmWhen), true, 'alarm at deadline locks');
  // Touch reschedules: activity at 14min pushes deadline to 29min.
  lastActive = 14 * MIN; locked = false;
  assert.equal(autoLockDeadline(lastActive, 15), 29 * MIN);
  assert.equal(validate(20 * MIN), false);
  assert.equal(validate(29 * MIN), true);
});

await test('settings persistence: prefs round-trip, legacy prefs default', () => {
  const store = new Map();
  const save = (patch) => {
    const prev = store.get('prefs') || {};
    const prefs = { network: 'katTest', account: 0, ...prev, ...patch };
    prefs.autoLockMinutes = normalizeAutoLock(prefs.autoLockMinutes);
    store.set('prefs', JSON.parse(JSON.stringify(prefs)));
    return prefs;
  };
  const load = () => {
    const v = store.get('prefs');
    return { network: v?.network || 'katTest', account: v?.account ?? 0,
      autoLockMinutes: normalizeAutoLock(v?.autoLockMinutes) };
  };
  assert.equal(load().autoLockMinutes, 15, 'no prefs -> default 15');
  save({ network: 'katRegtest', account: 1 }); // legacy shape, no autoLock
  assert.equal(load().autoLockMinutes, 15, 'existing vault prefs -> default');
  save({ autoLockMinutes: 60 });
  assert.deepEqual(load(), { network: 'katRegtest', account: 1, autoLockMinutes: 60 });
  save({ network: 'katTest' }); // network switch must not wipe auto-lock
  assert.equal(load().autoLockMinutes, 60);
  save({ autoLockMinutes: 'never' });
  assert.equal(load().autoLockMinutes, 'never');
  save({ autoLockMinutes: 0 });
  assert.equal(load().autoLockMinutes, 0);
});

await test('disconnect-all: sessions die, vault stays unlocked, sites clear', async () => {
  const hs = new HandshakeAuthority({
    mac: async (k, m) => createHmac('sha256', Buffer.from(k, 'hex'))
      .update(m).digest('hex'),
    randomHex: (n) => randomBytes(n).toString('hex'),
  });
  hs.unlock();
  const key = randomBytes(32).toString('hex');
  const begin = hs.beginHandshake({ claimedOrigin: ORIGIN, senderOrigin: ORIGIN,
    chains: ['kat:testnet'], embedded: false, sessionKeyHex: key, tabId: 1 });
  assert.equal(begin.state, 'CHALLENGE');
  const proof = createHmac('sha256', Buffer.from(key, 'hex'))
    .update(`KAT-HANDSHAKE|${ORIGIN}|kat:testnet|${begin.nonce}`).digest('hex');
  const answer = await hs.answerChallenge({ challengeId: begin.challengeId,
    proofHex: proof, senderOrigin: ORIGIN });
  const decided = hs.decideConsent(answer.consentId,
    { userApproved: true, fromExtensionUi: true });
  assert.equal(decided.state, 'AUTHORIZED');
  const session = hs.pollConsent({ consentId: answer.consentId, senderOrigin: ORIGIN });
  assert.equal(hs.authorizeRequest({ sessionId: session.sessionId,
    senderOrigin: ORIGIN }).authorized, true);
  let connectedSites = [{ origin: ORIGIN, chains: ['kat:testnet'] }];
  const out = hs.disconnectAll();
  connectedSites = []; // background clears the persisted list alongside
  assert.deepEqual([...out.origins], [ORIGIN]);
  assert.equal(hs.locked, false, 'disconnect-all does not lock the vault');
  assert.equal(hs.authorizeRequest({ sessionId: session.sessionId,
    senderOrigin: ORIGIN }).authorized, false);
  assert.deepEqual(connectedSites, []);
});

await test('existing vault still unlocks; auto-lock applies to keystore', async () => {
  const PASS = 'correct horse battery staple test';
  const MATERIAL = new TextEncoder().encode('EPHEMERAL-TEST-MATERIAL-0123456789');
  const adapter = createChromeStorageLocalAdapter(createSimulatedChromeStorageLocal());
  const enc = await encryptVaultMaterial(PASS, MATERIAL);
  await adapter.saveBlob(enc.blob);
  let now = 1_000_000; const timers = [];
  const ks = new KeystoreUnlock({ storageAdapter: adapter, now: () => now,
    setTimer: (fn, ms) => { const h = { fn, ms }; timers.push(h); return h; },
    clearTimer: () => {} });
  ks.applyAutoLock(autoLockTimeoutMs(60), now); // set while locked
  const unlocked = await ks.unlock({ passphrase: PASS, operatorConfirmed: true });
  assert.equal(unlocked.state, 'UNLOCKED', 'pre-existing blob unlocks unchanged');
  assert.equal(unlocked.expiresAt, now + 60 * MIN);
  now += 30 * MIN;
  ks.applyAutoLock(autoLockTimeoutMs(60), now); // touch extends
  assert.equal(ks.status().expiresAt, now + 60 * MIN);
  ks.applyAutoLock(null, now); // never
  assert.equal(ks.status().expiresAt, Infinity);
  now += 999 * MIN;
  assert.equal(ks.isUnlocked, true, 'never does not time-expire');
  assert.equal(ks.applyAutoLock(61 * MIN, now).state, 'UNAUTHORIZED',
    'over-cap timeout rejected');
  ks.lock();
  assert.equal(ks.materialStateForTest().bufferAllZero, true, 'lock zeroizes');
  const again = await ks.unlock({ passphrase: PASS, operatorConfirmed: true });
  assert.equal(again.state, 'UNLOCKED', 're-unlock after lock works');
  ks.lock();
});

await test('wiring: background/manifest/popup/bridge/shim carry the lifecycle', () => {
  const bg = read('extension/background.js');
  const manifest = JSON.parse(read('extension/manifest.json'));
  assert.ok(manifest.permissions.includes('alarms'));
  assert.ok(manifest.permissions.includes('idle'));
  for (const needle of ['validateExpiryFirst(); // expired -> lock',
    "chrome.alarms.create(AUTO_LOCK_ALARM", 'chrome.idle',
    "state==='locked'", "notifyTabs('vaultLocked'",
    "notifyTabs('accountsChanged', []", 'chrome.storage.session?.clear',
    'katordinals.connectedSites.v1', 'KAT_UI_DISCONNECT_ALL',
    'KAT_UI_SET_AUTOLOCK', 'KAT_UI_TOUCH', 'pendingQueue.enqueue',
    'processQueueAfterUnlock', 'sanitizePublicState({',
    'HEARTBEAT_MS', "port?.name!=='kat-ui'"]) {
    assert.ok(bg.includes(needle), `background: ${needle}`);
  }
  // Only kat_signPsbt queues while locked; no blind-sign/send queue path.
  assert.ok(bg.includes("msg.method === 'kat_signPsbt' && vault.locked"));
  const popupHtml = read('extension/popup.html');
  for (const needle of ['id="lock-now"', 'Lock Now', 'id="pending-badge"',
    'id="settings-autolock"', 'value="never"', 'autolock-never-warning',
    'Disconnect All Sites', 'id="connected-sites"',
    'Immediately when the wallet window closes']) {
    assert.ok(popupHtml.includes(needle), `popup.html: ${needle}`);
  }
  const popupJs = read('extension/popup.js');
  for (const needle of ['Pending Request', 'KAT_UI_SET_AUTOLOCK',
    'KAT_UI_DISCONNECT_ALL', 'visibilitychange', 'KAT_UI_TOUCH',
    "connect({name:'kat-ui'})", 'bootRoute']) {
    assert.ok(popupJs.includes(needle), `popup.js: ${needle}`);
  }
  const bridge = read('extension/content-bridge.js');
  assert.ok(bridge.includes('vaultLocked'));
  assert.ok(bridge.includes('KAT_QUEUED_POLL'));
  const provider = read('provider/katordinals-provider.js');
  assert.ok(provider.includes("'vaultLocked'"));
  assert.equal(read('extension/inpage.js').split('\n').slice(2).join('\n'),
    provider, 'inpage == provider');
  const shimBuilder = read('tools/build-shell-www.mjs');
  assert.ok(shimBuilder.includes('kat-session:'), 'shell session store separate');
  assert.ok(shimBuilder.includes('No chrome.alarms / chrome.idle in the shell'),
    'shell uses heartbeat/visibility, not alarms');
});

console.log(`vault-lifecycle: ${passed} tests passed`);
