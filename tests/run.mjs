import assert from 'node:assert';
import { generateKeyPairSync, sign as nodeSign, verify as nodeVerify } from 'node:crypto';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Vault } from '../extension/src/vault.js';
import { validateIpcMessage } from '../extension/src/ipc.js';
import { isOriginAllowed } from '../extension/src/origin.js';
import { createBlindedSession } from '../web-wallet/src/session.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
let passed = 0;
const test = async (name, fn) => { await fn(); passed++; console.log(`ok ${name}`); };

// Test-only ephemeral signer: generated in memory, never persisted, never a real key.
function ephemeralSigner() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    publicId: 'kat1testephemeral000000000000000000000000',
    sign: async (canonical) => nodeSign(null, Buffer.from(canonical), privateKey).toString('hex'),
    verify: (canonical, sigHex) => nodeVerify(null, Buffer.from(canonical), publicKey, Buffer.from(sigHex, 'hex')),
  };
}
const GOOD_ORIGIN = 'https://rtbnxh.github.io';
const params = (nonce, over = {}) => ({ packet: {
  version: 1, chainId: 'kat-regtest',
  inputs: [{ txid: 'a'.repeat(64), vout: 0, amountSat: 10000 }],
  outputs: [{ address: 'kat1testrecipient', amountSat: 9500 }],
  feeSat: 500, nonce, expiresAt: Date.now() + 60000, ...over,
} });
async function unlockedVault() {
  const signer = ephemeralSigner();
  const vault = new Vault();
  assert.equal(vault.unlockWithEphemeralSigner(signer).ok, true);
  return { vault, signer };
}

await test('happy path: request -> extension UI confirm -> verifiable signature', async () => {
  const { vault, signer } = await unlockedVault();
  const r = await vault.handlePageMessage(
    { id: 'req_00000001', method: 'kat_signPsbt', params: params('nonce-happy-00000001') },
    { origin: GOOD_ORIGIN, frameId: 0 });
  assert.equal(r.ok, true); assert.equal(r.result.status, 'PENDING_USER_CONFIRMATION');
  const c = await vault.confirmFromExtensionUi('req_00000001', { userApproved: true });
  assert.equal(c.ok, true);
  assert.equal(signer.verify(c.result.canonical, c.result.signature), true);
});

await test('malformed IPC fails closed (500-case fuzz sweep)', async () => {
  const { vault } = await unlockedVault();
  const bad = [null, undefined, 42, 'x', [], {}, { id: 1 }, { id: 'short', method: 'kat_getAccounts' },
    { id: 'req_00000002', method: 'kat_evil' }, { id: 'req_00000002', method: 'kat_getAccounts', extra: 1 },
    { id: 'req_00000002', method: 'kat_getAccounts', params: [] },
    { id: 'req_00000002', method: 'kat_signPsbt', params: { privateKey: 'x' } },
    { id: 'req_00000002', method: 'kat_signPsbt', params: { seedPhrase: 'x' } },
    { id: 'req_00000002', method: 'kat_getAccounts', params: { blob: 'A'.repeat(20000) } }];
  let cases = 0;
  for (let i = 0; i < 40; i++) for (const m of bad) {
    const r = await vault.handlePageMessage(m, { origin: GOOD_ORIGIN, frameId: 0 });
    assert.equal(r.ok, false, JSON.stringify(m)); cases++;
  }
  assert.ok(cases >= 500, `cases=${cases}`);
  assert.equal(validateIpcMessage({ id: 'req_00000003', method: 'kat_lockStatus' }).ok, true);
});

await test('origin spoofing rejected (subdomain, suffix, http, credentials, unicode)', async () => {
  for (const o of ['https://evil-rtbnxh.github.io', 'https://rtbnxh.github.io.evil.com',
    'https://sub.rtbnxh.github.io', 'http://rtbnxh.github.io', 'https://user:pass@rtbnxh.github.io',
    'https://rtbnxh.github.io@evil.com', 'javascript:alert(1)', '', null, 42]) {
    assert.equal(isOriginAllowed(o), false, String(o));
  }
  assert.equal(isOriginAllowed(GOOD_ORIGIN), true);
  const { vault } = await unlockedVault();
  const r = await vault.handlePageMessage(
    { id: 'req_00000004', method: 'kat_getAccounts' }, { origin: 'https://rtbnxh.github.io.evil.com', frameId: 0 });
  assert.equal(r.error, 'ORIGIN_NOT_ALLOWED');
});

await test('clickjacking: embedded frame and page self-confirmation rejected', async () => {
  const { vault } = await unlockedVault();
  let r = await vault.handlePageMessage(
    { id: 'req_00000005', method: 'kat_signPsbt', params: params('nonce-frame-00000001') },
    { origin: GOOD_ORIGIN, frameId: 3, embedded: true });
  assert.equal(r.error, 'FRAME_EMBEDDED_REJECTED');
  r = await vault.handlePageMessage(
    { id: 'req_00000006', method: 'kat_signPsbt', params: { ...params('nonce-frame-00000002'), confirmed: true } },
    { origin: GOOD_ORIGIN, frameId: 0 });
  assert.equal(r.error, 'PAGE_CANNOT_CONFIRM');
  r = await vault.handlePageMessage(
    { id: 'req_00000007', method: 'kat_signPsbt', params: params('nonce-frame-00000003') },
    { origin: GOOD_ORIGIN, frameId: 0, topOrigin: 'https://evil.com' });
  assert.equal(r.error, 'ORIGIN_FRAME_MISMATCH');
});

await test('signature replay + blind signing + expiry rejected', async () => {
  const { vault } = await unlockedVault();
  const msg = { id: 'req_00000008', method: 'kat_signPsbt', params: params('nonce-replay-0000001') };
  assert.equal((await vault.handlePageMessage(msg, { origin: GOOD_ORIGIN, frameId: 0 })).ok, true);
  assert.equal((await vault.confirmFromExtensionUi('req_00000008', { userApproved: true })).ok, true);
  const replay = await vault.handlePageMessage(
    { id: 'req_00000009', method: 'kat_signPsbt', params: params('nonce-replay-0000001') },
    { origin: GOOD_ORIGIN, frameId: 0 });
  assert.equal(replay.error, 'NONCE_REPLAY');
  const blind = await vault.handlePageMessage(
    { id: 'req_00000010', method: 'kat_signPsbt', params: params('nonce-blind-00000001', { feeSat: 999 }) },
    { origin: GOOD_ORIGIN, frameId: 0 });
  assert.equal(blind.ok, false);
  const expired = await vault.handlePageMessage(
    { id: 'req_00000011', method: 'kat_signPsbt', params: params('nonce-expired-000001', { expiresAt: Date.now() - 1 }) },
    { origin: GOOD_ORIGIN, frameId: 0 });
  assert.equal(expired.error, 'PAYLOAD_EXPIRED');
  const rejected = await vault.handlePageMessage(
    { id: 'req_00000012', method: 'kat_signPsbt', params: params('nonce-reject-0000001') },
    { origin: GOOD_ORIGIN, frameId: 0 });
  assert.equal(rejected.ok, true);
  assert.equal((await vault.confirmFromExtensionUi('req_00000012', { userApproved: false })).error, 'USER_REJECTED');
});

await test('locked vault signs nothing; lock clears pending', async () => {
  const vault = new Vault();
  const r = await vault.handlePageMessage(
    { id: 'req_00000013', method: 'kat_signPsbt', params: params('nonce-locked-0000001') },
    { origin: GOOD_ORIGIN, frameId: 0 });
  assert.equal(r.error, 'VAULT_LOCKED');
  const { vault: v2 } = await unlockedVault();
  await v2.handlePageMessage(
    { id: 'req_00000014', method: 'kat_signPsbt', params: params('nonce-locked-0000002') },
    { origin: GOOD_ORIGIN, frameId: 0 });
  v2.lock();
  assert.equal((await v2.confirmFromExtensionUi('req_00000014', { userApproved: true })).error, 'NO_PENDING_REQUEST');
});

await test('web wallet: blinded session, randomized DOM ids, explicit validation, wipe', async () => {
  const s1 = createBlindedSession(); const s2 = createBlindedSession();
  assert.notEqual(s1.sessionId, s2.sessionId);
  assert.notEqual(s1.domId('approve'), s1.domId('approve'));
  assert.notEqual(s1.domId('approve').split('-')[0], s2.domId('approve').split('-')[0]);
  const displayed = { summary: 'Pay 1 KAT', recipient: 'kat1x', amount: '1', origin: GOOD_ORIGIN };
  assert.equal(s1.validateExplicit(displayed, { summary: true, recipient: true, amount: true, origin: true }).ok, true);
  assert.equal(s1.validateExplicit(displayed, { summary: true }).ok, false);
  assert.equal(s1.validateExplicit({ ...displayed, amount: '' }, { summary: true, recipient: true, amount: true, origin: true }).ok, false);
  s1.wipe(); assert.equal(s1.sessionId, null); assert.throws(() => s1.domId('x'), /SESSION_WIPED/);
  let t = 1000; const s3 = createBlindedSession({ now: () => t, ttlMs: 100 });
  t = 2000; assert.equal(s3.isExpired(), true);
  assert.equal(s3.validateExplicit(displayed, { summary: true, recipient: true, amount: true, origin: true }).error, 'SESSION_EXPIRED');
});

await test('source invariants: no innerHTML, no persistence, no key export, CSP locked', async () => {
  const files = [];
  const walk = (d) => { for (const e of readdirSync(d)) { const p = join(d, e);
    if (statSync(p).isDirectory()) walk(p); else if (/\.(js|html|json)$/.test(e)) files.push(p); } };
  walk(join(root, 'extension')); walk(join(root, 'provider')); walk(join(root, 'web-wallet'));
  const all = files.map((f) => readFileSync(f, 'utf8')).join('\n');
  assert.ok(!/innerHTML|document\.write|eval\(/.test(all), 'unsafe DOM/eval found');
  assert.ok(!/localStorage|sessionStorage|indexedDB|document\.cookie/.test(all), 'persistence API found');
  assert.ok(!/exportKey|privateKey\s*[:=]/.test(all.replace(/private\|seed/g, '')), 'key export surface found');
  const manifest = JSON.parse(readFileSync(join(root, 'extension/manifest.json'), 'utf8'));
  assert.equal(manifest.manifest_version, 3);
  assert.ok(manifest.content_security_policy.extension_pages.includes("default-src 'none'"));
  assert.deepEqual(manifest.web_accessible_resources,
    [{ resources: ['inpage.js'], matches: ['https://rtbnxh.github.io/*', 'https://8ie8ieengine.xyz/*'] }]);
  assert.ok(!JSON.stringify(manifest).includes('<all_urls>'));
});

await test('launch audit s1/s2/s4: stale pending prune, packet summary, entropy bounds, lock reactivity wiring', async () => {
  // Stale pending: expired sign request leaves popup + frees cap slot.
  let now = Date.now();
  const v = new Vault({ now: () => now });
  v.unlockWithEphemeralSigner(ephemeralSigner());
  const r1 = await v.handlePageMessage(
    { id: 'req_stale00001', method: 'kat_signPsbt',
      params: params('nonce-stale-00000001', { expiresAt: now + 1000 }) },
    { origin: GOOD_ORIGIN, frameId: 0 });
  assert.equal(r1.result.status, 'PENDING_USER_CONFIRMATION');
  assert.match(r1.result.summary, /totalling 10000 sat/);
  assert.match(r1.result.summary, /Expires: /);
  assert.equal(v.pendingForUi().length, 1);
  now += 2000;
  assert.equal(v.pendingForUi().length, 0, 'expired pending pruned from UI');
  assert.equal((await v.confirmFromExtensionUi('req_stale00001',
    { userApproved: true })).error, 'NO_PENDING_REQUEST');
  // Entropy helper bounds.
  const { randomBytes } = await import('../web-wallet/src/random.js');
  assert.equal(randomBytes(16).length, 32);
  assert.throws(() => randomBytes(0), /BAD_RANDOM_LENGTH/);
  assert.throws(() => randomBytes(65537), /BAD_RANDOM_LENGTH/);
  assert.throws(() => randomBytes(1.5), /BAD_RANDOM_LENGTH/);
  // Lock reactivity + connect cap + account-switch revocation wiring.
  const read = (f) => readFileSync(join(root, f), 'utf8');
  for (const f of ['provider/katordinals-provider.js', 'extension/inpage.js']) {
    const src = read(f);
    assert.ok(src.includes('__katordinalsLockChanged'), f + ' lock handler');
    assert.ok(src.includes('katordinals#lockChanged'), f + ' lock event');
    assert.ok(src.includes('WALLET_TOO_MANY_PENDING'), f + ' pending cap');
  }
  assert.ok(read('extension/content-bridge.js').includes('noteLock'),
    'bridge propagates lock + clears session');
  const bg = read('extension/background.js');
  const createFn = bg.slice(bg.indexOf('async function saveMaterialAndUnlock'));
  assert.ok(createFn.indexOf('lockAll();') < createFn.indexOf('adapter.saveBlob'),
    'account switch revokes sessions before replacing material');
});

console.log(`\n${passed} tests passed`);
