// Production keystore unlock + legacy EVM prune regressions (2026-12-13).
// Ephemeral test material/passphrase only — no real keys/seeds anywhere.
import assert from 'node:assert';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { encryptVaultMaterial, createChromeStorageLocalAdapter,
  createSimulatedChromeStorageLocal } from '../core/src/vault-storage.js';
import { KeystoreUnlock, PRODUCTION_PBKDF2_ITERATIONS,
  KEYSTORE_LOCKED_STATE, KEYSTORE_UNAUTHORIZED_STATE } from '../core/src/keystore-unlock.js';
import { WC_CHAINS, WC_METHODS, translateRequest } from '../walletconnect/src/session.js';

let passed = 0;
const test = async (name, fn) => { await fn(); passed++; console.log(`ok ${name}`); };
const PASS = 'correct horse battery staple test';
const MATERIAL = new TextEncoder().encode('EPHEMERAL-TEST-MATERIAL-NOT-A-KEY-0123456789');

async function seeded(blobOverride = null, encryptOpts = {}) {
  const sim = createSimulatedChromeStorageLocal();
  const adapter = createChromeStorageLocalAdapter(sim);
  const enc = await encryptVaultMaterial(PASS, MATERIAL, encryptOpts);
  assert.equal(enc.ok, true);
  await adapter.saveBlob(blobOverride ? blobOverride(enc.blob) : enc.blob);
  return adapter;
}
const noTraces = (state) => {
  assert.ok(Object.isFrozen(state));
  assert.ok(!('error' in state) && !('stack' in state) && !('message' in state));
};

await test('keystore: pinned 600k, frozen LOCKED/UNAUTHORIZED, adapter boundary', async () => {
  assert.equal(PRODUCTION_PBKDF2_ITERATIONS, 600000);
  noTraces(KEYSTORE_LOCKED_STATE); noTraces(KEYSTORE_UNAUTHORIZED_STATE);
  assert.deepEqual({ ...KEYSTORE_LOCKED_STATE }, { state: 'LOCKED', authorized: false });
  assert.deepEqual({ ...KEYSTORE_UNAUTHORIZED_STATE }, { state: 'UNAUTHORIZED', authorized: false });
  assert.throws(() => new KeystoreUnlock({}), /CHROME_STORAGE_LOCAL/);
  assert.throws(() => new KeystoreUnlock({
    storageAdapter: { areaName: 'chrome.storage.sync', loadBlob: async () => null },
  }), /CHROME_STORAGE_LOCAL/);
  const adapter = await seeded();
  assert.throws(() => new KeystoreUnlock({ storageAdapter: adapter, sessionTimeoutMs: 0 }),
    /SESSION_TIMEOUT/);
  const ks = new KeystoreUnlock({ storageAdapter: adapter });
  assert.equal(ks.status(), KEYSTORE_LOCKED_STATE);
  assert.equal(ks.isUnlocked, false);
});

await test('keystore: operator-confirmed unlock happy path, copy zeroized after use', async () => {
  const ks = new KeystoreUnlock({ storageAdapter: await seeded() });
  const state = await ks.unlock({ passphrase: PASS, operatorConfirmed: true });
  assert.equal(state.state, 'UNLOCKED'); assert.equal(state.authorized, true);
  assert.ok(Object.isFrozen(state)); assert.ok(state.expiresAt > Date.now());
  const probe = ks.materialStateForTest();
  assert.equal(probe.unlocked, true);
  assert.equal(probe.bufferLength, MATERIAL.length);
  assert.equal(probe.bufferAllZero, false, 'master material resident while unlocked');
  let capturedCopy = null;
  const used = await ks.withUnlockedMaterial(async (copy) => {
    capturedCopy = copy;
    assert.deepEqual([...copy], [...MATERIAL]);
    return 'SIMULATED-SIGNATURE';
  });
  assert.equal(used.ok, true); assert.equal(used.result, 'SIMULATED-SIGNATURE');
  assert.ok(capturedCopy.every((b) => b === 0), 'callback copy zeroized after use');
  assert.equal(ks.materialStateForTest().bufferAllZero, false, 'master untouched by copy wipe');
  // Returning the copy itself yields only zeros — raw material never exports.
  const leaked = await ks.withUnlockedMaterial(async (copy) => copy);
  assert.ok(leaked.result.every((b) => b === 0));
  ks.lock();
});

await test('keystore: no operator confirmation rejects (truthy is not true), locked use rejected', async () => {
  const ks = new KeystoreUnlock({ storageAdapter: await seeded() });
  for (const operatorConfirmed of [undefined, false, 'true', 1, {}]) {
    const state = await ks.unlock({ passphrase: PASS, operatorConfirmed });
    assert.equal(state, KEYSTORE_UNAUTHORIZED_STATE);
    assert.equal(ks.isUnlocked, false);
  }
  let called = 0;
  const used = await ks.withUnlockedMaterial(async () => { called++; return 'x'; });
  assert.equal(used, KEYSTORE_LOCKED_STATE);
  assert.equal(called, 0, 'locked use never invokes callback');
});

await test('keystore: wrong passphrase, tamper, empty storage fail closed + zeroized', async () => {
  const ks = new KeystoreUnlock({ storageAdapter: await seeded() });
  assert.equal(await ks.unlock({ passphrase: 'wrong passphrase entirely', operatorConfirmed: true }),
    KEYSTORE_UNAUTHORIZED_STATE);
  assert.equal(ks.materialStateForTest().bufferAllZero, true);
  assert.equal(ks.isUnlocked, false);

  const tampered = new KeystoreUnlock({ storageAdapter: await seeded((blob) => ({
    ...blob, data: (blob.data[0] === 'A' ? 'B' : 'A') + blob.data.slice(1),
  })) });
  assert.equal(await tampered.unlock({ passphrase: PASS, operatorConfirmed: true }),
    KEYSTORE_UNAUTHORIZED_STATE);
  assert.equal(tampered.materialStateForTest().bufferAllZero, true);

  const empty = new KeystoreUnlock({
    storageAdapter: createChromeStorageLocalAdapter(createSimulatedChromeStorageLocal()) });
  assert.equal(await empty.unlock({ passphrase: PASS, operatorConfirmed: true }),
    KEYSTORE_UNAUTHORIZED_STATE);
});

await test('keystore: iteration downgrade/upgrade tamper rejected before KDF', async () => {
  for (const iterations of [599999, 100000, 1000, 600001, 2000000]) {
    const ks = new KeystoreUnlock({
      storageAdapter: await seeded((blob) => ({ ...blob, iterations })) });
    assert.equal(await ks.unlock({ passphrase: PASS, operatorConfirmed: true }),
      KEYSTORE_UNAUTHORIZED_STATE, `iterations=${iterations}`);
    assert.equal(ks.isUnlocked, false);
  }
  // Genuine low-cost blob (valid GCM at 100k) is still not production unlock.
  const downgraded = new KeystoreUnlock({
    storageAdapter: await seeded(null, { iterations: 100000 }) });
  assert.equal(await downgraded.unlock({ passphrase: PASS, operatorConfirmed: true }),
    KEYSTORE_UNAUTHORIZED_STATE);
  // Schema/kdf/cipher tamper likewise.
  for (const patch of [{ kdf: 'PBKDF2-HMAC-SHA1' }, { cipher: 'AES-128-GCM' },
    { schema: 'katordinals-vault-v0' }]) {
    const ks = new KeystoreUnlock({
      storageAdapter: await seeded((blob) => ({ ...blob, ...patch })) });
    assert.equal(await ks.unlock({ passphrase: PASS, operatorConfirmed: true }),
      KEYSTORE_UNAUTHORIZED_STATE, JSON.stringify(patch));
  }
});

await test('keystore: lock() zero-fills master buffer, session ends', async () => {
  let lockNotices = 0;
  const ks = new KeystoreUnlock({ storageAdapter: await seeded(),
    onLock: () => { lockNotices++; } });
  await ks.unlock({ passphrase: PASS, operatorConfirmed: true });
  assert.equal(ks.materialStateForTest().bufferAllZero, false);
  assert.equal(ks.lock(), KEYSTORE_LOCKED_STATE);
  const probe = ks.materialStateForTest();
  assert.equal(probe.unlocked, false);
  assert.equal(probe.bufferLength, MATERIAL.length, 'buffer retained for probe');
  assert.equal(probe.bufferAllZero, true, 'master buffer zero-filled on lock');
  assert.equal(lockNotices, 1);
  assert.equal(await ks.withUnlockedMaterial(async () => 'x'), KEYSTORE_LOCKED_STATE);
});

await test('keystore: session timeout auto-locks (injectable timer + clock)', async () => {
  let nowMs = 1_000_000;
  let timerFn = null; let timerMs = null; let cleared = 0;
  const ks = new KeystoreUnlock({ storageAdapter: await seeded(),
    sessionTimeoutMs: 60_000,
    now: () => nowMs,
    setTimer: (fn, ms) => { timerFn = fn; timerMs = ms; return { unref() {} }; },
    clearTimer: () => { cleared++; } });
  const state = await ks.unlock({ passphrase: PASS, operatorConfirmed: true });
  assert.equal(state.expiresAt, 1_060_000);
  assert.equal(timerMs, 60_000);
  nowMs = 1_060_000; timerFn(); // timeout fires
  assert.equal(ks.isUnlocked, false);
  assert.equal(ks.materialStateForTest().bufferAllZero, true, 'zero-filled on timeout');
  assert.equal(ks.status(), KEYSTORE_LOCKED_STATE);

  // Clock expiry alone (timer never fired) also locks on next touch.
  await ks.unlock({ passphrase: PASS, operatorConfirmed: true });
  assert.equal(ks.isUnlocked, true);
  nowMs += 60_001;
  assert.equal(ks.status(), KEYSTORE_LOCKED_STATE);
  assert.equal(ks.materialStateForTest().bufferAllZero, true);
  assert.ok(cleared >= 1, 'stale timers cleared');
});

await test('keystore: callback exception / lock-during-use fail closed, copy wiped', async () => {
  const ks = new KeystoreUnlock({ storageAdapter: await seeded() });
  await ks.unlock({ passphrase: PASS, operatorConfirmed: true });
  let copyRef = null;
  const boom = await ks.withUnlockedMaterial(async (copy) => {
    copyRef = copy; throw new Error('simulated signer failure');
  });
  assert.equal(boom, KEYSTORE_UNAUTHORIZED_STATE);
  assert.ok(copyRef.every((b) => b === 0));
  assert.equal(ks.isUnlocked, false, 'exception ends session');
  assert.equal(ks.materialStateForTest().bufferAllZero, true);

  await ks.unlock({ passphrase: PASS, operatorConfirmed: true });
  const raced = await ks.withUnlockedMaterial(async (copy) => {
    copyRef = copy; ks.lock(); return 'SHOULD-BE-DISCARDED';
  });
  assert.equal(raced, KEYSTORE_LOCKED_STATE, 'result discarded when lock lands mid-use');
  assert.ok(copyRef.every((b) => b === 0));
});

await test('legacy EVM pruned: WC surface KAT-only, EVM vectors reject, src clean', async () => {
  assert.deepEqual([...WC_CHAINS], ['kat:regtest', 'kat:testnet']);
  assert.deepEqual([...WC_METHODS], ['kat_signPsbt']);
  for (const method of ['personal_sign', 'eth_sendTransaction']) {
    assert.equal(translateRequest(method, { message: 'readable' }).error,
      'WC_METHOD_NOT_ALLOWED', method);
    assert.equal(translateRequest(method, null).error, 'WC_METHOD_NOT_ALLOWED', method);
  }
  const roots = ['core/src', 'hal/src', 'walletconnect/src', 'extension', 'provider', 'web-wallet/src'];
  const walk = (dir) => readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? walk(path) : [path];
  });
  for (const root of roots) {
    for (const file of walk(new URL(`../${root}`, import.meta.url).pathname)) {
      if (!file.endsWith('.js')) continue;
      const src = readFileSync(file, 'utf8');
      assert.ok(!/personal_sign|eth_sendTransaction|eip155/.test(src),
        `legacy EVM string in src: ${file}`);
    }
  }
});

console.log(`\nkeystore-unlock ${passed} tests passed`);
