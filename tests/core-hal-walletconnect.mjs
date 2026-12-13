import assert from 'node:assert';
import { encryptVaultMaterial, decryptVaultMaterial, createChromeStorageLocalAdapter,
  createSimulatedChromeStorageLocal, zeroize, DEFAULT_PBKDF2_ITERATIONS } from '../core/src/vault-storage.js';
import { FailLock } from '../core/src/fail-lock.js';
import { AuditLog } from '../core/src/audit-log.js';
import { validatePsbtPacket } from '../hal/src/psbt.js';
import { VENDOR_ADAPTERS, createSimulatedTransport, createVendorAdapter } from '../hal/src/adapters.js';
import { Hal } from '../hal/src/hal.js';
import { WalletConnectSessions, translateRequest, WC_CHAINS, WC_METHODS } from '../walletconnect/src/session.js';

let passed = 0;
const test = async (name, fn) => { await fn(); passed++; console.log(`ok ${name}`); };
const PASS = 'correct horse battery staple test';
const packet = (nonce = 'nonce-hal-0000000001') => ({
  version: 1, chainId: 'kat-regtest',
  inputs: [{ txid: 'a'.repeat(64), vout: 0, amountSat: 50000 }],
  outputs: [{ address: 'kat1testrecipient000', amountSat: 49000 }],
  feeSat: 1000, nonce, expiresAt: Date.now() + 60000,
});

await test('vault storage: PBKDF2 600k + AES-256-GCM roundtrip, chrome.storage.local only', async () => {
  assert.equal(DEFAULT_PBKDF2_ITERATIONS, 600000);
  const material = new TextEncoder().encode('EPHEMERAL-TEST-MATERIAL-NOT-A-KEY');
  const enc = await encryptVaultMaterial(PASS, material);
  assert.equal(enc.ok, true);
  assert.equal(enc.blob.kdf, 'PBKDF2-HMAC-SHA256');
  assert.equal(enc.blob.cipher, 'AES-256-GCM');
  assert.ok(!JSON.stringify(enc.blob).includes('EPHEMERAL'));
  const sim = createSimulatedChromeStorageLocal();
  const store = createChromeStorageLocalAdapter(sim);
  assert.equal(store.areaName, 'chrome.storage.local');
  await store.saveBlob(enc.blob);
  const loaded = await store.loadBlob();
  const dec = await decryptVaultMaterial(PASS, loaded);
  assert.equal(dec.ok, true);
  assert.equal(new TextDecoder().decode(dec.material), 'EPHEMERAL-TEST-MATERIAL-NOT-A-KEY');
  zeroize(dec.material); assert.ok(dec.material.every((b) => b === 0));
  assert.throws(() => createChromeStorageLocalAdapter({ storage: {} }), /CHROME_STORAGE_LOCAL/);
});

await test('vault storage adversarial: wrong passphrase, tamper, downgrade, short pass fail closed', async () => {
  const enc = await encryptVaultMaterial(PASS, new TextEncoder().encode('EPHEMERAL-X'));
  assert.equal((await decryptVaultMaterial('wrong passphrase entirely', enc.blob)).ok, false);
  const tampered = { ...enc.blob, data: Buffer.from('tampered-bytes-here!').toString('base64') };
  assert.equal((await decryptVaultMaterial(PASS, tampered)).ok, false);
  const downgraded = { ...enc.blob, iterations: 1000 };
  assert.equal((await decryptVaultMaterial(PASS, downgraded)).error, 'VAULT_BAD_ITERATIONS');
  assert.equal((await encryptVaultMaterial('short', new Uint8Array([1]))).error, 'PASSPHRASE_TOO_SHORT');
  assert.equal((await decryptVaultMaterial(PASS, { ...enc.blob, extra: 1 })).ok, false);
  assert.equal((await decryptVaultMaterial(PASS, null)).ok, false);
});

await test('HAL: all 4 vendor adapters simulated sign; transport rules enforced', async () => {
  for (const [id, spec] of Object.entries(VENDOR_ADAPTERS)) {
    const transport = createSimulatedTransport(spec.transports[0]);
    const adapter = createVendorAdapter(id, transport);
    const hal = new Hal({ adapters: { [id]: adapter } });
    const p = packet(`nonce-${id}-00000000001`);
    const prep = await hal.prepare(p);
    assert.equal(prep.ok, true); assert.match(prep.summary, /Send 49000 sat/);
    // Not connected yet
    let r = await hal.sign({ deviceId: id, packet: p, displayedFingerprint: prep.fingerprint,
      userConfirmedOnDevice: true, userApproved: true });
    assert.equal(r.error, 'DEVICE_NOT_CONNECTED');
    await transport.connect();
    const p2 = packet(`nonce-${id}-00000000002`); // same object: expiresAt is fingerprinted
    r = await hal.sign({ deviceId: id, packet: p2,
      displayedFingerprint: (await hal.prepare(p2)).fingerprint,
      userConfirmedOnDevice: true, userApproved: true });
    assert.equal(r.ok, true, id); assert.match(r.signature, /^SIMULATED-/);
  }
  assert.throws(() => createVendorAdapter('keepkey', createSimulatedTransport('hid')), /TRANSPORT/);
  assert.throws(() => createVendorAdapter('unknown', createSimulatedTransport('webusb')), /VENDOR/);
});

await test('HAL adversarial: mainnet, value mismatch, dup input, replay, redirect latch halt', async () => {
  assert.equal(validatePsbtPacket({ ...packet(), chainId: 'kat-mainnet' }).error, 'PSBT_CHAIN_NOT_ALLOWED');
  assert.equal(validatePsbtPacket({ ...packet(), feeSat: 999 }).error, 'PSBT_VALUE_MISMATCH');
  const dup = packet(); dup.inputs.push({ ...dup.inputs[0] });
  assert.equal(validatePsbtPacket(dup).error, 'PSBT_DUPLICATE_INPUT');
  const audit = new AuditLog(); const lock = new FailLock({ audit });
  const transport = createSimulatedTransport('webusb'); await transport.connect();
  const hal = new Hal({ adapters: { ledger: createVendorAdapter('ledger', transport) }, failLock: lock, audit });
  const p = packet('nonce-redirect-000001');
  const prep = await hal.prepare(p);
  // Redirect: displayed fingerprint != packet fingerprint -> halt latched
  const r = await hal.sign({ deviceId: 'ledger', packet: p, displayedFingerprint: 'f'.repeat(64),
    userConfirmedOnDevice: true, userApproved: true });
  assert.equal(r.error, 'DEVICE_FINGERPRINT_MISMATCH');
  assert.equal(lock.halted, true);
  const after = await hal.prepare(packet('nonce-after-halt-0001'));
  assert.equal(after.error, 'WALLET_HALTED_LATCHED');
  assert.equal((await lock.operatorReset({ operatorAuthenticated: false })).ok, false);
  assert.equal(lock.halted, true);
  assert.equal((await lock.operatorReset({ operatorAuthenticated: true })).ok, true);
  assert.equal(await audit.verifyChain(), true);
});

const wcSetup = () => {
  const audit = new AuditLog(); const lock = new FailLock({ audit });
  const wc = new WalletConnectSessions({ failLock: lock, audit,
    sign: async ({ canonical }) => `SIMULATED-SIG-${canonical.length}` });
  return { wc, audit, lock };
};
const proposal = (id = 'wc-session-00000001') => ({
  id, origin: 'https://rtbnxh.github.io',
  proposer: { name: 'Example dApp', url: 'https://rtbnxh.github.io' },
  chains: ['kat:regtest'],
  methods: ['kat_signPsbt'], events: ['accountsChanged'],
});

await test('WalletConnect: approval workflow, human-readable sign, no token caching, kill switch', async () => {
  const { wc } = wcSetup();
  const prop = await wc.propose(proposal());
  assert.equal(prop.ok, true);
  assert.deepEqual(prop.approvalPrompt.chains, ['kat:regtest']);
  assert.deepEqual(prop.approvalPrompt.methods, ['kat_signPsbt']);
  assert.deepEqual([...WC_CHAINS], ['kat:regtest', 'kat:testnet']);
  assert.deepEqual([...WC_METHODS], ['kat_signPsbt']);
  assert.equal((await wc.approve(prop._pending, { userApproved: false })).ok, false);
  assert.equal((await wc.approve(prop._pending, { userApproved: true })).ok, true);
  const pending = await wc.request({ sessionId: 'wc-session-00000001', requestId: 'wc-req-00000001',
    origin: 'https://rtbnxh.github.io', chainId: 'kat:regtest', method: 'kat_signPsbt',
    params: { packet: packet('nonce-wc-00000000001') }, userApproved: false });
  assert.equal(pending.status, 'PENDING_USER_CONFIRMATION');
  assert.match(pending.summary, /49000/);
  const signed = await wc.request({ sessionId: 'wc-session-00000001', requestId: 'wc-req-00000001',
    origin: 'https://rtbnxh.github.io', chainId: 'kat:regtest', method: 'kat_signPsbt',
    params: { packet: packet('nonce-wc-00000000001') }, userApproved: true });
  assert.equal(signed.ok, true);
  const replay = await wc.request({ sessionId: 'wc-session-00000001', requestId: 'wc-req-00000001',
    origin: 'https://rtbnxh.github.io', chainId: 'kat:regtest', method: 'kat_signPsbt',
    params: { packet: packet('nonce-wc-00000000001') }, userApproved: true });
  assert.equal(replay.error, 'WC_REQUEST_REPLAY');
  const snap = JSON.stringify(wc.snapshotForTest());
  assert.ok(!/token|secret|private|credential/i.test(snap));
  assert.equal((await wc.killSwitch()).revoked, 1);
  assert.equal(wc.activeCount, 0);
});

await test('WalletConnect adversarial: spoofed provenance, mainnet/EVM pruned, origin change halt', async () => {
  const { wc, lock } = wcSetup();
  const spoof = proposal('wc-session-spoof001');
  spoof.proposer.url = 'https://dapp.example.com.evil.com';
  assert.equal((await wc.propose(spoof)).error, 'WC_PROVENANCE_NOT_VERIFIED');
  assert.equal(lock.halted, true);
  await lock.operatorReset({ operatorAuthenticated: true });
  const mainnet = proposal('wc-session-mainnet1'); mainnet.chains = ['eip155:1'];
  assert.equal((await wc.propose(mainnet)).error, 'WC_CHAIN_NOT_ALLOWED');
  const sepolia = proposal('wc-session-sepolia1'); sepolia.chains = ['eip155:11155111'];
  assert.equal((await wc.propose(sepolia)).error, 'WC_CHAIN_NOT_ALLOWED');
  const evmMethods = proposal('wc-session-evmmeth1');
  evmMethods.methods = ['personal_sign', 'eth_sendTransaction'];
  assert.equal((await wc.propose(evmMethods)).error, 'WC_METHOD_NOT_ALLOWED');
  // Legacy EVM methods reject outright, readable or not: zero fallback.
  assert.equal(translateRequest('personal_sign', { message: 'Login to Example dApp' }).error,
    'WC_METHOD_NOT_ALLOWED');
  assert.equal(translateRequest('personal_sign', { message: '0xdeadbeef' }).error,
    'WC_METHOD_NOT_ALLOWED');
  assert.equal(translateRequest('eth_sendTransaction',
    { to: '0x' + '1'.repeat(40), valueWei: '1000', data: '0x' }).error,
    'WC_METHOD_NOT_ALLOWED');
  const prop = await wc.propose(proposal('wc-session-origin01'));
  await wc.approve(prop._pending, { userApproved: true });
  const changed = await wc.request({ sessionId: 'wc-session-origin01', requestId: 'wc-req-origin001',
    origin: 'https://evil.example.com', chainId: 'kat:regtest', method: 'kat_signPsbt',
    params: { packet: packet('nonce-wc-origin00001') }, userApproved: true });
  assert.equal(changed.error, 'WC_ORIGIN_CHANGE_TERMINATED');
  assert.equal(wc.activeCount, 0);
  assert.equal(lock.halted, true);
});

await test('audit log: write-only, hash-chained, secrets rejected, no read API', async () => {
  const audit = new AuditLog();
  assert.equal((await audit.append({ type: 'WC_SESSION_APPROVED', sessionId: 's1', result: 'OK' })).ok, true);
  assert.equal((await audit.append({ type: 'X', result: 'my seed phrase' })).ok, false);
  assert.equal((await audit.append({ type: 'X', privateKey: 'abc' })).ok, false);
  assert.equal(audit.entries, undefined);
  assert.equal(await audit.verifyChain(), true);
  assert.equal(audit.length, 1);
});

console.log(`\ncore/hal/walletconnect ${passed} tests passed`);
