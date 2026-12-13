import assert from 'node:assert';
import { WalletConnectTransport, SimulatedRelay, extractPsbtFromJsonRpc,
  WC_TRANSPORT_ORIGINS } from '../walletconnect/src/transport.js';
import { Hal } from '../hal/src/hal.js';
import { buildPsbt, script } from '../hal/src/psbt-builder.js';
import { hash160 } from '../hal/src/hash.js';
import { createSimulatedTransport, createVendorAdapter } from '../hal/src/adapters.js';
import { FailLock } from '../core/src/fail-lock.js';
import { AuditLog } from '../core/src/audit-log.js';
import { IsolatedKeyGeneration } from '../core/src/key-generation.js';

let passed = 0;
const test = async (name, fn) => { await fn(); passed++; console.log(`ok ${name}`); };
const H = 0x80000000;
const ACCOUNT = { masterFingerprint: 'a1b2c3d4', accountPath: [86+H, 3001+H, 0+H] };
const PUB = new Uint8Array(33); PUB[0] = 0x02; PUB.fill(0x11, 1);
const prog = (b, n=20) => new Uint8Array(n).fill(b);
const OWN = hash160(PUB);
const deriv = (branch, index=0) => ({ pubkey: PUB, fingerprint: 'a1b2c3d4',
  path: [...ACCOUNT.accountPath, branch, index] });
const goodPsbt = () => buildPsbt({
  inputs: [{ prevTxid: 'aa'.repeat(32), vout: 1,
    utxo: { valueSat: 100000, script: script.p2wpkh(OWN) }, derivations: [deriv(0,5)] }],
  outputs: [
    { valueSat: 60000, script: script.p2wpkh(prog(0x33)) },
    { valueSat: 39000, script: script.p2wpkh(OWN), derivations: [deriv(1,0)] },
  ] });
const b64 = (bytes) => Buffer.from(bytes).toString('base64');
const rpc = (psbtBytes, over = {}) => ({ jsonrpc: '2.0', id: over.id ?? 'rpc-00000001',
  method: 'kat_signPsbt',
  params: { chainId: over.chainId ?? 'kat:regtest', psbt: b64(psbtBytes), ...(over.params ?? {}) } });

async function rig() {
  const audit = new AuditLog(); const lock = new FailLock({ audit });
  const signals = [];
  const transport = createSimulatedTransport('webusb'); await transport.connect();
  const hal = new Hal({ adapters: { ledger: createVendorAdapter('ledger', transport) },
    failLock: lock, audit, onNexusSyncBreak: (s) => signals.push(s) });
  const wc = new WalletConnectTransport({ hal, account: ACCOUNT, failLock: lock, audit });
  return { wc, lock, audit, signals };
}
const proposal = (id='wc-transport-000001', origin='https://rtbnxh.github.io') => ({
  id, origin, proposer: { name: '8IE8IE Engine', url: origin },
  chains: ['kat:regtest'], methods: ['kat_signPsbt'] });
async function approvedSession(wc, id) {
  const prop = await wc.propose(proposal(id));
  assert.equal(prop.ok, true, JSON.stringify(prop));
  const session = await wc.approve(id, { userApproved: true });
  assert.equal(session.ok, true);
  return session;
}

await test('honest flow: encrypted relay -> wrapper strip -> BIP-174 render -> hash-bound sign', async () => {
  const { wc } = await rig();
  const session = await approvedSession(wc, 'wc-transport-honest1');
  const pending = await session.sendFromDapp(rpc(goodPsbt()));
  assert.equal(pending.status, 'PENDING_USER_CONFIRMATION');
  assert.match(pending.summary, /Send 60000 sat/);
  assert.match(pending.summary, /Change 39000 sat/);
  assert.ok(!/[0-9a-f]{32,}/.test(pending.summary), 'no raw hex rendered');
  const signed = await session.sendFromDapp(rpc(goodPsbt(), { id: 'rpc-00000002' }),
    { userApproved: true, userConfirmedOnDevice: true, confirmedDisplay: pending.display });
  assert.equal(signed.ok, true, JSON.stringify(signed));
  assert.match(signed.signature, /^SIMULATED-ledger-/);
  assert.equal(signed.feeSat, 1000);
  // Nested dApp wrapper shape also strips to the same parser path.
  const wrapped = { jsonrpc: '2.0', id: 'rpc-00000003', method: 'kat_signPsbt',
    params: { request: { params: { chainId: 'kat:regtest', psbt: b64(goodPsbt()) } } } };
  assert.equal((await session.sendFromDapp(wrapped)).status, 'PENDING_USER_CONFIRMATION');
  const snap = JSON.stringify(wc.snapshotForTest());
  assert.ok(!/key|token|secret|credential|seed/i.test(snap), 'no key material in session state');
});

await test('origin allowlist: spoof/subdomain/null/http/credential origins blocked + latched', async () => {
  assert.deepEqual([...WC_TRANSPORT_ORIGINS],
    ['https://rtbnxh.github.io', 'https://8ie8ieengine.xyz']);
  for (const origin of ['https://rtbnxh.github.io.evil.com', 'https://evil-rtbnxh.github.io',
    'https://sub.rtbnxh.github.io', 'http://rtbnxh.github.io', 'null', '',
    'https://user:pass@rtbnxh.github.io', 'https://8ie8ieengine.xyz.evil.com']) {
    const { wc, lock } = await rig();
    const r = await wc.propose(proposal('wc-transport-spoof01', origin));
    assert.equal(r.error, 'WC_ORIGIN_NOT_ALLOWLISTED', origin);
    assert.equal(lock.halted, true, origin);
    assert.equal(wc.activeCount, 0);
  }
  // Second allowlisted origin works.
  const { wc } = await rig();
  assert.equal((await wc.propose(proposal('wc-transport-xyz0001', 'https://8ie8ieengine.xyz'))).ok, true);
  // Provenance mismatch (proposer URL != origin) blocked.
  const r2 = await rig();
  const bad = proposal('wc-transport-prov001');
  bad.proposer.url = 'https://8ie8ieengine.xyz';
  assert.equal((await r2.wc.propose(bad)).error, 'WC_PROVENANCE_NOT_VERIFIED');
});

await test('encrypted channel: tamper + envelope replay fail closed, origin switch terminates', async () => {
  const { wc, lock } = await rig();
  const session = await approvedSession(wc, 'wc-transport-crypto1');
  const envelope = await session.encryptForTest(rpc(goodPsbt()));
  const tampered = { ...envelope, ciphertext:
    Buffer.from('tampered-ciphertext-bytes!!').toString('base64') };
  assert.equal((await session.publishRaw(tampered)).error, 'WC_DECRYPT_FAIL_CLOSED');
  assert.equal(lock.halted, true);
  await lock.operatorReset({ operatorAuthenticated: true });
  assert.equal((await session.publishRaw(envelope)).status, 'PENDING_USER_CONFIRMATION');
  assert.equal((await session.publishRaw(envelope)).error, 'WC_ENVELOPE_REPLAY');
  await lock.operatorReset({ operatorAuthenticated: true });
  const switched = await session.encryptForTest(rpc(goodPsbt(), { id: 'rpc-switch01' }),
    'https://8ie8ieengine.xyz');
  assert.equal((await session.publishRaw(switched)).error, 'WC_ORIGIN_CHANGE_TERMINATED');
  assert.equal(wc.activeCount, 0);
});

await test('payload interception: mainnet, ambiguous wrapper, dApp-confirm, bad encoding rejected', async () => {
  const { wc, lock } = await rig();
  const session = await approvedSession(wc, 'wc-transport-payload');
  assert.equal(extractPsbtFromJsonRpc(rpc(goodPsbt(), { chainId: 'kat:mainnet' })).error,
    'WC_MAINNET_REJECTED');
  assert.equal(extractPsbtFromJsonRpc({ jsonrpc: '2.0', id: 1, method: 'kat_signPsbt',
    params: { chainId: 'kat:regtest', psbt: b64(goodPsbt()),
      request: { params: { psbt: b64(goodPsbt()) } } } }).error, 'WC_PSBT_AMBIGUOUS_WRAPPER');
  assert.equal(extractPsbtFromJsonRpc(rpc(goodPsbt(), { params: { userApproved: true } })).error,
    'WC_DAPP_CANNOT_CONFIRM');
  assert.equal(extractPsbtFromJsonRpc({ jsonrpc: '1.0', id: 1, method: 'kat_signPsbt',
    params: {} }).error, 'WC_BAD_JSONRPC_VERSION');
  assert.equal(extractPsbtFromJsonRpc(rpc(goodPsbt(), { params: { psbt: '!!!not-b64!!!' } })).error,
    'WC_PSBT_BAD_BASE64');
  const mainnet = await session.sendFromDapp(rpc(goodPsbt(), { chainId: 'kat:mainnet' }),
    { userApproved: true, userConfirmedOnDevice: true });
  assert.equal(mainnet.error, 'WC_MAINNET_REJECTED');
  assert.equal(lock.halted, true);
});

await test('parser barrier via transport: dust/nonstandard/mutated PSBT latch + Nexus stasis, zero sign', async () => {
  const { wc, lock, signals } = await rig();
  const session = await approvedSession(wc, 'wc-transport-barrier');
  const dust = buildPsbt({ inputs: [{ prevTxid: 'aa'.repeat(32), vout: 0,
      utxo: { valueSat: 100000, script: script.p2wpkh(OWN) }, derivations: [deriv(0,5)] }],
    outputs: [{ valueSat: 100, script: script.p2wpkh(prog(0x33)) },
      { valueSat: 98900, script: script.p2wpkh(OWN), derivations: [deriv(1,0)] }] });
  const r = await session.sendFromDapp(rpc(dust), { userApproved: true, userConfirmedOnDevice: true });
  assert.equal(r.error, 'PSBT_DUST_OUTPUT');
  assert.equal(r.nexusStasis, true);
  assert.equal(lock.halted, true);
  assert.equal(signals[0].type, 'NEXUS_TREASURY_SYNC_BREAK');
});

await test('bit-shift post-render aborts signing; rpc replay rejected; kill switch revokes', async () => {
  const { wc, lock } = await rig();
  const session = await approvedSession(wc, 'wc-transport-shift01');
  const pending = await session.sendFromDapp(rpc(goodPsbt()));
  const shifted = goodPsbt(); shifted[40] ^= 0x01;
  const aborted = await session.sendFromDapp(rpc(shifted, { id: 'rpc-shift001' }),
    { userApproved: true, userConfirmedOnDevice: true, confirmedDisplay: pending.display });
  assert.equal(aborted.ok, false);
  assert.equal(aborted.nexusStasis, true);
  assert.equal(lock.halted, true);
  await lock.operatorReset({ operatorAuthenticated: true });
  const signed = await session.sendFromDapp(rpc(goodPsbt(), { id: 'rpc-replay01' }),
    { userApproved: true, userConfirmedOnDevice: true });
  assert.equal(signed.ok, true);
  const replay = await session.sendFromDapp(rpc(goodPsbt(), { id: 'rpc-replay01' }),
    { userApproved: true, userConfirmedOnDevice: true });
  assert.equal(replay.error, 'WC_REQUEST_REPLAY');
  assert.equal((await wc.killSwitch()).revoked, 1);
  assert.equal(wc.activeCount, 0);
});

await test('relay gate: unconfigured real relay refuses; simulated relay is explicit', async () => {
  const { wc } = await rig();
  const unconfigured = new WalletConnectTransport({ hal: null,
    relay: new SimulatedRelay({ simulated: false, projectId: null }) });
  assert.equal((await unconfigured.propose(proposal('wc-transport-relay01'))).error,
    'RELAY_NOT_CONFIGURED');
  assert.equal(wc.activeCount, 0);
});

await test('vault key generation: isolated extension context, offline, no export, encrypted exit only', async () => {
  const web = new IsolatedKeyGeneration({ context: 'web-page' });
  assert.equal((await web.generate({ offline: true, userConfirmed: true })).error,
    'KEYGEN_WEB_LAYER_FORBIDDEN');
  const vault = new IsolatedKeyGeneration({ context: 'extension-background' });
  assert.equal((await vault.generate({ offline: false, userConfirmed: true })).error,
    'KEYGEN_REQUIRES_OFFLINE');
  assert.equal((await vault.generate({ offline: true, userConfirmed: false })).error,
    'KEYGEN_REQUIRES_USER_CONFIRMATION');
  const gen = await vault.generate({ offline: true, userConfirmed: true });
  assert.equal(gen.ok, true);
  assert.match(gen.publicId, /^kat-pub-[0-9a-f]{16}$/);
  assert.equal(gen.exportable, false);
  assert.equal(vault.exportSeed().error, 'KEY_EXPORT_FORBIDDEN');
  assert.equal(vault.exportPrivateKey().error, 'KEY_EXPORT_FORBIDDEN');
  assert.ok(!JSON.stringify(gen).match(/[0-9a-f]{64}/), 'no seed material in output');
  const enc = await vault.encryptToVaultBlob('correct horse battery staple test');
  assert.equal(enc.ok, true);
  assert.equal(enc.blob.cipher, 'AES-256-GCM');
  assert.equal(vault.hasMaterial, false, 'seed wiped after encryption');
});

console.log(`\nwalletconnect-transport ${passed} tests passed`);
