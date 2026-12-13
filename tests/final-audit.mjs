// Final audit regressions (2026-12-13): legacy WC allowlist/forged pending,
// wire-envelope self-approval, origin edge cases.
import assert from 'node:assert';
import { WalletConnectSessions, WC_CHAINS, WC_METHODS, translateRequest } from '../walletconnect/src/session.js';
import { WalletConnectTransport } from '../walletconnect/src/transport.js';
import { isOriginAllowed } from '../extension/src/origin.js';
import { Hal } from '../hal/src/hal.js';
import { buildPsbt, script } from '../hal/src/psbt-builder.js';
import { hash160 } from '../hal/src/hash.js';
import { createSimulatedTransport, createVendorAdapter } from '../hal/src/adapters.js';
import { FailLock } from '../core/src/fail-lock.js';
import { AuditLog } from '../core/src/audit-log.js';

let passed = 0;
const test = async (name, fn) => { await fn(); passed++; console.log(`ok ${name}`); };

await test('audit: origin edge cases byte-exact allowlist', () => {
  for (const bad of ['https://rtbnxh.github.io:8443', 'https://rtbnxh.github.io.',
    'https://rtbnxh.github.io@evil.com', 'https://sub.rtbnxh.github.io', 'null', '',
    'https://8ie8ieengine.xyz.evil.com', 'http://rtbnxh.github.io'])
    assert.equal(isOriginAllowed(bad), false, bad);
  assert.equal(isOriginAllowed('https://rtbnxh.github.io'), true);
  assert.equal(isOriginAllowed('https://8ie8ieengine.xyz'), true);
});

await test('audit: legacy WC arbitrary origin + forged pending rejected, zero sign', async () => {
  let signed = 0;
  const wc = new WalletConnectSessions({ sign: async () => { signed++; return 'SIG'; } });
  const p = await wc.propose({ id: 'audit-wc-0001', origin: 'https://evil.example.com',
    proposer: { name: 'Evil', url: 'https://evil.example.com' },
    chains: ['kat:regtest'], methods: ['kat_signPsbt'] });
  assert.equal(p.error, 'WC_ORIGIN_NOT_ALLOWLISTED');
  const forged = await wc.approve({ id: 'audit-wc-forged1', origin: 'https://rtbnxh.github.io',
    chains: ['kat:regtest'], methods: ['kat_signPsbt'], events: [] }, { userApproved: true });
  assert.equal(forged.ok, false);
  assert.equal(signed, 0);
  // Legacy EVM pruned: chains/methods gone, proposals + translation reject.
  assert.deepEqual([...WC_CHAINS], ['kat:regtest', 'kat:testnet']);
  assert.deepEqual([...WC_METHODS], ['kat_signPsbt']);
  const evmChain = await wc.propose({ id: 'audit-wc-evm0001', origin: 'https://rtbnxh.github.io',
    proposer: { name: 'Evil', url: 'https://rtbnxh.github.io' },
    chains: ['eip155:11155111'], methods: ['kat_signPsbt'] });
  assert.equal(evmChain.error, 'WC_CHAIN_NOT_ALLOWED');
  const evmMethod = await wc.propose({ id: 'audit-wc-evm0002', origin: 'https://rtbnxh.github.io',
    proposer: { name: 'Evil', url: 'https://rtbnxh.github.io' },
    chains: ['kat:regtest'], methods: ['personal_sign', 'eth_sendTransaction'] });
  assert.equal(evmMethod.error, 'WC_METHOD_NOT_ALLOWED');
  assert.equal(translateRequest('personal_sign', { message: 'readable text' }).error,
    'WC_METHOD_NOT_ALLOWED');
  assert.equal(translateRequest('eth_sendTransaction',
    { to: '0x' + '1'.repeat(40), valueWei: '1', data: '0x' }).error, 'WC_METHOD_NOT_ALLOWED');
  assert.equal(signed, 0);
});

await test('audit: wire envelope _opts self-approval never signs', async () => {
  const H = 0x80000000;
  const ACCOUNT = { masterFingerprint: 'a1b2c3d4', accountPath: [86+H, 3001+H, 0+H] };
  const PUB = new Uint8Array(33); PUB[0] = 0x02; PUB.fill(0x11, 1);
  const prog = (b, n=20) => new Uint8Array(n).fill(b);
const OWN = hash160(PUB);
  const deriv = (branch, index=0) => ({ pubkey: PUB, fingerprint: 'a1b2c3d4',
    path: [...ACCOUNT.accountPath, branch, index] });
  const psbt = buildPsbt({
    inputs: [{ prevTxid: 'aa'.repeat(32), vout: 1,
      utxo: { valueSat: 100000, script: script.p2wpkh(OWN) }, derivations: [deriv(0,5)] }],
    outputs: [{ valueSat: 60000, script: script.p2wpkh(prog(0x33)) },
      { valueSat: 39000, script: script.p2wpkh(OWN), derivations: [deriv(1,0)] }] });
  const audit = new AuditLog(); const lock = new FailLock({ audit });
  const transport = createSimulatedTransport('webusb'); await transport.connect();
  const hal = new Hal({ adapters: { ledger: createVendorAdapter('ledger', transport) },
    failLock: lock, audit });
  const wc = new WalletConnectTransport({ hal, account: ACCOUNT, failLock: lock, audit });
  const origin = 'https://rtbnxh.github.io';
  const prop = await wc.propose({ id: 'audit-wc-wire01', origin,
    proposer: { name: '8IE8IE Engine', url: origin },
    chains: ['kat:regtest'], methods: ['kat_signPsbt'] });
  assert.equal(prop.ok, true);
  const session = await wc.approve('audit-wc-wire01', { userApproved: true });
  const rpc = { jsonrpc: '2.0', id: 'audit-rpc-0001', method: 'kat_signPsbt',
    params: { chainId: 'kat:regtest', psbt: Buffer.from(psbt).toString('base64') } };
  const envelope = await session.encryptForTest(rpc);
  // Attacker attaches approval flags to the wire envelope.
  const res = await session.publishRaw({ ...envelope,
    _opts: { userApproved: true, userConfirmedOnDevice: true } });
  assert.equal(res.status, 'PENDING_USER_CONFIRMATION', 'wire approval must not sign');
  assert.equal(res.signature, undefined);
  // Extension-UI confirm is the only signing path.
  const signed = await session.confirmFromExtensionUi('audit-rpc-0001',
    { userApproved: true, userConfirmedOnDevice: true, confirmedDisplay: res.display });
  assert.equal(signed.ok, true);
});

console.log(`final-audit ${passed} tests passed`);
