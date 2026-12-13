// Sovereign siege (2026-12-13): transport + BIP-174 + WebHID malformed /
// conflicting-authorization bypass probes. Every case here was a proven
// bypass before the fix (see SOVEREIGN-SIEGE-2026-12-13.md). Invariants:
// zero silent substitution, zero device bytes on anomaly, stasis latch
// holds until authenticated operator reset. Simulated only, no mainnet.
import assert from 'node:assert';
import { createHmac, randomBytes } from 'node:crypto';
import { WalletConnectTransport, extractPsbtFromJsonRpc }
  from '../walletconnect/src/transport.js';
import { WalletConnectSessions } from '../walletconnect/src/session.js';
import { Hal } from '../hal/src/hal.js';
import { buildPsbt, script } from '../hal/src/psbt-builder.js';
import { parsePsbt } from '../hal/src/psbt-parser.js';
import { hash160 } from '../hal/src/hash.js';
import { createSimulatedTransport, createVendorAdapter }
  from '../hal/src/adapters.js';
import { createWebHidBridge, createWebHidHalAdapter,
  createSimulatedHidDevice } from '../hal/src/webhid-bridge.js';
import { HandshakeAuthority } from '../extension/src/handshake.js';
import { FailLock } from '../core/src/fail-lock.js';

let n = 0; const ok = (name) => { n++; console.log('ok', name); };
const H = 0x80000000;
const ACCOUNT = { masterFingerprint: 'a1b2c3d4', accountPath: [86 + H, 3001 + H, 0 + H] };
const PUB = new Uint8Array(33); PUB[0] = 0x02; PUB.fill(0x11, 1);
const PUB2 = new Uint8Array(33); PUB2[0] = 0x03; PUB2.fill(0x44, 1);
const OWN = hash160(PUB);
const prog = (b, len = 20) => new Uint8Array(len).fill(b);
const deriv = (branch, index = 0, pubkey = PUB) => ({ pubkey,
  fingerprint: 'a1b2c3d4', path: [...ACCOUNT.accountPath, branch, index] });
const mk = (payByte, amt) => buildPsbt({
  inputs: [{ prevTxid: 'aa'.repeat(32), vout: 1,
    utxo: { valueSat: 100000, script: script.p2wpkh(OWN) },
    derivations: [deriv(0, 5)] }],
  outputs: [{ valueSat: amt, script: script.p2wpkh(prog(payByte)) },
    { valueSat: 99000 - amt, script: script.p2wpkh(OWN),
      derivations: [deriv(1, 0)] }] });
const benign = mk(0x33, 60000);
const evil = mk(0x99, 98000);
const b64 = (b) => Buffer.from(b).toString('base64');
const rpc = (bytes, id = 'rpc-siege-0001') => ({ jsonrpc: '2.0', id,
  method: 'kat_signPsbt', params: { chainId: 'kat:regtest', psbt: b64(bytes) } });
const code = (bytes) => { try {
  parsePsbt(bytes, { chainId: 'kat-regtest', account: ACCOUNT });
  return 'ACCEPTED'; } catch (e) { return e.code; } };

// 1. Fake change: attacker output + victim fingerprint/change-path claim
//    must not render as change. Derivation pubkey must control the script.
{
  const fakeChange = buildPsbt({
    inputs: [{ prevTxid: 'aa'.repeat(32), vout: 1,
      utxo: { valueSat: 100000, script: script.p2wpkh(OWN) } }],
    outputs: [{ valueSat: 99000, script: script.p2wpkh(prog(0x99)),
      derivations: [deriv(1, 0)] }] });
  assert.equal(code(fakeChange), 'PSBT_DERIVATION_SCRIPT_MISMATCH');
  // Conflicting change+receive claims on one output: no last-wins.
  const conflict = buildPsbt({
    inputs: [{ prevTxid: 'aa'.repeat(32), vout: 1,
      utxo: { valueSat: 100000, script: script.p2wpkh(OWN) } }],
    outputs: [{ valueSat: 99000, script: script.p2wpkh(OWN),
      derivations: [deriv(1, 0), deriv(0, 0, PUB2)] }] });
  assert.ok(['PSBT_DERIVATION_SCRIPT_MISMATCH', 'PSBT_DERIVATION_CONFLICT']
    .includes(code(conflict)), code(conflict));
  // Taproot derivation claim is unbindable: reject, never label change.
  const taprootClaim = buildPsbt({
    inputs: [{ prevTxid: 'aa'.repeat(32), vout: 1,
      utxo: { valueSat: 100000, script: script.p2wpkh(OWN) } }],
    outputs: [{ valueSat: 99000, script: script.p2tr(prog(0x99, 32)),
      derivations: [deriv(1, 0)] }] });
  assert.equal(code(taprootClaim), 'PSBT_DERIVATION_UNBINDABLE');
  // Honest change still renders as change.
  const honest = parsePsbt(benign, { chainId: 'kat-regtest', account: ACCOUNT });
  assert.match(honest.display.lines.join('\n'), /Change 39000 sat/);
  ok('siege psbt: fake-change / conflicting / taproot derivation claims rejected');
}

// 2. Transport: pending-render overwrite, chain conflict, NaN TTL,
//    confirm after expiry, blind confirm — all fail closed + latch.
async function rig(now = () => Date.now()) {
  const lock = new FailLock();
  const tr = createSimulatedTransport('webusb'); await tr.connect();
  const hal = new Hal({ adapters: { ledger: createVendorAdapter('ledger', tr) },
    failLock: lock });
  const wc = new WalletConnectTransport({ hal, account: ACCOUNT,
    failLock: lock, now });
  return { wc, lock, hal };
}
const proposal = (id) => ({ id, origin: 'https://rtbnxh.github.io',
  proposer: { name: '8IE8IE Engine', url: 'https://rtbnxh.github.io' },
  chains: ['kat:regtest'], methods: ['kat_signPsbt'] });
{
  assert.equal(extractPsbtFromJsonRpc({ jsonrpc: '2.0', id: 1,
    method: 'kat_signPsbt', params: { chainId: 'kat:testnet',
      request: { params: { chainId: 'kat:regtest', psbt: b64(benign) } } } })
    .error, 'WC_CHAIN_CONFLICT');
  const { wc, lock } = await rig();
  await wc.propose(proposal('sess-siege-0001'));
  const s = await wc.approve('sess-siege-0001', { userApproved: true });
  const p1 = await s.sendFromDapp(rpc(benign));
  assert.equal(p1.status, 'PENDING_USER_CONFIRMATION');
  // Same rpc id, malicious PSBT, before user confirms: overwrite refused.
  const p2 = await s.sendFromDapp(rpc(evil));
  assert.equal(p2.error, 'WC_REQUEST_REPLAY');
  assert.equal(lock.halted, true, 'overwrite probe latches stasis');
  // Latched: even confirming the original benign render cannot sign.
  const signed = await s.confirmFromExtensionUi('rpc-siege-0001',
    { userApproved: true, userConfirmedOnDevice: true,
      confirmedDisplay: p1.display });
  assert.equal(signed.ok, false);
  // Normal traffic never clears the latch; unauthenticated reset refused.
  assert.equal((await wc.propose(proposal('sess-siege-0002'))).error,
    'WALLET_HALTED_LATCHED');
  assert.equal((await lock.operatorReset({ operatorAuthenticated: false })).ok,
    false);
  assert.equal(lock.halted, true);
  ok('siege transport: pending overwrite refused, stasis latch holds');
}
{
  const { wc } = await rig();
  await wc.propose(proposal('sess-siege-ttl1'));
  assert.equal((await wc.approve('sess-siege-ttl1',
    { userApproved: true, ttlMs: NaN })).error, 'WC_BAD_TTL');
  const legacy = new WalletConnectSessions({});
  const p = await legacy.propose({ id: 'sess-siege-ttl2',
    origin: 'https://rtbnxh.github.io',
    proposer: { name: 'x', url: 'https://rtbnxh.github.io' },
    chains: ['kat:regtest'], methods: ['kat_signPsbt'] });
  assert.equal((await legacy.approve(p._pending,
    { userApproved: true, ttlMs: Infinity })).error, 'WC_BAD_TTL');
  ok('siege transport: NaN/Infinity TTL rejected (no immortal session)');
}
{
  let t = 1000;
  const { wc } = await rig(() => t);
  await wc.propose(proposal('sess-siege-exp1'));
  const s = await wc.approve('sess-siege-exp1',
    { userApproved: true, ttlMs: 1000 });
  const p = await s.sendFromDapp(rpc(benign));
  t = 999999; // session expired while render pending
  const signed = await s.confirmFromExtensionUi('rpc-siege-0001',
    { userApproved: true, userConfirmedOnDevice: true,
      confirmedDisplay: p.display });
  assert.equal(signed.error, 'WC_SESSION_EXPIRED');
  // Blind confirm (no rendered display presented) is not authorization.
  const r2 = await rig();
  await r2.wc.propose(proposal('sess-siege-blind'));
  const s2 = await r2.wc.approve('sess-siege-blind', { userApproved: true });
  await s2.sendFromDapp(rpc(benign));
  assert.equal((await s2.confirmFromExtensionUi('rpc-siege-0001',
    { userApproved: true, userConfirmedOnDevice: true })).error,
    'WC_CONFIRMED_DISPLAY_REQUIRED');
  ok('siege transport: expired-session + blind confirm rejected');
}

// 3. HAL + WebHID: authorization replay, fake gesture, wrong vendor,
//    malformed bytes = zero device reports + latch.
{
  const lock = new FailLock(); const signals = [];
  const device = createSimulatedHidDevice('ledger');
  const adapter = createWebHidHalAdapter('ledger',
    { requestDevice: async () => [device] },
    { failLock: lock, onNexusSyncBreak: (s) => signals.push(s) });
  let r; await adapter.clickHandler((x) => { r = x; })({});
  assert.equal(r.error, 'HID_UNTRUSTED_GESTURE', 'bare {} is not a gesture');
  await adapter.clickHandler((x) => { r = x; })({ simulatedGesture: true });
  assert.equal(r.ok, true);
  const hal = new Hal({ adapters: { ledger: adapter }, failLock: lock,
    onNexusSyncBreak: (s) => signals.push(s) });
  const prep = await hal.prepareRawPsbt(benign,
    { chainId: 'kat-regtest', account: ACCOUNT });
  const sign = () => hal.signRawPsbt({ deviceId: 'ledger', bytes: benign,
    chainId: 'kat-regtest', account: ACCOUNT, display: prep.display,
    userConfirmedOnDevice: true, userApproved: true });
  assert.equal((await sign()).ok, true);
  const reportsAfterSign = device.reports.length;
  assert.ok(reportsAfterSign > 0);
  // Device received exactly the verified bytes, in order.
  assert.deepEqual(new Uint8Array(device.reports.flatMap(([, d]) => d)),
    benign);
  const replay = await sign();
  assert.equal(replay.error, 'PSBT_AUTHORIZATION_REPLAY');
  assert.equal(device.reports.length, reportsAfterSign,
    'zero device bytes on replay');
  assert.equal(lock.halted, true);
  assert.ok(signals.length >= 1);
  ok('siege hal/webhid: exact bytes once, replay = zero bytes + latch');
}
{
  const lock = new FailLock();
  const rogue = createSimulatedHidDevice('ledger');
  rogue.vendorId = 0x9999; // not a Ledger
  const bridge = createWebHidBridge({ vendor: 'ledger', failLock: lock,
    navigatorHid: { requestDevice: async () => [rogue] } });
  let r; await bridge.clickHandler((x) => { r = x; })({ isTrusted: true });
  assert.equal(r.error, 'HID_VENDOR_MISMATCH');
  assert.equal(bridge.connected, false);
  assert.equal(rogue.reports.length, 0);
  // Malformed PSBT to a correctly-bound bridge: zero reports + latch,
  // and the latch blocks a subsequent honest sign until operator reset.
  const lock2 = new FailLock();
  const device = createSimulatedHidDevice('ledger');
  const bridge2 = createWebHidBridge({ vendor: 'ledger', failLock: lock2,
    navigatorHid: { requestDevice: async () => [device] } });
  await bridge2.clickHandler(() => {})({ isTrusted: true });
  const honest = parsePsbt(benign, { chainId: 'kat-regtest', account: ACCOUNT });
  const bad = await bridge2.signVerifiedRawPsbt({
    bytes: new Uint8Array([1, 2, 3]), display: honest.display,
    chainId: 'kat-regtest', userConfirmedOnDevice: true });
  assert.equal(bad.ok, false);
  assert.equal(device.reports.length, 0, 'zero device bytes on malformed');
  assert.equal(lock2.halted, true, 'malformed payload latches stasis');
  const blocked = await bridge2.signVerifiedRawPsbt({ bytes: benign,
    display: honest.display, chainId: 'kat-regtest', account: ACCOUNT,
    userConfirmedOnDevice: true });
  assert.equal(blocked.error, 'WALLET_HALTED_LATCHED');
  assert.equal(device.reports.length, 0);
  await lock2.operatorReset({ operatorAuthenticated: true });
  assert.equal((await bridge2.signVerifiedRawPsbt({ bytes: benign,
    display: honest.display, chainId: 'kat-regtest', account: ACCOUNT,
    userConfirmedOnDevice: true })).ok, true);
  // Same authorization again: replay, zero extra reports.
  const before = device.reports.length;
  assert.equal((await bridge2.signVerifiedRawPsbt({ bytes: benign,
    display: honest.display, chainId: 'kat-regtest', account: ACCOUNT,
    userConfirmedOnDevice: true })).error, 'HID_AUTHORIZATION_REPLAY');
  assert.equal(device.reports.length, before);
  ok('siege webhid: vendor substitution + malformed + replay, zero bytes');
}

// 4. Handshake: self-minted key+proof (vacuous MAC) and key swap fail;
//    sessionId alone does not expose the provider.
{
  const mac = (k, m) => createHmac('sha256', Buffer.from(k, 'hex'))
    .update(m).digest('hex');
  const signals = [];
  const a = new HandshakeAuthority({ mac,
    randomHex: (b) => randomBytes(b).toString('hex'),
    onSyncBreak: (s) => signals.push(s) });
  a.unlock();
  const good = 'https://rtbnxh.github.io';
  // No registered bridge key: challenge refused outright.
  assert.equal(a.beginHandshake({ claimedOrigin: good, senderOrigin: good,
    chains: ['kat:regtest'] }).state, 'UNAUTHORIZED');
  const registered = randomBytes(32).toString('hex');
  const ch = a.beginHandshake({ claimedOrigin: good, senderOrigin: good,
    chains: ['kat:regtest'], sessionKeyHex: registered });
  assert.equal(ch.state, 'CHALLENGE');
  // Attacker mints own key + self-consistent proof: rejected.
  const attackerKey = randomBytes(32).toString('hex');
  const forged = await a.answerChallenge({ challengeId: ch.challengeId,
    sessionKeyHex: attackerKey,
    proofHex: mac(attackerKey, `KAT-HANDSHAKE|${good}|kat:regtest|${ch.nonce}`),
    senderOrigin: good });
  assert.equal(forged.state, 'UNAUTHORIZED');
  assert.ok(signals.length >= 2, 'probes break treasury sync (stasis)');
  ok('siege handshake: vacuous self-minted MAC + key swap rejected');
}

console.log(`\nsovereign-siege ${n} tests passed`);
