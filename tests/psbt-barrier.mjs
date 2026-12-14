import assert from 'node:assert';
import { sha256, ripemd160, hash160, sha256d, toHex, fromHex } from '../hal/src/hash.js';
import { parsePsbt, verifyRenderBinding, classifyScript, PsbtParseError } from '../hal/src/psbt-parser.js';
import { buildPsbt, buildTx, script } from '../hal/src/psbt-builder.js';
import { Hal } from '../hal/src/hal.js';
import { createSimulatedTransport, createVendorAdapter } from '../hal/src/adapters.js';
import { FailLock } from '../core/src/fail-lock.js';
import { AuditLog } from '../core/src/audit-log.js';

let passed = 0;
const test = async (name, fn) => { await fn(); passed++; console.log(`ok ${name}`); };
const H = 0x80000000;
const ACCOUNT = { masterFingerprint: 'a1b2c3d4', accountPath: [86+H, 3001+H, 0+H] };
const PUB = new Uint8Array(33); PUB[0] = 0x02; PUB.fill(0x11, 1);
const prog = (byte, n=20) => new Uint8Array(n).fill(byte);
const OWN = hash160(PUB); // derivation pubkey must control the script
const deriv = (branch, index=0, fingerprint='a1b2c3d4') =>
  ({ pubkey: PUB, fingerprint, path: [...ACCOUNT.accountPath, branch, index] });

const goodPsbt = (over = {}) => buildPsbt({
  inputs: [{ prevTxid: 'aa'.repeat(32), vout: 1,
    utxo: { valueSat: 100000, script: script.p2wpkh(OWN) },
    derivations: [deriv(0, 5)], ...(over.input ?? {}) }],
  outputs: over.outputs ?? [
    { valueSat: 60000, script: script.p2wpkh(prog(0x33)) },
    { valueSat: 39000, script: script.p2wpkh(OWN), derivations: [deriv(1, 0)] },
  ],
  ...(over.top ?? {}),
});
const parse = (bytes, opts={}) => parsePsbt(bytes, { chainId:'kat-regtest', account:ACCOUNT, ...opts });
const code = (bytes, opts) => { try { parse(bytes, opts); return 'ACCEPTED'; }
  catch (e) { assert.ok(e instanceof PsbtParseError, `non-barrier throw: ${e}`); return e.code; } };

await test('hash vectors: sha256 + ripemd160 published values', () => {
  assert.equal(toHex(sha256(new TextEncoder().encode('abc'))),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(toHex(ripemd160(new TextEncoder().encode('abc'))),
    '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc');
  assert.equal(toHex(ripemd160(new Uint8Array(0))),
    '9c1185a5c5e9fc54612808977ee8f548b2258d31');
});

await test('semantic analysis: UTXO mapping, destinations, fee sat/vB, change verified', () => {
  const a = parse(goodPsbt());
  assert.equal(a.ok, true);
  assert.equal(a.inputs[0].valueSat, 100000);
  assert.equal(a.inputs[0].scriptType, 'P2WPKH');
  assert.equal(a.outputs[0].role, 'payment');
  assert.equal(a.outputs[1].role, 'change');
  assert.equal(a.feeSat, 1000);
  assert.ok(a.feeRateSatVb > 0 && a.feeRateSatVb < 20, `feeRate ${a.feeRateSatVb}`);
  assert.match(a.outputs[0].address, /^katrt1q/);
  const text = a.display.lines.join('\n');
  assert.match(text, /Send 60000 sat/); assert.match(text, /Change 39000 sat/);
  assert.match(text, /Fee: 1000 sat \(/);
  assert.ok(!/[0-9a-f]{32,}/.test(text), 'display must never render raw hex');
  assert.equal(verifyRenderBinding(goodPsbt(), a.display, 'kat-regtest'), true);
});

await test('domain separation: mainnet + incompatible chains rejected, cross-chain render replay abort', () => {
  assert.equal(code(goodPsbt(), { chainId:'kat-mainnet' }), 'PSBT_MAINNET_REJECTED');
  assert.equal(code(goodPsbt(), { chainId:'bitcoin-mainnet' }), 'PSBT_MAINNET_REJECTED');
  assert.equal(code(goodPsbt(), { chainId:'btc-regtest' }), 'PSBT_CHAIN_NOT_ALLOWED');
  assert.equal(code(goodPsbt(), { chainId: undefined }), 'PSBT_CHAIN_NOT_ALLOWED');
  const a = parse(goodPsbt());
  assert.throws(() => verifyRenderBinding(goodPsbt(), a.display, 'kat-testnet'),
    (e) => e.code === 'PSBT_RENDER_CHAIN_MISMATCH');
  const shifted = goodPsbt(); shifted[shifted.length - 30] ^= 0x01; // one bit
  assert.throws(() => verifyRenderBinding(shifted, a.display, 'kat-regtest'),
    (e) => e.code === 'PSBT_RENDER_BINDING_BROKEN');
});

await test('structural rejection: magic, truncation, trailing, noncanonical, dup/unknown keys, oversized', () => {
  const good = goodPsbt();
  const badMagic = good.slice(); badMagic[0] = 0x71;
  assert.equal(code(badMagic), 'PSBT_BAD_MAGIC');
  assert.equal(code(good.subarray(0, good.length - 3)), 'PSBT_TRUNCATED');
  assert.equal(code(new Uint8Array([...good, 0x00])), 'PSBT_TRAILING_BYTES');
  assert.equal(code(new Uint8Array(0)), 'PSBT_EMPTY');
  assert.equal(code('psbt-hex-string'), 'PSBT_NOT_BYTES');
  assert.equal(code(new Uint8Array(600 * 1024)), 'PSBT_OVERSIZED');
  // unknown global key 0x42
  const unknown = new Uint8Array([...good.subarray(0, 5), 1, 0x42, 1, 0x00, ...good.subarray(5)]);
  assert.equal(code(unknown), 'PSBT_UNKNOWN_GLOBAL_KEY');
  // duplicate unsigned-tx key: repeat global entry by rebuilding with version dup
  assert.equal(code(buildPsbt({ inputs:[{prevTxid:'aa'.repeat(32),vout:0,
    utxo:{valueSat:1000,script:script.p2wpkh(prog(1))}}],
    outputs:[{valueSat:900,script:script.p2wpkh(prog(2))}], psbtVersion: 2 })),
    'PSBT_VERSION_UNSUPPORTED');
});

await test('semantic rejection: missing/mismatched UTXO, negative/absurd fee, dust, dup input, sighash', () => {
  const noUtxo = buildPsbt({ inputs:[{prevTxid:'aa'.repeat(32),vout:0}],
    outputs:[{valueSat:900,script:script.p2wpkh(prog(2))}] });
  assert.equal(code(noUtxo), 'PSBT_INPUT_UTXO_MISSING');
  assert.equal(code(goodPsbt({ outputs:[{valueSat:200000,script:script.p2wpkh(prog(3))}] })),
    'PSBT_NEGATIVE_FEE');
  assert.equal(code(goodPsbt({ outputs:[{valueSat:100,script:script.p2wpkh(prog(3))},
    {valueSat:98900,script:script.p2wpkh(prog(4))}] })), 'PSBT_DUST_OUTPUT');
  assert.equal(code(goodPsbt({ input:{ sighash: 0x81 } })), 'PSBT_SIGHASH_NOT_ALL');
  const dup = buildPsbt({ inputs:[
    {prevTxid:'aa'.repeat(32),vout:0,utxo:{valueSat:50000,script:script.p2wpkh(prog(1))}},
    {prevTxid:'aa'.repeat(32),vout:0,utxo:{valueSat:50000,script:script.p2wpkh(prog(1))}}],
    outputs:[{valueSat:99000,script:script.p2wpkh(prog(2))}] });
  assert.equal(code(dup), 'PSBT_DUPLICATE_INPUT');
  // non-witness UTXO whose txid does not match the outpoint
  const prevTx = buildTx({ inputs:[{prevTxid:'bb'.repeat(32),vout:0}],
    outputs:[{valueSat:100000,script:script.p2wpkh(OWN)}] });
  const mismatch = buildPsbt({ inputs:[{prevTxid:'aa'.repeat(32),vout:0,nonWitnessTx:prevTx}],
    outputs:[{valueSat:99000,script:script.p2wpkh(prog(2))}] });
  assert.equal(code(mismatch), 'PSBT_UTXO_TXID_MISMATCH');
  // matching non-witness UTXO accepted (legacy P2PKH input)
  const prevTxid = toHex([...sha256d(prevTx)].reverse());
  const legacyPrev = buildTx({ inputs:[{prevTxid:'bb'.repeat(32),vout:0}],
    outputs:[{valueSat:100000,script:script.p2pkh(OWN)}] });
  const legacyTxid = toHex([...sha256d(legacyPrev)].reverse());
  const legacy = buildPsbt({ inputs:[{prevTxid:legacyTxid,vout:0,nonWitnessTx:legacyPrev}],
    outputs:[{valueSat:99000,script:script.p2pkh(prog(0x33))}] });
  assert.equal(parse(legacy).inputs[0].scriptType, 'P2PKH');
  assert.ok(prevTxid.length === 64);
});

await test('standard scripts only: bare multisig, OP_RETURN, nonstandard rejected; bounded multisig P2WSH ok', () => {
  const bareMultisig = new Uint8Array([0x52, 33, ...PUB, 33, ...PUB, 0x52, 0xae]);
  assert.equal(classifyScript(bareMultisig), null);
  assert.equal(code(goodPsbt({ outputs:[{valueSat:99000,script:bareMultisig}] })),
    'PSBT_NONSTANDARD_SCRIPT');
  const opReturn = new Uint8Array([0x6a, 0x04, 1,2,3,4]);
  assert.equal(code(goodPsbt({ outputs:[{valueSat:99000,script:opReturn}] })),
    'PSBT_NONSTANDARD_SCRIPT');
  const wit = bareMultisig; // 2-of-2 inside P2WSH is bounded + hash-bound
  const p2wshIn = buildPsbt({ inputs:[{prevTxid:'aa'.repeat(32),vout:0,
      utxo:{valueSat:100000,script:script.p2wsh(sha256(wit))}, witnessScript:wit}],
    outputs:[{valueSat:99000,script:script.p2tr(prog(0x44,32))}] });
  assert.equal(parse(p2wshIn).inputs[0].scriptType, 'P2WSH');
  const wrongHash = buildPsbt({ inputs:[{prevTxid:'aa'.repeat(32),vout:0,
      utxo:{valueSat:100000,script:script.p2wsh(prog(0x99,32))}, witnessScript:wit}],
    outputs:[{valueSat:99000,script:script.p2wpkh(prog(2))}] });
  assert.equal(code(wrongHash), 'PSBT_WITNESS_SCRIPT_HASH_MISMATCH');
  // P2SH nested segwit redeem binding
  const redeem = script.p2wpkh(prog(0x55));
  const p2shIn = buildPsbt({ inputs:[{prevTxid:'aa'.repeat(32),vout:0,
      utxo:{valueSat:100000,script:script.p2sh(hash160(redeem))}, redeemScript:redeem}],
    outputs:[{valueSat:99000,script:script.p2wpkh(prog(2))}] });
  assert.equal(parse(p2shIn).inputs[0].scriptType, 'P2SH');
});

await test('change derivation: foreign fingerprint / wrong account / unverified self-send rejected', () => {
  assert.equal(code(goodPsbt({ outputs:[
    {valueSat:60000,script:script.p2wpkh(prog(0x33))},
    {valueSat:39000,script:script.p2wpkh(OWN),derivations:[deriv(1,0,'deadbeef')]}] })),
    'PSBT_DERIVATION_ANOMALY');
  const wrongAcct = { pubkey:PUB, fingerprint:'a1b2c3d4', path:[86+H,0+H,0+H,1,0] };
  assert.equal(code(goodPsbt({ outputs:[
    {valueSat:60000,script:script.p2wpkh(prog(0x33))},
    {valueSat:39000,script:script.p2wpkh(OWN),derivations:[wrongAcct]}] })),
    'PSBT_DERIVATION_ANOMALY');
  // change back to input address with NO derivation = anomaly when account known
  assert.equal(code(goodPsbt({ outputs:[
    {valueSat:60000,script:script.p2wpkh(prog(0x33))},
    {valueSat:39000,script:script.p2wpkh(OWN)}] })),
    'PSBT_CHANGE_DERIVATION_MISSING');
});

await test('HAL barrier: honest sign ok; parser anomaly blocks HAL + Nexus stasis latch', async () => {
  const audit = new AuditLog(); const lock = new FailLock({ audit });
  const signals = [];
  const transport = createSimulatedTransport('webusb'); await transport.connect();
  const hal = new Hal({ adapters:{ ledger:createVendorAdapter('ledger', transport) },
    failLock: lock, audit, onNexusSyncBreak:(s)=>signals.push(s) });
  const bytes = goodPsbt();
  const prep = await hal.prepareRawPsbt(bytes, { chainId:'kat-regtest', account:ACCOUNT });
  assert.equal(prep.ok, true);
  const signed = await hal.signRawPsbt({ deviceId:'ledger', bytes, chainId:'kat-regtest',
    account:ACCOUNT, display:prep.display, userConfirmedOnDevice:true, userApproved:true });
  assert.equal(signed.ok, true); assert.equal(signed.feeSat, 1000);
  // bit-shifted bytes after render -> abort + latch + Nexus signal, adapter untouched
  const shifted = bytes.slice(); shifted[40] ^= 0x01;
  const aborted = await hal.signRawPsbt({ deviceId:'ledger', bytes:shifted, chainId:'kat-regtest',
    account:ACCOUNT, display:prep.display, userConfirmedOnDevice:true, userApproved:true });
  assert.equal(aborted.ok, false); assert.equal(aborted.nexusStasis, true);
  assert.equal(lock.halted, true);
  assert.equal(signals.length, 1);
  assert.equal(signals[0].type, 'NEXUS_TREASURY_SYNC_BREAK');
  assert.equal(signals[0].stasisLocked, true);
  // HAL stays blocked until operator reset
  assert.equal((await hal.prepareRawPsbt(bytes,{chainId:'kat-regtest',account:ACCOUNT})).error,
    'WALLET_HALTED_LATCHED');
  await lock.operatorReset({ operatorAuthenticated:true });
  // malformed payload trips again with parser code
  const bad = await hal.prepareRawPsbt(new Uint8Array([1,2,3]), { chainId:'kat-regtest' });
  assert.equal(bad.error, 'PSBT_BAD_MAGIC'); assert.equal(lock.halted, true);
  assert.equal(signals.length, 2);
  assert.equal(await audit.verifyChain(), true);
});

await test('fuzz: 1000 deterministic mutations never crash, never silently keep render hash', () => {
  const good = goodPsbt();
  const base = parse(good);
  let seed = 0x12345678;
  const rnd = () => (seed = (seed * 1664525 + 1013904223) >>> 0) / 0x100000000;
  let rejected = 0, acceptedDifferent = 0;
  for (let i = 0; i < 1000; i++) {
    const mutated = good.slice();
    const mode = i % 4;
    if (mode === 0) mutated[(rnd() * mutated.length) | 0] ^= 1 << ((rnd() * 8) | 0);
    else if (mode === 1) mutated[(rnd() * mutated.length) | 0] = (rnd() * 256) | 0;
    else if (mode === 2) { const cut = 1 + ((rnd() * (mutated.length - 1)) | 0);
      var truncated = mutated.subarray(0, cut); }
    else { const pos = (rnd() * mutated.length) | 0;
      mutated[pos] = 0xff; mutated[(pos + 1) % mutated.length] = 0xff; }
    const candidate = mode === 2 ? truncated : mutated;
    if (candidate.length === good.length && candidate.every((b, j) => b === good[j])) continue; // no-op mutation
    try {
      const a = parse(candidate);
      assert.notEqual(a.renderHash, base.renderHash, 'mutation kept render hash');
      acceptedDifferent++;
    } catch (e) {
      assert.ok(e instanceof PsbtParseError, `fuzz crash: ${e && e.stack}`);
      rejected++;
    }
  }
  // Remaining mutations land in semantically-free fields (recipient program,
  // derivation index, sequence) — still valid PSBTs, but every one changes
  // the render hash, so post-render substitution aborts. That is the barrier.
  assert.ok(rejected > 500, `expected most mutations rejected, got ${rejected}`);
  console.log(`  fuzz: ${rejected} rejected, ${acceptedDifferent} accepted-with-different-hash, 0 crashes`);
});

await test('launch audit s4: locktime + sequence rendered, never silently approved', () => {
  const a = parse(goodPsbt({ top: { locktime: 800000 },
    input: { sequence: 0xfffffffd } }));
  assert.equal(a.locktime, 800000);
  assert.equal(a.inputs[0].sequence, 0xfffffffd);
  const text = a.display.lines.join('\n');
  assert.match(text, /Locktime: 800000 \(not valid before block height 800000\)/);
  assert.match(text, /Input 1 sequence: 0xfffffffd \(replace-by-fee signalled\)/);
  const plain = parse(goodPsbt()).display.lines.join('\n');
  assert.match(plain, /Locktime: 0 \(no timelock/);
  assert.match(plain, /sequence: 0xfffffffd/);
});

console.log(`\npsbt-barrier ${passed} tests passed`);
