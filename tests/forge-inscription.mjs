// FORGE inscription commit/reveal: real tapscript envelope, P2TR
// script-path commit address derived in-wallet, reveal script-path
// signing. TESTNET tkat1p only, payload <=65,536, Audio Studio One
// 62,248 B fits. No broadcast, nothing claimed inscribed — these
// tests prove tx construction/signatures, not chain confirmation.
import assert from 'node:assert';
import { createHash } from 'node:crypto';
import { Vault } from '../extension/src/vault.js';
import { validatePsbtPacket, decodeKatTaprootAddress,
  FORGE_SERVICE_RECIPIENT }
  from '../extension/src/psbt-packet.js';
import { signForgePsbt, prepareForgePsbt } from '../extension/src/forge-psbt.js';
import { buildInscriptionScript, parseInscriptionScript, deriveCommit,
  revealTxVsize, inscriptionScriptLength, sha256Hex,
  MAX_INSCRIPTION_PAYLOAD } from '../extension/src/forge-inscription.js';
import { createKatTestnetTaprootSigner, verifySchnorr,
  taprootScriptPathOutput, encodeKatTaprootAddress }
  from '../extension/src/kat-core.js';
import { validateIpcMessage, MAX_SIGN_PSBT_IPC_BYTES }
  from '../extension/src/ipc.js';

let passed = 0;
const test = async (name, fn) => { await fn(); passed++; console.log(`ok ${name}`); };
const PHRASE = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const signer = await createKatTestnetTaprootSigner(PHRASE);
const OWN = signer.address;
const b64 = (bytes) => Buffer.from(bytes).toString('base64');
const sha256 = (b) => createHash('sha256').update(b).digest();
const tagged = (tag, data) => {
  const th = sha256(Buffer.from(tag));
  return sha256(Buffer.concat([th, th, data]));
};

function packets(payload, { contentType = 'text/html', feeRate = 1,
  destination = OWN, postageSat = 330 } = {}) {
  const vsize = revealTxVsize(
    { payloadBytes: payload.length, contentType, change: false });
  const reserve = postageSat + Math.ceil(vsize * feeRate);
  const forge = (phase) => ({ action: 'inscribe', phase, contentType,
    contentHash: sha256(payload).toString('hex'), name: 'Audio Studio One',
    destination, payloadBase64: b64(payload), payloadBytes: payload.length,
    postageSat, feeRateSatPerVb: feeRate,
    serviceFeeSat: payload.length * 5000,
    serviceFeeRecipient: FORGE_SERVICE_RECIPIENT });
  const commit = { version: 2, chainId: 'kat-testnet', sighashType: 0,
    forge: forge('commit'),
    inputs: [{ txid: 'c'.repeat(64), vout: 0, amountSat: 1000000000, address: OWN }],
    outputs: [{ role: 'commit', amountSat: reserve },
      { role: 'forge-fee', address: FORGE_SERVICE_RECIPIENT,
        amountSat: payload.length * 5000 },
      { role: 'change', address: OWN,
        amountSat: 1000000000 - reserve - payload.length * 5000 - 197 }],
    feeSat: 197, nonce: 'nonce-insc-commit-001', expiresAt: Date.now() + 60000 };
  return { commit, reserve, vsize, forge };
}
async function signedCommitReveal(payload, opts = {}) {
  const { commit, reserve, vsize, forge } = packets(payload, opts);
  const cv = validatePsbtPacket(commit);
  assert.equal(cv.ok, true, JSON.stringify(cv));
  const prep = await prepareForgePsbt(cv.fields, signer);
  const signedCommit = await signForgePsbt(cv.fields, signer);
  const revealFee = reserve - (opts.postageSat ?? 330);
  const reveal = { version: 2, chainId: 'kat-testnet', sighashType: 0,
    forge: forge('reveal'),
    inputs: [{ txid: signedCommit.txid, vout: signedCommit.commitVout,
      amountSat: reserve, address: signedCommit.commitAddress }],
    outputs: [{ role: 'destination', address: opts.destination ?? OWN,
      amountSat: opts.postageSat ?? 330 }],
    feeSat: revealFee, nonce: 'nonce-insc-reveal-001',
    expiresAt: Date.now() + 60000 };
  const rv = validatePsbtPacket(reveal);
  assert.equal(rv.ok, true, JSON.stringify(rv));
  const prepReveal = await prepareForgePsbt(rv.fields, signer);
  const signedReveal = await signForgePsbt(rv.fields, signer);
  return { commit, reveal, prep, prepReveal, signedCommit, signedReveal,
    reserve, vsize };
}
// Minimal tx parser for independent witness/outpoint verification.
function parseTx(hex) {
  const b = Buffer.from(hex, 'hex'); let o = 0;
  const u32 = () => { const v = b.readUInt32LE(o); o += 4; return v; };
  const varint = () => { const v = b[o++];
    if (v < 0xfd) return v;
    if (v === 0xfd) { const x = b.readUInt16LE(o); o += 2; return x; }
    const x = b.readUInt32LE(o); o += 4; return x; };
  const version = u32();
  let segwit = false;
  if (b[o] === 0 && b[o + 1] === 1) { segwit = true; o += 2; }
  const inputs = [];
  for (let i = 0, n = varint(); i < n; i++) {
    const txid = Buffer.from(b.subarray(o, o + 32)).reverse().toString('hex');
    o += 32; const vout = u32();
    const scriptLen = varint(); o += scriptLen;
    const sequence = u32();
    inputs.push({ txid, vout, sequence });
  }
  const outputs = [];
  for (let i = 0, n = varint(); i < n; i++) {
    const amountSat = Number(b.readBigUInt64LE(o)); o += 8;
    const len = varint();
    outputs.push({ amountSat, script: b.subarray(o, o + len) }); o += len;
  }
  const witnesses = [];
  if (segwit) for (let i = 0; i < inputs.length; i++) {
    const items = [];
    for (let j = 0, n = varint(); j < n; j++) {
      const len = varint(); items.push(b.subarray(o, o + len)); o += len;
    }
    witnesses.push(items);
  }
  const locktime = u32();
  assert.equal(o, b.length, 'tx parses exactly to end');
  return { version, inputs, outputs, witnesses, locktime, bytes: b.length };
}

await test('envelope builds + parses round-trip (ord tag1/body, 520 chunks)', async () => {
  for (const n of [1, 75, 76, 255, 520, 521, 1040, 62248, 65536]) {
    const payload = new Uint8Array(n).map((_, i) => i % 251);
    const script = buildInscriptionScript(
      { internalKeyHex: signer.internalKeyHex, contentType: 'text/html', payload });
    assert.equal(script.length, inscriptionScriptLength(n, 'text/html'));
    // <key> OP_CHECKSIG OP_FALSE OP_IF "ord" <01> <ct> OP_0 …
    assert.equal(script[0], 32);
    assert.deepEqual([...script.subarray(33, 41)],
      [0xac, 0x00, 0x63, 3, 0x6f, 0x72, 0x64, 1]);
    assert.equal(script[41], 0x01, 'content-type tag is push of 0x01');
    assert.equal(script[script.length - 1], 0x68, 'OP_ENDIF');
    const parsed = parseInscriptionScript(script);
    assert.equal(parsed.internalKeyHex, signer.internalKeyHex);
    assert.equal(parsed.contentType, 'text/html');
    assert.deepEqual(parsed.body, payload);
    assert.equal(parsed.chunkCount, Math.ceil(n / 520));
  }
  assert.throws(() => buildInscriptionScript({ internalKeyHex: signer.internalKeyHex,
    contentType: 'text/html', payload: new Uint8Array(65537) }),
  /INSCRIPTION_PAYLOAD_TOO_LARGE/);
  assert.equal(MAX_INSCRIPTION_PAYLOAD, 65536);
});

await test('AS1 62248B commit->reveal: reveal spends commit, envelope+sig verify', async () => {
  const payload = new Uint8Array(62248).fill(65);
  const { prep, signedCommit, signedReveal, reserve, vsize } =
    await signedCommitReveal(payload);
  // Exact economics: reveal vsize 15,786, reserve 330+15,786.
  assert.equal(vsize, 15786);
  assert.equal(reserve, 16116);
  assert.equal(prep.commitAddress, signedCommit.commitAddress);
  assert.match(signedCommit.commitAddress, /^tkat1p[a-z0-9]{58}$/);
  assert.ok(decodeKatTaprootAddress(signedCommit.commitAddress, 'tkat'));
  assert.equal(decodeKatTaprootAddress(signedCommit.commitAddress, 'kat'), null,
    'commit address is testnet-only encoding');
  // Commit tx: output 0 is P2TR to the derived commit program, reserve amt.
  const commitTx = parseTx(signedCommit.txHex);
  assert.equal(commitTx.outputs[signedCommit.commitVout].amountSat, reserve);
  assert.deepEqual(commitTx.outputs[signedCommit.commitVout].script,
    Buffer.concat([Buffer.from([0x51, 0x20]),
      Buffer.from(decodeKatTaprootAddress(signedCommit.commitAddress, 'tkat'))]));
  // Reveal tx spends exactly that outpoint, postage to destination.
  const revealTx = parseTx(signedReveal.txHex);
  assert.deepEqual(revealTx.inputs,
    [{ txid: signedCommit.txid, vout: signedCommit.commitVout, sequence: 0xfffffffd }]);
  assert.equal(revealTx.outputs.length, 1);
  assert.equal(revealTx.outputs[0].amountSat, 330);
  assert.equal(signedReveal.inscriptionId, signedReveal.txid + 'i0');
  // Witness [sig, script, control]; script parses back to AS1 payload.
  const [sig, script, control] = revealTx.witnesses[0];
  assert.equal(sig.length, 64);
  assert.equal(control.length, 33);
  assert.ok([0xc0, 0xc1].includes(control[0]), 'leaf version + parity');
  assert.equal(control.subarray(1).toString('hex'), signer.internalKeyHex);
  const parsed = parseInscriptionScript(new Uint8Array(script));
  assert.deepEqual(parsed.body, payload);
  assert.equal(parsed.contentType, 'text/html');
  assert.equal(parsed.chunkCount, 120);
  // Control block + script independently re-derive the commit output:
  // TapLeaf(0xc0||varbytes(script)) -> TapTweak -> Q == commit program,
  // and Q parity == control block parity bit.
  const varBytes = (x) => Buffer.concat(
    [x.length < 253 ? Buffer.from([x.length])
      : Buffer.from([0xfd, x.length & 0xff, x.length >> 8]), x]);
  const leaf = tagged('TapLeaf', Buffer.concat([Buffer.from([0xc0]), varBytes(script)]));
  const { outputKeyHex, parity } =
    await taprootScriptPathOutput(signer.internalKeyHex, leaf.toString('hex'));
  assert.equal(encodeKatTaprootAddress('tkat', outputKeyHex),
    signedCommit.commitAddress);
  assert.equal(parity, control[0] & 1);
  // BIP341 script-path sighash recomputed independently; BIP340 sig
  // verifies against the internal key (and not a tampered sighash).
  const u32le = (n) => { const x = Buffer.alloc(4); x.writeUInt32LE(n >>> 0); return x; };
  const u64le = (n) => { const x = Buffer.alloc(8); x.writeBigUInt64LE(BigInt(n)); return x; };
  const commitScript = commitTx.outputs[signedCommit.commitVout].script;
  const msg = Buffer.concat([
    Buffer.from([0, 0]), u32le(2), u32le(0),
    sha256(Buffer.concat([Buffer.from(signedCommit.txid, 'hex').reverse(),
      u32le(signedCommit.commitVout)])),
    sha256(u64le(reserve)),
    sha256(varBytes(commitScript)),
    sha256(u32le(0xfffffffd)),
    sha256(Buffer.concat([u64le(330), varBytes(revealTx.outputs[0].script)])),
    Buffer.from([2]), u32le(0), leaf, Buffer.from([0]), u32le(0xffffffff)]);
  const sighash = tagged('TapSighash', msg);
  assert.equal(await verifySchnorr(signer.internalKeyHex,
    new Uint8Array(sighash), sig.toString('hex')), true);
  const bad = Buffer.from(sighash); bad[0] ^= 1;
  assert.equal(await verifySchnorr(signer.internalKeyHex,
    new Uint8Array(bad), sig.toString('hex')), false);
  // Witness/vsize accounting exact vs assembled tx.
  assert.equal(signedReveal.witnessBytes,
    1 + 65 + 3 + script.length + 34);
  assert.equal(signedReveal.revealVsize, vsize);
  assert.equal(revealTx.bytes, 62861);
  assert.ok(signedReveal.signedPsbtHex.startsWith('70736274ff'));
  assert.ok(!/mnemonic|seed|private|abandon/i.test(
    JSON.stringify({ ...signedCommit, txHex: '', signedPsbtHex: '' })
    + JSON.stringify({ ...signedReveal, txHex: '', signedPsbtHex: '' })));
});

await test('small payload + sighash ALL reveal (65B witness sig)', async () => {
  const payload = new TextEncoder().encode('hello kat');
  const { commit, reserve, forge } = packets(payload,
    { contentType: 'text/plain' });
  commit.sighashType = 1; // reserve must fund the ALL reveal vsize
  const allVsize = revealTxVsize({ payloadBytes: payload.length,
    contentType: 'text/plain', change: false, sighashType: 1 });
  const delta = 330 + allVsize - reserve;
  commit.outputs[0].amountSat += delta;
  commit.outputs[2].amountSat -= delta;
  const cv = validatePsbtPacket(commit).fields;
  const signedCommit = await signForgePsbt(cv, signer);
  const reveal = { version: 2, chainId: 'kat-testnet', sighashType: 1,
    forge: forge('reveal'),
    inputs: [{ txid: signedCommit.txid, vout: 0, amountSat: reserve + delta,
      address: signedCommit.commitAddress }],
    outputs: [{ role: 'destination', address: OWN, amountSat: 330 }],
    feeSat: reserve + delta - 330, nonce: 'nonce-insc-reveal-all1',
    expiresAt: Date.now() + 60000 };
  const rv = validatePsbtPacket(reveal);
  assert.equal(rv.ok, true, JSON.stringify(rv));
  // Reserve was funded at sighash-DEFAULT vsize; ALL adds 1 witness
  // byte (same ceil vsize here) so fee check still exact/fold-safe.
  const signedReveal = await signForgePsbt(rv.fields, signer);
  const tx = parseTx(signedReveal.txHex);
  assert.equal(tx.witnesses[0][0].length, 65);
  assert.equal(tx.witnesses[0][0][64], 1);
  assert.deepEqual(parseInscriptionScript(
    new Uint8Array(tx.witnesses[0][1])).body, payload);
});

await test('vault flow: prepare shows commit address pre-approval, approve signs', async () => {
  const payload = new TextEncoder().encode('vault reveal');
  const { commit, reserve, forge } = packets(payload,
    { contentType: 'text/plain' });
  const vault = new Vault();
  vault.unlockWithEphemeralSigner({ publicId: OWN,
    sign: async () => 'SIMULATED-legacy',
    prepareForgePsbt: (f) => prepareForgePsbt(f, signer),
    signForgePsbt: (f) => signForgePsbt(f, signer) });
  const send = (id, packet) => vault.handlePageMessage(
    { id, method: 'kat_signPsbt', params: { packet } },
    { origin: 'https://8ie8ieengine.xyz', frameId: 0,
      topOrigin: 'https://8ie8ieengine.xyz' });
  const r1 = await send('req_insc_commit1', commit);
  assert.equal(r1.ok, true, JSON.stringify(r1));
  assert.match(r1.result.summary, /Inscribe COMMIT/);
  assert.match(r1.result.summary, /Commit address \(wallet-derived\): tkat1p/);
  const ui = vault.pendingForUi();
  assert.ok(!JSON.stringify(ui).includes(commit.forge.payloadBase64),
    'payload bytes never reach popup breakdown');
  assert.match(ui[0].breakdown.forgePrepare.commitAddress, /^tkat1p/);
  const c1 = await vault.confirmFromExtensionUi('req_insc_commit1',
    { userApproved: true });
  assert.equal(c1.ok, true, JSON.stringify(c1));
  assert.equal(c1.result.phase, 'commit');
  assert.equal(c1.result.commitTxid, c1.result.txid);
  const reveal = { version: 2, chainId: 'kat-testnet', sighashType: 0,
    forge: forge('reveal'),
    inputs: [{ txid: c1.result.txid, vout: c1.result.commitVout,
      amountSat: reserve, address: c1.result.commitAddress }],
    outputs: [{ role: 'destination', address: OWN, amountSat: 330 }],
    feeSat: reserve - 330, nonce: 'nonce-insc-vault-rev1',
    expiresAt: Date.now() + 60000 };
  const r2 = await send('req_insc_reveal1', reveal);
  assert.equal(r2.ok, true, JSON.stringify(r2));
  assert.match(r2.result.summary, /Inscribe REVEAL/);
  const c2 = await vault.confirmFromExtensionUi('req_insc_reveal1',
    { userApproved: true });
  assert.equal(c2.ok, true, JSON.stringify(c2));
  assert.equal(c2.result.phase, 'reveal');
  assert.equal(c2.result.inscriptionId, c2.result.txid + 'i0');
  assert.equal(parseTx(c2.result.txHex).inputs[0].txid, c1.result.txid);
});

await test('negatives: phase-less/mainnet/oversize/hash/reserve/fee/commit mismatch', async () => {
  const payload = new TextEncoder().encode('negatives');
  const { commit, reserve, forge } = packets(payload,
    { contentType: 'text/plain' });
  const noPhase = structuredClone(commit); delete noPhase.forge.phase;
  assert.equal(validatePsbtPacket(noPhase).error, 'PSBT_BAD_FORGE_PHASE');
  const mainnetDest = structuredClone(commit);
  mainnetDest.forge.destination = 'kat1p' + 'q'.repeat(58);
  assert.equal(validatePsbtPacket(mainnetDest).error,
    'PSBT_MAINNET_ADDRESS_REJECTED');
  const big = packets(new Uint8Array(65537), { contentType: 'text/plain' }).commit;
  assert.equal(validatePsbtPacket(big).error, 'PSBT_PAYLOAD_TOO_LARGE');
  const badHash = structuredClone(commit);
  badHash.forge.contentHash = 'a'.repeat(64);
  const bhv = validatePsbtPacket(badHash);
  assert.equal(bhv.ok, true);
  await assert.rejects(prepareForgePsbt(bhv.fields, signer),
    /INSCRIPTION_CONTENT_HASH_MISMATCH/);
  const badReserve = structuredClone(commit);
  badReserve.outputs[0].amountSat += 100;
  badReserve.outputs[2].amountSat -= 100;
  await assert.rejects(
    prepareForgePsbt(validatePsbtPacket(badReserve).fields, signer),
    /INSCRIPTION_RESERVE_MISMATCH/);
  // Site-supplied commit address output is not a thing anymore.
  const siteCommit = structuredClone(commit);
  siteCommit.outputs[0] = { role: 'commit', address: OWN, amountSat: reserve };
  assert.equal(validatePsbtPacket(siteCommit).error, 'PSBT_BAD_COMMIT_OUTPUT');
  // Reveal against a commit address for different payload fails prepare.
  const { signedCommit } = await signedCommitReveal(payload,
    { contentType: 'text/plain' });
  const other = packets(new TextEncoder().encode('different!'),
    { contentType: 'text/plain' });
  const wrongReveal = { version: 2, chainId: 'kat-testnet', sighashType: 0,
    forge: other.forge('reveal'),
    inputs: [{ txid: signedCommit.txid, vout: 0,
      amountSat: other.reserve, address: signedCommit.commitAddress }],
    outputs: [{ role: 'destination', address: OWN, amountSat: 330 }],
    feeSat: other.reserve - 330, nonce: 'nonce-insc-wrong-rev1',
    expiresAt: Date.now() + 60000 };
  const wrv = validatePsbtPacket(wrongReveal);
  assert.equal(wrv.ok, true, JSON.stringify(wrv));
  await assert.rejects(prepareForgePsbt(wrv.fields, signer),
    /INSCRIPTION_COMMIT_ADDRESS_MISMATCH/);
  // Reveal fee overpay channel closed.
  const overpay = structuredClone(wrongReveal);
  overpay.forge = forge('reveal');
  overpay.inputs[0].amountSat = reserve + 10000;
  overpay.feeSat = reserve - 330 + 10000;
  await assert.rejects(
    prepareForgePsbt(validatePsbtPacket(overpay).fields, signer),
    /INSCRIPTION_REVEAL_FEE_MISMATCH/);
  // Tampered envelope script rejected by parser.
  const script = buildInscriptionScript({ internalKeyHex: signer.internalKeyHex,
    contentType: 'text/plain', payload });
  const tampered = Uint8Array.from(script); tampered[35] = 0x64; // OP_IF->?
  assert.throws(() => parseInscriptionScript(tampered),
    /INSCRIPTION_SCRIPT_INVALID/);
});

await test('IPC cap: 62KB payload packet fits signPsbt cap, others stay 16KB', async () => {
  const payload = new Uint8Array(62248).fill(65);
  const { commit } = packets(payload);
  const msg = { id: 'req_insc_ipc_0001', method: 'kat_signPsbt',
    params: { packet: commit } };
  assert.ok(JSON.stringify(msg).length < MAX_SIGN_PSBT_IPC_BYTES);
  assert.equal(validateIpcMessage(msg).ok, true);
  assert.equal(validateIpcMessage({ ...msg, method: 'kat_getAccounts' }).error,
    'IPC_OVERSIZED');
  assert.equal(await sha256Hex(payload), commit.forge.contentHash);
  const derived = await deriveCommit({ internalKeyHex: signer.internalKeyHex,
    contentType: 'text/html', payload });
  assert.match(derived.commitAddress, /^tkat1p/);
});

signer.destroy();
console.log(`forge-inscription: ${passed} tests PASS`);
