// FORGE rune etch/mint signing: runestone encoder vectors (ord
// encipher order), packet v2 phase etch/mint sign + sighash verify,
// fail-closed negatives. TESTNET ONLY; wallet never broadcasts.
import assert from 'node:assert';
import { Vault } from '../extension/src/vault.js';
import { validatePsbtPacket, decodeKatTaprootAddress,
  expectedRunestoneScriptHex, forgeKeyPathVsize, exactFeeSat,
  FORGE_ETCH_SERVICE_RECIPIENT, FORGE_ETCH_SERVICE_SAT }
  from '../extension/src/psbt-packet.js';
import { signForgePsbt, prepareForgePsbt, forgeSighashes }
  from '../extension/src/forge-psbt.js';
import { encodeLeb128, decodeLeb128, parseRuneName, runeValueToName,
  spacedRuneName, runeCommitmentBytes, normalizeEtchParams, parseRuneId,
  encodeRunestone, decodeRunestoneScript, hexOfBytes, bytesOfHex }
  from '../extension/src/forge-runes.js';
import { createKatTestnetTaprootSigner, katAddressesForMnemonic, verifySchnorr }
  from '../extension/src/kat-core.js';

let passed = 0;
const test = async (name, fn) => { await fn(); passed++; console.log(`ok ${name}`); };
const PHRASE = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const signerCore = await createKatTestnetTaprootSigner(PHRASE);
const OWN = signerCore.address;
const DEST = (await katAddressesForMnemonic(PHRASE, { account: 1 })).katTest.address;
const ORIGIN = 'https://8ie8ieengine.xyz';
assert.equal(FORGE_ETCH_SERVICE_RECIPIENT,
  'tkat1p7tcc4f0hgaxnta4c2lhmp44azwjerzcu9cnmzyxu0cmedwgcv7qqsmnajj');
assert.ok(decodeKatTaprootAddress(FORGE_ETCH_SERVICE_RECIPIENT, 'tkat'));
// DeWayn 2026-12-18: etch service fee locked at 0.001 KAT flat.
assert.equal(FORGE_ETCH_SERVICE_SAT, 100000);

await test('encoder vectors: LEB128, names, spacers, commitment bytes', () => {
  assert.deepEqual([...encodeLeb128(0n)], [0]);
  assert.deepEqual([...encodeLeb128(127n)], [127]);
  assert.deepEqual([...encodeLeb128(128n)], [0x80, 1]);
  assert.deepEqual([...encodeLeb128(300n)], [0xac, 2]);
  assert.equal(decodeLeb128(new Uint8Array([0xac, 2])).value, 300n);
  assert.equal(encodeLeb128((1n << 128n) - 1n).length, 19); // 18*7=126 <128
  assert.throws(() => encodeLeb128(1n << 128n), /RUNE_VARINT_OVERFLOW/);
  assert.throws(() => decodeLeb128(new Uint8Array([0x80])), /RUNE_VARINT_TRUNCATED/);
  // ord modified base-26 table
  for (const [name, v] of [['A', 0n], ['Z', 25n], ['AA', 26n], ['AB', 27n],
    ['AZ', 51n], ['BA', 52n]]) {
    assert.equal(parseRuneName(name).value, v, name);
    assert.equal(runeValueToName(v), name);
  }
  const spaced = parseRuneName('KILLAH•AUDIO•TOOLS');
  assert.equal(spaced.letters, 'KILLAHAUDIOTOOLS');
  assert.equal(spaced.spacers, (1 << 5) | (1 << 10));
  assert.equal(spacedRuneName(spaced.letters, spaced.spacers), 'KILLAH•AUDIO•TOOLS');
  assert.deepEqual([...runeCommitmentBytes('BA')], [52]);
  assert.deepEqual([...runeCommitmentBytes('A')], []); // value 0 elides all
  for (const bad of ['', 'a', 'ABC1', 'A•', '•A', 'A••B', 'A.B', 'A B',
    'AAAAAAAAAAAAAAAAAAAAAAAAAAA', 'ZZZZZZZZZZZZZZZZZZZZZZZZZZZZ']) {
    assert.throws(() => parseRuneName(bad), /RUNE_BAD_NAME|RUNE_NAME_RESERVED/, bad);
  }
});

await test('encoder vectors: etch/mint/edict scripts round-trip (ord order)', () => {
  const etching = normalizeEtchParams({ name: 'KILLAH•AUDIO', divisibility: 2,
    symbol: 'K', premine: '1000', terms: { cap: '21000', amount: '100',
      heightStart: '200', offsetEnd: '5000' } });
  const script = encodeRunestone({ etching, pointer: 1 });
  // OP_RETURN OP_13 push; flags=3 (etching|terms), rune, div, spacers,
  // symbol, premine, amount, cap, heightStart, offsetEnd, pointer.
  assert.equal(hexOfBytes(script).slice(0, 4), '6a5d');
  const dec = decodeRunestoneScript(script);
  assert.equal(dec.flags, 3n);
  assert.equal(dec.etching.runeValue, etching.runeValue);
  assert.equal(dec.etching.divisibility, 2n);
  assert.equal(dec.etching.spacers, 32n);
  assert.equal(dec.etching.symbol, 75n);
  assert.equal(dec.etching.premine, 1000n);
  assert.equal(dec.etching.terms.amount, 100n);
  assert.equal(dec.etching.terms.cap, 21000n);
  assert.equal(dec.etching.terms.heightStart, 200n);
  assert.equal(dec.etching.terms.offsetEnd, 5000n);
  assert.equal(dec.pointer, 1n);
  // Known mint vector: 6a5d 08 [20, 840000, 20, 3, 22, 1] LEB128 —
  // ord repeats the Mint tag per value; single-tag form cenotaphs
  // in the KAT rune indexer (portal codec src/runestone.js agrees).
  const mint = encodeRunestone({ mint: parseRuneId('840000:3'), pointer: 1 });
  assert.equal(hexOfBytes(mint), '6a5d0814c0a23314031601');
  assert.deepEqual(decodeRunestoneScript(mint).mint, { block: 840000n, tx: 3n });
  // Edicts: sorted + delta-encoded (spec example order shuffled).
  const withEdicts = encodeRunestone({ pointer: 1, edicts: [
    { block: 50, tx: 1, amount: '25', output: 4 },
    { block: 10, tx: 5, amount: '5', output: 1 },
    { block: 10, tx: 7, amount: '1', output: 8 },
    { block: 10, tx: 5, amount: '10', output: 3 },
  ] });
  assert.deepEqual(decodeRunestoneScript(withEdicts).edicts.map(
    (e) => [Number(e.block), Number(e.tx), Number(e.amount), Number(e.output)]),
    [[10, 5, 5, 1], [10, 5, 10, 3], [10, 7, 1, 8], [50, 1, 25, 4]]);
  // Turbo flag + premine-only etch (no terms flag).
  const turbo = decodeRunestoneScript(encodeRunestone({
    etching: normalizeEtchParams({ name: 'TURBO', premine: '7', turbo: true }),
    pointer: 1 }));
  assert.equal(turbo.flags, 5n);
  assert.equal(turbo.etching.terms, null);
  assert.throws(() => parseRuneId('0:0'), /RUNE_BAD_ID/);
  assert.throws(() => parseRuneId('01:2'), /RUNE_BAD_ID/);
  assert.throws(() => normalizeEtchParams({ name: 'X', premine: '0' }), /RUNE_BAD_ETCH/);
  assert.throws(() => normalizeEtchParams({ name: 'X',
    terms: { cap: (1n << 64n).toString(), amount: (1n << 64n).toString() } }),
    /RUNE_SUPPLY_OVERFLOW/);
  assert.throws(() => normalizeEtchParams({ name: 'X', divisibility: 39, premine: '1' }),
    /RUNE_BAD_DIVISIBILITY/);
});

// --- packet builders (exact portal shape) ---
function buildPacket(forge, { changeSat = 50000, rate = forge.feeRateSatPerVb } = {}) {
  const outputs = [
    { role: 'opreturn', amountSat: 0, dataHex: expectedRunestoneScriptHex(forge) },
    { role: 'destination', address: OWN, amountSat: forge.postageSat ?? 330 },
    ...(forge.action === 'etch'
      ? [{ role: 'forge-fee', address: FORGE_ETCH_SERVICE_RECIPIENT,
          amountSat: FORGE_ETCH_SERVICE_SAT }] : []),
    ...(changeSat > 0 ? [{ role: 'change', address: OWN, amountSat: changeSat }] : []),
  ];
  const vsize = forgeKeyPathVsize({ inputCount: 1, outputs, sighashType: 0 });
  const feeSat = exactFeeSat(vsize, rate);
  const total = outputs.reduce((n, o) => n + o.amountSat, 0) + feeSat;
  return { vsize, feeSat, packet: {
    version: 2, chainId: 'kat-testnet', forge, sighashType: 0,
    inputs: [{ txid: 'b'.repeat(64), vout: 0, amountSat: total, address: OWN }],
    outputs, feeSat, nonce: 'nonce-runes-' + Math.random().toString(36).slice(2, 12),
    expiresAt: Date.now() + 60000 } };
}
const ETCH = { action: 'etch', phase: 'etch', name: 'KILLAH•AUDIO•TOOLS',
  divisibility: 2, symbol: 'K', premine: '1000000',
  terms: { cap: '21000', amount: '1000', offsetStart: '0', offsetEnd: '100000' },
  destination: OWN, postageSat: 330, feeRateSatPerVb: 2,
  serviceFeeSat: FORGE_ETCH_SERVICE_SAT,
  serviceFeeRecipient: FORGE_ETCH_SERVICE_RECIPIENT };
const MINT = { action: 'mint', phase: 'mint', runeId: '123:4',
  destination: OWN, postageSat: 330, feeRateSatPerVb: 1 };

let signCalls = 0;
function makeVault() {
  const vault = new Vault();
  vault.unlockWithEphemeralSigner({ publicId: OWN, sign: async () => 'legacy',
    prepareForgePsbt: (f) => prepareForgePsbt(f, signerCore),
    signForgePsbt: (f) => { signCalls++; return signForgePsbt(f, signerCore); } });
  return vault;
}
const send = (vault, id, packet) => vault.handlePageMessage(
  { id, method: 'kat_signPsbt', params: { packet } },
  { origin: ORIGIN, frameId: 0, topOrigin: ORIGIN });

await test('etch packet: prepare breakdown, approve, sighash verifies, runestone in tx', async () => {
  signCalls = 0;
  const { packet, vsize, feeSat } = buildPacket(ETCH);
  const vault = makeVault();
  const r = await send(vault, 'req_runes_etch1', packet);
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.equal(signCalls, 0);
  const ui = vault.pendingForUi()[0];
  for (const s of ['Forge a KatRune (etch): KILLAH•AUDIO•TOOLS', 'premine 1000000',
    'cap 21000', 'amount 1000', '0.001 KAT (100000 Katoshi)', FORGE_ETCH_SERVICE_RECIPIENT,
    'Runestone (wallet-derived): ' + packet.outputs[0].dataHex,
    vsize + ' vB', 'network fee ' + feeSat + ' Katoshi']) {
    assert.ok(ui.summary.includes(s), s);
  }
  assert.equal(ui.breakdown.forgePrepare.serviceFeeSat, FORGE_ETCH_SERVICE_SAT);
  const c = await vault.confirmFromExtensionUi('req_runes_etch1', { userApproved: true });
  assert.equal(c.ok, true, JSON.stringify(c));
  assert.equal(c.result.phase, 'etch');
  assert.equal(c.result.name, 'KILLAH•AUDIO•TOOLS');
  assert.equal(c.result.runestoneScriptHex, packet.outputs[0].dataHex);
  assert.equal(c.result.vsize, vsize);
  assert.ok(c.result.txHex.includes(packet.outputs[0].dataHex),
    'runestone script verbatim in signed tx');
  const fields = validatePsbtPacket(packet).fields;
  const script = new Uint8Array([0x51, 0x20, ...decodeKatTaprootAddress(OWN, 'tkat')]);
  const [sighash] = await forgeSighashes(fields, script);
  const sigHex = c.result.txHex.slice(-8 - 128, -8);
  assert.equal(await verifySchnorr(signerCore.outputKeyHex, sighash, sigHex), true);
  // Actual signed tx vsize equals the fee basis.
  const txBytes = bytesOfHex(c.result.txHex).length;
  const witnessBytes = 2 + 1 + 1 + 64; // marker/flag + 1 input sig
  assert.equal(Math.ceil((txBytes + 3 * (txBytes - witnessBytes)) / 4), vsize);
  assert.ok(!/mnemonic|seed|private|abandon/i.test(JSON.stringify(c.result)));
});

await test('mint packet: no service fee, approve, sighash verifies', async () => {
  const { packet, feeSat } = buildPacket(MINT);
  assert.equal(packet.outputs.length, 3);
  const vault = makeVault();
  const r = await send(vault, 'req_runes_mint1', packet);
  assert.equal(r.ok, true, JSON.stringify(r));
  const ui = vault.pendingForUi()[0];
  for (const s of ['Mint KatRune id: 123:4', 'no service fee',
    'Runestone (wallet-derived)']) assert.ok(ui.summary.includes(s), s);
  const c = await vault.confirmFromExtensionUi('req_runes_mint1', { userApproved: true });
  assert.equal(c.ok, true, JSON.stringify(c));
  assert.equal(c.result.phase, 'mint');
  assert.equal(c.result.runeId, '123:4');
  assert.equal(c.result.serviceFeeSat, 0);
  assert.equal(c.result.feeSat, feeSat);
  const fields = validatePsbtPacket(packet).fields;
  const script = new Uint8Array([0x51, 0x20, ...decodeKatTaprootAddress(OWN, 'tkat')]);
  const [sighash] = await forgeSighashes(fields, script);
  assert.equal(await verifySchnorr(signerCore.outputKeyHex, sighash,
    c.result.txHex.slice(-8 - 128, -8)), true);
  // No-change mint with exact inputs also signs (fee exact, no fold).
  const exact = buildPacket(MINT, { changeSat: 0 });
  assert.equal(validatePsbtPacket(exact.packet).ok, true);
});

await test('negatives: fee recipient/amount, tampered runestone, kat1, cap, name', async () => {
  const vault = makeVault();
  const cases = [];
  const etch = buildPacket(ETCH).packet;
  const mint = buildPacket(MINT).packet;
  const clone = (p) => JSON.parse(JSON.stringify(p));
  let p;
  p = clone(etch); p.forge.serviceFeeRecipient = DEST;
  p.outputs[2].address = DEST; cases.push([p, 'PSBT_BAD_FORGE_SERVICE_FEE']);
  p = clone(etch); p.forge.serviceFeeSat = FORGE_ETCH_SERVICE_SAT - 1;
  p.outputs[2].amountSat -= 1; p.outputs[3].amountSat += 1;
  cases.push([p, 'PSBT_BAD_FORGE_SERVICE_FEE']);
  p = clone(etch); p.forge.serviceFeeSat = FORGE_ETCH_SERVICE_SAT + 1;
  p.outputs[2].amountSat += 1; p.outputs[3].amountSat -= 1;
  cases.push([p, 'PSBT_BAD_FORGE_SERVICE_FEE']);
  // Superseded 25 KAT amount must refuse, even self-consistent.
  p = clone(etch); p.forge.serviceFeeSat = 2500000000;
  p.inputs[0].amountSat += 2500000000 - FORGE_ETCH_SERVICE_SAT;
  p.outputs[2].amountSat = 2500000000;
  cases.push([p, 'PSBT_BAD_FORGE_SERVICE_FEE']);
  p = clone(etch); p.outputs[0].dataHex = p.outputs[0].dataHex.slice(0, -2) + 'ff';
  cases.push([p, 'PSBT_RUNESTONE_MISMATCH']);
  p = clone(etch); p.forge.premine = '999999'; // params swapped, script stale
  cases.push([p, 'PSBT_RUNESTONE_MISMATCH']);
  p = clone(etch); p.forge.destination = 'kat1p' + 'q'.repeat(58);
  cases.push([p, 'PSBT_MAINNET_ADDRESS_REJECTED']);
  p = clone(etch); p.outputs[1].address = 'kat1p' + 'q'.repeat(58);
  cases.push([p, 'PSBT_MAINNET_ADDRESS_REJECTED']);
  p = clone(etch); p.forge.terms = { cap: (1n << 64n).toString(),
    amount: (1n << 64n).toString() };
  cases.push([p, 'RUNE_SUPPLY_OVERFLOW']);
  p = clone(etch); p.forge.name = 'killah•audio';
  cases.push([p, 'RUNE_BAD_NAME']);
  p = clone(etch); p.forge.name = 'KILLAH2';
  cases.push([p, 'RUNE_BAD_NAME']);
  p = clone(etch); p.feeSat += 1; p.outputs[3].amountSat -= 1;
  cases.push([p, 'PSBT_FEE_MISMATCH']);
  p = clone(etch); p.outputs[1].amountSat = 10000; p.outputs[3].amountSat -= 9670;
  cases.push([p, 'PSBT_BAD_POSTAGE']);
  p = clone(etch); p.outputs.push({ role: 'payment', address: DEST, amountSat: 330 });
  p.outputs[3].amountSat -= 330; cases.push([p, 'PSBT_BAD_RUNE_OUTPUTS']);
  p = clone(etch); p.forge.phase = 'mint'; cases.push([p, 'PSBT_BAD_FORGE_PHASE']);
  p = clone(etch); delete p.forge.phase; cases.push([p, 'PSBT_BAD_FORGE_PHASE']);
  p = clone(mint); p.forge.serviceFeeSat = 1000;
  cases.push([p, 'PSBT_BAD_FORGE_SERVICE_FEE']);
  p = clone(mint); p.outputs.splice(2, 0,
    { role: 'forge-fee', address: DEST, amountSat: 1000 });
  p.outputs[3].amountSat -= 1000; cases.push([p, 'PSBT_BAD_FORGE_SERVICE_FEE']);
  p = clone(mint); p.forge.runeId = '0:0'; cases.push([p, 'RUNE_BAD_ID']);
  p = clone(mint); p.outputs[0].dataHex = expectedRunestoneScriptHex(
    { ...MINT, runeId: '123:5' });
  cases.push([p, 'PSBT_RUNESTONE_MISMATCH']);
  p = clone(mint); p.inputs[0].inscribed = true;
  cases.push([p, 'PSBT_PROTECTED_INPUT']);
  for (const [packet, error] of cases) {
    packet.nonce = 'nonce-runes-neg-' + Math.random().toString(36).slice(2, 10);
    const r = await send(vault, 'req_runes_neg_' + packet.nonce.slice(-6), packet);
    assert.equal(r.ok, false, error);
    assert.equal(r.error, error, 'got ' + JSON.stringify(r));
  }
  assert.equal(vault.pendingForUi().length, 0, 'no prompt for rejected packets');
  // Destination not self: packet-valid, prepare rejects pre-popup.
  const notSelf = buildPacket({ ...MINT, destination: DEST }).packet;
  notSelf.outputs[1].address = DEST;
  const r2 = await send(vault, 'req_runes_notsel', notSelf);
  assert.equal(r2.error, 'PSBT_DESTINATION_NOT_SELF');
  assert.equal(vault.pendingForUi().length, 0);
});

await test('sign-time re-verify: fields swapped after prepare cannot sign', async () => {
  const { packet } = buildPacket(ETCH);
  const fields = validatePsbtPacket(packet).fields;
  const tampered = { ...fields, outputs: fields.outputs.map(
    (o, i) => i === 2 ? { ...o, address: DEST } : o) };
  await assert.rejects(signForgePsbt(tampered, signerCore),
    /PSBT_BAD_FORGE_SERVICE_FEE/);
  const tampered2 = { ...fields, forge: { ...fields.forge, premine: '1' } };
  await assert.rejects(signForgePsbt(tampered2, signerCore),
    /PSBT_RUNESTONE_MISMATCH/);
});

signerCore.destroy();
console.log(`\nforge-runes ${passed} tests passed`);
