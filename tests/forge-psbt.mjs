// FORGE etch/inscribe PSBT approval: TESTNET ONLY, explicit approve,
// reject signs nothing, sighash restricted, no key/seed exposure.
import assert from 'node:assert';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Vault } from '../extension/src/vault.js';
import { validatePsbtPacket, decodeKatTaprootAddress, expectedRunestoneScriptHex,
  forgeKeyPathVsize, exactFeeSat, FORGE_ETCH_SERVICE_RECIPIENT }
  from '../extension/src/psbt-packet.js';
import { signForgePsbt, prepareForgePsbt, forgeSighashes }
  from '../extension/src/forge-psbt.js';
import { revealTxVsize, sha256Hex } from '../extension/src/forge-inscription.js';
import { createKatTestnetTaprootSigner, katAddressesForMnemonic, verifySchnorr }
  from '../extension/src/kat-core.js';
import { PendingRequestQueue } from '../extension/src/vault-lifecycle.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
let passed = 0;
const test = async (name, fn) => { await fn(); passed++; console.log(`ok ${name}`); };
const PHRASE = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const signerCore = await createKatTestnetTaprootSigner(PHRASE);
const OWN = signerCore.address;
const DEST = (await katAddressesForMnemonic(PHRASE, { account: 1 })).katTest.address;
assert.match(OWN, /^tkat1p[a-z0-9]{58}$/);
assert.ok(decodeKatTaprootAddress(OWN, 'tkat'));
assert.equal(decodeKatTaprootAddress(OWN, 'kat'), null);
const ORIGIN = 'https://8ie8ieengine.xyz';
const INSC_HASH = await sha256Hex(new TextEncoder().encode('test tone'));
let signCalls = 0;
function makeVault() {
  const vault = new Vault();
  vault.unlockWithEphemeralSigner({
    publicId: OWN,
    sign: async () => 'SIMULATED-legacy',
    prepareForgePsbt: async (fields) => prepareForgePsbt(fields, signerCore),
    signForgePsbt: async (fields) => { signCalls++; return signForgePsbt(fields, signerCore); },
  });
  return vault;
}
const ETCH_FORGE = { action: 'etch', phase: 'etch', name: 'KILLAH\u2022AUDIO',
  divisibility: 2, symbol: 'K', premine: '1000',
  terms: { cap: '21000', amount: '100' }, destination: OWN, postageSat: 330,
  feeRateSatPerVb: 1, serviceFeeSat: 100000,
  serviceFeeRecipient: FORGE_ETCH_SERVICE_RECIPIENT };
const etchOutputs = (changeAddress = OWN, changeSat = 89000) => [
  { role: 'opreturn', amountSat: 0, dataHex: expectedRunestoneScriptHex(ETCH_FORGE) },
  { role: 'destination', address: OWN, amountSat: 330 },
  { role: 'forge-fee', address: FORGE_ETCH_SERVICE_RECIPIENT, amountSat: 100000 },
  { role: 'change', address: changeAddress, amountSat: changeSat },
];
const ETCH_FEE = exactFeeSat(forgeKeyPathVsize(
  { inputCount: 1, outputs: etchOutputs(), sighashType: 0 }), 1);
const ETCH_TOTAL = 330 + 100000 + 89000 + ETCH_FEE;
const etchPacket = (nonce, over = {}) => ({
  version: 2, chainId: 'kat-testnet',
  forge: { ...ETCH_FORGE },
  sighashType: 0,
  inputs: [{ txid: 'a'.repeat(64), vout: 1, amountSat: ETCH_TOTAL, address: OWN }],
  outputs: etchOutputs(),
  feeSat: ETCH_FEE, nonce, expiresAt: Date.now() + 60000, ...over,
});
const INSC_PAYLOAD = new TextEncoder().encode('test tone');
const INSC_RESERVE = 330 + revealTxVsize({ payloadBytes: INSC_PAYLOAD.length,
  contentType: 'audio/mpeg', change: false, sighashType: 1 });
const inscribePacket = (nonce, over = {}) => ({
  version: 2, chainId: 'kat-testnet',
  forge: { action: 'inscribe', phase: 'commit', contentType: 'audio/mpeg',
    contentHash: INSC_HASH, name: 'test tone', destination: DEST,
    payloadBase64: Buffer.from(INSC_PAYLOAD).toString('base64'),
    payloadBytes: INSC_PAYLOAD.length, postageSat: 330, feeRateSatPerVb: 1,
    serviceFeeSat: INSC_PAYLOAD.length * 5000,
    serviceFeeRecipient: FORGE_ETCH_SERVICE_RECIPIENT },
  sighashType: 1,
  inputs: [{ txid: 'c'.repeat(64), vout: 0, amountSat: 100000, address: OWN }],
  outputs: [
    { role: 'commit', amountSat: INSC_RESERVE },
    { role: 'forge-fee', address: FORGE_ETCH_SERVICE_RECIPIENT,
      amountSat: INSC_PAYLOAD.length * 5000 },
    { role: 'change', address: OWN,
      amountSat: 100000 - INSC_RESERVE - INSC_PAYLOAD.length * 5000 - 500 },
  ],
  feeSat: 500, nonce, expiresAt: Date.now() + 60000, ...over,
});
const send = (vault, id, packet, origin = ORIGIN) => vault.handlePageMessage(
  { id, method: 'kat_signPsbt', params: { packet } }, { origin, frameId: 0, topOrigin: origin });

await test('etch: pending shows full breakdown, approve returns verifiable signed PSBT/txHex', async () => {
  signCalls = 0;
  const vault = makeVault();
  const r = await send(vault, 'req_forge_etch1', etchPacket('nonce-forge-etch-0001'));
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.equal(r.result.status, 'PENDING_USER_CONFIRMATION');
  assert.equal(signCalls, 0, 'nothing signed before explicit approval');
  assert.ok(!('txHex' in r.result) && !('signedPsbtHex' in r.result));
  const ui = vault.pendingForUi();
  assert.equal(ui.length, 1);
  assert.equal(ui[0].origin, ORIGIN);
  const b = ui[0].breakdown;
  assert.equal(b.forge.action, 'etch');
  assert.equal(b.forge.name, 'KILLAH•AUDIO');
  assert.equal(b.destination, OWN);
  assert.equal(b.changeSat, 89000);
  assert.equal(b.changeAddress, OWN);
  assert.equal(b.feeSat, ETCH_FEE);
  assert.equal(b.inputs[0].txid, 'a'.repeat(64));
  assert.equal(b.outputs[0].role, 'opreturn');
  assert.match(b.sighashLabel, /DEFAULT/);
  for (const s of ['FORGE ETCH', 'TESTNET ONLY', OWN, 'Change: 89000',
    'Fee: ' + ETCH_FEE, 'OP_RETURN', 'Sighash: DEFAULT', 'Input 1:',
    'premine 1000', 'cap 21000', 'amount 100', '0.001 KAT (100000 Katoshi)',
    FORGE_ETCH_SERVICE_RECIPIENT, 'Runestone (wallet-derived)']) {
    assert.ok(ui[0].summary.includes(s), s);
  }
  assert.equal(ui[0].breakdown.forgePrepare.phase, 'etch');
  const c = await vault.confirmFromExtensionUi('req_forge_etch1', { userApproved: true });
  assert.equal(c.ok, true, JSON.stringify(c));
  assert.equal(signCalls, 1);
  assert.ok(c.result.signedPsbtHex.startsWith('70736274ff'), 'PSBT magic');
  assert.ok(Buffer.from(c.result.signedPsbtBase64, 'base64').toString('hex') === c.result.signedPsbtHex);
  assert.match(c.result.txid, /^[0-9a-f]{64}$/);
  assert.equal(c.result.testnetOnly, true);
  // Witness signature verifies against the wallet output key + BIP341 sighash.
  const fields = validatePsbtPacket(etchPacket('nonce-forge-etch-0001')).fields;
  const script = new Uint8Array([0x51, 0x20, ...decodeKatTaprootAddress(OWN, 'tkat')]);
  const [sighash] = await forgeSighashes(fields, script);
  const sigHex = c.result.txHex.slice(-8 - 128, -8);
  assert.equal(await verifySchnorr(signerCore.outputKeyHex, sighash, sigHex), true);
  const tampered = { ...fields, outputs: fields.outputs.map(
    (o) => o.role === 'change' ? { ...o, amountSat: o.amountSat - 1 } : o) };
  const [badSighash] = await forgeSighashes(tampered, script);
  assert.equal(await verifySchnorr(signerCore.outputKeyHex, badSighash, sigHex), false);
  // Double-confirm cannot sign twice; result carries no key material.
  assert.equal((await vault.confirmFromExtensionUi('req_forge_etch1', { userApproved: true })).ok, false);
  assert.ok(!/mnemonic|seed|private|abandon/i.test(JSON.stringify(c.result)));
});

await test('inscribe commit sighash ALL: 65-byte witness, commit/change/fee shown', async () => {
  const vault = makeVault();
  const r = await send(vault, 'req_forge_insc1', inscribePacket('nonce-forge-insc-0001'),
    'https://rtbnxh.github.io');
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.match(r.result.summary, /FORGE INSCRIBE/);
  assert.match(r.result.summary, /audio\/mpeg/);
  assert.match(r.result.summary, /Inscribe COMMIT/);
  assert.match(r.result.summary, /Commit address \(wallet-derived\): tkat1p/);
  assert.match(r.result.summary, /Sighash: ALL/);
  const c = await vault.confirmFromExtensionUi('req_forge_insc1', { userApproved: true });
  assert.equal(c.ok, true);
  assert.equal(c.result.sighashType, 1);
  assert.equal(c.result.phase, 'commit');
  assert.match(c.result.commitAddress, /^tkat1p/);
  assert.equal(c.result.commitAmountSat, INSC_RESERVE);
  assert.ok(c.result.txHex.endsWith('01' + '00000000'), 'sighash byte + locktime');
});

await test('reject path: USER_REJECTED, signer never called, nonce not burned', async () => {
  signCalls = 0;
  const vault = makeVault();
  await send(vault, 'req_forge_rej01', etchPacket('nonce-forge-rej-00001'));
  const c = await vault.confirmFromExtensionUi('req_forge_rej01', { userApproved: false });
  assert.deepEqual(c, { ok: false, error: 'USER_REJECTED' });
  assert.equal(signCalls, 0);
  assert.equal(vault.pendingForUi().length, 0);
  // Same nonce may be re-requested after a reject (nothing was signed).
  assert.equal((await send(vault, 'req_forge_rej02', etchPacket('nonce-forge-rej-00001'))).ok, true);
  const cancelled = vault.cancelFromExtensionUi('req_forge_rej02');
  assert.equal(cancelled.ok, true);
  assert.equal(signCalls, 0);
});

await test('testnet-only + mainnet kat1 rejected everywhere', async () => {
  const vault = makeVault();
  const mainnet = 'kat1p' + 'q'.repeat(58);
  const cases = [
    [etchPacket('nonce-forge-neg-0001', { chainId: 'kat-regtest' }), 'PSBT_FORGE_TESTNET_ONLY'],
    [etchPacket('nonce-forge-neg-0002', { chainId: 'kat-mainnet' }), 'PSBT_CHAIN_NOT_ALLOWED'],
    [etchPacket('nonce-forge-neg-0003', { forge: { ...ETCH_FORGE, destination: mainnet } }),
      'PSBT_MAINNET_ADDRESS_REJECTED'],
    [etchPacket('nonce-forge-neg-0004', { outputs: [
      { role: 'opreturn', amountSat: 0, dataHex: '6a00' },
      { role: 'destination', address: mainnet, amountSat: 330 },
      { role: 'change', address: OWN, amountSat: 89000 }] }), 'PSBT_MAINNET_ADDRESS_REJECTED'],
    [etchPacket('nonce-forge-neg-0005', { outputs: [
      { role: 'opreturn', amountSat: 0, dataHex: '6a00' },
      { role: 'destination', address: DEST, amountSat: 330 },
      { role: 'change', address: mainnet, amountSat: 89000 }] }), 'PSBT_MAINNET_ADDRESS_REJECTED'],
    [etchPacket('nonce-forge-neg-0006', { inputs: [
      { txid: 'a'.repeat(64), vout: 0, amountSat: 100000, address: mainnet }] }),
      'PSBT_MAINNET_ADDRESS_REJECTED'],
    // Bad-checksum tkat1p and fake tkat strings are not addresses.
    [etchPacket('nonce-forge-neg-0007', { outputs: [
      { role: 'opreturn', amountSat: 0, dataHex: '6a00' },
      { role: 'destination', address: DEST.slice(0, -1) + (DEST.endsWith('q') ? 'p' : 'q'), amountSat: 10000 },
      { role: 'change', address: OWN, amountSat: 89000 }] }), 'PSBT_BAD_OUTPUT_ADDRESS'],
    [etchPacket('nonce-forge-neg-0008', { outputs: [
      { role: 'opreturn', amountSat: 0, dataHex: '6a00' },
      { role: 'destination', address: 'tkat1recipient000000', amountSat: 10000 },
      { role: 'change', address: OWN, amountSat: 89000 }] }), 'PSBT_BAD_OUTPUT_ADDRESS'],
  ];
  for (const [packet, error] of cases) {
    const r = await send(vault, 'req_forge_neg_' + packet.nonce.slice(-4), packet);
    assert.equal(r.ok, false, packet.nonce);
    assert.equal(r.error, error, packet.nonce);
  }
  assert.equal(vault.pendingForUi().length, 0, 'no prompt for rejected packets');
});

await test('sighash restrictions: NONE/SINGLE/ANYONECANPAY rejected, per-input mismatch rejected', async () => {
  const vault = makeVault();
  for (const sighashType of [2, 3, 0x80, 0x81, 0x82, 0x83, -1, 1.5]) {
    const r = await send(vault, 'req_forge_sh_' + String(sighashType).replace('-', 'm'),
      etchPacket('nonce-forge-sh-' + String(sighashType).replace('-', 'm').padStart(4, '0'), { sighashType }));
    assert.equal(r.ok, false, String(sighashType));
  }
  const mismatch = etchPacket('nonce-forge-sh-mismatch');
  mismatch.inputs[0].sighashType = 1; // packet sighashType is 0
  assert.equal((await send(vault, 'req_forge_sh_mm', mismatch)).error, 'PSBT_SIGHASH_NOT_ALLOWED');
});

await test('ownership + structure: foreign change/input, no runestone, dust, fee, expiry, destination mismatch', async () => {
  const vault = makeVault();
  const cases = [
    [etchPacket('nonce-forge-own-0001', { outputs: etchOutputs(DEST) }), 'PSBT_CHANGE_NOT_OWNED'],
    [etchPacket('nonce-forge-own-0002', { inputs: [
      { txid: 'a'.repeat(64), vout: 0, amountSat: ETCH_TOTAL, address: DEST }] }), 'PSBT_INPUT_NOT_OWNED'],
    [etchPacket('nonce-forge-own-0003', { outputs: [
      { role: 'destination', address: OWN, amountSat: 330 },
      { role: 'change', address: OWN, amountSat: 89000 }] }), 'PSBT_ETCH_NO_RUNESTONE'],
    [etchPacket('nonce-forge-own-0004', { outputs: [
      { role: 'opreturn', amountSat: 0, dataHex: '6a00' },
      { role: 'destination', address: DEST, amountSat: 100 },
      { role: 'change', address: OWN, amountSat: 98900 }] }), 'PSBT_DUST_OUTPUT'],
    [etchPacket('nonce-forge-own-0005', { feeSat: ETCH_FEE - 1 }), 'PSBT_VALUE_MISMATCH'],
    [etchPacket('nonce-forge-own-0006', { expiresAt: Date.now() + 3600000 }), 'PSBT_EXPIRY_TOO_FAR'],
    [etchPacket('nonce-forge-own-0007', { forge: { ...ETCH_FORGE, destination: DEST } }),
      'PSBT_DESTINATION_MISMATCH'],
    [etchPacket('nonce-forge-own-0008', { forge: { action: 'bogus', name: 'X' } }), 'PSBT_BAD_FORGE_ACTION'],
    [{ ...etchPacket('nonce-forge-own-0009'), seedPhrase: 'x' }, 'IPC_KEY_MATERIAL_FORBIDDEN'],
  ];
  for (const [packet, error] of cases) {
    const r = await send(vault, 'req_forge_own_' + packet.nonce.slice(-4), packet);
    assert.equal(r.error, error, packet.nonce + ' got ' + JSON.stringify(r));
  }
});

await test('exact origin only; page cannot confirm; key material rejected', async () => {
  const vault = makeVault();
  for (const origin of ['https://8ie8ieengine.xyz.evil.com', 'https://www.8ie8ieengine.xyz',
    'http://8ie8ieengine.xyz', 'https://rtbnxh.github.io.evil.com', 'https://evil.com']) {
    const r = await send(vault, 'req_forge_org01', etchPacket('nonce-forge-org-00001'), origin);
    assert.equal(r.error, 'ORIGIN_NOT_ALLOWED', origin);
  }
  const selfConfirm = await vault.handlePageMessage(
    { id: 'req_forge_org02', method: 'kat_signPsbt',
      params: { packet: etchPacket('nonce-forge-org-00002'), userApproved: true } },
    { origin: ORIGIN, frameId: 0 });
  assert.equal(selfConfirm.error, 'PAGE_CANNOT_CONFIRM');
  const keyMat = await vault.handlePageMessage(
    { id: 'req_forge_org03', method: 'kat_signPsbt',
      params: { packet: etchPacket('nonce-forge-org-00003'), privateKey: 'x' } },
    { origin: ORIGIN, frameId: 0 });
  assert.equal(keyMat.error, 'IPC_KEY_MATERIAL_FORBIDDEN');
  assert.equal(vault.pendingForUi().length, 0);
});

await test('no FORGE signer / regtest signer fails closed before prompt', async () => {
  const noForge = new Vault();
  noForge.unlockWithEphemeralSigner({ publicId: OWN, sign: async () => 'x' });
  assert.equal((await send(noForge, 'req_forge_nf001', etchPacket('nonce-forge-nf-000001'))).error,
    'FORGE_SIGNER_UNAVAILABLE');
  const regtest = new Vault();
  regtest.unlockWithEphemeralSigner({ publicId: 'bcrt1p' + 'q'.repeat(58),
    sign: async () => 'x', signForgePsbt: async () => ({}) });
  assert.equal((await send(regtest, 'req_forge_nf002', etchPacket('nonce-forge-nf-000002'))).error,
    'PSBT_FORGE_TESTNET_ONLY');
});

await test('decision delivery: trackDecision poll is origin-bound and single-use', () => {
  const q = new PendingRequestQueue();
  assert.equal(q.trackDecision('req_decision_1', ORIGIN).ok, true);
  assert.deepEqual(q.poll('req_decision_1', ORIGIN), { state: 'PENDING' });
  assert.equal(q.poll('req_decision_1', 'https://rtbnxh.github.io').state, 'UNAUTHORIZED');
  q.decide('req_decision_1', { ok: false, error: 'USER_REJECTED' });
  assert.deepEqual(q.poll('req_decision_1', ORIGIN), { ok: false, error: 'USER_REJECTED' });
  assert.equal(q.poll('req_decision_1', ORIGIN).state, 'UNAUTHORIZED', 'single-use');
});

await test('legacy v1: mainnet output rejected, regtest packet still works', async () => {
  const vault = makeVault();
  const legacy = (address) => ({ version: 1, chainId: 'kat-regtest',
    inputs: [{ txid: 'd'.repeat(64), vout: 0, amountSat: 10000 }],
    outputs: [{ address, amountSat: 9500 }], feeSat: 500,
    nonce: 'nonce-legacy-forge-01', expiresAt: Date.now() + 60000 });
  assert.equal(validatePsbtPacket(legacy('kat1testrecipient')).error, 'PSBT_MAINNET_ADDRESS_REJECTED');
  assert.equal(validatePsbtPacket(legacy('bcrt1testrecipient')).ok, true);
  assert.equal(validatePsbtPacket({ ...legacy(OWN), chainId: 'kat-testnet' }).ok, true);
  const r = await send(vault, 'req_legacy_0001', legacy('bcrt1testrecipient'));
  assert.equal(r.ok, true);
});

await test('wiring: popup breakdown, background signer gate, bridge poll, exact origins', () => {
  const read = (f) => readFileSync(join(root, f), 'utf8');
  const popup = read('extension/popup.js');
  for (const s of ['FORGE action', 'Destination', 'Change', 'OP_RETURN', 'Sighash',
    'TESTNET ONLY', 'decideSign(true)', 'decideSign(false)', 'Rejected — nothing was signed']) {
    assert.ok(popup.includes(s), 'popup ' + s);
  }
  assert.ok(read('extension/popup.html').includes('sign-title'));
  const bg = read('extension/background.js');
  assert.ok(bg.includes('createKatTestnetTaprootSigner'));
  assert.ok(bg.includes("info.network === 'katTest'"), 'forge signer testnet-account only');
  assert.ok(bg.includes('pendingQueue.trackDecision'));
  const bridge = read('extension/content-bridge.js');
  assert.ok(bridge.includes('PENDING_USER_CONFIRMATION') && bridge.includes('KAT_QUEUED_POLL'));
  const manifest = JSON.parse(read('extension/manifest.json'));
  assert.deepEqual(manifest.content_scripts[0].matches,
    ['https://rtbnxh.github.io/*', 'https://8ie8ieengine.xyz/*']);
  // No key/seed export surface in the signing modules.
  for (const f of ['extension/src/forge-psbt.js', 'extension/src/psbt-packet.js']) {
    assert.ok(!/mnemonic|seedPhrase|privateKey/.test(read(f)), f);
  }
});

signerCore.destroy();
console.log(`\nforge-psbt ${passed} tests passed`);
