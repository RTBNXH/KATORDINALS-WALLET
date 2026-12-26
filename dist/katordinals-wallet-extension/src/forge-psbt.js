// FORGE testnet PSBT construction + Taproot signing.
// Input is the VALIDATED packet fields (psbt-packet.js v2 FORGE) plus
// a signer closure from kat-core createKatTestnetTaprootSigner: the
// private key never enters this module, only signSchnorr(sighash)
// (key-path: etch + inscription commit) and signSchnorrInternal
// (script-path: inscription reveal, forge-inscription.js).
// Commit/etch inputs are spent from the signer's own tkat1p address;
// the reveal input is the wallet-derived commit UTXO. Amounts are
// exactly the amounts shown in the approval UI. The wallet does not
// broadcast: it returns signed PSBT + final txHex to the requesting
// origin only after explicit popup approval.
import { decodeKatTaprootAddress, expectedRunestoneScriptHex,
  forgeKeyPathVsize, exactFeeSat, FORGE_ETCH_SERVICE_SAT,
  FORGE_ETCH_SERVICE_RECIPIENT, FORGE_POSTAGE_SAT, FORGE_RUNE_POINTER }
  from './psbt-packet.js';
import { normalizeEtchParams, parseRuneId } from './forge-runes.js';
import { prepareInscription, signRevealTx } from './forge-inscription.js';

const hexOf = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const bytesOfHex = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
const u32le = (n) => new Uint8Array([n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >>> 24) & 0xff]);
const u64le = (n) => { const b = new Uint8Array(8); let v = BigInt(n);
  for (let i = 0; i < 8; i++) { b[i] = Number(v & 0xffn); v >>= 8n; } return b; };
const varint = (n) => n < 0xfd ? new Uint8Array([n])
  : n <= 0xffff ? concat(new Uint8Array([0xfd]), u32le(n).slice(0, 2))
  : concat(new Uint8Array([0xfe]), u32le(n));
const varBytes = (b) => concat(varint(b.length), b);
async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}
async function taggedHash(tag, data) {
  const th = await sha256(new TextEncoder().encode(tag));
  return sha256(concat(th, th, data));
}
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
export function base64Of(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i], b = bytes[i + 1] ?? 0, c = bytes[i + 2] ?? 0;
    out += B64[a >> 2] + B64[((a & 3) << 4) | (b >> 4)]
      + (i + 1 < bytes.length ? B64[((b & 15) << 2) | (c >> 6)] : '=')
      + (i + 2 < bytes.length ? B64[c & 63] : '=');
  }
  return out;
}

function outputScript(output) {
  if (output.role === 'opreturn') {
    // dataHex is the full runestone scriptPubKey (OP_RETURN OP_13
    // push(payload)), wallet-derived and verified before signing —
    // used verbatim, never re-wrapped.
    return bytesOfHex(output.dataHex);
  }
  const program = decodeKatTaprootAddress(output.address, 'tkat');
  if (!program) throw new Error('PSBT_BAD_OUTPUT_ADDRESS');
  return concat(new Uint8Array([0x51, 0x20]), program);
}

// BIP341 key-path sighash (no annex, no script path). Sighash types
// were already restricted to DEFAULT/ALL by the packet barrier, so
// no ANYONECANPAY/SINGLE/NONE branches exist here by construction.
export async function forgeSighashes(fields, signerScript, outputScripts = null) {
  const prevouts = concat(...fields.inputs.map((i) =>
    concat(bytesOfHex(i.txid).reverse(), u32le(i.vout))));
  const amounts = concat(...fields.inputs.map((i) => u64le(i.amountSat)));
  const scriptPubKeys = concat(...fields.inputs.map(() => varBytes(signerScript)));
  const sequences = concat(...fields.inputs.map(() => u32le(0xfffffffd)));
  const outputs = concat(...fields.outputs.map((o, n) =>
    concat(u64le(o.amountSat), varBytes(outputScripts?.[n] ?? outputScript(o)))));
  const [shaPrevouts, shaAmounts, shaScripts, shaSeq, shaOutputs] = await Promise.all(
    [prevouts, amounts, scriptPubKeys, sequences, outputs].map(sha256));
  const sighashes = [];
  for (let index = 0; index < fields.inputs.length; index++) {
    const msg = concat(
      new Uint8Array([0x00, fields.sighashType]), // epoch, hash_type
      u32le(2), u32le(0), // tx version, locktime
      shaPrevouts, shaAmounts, shaScripts, shaSeq, shaOutputs,
      new Uint8Array([0x00]), // spend_type: key path, no annex
      u32le(index));
    sighashes.push(await taggedHash('TapSighash', msg));
  }
  return sighashes;
}

// Pre-approval verification for inscribe packets: exact payload hash,
// wallet-derived commit address, reserve/reveal-fee economics. The
// vault runs this BEFORE showing the popup, so approval is never
// asked for a packet that would fail at signing. Returns only
// public derivation info (no payload/script bytes) for the UI.
// Pre-approval verification for etch/mint: independently re-derive
// the runestone from forge params and check the exact output
// layout, postage-to-self, pinned 0.001 KAT etch service fee (mint:
// none), value conservation and exact vsize x rate network fee.
// Runs before the popup and again at signing; any mismatch throws
// a named error and nothing is signed. Wallet never broadcasts.
export function prepareRuneForge(fields, signer) {
  const forge = fields.forge;
  if (!signer || !decodeKatTaprootAddress(signer.address ?? '', 'tkat')) {
    throw new Error('FORGE_SIGNER_UNAVAILABLE');
  }
  if (forge.phase !== forge.action) throw new Error('PSBT_BAD_FORGE_PHASE');
  if (typeof forge.destination === 'string' && forge.destination.startsWith('kat1')) {
    throw new Error('PSBT_MAINNET_ADDRESS_REJECTED');
  }
  if (forge.destination !== signer.address) {
    throw new Error('PSBT_DESTINATION_NOT_SELF');
  }
  for (const i of fields.inputs) {
    if (i.address !== signer.address) throw new Error('PSBT_INPUT_NOT_OWNED');
    if (i.inscribed || i.locked) throw new Error('PSBT_PROTECTED_INPUT');
  }
  if (fields.changeAddress !== null && fields.changeAddress !== signer.address) {
    throw new Error('PSBT_CHANGE_NOT_OWNED');
  }
  const roles = fields.outputs.map((o) => o.role).join(',');
  const want = forge.action === 'etch'
    ? ['opreturn,destination,forge-fee', 'opreturn,destination,forge-fee,change']
    : ['opreturn,destination', 'opreturn,destination,change'];
  if (!want.includes(roles)) throw new Error('PSBT_BAD_RUNE_OUTPUTS');
  const [runestone, postage] = fields.outputs;
  const expected = expectedRunestoneScriptHex(forge); // throws RUNE_*
  if (runestone.amountSat !== 0 || runestone.dataHex !== expected) {
    throw new Error('PSBT_RUNESTONE_MISMATCH');
  }
  const postageSat = forge.postageSat ?? FORGE_POSTAGE_SAT;
  if (postage.address !== signer.address || postage.amountSat !== postageSat) {
    throw new Error('PSBT_BAD_POSTAGE');
  }
  if (forge.action === 'etch') {
    const feeOut = fields.outputs[2];
    if (forge.serviceFeeSat !== FORGE_ETCH_SERVICE_SAT
      || forge.serviceFeeRecipient !== FORGE_ETCH_SERVICE_RECIPIENT
      || feeOut.address !== FORGE_ETCH_SERVICE_RECIPIENT
      || feeOut.amountSat !== FORGE_ETCH_SERVICE_SAT) {
      throw new Error('PSBT_BAD_FORGE_SERVICE_FEE');
    }
  } else if ((forge.serviceFeeSat ?? 0) !== 0 || forge.serviceFeeRecipient) {
    throw new Error('PSBT_BAD_FORGE_SERVICE_FEE');
  }
  const inSum = fields.inputs.reduce((n, i) => n + i.amountSat, 0);
  const outSum = fields.outputs.reduce((n, o) => n + o.amountSat, 0);
  if (inSum !== outSum + fields.feeSat) throw new Error('PSBT_VALUE_MISMATCH');
  const vsize = forgeKeyPathVsize({ inputCount: fields.inputs.length,
    outputs: fields.outputs, sighashType: fields.sighashType });
  if (fields.feeSat !== exactFeeSat(vsize, forge.feeRateSatPerVb)) {
    throw new Error('PSBT_FEE_MISMATCH');
  }
  const etch = forge.action === 'etch' ? normalizeEtchParams(forge) : null;
  return Object.freeze({
    phase: forge.phase, action: forge.action,
    name: etch ? etch.spacedName : null,
    runeId: forge.action === 'mint' ? parseRuneId(forge.runeId).text : null,
    divisibility: etch ? (etch.divisibility ?? 0) : null,
    symbol: forge.symbol ?? null,
    premine: etch ? String(etch.premine ?? 0n) : null,
    terms: forge.terms ?? null, turbo: forge.turbo === true,
    runestoneScriptHex: expected, pointer: FORGE_RUNE_POINTER,
    postageSat, destination: forge.destination,
    serviceFeeSat: forge.action === 'etch' ? FORGE_ETCH_SERVICE_SAT : 0,
    serviceFeeRecipient: forge.action === 'etch'
      ? FORGE_ETCH_SERVICE_RECIPIENT : null,
    feeRateSatPerVb: forge.feeRateSatPerVb, vsize, feeSat: fields.feeSat,
  });
}

export async function prepareForgePsbt(fields, signer) {
  if (!fields?.forge || fields.chainId !== 'kat-testnet') {
    throw new Error('PSBT_FORGE_TESTNET_ONLY');
  }
  if (fields.forge.action === 'etch' || fields.forge.action === 'mint') {
    return prepareRuneForge(fields, signer);
  }
  const info = await prepareInscription(fields, signer);
  return Object.freeze({
    phase: info.phase, commitAddress: info.commitAddress,
    payloadBytes: info.payloadBytes, postageSat: info.postageSat,
    feeRateSatPerVb: info.feeRateSatPerVb, revealVsize: info.revealVsize,
    revealFeeSat: info.revealFeeSat, reserveSat: info.reserveSat,
    destination: fields.forge.destination,
  });
}

export async function signForgePsbt(fields, signer) {
  if (!fields || !fields.forge || fields.chainId !== 'kat-testnet') {
    throw new Error('PSBT_FORGE_TESTNET_ONLY');
  }
  if (!signer || typeof signer.signSchnorr !== 'function'
    || !decodeKatTaprootAddress(signer.address ?? '', 'tkat')) {
    throw new Error('FORGE_SIGNER_UNAVAILABLE');
  }
  const isInscribe = fields.forge.action === 'inscribe';
  // Re-verify payload/commit/economics (inscribe) or runestone/
  // layout/fees (etch/mint) at signing — never trust that prepare
  // ran, or that fields were not swapped after approval.
  const info = isInscribe ? await prepareInscription(fields, signer) : null;
  const runeInfo = isInscribe ? null : prepareRuneForge(fields, signer);
  if (isInscribe && info.phase === 'reveal') {
    const reveal = await signRevealTx({ fields, info, signer });
    const kv = (key, value) => concat(varBytes(key), varBytes(value));
    const sig = fields.sighashType === 0 ? bytesOfHex(reveal.sigHex)
      : concat(bytesOfHex(reveal.sigHex), new Uint8Array([fields.sighashType]));
    // PSBT v0 + BIP371: witness UTXO (commit), tap internal key,
    // tap leaf script (control block -> script||leaf version),
    // tap script sig (xonly||leaf hash -> sig).
    const psbt = concat(
      bytesOfHex('70736274ff'),
      kv(new Uint8Array([0x00]), reveal.unsignedTx), new Uint8Array([0x00]),
      kv(new Uint8Array([0x01]), concat(u64le(fields.inputs[0].amountSat),
        varBytes(info.commit.commitScriptPubKey))),
      ...(fields.sighashType !== 0
        ? [kv(new Uint8Array([0x03]), u32le(fields.sighashType))] : []),
      kv(new Uint8Array([0x17]), bytesOfHex(signer.internalKeyHex)),
      kv(concat(new Uint8Array([0x15]), info.commit.controlBlock),
        concat(info.commit.script, new Uint8Array([0xc0]))),
      kv(concat(new Uint8Array([0x14]), bytesOfHex(signer.internalKeyHex),
        bytesOfHex(info.commit.leafHashHex)), sig),
      new Uint8Array([0x00]),
      ...fields.outputs.map(() => new Uint8Array([0x00])));
    return Object.freeze({
      signedPsbtHex: hexOf(psbt), signedPsbtBase64: base64Of(psbt),
      txHex: reveal.txHex, txid: reveal.txid,
      chainId: 'kat-testnet', sighashType: fields.sighashType,
      testnetOnly: true, phase: 'reveal',
      commitAddress: info.commitAddress,
      inscriptionId: reveal.inscriptionId,
      payloadBytes: info.payloadBytes, postageSat: info.postageSat,
      revealVsize: reveal.vsize, witnessBytes: reveal.witnessBytes,
      destination: fields.forge.destination,
    });
  }
  for (const i of fields.inputs) {
    if (i.address !== null && i.address !== signer.address) throw new Error('PSBT_INPUT_NOT_OWNED');
  }
  if (fields.changeAddress !== null && fields.changeAddress !== signer.address) {
    throw new Error('PSBT_CHANGE_NOT_OWNED');
  }
  const signerScript = concat(new Uint8Array([0x51, 0x20]),
    decodeKatTaprootAddress(signer.address, 'tkat'));
  // Commit output script is the wallet-derived P2TR script-path
  // scriptPubKey; every other output decodes its tkat1p address.
  const outputScripts = fields.outputs.map((o) => o.role === 'commit'
    ? info.commit.commitScriptPubKey : outputScript(o));
  const unsignedTx = concat(
    u32le(2), varint(fields.inputs.length),
    ...fields.inputs.map((i) => concat(bytesOfHex(i.txid).reverse(),
      u32le(i.vout), new Uint8Array([0x00]), u32le(0xfffffffd))),
    varint(fields.outputs.length),
    ...fields.outputs.map((o, n) => concat(u64le(o.amountSat), varBytes(outputScripts[n]))),
    u32le(0));
  const sighashes = await forgeSighashes(fields, signerScript, outputScripts);
  const sigs = [];
  for (const sighash of sighashes) {
    const sigHex = await signer.signSchnorr(sighash);
    if (!/^[0-9a-f]{128}$/.test(sigHex ?? '')) throw new Error('SIGNER_BAD_OUTPUT');
    sigs.push(bytesOfHex(sigHex));
  }
  const witnessSig = (sig) => fields.sighashType === 0 ? sig
    : concat(sig, new Uint8Array([fields.sighashType]));
  // Final transaction (segwit serialization, one key-path witness each).
  const tx = concat(
    u32le(2), new Uint8Array([0x00, 0x01]), varint(fields.inputs.length),
    ...fields.inputs.map((i) => concat(bytesOfHex(i.txid).reverse(),
      u32le(i.vout), new Uint8Array([0x00]), u32le(0xfffffffd))),
    varint(fields.outputs.length),
    ...fields.outputs.map((o, n) => concat(u64le(o.amountSat), varBytes(outputScripts[n]))),
    ...sigs.map((sig) => concat(new Uint8Array([0x01]), varBytes(witnessSig(sig)))),
    u32le(0));
  // PSBT v0: global unsigned tx; per input witness UTXO, sighash type
  // (when non-default), tap internal key, tap key sig; empty outputs.
  const kv = (key, value) => concat(varBytes(key), varBytes(value));
  const psbt = concat(
    bytesOfHex('70736274ff'),
    kv(new Uint8Array([0x00]), unsignedTx), new Uint8Array([0x00]),
    ...fields.inputs.map((i, n) => concat(
      kv(new Uint8Array([0x01]), concat(u64le(i.amountSat), varBytes(signerScript))),
      ...(fields.sighashType !== 0
        ? [kv(new Uint8Array([0x03]), u32le(fields.sighashType))] : []),
      ...(/^[0-9a-f]{64}$/.test(signer.internalKeyHex ?? '')
        ? [kv(new Uint8Array([0x17]), bytesOfHex(signer.internalKeyHex))] : []),
      kv(new Uint8Array([0x13]), witnessSig(sigs[n])),
      new Uint8Array([0x00]))),
    ...fields.outputs.map(() => new Uint8Array([0x00])));
  const txid = hexOf((await sha256(await sha256(unsignedTx))).reverse());
  return Object.freeze({
    signedPsbtHex: hexOf(psbt),
    signedPsbtBase64: base64Of(psbt),
    txHex: hexOf(tx),
    txid,
    chainId: 'kat-testnet',
    sighashType: fields.sighashType,
    testnetOnly: true,
    ...(runeInfo ? { phase: runeInfo.phase, action: runeInfo.action,
      name: runeInfo.name, runeId: runeInfo.runeId,
      runestoneScriptHex: runeInfo.runestoneScriptHex,
      pointer: runeInfo.pointer, postageSat: runeInfo.postageSat,
      destination: runeInfo.destination,
      serviceFeeSat: runeInfo.serviceFeeSat,
      serviceFeeRecipient: runeInfo.serviceFeeRecipient,
      vsize: runeInfo.vsize, feeSat: runeInfo.feeSat,
      feeRateSatPerVb: runeInfo.feeRateSatPerVb } : {}),
    ...(info ? { phase: 'commit', commitAddress: info.commitAddress,
      commitTxid: txid,
      commitVout: fields.outputs.findIndex((o) => o.role === 'commit'),
      commitAmountSat: info.reserveSat,
      payloadBytes: info.payloadBytes, postageSat: info.postageSat,
      revealVsize: info.revealVsize, revealFeeSat: info.revealFeeSat,
      destination: fields.forge.destination } : {}),
  });
}

// --- Plain KAT transfer (Send), packet v3, TESTNET ONLY ---
// Same key-path Taproot signing as FORGE commit/etch. Inputs must
// be the signer's own tkat1p UTXOs, protected inputs are refused,
// change must return to the signer, fee is exact vsize x rate.
export function prepareTransferPsbt(fields, signer) {
  if (!fields?.transfer || fields.chainId !== 'kat-testnet') {
    throw new Error('PSBT_TRANSFER_TESTNET_ONLY');
  }
  if (!signer || !decodeKatTaprootAddress(signer.address ?? '', 'tkat')) {
    throw new Error('FORGE_SIGNER_UNAVAILABLE');
  }
  const t = fields.transfer;
  if (!decodeKatTaprootAddress(t.destination ?? '', 'tkat')) {
    throw new Error(typeof t.destination === 'string'
      && t.destination.startsWith('kat1')
      ? 'PSBT_MAINNET_ADDRESS_REJECTED' : 'PSBT_BAD_DESTINATION');
  }
  for (const i of fields.inputs) {
    if (i.address !== signer.address) throw new Error('PSBT_INPUT_NOT_OWNED');
    if (i.inscribed || i.locked) throw new Error('PSBT_PROTECTED_INPUT');
  }
  if (fields.changeAddress !== null && fields.changeAddress !== signer.address) {
    throw new Error('PSBT_CHANGE_NOT_OWNED');
  }
  const roles = fields.outputs.map((o) => o.role).join(',');
  if (!['payment', 'payment,change'].includes(roles)) {
    throw new Error('PSBT_BAD_TRANSFER_OUTPUTS');
  }
  const pay = fields.outputs[0];
  if (pay.address !== t.destination || pay.amountSat !== t.amountSat) {
    throw new Error('PSBT_DESTINATION_MISMATCH');
  }
  const inSum = fields.inputs.reduce((n, i) => n + i.amountSat, 0);
  const outSum = fields.outputs.reduce((n, o) => n + o.amountSat, 0);
  if (inSum !== outSum + fields.feeSat) throw new Error('PSBT_VALUE_MISMATCH');
  const vsize = forgeKeyPathVsize({ inputCount: fields.inputs.length,
    outputs: fields.outputs, sighashType: fields.sighashType });
  if (fields.feeSat !== exactFeeSat(vsize, t.feeRateSatPerVb)) {
    throw new Error('PSBT_FEE_MISMATCH');
  }
  return Object.freeze({
    phase: 'transfer', action: 'transfer',
    destination: t.destination, amountSat: t.amountSat,
    feeRateSatPerVb: t.feeRateSatPerVb, vsize, feeSat: fields.feeSat,
    changeSat: fields.changeSat ?? 0,
  });
}

export async function signTransferPsbt(fields, signer) {
  const info = prepareTransferPsbt(fields, signer);
  return signKeyPathTx(fields, signer, {
    phase: 'transfer', action: 'transfer',
    destination: info.destination, amountSat: info.amountSat,
    vsize: info.vsize, feeSat: info.feeSat,
    feeRateSatPerVb: info.feeRateSatPerVb });
}

// Shared key-path Taproot signing for transfer (v3) and rune
// transfer (v5): every input is the signer's own tkat1p UTXO
// (checked by the prepare step), outputs may include OP_RETURN.
async function signKeyPathTx(fields, signer, extra) {
  const info = extra;
  if (typeof signer.signSchnorr !== 'function') {
    throw new Error('FORGE_SIGNER_UNAVAILABLE');
  }
  const signerScript = concat(new Uint8Array([0x51, 0x20]),
    decodeKatTaprootAddress(signer.address, 'tkat'));
  const outputScripts = fields.outputs.map((o) => outputScript(o));
  const unsignedTx = concat(
    u32le(2), varint(fields.inputs.length),
    ...fields.inputs.map((i) => concat(bytesOfHex(i.txid).reverse(),
      u32le(i.vout), new Uint8Array([0x00]), u32le(0xfffffffd))),
    varint(fields.outputs.length),
    ...fields.outputs.map((o, n) => concat(u64le(o.amountSat),
      varBytes(outputScripts[n]))),
    u32le(0));
  const sighashes = await forgeSighashes(fields, signerScript, outputScripts);
  const sigs = [];
  for (const sighash of sighashes) {
    const sigHex = await signer.signSchnorr(sighash);
    if (!/^[0-9a-f]{128}$/.test(sigHex ?? '')) throw new Error('SIGNER_BAD_OUTPUT');
    sigs.push(bytesOfHex(sigHex));
  }
  const witnessSig = (sig) => fields.sighashType === 0 ? sig
    : concat(sig, new Uint8Array([fields.sighashType]));
  const tx = concat(
    u32le(2), new Uint8Array([0x00, 0x01]), varint(fields.inputs.length),
    ...fields.inputs.map((i) => concat(bytesOfHex(i.txid).reverse(),
      u32le(i.vout), new Uint8Array([0x00]), u32le(0xfffffffd))),
    varint(fields.outputs.length),
    ...fields.outputs.map((o, n) => concat(u64le(o.amountSat),
      varBytes(outputScripts[n]))),
    ...sigs.map((sig) => concat(new Uint8Array([0x01]),
      varBytes(witnessSig(sig)))),
    u32le(0));
  const kv = (key, value) => concat(varBytes(key), varBytes(value));
  const psbt = concat(
    bytesOfHex('70736274ff'),
    kv(new Uint8Array([0x00]), unsignedTx), new Uint8Array([0x00]),
    ...fields.inputs.map((i, n) => concat(
      kv(new Uint8Array([0x01]),
        concat(u64le(i.amountSat), varBytes(signerScript))),
      ...(fields.sighashType !== 0
        ? [kv(new Uint8Array([0x03]), u32le(fields.sighashType))] : []),
      ...(/^[0-9a-f]{64}$/.test(signer.internalKeyHex ?? '')
        ? [kv(new Uint8Array([0x17]), bytesOfHex(signer.internalKeyHex))] : []),
      kv(new Uint8Array([0x13]), witnessSig(sigs[n])),
      new Uint8Array([0x00]))),
    ...fields.outputs.map(() => new Uint8Array([0x00])));
  const txid = hexOf((await sha256(await sha256(unsignedTx))).reverse());
  return Object.freeze({
    signedPsbtHex: hexOf(psbt), signedPsbtBase64: base64Of(psbt),
    txHex: hexOf(tx), txid, chainId: 'kat-testnet',
    sighashType: fields.sighashType, testnetOnly: true,
    ...info,
  });
}

// --- Rune transfer (Send runes), packet v5, TESTNET ONLY ---
// Inputs: rune-bearing (locked) + cardinal, all the signer's own.
// Inscribed inputs refused. Destination postage, rune-change and
// KAT change must match the validated layout; rune-change/change
// return to the signer. Runestone was re-derived by the barrier.
export function prepareRuneTransferPsbt(fields, signer) {
  if (!fields?.runeTransfer || fields.chainId !== 'kat-testnet') {
    throw new Error('PSBT_RUNE_TRANSFER_TESTNET_ONLY');
  }
  if (!signer || !decodeKatTaprootAddress(signer.address ?? '', 'tkat')) {
    throw new Error('FORGE_SIGNER_UNAVAILABLE');
  }
  const rt = fields.runeTransfer;
  if (!decodeKatTaprootAddress(rt.destination ?? '', 'tkat')) {
    throw new Error(typeof rt.destination === 'string'
      && rt.destination.startsWith('kat1')
      ? 'PSBT_MAINNET_ADDRESS_REJECTED' : 'PSBT_BAD_DESTINATION');
  }
  for (const i of fields.inputs) {
    if (i.address !== signer.address) throw new Error('PSBT_INPUT_NOT_OWNED');
    if (i.inscribed) throw new Error('PSBT_PROTECTED_INPUT');
  }
  if (!fields.inputs.some((i) => i.locked)) {
    throw new Error('PSBT_NO_RUNE_INPUT');
  }
  const roles = fields.outputs.map((o) => o.role).join(',');
  if (!['opreturn,destination', 'opreturn,destination,change',
        'opreturn,destination,rune-change',
        'opreturn,destination,rune-change,change'].includes(roles)) {
    throw new Error('PSBT_BAD_RUNE_TRANSFER_OUTPUTS');
  }
  const dest = fields.outputs[1];
  if (dest.address !== rt.destination
      || dest.amountSat !== FORGE_POSTAGE_SAT) {
    throw new Error('PSBT_DESTINATION_MISMATCH');
  }
  for (const o of fields.outputs) {
    if ((o.role === 'rune-change' || o.role === 'change')
        && o.address !== signer.address) {
      throw new Error('PSBT_CHANGE_NOT_OWNED');
    }
  }
  const inSum = fields.inputs.reduce((n, i) => n + i.amountSat, 0);
  const outSum = fields.outputs.reduce((n, o) => n + o.amountSat, 0);
  if (inSum !== outSum + fields.feeSat) throw new Error('PSBT_VALUE_MISMATCH');
  const vsize = forgeKeyPathVsize({ inputCount: fields.inputs.length,
    outputs: fields.outputs, sighashType: fields.sighashType });
  if (fields.feeSat !== exactFeeSat(vsize, rt.feeRateSatPerVb)) {
    throw new Error('PSBT_FEE_MISMATCH');
  }
  return Object.freeze({
    phase: 'rune-transfer', action: 'rune-transfer',
    runeId: rt.runeId, amount: rt.amount, name: rt.name ?? null,
    destination: rt.destination,
    feeRateSatPerVb: rt.feeRateSatPerVb, vsize, feeSat: fields.feeSat,
    changeSat: fields.changeSat ?? 0,
    runeChangeSat: rt.runeChangeSat ?? 0,
  });
}

export async function signRuneTransferPsbt(fields, signer) {
  const info = prepareRuneTransferPsbt(fields, signer);
  return signKeyPathTx(fields, signer, { ...info });
}
