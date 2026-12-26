// MARKET signing (packet v4): list / buy / cancel, TESTNET ONLY.
// Input is the VALIDATED packet fields (psbt-packet.js v4) plus a
// signer closure from kat-core createKatTestnetTaprootSigner: the
// private key never enters this module, only signSchnorr(hash32).
//
// Sale layout (dummy-UTXO structure): inputs [0]=buyer dummy,
// [1]=seller asset UTXO, [2..]=buyer payment; outputs [0]=asset
// to buyer (dummy+postage, inscription sat lands here FIFO),
// [1]=price to seller, [2]=market fee ceil(1.5% price) to the
// pinned recipient, [3]=runestone (rune only, edict+pointer to
// output 0), [last]=optional change to buyer.
// - list: seller signs input 1 SIGHASH_SINGLE|ANYONECANPAY (0x83)
//   over a template whose input 0 is a dummy placeholder, so the
//   committed output index (1, price to seller) is already final.
//   Returns the signed listing PSBT + sellerSigHex; txHex is null
//   (incomplete by design, nothing broadcastable).
// - buy: buyer signs DEFAULT over the completed sale. The seller's
//   0x83 signature is verified cryptographically against the
//   seller address and this exact transaction before approval and
//   again at signing — a substituted price/asset/seller fails.
// - cancel: BIP340 ownership proof over a canonical cancel
//   message, seller's own listing only. signMessage stays locked;
//   this narrow message is the only message ever signed.
// The wallet never broadcasts site requests.
import { decodeKatTaprootAddress, marketFeeSatForPrice, marketKeyPathVsize,
  exactFeeSat, MARKET_FEE_RECIPIENT, MARKET_SIGHASH_SINGLE_ANYONECANPAY }
  from './psbt-packet.js';
import { encodeRunestone, hexOfBytes, parseRuneId } from './forge-runes.js';
import { base64Of } from './forge-psbt.js';
import { verifySchnorr } from './kat-core.js';

const hexOf = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const bytesOfHex = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
const u32le = (n) => new Uint8Array(
  [n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >>> 24) & 0xff]);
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
const scriptOf = (address) => {
  const program = decodeKatTaprootAddress(address ?? '', 'tkat');
  if (!program) throw new Error('PSBT_BAD_OUTPUT_ADDRESS');
  return concat(new Uint8Array([0x51, 0x20]), program);
};
const outputScript = (o) => o.role === 'opreturn'
  ? bytesOfHex(o.dataHex) : scriptOf(o.address);

// BIP341 key-path sighash for one input. Only DEFAULT (0x00) and
// SINGLE|ANYONECANPAY (0x83) exist in market packets; anything
// else throws. ANYONECANPAY omits the prevout/amount/script/
// sequence hashes AND input_index, and instead commits the
// signing input's own outpoint + amount + scriptPubKey +
// sequence after spend_type (BIP341 SigMsg); SINGLE commits to
// the output at the signing input's index (sha_single_output).
// (Reconciled 2026-12-18: the ANYONECANPAY input fields were
// missing, so seller signatures verified in-wallet but would
// have failed consensus + gateway verification.)
export async function computeMarketSighash(fields, index) {
  const input = fields.inputs[index];
  const hashType = input.sighashType;
  if (![0, MARKET_SIGHASH_SINGLE_ANYONECANPAY].includes(hashType)) {
    throw new Error('PSBT_SIGHASH_NOT_ALLOWED');
  }
  const anyoneCanPay = (hashType & 0x80) !== 0;
  const single = (hashType & 0x03) === 0x03;
  const parts = [new Uint8Array([0x00, hashType]), u32le(2), u32le(0)];
  if (!anyoneCanPay) {
    const prevouts = concat(...fields.inputs.map((i) =>
      concat(bytesOfHex(i.txid).reverse(), u32le(i.vout))));
    const amounts = concat(...fields.inputs.map((i) => u64le(i.amountSat)));
    const scripts = concat(...fields.inputs.map((i) =>
      varBytes(scriptOf(i.address))));
    const sequences = concat(...fields.inputs.map(() => u32le(0xfffffffd)));
    parts.push(...await Promise.all(
      [prevouts, amounts, scripts, sequences].map(sha256)));
  }
  if (!single) {
    const outputs = concat(...fields.outputs.map((o) =>
      concat(u64le(o.amountSat), varBytes(outputScript(o)))));
    parts.push(await sha256(outputs));
  }
  parts.push(new Uint8Array([0x00])); // spend_type: key path, no annex
  if (anyoneCanPay) {
    // BIP341: outpoint, amount, scriptPubKey, nSequence of the
    // signing input (sequence is the packet-fixed 0xfffffffd).
    parts.push(bytesOfHex(input.txid).reverse(), u32le(input.vout),
      u64le(input.amountSat), varBytes(scriptOf(input.address)),
      u32le(0xfffffffd));
  } else parts.push(u32le(index));
  if (single) {
    const o = fields.outputs[index];
    if (!o) throw new Error('PSBT_MARKET_SINGLE_OUTPUT_MISSING');
    parts.push(await sha256(
      concat(u64le(o.amountSat), varBytes(outputScript(o)))));
  }
  return taggedHash('TapSighash', concat(...parts));
}

// Canonical cancel message: the ONLY message this wallet signs.
// Verifier: sha256(utf8(message)) -> BIP340 verify against the
// x-only output key in the seller tkat1p address.
export function marketCancelMessage(fields) {
  const m = fields.market;
  return [
    'KATORDINALS MARKET CANCEL v1',
    'chain:kat-testnet',
    'seller:' + m.seller,
    'asset:' + m.asset.kind + ':' + m.asset.id,
    'outpoint:' + m.asset.txid + ':' + m.asset.vout,
    'priceSat:' + m.priceSat,
    'marketFeeSat:' + m.marketFeeSat,
    'listingId:' + m.listingId,
    'nonce:' + fields.nonce,
    'expiresAt:' + fields.expiresAt,
  ].join('\n');
}

// Pre-approval verification, run before the popup and again at
// signing (never trust that fields were not swapped after
// approval): ownership, exact layout amounts, pinned fee, expiry,
// runestone canonical form, and (buy) the seller's 0x83 signature
// over this exact completed sale.
export async function prepareMarketPsbt(fields, signer, now = Date.now()) {
  const m = fields?.market;
  if (!m || fields.chainId !== 'kat-testnet') {
    throw new Error('PSBT_MARKET_TESTNET_ONLY');
  }
  if (!signer || !decodeKatTaprootAddress(signer.address ?? '', 'tkat')) {
    throw new Error('FORGE_SIGNER_UNAVAILABLE');
  }
  if (m.marketFeeSat !== marketFeeSatForPrice(m.priceSat)
    || m.marketFeeRecipient !== MARKET_FEE_RECIPIENT) {
    throw new Error('PSBT_BAD_MARKET_FEE');
  }
  if (m.action === 'list' || m.action === 'cancel') {
    if (m.seller !== signer.address) throw new Error('PSBT_MARKET_NOT_SELLER');
  }
  if (m.action === 'buy' && m.buyer !== signer.address) {
    throw new Error('PSBT_MARKET_NOT_BUYER');
  }
  if (m.action !== 'cancel') {
    if (!(m.listingExpiresAt > now)) {
      throw new Error('PSBT_MARKET_LISTING_EXPIRED');
    }
    const assetIn = fields.inputs[1];
    if (!assetIn || assetIn.role !== 'asset'
      || assetIn.txid !== m.asset.txid || assetIn.vout !== m.asset.vout
      || assetIn.amountSat !== m.asset.amountSat
      || assetIn.address !== m.seller
      || assetIn.sighashType !== MARKET_SIGHASH_SINGLE_ANYONECANPAY) {
      throw new Error('PSBT_MARKET_ASSET_MISMATCH');
    }
    const sellerOut = fields.outputs[1];
    if (!sellerOut || sellerOut.role !== 'seller-payment'
      || sellerOut.address !== m.seller
      || sellerOut.amountSat !== m.priceSat) {
      throw new Error('PSBT_MARKET_SELLER_OUTPUT_MISMATCH');
    }
    const feeOut = fields.outputs[2];
    if (!feeOut || feeOut.role !== 'market-fee'
      || feeOut.address !== MARKET_FEE_RECIPIENT
      || feeOut.amountSat !== m.marketFeeSat) {
      throw new Error('PSBT_BAD_MARKET_FEE');
    }
  }
  let vsize = null;
  if (m.action === 'buy') {
    const dummy = fields.inputs[0];
    if (!dummy || dummy.role !== 'dummy' || dummy.address !== m.buyer
      || dummy.inscribed || dummy.locked) {
      throw new Error('PSBT_MARKET_BUYER_INPUT_MISMATCH');
    }
    for (const i of fields.inputs.slice(2)) {
      if (i.role !== 'payment' || i.address !== m.buyer
        || i.inscribed || i.locked || i.sighashType !== 0) {
        throw new Error('PSBT_MARKET_BUYER_INPUT_MISMATCH');
      }
    }
    const assetOut = fields.outputs[0];
    if (!assetOut || assetOut.role !== 'asset'
      || assetOut.address !== m.buyer
      || assetOut.amountSat !== dummy.amountSat + m.asset.amountSat) {
      throw new Error('PSBT_MARKET_ASSET_OUTPUT_MISMATCH');
    }
    if (fields.changeAddress !== null && fields.changeAddress !== m.buyer) {
      throw new Error('PSBT_CHANGE_NOT_OWNED');
    }
    if (m.asset.kind === 'rune') {
      const { block, tx } = parseRuneId(m.asset.runeId);
      const expected = hexOfBytes(encodeRunestone({
        pointer: 0,
        edicts: [{ block, tx, amount: m.asset.runeAmount, output: 0 }],
      }));
      if (m.runestoneScriptHex !== expected
        || !fields.outputs.some((o) => o.role === 'opreturn'
          && o.dataHex === expected)) {
        throw new Error('PSBT_MARKET_RUNESTONE_MISMATCH');
      }
    } else if (fields.outputs.some((o) => o.role === 'opreturn')) {
      throw new Error('PSBT_BAD_MARKET_LAYOUT');
    }
    const inSum = fields.inputs.reduce((n, i) => n + i.amountSat, 0);
    const outSum = fields.outputs.reduce((n, o) => n + o.amountSat, 0);
    if (inSum !== outSum + fields.feeSat) {
      throw new Error('PSBT_VALUE_MISMATCH');
    }
    vsize = marketKeyPathVsize(
      { inputs: fields.inputs, outputs: fields.outputs });
    if (fields.feeSat !== exactFeeSat(vsize, m.feeRateSatPerVb)) {
      throw new Error('PSBT_FEE_MISMATCH');
    }
    // The seller's listing signature must verify over THIS sale:
    // asset input 1, price output 1, seller key. A tampered price,
    // seller, or asset outpoint invalidates it here.
    const sighash = await computeMarketSighash(fields, 1);
    const sellerKeyHex = hexOf(decodeKatTaprootAddress(m.seller, 'tkat'));
    if (!(await verifySchnorr(sellerKeyHex, sighash, m.sellerSigHex))) {
      throw new Error('PSBT_MARKET_SELLER_SIG_INVALID');
    }
  }
  return Object.freeze({
    phase: 'market', action: m.action,
    assetKind: m.asset.kind, assetId: m.asset.id,
    assetName: m.asset.name, seller: m.seller, buyer: m.buyer,
    priceSat: m.priceSat, marketFeeSat: m.marketFeeSat,
    marketFeeRecipient: m.marketFeeRecipient,
    totalSat: m.totalSat, feeSat: fields.feeSat, vsize,
    feeRateSatPerVb: m.feeRateSatPerVb,
    listingExpiresAt: m.listingExpiresAt, listingId: m.listingId,
    runestoneScriptHex: m.runestoneScriptHex,
    cancelMessage: m.action === 'cancel' ? marketCancelMessage(fields) : null,
  });
}

function unsignedTxBytes(fields) {
  return concat(
    u32le(2), varint(fields.inputs.length),
    ...fields.inputs.map((i) => concat(bytesOfHex(i.txid).reverse(),
      u32le(i.vout), new Uint8Array([0x00]), u32le(0xfffffffd))),
    varint(fields.outputs.length),
    ...fields.outputs.map((o) => concat(u64le(o.amountSat),
      varBytes(outputScript(o)))),
    u32le(0));
}

export async function signMarketPsbt(fields, signer) {
  const info = await prepareMarketPsbt(fields, signer);
  if (typeof signer.signSchnorr !== 'function') {
    throw new Error('FORGE_SIGNER_UNAVAILABLE');
  }
  const m = fields.market;
  const base = {
    chainId: 'kat-testnet', testnetOnly: true, phase: 'market',
    action: m.action, assetKind: m.asset.kind, assetId: m.asset.id,
    seller: m.seller, buyer: m.buyer, priceSat: m.priceSat,
    marketFeeSat: m.marketFeeSat,
    marketFeeRecipient: m.marketFeeRecipient,
    totalSat: m.totalSat, listingExpiresAt: m.listingExpiresAt,
    listingId: m.listingId,
  };
  if (m.action === 'cancel') {
    const message = marketCancelMessage(fields);
    const messageHash = await sha256(new TextEncoder().encode(message));
    const signatureHex = await signer.signSchnorr(messageHash);
    if (!/^[0-9a-f]{128}$/.test(signatureHex ?? '')) {
      throw new Error('SIGNER_BAD_OUTPUT');
    }
    const publicKeyHex = hexOf(decodeKatTaprootAddress(m.seller, 'tkat'));
    if (signer.outputKeyHex && signer.outputKeyHex !== publicKeyHex) {
      throw new Error('PSBT_MARKET_NOT_SELLER');
    }
    if (!(await verifySchnorr(publicKeyHex, messageHash, signatureHex))) {
      throw new Error('SIGNER_BAD_OUTPUT');
    }
    return Object.freeze({
      ...base, sighashType: 0, signedPsbtHex: null,
      signedPsbtBase64: null, txHex: null, txid: null,
      signatureHex, publicKeyHex, message,
      messageHashHex: hexOf(messageHash),
    });
  }
  const kv = (key, value) => concat(varBytes(key), varBytes(value));
  const unsignedTx = unsignedTxBytes(fields);
  if (m.action === 'list') {
    const sighash = await computeMarketSighash(fields, 1);
    const sellerSigHex = await signer.signSchnorr(sighash);
    if (!/^[0-9a-f]{128}$/.test(sellerSigHex ?? '')) {
      throw new Error('SIGNER_BAD_OUTPUT');
    }
    const witnessSig = concat(bytesOfHex(sellerSigHex),
      new Uint8Array([MARKET_SIGHASH_SINGLE_ANYONECANPAY]));
    // PSBT v0 listing template: input 0 dummy placeholder (empty
    // map, replaced by the buyer), input 1 seller asset with
    // witness UTXO, sighash type, tap internal key, tap key sig.
    const psbt = concat(
      bytesOfHex('70736274ff'),
      kv(new Uint8Array([0x00]), unsignedTx), new Uint8Array([0x00]),
      new Uint8Array([0x00]), // dummy placeholder input map
      kv(new Uint8Array([0x01]),
        concat(u64le(m.asset.amountSat), varBytes(scriptOf(m.seller)))),
      kv(new Uint8Array([0x03]),
        u32le(MARKET_SIGHASH_SINGLE_ANYONECANPAY)),
      ...(/^[0-9a-f]{64}$/.test(signer.internalKeyHex ?? '')
        ? [kv(new Uint8Array([0x17]), bytesOfHex(signer.internalKeyHex))]
        : []),
      kv(new Uint8Array([0x13]), witnessSig),
      new Uint8Array([0x00]),
      ...fields.outputs.map(() => new Uint8Array([0x00])));
    return Object.freeze({
      ...base, sighashType: MARKET_SIGHASH_SINGLE_ANYONECANPAY,
      signedPsbtHex: hexOf(psbt), signedPsbtBase64: base64Of(psbt),
      txHex: null, txid: null, sellerSigHex,
      feeSat: 0, vsize: null,
    });
  }
  // buy: sign every buyer input DEFAULT; seller witness is the
  // verified listing signature + 0x83 byte.
  const witnessSigs = [];
  for (let n = 0; n < fields.inputs.length; n++) {
    if (n === 1) {
      witnessSigs.push(concat(bytesOfHex(m.sellerSigHex),
        new Uint8Array([MARKET_SIGHASH_SINGLE_ANYONECANPAY])));
      continue;
    }
    const sighash = await computeMarketSighash(fields, n);
    const sigHex = await signer.signSchnorr(sighash);
    if (!/^[0-9a-f]{128}$/.test(sigHex ?? '')) {
      throw new Error('SIGNER_BAD_OUTPUT');
    }
    witnessSigs.push(bytesOfHex(sigHex));
  }
  const tx = concat(
    u32le(2), new Uint8Array([0x00, 0x01]), varint(fields.inputs.length),
    ...fields.inputs.map((i) => concat(bytesOfHex(i.txid).reverse(),
      u32le(i.vout), new Uint8Array([0x00]), u32le(0xfffffffd))),
    varint(fields.outputs.length),
    ...fields.outputs.map((o) => concat(u64le(o.amountSat),
      varBytes(outputScript(o)))),
    ...witnessSigs.map((sig) => concat(new Uint8Array([0x01]), varBytes(sig))),
    u32le(0));
  const psbt = concat(
    bytesOfHex('70736274ff'),
    kv(new Uint8Array([0x00]), unsignedTx), new Uint8Array([0x00]),
    ...fields.inputs.map((i, n) => concat(
      kv(new Uint8Array([0x01]),
        concat(u64le(i.amountSat), varBytes(scriptOf(i.address)))),
      ...(i.sighashType !== 0
        ? [kv(new Uint8Array([0x03]), u32le(i.sighashType))] : []),
      ...(n !== 1 && /^[0-9a-f]{64}$/.test(signer.internalKeyHex ?? '')
        ? [kv(new Uint8Array([0x17]), bytesOfHex(signer.internalKeyHex))]
        : []),
      kv(new Uint8Array([0x13]), witnessSigs[n]),
      new Uint8Array([0x00]))),
    ...fields.outputs.map(() => new Uint8Array([0x00])));
  const txid = hexOf((await sha256(await sha256(unsignedTx))).reverse());
  return Object.freeze({
    ...base, sighashType: 0,
    signedPsbtHex: hexOf(psbt), signedPsbtBase64: base64Of(psbt),
    txHex: hexOf(tx), txid, sellerSigHex: m.sellerSigHex,
    feeSat: fields.feeSat, vsize: info.vsize,
    feeRateSatPerVb: m.feeRateSatPerVb,
    runestoneScriptHex: m.runestoneScriptHex,
  });
}
