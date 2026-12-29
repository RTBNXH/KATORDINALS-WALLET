// Structured PSBT packet barrier for the extension signing path.
// kat_signPsbt is the ONLY signing method: every request is validated
// here (value conservation, chain allowlist, expiry, nonce) and the
// human summary is derived from the packet itself, so the user approves
// exactly what is signed. No blind message/transaction signing exists.
//
// Packet v1 (legacy generic): kat-regtest | kat-testnet, address
// outputs must carry the chain HRP (bcrt1 / tkat1); a mainnet kat1
// output is rejected outright on either chain.
// Packet v3 (plain KAT transfer / Send): TESTNET ONLY, one payment
// output + optional change, protected (inscribed/locked) inputs
// refused outright, exact vsize x rate network fee.
// Packet v5 (rune transfer / Send runes): TESTNET ONLY. Layout:
// inputs = rune-bearing UTXO(s) flagged locked + cardinal fee
// inputs; outputs [0]=runestone OP_RETURN (one edict: exact amount
// to output 1, pointer to the rune-change output when present so
// remainder + any other runes riding the inputs return to the
// sender, else pointer 1), [1]=destination postage 330,
// [2]=rune-change postage 330 to sender (only when remainder or
// other runes exist), [last]=optional KAT change. The wallet
// re-derives the runestone from the declared rune id/amount/layout
// and rejects any mismatch — a site cannot substitute an edict the
// popup did not show. Inscribed inputs are refused outright (an
// inscription on a rune UTXO would move with it).
// Packet v4 (MARKET list/buy/cancel): TESTNET ONLY. Canonical sale
// layout (dummy-UTXO ordinal structure, FIFO-safe): inputs
// [0]=buyer dummy, [1]=seller asset UTXO, [2..]=buyer payment;
// outputs [0]=asset to buyer (dummy+asset postage), [1]=price to
// seller, [2]=market fee exactly ceil(1.5% price) to the pinned
// recipient, [3]=runestone OP_RETURN (rune assets only), [last]=
// optional change to buyer. The seller signs input 1 with
// SIGHASH_SINGLE|ANYONECANPAY (0x83), committing ONLY to output 1
// (price to seller) — the listing template therefore carries a
// dummy placeholder at input 0 so the asset input/output indices
// are already final. The buyer signs DEFAULT (0x00) over the
// completed sale; the wallet verifies the seller's 0x83 signature
// cryptographically before the buyer approval prompt. Cancel is
// not a PSBT: a canonical BIP340 ownership proof for the seller's
// own listing only (signMessage stays locked). Listing expiry is
// portal/indexer policy — an on-chain 0x83 signature does not
// expire while the asset UTXO is unspent, and the popup says so.
// Packet v2 (FORGE etch/mint/inscribe): TESTNET ONLY. chainId must
// be 'kat-testnet', every address output/input must be a checksum-
// valid tkat1p… Taproot (bech32m, witness v1, 32-byte program)
// address, sighash is restricted to DEFAULT (0x00) or ALL (0x01) —
// NONE, SINGLE and ANYONECANPAY variants can never be requested —
// and the FORGE action metadata is bound into the canonical bytes
// the user approves, so the popup display cannot diverge from what
// is signed. Etch (forge.phase 'etch') and mint (forge.phase
// 'mint') are single-tx: the wallet re-derives the runestone script
// from the forge params itself (forge-runes.js) and rejects any
// packet whose OP_RETURN output, output layout, postage, service
// fee or network fee differs — the site cannot substitute a
// runestone the popup did not show. KAT testnet etch uses the
// labelled single-tx adaptation (no ord name-commitment tx;
// indexer-enforced name uniqueness) — see forge-runes.js header.
import { normalizeEtchParams, parseRuneId, encodeRunestone, hexOfBytes,
  decodeRunestoneScript, bytesOfHex }
  from './forge-runes.js';

export const PSBT_PACKET_CHAINS = Object.freeze(['kat-regtest', 'kat-testnet']);
export const FORGE_ACTIONS = Object.freeze(['etch', 'mint', 'inscribe']);
export const FORGE_SIGHASH_TYPES = Object.freeze([0, 1]); // DEFAULT, ALL
// Locked: inscribe service fee 0.05 KAT/KB (1 KB=1000 B
// => 5000 Katoshi/byte) + network Katoshi/vB (2026-12-17); etch
// 0.001 KAT flat (100000 Katoshi) + network (DeWayn, 2026-12-18,
// superseding 25 KAT);
// mint network fee only, no service fee. The etch recipient is
// pinned in the wallet: a portal-supplied different recipient is
// rejected even if the packet is internally consistent.
export const FORGE_SERVICE_SAT_PER_BYTE = 5000;
export const FORGE_ETCH_SERVICE_SAT = 100000; // 0.001 KAT
export const FORGE_ETCH_SERVICE_RECIPIENT =
  'tkat1p7tcc4f0hgaxnta4c2lhmp44azwjerzcu9cnmzyxu0cmedwgcv7qqsmnajj';
// Same pinned recipient for inscribe service fees (2026-12-17
// wallet-profile build): a portal/gateway-supplied different
// recipient is rejected, so fees can never be redirected to the
// connected wallet or any other address by a web page. Changing
// the recipient requires a new wallet+portal release.
export const FORGE_SERVICE_RECIPIENT = FORGE_ETCH_SERVICE_RECIPIENT;
export const FORGE_POSTAGE_SAT = 330;
// MARKET (packet v4): 1.5% marketplace fee, buyer side, pinned
// recipient (same tkat1p as FORGE service fees). Changing the
// recipient or rate requires a new wallet+portal release.
export const MARKET_ACTIONS = Object.freeze(['list', 'buy', 'cancel']);
export const MARKET_FEE_RECIPIENT = FORGE_ETCH_SERVICE_RECIPIENT;
export const MARKET_SIGHASH_SINGLE_ANYONECANPAY = 0x83;
export const MARKET_ASSET_INPUT_INDEX = 1;
export const MARKET_SELLER_OUTPUT_INDEX = 1;
export const MARKET_MAX_LISTING_MS = 30 * 24 * 60 * 60 * 1000;
// ceil(1.5% of price) in exact integer math: ceil(price*3/200).
export function marketFeeSatForPrice(priceSat) {
  if (!Number.isSafeInteger(priceSat) || priceSat <= 0) return null;
  return Number((BigInt(priceSat) * 3n + 199n) / 200n);
}
// Exact vsize of the completed market sale: P2TR inputs whose
// witness is one Schnorr sig (+1 sighash byte for the seller's
// 0x83), P2TR outputs (43 vB), optional runestone OP_RETURN.
export function marketKeyPathVsize({ inputs, outputs }) {
  const varintLen = (n) => (n < 0xfd ? 1 : n <= 0xffff ? 3 : 5);
  let nonWitness = 4 + varintLen(inputs.length) + inputs.length * 41
    + varintLen(outputs.length) + 4;
  for (const o of outputs) {
    const scriptLen = o.role === 'opreturn' ? o.dataHex.length / 2 : 34;
    nonWitness += 8 + varintLen(scriptLen) + scriptLen;
  }
  let witness = 2;
  for (const i of inputs) {
    witness += 1 + 1 + 64 + (i.sighashType ? 1 : 0);
  }
  return Math.ceil((nonWitness * 4 + witness) / 4);
}
// Rune-bearing postage output index; runestone pointer targets it.
export const FORGE_RUNE_POINTER = 1;
const CHAIN_HRP = { 'kat-testnet': 'tkat', 'kat-regtest': 'bcrt' };
const HEX64 = /^[0-9a-f]{64}$/;
const fail = (error) => ({ ok: false, error });
const isPlain = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const keysOf = (v) => (isPlain(v) ? Object.keys(v).sort() : []);

// --- bech32m Taproot address decode (checksum-verified) ---
const BECH32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
function bech32Polymod(values) {
  const gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >> i) & 1) chk ^= gen[i];
  }
  return chk;
}
function hrpExpand(hrp) {
  const out = [];
  for (const c of hrp) out.push(c.charCodeAt(0) >> 5);
  out.push(0);
  for (const c of hrp) out.push(c.charCodeAt(0) & 31);
  return out;
}
// Returns the 32-byte witness program (Uint8Array) for a checksum-valid
// `<hrp>1p…` Taproot address, or null. Mainnet kat1, wrong HRP, bad
// checksum, non-v1 witness, and non-32-byte programs all return null.
export function decodeKatTaprootAddress(address, hrp) {
  if (typeof address !== 'string' || address.length !== hrp.length + 60) return null;
  if (!address.startsWith(hrp + '1p')) return null;
  const data = [];
  for (const c of address.slice(hrp.length + 1)) {
    const v = BECH32.indexOf(c);
    if (v < 0) return null;
    data.push(v);
  }
  if (data[0] !== 1) return null; // witness version 1 (Taproot)
  if (bech32Polymod([...hrpExpand(hrp), ...data]) !== 0x2bc830a3) return null;
  // 5-bit -> 8-bit, no padding allowed past the 32-byte program.
  const payload = data.slice(1, -6);
  let acc = 0, bits = 0;
  const program = [];
  for (const v of payload) {
    acc = (acc << 5) | v; bits += 5;
    while (bits >= 8) { bits -= 8; program.push((acc >> bits) & 0xff); }
  }
  if (bits >= 5 || ((acc << (8 - bits)) & 0xff) !== 0) return null;
  if (program.length !== 32) return null;
  return new Uint8Array(program);
}
export const isTestnetTaprootAddress = (a) => decodeKatTaprootAddress(a, 'tkat') !== null;

const runeError = (e) => (/^RUNE_[A-Z_]+$/.test(e?.message ?? '') ? e.message : 'PSBT_BAD_FORGE');

// The runestone script the wallet itself derives from forge params
// (etch: etching + pointer to the postage output; mint: mint field
// + pointer). Packet OP_RETURN dataHex must equal this exactly.
export function expectedRunestoneScriptHex(forge) {
  if (forge?.action === 'etch') {
    return hexOfBytes(encodeRunestone({
      etching: normalizeEtchParams(forge), pointer: FORGE_RUNE_POINTER }));
  }
  if (forge?.action === 'mint') {
    return hexOfBytes(encodeRunestone({
      mint: parseRuneId(forge.runeId), pointer: FORGE_RUNE_POINTER }));
  }
  throw new Error('PSBT_BAD_FORGE_ACTION');
}
// Exact vsize of the key-path FORGE tx the signer builds: P2TR
// inputs (64-byte sig, +1 sighash byte when non-DEFAULT), P2TR
// outputs (43 vB), OP_RETURN output = 8 + varint + script bytes.
export function forgeKeyPathVsize({ inputCount, outputs, sighashType = 0 }) {
  const varintLen = (n) => (n < 0xfd ? 1 : n <= 0xffff ? 3 : 5);
  let nonWitness = 4 + varintLen(inputCount) + inputCount * 41
    + varintLen(outputs.length) + 4;
  for (const o of outputs) {
    const scriptLen = o.role === 'opreturn' ? o.dataHex.length / 2 : 34;
    nonWitness += 8 + varintLen(scriptLen) + scriptLen;
  }
  const witness = 2 + inputCount * (1 + 1 + 64 + (sighashType === 0 ? 0 : 1));
  return Math.ceil((nonWitness * 4 + witness) / 4);
}
export const exactFeeSat = (vsize, rate) => Math.ceil(vsize * rate - 1e-9);

function validateForgeMeta(forge) {
  if (!isPlain(forge)) return 'PSBT_BAD_FORGE';
  const allowed = new Set(['action', 'name', 'symbol', 'divisibility',
    'premine', 'terms', 'turbo', 'runeId',
    'contentType', 'contentHash', 'destination', 'phase', 'payloadBase64',
    'payloadBytes', 'postageSat', 'feeRateSatPerVb',
    'serviceFeeSat', 'serviceFeeRecipient']);
  for (const k of Object.keys(forge)) if (!allowed.has(k)) return 'PSBT_UNKNOWN_FIELD';
  if (!FORGE_ACTIONS.includes(forge.action)) return 'PSBT_BAD_FORGE_ACTION';
  // Display strings: bounded, printable, no control/quote smuggling into
  // the approval UI. They are metadata only — never executed/rendered HTML.
  const clean = (v, max) => typeof v === 'string' && v.length >= 1 && v.length <= max
    && /^[\x20-\x7e\u2022]+$/.test(v) && !/[<>"'`\\]/.test(v);
  const badPostage = forge.postageSat !== undefined
    && (!Number.isSafeInteger(forge.postageSat)
      || forge.postageSat < FORGE_POSTAGE_SAT || forge.postageSat > 1000000);
  const badRate = typeof forge.feeRateSatPerVb !== 'number'
    || !Number.isFinite(forge.feeRateSatPerVb)
    || forge.feeRateSatPerVb <= 0 || forge.feeRateSatPerVb > 1000;
  if (forge.action === 'etch' || forge.action === 'mint') {
    if (forge.phase !== forge.action) return 'PSBT_BAD_FORGE_PHASE';
    if (['contentType', 'contentHash', 'payloadBase64', 'payloadBytes']
      .some((k) => forge[k] !== undefined)) return 'PSBT_BAD_FORGE';
    if (forge.destination === undefined) return 'PSBT_BAD_DESTINATION';
    if (badPostage) return 'PSBT_BAD_POSTAGE';
    if (badRate) return 'PSBT_BAD_FEE_RATE';
    if (forge.action === 'etch') {
      if (forge.runeId !== undefined) return 'PSBT_BAD_FORGE';
      // Exact 0.001 KAT (100000 Katoshi) to the wallet-pinned recipient.
      if (forge.serviceFeeSat !== FORGE_ETCH_SERVICE_SAT
        || forge.serviceFeeRecipient !== FORGE_ETCH_SERVICE_RECIPIENT) {
        return 'PSBT_BAD_FORGE_SERVICE_FEE';
      }
      try { normalizeEtchParams(forge); } catch (e) { return runeError(e); }
    } else {
      if (['name', 'symbol', 'divisibility', 'premine', 'terms', 'turbo']
        .some((k) => forge[k] !== undefined)) return 'PSBT_BAD_FORGE';
      // Mint: network fee only — any service fee fails closed.
      if ((forge.serviceFeeSat !== undefined && forge.serviceFeeSat !== 0)
        || forge.serviceFeeRecipient !== undefined) {
        return 'PSBT_BAD_FORGE_SERVICE_FEE';
      }
      try { parseRuneId(forge.runeId); } catch (e) { return runeError(e); }
    }
  } else {
    // Inscribe is a real two-tx commit/reveal: phase + exact payload
    // are required so the wallet derives the commit address from the
    // user's key + payload itself (never a site-supplied address)
    // and verifies sha256(payload) == contentHash before approval.
    // A phase-less "reserve funding" inscribe is rejected outright.
    if (!['commit', 'reveal'].includes(forge.phase)) return 'PSBT_BAD_FORGE_PHASE';
    if (!clean(forge.contentType, 64) || !/^[\w.+-]+\/[\w.+-]+$/.test(forge.contentType)) return 'PSBT_BAD_FORGE_CONTENT';
    if (!HEX64.test(forge.contentHash ?? '')) return 'PSBT_BAD_FORGE_CONTENT';
    if (forge.name !== undefined && !clean(forge.name, 64)) return 'PSBT_BAD_FORGE_NAME';
    if (['symbol', 'divisibility', 'premine', 'terms', 'turbo', 'runeId']
      .some((k) => forge[k] !== undefined)) return 'PSBT_BAD_FORGE';
    if (forge.destination === undefined) return 'PSBT_BAD_DESTINATION';
    const b64 = forge.payloadBase64;
    if (typeof b64 !== 'string' || b64.length === 0 || b64.length % 4 !== 0
      || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) return 'PSBT_BAD_PAYLOAD';
    const pad = b64.endsWith('==') ? 2 : b64.endsWith('=') ? 1 : 0;
    const decoded = (b64.length / 4) * 3 - pad;
    if (!Number.isSafeInteger(forge.payloadBytes) || forge.payloadBytes !== decoded
      || decoded < 1) return 'PSBT_BAD_PAYLOAD';
    if (decoded > 65536) return 'PSBT_PAYLOAD_TOO_LARGE';
    if (forge.postageSat !== undefined
      && (!Number.isSafeInteger(forge.postageSat)
        || forge.postageSat < 330 || forge.postageSat > 1000000)) {
      return 'PSBT_BAD_POSTAGE';
    }
    if (forge.serviceFeeSat !== decoded * FORGE_SERVICE_SAT_PER_BYTE
      || forge.serviceFeeRecipient !== FORGE_SERVICE_RECIPIENT) {
      return 'PSBT_BAD_FORGE_SERVICE_FEE';
    }
    if (typeof forge.feeRateSatPerVb !== 'number'
      || !Number.isFinite(forge.feeRateSatPerVb)
      || forge.feeRateSatPerVb <= 0 || forge.feeRateSatPerVb > 1000) {
      return 'PSBT_BAD_FEE_RATE';
    }
  }
  if (forge.destination !== undefined && !isTestnetTaprootAddress(forge.destination)) {
    return typeof forge.destination === 'string' && forge.destination.startsWith('kat1')
      ? 'PSBT_MAINNET_ADDRESS_REJECTED' : 'PSBT_BAD_DESTINATION';
  }
  return null;
}

function validateTransferMeta(t) {
  if (!isPlain(t)) return 'PSBT_BAD_TRANSFER';
  const allowed = new Set(['destination', 'amountSat', 'feeRateSatPerVb']);
  for (const k of Object.keys(t)) if (!allowed.has(k)) return 'PSBT_UNKNOWN_FIELD';
  if (typeof t.destination === 'string' && t.destination.startsWith('kat1')) {
    return 'PSBT_MAINNET_ADDRESS_REJECTED';
  }
  if (!isTestnetTaprootAddress(t.destination ?? '')) return 'PSBT_BAD_DESTINATION';
  if (!Number.isSafeInteger(t.amountSat) || t.amountSat < 330) {
    return 'PSBT_BAD_TRANSFER_AMOUNT';
  }
  if (typeof t.feeRateSatPerVb !== 'number' || !Number.isFinite(t.feeRateSatPerVb)
      || t.feeRateSatPerVb <= 0 || t.feeRateSatPerVb > 1000) {
    return 'PSBT_BAD_FEE_RATE';
  }
  return null;
}

const cleanDisplay = (v, max) => typeof v === 'string' && v.length >= 1
  && v.length <= max && /^[\x20-\x7e\u2022]+$/.test(v) && !/[<>"'`\\]/.test(v);

// MARKET meta (packet v4). Returns an error code or null. Ownership
// (seller/buyer == signer) is enforced at prepare/sign, not here:
// this barrier checks the packet is internally exact whoever signs.
function validateMarketMeta(m, now) {
  if (!isPlain(m)) return 'PSBT_BAD_MARKET';
  const allowed = new Set(['action', 'asset', 'seller', 'buyer', 'priceSat',
    'marketFeeSat', 'marketFeeRecipient', 'listingExpiresAt', 'listingId',
    'sellerSigHex', 'feeRateSatPerVb']);
  for (const k of Object.keys(m)) if (!allowed.has(k)) return 'PSBT_UNKNOWN_FIELD';
  if (!MARKET_ACTIONS.includes(m.action)) return 'PSBT_BAD_MARKET_ACTION';
  const a = m.asset;
  if (!isPlain(a)) return 'PSBT_BAD_MARKET_ASSET';
  const assetKeys = new Set(['kind', 'id', 'name', 'txid', 'vout',
    'amountSat', 'runeId', 'runeAmount']);
  for (const k of Object.keys(a)) if (!assetKeys.has(k)) return 'PSBT_UNKNOWN_FIELD';
  if (!['inscription', 'rune'].includes(a.kind)) return 'PSBT_BAD_MARKET_ASSET';
  if (!HEX64.test(a.txid ?? '') || !Number.isInteger(a.vout)
    || a.vout < 0 || a.vout > 100000
    || !Number.isSafeInteger(a.amountSat) || a.amountSat < 330) {
    return 'PSBT_BAD_MARKET_ASSET';
  }
  if (a.name !== undefined && !cleanDisplay(a.name, 64)) return 'PSBT_BAD_MARKET_ASSET';
  if (a.kind === 'inscription') {
    if (!/^[0-9a-f]{64}i[0-9]+$/.test(a.id ?? '')
      || a.runeId !== undefined || a.runeAmount !== undefined) {
      return 'PSBT_BAD_MARKET_ASSET';
    }
  } else {
    try { parseRuneId(a.runeId); } catch (e) { return runeError(e); }
    if (a.id !== a.runeId || typeof a.runeAmount !== 'string'
      || !/^[1-9][0-9]*$/.test(a.runeAmount)
      || BigInt(a.runeAmount) > (1n << 128n) - 1n) {
      return 'PSBT_BAD_MARKET_ASSET';
    }
  }
  if (typeof m.seller === 'string' && m.seller.startsWith('kat1')) {
    return 'PSBT_MAINNET_ADDRESS_REJECTED';
  }
  if (!isTestnetTaprootAddress(m.seller ?? '')) return 'PSBT_BAD_MARKET_SELLER';
  if (m.action === 'buy') {
    if (typeof m.buyer === 'string' && m.buyer.startsWith('kat1')) {
      return 'PSBT_MAINNET_ADDRESS_REJECTED';
    }
    if (!isTestnetTaprootAddress(m.buyer ?? '')) return 'PSBT_BAD_MARKET_BUYER';
    if (m.buyer === m.seller) return 'PSBT_MARKET_SELF_BUY';
  } else if (m.buyer !== undefined) return 'PSBT_BAD_MARKET_BUYER';
  if (!Number.isSafeInteger(m.priceSat) || m.priceSat < 330) {
    return 'PSBT_BAD_MARKET_PRICE';
  }
  // Fee output must be non-dust P2TR (>=330 Katoshi): price >= 22,000 Katoshi.
  if (m.marketFeeSat !== marketFeeSatForPrice(m.priceSat)) {
    return 'PSBT_BAD_MARKET_FEE';
  }
  if (m.marketFeeSat < 330) return 'PSBT_MARKET_PRICE_TOO_LOW';
  if (m.marketFeeRecipient !== MARKET_FEE_RECIPIENT) {
    return 'PSBT_BAD_MARKET_FEE_RECIPIENT';
  }
  if (m.action === 'cancel') {
    if (m.listingExpiresAt !== undefined) return 'PSBT_BAD_MARKET_EXPIRY';
    if (typeof m.listingId !== 'string'
      || !/^[A-Za-z0-9._:-]{1,128}$/.test(m.listingId)) {
      return 'PSBT_BAD_MARKET_LISTING_ID';
    }
  } else {
    if (!Number.isSafeInteger(m.listingExpiresAt)) return 'PSBT_BAD_MARKET_EXPIRY';
    if (m.listingExpiresAt <= now) return 'PSBT_MARKET_LISTING_EXPIRED';
    if (m.listingExpiresAt > now + MARKET_MAX_LISTING_MS) {
      return 'PSBT_MARKET_LISTING_EXPIRY_TOO_FAR';
    }
    if (m.listingId !== undefined
      && (typeof m.listingId !== 'string'
        || !/^[A-Za-z0-9._:-]{1,128}$/.test(m.listingId))) {
      return 'PSBT_BAD_MARKET_LISTING_ID';
    }
  }
  if (m.action === 'buy') {
    if (!/^[0-9a-f]{128}$/.test(m.sellerSigHex ?? '')) {
      return 'PSBT_BAD_MARKET_SELLER_SIG';
    }
    if (typeof m.feeRateSatPerVb !== 'number'
      || !Number.isFinite(m.feeRateSatPerVb)
      || m.feeRateSatPerVb <= 0 || m.feeRateSatPerVb > 1000) {
      return 'PSBT_BAD_FEE_RATE';
    }
  } else if (m.sellerSigHex !== undefined || m.feeRateSatPerVb !== undefined) {
    return 'PSBT_BAD_MARKET';
  }
  return null;
}

function validateRuneTransferMeta(rt) {
  if (!isPlain(rt)) return 'PSBT_BAD_RUNE_TRANSFER';
  const allowed = new Set(['runeId', 'amount', 'destination',
    'feeRateSatPerVb', 'name']);
  for (const k of Object.keys(rt)) if (!allowed.has(k)) return 'PSBT_UNKNOWN_FIELD';
  try { parseRuneId(rt.runeId); } catch (e) { return runeError(e); }
  if (typeof rt.amount !== 'string' || !/^[1-9][0-9]*$/.test(rt.amount)
      || BigInt(rt.amount) > (1n << 128n) - 1n) {
    return 'PSBT_BAD_RUNE_AMOUNT';
  }
  if (rt.name !== undefined && !cleanDisplay(rt.name, 64)) {
    return 'PSBT_BAD_RUNE_TRANSFER';
  }
  if (typeof rt.destination === 'string' && rt.destination.startsWith('kat1')) {
    return 'PSBT_MAINNET_ADDRESS_REJECTED';
  }
  if (!isTestnetTaprootAddress(rt.destination ?? '')) return 'PSBT_BAD_DESTINATION';
  if (typeof rt.feeRateSatPerVb !== 'number'
      || !Number.isFinite(rt.feeRateSatPerVb)
      || rt.feeRateSatPerVb <= 0 || rt.feeRateSatPerVb > 1000) {
    return 'PSBT_BAD_FEE_RATE';
  }
  return null;
}

export function validatePsbtPacket(p, now = Date.now()) {
  if (!isPlain(p)) return fail('PSBT_BAD_PACKET');
  const allowed = new Set(['version', 'chainId', 'inputs', 'outputs', 'feeSat',
    'nonce', 'expiresAt', 'forge', 'transfer', 'market', 'runeTransfer',
    'sighashType']);
  for (const k of Object.keys(p)) if (!allowed.has(k)) return fail('PSBT_UNKNOWN_FIELD');
  if (![1, 2, 3, 4, 5].includes(p.version)) return fail('PSBT_BAD_VERSION');
  const isForge = p.forge !== undefined;
  const isTransfer = p.transfer !== undefined;
  const isMarket = p.market !== undefined;
  const isRuneTransfer = p.runeTransfer !== undefined;
  if ([isForge, isTransfer, isMarket, isRuneTransfer].filter(Boolean).length > 1) return fail('PSBT_BAD_PACKET');
  if (p.version === 2 && !isForge) return fail('PSBT_BAD_FORGE');
  if (p.version === 3 && !isTransfer) return fail('PSBT_BAD_TRANSFER');
  if (p.version === 4 && !isMarket) return fail('PSBT_BAD_MARKET');
  if (p.version === 5 && !isRuneTransfer) return fail('PSBT_BAD_RUNE_TRANSFER');
  if (p.version === 1 && (isForge || isTransfer || isMarket || isRuneTransfer)) return fail('PSBT_BAD_VERSION');
  if (p.version !== 3 && isTransfer) return fail('PSBT_BAD_VERSION');
  if (p.version !== 4 && isMarket) return fail('PSBT_BAD_VERSION');
  if (p.version !== 5 && isRuneTransfer) return fail('PSBT_BAD_VERSION');
  if (!PSBT_PACKET_CHAINS.includes(p.chainId)) return fail('PSBT_CHAIN_NOT_ALLOWED');
  // FORGE/MARKET/transfer are testnet-only: regtest/mainnet fail closed.
  if (isForge && p.chainId !== 'kat-testnet') return fail('PSBT_FORGE_TESTNET_ONLY');
  if (isTransfer && p.chainId !== 'kat-testnet') return fail('PSBT_TRANSFER_TESTNET_ONLY');
  if (isMarket && p.chainId !== 'kat-testnet') return fail('PSBT_MARKET_TESTNET_ONLY');
  if (isRuneTransfer && p.chainId !== 'kat-testnet') return fail('PSBT_RUNE_TRANSFER_TESTNET_ONLY');
  const sighashType = p.sighashType === undefined ? 0 : p.sighashType;
  if (!Number.isInteger(sighashType)) return fail('PSBT_BAD_SIGHASH');
  if (isMarket) {
    // The ONLY non-DEFAULT/ALL sighash in the wallet: the seller's
    // list signature. Buy/cancel packet sighash is DEFAULT.
    const want = p.market?.action === 'list'
      ? MARKET_SIGHASH_SINGLE_ANYONECANPAY : 0;
    if (sighashType !== want) return fail('PSBT_SIGHASH_NOT_ALLOWED');
  } else if ((isForge || isTransfer || isRuneTransfer) && !FORGE_SIGHASH_TYPES.includes(sighashType)) {
    return fail('PSBT_SIGHASH_NOT_ALLOWED');
  } else if (!isForge && p.sighashType !== undefined
    && !FORGE_SIGHASH_TYPES.includes(sighashType)) {
    return fail('PSBT_SIGHASH_NOT_ALLOWED');
  }
  if (isForge) {
    const forgeErr = validateForgeMeta(p.forge);
    if (forgeErr) return fail(forgeErr);
  }
  if (isTransfer) {
    const tErr = validateTransferMeta(p.transfer);
    if (tErr) return fail(tErr);
  }
  if (isMarket) {
    const mErr = validateMarketMeta(p.market, now);
    if (mErr) return fail(mErr);
  }
  if (isRuneTransfer) {
    const rtErr = validateRuneTransferMeta(p.runeTransfer);
    if (rtErr) return fail(rtErr);
  }
  const isMarketCancel = isMarket && p.market.action === 'cancel';
  if (!Array.isArray(p.inputs) || p.inputs.length > 100
    || (!isMarketCancel && p.inputs.length < 1)
    || (isMarketCancel && p.inputs.length !== 0)) return fail('PSBT_BAD_INPUTS');
  if (!Array.isArray(p.outputs) || p.outputs.length > 100
    || (!isMarketCancel && p.outputs.length < 1)
    || (isMarketCancel && p.outputs.length !== 0)) return fail('PSBT_BAD_OUTPUTS');
  let inSum = 0, outSum = 0;
  const seen = new Set();
  const inputs = [];
  for (const i of p.inputs) {
    const keys = keysOf(i).join(',');
    const keyOk = (isForge || isTransfer || isMarket || isRuneTransfer)
      ? keys.split(',').every((k) => ['address', 'amountSat', 'inscribed', 'locked', 'role', 'sighashType', 'txid', 'vout'].includes(k))
        && ['amountSat', 'txid', 'vout'].every((k) => keys.split(',').includes(k))
        && (!isMarket || keys.split(',').includes('role'))
        && (isMarket || !keys.split(',').includes('role'))
      : ['amountSat,txid,vout', 'amountSat,inscribed,txid,vout',
        'amountSat,locked,txid,vout', 'amountSat,inscribed,locked,txid,vout'].includes(keys);
    const isDummyPlaceholder = isMarket && i.role === 'dummy-placeholder';
    if (!isPlain(i) || !keyOk
      || (i.inscribed !== undefined && i.inscribed !== true)
      || (i.locked !== undefined && i.locked !== true)
      || !HEX64.test(i.txid ?? '') || !Number.isInteger(i.vout) || i.vout < 0
      || (i.vout > 100000 && !isDummyPlaceholder)
      || !Number.isSafeInteger(i.amountSat)
      || (isDummyPlaceholder ? i.amountSat !== 0 : i.amountSat <= 0)) {
      return fail('PSBT_BAD_INPUT');
    }
    if (isMarket) {
      if (!['dummy', 'dummy-placeholder', 'asset', 'payment'].includes(i.role)) {
        return fail('PSBT_BAD_MARKET_INPUT');
      }
      // Per-input sighash: asset input 0x83 only, everything else
      // DEFAULT. No other sighash exists in a market packet.
      const wantSighash = i.role === 'asset'
        ? MARKET_SIGHASH_SINGLE_ANYONECANPAY : 0;
      if ((i.sighashType ?? wantSighash) !== wantSighash) {
        return fail('PSBT_SIGHASH_NOT_ALLOWED');
      }
    } else if (i.sighashType !== undefined && i.sighashType !== sighashType) {
      return fail('PSBT_SIGHASH_NOT_ALLOWED');
    }
    if (i.address !== undefined) {
      if (typeof i.address === 'string' && i.address.startsWith('kat1')) return fail('PSBT_MAINNET_ADDRESS_REJECTED');
      if (!isTestnetTaprootAddress(i.address)) return fail('PSBT_BAD_INPUT_ADDRESS');
    }
    const op = i.txid + ':' + i.vout;
    if (seen.has(op)) return fail('PSBT_DUPLICATE_INPUT');
    seen.add(op); inSum += i.amountSat;
    inputs.push({ txid: i.txid, vout: i.vout, amountSat: i.amountSat,
      address: i.address ?? null, inscribed: i.inscribed === true,
      locked: i.locked === true,
      role: isMarket ? i.role : null,
      sighashType: isMarket
        ? (i.role === 'asset' ? MARKET_SIGHASH_SINGLE_ANYONECANPAY : 0)
        : sighashType });
  }
  const outputs = [];
  let destinationCount = 0, changeCount = 0, opReturnCount = 0, commitCount = 0, forgeFeeCount = 0, paymentCount = 0;
  for (const o of p.outputs) {
    if (!isPlain(o)) return fail('PSBT_BAD_OUTPUT');
    const keys = keysOf(o).join(',');
    if (isForge && o.role === 'commit') {
      // Inscription commit output: NO site-supplied address. The
      // wallet derives the P2TR script-path commit address from the
      // user's internal key + exact payload at prepare/sign time.
      if (p.forge.action !== 'inscribe' || p.forge.phase !== 'commit'
        || keys !== 'amountSat,role'
        || !Number.isSafeInteger(o.amountSat) || o.amountSat < 330) {
        return fail('PSBT_BAD_COMMIT_OUTPUT');
      }
      commitCount++;
      outSum += o.amountSat;
      outputs.push({ role: 'commit', address: null, amountSat: o.amountSat, dataHex: null });
      continue;
    }
    if ((isForge || isMarket || isRuneTransfer) && o.role === 'opreturn') {
      if (keys !== 'amountSat,dataHex,role' || o.amountSat !== 0
        || typeof o.dataHex !== 'string' || !/^[0-9a-f]+$/.test(o.dataHex)
        || o.dataHex.length % 2 !== 0 || o.dataHex.length < 2 || o.dataHex.length > 2000) {
        return fail('PSBT_BAD_OPRETURN');
      }
      opReturnCount++;
      outputs.push({ role: 'opreturn', address: null, amountSat: 0, dataHex: o.dataHex });
      continue;
    }
    const role = (isForge || isTransfer || isMarket || isRuneTransfer) ? o.role : 'payment';
    if (isForge && (keys !== 'address,amountSat,role'
      || !['destination', 'change', 'payment', 'forge-fee'].includes(role))) return fail('PSBT_BAD_OUTPUT');
    if (isTransfer && (keys !== 'address,amountSat,role'
      || !['payment', 'change'].includes(role))) return fail('PSBT_BAD_OUTPUT');
    if (isMarket && (keys !== 'address,amountSat,role'
      || !['asset', 'seller-payment', 'market-fee', 'change'].includes(role))) return fail('PSBT_BAD_OUTPUT');
    if (isRuneTransfer && (keys !== 'address,amountSat,role'
      || !['destination', 'rune-change', 'change'].includes(role))) return fail('PSBT_BAD_OUTPUT');
    if (!isForge && !isTransfer && !isMarket && !isRuneTransfer && keys !== 'address,amountSat') return fail('PSBT_BAD_OUTPUT');
    if (typeof o.address === 'string' && o.address.startsWith('kat1')) {
      return fail('PSBT_MAINNET_ADDRESS_REJECTED');
    }
    if (typeof o.address !== 'string'
      || !Number.isSafeInteger(o.amountSat) || o.amountSat <= 0) return fail('PSBT_BAD_OUTPUT');
    if (isForge || isTransfer || isMarket || isRuneTransfer) {
      // Checksum-valid tkat1p only — no bcrt1, no kat1, no fake strings.
      if (!isTestnetTaprootAddress(o.address)) return fail('PSBT_BAD_OUTPUT_ADDRESS');
      if (o.amountSat < 330) return fail('PSBT_DUST_OUTPUT');
    } else if (!new RegExp('^' + CHAIN_HRP[p.chainId] + '1[a-z0-9]{8,120}$').test(o.address)) {
      return fail('PSBT_BAD_OUTPUT_ADDRESS');
    }
    if (role === 'destination') destinationCount++;
    if (role === 'payment') paymentCount++;
    if (role === 'change') changeCount++;
    if (role === 'forge-fee') {
      forgeFeeCount++;
      if (o.address !== p.forge.serviceFeeRecipient
        || o.amountSat !== p.forge.serviceFeeSat) {
        return fail('PSBT_BAD_FORGE_SERVICE_FEE');
      }
    }
    outSum += o.amountSat;
    outputs.push({ role, address: o.address, amountSat: o.amountSat, dataHex: null });
  }
  if (isForge) {
    if (changeCount > 1) return fail('PSBT_BAD_CHANGE');
    if (opReturnCount > 1) return fail('PSBT_BAD_OPRETURN');
    if (p.forge.action === 'etch' || p.forge.action === 'mint') {
      // Exact canonical layout, nothing rides along:
      // etch: [opreturn runestone 0, destination postage (self,
      // rune-bearing, pointer target), forge-fee 0.001 KAT pinned
      // recipient, change?]; mint: same minus forge-fee (network
      // fee only). Destination==signer is enforced at prepare.
      const roles = outputs.map((o) => o.role).join(',');
      const want = p.forge.action === 'etch'
        ? ['opreturn,destination,forge-fee', 'opreturn,destination,forge-fee,change']
        : ['opreturn,destination', 'opreturn,destination,change'];
      if (opReturnCount !== 1) return fail('PSBT_ETCH_NO_RUNESTONE');
      if (!want.includes(roles)) return fail('PSBT_BAD_RUNE_OUTPUTS');
      if (outputs[FORGE_RUNE_POINTER].address !== p.forge.destination) {
        return fail('PSBT_DESTINATION_MISMATCH');
      }
      if (outputs[FORGE_RUNE_POINTER].amountSat !== (p.forge.postageSat ?? FORGE_POSTAGE_SAT)) {
        return fail('PSBT_BAD_POSTAGE');
      }
      // Wallet re-derives the runestone from forge params; the
      // packet's OP_RETURN script must match byte-for-byte.
      let expected;
      try { expected = expectedRunestoneScriptHex(p.forge); }
      catch (e) { return fail(runeError(e)); }
      if (outputs[0].dataHex !== expected) return fail('PSBT_RUNESTONE_MISMATCH');
      if (inputs.some((i) => i.inscribed || i.locked)) {
        return fail('PSBT_PROTECTED_INPUT');
      }
      if (inputs.some((i) => i.address === null)) {
        return fail('PSBT_BAD_INPUT_ADDRESS');
      }
    } else if (p.forge.phase === 'commit') {
      // Exactly one wallet-derived commit output (+ optional change);
      // no destination/payment/opreturn output rides along.
      if (commitCount !== 1 || forgeFeeCount !== 1 || destinationCount !== 0 || opReturnCount !== 0
        || outputs.some((o) => o.role === 'payment')) {
        return fail('PSBT_BAD_COMMIT_OUTPUT');
      }
    } else { // reveal
      if (commitCount !== 0 || forgeFeeCount !== 0 || opReturnCount !== 0 || destinationCount !== 1
        || outputs.some((o) => o.role === 'payment')) {
        return fail('PSBT_BAD_REVEAL_OUTPUT');
      }
      if (!outputs.some((o) => o.role === 'destination'
        && o.address === p.forge.destination)) {
        return fail('PSBT_DESTINATION_MISMATCH');
      }
      if (inputs.length !== 1) return fail('PSBT_BAD_REVEAL_INPUT');
    }
  }
  if (isTransfer) {
    // Plain Send: exactly one payment to the declared destination
    // for the declared amount, at most one change, and NEVER a
    // protected (inscribed/rune/locked) input — collectibles are
    // not plain KAT and cannot be spent by a transfer packet.
    if (paymentCount !== 1 || changeCount > 1 || outputs.length > 2) {
      return fail('PSBT_BAD_TRANSFER_OUTPUTS');
    }
    const pay = outputs.find((o) => o.role === 'payment');
    if (pay.address !== p.transfer.destination
        || pay.amountSat !== p.transfer.amountSat) {
      return fail('PSBT_DESTINATION_MISMATCH');
    }
    if (inputs.some((i) => i.inscribed || i.locked)) {
      return fail('PSBT_PROTECTED_INPUT');
    }
    if (inputs.some((i) => i.address === null)) {
      return fail('PSBT_BAD_INPUT_ADDRESS');
    }
  }
  if (isRuneTransfer) {
    const roles = outputs.map((o) => o.role).join(',');
    const want = ['opreturn,destination', 'opreturn,destination,change',
      'opreturn,destination,rune-change',
      'opreturn,destination,rune-change,change'];
    if (!want.includes(roles)) return fail('PSBT_BAD_RUNE_TRANSFER_OUTPUTS');
    const dest = outputs[1];
    if (dest.address !== p.runeTransfer.destination
        || dest.amountSat !== FORGE_POSTAGE_SAT) {
      return fail('PSBT_DESTINATION_MISMATCH');
    }
    const runeChange = outputs.find((o) => o.role === 'rune-change');
    if (runeChange && runeChange.amountSat !== FORGE_POSTAGE_SAT) {
      return fail('PSBT_BAD_POSTAGE');
    }
    if (inputs.some((i) => i.inscribed)) return fail('PSBT_PROTECTED_INPUT');
    if (!inputs.some((i) => i.locked)) return fail('PSBT_NO_RUNE_INPUT');
    if (inputs.some((i) => i.address === null)) {
      return fail('PSBT_BAD_INPUT_ADDRESS');
    }
    // Wallet re-derives the runestone: one edict of the exact
    // declared amount to the destination output (1); pointer to
    // rune-change (2) when present so remainder/other runes return
    // to the sender, else pointer 1 (nothing unallocated).
    const { block, tx } = parseRuneId(p.runeTransfer.runeId);
    const expected = hexOfBytes(encodeRunestone({
      pointer: runeChange ? 2 : 1,
      edicts: [{ block, tx, amount: p.runeTransfer.amount, output: 1 }],
    }));
    if (outputs[0].dataHex !== expected) {
      return fail('PSBT_RUNESTONE_MISMATCH');
    }
  }
  if (isMarket && !isMarketCancel) {
    // Canonical sale layout, exact indices (see header). Anything
    // else — extra seller inputs, fee/price redirection, asset
    // output shrinkage, runestone tampering — fails closed here,
    // before any approval prompt, whoever constructed the packet.
    const m = p.market;
    const assetIn = inputs[MARKET_ASSET_INPUT_INDEX];
    if (!assetIn || assetIn.role !== 'asset'
      || assetIn.txid !== m.asset.txid || assetIn.vout !== m.asset.vout
      || assetIn.amountSat !== m.asset.amountSat
      || assetIn.address !== m.seller) {
      return fail('PSBT_MARKET_ASSET_MISMATCH');
    }
    if (m.asset.kind === 'inscription'
      ? !(assetIn.inscribed && !assetIn.locked)
      : !(assetIn.locked && !assetIn.inscribed)) {
      return fail('PSBT_MARKET_ASSET_MISMATCH');
    }
    const sellerOut = outputs[MARKET_SELLER_OUTPUT_INDEX];
    if (!sellerOut || sellerOut.role !== 'seller-payment'
      || sellerOut.address !== m.seller
      || sellerOut.amountSat !== m.priceSat) {
      return fail('PSBT_MARKET_SELLER_OUTPUT_MISMATCH');
    }
    const feeOut = outputs[2];
    if (!feeOut || feeOut.role !== 'market-fee'
      || feeOut.address !== MARKET_FEE_RECIPIENT
      || feeOut.amountSat !== m.marketFeeSat) {
      return fail('PSBT_BAD_MARKET_FEE');
    }
    if (m.action === 'list') {
      // Listing template: dummy placeholder + the ONE seller asset
      // input; asset-placeholder + seller price + market fee. No
      // other seller input can ride along, no buyer yet.
      if (inputs.length !== 2 || outputs.length !== 3) {
        return fail('PSBT_BAD_MARKET_LAYOUT');
      }
      const dummy = inputs[0];
      if (dummy.role !== 'dummy-placeholder' || dummy.txid !== '0'.repeat(64)
        || dummy.vout !== 4294967295 || dummy.amountSat !== 0
        || dummy.address !== null || dummy.inscribed || dummy.locked) {
        return fail('PSBT_BAD_MARKET_LAYOUT');
      }
      const assetOut = outputs[0];
      if (assetOut.role !== 'asset' || assetOut.address !== m.seller
        || assetOut.amountSat !== m.asset.amountSat) {
        return fail('PSBT_BAD_MARKET_LAYOUT');
      }
    } else { // buy: completed sale, buyer-funded
      if (inputs.length < 3) return fail('PSBT_BAD_MARKET_LAYOUT');
      const dummy = inputs[0];
      if (dummy.role !== 'dummy' || dummy.address !== m.buyer
        || dummy.amountSat < 330 || dummy.inscribed || dummy.locked) {
        return fail('PSBT_MARKET_BUYER_INPUT_MISMATCH');
      }
      for (const i of inputs.slice(2)) {
        if (i.role !== 'payment' || i.address !== m.buyer
          || i.inscribed || i.locked) {
          return fail('PSBT_MARKET_BUYER_INPUT_MISMATCH');
        }
      }
      const assetOut = outputs[0];
      if (assetOut.role !== 'asset' || assetOut.address !== m.buyer
        || assetOut.amountSat !== dummy.amountSat + m.asset.amountSat) {
        return fail('PSBT_MARKET_ASSET_OUTPUT_MISMATCH');
      }
      const tail = outputs.slice(3).map((o) => o.role).join(',');
      const wantTail = m.asset.kind === 'rune'
        ? ['', 'change', 'opreturn', 'opreturn,change']
        : ['', 'change'];
      if (!wantTail.includes(tail)) return fail('PSBT_BAD_MARKET_LAYOUT');
      if (m.asset.kind === 'rune') {
        // Runestone preservation: exactly one edict moving the full
        // declared rune amount to the asset output (index 0), pointer
        // 0 so any remainder also lands there — never on the seller
        // payment or fee output. No etching, no mint, canonical
        // re-encode must match byte-for-byte (cenotaph-safe).
        const rsOut = outputs.find((o) => o.role === 'opreturn');
        if (!rsOut) return fail('PSBT_MARKET_RUNESTONE_MISSING');
        let decoded;
        try { decoded = decodeRunestoneScript(bytesOfHex(rsOut.dataHex)); }
        catch { return fail('PSBT_MARKET_RUNESTONE_MISMATCH'); }
        const { block, tx } = parseRuneId(m.asset.runeId);
        if (decoded.etching || decoded.mint || decoded.pointer !== 0n
          || decoded.edicts.length !== 1
          || decoded.edicts[0].block !== BigInt(block)
          || decoded.edicts[0].tx !== BigInt(tx)
          || decoded.edicts[0].amount !== BigInt(m.asset.runeAmount)
          || decoded.edicts[0].output !== 0n) {
          return fail('PSBT_MARKET_RUNESTONE_MISMATCH');
        }
        const expected = hexOfBytes(encodeRunestone({
          pointer: 0,
          edicts: [{ block, tx, amount: m.asset.runeAmount, output: 0 }],
        }));
        if (rsOut.dataHex !== expected) {
          return fail('PSBT_MARKET_RUNESTONE_MISMATCH');
        }
      }
      const changeOut = outputs.find((o) => o.role === 'change');
      if (changeOut && changeOut.address !== m.buyer) {
        return fail('PSBT_CHANGE_NOT_OWNED');
      }
    }
  }
  if (!Number.isSafeInteger(p.feeSat) || p.feeSat < 0) return fail('PSBT_BAD_FEE');
  if ((isForge || isTransfer || isRuneTransfer) && (p.feeSat <= 0 || p.feeSat > 1000000)) return fail('PSBT_BAD_FEE');
  if (isMarket) {
    // feeSat is the NETWORK fee: 0 for list/cancel (buyer pays it
    // when completing), exact vsize x rate for buy (checked below).
    if (p.market.action === 'buy') {
      if (p.feeSat <= 0 || p.feeSat > 1000000) return fail('PSBT_BAD_FEE');
    } else if (p.feeSat !== 0) return fail('PSBT_BAD_FEE');
  }
  // List template is intentionally incomplete (buyer funds it), so
  // value conservation applies to every packet except market list.
  if (!(isMarket && p.market.action === 'list')
    && inSum !== outSum + p.feeSat) return fail('PSBT_VALUE_MISMATCH');
  if (isMarket && p.market.action === 'buy') {
    const vsize = marketKeyPathVsize({ inputs, outputs });
    if (p.feeSat !== exactFeeSat(vsize, p.market.feeRateSatPerVb)) {
      return fail('PSBT_FEE_MISMATCH');
    }
  }
  if (isForge && (p.forge.action === 'etch' || p.forge.action === 'mint')) {
    // Network fee is exact vsize x rate — no overpay, no dust fold.
    const vsize = forgeKeyPathVsize({ inputCount: inputs.length, outputs, sighashType });
    if (p.feeSat !== exactFeeSat(vsize, p.forge.feeRateSatPerVb)) {
      return fail('PSBT_FEE_MISMATCH');
    }
  }
  if (isTransfer) {
    const vsize = forgeKeyPathVsize({ inputCount: inputs.length, outputs, sighashType });
    if (p.feeSat !== exactFeeSat(vsize, p.transfer.feeRateSatPerVb)) {
      return fail('PSBT_FEE_MISMATCH');
    }
  }
  if (isRuneTransfer) {
    const vsize = forgeKeyPathVsize({ inputCount: inputs.length, outputs, sighashType });
    if (p.feeSat !== exactFeeSat(vsize, p.runeTransfer.feeRateSatPerVb)) {
      return fail('PSBT_FEE_MISMATCH');
    }
  }
  if (typeof p.nonce !== 'string' || !/^[A-Za-z0-9_-]{16,128}$/.test(p.nonce)) return fail('PSBT_BAD_NONCE');
  if (!Number.isSafeInteger(p.expiresAt)) return fail('PSBT_BAD_EXPIRY');
  if (p.expiresAt <= now) return fail('PAYLOAD_EXPIRED');
  if ((isForge || isTransfer || isMarket || isRuneTransfer) && p.expiresAt > now + 10 * 60 * 1000) return fail('PSBT_EXPIRY_TOO_FAR');
  const amtStr = (v) => (v === undefined || v === null ? null : String(v));
  const forge = isForge ? {
    action: p.forge.action,
    name: p.forge.name ?? null,
    symbol: p.forge.symbol ?? null,
    divisibility: p.forge.divisibility ?? null,
    premine: amtStr(p.forge.premine),
    terms: p.forge.terms ? {
      cap: amtStr(p.forge.terms.cap), amount: amtStr(p.forge.terms.amount),
      heightStart: amtStr(p.forge.terms.heightStart),
      heightEnd: amtStr(p.forge.terms.heightEnd),
      offsetStart: amtStr(p.forge.terms.offsetStart),
      offsetEnd: amtStr(p.forge.terms.offsetEnd),
    } : null,
    turbo: p.forge.turbo === true,
    runeId: p.forge.runeId ?? null,
    runestoneScriptHex: (p.forge.action === 'etch' || p.forge.action === 'mint')
      ? outputs[0].dataHex : null,
    contentType: p.forge.contentType ?? null, contentHash: p.forge.contentHash ?? null,
    destination: p.forge.destination
      ?? outputs.find((o) => o.role === 'destination')?.address ?? null,
    phase: p.forge.phase ?? null,
    payloadBase64: p.forge.payloadBase64 ?? null,
    payloadBytes: p.forge.payloadBytes ?? null,
    postageSat: p.forge.postageSat ?? 330,
    feeRateSatPerVb: p.forge.feeRateSatPerVb ?? null,
    serviceFeeSat: p.forge.serviceFeeSat ?? null,
    serviceFeeRecipient: p.forge.serviceFeeRecipient ?? null,
  } : null;
  // Canonical bytes bind the payload by its sha256 + length (the
  // signer re-hashes the exact bytes), never by embedding up to
  // 87 KB of base64 in a string returned to the requesting site.
  const transfer = isTransfer ? {
    destination: p.transfer.destination,
    amountSat: p.transfer.amountSat,
    feeRateSatPerVb: p.transfer.feeRateSatPerVb,
  } : null;
  const runeTransfer = isRuneTransfer ? {
    runeId: p.runeTransfer.runeId,
    amount: p.runeTransfer.amount,
    name: p.runeTransfer.name ?? null,
    destination: p.runeTransfer.destination,
    feeRateSatPerVb: p.runeTransfer.feeRateSatPerVb,
    postageSat: FORGE_POSTAGE_SAT,
    runeChangeSat: outputs.some((o) => o.role === 'rune-change')
      ? FORGE_POSTAGE_SAT : 0,
    runestoneScriptHex: outputs[0].dataHex,
  } : null;
  const market = isMarket ? {
    action: p.market.action,
    asset: {
      kind: p.market.asset.kind, id: p.market.asset.id,
      name: p.market.asset.name ?? null,
      txid: p.market.asset.txid, vout: p.market.asset.vout,
      amountSat: p.market.asset.amountSat,
      runeId: p.market.asset.runeId ?? null,
      runeAmount: p.market.asset.runeAmount ?? null,
    },
    seller: p.market.seller,
    buyer: p.market.buyer ?? null,
    priceSat: p.market.priceSat,
    marketFeeSat: p.market.marketFeeSat,
    marketFeeRecipient: p.market.marketFeeRecipient,
    listingExpiresAt: p.market.listingExpiresAt ?? null,
    listingId: p.market.listingId ?? null,
    sellerSigHex: p.market.sellerSigHex ?? null,
    feeRateSatPerVb: p.market.feeRateSatPerVb ?? null,
    runestoneScriptHex: outputs.find((o) => o.role === 'opreturn')?.dataHex ?? null,
    // Buy: exact total the buyer pays (price + market fee + network
    // fee; asset/dummy postage returns to the buyer in output 0).
    // List: price + market fee, network fee added by the buyer.
    totalSat: p.market.action === 'cancel' ? null
      : p.market.priceSat + p.market.marketFeeSat
        + (p.market.action === 'buy' ? p.feeSat : 0),
  } : null;
  const canonicalForge = forge ? { ...forge, payloadBase64: undefined } : null;
  const canonical = JSON.stringify({ v: p.version, chainId: p.chainId,
    forge: canonicalForge, transfer, market, runeTransfer, sighashType,
    inputs: inputs.map((i) => [i.txid, i.vout, i.amountSat, i.address,
      i.inscribed, i.locked, i.role, i.sighashType]),
    outputs: outputs.map((o) => [o.role, o.address, o.amountSat, o.dataHex]),
    feeSat: p.feeSat, nonce: p.nonce, expiresAt: p.expiresAt });
  const protectedInputs = inputs.filter((i) => i.inscribed || i.locked);
  const change = outputs.find((o) => o.role === 'change') ?? null;
  const sighashLabel = isMarket && market.action === 'list'
    ? 'SINGLE|ANYONECANPAY (0x83, seller signature commits ONLY to the price output to the seller; a buyer completes the sale)'
    : isMarket && market.action === 'buy'
    ? 'DEFAULT (0x00, your signature commits to all inputs/outputs; seller input carries their SINGLE|ANYONECANPAY 0x83 signature, verified by this wallet)'
    : isMarket
    ? 'BIP340 ownership proof (no transaction is signed)'
    : sighashType === 0 ? 'DEFAULT (0x00, commits to all inputs/outputs)'
    : 'ALL (0x01, commits to all inputs/outputs)';
  const kat = (sat) => (sat / 1e8).toFixed(8) + ' KAT (' + sat + ' Katoshi)';
  const marketLines = market ? [
    'MARKET ' + market.action.toUpperCase()
      + ' — KAT TESTNET ONLY (tkat1, no real funds)',
    'Asset: ' + market.asset.kind + ' ' + market.asset.id
      + (market.asset.name ? ' (' + market.asset.name + ')' : '')
      + (market.asset.kind === 'rune'
        ? ' amount ' + market.asset.runeAmount + ' (raw units)' : '')
      + ' at ' + market.asset.txid + ':' + market.asset.vout
      + ' (' + market.asset.amountSat + ' Katoshi postage)',
    'Price: ' + kat(market.priceSat) + ' to seller ' + market.seller,
    'Market fee (1.5%): ' + kat(market.marketFeeSat)
      + ' to ' + market.marketFeeRecipient,
    ...(market.action === 'buy' ? [
      'Buyer: ' + market.buyer + ' (you)',
      'Network fee: ' + kat(p.feeSat) + ' at '
        + market.feeRateSatPerVb + ' Katoshi/vB',
      'TOTAL you pay: ' + kat(market.totalSat)
        + ' (price + market fee + network fee)',
      'Asset output returns to you with dummy+postage '
        + outputs[0].amountSat + ' Katoshi; change '
        + (change ? change.amountSat + ' Katoshi back to you' : 'none'),
      'Seller signature (0x83) is verified by this wallet before signing',
      'Listing expires: ' + new Date(market.listingExpiresAt).toISOString(),
    ] : market.action === 'list' ? [
      'Buyer will pay: ' + kat(market.totalSat)
        + ' (price + market fee) plus the network fee',
      'Signing creates a listing: any buyer who completes it pays '
        + 'the price to you and receives the asset. Your signature '
        + 'commits only to the price output.',
      'Listing expires (portal policy): '
        + new Date(market.listingExpiresAt).toISOString()
        + ' — the signature itself stays valid on-chain while the '
        + 'asset UTXO is unspent; cancel or move the asset to revoke',
    ] : [
      'Cancel listing ' + market.listingId
        + ': signing a BIP340 ownership proof only — no transaction, '
        + 'no funds move. The portal removes the listing; the '
        + 'original listing signature stays valid on-chain while the '
        + 'asset UTXO is unspent, so move the asset to fully revoke.',
    ]),
  ] : [];
  const summary = [
    ...(forge ? ['FORGE ' + forge.action.toUpperCase() + ' — KAT TESTNET ONLY (tkat1, no real funds)',
      forge.action === 'etch'
        ? 'Forge a KatRune (etch): ' + forge.name
          + (forge.symbol ? ' symbol ' + forge.symbol : '')
          + ' divisibility ' + (forge.divisibility ?? 0)
          + ' premine ' + (forge.premine ?? '0')
          + (forge.terms ? ' mint terms: cap ' + (forge.terms.cap ?? 'none')
            + ' amount ' + (forge.terms.amount ?? 'none')
            + ' height ' + (forge.terms.heightStart ?? 'open') + '..'
            + (forge.terms.heightEnd ?? 'open')
            + ' offset ' + (forge.terms.offsetStart ?? 'open') + '..'
            + (forge.terms.offsetEnd ?? 'open') : ' no mint terms')
          + (forge.turbo ? ' turbo' : '')
          + ' postage ' + forge.postageSat + ' Katoshi to your wallet (KatRune-bearing)'
          + ' service fee 0.001 KAT (' + forge.serviceFeeSat + ' Katoshi) to '
          + forge.serviceFeeRecipient
          + ' network fee rate ' + forge.feeRateSatPerVb + ' Katoshi/vB'
          + ' single-tx testnet etch (no name-commitment tx; indexer-enforced uniqueness)'
        : forge.action === 'mint'
        ? 'Mint KatRune id: ' + forge.runeId
          + ' postage ' + forge.postageSat + ' Katoshi to your wallet (KatRune-bearing)'
          + ' no service fee; network fee rate ' + forge.feeRateSatPerVb + ' Katoshi/vB'
        : 'Inscribe ' + forge.phase.toUpperCase() + ': ' + forge.contentType
          + ' ' + forge.payloadBytes + ' bytes content sha256 ' + forge.contentHash
          + (forge.name ? ' name ' + forge.name : '')
          + ' postage ' + forge.postageSat + ' Katoshi reveal fee rate '
          + forge.feeRateSatPerVb + ' Katoshi/vB',
      ...(forge.action === 'inscribe' && forge.phase === 'commit'
        ? ['Commit address: derived in this wallet from your key + exact payload (shown after prepare)']
        : []),
      'Destination: ' + forge.destination]
      : transfer ? ['SEND KAT — KAT TESTNET ONLY (tkat1, no real funds)',
        'Send ' + transfer.amountSat + ' Katoshi (' + (transfer.amountSat / 1e8).toFixed(8)
          + ' KAT) to ' + transfer.destination,
        'Network fee rate ' + transfer.feeRateSatPerVb + ' Katoshi/vB']
      : runeTransfer ? ['SEND KATRUNES — KAT TESTNET ONLY (tkat1, no real funds)',
        'Send ' + runeTransfer.amount + ' raw units of KatRune '
          + (runeTransfer.name ? runeTransfer.name + ' ' : '')
          + '(' + runeTransfer.runeId + ') to ' + runeTransfer.destination,
        'Destination postage ' + runeTransfer.postageSat + ' Katoshi'
          + (runeTransfer.runeChangeSat
            ? '; KatRune change (remainder/other KatRunes) returns to you with '
              + runeTransfer.runeChangeSat + ' Katoshi postage'
            : '; no KatRune remainder'),
        'Network fee rate ' + runeTransfer.feeRateSatPerVb + ' Katoshi/vB']
      : market ? marketLines
      : ['Chain: ' + p.chainId]),
    ...inputs.map((i, n) => 'Input ' + (n + 1) + ': ' + i.txid + ':' + i.vout
      + ' ' + i.amountSat + ' Katoshi' + (i.address ? ' from ' + i.address : '')
      + (i.role ? ' [' + i.role + ']' : '')
      + (i.inscribed ? ' [INSCRIBED]' : '') + (i.locked ? ' [LOCKED]' : '')),
    ...outputs.map((o) => o.role === 'opreturn'
      ? 'OP_RETURN: ' + (o.dataHex.length / 2) + ' bytes data ' + o.dataHex.slice(0, 64)
        + (o.dataHex.length > 64 ? '…' : '') + ' (0 Katoshi)'
      : o.role === 'commit'
        ? 'Commit output: ' + o.amountSat
          + ' Katoshi to wallet-derived inscription commit address (postage + reveal fee reserve)'
        : o.role === 'forge-fee'
          ? 'FORGE service fee: ' + o.amountSat + ' Katoshi to ' + o.address
          : (o.role === 'change' ? 'Change: '
            : o.role === 'destination' ? 'Destination output: '
            : o.role === 'asset' ? 'Asset output: '
            : o.role === 'seller-payment' ? 'Seller payment: '
            : o.role === 'market-fee' ? 'Market fee: '
            : o.role === 'rune-change' ? 'KatRune change: ' : 'Send ')
          + o.amountSat + ' Katoshi to ' + o.address),
    ...(forge && !change ? ['Change: none (all value to destination/fee)'] : []),
    (isMarket ? 'Network fee: ' : 'Fee: ') + p.feeSat + ' Katoshi',
    'Inputs: ' + inputs.length + ' totalling ' + inSum + ' Katoshi',
    'Sighash: ' + sighashLabel,
    ...(protectedInputs.length && !isMarket && !isRuneTransfer
      ? ['WARNING: ' + protectedInputs.length + ' inscribed/locked UTXO(s) in inputs'] : []),
    'Expires: ' + new Date(p.expiresAt).toISOString()].join('\n');
  return { ok: true, canonical, summary, feeSat: p.feeSat,
    fields: { nonce: p.nonce, expiresAt: p.expiresAt, summary, chainId: p.chainId,
      version: p.version, forge, sighashType, sighashLabel,
      inputs, outputs, feeSat: p.feeSat, inSumSat: inSum, outSumSat: outSum,
      changeSat: change ? change.amountSat : 0,
      changeAddress: change ? change.address : null,
      destination: forge ? forge.destination
        : transfer ? transfer.destination
        : runeTransfer ? runeTransfer.destination
        : market ? (market.buyer ?? market.seller) : null,
      transfer, market, runeTransfer,
      protectedInputCount: protectedInputs.length } };
}
