// Immutable PSBT parsing & verification barrier (BIP-174 v0, strict subset).
// Deterministic, zero loose parsing: magic, canonical compact sizes, exact
// lengths, duplicate/unknown keys, standard ScriptPubKeys only, semantic
// UTXO/output mapping, fee + change-derivation verification, chain-ID domain
// separation. Any anomaly throws PsbtParseError — callers MUST fail closed
// (block HAL, latch halt, Nexus treasury stasis). Display model is plain
// text only (asset, satoshis, address) — never raw hex scripts/bytes — and
// is bound to the exact PSBT bytes + chainId by hash; a single-bit shift
// after render aborts signing.
import { sha256, sha256d, hash160, toHex, fromHex } from './hash.js';

export class PsbtParseError extends Error {
  constructor(code) { super(code); this.name = 'PsbtParseError'; this.code = code; }
}
const die = (code) => { throw new PsbtParseError(code); };

export const PSBT_CHAINS = Object.freeze({
  'kat-regtest': Object.freeze({ hrp: 'katrt', p2pkhVersion: 0x6f, p2shVersion: 0xc4 }),
  'kat-testnet': Object.freeze({ hrp: 'katt', p2pkhVersion: 0x6f, p2shVersion: 0xc4 }),
});
const MAX_PSBT_BYTES = 512 * 1024;
const MAX_IO = 256;
const MAX_MONEY_SAT = 21_000_000 * 100_000_000;
const DUST_SAT = Object.freeze({ P2PKH: 546, P2SH: 546, P2WPKH: 294, P2WSH: 330, P2TR: 330 });

class Reader {
  constructor(bytes) { this.b = bytes; this.pos = 0; }
  get remaining() { return this.b.length - this.pos; }
  take(n, code = 'PSBT_TRUNCATED') {
    if (!Number.isSafeInteger(n) || n < 0 || n > this.remaining) die(code);
    const out = this.b.subarray(this.pos, this.pos + n); this.pos += n; return out;
  }
  u8() { return this.take(1)[0]; }
  u32le() { const b = this.take(4); return (b[0] | (b[1]<<8) | (b[2]<<16) | (b[3]<<24)) >>> 0; }
  i64le() {
    const b = this.take(8); let v = 0n;
    for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(b[i]);
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) die('PSBT_VALUE_OVERFLOW');
    return Number(v);
  }
  compactSize() {
    const first = this.u8();
    if (first < 0xfd) return first;
    if (first === 0xfd) { const b = this.take(2); const v = b[0] | (b[1]<<8);
      if (v < 0xfd) die('PSBT_NONCANONICAL_SIZE'); return v; }
    if (first === 0xfe) { const v = this.u32le();
      if (v < 0x10000) die('PSBT_NONCANONICAL_SIZE'); return v; }
    const lo = this.u32le(); const hi = this.u32le();
    if (hi !== 0 || lo < 0x100000000 % 0x100000000) die('PSBT_SIZE_OVERFLOW');
    die('PSBT_SIZE_OVERFLOW');
  }
  varBytes(max = MAX_PSBT_BYTES) {
    const len = this.compactSize();
    if (len > max) die('PSBT_FIELD_TOO_LARGE');
    return this.take(len);
  }
  done() { if (this.remaining !== 0) die('PSBT_TRAILING_BYTES'); }
}

const eq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

// ---- standard ScriptPubKey classification (everything else rejected) ----
export function classifyScript(script) {
  const s = script;
  if (s.length === 25 && s[0]===0x76 && s[1]===0xa9 && s[2]===0x14 && s[23]===0x88 && s[24]===0xac)
    return { type: 'P2PKH', program: s.subarray(3, 23) };
  if (s.length === 23 && s[0]===0xa9 && s[1]===0x14 && s[22]===0x87)
    return { type: 'P2SH', program: s.subarray(2, 22) };
  if (s.length === 22 && s[0]===0x00 && s[1]===0x14)
    return { type: 'P2WPKH', program: s.subarray(2, 22) };
  if (s.length === 34 && s[0]===0x00 && s[1]===0x20)
    return { type: 'P2WSH', program: s.subarray(2, 34) };
  if (s.length === 34 && s[0]===0x51 && s[1]===0x20)
    return { type: 'P2TR', program: s.subarray(2, 34) };
  return null; // bare multisig, OP_RETURN, nonstandard opcodes, truncated…
}

// Inner redeem/witness script: single-sig or bounded multisig only.
function classifyInnerScript(script) {
  const single = classifyScript(script);
  if (single && (single.type === 'P2PKH' || single.type === 'P2WPKH')) return { kind: 'single', ...single };
  // m <33B pubkey>... n OP_CHECKMULTISIG, 1<=m<=n<=3, compressed keys only
  const s = script;
  if (s.length >= 37 && s[0] >= 0x51 && s[0] <= 0x53 && s[s.length-1] === 0xae) {
    const m = s[0] - 0x50; const nByte = s[s.length-2];
    if (nByte >= 0x51 && nByte <= 0x53) {
      const n = nByte - 0x50; let pos = 1; let keys = 0;
      while (pos < s.length - 2) {
        if (s[pos] !== 33) return null;
        const key = s.subarray(pos+1, pos+34);
        if (key.length !== 33 || (key[0] !== 0x02 && key[0] !== 0x03)) return null;
        pos += 34; keys++;
      }
      if (pos === s.length - 2 && keys === n && m <= n) {
        const pubkeys = [];
        for (let p = 1; p < s.length - 2; p += 34) pubkeys.push(s.subarray(p + 1, p + 34));
        return { kind: 'multisig', m, n, pubkeys };
      }
    }
  }
  return null;
}

// ---- address encoding (plain-text destination; chain params are model
// values pending KAT chain-parameter confirmation — see report) ----
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function base58check(version, payload) {
  const body = new Uint8Array(1 + payload.length); body[0] = version; body.set(payload, 1);
  const full = new Uint8Array(body.length + 4);
  full.set(body); full.set(sha256d(body).subarray(0, 4), body.length);
  let zeros = 0; while (zeros < full.length && full[zeros] === 0) zeros++;
  let num = 0n; for (const b of full) num = (num << 8n) | BigInt(b);
  let out = ''; while (num > 0n) { out = B58[Number(num % 58n)] + out; num /= 58n; }
  return '1'.repeat(zeros) + out;
}
const BECH32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
function bech32Encode(hrp, version, program) {
  const data = [version];
  let acc = 0, bits = 0;
  for (const b of program) { acc = (acc << 8) | b; bits += 8;
    while (bits >= 5) { bits -= 5; data.push((acc >> bits) & 31); } }
  if (bits > 0) data.push((acc << (5 - bits)) & 31);
  const const_ = version === 0 ? 1 : 0x2bc830a3;
  const hrpExpand = [...[...hrp].map((c) => c.charCodeAt(0) >> 5), 0,
    ...[...hrp].map((c) => c.charCodeAt(0) & 31)];
  const polymod = (vals) => { let chk = 1;
    for (const v of vals) { const top = chk >> 25; chk = ((chk & 0x1ffffff) << 5) ^ v;
      for (let i = 0; i < 5; i++) if ((top >> i) & 1) chk ^= [0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3][i]; }
    return chk; };
  const pm = polymod([...hrpExpand, ...data, 0,0,0,0,0,0]) ^ const_;
  const checksum = [0,1,2,3,4,5].map((i) => (pm >> (5 * (5 - i))) & 31);
  return hrp + '1' + [...data, ...checksum].map((d) => BECH32[d]).join('');
}
export function scriptToAddress(script, chainId) {
  const chain = PSBT_CHAINS[chainId]; if (!chain) die('PSBT_CHAIN_NOT_ALLOWED');
  const c = classifyScript(script); if (!c) die('PSBT_NONSTANDARD_SCRIPT');
  if (c.type === 'P2PKH') return base58check(chain.p2pkhVersion, c.program);
  if (c.type === 'P2SH') return base58check(chain.p2shVersion, c.program);
  if (c.type === 'P2WPKH' || c.type === 'P2WSH') return bech32Encode(chain.hrp, 0, c.program);
  return bech32Encode(chain.hrp, 1, c.program); // P2TR bech32m
}

// ---- unsigned / previous transaction parsing ----
function parseTx(bytes, { unsigned }) {
  const r = new Reader(bytes);
  const version = r.u32le();
  if (version !== 1 && version !== 2) die('PSBT_BAD_TX_VERSION');
  let inputCount = r.compactSize();
  if (inputCount === 0) die(unsigned ? 'PSBT_SEGWIT_MARKER_IN_UNSIGNED' : 'PSBT_TX_NO_INPUTS');
  if (inputCount > MAX_IO) die('PSBT_TOO_MANY_INPUTS');
  const inputs = [];
  for (let i = 0; i < inputCount; i++) {
    const prevTxidLE = r.take(32); const vout = r.u32le();
    const scriptSig = r.varBytes(10000);
    if (unsigned && scriptSig.length !== 0) die('PSBT_UNSIGNED_HAS_SCRIPTSIG');
    const sequence = r.u32le();
    inputs.push({ prevTxid: toHex([...prevTxidLE].reverse()), vout, sequence });
  }
  const outputCount = r.compactSize();
  if (outputCount < 1 || outputCount > MAX_IO) die('PSBT_BAD_OUTPUT_COUNT');
  const outputs = [];
  for (let i = 0; i < outputCount; i++) {
    const valueSat = r.i64le();
    if (valueSat < 0 || valueSat > MAX_MONEY_SAT) die('PSBT_BAD_OUTPUT_VALUE');
    const script = r.varBytes(10000);
    outputs.push({ valueSat, script: new Uint8Array(script) });
  }
  const locktime = r.u32le();
  r.done(); // witness data / trailing bytes in PSBT txs are rejected here
  return { version, inputs, outputs, locktime, byteLength: bytes.length };
}

// ---- PSBT key-value maps ----
function parseMap(r, allowedTypes, what) {
  const entries = new Map();
  for (;;) {
    const keyLen = r.compactSize();
    if (keyLen === 0) break;
    if (keyLen > 1024) die('PSBT_KEY_TOO_LARGE');
    const key = r.take(keyLen);
    const type = key[0];
    if (!allowedTypes.has(type)) die(`PSBT_UNKNOWN_${what}_KEY`);
    const keyId = toHex(key);
    if (entries.has(keyId)) die('PSBT_DUPLICATE_KEY');
    const value = r.varBytes();
    entries.set(keyId, { type, keyData: key.subarray(1), value: new Uint8Array(value) });
  }
  return entries;
}
const byType = (map, type) => [...map.values()].filter((e) => e.type === type);
const one = (map, type, code) => { const v = byType(map, type);
  if (v.length > 1) die(code); return v[0] ?? null; };

function parseDerivation(entry) {
  // keyData = 33B compressed pubkey; value = 4B fingerprint + u32le path
  if (entry.keyData.length !== 33 || (entry.keyData[0] !== 0x02 && entry.keyData[0] !== 0x03))
    die('PSBT_BAD_DERIVATION_KEY');
  const v = entry.value;
  if (v.length < 4 || (v.length - 4) % 4 !== 0 || v.length > 4 + 4 * 10) die('PSBT_BAD_DERIVATION');
  const path = [];
  for (let i = 4; i < v.length; i += 4)
    path.push((v[i] | (v[i+1]<<8) | (v[i+2]<<16) | (v[i+3]<<24)) >>> 0);
  return { fingerprint: toHex(v.subarray(0, 4)), path,
    pubkey: new Uint8Array(entry.keyData) };
}
const HARDENED = 0x80000000;
function checkDerivation(deriv, account) {
  if (!account) return 'unverified';
  if (deriv.fingerprint !== account.masterFingerprint) die('PSBT_DERIVATION_ANOMALY');
  const prefix = account.accountPath; // e.g. [86',3001',0']
  if (deriv.path.length !== prefix.length + 2) die('PSBT_DERIVATION_ANOMALY');
  for (let i = 0; i < prefix.length; i++)
    if (deriv.path[i] !== prefix[i]) die('PSBT_DERIVATION_ANOMALY');
  const branch = deriv.path[prefix.length];
  if (branch !== 0 && branch !== 1) die('PSBT_DERIVATION_ANOMALY');
  if (deriv.path[prefix.length + 1] >= HARDENED) die('PSBT_DERIVATION_ANOMALY');
  return branch === 1 ? 'change' : 'receive';
}

// A derivation entry is a CLAIM about ownership. It is only honoured when
// the claimed pubkey actually controls the script: hash160(pubkey) must
// equal the P2PKH/P2WPKH program (directly or inside the hash-bound
// redeem/witness script), or the pubkey must be a multisig member.
// Otherwise an attacker output carrying the victim fingerprint + change
// path would render as "Change back to your wallet" — silent substitution.
// P2TR derivations are unbindable here (output key is tweaked) and reject.
function bindDerivation(deriv, cls, innerScript) {
  if (cls.type === 'P2PKH' || cls.type === 'P2WPKH') {
    if (!eq(hash160(deriv.pubkey), cls.program))
      die('PSBT_DERIVATION_SCRIPT_MISMATCH');
    return;
  }
  if (cls.type === 'P2TR') die('PSBT_DERIVATION_UNBINDABLE');
  const inner = innerScript ? classifyInnerScript(innerScript) : null;
  if (!inner) die('PSBT_DERIVATION_UNBINDABLE');
  if (inner.kind === 'single') {
    if (!eq(hash160(deriv.pubkey), inner.program))
      die('PSBT_DERIVATION_SCRIPT_MISMATCH');
    return;
  }
  if (!inner.pubkeys.some((k) => eq(k, deriv.pubkey)))
    die('PSBT_DERIVATION_SCRIPT_MISMATCH');
}
function checkDerivations(derivations, account, cls, innerScript) {
  const branches = new Set();
  for (const d of derivations) {
    branches.add(checkDerivation(d, account));
    bindDerivation(d, cls, innerScript);
  }
  // Conflicting claims (change + receive on one output/input) never
  // resolve by last-entry-wins.
  if (branches.size > 1) die('PSBT_DERIVATION_CONFLICT');
  return [...branches][0] ?? null;
}

function witnessVbytes(type) {
  return { P2PKH: 148, P2SH: 91, P2WPKH: 68, P2WSH: 104, P2TR: 58 }[type] ?? 148;
}

/**
 * Parse + semantically verify raw PSBT bytes.
 * opts: { chainId (required, domain separation), account?: {masterFingerprint,
 * accountPath:number[]}, maxFeeRateSatVb = 500 }
 * Throws PsbtParseError on ANY anomaly. Returns frozen analysis + display.
 */
export function parsePsbt(input, opts = {}) {
  const { chainId, account = null, maxFeeRateSatVb = 500 } = opts;
  if (typeof chainId === 'string' && /mainnet/i.test(chainId)) die('PSBT_MAINNET_REJECTED');
  if (!PSBT_CHAINS[chainId]) die('PSBT_CHAIN_NOT_ALLOWED');
  if (!(input instanceof Uint8Array)) die('PSBT_NOT_BYTES');
  if (input.length === 0) die('PSBT_EMPTY');
  if (input.length > MAX_PSBT_BYTES) die('PSBT_OVERSIZED');
  const bytes = new Uint8Array(input); // copy: caller mutation cannot shift parse
  const r = new Reader(bytes);
  const magic = r.take(5, 'PSBT_BAD_MAGIC');
  if (!eq(magic, new Uint8Array([0x70,0x73,0x62,0x74,0xff]))) die('PSBT_BAD_MAGIC');

  const global = parseMap(r, new Set([0x00, 0xfb]), 'GLOBAL');
  const unsignedEntry = one(global, 0x00, 'PSBT_DUP_UNSIGNED_TX');
  if (!unsignedEntry || unsignedEntry.keyData.length !== 0) die('PSBT_NO_UNSIGNED_TX');
  const versionEntry = one(global, 0xfb, 'PSBT_DUP_VERSION');
  if (versionEntry) {
    if (versionEntry.keyData.length !== 0 || versionEntry.value.length !== 4) die('PSBT_BAD_PSBT_VERSION');
    const v = versionEntry.value;
    if (((v[0] | (v[1]<<8) | (v[2]<<16) | (v[3]<<24)) >>> 0) !== 0) die('PSBT_VERSION_UNSUPPORTED');
  }
  const tx = parseTx(unsignedEntry.value, { unsigned: true });

  // Input maps
  const inputMaps = tx.inputs.map(() => parseMap(r,
    new Set([0x00, 0x01, 0x03, 0x04, 0x05, 0x06]), 'INPUT'));
  const outputMaps = tx.outputs.map(() => parseMap(r,
    new Set([0x00, 0x01, 0x02]), 'OUTPUT'));
  r.done();

  // Semantic input analysis: every input mapped to its source UTXO
  const seenOutpoints = new Set();
  let totalIn = 0;
  const inputs = tx.inputs.map((tin, idx) => {
    const op = `${tin.prevTxid}:${tin.vout}`;
    if (seenOutpoints.has(op)) die('PSBT_DUPLICATE_INPUT');
    seenOutpoints.add(op);
    const map = inputMaps[idx];
    const sighash = one(map, 0x03, 'PSBT_DUP_SIGHASH');
    if (sighash) {
      if (sighash.keyData.length !== 0 || sighash.value.length !== 4) die('PSBT_BAD_SIGHASH');
      const v = sighash.value;
      if (((v[0] | (v[1]<<8) | (v[2]<<16) | (v[3]<<24)) >>> 0) !== 1) die('PSBT_SIGHASH_NOT_ALL');
    }
    let utxo = null;
    const nonWitness = one(map, 0x00, 'PSBT_DUP_UTXO');
    if (nonWitness) {
      if (nonWitness.keyData.length !== 0) die('PSBT_BAD_UTXO_KEY');
      const prev = parseTx(nonWitness.value, { unsigned: false });
      const prevTxid = toHex([...sha256d(nonWitness.value)].reverse());
      if (prevTxid !== tin.prevTxid) die('PSBT_UTXO_TXID_MISMATCH');
      if (tin.vout >= prev.outputs.length) die('PSBT_UTXO_VOUT_MISSING');
      utxo = prev.outputs[tin.vout];
    }
    const witness = one(map, 0x01, 'PSBT_DUP_UTXO');
    if (witness) {
      if (witness.keyData.length !== 0) die('PSBT_BAD_UTXO_KEY');
      const wr = new Reader(witness.value);
      const valueSat = wr.i64le();
      const script = new Uint8Array(wr.varBytes(10000));
      wr.done();
      if (utxo && (utxo.valueSat !== valueSat || !eq(utxo.script, script)))
        die('PSBT_UTXO_DISAGREEMENT');
      utxo = { valueSat, script };
    }
    if (!utxo) die('PSBT_INPUT_UTXO_MISSING');
    if (utxo.valueSat <= 0 || utxo.valueSat > MAX_MONEY_SAT) die('PSBT_BAD_UTXO_VALUE');
    const cls = classifyScript(utxo.script);
    if (!cls) die('PSBT_NONSTANDARD_SCRIPT');
    if (cls.type === 'P2TR') die('PSBT_TAPROOT_INPUT_UNSUPPORTED');
    if (witness && cls.type === 'P2PKH') die('PSBT_WITNESS_UTXO_LEGACY');
    // redeem / witness script binding + multisig guard
    const redeem = one(map, 0x04, 'PSBT_DUP_REDEEM');
    const witScript = one(map, 0x05, 'PSBT_DUP_WITNESS_SCRIPT');
    if (cls.type === 'P2SH') {
      if (!redeem || redeem.keyData.length !== 0) die('PSBT_REDEEM_MISSING');
      if (!eq(hash160(redeem.value), cls.program)) die('PSBT_REDEEM_HASH_MISMATCH');
      if (!classifyInnerScript(redeem.value)) die('PSBT_NONSTANDARD_REDEEM');
    } else if (redeem) die('PSBT_UNEXPECTED_REDEEM');
    if (cls.type === 'P2WSH') {
      if (!witScript || witScript.keyData.length !== 0) die('PSBT_WITNESS_SCRIPT_MISSING');
      if (!eq(sha256(witScript.value), cls.program)) die('PSBT_WITNESS_SCRIPT_HASH_MISMATCH');
      if (!classifyInnerScript(witScript.value)) die('PSBT_NONSTANDARD_WITNESS_SCRIPT');
    } else if (witScript) die('PSBT_UNEXPECTED_WITNESS_SCRIPT');
    const derivations = byType(map, 0x06).map(parseDerivation);
    checkDerivations(derivations, account, cls,
      redeem?.value ?? witScript?.value ?? null);
    totalIn += utxo.valueSat;
    if (!Number.isSafeInteger(totalIn)) die('PSBT_VALUE_OVERFLOW');
    return Object.freeze({ prevTxid: tin.prevTxid, vout: tin.vout, sequence: tin.sequence,
      valueSat: utxo.valueSat, scriptType: cls.type,
      address: scriptToAddress(utxo.script, chainId) });
  });

  // Semantic output analysis: destination, dust, change derivation
  let totalOut = 0;
  const inputScripts = new Set(inputs.map((i) => i.address));
  const outputs = tx.outputs.map((tout, idx) => {
    const cls = classifyScript(tout.script);
    if (!cls) die('PSBT_NONSTANDARD_SCRIPT');
    if (tout.valueSat < DUST_SAT[cls.type]) die('PSBT_DUST_OUTPUT');
    const map = outputMaps[idx];
    const redeem = one(map, 0x00, 'PSBT_DUP_REDEEM');
    const witScript = one(map, 0x01, 'PSBT_DUP_WITNESS_SCRIPT');
    if (redeem && (cls.type !== 'P2SH' || redeem.keyData.length !== 0
      || !eq(hash160(redeem.value), cls.program) || !classifyInnerScript(redeem.value)))
      die('PSBT_BAD_OUTPUT_REDEEM');
    if (witScript && (cls.type !== 'P2WSH' || witScript.keyData.length !== 0
      || !eq(sha256(witScript.value), cls.program) || !classifyInnerScript(witScript.value)))
      die('PSBT_BAD_OUTPUT_WITNESS_SCRIPT');
    const derivations = byType(map, 0x02).map(parseDerivation);
    const branch = checkDerivations(derivations, account, cls,
      redeem?.value ?? witScript?.value ?? null);
    let role = branch === 'change' ? 'change'
      : branch === 'receive' ? 'self' : 'payment';
    const address = scriptToAddress(tout.script, chainId);
    // Self-send/change heuristic: paying our own input address without a
    // verified derivation is a derivation anomaly, never silent change.
    if (role === 'payment' && inputScripts.has(address)) {
      if (account) die('PSBT_CHANGE_DERIVATION_MISSING');
      role = 'self-unverified';
    }
    totalOut += tout.valueSat;
    if (!Number.isSafeInteger(totalOut)) die('PSBT_VALUE_OVERFLOW');
    return Object.freeze({ valueSat: tout.valueSat, scriptType: cls.type, address, role });
  });

  const feeSat = totalIn - totalOut;
  if (feeSat < 0) die('PSBT_NEGATIVE_FEE');
  const vsize = tx.byteLength + inputs.reduce((a, i) => a + witnessVbytes(i.scriptType), 0);
  const feeRateSatVb = Math.round((feeSat / vsize) * 100) / 100;
  if (feeRateSatVb > maxFeeRateSatVb) die('PSBT_FEE_RATE_ABSURD');

  const psbtHash = toHex(sha256(bytes));
  const renderHash = toHex(sha256(new TextEncoder().encode(
    `KAT-PSBT-RENDER-v1|${chainId}|${psbtHash}`)));
  const kat = (sat) => `${(sat / 100_000_000).toFixed(8)} KAT`;
  const lines = Object.freeze([
    `Chain: ${chainId}`,
    ...outputs.map((o) => o.role === 'change'
      ? `Change ${o.valueSat} sat (${kat(o.valueSat)}) back to your wallet at ${o.address} (${o.scriptType})`
      : `Send ${o.valueSat} sat (${kat(o.valueSat)}) to ${o.address} (${o.scriptType})`),
    `Fee: ${feeSat} sat (${feeRateSatVb} sat/vB)`,
    `From ${inputs.length} input${inputs.length === 1 ? '' : 's'} totalling ${totalIn} sat`,
    // Replay-relevant fields are shown, never silently approved:
    // locktime/sequence were parsed+returned but absent from display.
    tx.locktime === 0 ? 'Locktime: 0 (no timelock; valid immediately)'
      : `Locktime: ${tx.locktime} (${tx.locktime < 500_000_000
        ? 'not valid before block height ' + tx.locktime
        : 'not valid before ' + new Date(tx.locktime * 1000).toISOString()})`,
    ...inputs.map((i, n) => `Input ${n + 1} sequence: 0x${i.sequence.toString(16).padStart(8, '0')}${
      i.sequence === 0xffffffff ? ' (final; locktime disabled)'
      : i.sequence <= 0xfffffffd ? ' (replace-by-fee signalled)' : ''}`),
  ]);
  return Object.freeze({
    ok: true, chainId, psbtHash, renderHash, txVersion: tx.version, locktime: tx.locktime,
    inputs: Object.freeze(inputs), outputs: Object.freeze(outputs),
    totalInSat: totalIn, totalOutSat: totalOut, feeSat, vsize, feeRateSatVb,
    display: Object.freeze({ lines, renderHash, chainId }),
  });
}

// Render binding: the exact bytes presented at signing must hash to the
// rendered display under the same chain domain. One bit shifted = abort.
export function verifyRenderBinding(bytes, display, chainId) {
  if (!display || typeof display.renderHash !== 'string') die('PSBT_RENDER_MISSING');
  if (display.chainId !== chainId) die('PSBT_RENDER_CHAIN_MISMATCH');
  if (!(bytes instanceof Uint8Array) || bytes.length === 0) die('PSBT_NOT_BYTES');
  const psbtHash = toHex(sha256(bytes));
  const renderHash = toHex(sha256(new TextEncoder().encode(
    `KAT-PSBT-RENDER-v1|${chainId}|${psbtHash}`)));
  let diff = renderHash.length ^ display.renderHash.length;
  for (let i = 0; i < Math.min(renderHash.length, display.renderHash.length); i++)
    diff |= renderHash.charCodeAt(i) ^ display.renderHash.charCodeAt(i);
  if (diff !== 0) die('PSBT_RENDER_BINDING_BROKEN');
  return true;
}
export { fromHex, toHex };
