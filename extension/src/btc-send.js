// Bitcoin Testnet send (network selector, 2026-12-26): coin
// selection + BIP341 key-path signing for the wallet's own tb1p
// address. TESTNET ONLY — mainnet (bc1) destinations are rejected,
// and the only signer that can be passed in is the coin-1 tb
// signer from kat-core createTaprootSigner (no mainnet signer
// exists). UTXOs come from Esplora for THIS network only; nothing
// here touches KAT UTXOs. Ordinals/Runes on Bitcoin Testnet are
// NOT INDEXED by this wallet (no indexer configured) — plain tBTC
// sends use confirmed UTXOs only, and the review screen says so.
import { forgeSighashes } from './forge-psbt.js';
import { decodeKatTaprootAddress } from './psbt-packet.js';

export const BTC_DUST_SAT = 330;
const hexOf = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const bytesOfHex = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out;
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

// --- generic segwit decode for tb destinations (v1 taproot via
// the existing checksum-verified decoder; v0 P2WPKH bech32 here) ---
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
export function decodeTbSegwitScript(address) {
  if (typeof address !== 'string') return null;
  const tr = decodeKatTaprootAddress(address, 'tb');
  if (tr) return concat(new Uint8Array([0x51, 0x20]), tr);
  // v0 P2WPKH: tb1q + 20-byte program, bech32 (const 1).
  if (!address.startsWith('tb1q') || address.length !== 42) return null;
  const data = [];
  for (const c of address.slice(3)) {
    const v = BECH32.indexOf(c);
    if (v < 0) return null;
    data.push(v);
  }
  if (data[0] !== 0) return null;
  if (bech32Polymod([...hrpExpand('tb'), ...data]) !== 1) return null;
  const payload = data.slice(1, -6);
  let acc = 0, bits = 0; const program = [];
  for (const v of payload) {
    acc = (acc << 5) | v; bits += 5;
    while (bits >= 8) { bits -= 8; program.push((acc >> bits) & 0xff); }
  }
  if (bits >= 5 || ((acc << (8 - bits)) & 0xff) !== 0) return null;
  if (program.length !== 20) return null;
  return concat(new Uint8Array([0x00, 0x14]), new Uint8Array(program));
}
export const isBtcTestnetDestination = (a) => decodeTbSegwitScript(a) !== null;

function keyPathVsize(inputCount, outputScripts) {
  const varintLen = (n) => (n < 0xfd ? 1 : n <= 0xffff ? 3 : 5);
  let nonWitness = 4 + varintLen(inputCount) + inputCount * 41
    + varintLen(outputScripts.length) + 4;
  for (const s of outputScripts) nonWitness += 8 + varintLen(s.length) + s.length;
  const witness = 2 + inputCount * (1 + 1 + 64);
  return Math.ceil((nonWitness * 4 + witness) / 4);
}
const exactFeeSat = (vsize, rate) => Math.ceil(vsize * rate - 1e-9);

// Build (unsigned) + review facts. Throws Error with .code/.detail
// like transfer.js so the background can surface exact refusals.
export function buildBtcTestnetSend({
  account, destination, amountSat, feeRateSatPerVb = 1, utxos,
} = {}) {
  const fail = (code, detail) => {
    const e = new Error(code); e.code = code; e.detail = detail; return e;
  };
  if (!decodeKatTaprootAddress(account ?? '', 'tb')) {
    throw fail('BTC_BAD_INPUT_ADDRESS', 'sender is not a tb1p testnet account');
  }
  if (typeof destination === 'string' && destination.startsWith('bc1')) {
    throw fail('BTC_MAINNET_ADDRESS_REJECTED',
      'bc1 mainnet address — Bitcoin TESTNET only in this build, nothing sent');
  }
  const destScript = decodeTbSegwitScript(destination ?? '');
  if (!destScript) {
    throw fail('BTC_BAD_DESTINATION',
      'destination must be a checksum-valid tb1p or tb1q testnet address');
  }
  if (!Number.isSafeInteger(amountSat) || amountSat < BTC_DUST_SAT) {
    throw fail('BTC_BAD_AMOUNT', 'amount must be at least 330 sat (0.00000330 tBTC)');
  }
  if (typeof feeRateSatPerVb !== 'number' || !Number.isFinite(feeRateSatPerVb)
      || feeRateSatPerVb <= 0 || feeRateSatPerVb > 1000) {
    throw fail('BTC_BAD_FEE_RATE', 'fee rate must be 0.1–1000 sat/vB');
  }
  const ownScript = concat(new Uint8Array([0x51, 0x20]),
    decodeKatTaprootAddress(account, 'tb'));
  const pool = (Array.isArray(utxos) ? utxos : [])
    .filter((u) => u && /^[0-9a-f]{64}$/.test(u.txid ?? '')
      && Number.isInteger(u.vout) && u.vout >= 0
      && Number.isSafeInteger(u.valueSat) && u.valueSat > 0
      && u.confirmed === true)
    .sort((a, b) => b.valueSat - a.valueSat
      || (a.txid + ':' + a.vout).localeCompare(b.txid + ':' + b.vout));
  const inputs = [];
  let inSum = 0;
  for (const u of pool) {
    inputs.push(u); inSum += u.valueSat;
    const feeC = exactFeeSat(keyPathVsize(inputs.length,
      [destScript, ownScript]), feeRateSatPerVb);
    const change = inSum - amountSat - feeC;
    if (change >= BTC_DUST_SAT) {
      return { account, destination, amountSat, feeRateSatPerVb,
        inputs: inputs.map((x) => ({ txid: x.txid, vout: x.vout,
          amountSat: x.valueSat })),
        outputs: [{ role: 'payment', address: destination, amountSat },
          { role: 'change', address: account, amountSat: change }],
        changeSat: change, feeSat: feeC,
        vsize: keyPathVsize(inputs.length, [destScript, ownScript]) };
    }
    const feeN = exactFeeSat(keyPathVsize(inputs.length, [destScript]),
      feeRateSatPerVb);
    if (inSum === amountSat + feeN) {
      return { account, destination, amountSat, feeRateSatPerVb,
        inputs: inputs.map((x) => ({ txid: x.txid, vout: x.vout,
          amountSat: x.valueSat })),
        outputs: [{ role: 'payment', address: destination, amountSat }],
        changeSat: 0, feeSat: feeN,
        vsize: keyPathVsize(inputs.length, [destScript]) };
    }
  }
  const spendable = pool.reduce((s, u) => s + u.valueSat, 0);
  throw fail('BTC_INSUFFICIENT_FUNDS',
    'confirmed spendable ' + spendable + ' sat on Bitcoin Testnet, need '
    + amountSat + ' sat + network fee; unconfirmed UTXOs are not spent '
    + 'and KAT UTXOs are never mixed in — nothing sent');
}

// Sign a built send with the tb signer closure; returns final tx
// hex + txid. The signer address must equal the send account.
export async function signBtcTestnetSend(built, signer) {
  if (!signer || signer.address !== built.account
      || typeof signer.signSchnorr !== 'function') {
    throw new Error('BTC_SIGNER_UNAVAILABLE');
  }
  const signerScript = concat(new Uint8Array([0x51, 0x20]),
    bytesOfHex(signer.outputKeyHex));
  const outputScripts = built.outputs.map((o) => o.role === 'change'
    ? signerScript : decodeTbSegwitScript(o.address));
  if (outputScripts.some((s) => !s)) throw new Error('BTC_BAD_OUTPUT');
  const fields = { inputs: built.inputs, outputs: built.outputs, sighashType: 0 };
  const unsignedTx = concat(
    u32le(2), varint(built.inputs.length),
    ...built.inputs.map((i) => concat(bytesOfHex(i.txid).reverse(),
      u32le(i.vout), new Uint8Array([0x00]), u32le(0xfffffffd))),
    varint(built.outputs.length),
    ...built.outputs.map((o, n) => concat(u64le(o.amountSat),
      varBytes(outputScripts[n]))),
    u32le(0));
  const sighashes = await forgeSighashes(fields, signerScript, outputScripts);
  const sigs = [];
  for (const sighash of sighashes) {
    const sigHex = await signer.signSchnorr(sighash);
    if (!/^[0-9a-f]{128}$/.test(sigHex ?? '')) throw new Error('SIGNER_BAD_OUTPUT');
    sigs.push(bytesOfHex(sigHex));
  }
  const tx = concat(
    u32le(2), new Uint8Array([0x00, 0x01]), varint(built.inputs.length),
    ...built.inputs.map((i) => concat(bytesOfHex(i.txid).reverse(),
      u32le(i.vout), new Uint8Array([0x00]), u32le(0xfffffffd))),
    varint(built.outputs.length),
    ...built.outputs.map((o, n) => concat(u64le(o.amountSat),
      varBytes(outputScripts[n]))),
    ...sigs.map((sig) => concat(new Uint8Array([0x01]), varBytes(sig))),
    u32le(0));
  const txid = hexOf((await sha256(await sha256(unsignedTx))).reverse());
  return Object.freeze({ txHex: hexOf(tx), txid,
    destination: built.destination, amountSat: built.amountSat,
    feeSat: built.feeSat, vsize: built.vsize,
    feeRateSatPerVb: built.feeRateSatPerVb, changeSat: built.changeSat,
    network: 'btcTest', testnetOnly: true });
}
