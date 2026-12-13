// Deterministic PSBT serializer for regtest test vectors ONLY. Production
// PSBT creation belongs to the node/wallet core under audit; this exists so
// the parsing barrier can be fuzzed against exact byte structures.
import { fromHex } from './hash.js';

const concat = (parts) => { const out = new Uint8Array(parts.reduce((a,p)=>a+p.length,0));
  let o=0; for (const p of parts) { out.set(p,o); o+=p.length; } return out; };
const u32le = (v) => new Uint8Array([v&255,(v>>8)&255,(v>>16)&255,(v>>24)&255]);
const i64le = (v) => { const out=new Uint8Array(8); let n=BigInt(v);
  for (let i=0;i<8;i++){ out[i]=Number(n&255n); n>>=8n; } return out; };
const compact = (v) => v < 0xfd ? new Uint8Array([v])
  : v <= 0xffff ? new Uint8Array([0xfd, v&255, (v>>8)&255])
  : concat([new Uint8Array([0xfe]), u32le(v)]);
const varBytes = (b) => concat([compact(b.length), b]);
const kv = (key, value) => concat([varBytes(key), varBytes(value)]);
const SEP = new Uint8Array([0]);

export function buildTx({ version=2, inputs, outputs, locktime=0 }) {
  return concat([u32le(version), compact(inputs.length),
    ...inputs.map((i) => concat([
      [...fromHex(i.prevTxid)].reverse(), u32le(i.vout),
      varBytes(i.scriptSig ?? new Uint8Array(0)), u32le(i.sequence ?? 0xfffffffd)])),
    compact(outputs.length),
    ...outputs.map((o) => concat([i64le(o.valueSat), varBytes(o.script)])),
    u32le(locktime)]);
}
const derivationEntry = (type, d) => kv(
  concat([new Uint8Array([type]), d.pubkey]),
  concat([fromHex(d.fingerprint), ...d.path.map(u32le)]));

/** inputs: [{prevTxid,vout,sequence?,utxo:{valueSat,script},nonWitnessTx?,
 *   redeemScript?,witnessScript?,sighash?,derivations?}]
 *  outputs: [{valueSat,script,derivations?,redeemScript?,witnessScript?}] */
export function buildPsbt({ inputs, outputs, version=2, locktime=0, psbtVersion=null }) {
  const unsigned = buildTx({ version, locktime, outputs,
    inputs: inputs.map((i) => ({ prevTxid:i.prevTxid, vout:i.vout, sequence:i.sequence })) });
  const global = [kv(new Uint8Array([0x00]), unsigned)];
  if (psbtVersion !== null) global.push(kv(new Uint8Array([0xfb]), u32le(psbtVersion)));
  const inMaps = inputs.map((i) => {
    const e = [];
    if (i.nonWitnessTx) e.push(kv(new Uint8Array([0x00]), i.nonWitnessTx));
    if (i.utxo) e.push(kv(new Uint8Array([0x01]),
      concat([i64le(i.utxo.valueSat), varBytes(i.utxo.script)])));
    if (i.sighash !== undefined) e.push(kv(new Uint8Array([0x03]), u32le(i.sighash)));
    if (i.redeemScript) e.push(kv(new Uint8Array([0x04]), i.redeemScript));
    if (i.witnessScript) e.push(kv(new Uint8Array([0x05]), i.witnessScript));
    for (const d of i.derivations ?? []) e.push(derivationEntry(0x06, d));
    return concat([...e, SEP]);
  });
  const outMaps = outputs.map((o) => {
    const e = [];
    if (o.redeemScript) e.push(kv(new Uint8Array([0x00]), o.redeemScript));
    if (o.witnessScript) e.push(kv(new Uint8Array([0x01]), o.witnessScript));
    for (const d of o.derivations ?? []) e.push(derivationEntry(0x02, d));
    return concat([...e, SEP]);
  });
  return concat([new Uint8Array([0x70,0x73,0x62,0x74,0xff]),
    ...global, SEP, ...inMaps, ...outMaps]);
}
export const script = {
  p2wpkh: (program20) => concat([new Uint8Array([0x00,0x14]), program20]),
  p2wsh: (program32) => concat([new Uint8Array([0x00,0x20]), program32]),
  p2tr: (program32) => concat([new Uint8Array([0x51,0x20]), program32]),
  p2pkh: (hash20) => concat([new Uint8Array([0x76,0xa9,0x14]), hash20, new Uint8Array([0x88,0xac])]),
  p2sh: (hash20) => concat([new Uint8Array([0xa9,0x14]), hash20, new Uint8Array([0x87])]),
};
