// Structured PSBT packet barrier for the extension signing path.
// kat_signPsbt is the ONLY signing method: every request is validated
// here (value conservation, chain allowlist, expiry, nonce) and the
// human summary is derived from the packet itself, so the user approves
// exactly what is signed. No blind message/transaction signing exists.
export const PSBT_PACKET_CHAINS = Object.freeze(['kat-regtest', 'kat-testnet']);
const HEX64 = /^[0-9a-f]{64}$/;
const fail = (error) => ({ ok: false, error });
export function validatePsbtPacket(p, now = Date.now()) {
  if (!p || typeof p !== 'object' || Array.isArray(p)) return fail('PSBT_BAD_PACKET');
  const allowed = new Set(['version','chainId','inputs','outputs','feeSat','nonce','expiresAt']);
  for (const k of Object.keys(p)) if (!allowed.has(k)) return fail('PSBT_UNKNOWN_FIELD');
  if (p.version !== 1) return fail('PSBT_BAD_VERSION');
  if (!PSBT_PACKET_CHAINS.includes(p.chainId)) return fail('PSBT_CHAIN_NOT_ALLOWED');
  if (!Array.isArray(p.inputs) || p.inputs.length < 1 || p.inputs.length > 100) return fail('PSBT_BAD_INPUTS');
  if (!Array.isArray(p.outputs) || p.outputs.length < 1 || p.outputs.length > 100) return fail('PSBT_BAD_OUTPUTS');
  let inSum = 0, outSum = 0; const seen = new Set();
  for (const i of p.inputs) {
    // Optional inscribed/locked flags mark protected collectible UTXOs;
    // they are part of the canonical bytes the user approves.
    const keys = i && typeof i === 'object' ? Object.keys(i).sort().join(',') : '';
    if (!i || typeof i !== 'object'
      || !['amountSat,txid,vout', 'amountSat,inscribed,txid,vout',
        'amountSat,locked,txid,vout', 'amountSat,inscribed,locked,txid,vout'].includes(keys)
      || (i.inscribed !== undefined && i.inscribed !== true)
      || (i.locked !== undefined && i.locked !== true)
      || !HEX64.test(i.txid ?? '') || !Number.isInteger(i.vout) || i.vout < 0 || i.vout > 100000
      || !Number.isSafeInteger(i.amountSat) || i.amountSat <= 0) return fail('PSBT_BAD_INPUT');
    const op = i.txid + ':' + i.vout;
    if (seen.has(op)) return fail('PSBT_DUPLICATE_INPUT');
    seen.add(op); inSum += i.amountSat;
  }
  for (const o of p.outputs) {
    if (!o || typeof o !== 'object' || Object.keys(o).sort().join(',') !== 'address,amountSat'
      || typeof o.address !== 'string' || !/^[A-Za-z0-9:_-]{8,128}$/.test(o.address)
      || !Number.isSafeInteger(o.amountSat) || o.amountSat <= 0) return fail('PSBT_BAD_OUTPUT');
    outSum += o.amountSat;
  }
  if (!Number.isSafeInteger(p.feeSat) || p.feeSat < 0) return fail('PSBT_BAD_FEE');
  if (inSum !== outSum + p.feeSat) return fail('PSBT_VALUE_MISMATCH');
  if (typeof p.nonce !== 'string' || !/^[A-Za-z0-9_-]{16,128}$/.test(p.nonce)) return fail('PSBT_BAD_NONCE');
  if (!Number.isSafeInteger(p.expiresAt)) return fail('PSBT_BAD_EXPIRY');
  if (p.expiresAt <= now) return fail('PAYLOAD_EXPIRED');
  const canonical = JSON.stringify({ v:1, chainId:p.chainId,
    inputs:p.inputs.map(i=>[i.txid,i.vout,i.amountSat,i.inscribed===true,i.locked===true]),
    outputs:p.outputs.map(o=>[o.address,o.amountSat]),
    feeSat:p.feeSat, nonce:p.nonce, expiresAt:p.expiresAt });
  const protectedInputs = p.inputs.filter((i) => i.inscribed === true || i.locked === true);
  const summary = ['Chain: '+p.chainId,
    ...p.outputs.map(o=>'Send '+o.amountSat+' sat to '+o.address),
    'Fee: '+p.feeSat+' sat',
    'Inputs: '+p.inputs.length+' totalling '+inSum+' sat',
    ...(protectedInputs.length
      ? ['WARNING: '+protectedInputs.length+' inscribed/locked UTXO(s) in inputs'] : []),
    'Expires: '+new Date(p.expiresAt).toISOString()].join('\n');
  return { ok:true, canonical, summary, feeSat:p.feeSat,
    fields:{ nonce:p.nonce, expiresAt:p.expiresAt, summary, chainId:p.chainId,
      inputs:p.inputs.map((i) => ({ txid:i.txid, vout:i.vout, amountSat:i.amountSat,
        inscribed:i.inscribed === true, locked:i.locked === true })),
      outputs:p.outputs.map((o) => ({ address:o.address, amountSat:o.amountSat })),
      feeSat:p.feeSat, inSumSat:inSum, outSumSat:outSum,
      protectedInputCount:protectedInputs.length } };
}
