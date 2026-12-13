// Universal standardized PSBT signing packet (structured model; production
// serialization is audit-gated). Human-readable summary is derived here so the
// user always approves exactly what is signed — no blind signing.
export const HAL_CHAINS = Object.freeze(['kat-regtest', 'kat-testnet']); // mainnet rejected
const HEX64 = /^[0-9a-f]{64}$/;
const fail = (error) => ({ ok: false, error });

export function validatePsbtPacket(p, now = Date.now()) {
  if (!p || typeof p !== 'object' || Array.isArray(p)) return fail('PSBT_BAD_PACKET');
  const allowed = new Set(['version', 'chainId', 'inputs', 'outputs', 'feeSat', 'nonce', 'expiresAt']);
  for (const k of Object.keys(p)) if (!allowed.has(k)) return fail('PSBT_UNKNOWN_FIELD');
  if (p.version !== 1) return fail('PSBT_BAD_VERSION');
  if (!HAL_CHAINS.includes(p.chainId)) return fail('PSBT_CHAIN_NOT_ALLOWED');
  if (!Array.isArray(p.inputs) || p.inputs.length < 1 || p.inputs.length > 100) return fail('PSBT_BAD_INPUTS');
  if (!Array.isArray(p.outputs) || p.outputs.length < 1 || p.outputs.length > 100) return fail('PSBT_BAD_OUTPUTS');
  let inSum = 0; let outSum = 0;
  const seenOutpoints = new Set();
  for (const i of p.inputs) {
    if (!i || !HEX64.test(i.txid ?? '') || !Number.isInteger(i.vout) || i.vout < 0 || i.vout > 100000
      || !Number.isSafeInteger(i.amountSat) || i.amountSat <= 0) return fail('PSBT_BAD_INPUT');
    const op = `${i.txid}:${i.vout}`;
    if (seenOutpoints.has(op)) return fail('PSBT_DUPLICATE_INPUT');
    seenOutpoints.add(op); inSum += i.amountSat;
  }
  for (const o of p.outputs) {
    if (!o || typeof o.address !== 'string' || o.address.length < 8 || o.address.length > 128
      || !Number.isSafeInteger(o.amountSat) || o.amountSat <= 0) return fail('PSBT_BAD_OUTPUT');
    outSum += o.amountSat;
  }
  if (!Number.isSafeInteger(p.feeSat) || p.feeSat < 0) return fail('PSBT_BAD_FEE');
  if (inSum !== outSum + p.feeSat) return fail('PSBT_VALUE_MISMATCH');
  if (typeof p.nonce !== 'string' || p.nonce.length < 16 || p.nonce.length > 128) return fail('PSBT_BAD_NONCE');
  if (!Number.isSafeInteger(p.expiresAt) || p.expiresAt <= now) return fail('PSBT_EXPIRED');
  const canonical = JSON.stringify({
    v: 1, chainId: p.chainId,
    inputs: p.inputs.map((i) => [i.txid, i.vout, i.amountSat]),
    outputs: p.outputs.map((o) => [o.address, o.amountSat]),
    feeSat: p.feeSat, nonce: p.nonce, expiresAt: p.expiresAt,
  });
  const summary = [
    `Chain: ${p.chainId}`,
    ...p.outputs.map((o) => `Send ${o.amountSat} sat to ${o.address}`),
    `Fee: ${p.feeSat} sat`, `Inputs: ${p.inputs.length}`,
  ].join('\n');
  return { ok: true, canonical, summary, feeSat: p.feeSat };
}
