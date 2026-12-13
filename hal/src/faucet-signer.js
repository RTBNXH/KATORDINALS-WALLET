// Faucet signing boundary (simulated). The faucet is non-custodial
// for users and never sees keys; this boundary validates the exact
// drip payload and returns a simulation proof only. No real keys,
// signing, broadcast, funds, or mainnet. Fail closed, never throws.
const CHAINS = Object.freeze(['kat-regtest', 'kat-testnet']);
function hash(str) {
  let h1 = 0xdeadbeef, h2 = 0x41c6ce57;
  for (let i = 0; i < str.length; i++) {
    const ch = str.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  return (h2 >>> 0).toString(16).padStart(8, '0') + (h1 >>> 0).toString(16).padStart(8, '0');
}
export function createFaucetSigner({ dripSat = 10000, feeSat = 500,
  operatorConfirmed = false } = {}) {
  const seen = new Set();
  return function faucetSigner(payload) {
    try {
      if (operatorConfirmed !== true) return Object.freeze({ ok: false, code: 'UNAUTHORIZED' });
      if (!payload || typeof payload !== 'object' || Array.isArray(payload))
        return Object.freeze({ ok: false, code: 'PAYLOAD_INVALID' });
      if (payload.kind !== 'kat_faucet_drip' || payload.simulation !== true)
        return Object.freeze({ ok: false, code: 'PAYLOAD_INVALID' });
      if (!CHAINS.includes(payload.chain))
        return Object.freeze({ ok: false, code: 'CHAIN_NOT_ALLOWED' });
      if (payload.amountSat !== dripSat || payload.feeSat !== feeSat)
        return Object.freeze({ ok: false, code: 'AMOUNT_MISMATCH' });
      if (typeof payload.address !== 'string' ||
          !/^(kat1|tb1)[ac-hj-np-z02-9]{20,60}$/.test(payload.address))
        return Object.freeze({ ok: false, code: 'ADDRESS_INVALID' });
      if (!Array.isArray(payload.inputs) || payload.inputs.length < 1 ||
          payload.inputs.length > 20 ||
          payload.inputs.some(i => typeof i !== 'string' || !/^[0-9a-f]{64}:\d+$/.test(i)) ||
          new Set(payload.inputs).size !== payload.inputs.length)
        return Object.freeze({ ok: false, code: 'INPUTS_INVALID' });
      if (typeof payload.nonce !== 'string' || payload.nonce.length < 8)
        return Object.freeze({ ok: false, code: 'NONCE_INVALID' });
      if (seen.has(payload.nonce)) return Object.freeze({ ok: false, code: 'NONCE_REPLAY' });
      seen.add(payload.nonce);
      // Reject any key-shaped field smuggled into the payload.
      const raw = JSON.stringify(payload);
      if (/private|seed|mnemonic|secret/i.test(raw))
        return Object.freeze({ ok: false, code: 'KEY_MATERIAL_FORBIDDEN' });
      return Object.freeze({ ok: true, proof: 'sim:' + hash(raw), simulation: true });
    } catch { return Object.freeze({ ok: false, code: 'SIGNING_UNAVAILABLE' }); }
  };
}
