// Strict IPC schema validation. Fail closed, deterministic error codes, never throw
// across the boundary, never partially accept a malformed message.
export const MAX_IPC_BYTES = 16384;
export const METHODS = Object.freeze(['kat_getAccounts', 'kat_signMessage', 'kat_signTransaction', 'kat_lockStatus']);

const isPlainObject = (v) => typeof v === 'object' && v !== null && !Array.isArray(v)
  && Object.getPrototypeOf(v) === Object.prototype;

function err(code) { return { ok: false, error: code }; }

export function validateIpcMessage(msg) {
  try {
    if (!isPlainObject(msg)) return err('IPC_NOT_OBJECT');
    let bytes;
    try { bytes = new TextEncoder().encode(JSON.stringify(msg)).length; } catch { return err('IPC_UNSERIALIZABLE'); }
    if (bytes > MAX_IPC_BYTES) return err('IPC_OVERSIZED');
    const allowed = new Set(['id', 'method', 'params']);
    for (const k of Object.keys(msg)) if (!allowed.has(k)) return err('IPC_UNKNOWN_FIELD');
    if (typeof msg.id !== 'string' || !/^[A-Za-z0-9_-]{8,64}$/.test(msg.id)) return err('IPC_BAD_ID');
    if (!METHODS.includes(msg.method)) return err('IPC_UNKNOWN_METHOD');
    if (msg.params !== undefined && !isPlainObject(msg.params)) return err('IPC_BAD_PARAMS');
    const params = msg.params ?? {};
    // Reject prototype-pollution / exfiltration-shaped keys anywhere at top level of params.
    for (const k of Object.keys(params)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') return err('IPC_FORBIDDEN_KEY');
      if (/private|seed|mnemonic|secret/i.test(k)) return err('IPC_KEY_MATERIAL_FORBIDDEN');
    }
    return { ok: true, value: { id: msg.id, method: msg.method, params } };
  } catch { return err('IPC_VALIDATION_FAILED'); }
}

// Canonical, domain-separated signing payload. Blind signing is refused:
// every payload must carry human-readable fields the prompt can display verbatim.
export function buildSigningPayload({ domain, chainId, origin, action, summary, recipient, amount, nonce, expiresAt }) {
  const fields = { domain, chainId, origin, action, summary, recipient, amount, nonce, expiresAt };
  for (const [k, v] of Object.entries(fields)) {
    if (v === undefined || v === null || v === '') return { ok: false, error: `PAYLOAD_MISSING_${k.toUpperCase()}` };
  }
  if (domain !== 'KATORDINALS-WALLET') return { ok: false, error: 'PAYLOAD_BAD_DOMAIN' };
  // Strict types: no object/array coercion into the canonical string (ambiguity = blind signing).
  if (!['kat-regtest', 'kat-testnet'].includes(chainId)) return { ok: false, error: 'PAYLOAD_BAD_CHAIN' };
  if (!['sign-message', 'sign-transaction', 'bridge-exit'].includes(action)) return { ok: false, error: 'PAYLOAD_BAD_ACTION' };
  if (typeof origin !== 'string' || origin.length > 512) return { ok: false, error: 'PAYLOAD_BAD_ORIGIN' };
  if (typeof recipient !== 'string' || !/^[A-Za-z0-9:_-]{3,128}$/.test(recipient)) return { ok: false, error: 'PAYLOAD_BAD_RECIPIENT' };
  if (typeof amount !== 'string' || !/^(0|[1-9]\d*)(\.\d{1,8})?$/.test(amount)) return { ok: false, error: 'PAYLOAD_BAD_AMOUNT' };
  if (typeof summary !== 'string' || summary.length < 8 || summary.length > 280) return { ok: false, error: 'PAYLOAD_UNBLINDED_SUMMARY_REQUIRED' };
  if (typeof nonce !== 'string' || !/^[A-Za-z0-9_-]{16,128}$/.test(nonce)) return { ok: false, error: 'PAYLOAD_BAD_NONCE' };
  if (!Number.isSafeInteger(expiresAt)) return { ok: false, error: 'PAYLOAD_BAD_EXPIRY' };
  // Deterministic canonical encoding: fixed field order, length-prefixed values.
  const canonical = ['domain', 'chainId', 'origin', 'action', 'summary', 'recipient', 'amount', 'nonce', 'expiresAt']
    .map((k) => `${k}=${String(fields[k]).length}:${String(fields[k])}`).join('|');
  return { ok: true, canonical, fields };
}
