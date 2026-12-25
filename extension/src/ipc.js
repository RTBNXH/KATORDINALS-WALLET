// Strict IPC schema validation. Fail closed, deterministic error codes, never throw
// across the boundary, never partially accept a malformed message.
export const MAX_IPC_BYTES = 16384;
// kat_signPsbt FORGE inscribe carries the exact payload (<=65,536 B,
// base64) so the wallet derives the commit address itself; bounded
// well above the 87,384-char base64 cap, everything else stays 16 KB.
export const MAX_SIGN_PSBT_IPC_BYTES = 131072;
export const METHODS = Object.freeze(['kat_getAccounts', 'kat_signPsbt', 'kat_signMarketPsbt', 'kat_lockStatus',
  'kat_getNetwork', 'kat_getBalance', 'kat_disconnect']);

const isPlainObject = (v) => typeof v === 'object' && v !== null && !Array.isArray(v)
  && Object.getPrototypeOf(v) === Object.prototype;

function err(code) { return { ok: false, error: code }; }

export function validateIpcMessage(msg) {
  try {
    if (!isPlainObject(msg)) return err('IPC_NOT_OBJECT');
    let bytes;
    try { bytes = new TextEncoder().encode(JSON.stringify(msg)).length; } catch { return err('IPC_UNSERIALIZABLE'); }
    const cap = msg.method === 'kat_signPsbt' || msg.method === 'kat_signMarketPsbt'
      ? MAX_SIGN_PSBT_IPC_BYTES : MAX_IPC_BYTES;
    if (bytes > cap) return err('IPC_OVERSIZED');
    const allowed = new Set(['id', 'method', 'params']);
    for (const k of Object.keys(msg)) if (!allowed.has(k)) return err('IPC_UNKNOWN_FIELD');
    if (typeof msg.id !== 'string' || !/^[A-Za-z0-9_-]{8,64}$/.test(msg.id)) return err('IPC_BAD_ID');
    if (!METHODS.includes(msg.method)) return err('IPC_UNKNOWN_METHOD');
    if (msg.params !== undefined && !isPlainObject(msg.params)) return err('IPC_BAD_PARAMS');
    const params = msg.params ?? {};
    // Reject prototype-pollution / exfiltration / self-confirmation keys
    // at ANY depth (RC hardening: nested smuggling was accepted when
    // only top-level params keys were scanned). Bounded walk, fail closed.
    let nodes = 0;
    const scan = (v, depth) => {
      if (depth > 8 || ++nodes > 512) return 'IPC_PARAMS_TOO_DEEP';
      if (Array.isArray(v)) {
        for (const x of v) { const r = scan(x, depth + 1); if (r) return r; }
        return null;
      }
      if (!v || typeof v !== 'object') return null;
      for (const k of Object.keys(v)) {
        if (k === '__proto__' || k === 'constructor' || k === 'prototype')
          return 'IPC_FORBIDDEN_KEY';
        if (/private|seed|mnemonic|secret/i.test(k))
          return 'IPC_KEY_MATERIAL_FORBIDDEN';
        if (k === 'confirmed' || k === 'confirmationToken' ||
            k === 'userApproved' || k === 'fromExtensionUi')
          return 'PAGE_CANNOT_CONFIRM';
        const r = scan(v[k], depth + 1); if (r) return r;
      }
      return null;
    };
    const scanErr = scan(params, 0);
    if (scanErr) return err(scanErr);
    return { ok: true, value: { id: msg.id, method: msg.method, params } };
  } catch { return err('IPC_VALIDATION_FAILED'); }
}

