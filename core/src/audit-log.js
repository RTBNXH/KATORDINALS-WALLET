import { bytesToHex } from './bytes.js';
// Write-only local audit log: append + digest only, no read/export API, hash
// chained, allowlisted fields, secret-shaped data rejected. Zero telemetry:
// this module performs no network I/O of any kind.
const ALLOWED = new Set(['type', 'sessionId', 'payloadType', 'result', 'device', 'chainId']);
const SECRET_RE = /(seed|mnemonic|private|secret|passphrase|password|token|credential)/i;

export class AuditLog {
  #entries = []; #lastHash = 'GENESIS'; #now;
  constructor({ now = () => Date.now() } = {}) { this.#now = now; }
  get length() { return this.#entries.length; }
  get digest() { return this.#lastHash; }
  async append(event) {
    if (!event || typeof event !== 'object' || Array.isArray(event)) return { ok: false, error: 'AUDIT_BAD_EVENT' };
    const clean = {};
    for (const [k, v] of Object.entries(event)) {
      if (!ALLOWED.has(k)) return { ok: false, error: 'AUDIT_FIELD_NOT_ALLOWED' };
      if (typeof v !== 'string' || v.length > 120 || SECRET_RE.test(k) || SECRET_RE.test(v)) {
        return { ok: false, error: 'AUDIT_SECRET_REJECTED' };
      }
      clean[k] = v;
    }
    if (!clean.type) return { ok: false, error: 'AUDIT_BAD_EVENT' };
    const entry = { ...clean, at: this.#now(), prev: this.#lastHash };
    const bytes = new TextEncoder().encode(JSON.stringify(entry));
    const hash = await globalThis.crypto.subtle.digest('SHA-256', bytes);
    entry.hash = bytesToHex(hash);
    this.#entries.push(entry);
    this.#lastHash = entry.hash;
    return { ok: true, hash: entry.hash };
  }
  // Integrity self-check for tests/operator; does not expose entry contents.
  async verifyChain() {
    let prev = 'GENESIS';
    for (const e of this.#entries) {
      if (e.prev !== prev) return false;
      const { hash, ...rest } = e;
      const digest = await globalThis.crypto.subtle.digest(
        'SHA-256', new TextEncoder().encode(JSON.stringify(rest)));
      if (bytesToHex(digest) !== hash) return false;
      prev = hash;
    }
    return prev === this.#lastHash;
  }
}
