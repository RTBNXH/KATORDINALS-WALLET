// Ephemeral web-wallet session: blinding + randomized DOM ids + explicit validation.
// No browser persistence APIs are used anywhere in this module.
import { randomBytes } from './random.js';

export function createBlindedSession({ now = () => Date.now(), ttlMs = 5 * 60 * 1000 } = {}) {
  const sessionId = randomBytes(16);
  const domPrefix = `k${randomBytes(8)}`; // randomized per session: scraping selectors break
  let wiped = false;
  let validationToken = null; // one-time, bound to exact displayed fields
  const createdAt = now();
  const bindKey = (d) => ['summary', 'recipient', 'amount', 'origin']
    .map((f) => `${f}=${String(d[f]).length}:${String(d[f])}`).join('|');
  return {
    get sessionId() { return wiped ? null : sessionId; },
    domId(name) {
      if (wiped) throw new Error('SESSION_WIPED');
      if (!/^[a-zA-Z][a-zA-Z0-9_-]{0,31}$/.test(name)) throw new Error('BAD_DOM_NAME');
      return `${domPrefix}-${name}-${randomBytes(4)}`;
    },
    isExpired() { return wiped || now() - createdAt > ttlMs; },
    // Explicit user validation: every displayed field must be individually acknowledged.
    validateExplicit(displayed, acknowledgements) {
      if (this.isExpired()) return { ok: false, error: 'SESSION_EXPIRED' };
      if (!displayed || typeof displayed !== 'object') return { ok: false, error: 'UNBLINDED_FIELDS_MISSING' };
      const required = ['summary', 'recipient', 'amount', 'origin'];
      for (const f of required) {
        if (typeof displayed[f] !== 'string' || !displayed[f]) return { ok: false, error: `UNBLINDED_FIELD_MISSING_${f.toUpperCase()}` };
        if (acknowledgements?.[f] !== true) return { ok: false, error: `NOT_ACKNOWLEDGED_${f.toUpperCase()}` };
      }
      // Issue one-time token bound to these exact fields: swapping recipient/amount
      // after acknowledgement (session hijack / TOCTOU) invalidates it.
      validationToken = { token: randomBytes(16), bind: bindKey(displayed) };
      return { ok: true, validationToken: validationToken.token };
    },
    // Signing path must consume the token against the exact fields being signed.
    consumeValidation(token, displayed) {
      if (this.isExpired()) return { ok: false, error: 'SESSION_EXPIRED' };
      if (!validationToken || token !== validationToken.token) return { ok: false, error: 'VALIDATION_TOKEN_INVALID' };
      const expected = validationToken.bind;
      validationToken = null; // single-use even on mismatch: fail closed
      if (!displayed || bindKey(displayed) !== expected) return { ok: false, error: 'VALIDATION_BIND_MISMATCH' };
      return { ok: true };
    },
    wipe() { wiped = true; validationToken = null; },
    get wiped() { return wiped; },
  };
}

// DOM exfiltration guard (design contract, enforced in tests by source scan):
// keys/seeds are never written to DOM, attributes, dataset, or input values;
// rendering is textContent-only; CSP default-src 'none' on the web-wallet page.
export const WEB_WALLET_CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
