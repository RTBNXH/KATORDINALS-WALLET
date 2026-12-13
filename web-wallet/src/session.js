// Ephemeral web-wallet session: blinding + randomized DOM ids + explicit validation.
// No browser persistence APIs are used anywhere in this module.
import { randomBytes } from './random.js';

export function createBlindedSession({ now = () => Date.now(), ttlMs = 5 * 60 * 1000 } = {}) {
  const sessionId = randomBytes(16);
  const domPrefix = `k${randomBytes(8)}`; // randomized per session: scraping selectors break
  let wiped = false;
  const createdAt = now();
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
      const required = ['summary', 'recipient', 'amount', 'origin'];
      for (const f of required) {
        if (!displayed[f]) return { ok: false, error: `UNBLINDED_FIELD_MISSING_${f.toUpperCase()}` };
        if (acknowledgements?.[f] !== true) return { ok: false, error: `NOT_ACKNOWLEDGED_${f.toUpperCase()}` };
      }
      return { ok: true };
    },
    wipe() { wiped = true; },
    get wiped() { return wiped; },
  };
}

// DOM exfiltration guard (design contract, enforced in tests by source scan):
// keys/seeds are never written to DOM, attributes, dataset, or input values;
// rendering is textContent-only; CSP default-src 'none' on the web-wallet page.
export const WEB_WALLET_CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
