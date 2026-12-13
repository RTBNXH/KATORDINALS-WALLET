// Exact-origin allowlist. Fail closed: anything unparseable, credentialed,
// non-HTTPS (except explicit localhost dev), or not byte-exact allowlisted is rejected.
export const DEFAULT_ALLOWLIST = Object.freeze([
  'https://rtbnxh.github.io',
  'https://8ie8ieengine.xyz',
]);

// Strict serialized-origin shape (RC hardening 2026-12-13): a browser
// origin is exactly scheme://lowercase-host[:port] with no whitespace,
// path, query, fragment, credentials, backslash, or case variation.
// URL-parser leniency must never widen the allowlist; the only tolerated
// suffix is one trailing slash (dApp metadata URLs), reduced away.
// Explicit :443 is rejected — a serialized origin never carries it.
const ORIGIN_SHAPE =
  /^https:\/\/[a-z0-9-]+(\.[a-z0-9-]+)+(:[0-9]{1,5})?\/?$/;
const LOCAL_ORIGIN_SHAPE =
  /^http:\/\/(localhost|127\.0\.0\.1)(:[0-9]{1,5})?\/?$/;

export function normalizeOrigin(input, { allowLocalhostDev = false } = {}) {
  if (typeof input !== 'string' || input.length === 0 || input.length > 512) return null;
  const local = allowLocalhostDev && LOCAL_ORIGIN_SHAPE.test(input);
  if (!local && !ORIGIN_SHAPE.test(input)) return null;
  let u;
  try { u = new URL(input); } catch { return null; }
  if (u.username || u.password) return null; // credential-embedded spoof
  const rawPort = /:(\d+)\/?$/.exec(input)?.[1];
  if (rawPort === '443' || (rawPort && /^0[0-9]/.test(rawPort))) return null;
  if (/[^\x00-\x7F]/.test(u.hostname)) return null; // raw unicode host; punycode must be explicit in allowlist
  return u.origin;
}

export function isOriginAllowed(input, allowlist = DEFAULT_ALLOWLIST, opts) {
  const origin = normalizeOrigin(input, opts);
  if (!origin) return false;
  // Byte-exact match only: no suffix/subdomain/wildcard matching (spoof-proof).
  return allowlist.includes(origin);
}
