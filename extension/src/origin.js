// Exact-origin allowlist. Fail closed: anything unparseable, credentialed,
// non-HTTPS (except explicit localhost dev), or not byte-exact allowlisted is rejected.
export const DEFAULT_ALLOWLIST = Object.freeze([
  'https://rtbnxh.github.io',
  'https://8ie8ieengine.xyz',
]);

export function normalizeOrigin(input, { allowLocalhostDev = false } = {}) {
  if (typeof input !== 'string' || input.length === 0 || input.length > 512) return null;
  let u;
  try { u = new URL(input); } catch { return null; }
  if (u.username || u.password) return null; // credential-embedded spoof
  if (u.pathname !== '/' && u.pathname !== '') {
    // Origin strings have no path; a full URL is reduced only if caller passed sender.url.
    // We still return the origin component, never the path.
  }
  const isLocal = u.hostname === 'localhost' || u.hostname === '127.0.0.1';
  if (u.protocol !== 'https:' && !(allowLocalhostDev && isLocal && u.protocol === 'http:')) return null;
  if (/[^\x00-\x7F]/.test(u.hostname)) return null; // raw unicode host; punycode must be explicit in allowlist
  return u.origin;
}

export function isOriginAllowed(input, allowlist = DEFAULT_ALLOWLIST, opts) {
  const origin = normalizeOrigin(input, opts);
  if (!origin) return false;
  // Byte-exact match only: no suffix/subdomain/wildcard matching (spoof-proof).
  return allowlist.includes(origin);
}
