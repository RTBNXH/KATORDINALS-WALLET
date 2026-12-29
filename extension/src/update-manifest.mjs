// KAT signed update manifest — shared client check (KAT-2026-071).
// Spec: UPDATE-MANIFEST-SPEC.md (canonical copy in KAT-Lite-Pi-Node update/).
// Notify-only: this module NEVER downloads, installs, refreshes, or touches
// wallet/seed material. Fail-closed: unconfigured endpoint/key, bad
// signature, expiry, or mismatch => no verified notice. Offline => silent.
export const SURFACES = ['pi-node', 'tv', 'portable', 'extension', 'desktop', 'wallet'];
export const CHANNELS = ['stable', 'beta'];
export const CLASSIFICATIONS = ['security', 'bugfix', 'consensus', 'optional', 'feature'];
export const CHECK_INTERVAL_MS = 24 * 3600 * 1000;
export const REMIND_LATER_MS = 7 * 24 * 3600 * 1000;
const MAX_MANIFEST_BYTES = 256 * 1024;
const HEX64 = /^[0-9a-f]{64}$/, HEX40 = /^[0-9a-f]{40}$/, HEX128 = /^[0-9a-f]{128}$/;

export function parseVersion(v) {
  const m = /^v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$/.exec(String(v).trim());
  if (!m) throw new Error(`bad version: ${v}`);
  return [ +m[1], +m[2], +m[3] ];
}
export function compareVersion(a, b) {
  const x = parseVersion(a), y = parseVersion(b);
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
  return 0;
}

// Canonical signing bytes: manifest minus signature, keys sorted recursively,
// separators , and :, non-ASCII \uXXXX-escaped — byte-identical to Python
// json.dumps(d, sort_keys=True, separators=(",",":")) used by kat_update.py.
export function canonicalManifest(manifest) {
  const enc = v => {
    if (v === null) return 'null';
    if (typeof v === 'boolean') return v ? 'true' : 'false';
    if (typeof v === 'number') {
      if (!Number.isInteger(v)) throw new Error('manifest numbers must be integers');
      return String(v);
    }
    if (typeof v === 'string')
      return JSON.stringify(v).replace(/[\u007f-\uffff]/g,
        c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
    if (Array.isArray(v)) return '[' + v.map(enc).join(',') + ']';
    if (typeof v === 'object')
      return '{' + Object.keys(v).sort()
        .map(k => enc(k) + ':' + enc(v[k])).join(',') + '}';
    throw new Error('unsupported manifest value');
  };
  const { signature, ...rest } = manifest;
  return new TextEncoder().encode(enc(rest));
}

export function validateManifest(m) {
  const bad = msg => { throw new Error(`invalid manifest: ${msg}`); };
  if (!m || typeof m !== 'object' || Array.isArray(m)) bad('not an object');
  if (m.schema !== 2) bad('schema must be 2');
  if (!SURFACES.includes(m.surface)) bad('unknown surface');
  if (!CHANNELS.includes(m.channel)) bad('unknown channel');
  if (!CLASSIFICATIONS.includes(m.classification)) bad('unknown classification');
  parseVersion(m.version); parseVersion(m.min_version);
  if (typeof m.network !== 'string' || !m.network) bad('network');
  if (!Array.isArray(m.platforms) || !m.platforms.length ||
      m.platforms.some(p => typeof p !== 'string')) bad('platforms');
  if (!HEX40.test(m.commit || '')) bad('commit must be 40-hex');
  if (!/^\d{4}-\d{2}-\d{2}$/.test(m.release_date || '')) bad('release_date');
  if (!Number.isInteger(m.issued_at) || !Number.isInteger(m.expires_at) ||
      m.expires_at <= m.issued_at) bad('issued_at/expires_at');
  if (!String(m.package_url || '').startsWith('https://')) bad('package_url must be https');
  if (!HEX64.test(m.package_sha256 || '')) bad('package_sha256 must be 64-hex');
  if (!HEX128.test(m.signature || '')) bad('signature must be 128-hex');
  if (!Array.isArray(m.migrations)) bad('migrations');
  if (typeof m.release_notes !== 'string' || m.release_notes.length > 2000)
    bad('release_notes plain text <=2000 chars');
  if (typeof m.operator_action_required !== 'boolean') bad('operator_action_required');
  const r = m.rollback;
  if (!r || typeof r !== 'object') bad('rollback required');
  parseVersion(r.version);
  if (typeof r.notes !== 'string' || r.notes.length > 1000) bad('rollback.notes');
  if ((r.package_url == null) !== (r.package_sha256 == null))
    bad('rollback url/sha256 both or neither');
  if (r.package_url != null &&
      (!String(r.package_url).startsWith('https://') || !HEX64.test(r.package_sha256)))
    bad('rollback package https + 64-hex sha256');
  return m;
}

const hexToBytes = h => Uint8Array.from(h.match(/../g), x => parseInt(x, 16));
export async function verifySignature(manifest, trustedPubkeyHex, subtle) {
  if (!HEX64.test(trustedPubkeyHex || '')) return false; // no pinned key: fail closed
  const s = subtle || globalThis.crypto?.subtle;
  if (!s) return false; // no WebCrypto Ed25519 (old TV browser): unverifiable, never claim verified
  try {
    const key = await s.importKey('raw', hexToBytes(trustedPubkeyHex),
      { name: 'Ed25519' }, false, ['verify']);
    return await s.verify({ name: 'Ed25519' }, key,
      hexToBytes(manifest.signature), canonicalManifest(manifest));
  } catch { return false; }
}
export async function sha256Hex(bytes, subtle) {
  const s = subtle || globalThis.crypto?.subtle;
  if (!s) throw new Error('SHA-256 unavailable on this surface');
  const d = await s.digest('SHA-256', bytes);
  return [...new Uint8Array(d)].map(b => b.toString(16).padStart(2, '0')).join('');
}
export async function verifyPackage(bytes, manifest, subtle) {
  return (await sha256Hex(bytes, subtle)) === manifest.package_sha256;
}

// Pure evaluation. Returns a notice decision; never an install instruction.
// state: {skippedVersion, declinedVersion, remindAfter (ms epoch), lastCheckAt}
export async function evaluateUpdate({ manifest, currentVersion, surface,
    channel = 'stable', network = 'kat-testnet', platform = 'any',
    trustedPubkeyHex = '', state = {}, now = Date.now(), subtle } = {}) {
  const base = { autoInstall: false, requiresExplicitApproval: true,
    currentVersion, availableVersion: manifest?.version ?? null };
  try { validateManifest(manifest); }
  catch (e) { return { ...base, status: 'invalid', reason: e.message, notify: false }; }
  if (!(await verifySignature(manifest, trustedPubkeyHex, subtle)))
    return { ...base, status: 'unverified', notify: false,
      reason: 'signature not verified against pinned key — rejected' };
  if (manifest.surface !== surface)
    return { ...base, status: 'mismatch', notify: false, reason: 'surface mismatch' };
  if (manifest.channel !== channel)
    return { ...base, status: 'mismatch', notify: false, reason: 'channel mismatch' };
  if (manifest.network !== network)
    return { ...base, status: 'mismatch', notify: false, reason: 'network mismatch' };
  if (!manifest.platforms.includes('any') && !manifest.platforms.includes(platform))
    return { ...base, status: 'mismatch', notify: false, reason: 'platform mismatch' };
  if (now / 1000 > manifest.expires_at)
    return { ...base, status: 'expired', notify: false, reason: 'manifest expired' };
  const cmp = compareVersion(manifest.version, currentVersion);
  if (cmp === 0) return { ...base, status: 'up-to-date', notify: false };
  if (cmp < 0) return { ...base, status: 'downgrade-blocked', notify: false,
    reason: 'older version is never offered as an update; rollback is explicit only' };
  if (state.skippedVersion === manifest.version ||
      state.declinedVersion === manifest.version ||
      (state.remindAfter || 0) > now)
    return { ...base, status: 'suppressed', notify: false,
      reason: 'skipped/declined/remind-later — no nagging' };
  const stepUp = compareVersion(currentVersion, manifest.min_version) < 0;
  return { ...base, notify: true,
    status: stepUp ? 'step-upgrade-required' : 'update-available',
    classification: manifest.classification,
    consensusCritical: manifest.classification === 'consensus',
    operatorActionRequired: manifest.operator_action_required,
    migrations: manifest.migrations, releaseNotes: manifest.release_notes,
    commit: manifest.commit, packageUrl: manifest.package_url,
    packageSha256: manifest.package_sha256,
    rollbackVersion: manifest.rollback.version,
    rollbackNotes: manifest.rollback.notes,
    choices: ['view', 'remind-later', 'skip-version'] };
}

export const skipVersion = (state, version) => ({ ...state, skippedVersion: version });
export const declineVersion = (state, version) => ({ ...state, declinedVersion: version });
export const remindLater = (state, now = Date.now()) =>
  ({ ...state, remindAfter: now + REMIND_LATER_MS });

// Fetch + evaluate. Unconfigured/offline/too-soon => silent result, no throw,
// no banner. Sends nothing but a plain GET (no addresses/telemetry).
export async function checkForUpdate({ manifestUrl = '', fetchFn, state = {},
    now = Date.now(), manual = false, ...evalOpts } = {}) {
  if (!manifestUrl || !evalOpts.trustedPubkeyHex)
    return { status: 'unconfigured', notify: false, state };
  if (!String(manifestUrl).startsWith('https://'))
    return { status: 'invalid', notify: false, reason: 'manifest URL must be https', state };
  if (!manual && state.lastCheckAt && now - state.lastCheckAt < CHECK_INTERVAL_MS)
    return { status: 'too-soon', notify: false, state };
  const nextState = { ...state, lastCheckAt: now };
  try {
    const f = fetchFn || globalThis.fetch;
    const r = await f(manifestUrl, { headers: { accept: 'application/json' } });
    if (!r.ok) return { status: 'offline', notify: false, state: nextState };
    const text = await r.text();
    if (text.length > MAX_MANIFEST_BYTES)
      return { status: 'invalid', notify: false, reason: 'manifest too large', state: nextState };
    const result = await evaluateUpdate(
      { manifest: JSON.parse(text), state, now, ...evalOpts });
    return { ...result, state: nextState };
  } catch {
    return { status: 'offline', notify: false, state: nextState }; // silent, no nag
  }
}
