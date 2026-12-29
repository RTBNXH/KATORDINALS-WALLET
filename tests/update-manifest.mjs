// KAT-2026-071 signed update manifest tests (offline, SF/LT).
// Import path is rewritten per-repo when this file is copied in.
import assert from 'node:assert';
import { webcrypto } from 'node:crypto';
import { canonicalManifest, validateManifest, evaluateUpdate, checkForUpdate,
  verifyPackage, skipVersion, remindLater } from '../extension/src/update-manifest.mjs';

const subtle = webcrypto.subtle;
const pair = await subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
const pubHex = Buffer.from(await subtle.exportKey('raw', pair.publicKey)).toString('hex');
const NOW = 1798761600000; // fixed clock
async function signed(over = {}) {
  const m = { schema: 2, surface: 'extension', version: '1.1.0', channel: 'stable',
    network: 'kat-testnet', platforms: ['any'], commit: 'a'.repeat(40),
    release_date: '2027-01-01', issued_at: NOW / 1000 - 60,
    expires_at: NOW / 1000 + 86400, package_url: 'https://example.invalid/kat.zip',
    package_sha256: 'b'.repeat(64), signature: '', min_version: '1.0.0',
    classification: 'bugfix', migrations: [], release_notes: 'fixes — café',
    operator_action_required: false,
    rollback: { version: '1.0.0', notes: 'keep previous build' }, ...over };
  m.signature = Buffer.from(await subtle.sign({ name: 'Ed25519' },
    pair.privateKey, canonicalManifest(m))).toString('hex');
  return m;
}
const opts = m => ({ manifest: m, currentVersion: '1.0.0', surface: 'extension',
  trustedPubkeyHex: pubHex, now: NOW, subtle });
let n = 0; const ok = (name, cond) => { assert(cond, name); console.log('ok', ++n, name); };

const m = await signed();
ok('valid manifest validates', validateManifest(m) === m);
let r = await evaluateUpdate(opts(m));
ok('update available, notify only', r.status === 'update-available' && r.notify &&
   r.autoInstall === false && r.requiresExplicitApproval && r.rollbackVersion === '1.0.0');
r = await evaluateUpdate(opts(await signed({ release_notes: 'evil' })));
ok('re-signed different notes still verify (control)', r.status === 'update-available');
const tampered = { ...m, release_notes: 'evil' };
r = await evaluateUpdate(opts(tampered));
ok('tampered notes rejected', r.status === 'unverified' && !r.notify);
r = await evaluateUpdate({ ...opts(m), trustedPubkeyHex: '' });
ok('no pinned key fails closed', r.status === 'unverified' && !r.notify);
r = await evaluateUpdate({ ...opts(m), trustedPubkeyHex: 'c'.repeat(64) });
ok('wrong pinned key rejected', r.status === 'unverified');
r = await evaluateUpdate(opts(await signed({ expires_at: NOW / 1000 - 1, issued_at: NOW / 1000 - 100 })));
ok('expired rejected', r.status === 'expired' && !r.notify);
r = await evaluateUpdate({ ...opts(m), surface: 'tv' });
ok('surface mismatch', r.status === 'mismatch');
r = await evaluateUpdate({ ...opts(m), channel: 'beta' });
ok('channel mismatch', r.status === 'mismatch');
r = await evaluateUpdate(opts(await signed({ version: '0.9.0' })));
ok('downgrade never offered', r.status === 'downgrade-blocked' && !r.notify);
r = await evaluateUpdate(opts(await signed({ version: '1.0.0' })));
ok('up to date', r.status === 'up-to-date' && !r.notify);
r = await evaluateUpdate(opts(await signed({ min_version: '1.0.5' })));
ok('below min_version = step-upgrade notice', r.status === 'step-upgrade-required' && r.notify);
r = await evaluateUpdate(opts(await signed({ classification: 'consensus' })));
ok('consensus flagged, still no auto', r.consensusCritical && r.autoInstall === false);
r = await evaluateUpdate({ ...opts(m), state: skipVersion({}, '1.1.0') });
ok('skip suppresses nag', r.status === 'suppressed' && !r.notify);
r = await evaluateUpdate({ ...opts(m), state: remindLater({}, NOW) });
ok('remind-later suppresses nag', r.status === 'suppressed');
assert.throws(() => validateManifest({ ...m, commit: 'xyz' })); ok('bad commit rejected', true);
assert.throws(() => validateManifest({ ...m, package_url: 'http://x/y' })); ok('http package rejected', true);
assert.throws(() => validateManifest({ ...m, rollback: null })); ok('rollback required', true);
assert.throws(() => canonicalManifest({ x: 1.5 })); ok('floats rejected in canonical', true);

// package hash
const pkg = new TextEncoder().encode('kat package bytes');
const { createHash } = await import('node:crypto');
const good = await signed({ package_sha256: createHash('sha256').update(pkg).digest('hex') });
ok('package sha256 verifies', await verifyPackage(pkg, good, subtle));
ok('package sha256 mismatch rejected', !(await verifyPackage(pkg, m, subtle)));

// fetch wrapper: unconfigured / offline / too-soon are silent
r = await checkForUpdate({ ...opts(m), manifest: undefined });
ok('unconfigured silent', r.status === 'unconfigured' && !r.notify);
r = await checkForUpdate({ manifestUrl: 'https://example.invalid/m.json',
  fetchFn: async () => { throw new Error('offline'); },
  currentVersion: '1.0.0', surface: 'extension', trustedPubkeyHex: pubHex, now: NOW, subtle });
ok('offline silent', r.status === 'offline' && !r.notify);
r = await checkForUpdate({ manifestUrl: 'https://example.invalid/m.json',
  fetchFn: async () => ({ ok: true, text: async () => JSON.stringify(m) }),
  state: { lastCheckAt: NOW - 1000 },
  currentVersion: '1.0.0', surface: 'extension', trustedPubkeyHex: pubHex, now: NOW, subtle });
ok('24h throttle', r.status === 'too-soon' && !r.notify);
r = await checkForUpdate({ manifestUrl: 'https://example.invalid/m.json',
  fetchFn: async () => ({ ok: true, text: async () => JSON.stringify(m) }),
  currentVersion: '1.0.0', surface: 'extension', trustedPubkeyHex: pubHex, now: NOW, subtle });
ok('fetch+evaluate notice', r.status === 'update-available' && r.notify);

console.log(`PASS ${n} update-manifest checks`);
