// Vault storage schema v1 — extension background context ONLY.
// PBKDF2-HMAC-SHA256 (600,000 iterations default; OWASP 2023 guidance for
// PBKDF2-HMAC-SHA256) -> AES-256-GCM. Encrypted blobs persist exclusively in
// chrome.storage.local. Raw material exists only transiently in this context:
// never in DOM, never persisted, never sent over IPC. No real keys in repo/tests.
export const VAULT_SCHEMA = 'katordinals-vault-v1';
export const DEFAULT_PBKDF2_ITERATIONS = 600_000;
export const MIN_PBKDF2_ITERATIONS = 100_000;
const MAX_PBKDF2_ITERATIONS = 2_000_000;
const STORAGE_KEY = 'katordinals.vault.blob.v1';
const subtle = () => globalThis.crypto.subtle;
const b64 = (bytes) => Buffer.from(bytes).toString('base64');
const unb64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));

function fail(error) { return { ok: false, error }; }

export async function deriveVaultKey(passphrase, salt, iterations = DEFAULT_PBKDF2_ITERATIONS) {
  if (typeof passphrase !== 'string' || passphrase.length < 12) return fail('PASSPHRASE_TOO_SHORT');
  if (!(salt instanceof Uint8Array) || salt.length !== 16) return fail('VAULT_BAD_SALT');
  if (!Number.isInteger(iterations) || iterations < MIN_PBKDF2_ITERATIONS || iterations > MAX_PBKDF2_ITERATIONS) {
    return fail('VAULT_BAD_ITERATIONS');
  }
  const base = await subtle().importKey('raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  const key = await subtle().deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  return { ok: true, key };
}

// material: Uint8Array (ephemeral in tests). Returns encrypted blob object only.
export async function encryptVaultMaterial(passphrase, material, { iterations = DEFAULT_PBKDF2_ITERATIONS } = {}) {
  try {
    if (!(material instanceof Uint8Array) || material.length === 0 || material.length > 4096) return fail('VAULT_BAD_MATERIAL');
    const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
    const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
    const derived = await deriveVaultKey(passphrase, salt, iterations);
    if (!derived.ok) return derived;
    const aad = new TextEncoder().encode(VAULT_SCHEMA);
    const cipher = await subtle().encrypt({ name: 'AES-GCM', iv, additionalData: aad }, derived.key, material);
    return { ok: true, blob: {
      schema: VAULT_SCHEMA, kdf: 'PBKDF2-HMAC-SHA256', iterations,
      cipher: 'AES-256-GCM', salt: b64(salt), iv: b64(iv), data: b64(new Uint8Array(cipher)),
    } };
  } catch { return fail('VAULT_ENCRYPT_FAIL_CLOSED'); }
}

// Wrong passphrase / tampered blob / downgraded iterations -> fail closed, no partial material.
export async function decryptVaultMaterial(passphrase, blob) {
  try {
    if (!blob || typeof blob !== 'object' || Array.isArray(blob)) return fail('VAULT_BAD_BLOB');
    const keys = Object.keys(blob).sort().join(',');
    if (keys !== 'cipher,data,iterations,iv,kdf,salt,schema') return fail('VAULT_BAD_BLOB');
    if (blob.schema !== VAULT_SCHEMA || blob.kdf !== 'PBKDF2-HMAC-SHA256' || blob.cipher !== 'AES-256-GCM') {
      return fail('VAULT_BAD_BLOB');
    }
    if (typeof blob.salt !== 'string' || typeof blob.iv !== 'string' || typeof blob.data !== 'string'
      || blob.data.length > 8192) return fail('VAULT_BAD_BLOB');
    const salt = unb64(blob.salt); const iv = unb64(blob.iv);
    if (salt.length !== 16 || iv.length !== 12) return fail('VAULT_BAD_BLOB');
    const derived = await deriveVaultKey(passphrase, salt, blob.iterations);
    if (!derived.ok) return derived;
    const aad = new TextEncoder().encode(VAULT_SCHEMA);
    const plain = await subtle().decrypt(
      { name: 'AES-GCM', iv, additionalData: aad }, derived.key, unb64(blob.data));
    return { ok: true, material: new Uint8Array(plain) };
  } catch { return fail('VAULT_DECRYPT_FAIL_CLOSED'); }
}

// Persistence boundary: chrome.storage.local exclusively. Adapter refuses any
// other area; there is deliberately no localStorage/sessionStorage/DOM path.
export function createChromeStorageLocalAdapter(chromeLike) {
  const area = chromeLike?.storage?.local;
  if (!area || typeof area.get !== 'function' || typeof area.set !== 'function') {
    throw new Error('CHROME_STORAGE_LOCAL_UNAVAILABLE');
  }
  return Object.freeze({
    areaName: 'chrome.storage.local',
    async saveBlob(blob) { await area.set({ [STORAGE_KEY]: blob }); return { ok: true }; },
    async loadBlob() {
      const out = await area.get(STORAGE_KEY);
      return out?.[STORAGE_KEY] ?? null;
    },
  });
}

// TEST SIMULATION ONLY: in-memory stand-in shaped like chrome.storage.local.
export function createSimulatedChromeStorageLocal() {
  const map = new Map();
  return {
    storage: { local: {
      async get(k) { return { [k]: map.get(k) }; },
      async set(obj) { for (const [k, v] of Object.entries(obj)) map.set(k, v); },
    } },
    _dumpForTest: () => Object.fromEntries(map),
  };
}
export function zeroize(bytes) { if (bytes instanceof Uint8Array) bytes.fill(0); }
