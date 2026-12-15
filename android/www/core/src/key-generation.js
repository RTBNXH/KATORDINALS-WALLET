// Isolated key generation MODEL — extension background context only.
// Seed material is generated in secure memory (private field), offline only,
// and is never exposed to the web layer, DOM, IPC, or WalletConnect transport.
// The only exits are: a public fingerprint id, and an AES-256-GCM encrypted
// vault blob (PBKDF2 passphrase) for chrome.storage.local. There is
// deliberately no export/reveal API. Ephemeral material in tests; production
// BIP39/derivation is audit-gated design, not implemented here.
import { encryptVaultMaterial, zeroize } from './vault-storage.js';
import { sha256, toHex } from '../../hal/src/hash.js';

const fail = (error) => ({ ok: false, error });

export class IsolatedKeyGeneration {
  #seed = null; #context;
  constructor({ context } = {}) { this.#context = context; }
  get hasMaterial() { return this.#seed !== null; }

  async generate({ offline = false, userConfirmed = false } = {}) {
    if (this.#context !== 'extension-background') return fail('KEYGEN_WEB_LAYER_FORBIDDEN');
    if (offline !== true) return fail('KEYGEN_REQUIRES_OFFLINE');
    if (userConfirmed !== true) return fail('KEYGEN_REQUIRES_USER_CONFIRMATION');
    if (this.#seed) return fail('KEYGEN_ALREADY_GENERATED_WIPE_FIRST');
    this.#seed = globalThis.crypto.getRandomValues(new Uint8Array(32));
    const publicId = `kat-pub-${toHex(sha256(this.#seed)).slice(0, 16)}`;
    return { ok: true, publicId, exportable: false, context: this.#context };
  }

  // Raw Bitcoin private keys / seeds never leave this context. No exceptions.
  exportSeed() { return fail('KEY_EXPORT_FORBIDDEN'); }
  exportPrivateKey() { return fail('KEY_EXPORT_FORBIDDEN'); }

  // Only persistence path: encrypted blob, then in-memory seed is wiped.
  async encryptToVaultBlob(passphrase) {
    if (this.#context !== 'extension-background') return fail('KEYGEN_WEB_LAYER_FORBIDDEN');
    if (!this.#seed) return fail('KEYGEN_NO_MATERIAL');
    const enc = await encryptVaultMaterial(passphrase, this.#seed);
    if (!enc.ok) return enc; // material retained for retry; nothing persisted
    this.wipe();
    return { ok: true, blob: enc.blob };
  }

  wipe() {
    if (this.#seed) { zeroize(this.#seed); this.#seed = null; }
    return { ok: true };
  }
}
