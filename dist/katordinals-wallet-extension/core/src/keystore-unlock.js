// Production keystore unlock — extension background context ONLY.
//
// Flow: explicit operator confirmation -> load AES-256-GCM blob from the
// chrome.storage.local adapter -> enforce PBKDF2-HMAC-SHA256 at EXACTLY
// 600,000 iterations -> decrypt into transient private-field memory only.
// Any downgrade/upgrade of the stored iteration count, wrong passphrase,
// or tampered blob fails closed with the frozen UNAUTHORIZED state (no
// error strings, no stack traces, nothing distinguishing the failure).
// Decrypted master material is never exported: the only use path is
// withUnlockedMaterial(fn), which hands fn a copy and zeroizes that copy
// in a finally block. lock() and the session timeout zero-fill the master
// buffer. No real keys/seeds/passphrases in repo or tests.
import {
  decryptVaultMaterial, zeroize, VAULT_SCHEMA, DEFAULT_PBKDF2_ITERATIONS,
} from './vault-storage.js';

// Production KDF cost is pinned, not negotiated from the stored blob: a
// blob claiming any other count was tampered with (downgrade weakens the
// KDF; upgrade is a denial-of-service / tamper signal) and is rejected
// before any key derivation runs.
export const PRODUCTION_PBKDF2_ITERATIONS = 600_000;
if (PRODUCTION_PBKDF2_ITERATIONS !== DEFAULT_PBKDF2_ITERATIONS) {
  throw new Error('KEYSTORE_KDF_PIN_MISMATCH');
}
export const DEFAULT_SESSION_TIMEOUT_MS = 15 * 60_000; // matches autoLockMinutes pref default
const MAX_SESSION_TIMEOUT_MS = 60 * 60_000; // largest selectable auto-lock

// Immutable fallback states, same shape discipline as the handshake layer:
// frozen singletons, no error/stack/trace fields, ever.
export const KEYSTORE_LOCKED_STATE = Object.freeze({ state: 'LOCKED', authorized: false });
export const KEYSTORE_UNAUTHORIZED_STATE = Object.freeze({ state: 'UNAUTHORIZED', authorized: false });

const isPlainObject = (v) => typeof v === 'object' && v !== null && !Array.isArray(v)
  && Object.getPrototypeOf(v) === Object.prototype;

export class KeystoreUnlock {
  #adapter; #now; #setTimer; #clearTimer; #timeoutMs; #onLock;
  #material = null; // Uint8Array while unlocked; retained zeroed after lock
  #unlocked = false;
  #expiresAt = 0;
  #timer = null;
  #generation = 0; // bumped on lock/unlock so in-flight work can detect it

  constructor({
    storageAdapter,
    sessionTimeoutMs = DEFAULT_SESSION_TIMEOUT_MS,
    now = () => Date.now(),
    setTimer = (fn, ms) => setTimeout(fn, ms),
    clearTimer = (handle) => clearTimeout(handle),
    onLock = null,
  } = {}) {
    // Persistence boundary is chrome.storage.local exclusively; refuse any
    // adapter that does not prove it is that area.
    if (!storageAdapter || storageAdapter.areaName !== 'chrome.storage.local'
      || typeof storageAdapter.loadBlob !== 'function') {
      throw new Error('KEYSTORE_CHROME_STORAGE_LOCAL_ADAPTER_REQUIRED');
    }
    if (!Number.isFinite(sessionTimeoutMs) || sessionTimeoutMs <= 0
      || sessionTimeoutMs > MAX_SESSION_TIMEOUT_MS) {
      throw new Error('KEYSTORE_BAD_SESSION_TIMEOUT');
    }
    if (typeof now !== 'function' || typeof setTimer !== 'function'
      || typeof clearTimer !== 'function') {
      throw new Error('KEYSTORE_BAD_CLOCK_OR_TIMER');
    }
    this.#adapter = storageAdapter;
    this.#timeoutMs = sessionTimeoutMs;
    this.#now = now;
    this.#setTimer = setTimer;
    this.#clearTimer = clearTimer;
    this.#onLock = typeof onLock === 'function' ? onLock : null;
  }

  get isUnlocked() {
    if (this.#unlocked && this.#now() >= this.#expiresAt) this.lock();
    return this.#unlocked;
  }

  status() {
    if (!this.isUnlocked) return KEYSTORE_LOCKED_STATE;
    return Object.freeze({ state: 'UNLOCKED', authorized: true, expiresAt: this.#expiresAt });
  }

  // Explicit operator unlock only. operatorConfirmed must be the boolean
  // true from the extension UI; page/IPC-shaped truthy values do not count.
  // The blob is read from storage here — callers cannot inject a blob.
  async unlock({ passphrase, operatorConfirmed } = {}) {
    const generation = ++this.#generation;
    if (operatorConfirmed !== true
      || typeof passphrase !== 'string' || passphrase.length < 12) {
      this.lock();
      return KEYSTORE_UNAUTHORIZED_STATE;
    }
    let blob;
    try {
      blob = await this.#adapter.loadBlob();
    } catch {
      this.lock();
      return KEYSTORE_UNAUTHORIZED_STATE;
    }
    // Pin check before KDF: exact schema/kdf/cipher and exactly 600,000
    // iterations. Anything else is tamper and never reaches derivation.
    if (!isPlainObject(blob)
      || blob.schema !== VAULT_SCHEMA
      || blob.kdf !== 'PBKDF2-HMAC-SHA256'
      || blob.cipher !== 'AES-256-GCM'
      || blob.iterations !== PRODUCTION_PBKDF2_ITERATIONS) {
      this.lock();
      return KEYSTORE_UNAUTHORIZED_STATE;
    }
    const dec = await decryptVaultMaterial(passphrase, blob);
    if (!dec.ok || !(dec.material instanceof Uint8Array)
      || dec.material.length === 0 || dec.material.length > 4096) {
      if (dec.material instanceof Uint8Array) zeroize(dec.material);
      this.lock();
      return KEYSTORE_UNAUTHORIZED_STATE;
    }
    if (generation !== this.#generation) {
      // lock() (or a newer unlock) landed while deriving: discard + wipe.
      zeroize(dec.material);
      return KEYSTORE_LOCKED_STATE;
    }
    if (this.#material) zeroize(this.#material); // replace, never accumulate
    this.#material = dec.material;
    this.#unlocked = true;
    this.#expiresAt = this.#timeoutMs === null ? Infinity : this.#now() + this.#timeoutMs;
    this.#armTimer();
    return this.status();
  }

  // Zero-fill master material and drop the session. The zeroed buffer is
  // retained (bytes all zero) so zeroization is observable via the test
  // probe without ever exposing material bytes.
  lock() {
    this.#generation++;
    if (this.#timer !== null) {
      try { this.#clearTimer(this.#timer); } catch { /* timer already gone */ }
      this.#timer = null;
    }
    if (this.#material) zeroize(this.#material);
    const wasUnlocked = this.#unlocked;
    this.#unlocked = false;
    this.#expiresAt = 0;
    if (wasUnlocked && this.#onLock) {
      try { this.#onLock(); } catch { /* lock stands regardless */ }
    }
    return KEYSTORE_LOCKED_STATE;
  }

  // Sole use path for master material. fn receives a COPY (trusted
  // extension-context signing code only); the copy is zeroized whether
  // fn returns, throws, or retains the reference. A signer/prepare
  // error does NOT lock the session: a bad packet or a failed sign is
  // a refused operation, not a reason to demand the password again
  // (site-triggerable prepare errors must never DoS the unlock).
  // Only lock/timeout/OS-lock ends the session; if one lands while fn
  // runs, its result is discarded. Locked use is rejected.
  async withUnlockedMaterial(fn) {
    if (typeof fn !== 'function') return KEYSTORE_UNAUTHORIZED_STATE;
    if (!this.isUnlocked || !this.#material) return KEYSTORE_LOCKED_STATE;
    const generation = this.#generation;
    const copy = this.#material.slice();
    let result;
    try {
      result = await fn(copy);
    } catch {
      zeroize(copy);
      if (generation !== this.#generation || !this.isUnlocked) {
        return KEYSTORE_LOCKED_STATE;
      }
      return KEYSTORE_UNAUTHORIZED_STATE; // session stays unlocked
    }
    zeroize(copy);
    if (generation !== this.#generation || !this.isUnlocked) {
      return KEYSTORE_LOCKED_STATE;
    }
    return Object.freeze({ ok: true, result });
  }

  // Auto-lock setting applied by the background lifecycle controller.
  // timeoutMs null = 'never'/close-based (no time expiry; manual/OS
  // lock still zeroizes). Finite values are capped at 60 minutes, the
  // largest selectable auto-lock. Re-arms from the last-activity stamp
  // so a touch genuinely extends the session.
  applyAutoLock(timeoutMs, lastActiveAt = this.#now()) {
    if (timeoutMs !== null
      && (!Number.isFinite(timeoutMs) || timeoutMs <= 0 || timeoutMs > 60 * 60_000)) {
      return KEYSTORE_UNAUTHORIZED_STATE;
    }
    this.#timeoutMs = timeoutMs;
    if (this.#unlocked) {
      this.#expiresAt = timeoutMs === null ? Infinity : lastActiveAt + timeoutMs;
      this.#armTimer();
    }
    return this.status();
  }

  #armTimer() {
    if (this.#timer !== null) {
      try { this.#clearTimer(this.#timer); } catch { /* ignore */ }
      this.#timer = null;
    }
    if (this.#timeoutMs === null) return; // never/close-based: no timer
    const delay = Math.max(0, this.#expiresAt - this.#now());
    this.#timer = this.#setTimer(() => { this.#timer = null; this.lock(); }, delay);
    if (this.#timer && typeof this.#timer.unref === 'function') this.#timer.unref();
  }

  // Test/inspection surface: proves zeroization and lock state WITHOUT
  // exposing material bytes or a reference to the buffer.
  materialStateForTest() {
    return Object.freeze({
      unlocked: this.#unlocked,
      bufferLength: this.#material ? this.#material.length : 0,
      bufferAllZero: this.#material ? this.#material.every((b) => b === 0) : true,
      expiresAt: this.#expiresAt,
    });
  }
}
