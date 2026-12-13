// Hardware Abstraction Layer: one universal PSBT flow, decoupled from vendor
// SDKs. Routes an approved packet to a selected adapter (or local vault
// signer callback). Fail-lock + audit integrated; nonce single-use.
import { validatePsbtPacket } from './psbt.js';

export class Hal {
  #adapters; #failLock; #audit; #usedNonces = new Set(); #now;
  constructor({ adapters = {}, failLock = null, audit = null, now = () => Date.now() } = {}) {
    this.#adapters = adapters; this.#failLock = failLock; this.#audit = audit; this.#now = now;
  }
  async fingerprint(canonical) {
    const d = await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical));
    return Buffer.from(d).toString('hex');
  }
  // Prepare = validate + human-readable summary + fingerprint for display.
  async prepare(packet) {
    const open = this.#failLock?.assertOpen(); if (open && !open.ok) return open;
    const v = validatePsbtPacket(packet, this.#now());
    if (!v.ok) { await this.#failLock?.trip(`PSBT_REJECTED:${v.error}`); return v; }
    if (this.#usedNonces.has(packet.nonce)) return { ok: false, error: 'PSBT_NONCE_REPLAY' };
    return { ok: true, summary: v.summary, fingerprint: await this.fingerprint(v.canonical),
      canonical: v.canonical, nonce: packet.nonce };
  }
  async sign({ deviceId, packet, displayedFingerprint, userConfirmedOnDevice, userApproved }) {
    const open = this.#failLock?.assertOpen(); if (open && !open.ok) return open;
    if (userApproved !== true) return { ok: false, error: 'USER_APPROVAL_REQUIRED' };
    const adapter = this.#adapters[deviceId];
    if (!adapter) return { ok: false, error: 'HAL_UNKNOWN_DEVICE' };
    const prep = await this.prepare(packet);
    if (!prep.ok) return prep;
    this.#usedNonces.add(packet.nonce); // burn before signing
    const res = await adapter.signPsbt({
      canonical: prep.canonical, fingerprint: prep.fingerprint,
      displayedFingerprint, userConfirmedOnDevice,
    });
    if (!res.ok) {
      if (res.error === 'DEVICE_FINGERPRINT_MISMATCH') await this.#failLock?.trip('SIGNING_REDIRECT_ATTEMPT');
      await this.#audit?.append({ type: 'HAL_SIGN_REJECTED', device: deviceId, result: res.error, payloadType: 'PSBT' });
      return res;
    }
    await this.#audit?.append({ type: 'HAL_SIGN_OK', device: deviceId, result: 'SIMULATED', payloadType: 'PSBT', chainId: packet.chainId });
    return { ok: true, ...res, summary: prep.summary };
  }
}
