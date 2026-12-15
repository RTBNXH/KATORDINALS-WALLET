// Hardware Abstraction Layer: one universal PSBT flow, decoupled from vendor
// SDKs. Routes an approved packet to a selected adapter (or local vault
// signer callback). Fail-lock + audit integrated; nonce single-use.
import { validatePsbtPacket } from './psbt.js';
import { bytesToHex } from '../../core/src/bytes.js';
import { parsePsbt, verifyRenderBinding, PsbtParseError } from './psbt-parser.js';

export class Hal {
  #adapters; #failLock; #audit; #usedNonces = new Set(); #usedRenderHashes = new Set(); #now; #onNexusSyncBreak;
  constructor({ adapters = {}, failLock = null, audit = null, now = () => Date.now(),
    onNexusSyncBreak = null } = {}) {
    this.#adapters = adapters; this.#failLock = failLock; this.#audit = audit; this.#now = now;
    this.#onNexusSyncBreak = onNexusSyncBreak;
  }
  // Immutable parsing barrier: raw PSBT bytes are parsed + semantically
  // verified BEFORE any adapter sees them. Any parser exception blocks the
  // HAL (latched fail-lock) and trips Nexus treasury stasis. Zero signing,
  // zero partial state on anomaly.
  async #barrierTrip(code) {
    await this.#failLock?.trip(`PSBT_BARRIER:${code}`);
    try { this.#onNexusSyncBreak?.({ type: 'NEXUS_TREASURY_SYNC_BREAK',
      reason: code, stasisLocked: true }); } catch { /* signal must not unblock */ }
    await this.#audit?.append({ type: 'PSBT_BARRIER_REJECT', result: code, payloadType: 'PSBT' });
    return { ok: false, error: code, halted: true, nexusStasis: true };
  }
  async prepareRawPsbt(bytes, opts = {}) {
    const open = this.#failLock?.assertOpen(); if (open && !open.ok) return open;
    try {
      const analysis = parsePsbt(bytes, opts);
      return { ok: true, analysis, display: analysis.display,
        summary: analysis.display.lines.join('\n'), fingerprint: analysis.renderHash };
    } catch (e) {
      if (e instanceof PsbtParseError) return this.#barrierTrip(e.code);
      return this.#barrierTrip('PSBT_PARSER_EXCEPTION');
    }
  }
  async signRawPsbt({ deviceId, bytes, chainId, account = null, display,
    userConfirmedOnDevice, userApproved }) {
    const open = this.#failLock?.assertOpen(); if (open && !open.ok) return open;
    if (userApproved !== true) return { ok: false, error: 'USER_APPROVAL_REQUIRED' };
    const adapter = this.#adapters[deviceId];
    if (!adapter) return { ok: false, error: 'HAL_UNKNOWN_DEVICE' };
    // Re-parse at signing time + render binding: one bit shifted post-render
    // (or a cross-chain replay of the rendered display) aborts + latches.
    let analysis;
    try {
      verifyRenderBinding(bytes, display, chainId);
      analysis = parsePsbt(bytes, { chainId, account });
      if (analysis.renderHash !== display.renderHash) throw new PsbtParseError('PSBT_RENDER_BINDING_BROKEN');
    } catch (e) {
      if (e instanceof PsbtParseError) return this.#barrierTrip(e.code);
      return this.#barrierTrip('PSBT_PARSER_EXCEPTION');
    }
    // Single-use authorization: the rendered hash is reserved before the
    // adapter await (concurrent replay cannot race) and burned on success.
    // Re-signing the identical PSBT under the same render is replay, never
    // a second silent authorization. Released only if the adapter refuses.
    if (this.#usedRenderHashes.has(analysis.renderHash)) {
      await this.#failLock?.trip('SIGNING_REPLAY_ATTEMPT');
      try { this.#onNexusSyncBreak?.({ type: 'NEXUS_TREASURY_SYNC_BREAK',
        reason: 'PSBT_AUTHORIZATION_REPLAY', stasisLocked: true }); } catch { /* signal must not unblock */ }
      return { ok: false, error: 'PSBT_AUTHORIZATION_REPLAY', halted: true, nexusStasis: true };
    }
    this.#usedRenderHashes.add(analysis.renderHash);
    let res;
    try {
      res = await adapter.signPsbt({ canonical: analysis.psbtHash,
      bytes, display, chainId, account,
      fingerprint: analysis.renderHash, displayedFingerprint: display.renderHash,
        userConfirmedOnDevice });
    } catch {
      this.#usedRenderHashes.delete(analysis.renderHash);
      await this.#failLock?.trip('HAL_ADAPTER_EXCEPTION');
      return { ok: false, error: 'HAL_ADAPTER_EXCEPTION', halted: true };
    }
    if (!res.ok) {
      this.#usedRenderHashes.delete(analysis.renderHash); // refusal releases
      if (res.error === 'DEVICE_FINGERPRINT_MISMATCH') await this.#failLock?.trip('SIGNING_REDIRECT_ATTEMPT');
      await this.#audit?.append({ type: 'HAL_SIGN_REJECTED', device: deviceId, result: res.error, payloadType: 'PSBT' });
      return res;
    }
    await this.#audit?.append({ type: 'HAL_SIGN_OK', device: deviceId, result: 'SIMULATED',
      payloadType: 'PSBT', chainId });
    return { ok: true, ...res, summary: analysis.display.lines.join('\n'),
      feeSat: analysis.feeSat, feeRateSatVb: analysis.feeRateSatVb };
  }
  async fingerprint(canonical) {
    const d = await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical));
    return bytesToHex(d);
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
