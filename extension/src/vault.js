// Vault core: keys live only in private fields of this closure/class instance,
// inside the extension background context. Never exported, never persisted here,
// never sent over IPC. Signer is injected (WebCrypto in browser, node:crypto in tests).
import { isOriginAllowed, DEFAULT_ALLOWLIST } from './origin.js';
import { validateIpcMessage } from './ipc.js';
import { validatePsbtPacket } from './psbt-packet.js';

const MAX_NONCES = 4096;

export class Vault {
  #signer = null;          // { sign(canonical)->Promise<string>, publicId: string }
  #locked = true;
  #usedNonces = new Set();
  #pending = new Map();    // requestId -> { canonical, origin, expiresAt }
  #allowlist;
  #now;
  constructor({ allowlist = DEFAULT_ALLOWLIST, now = () => Date.now() } = {}) {
    this.#allowlist = allowlist; this.#now = now;
  }
  // Test/dev only: ephemeral in-memory signer. Production unlock derives keys
  // from user passphrase inside background; that flow is design-gated (see spec).
  unlockWithEphemeralSigner(signer) {
    if (!signer || typeof signer.sign !== 'function' || typeof signer.publicId !== 'string') {
      return { ok: false, error: 'VAULT_BAD_SIGNER' };
    }
    this.#signer = signer; this.#locked = false;
    return { ok: true };
  }
  lock() { this.#signer = null; this.#locked = true; this.#pending.clear(); return { ok: true }; }
  // Stale-pending sweep (launch audit): expired sign requests must not
  // linger in the popup or count against the pending cap forever.
  #prunePending() {
    const now = this.#now();
    for (const [id, p] of this.#pending) if (p.expiresAt <= now) this.#pending.delete(id);
  }
  get locked() { return this.#locked; }

  // Entry point for page-originated IPC. sender = { origin, frameId, topOrigin, embedded }
  async handlePageMessage(msg, sender = {}) {
    try { return await this.#handle(msg, sender); }
    catch { return { ok: false, error: 'VAULT_INTERNAL_FAIL_CLOSED' }; }
  }
  async #handle(msg, sender) {
    const v = validateIpcMessage(msg);
    if (!v.ok) return v;
    const { id, method, params } = v.value;
    // Clickjacking / framing defense: signing prompts only for top-level frames
    // whose origin matches the sender origin exactly.
    if (sender.embedded === true || (sender.frameId !== undefined && sender.frameId !== 0)) {
      return { ok: false, error: 'FRAME_EMBEDDED_REJECTED' };
    }
    if (!isOriginAllowed(sender.origin, this.#allowlist)) return { ok: false, error: 'ORIGIN_NOT_ALLOWED' };
    if (sender.topOrigin !== undefined && sender.topOrigin !== sender.origin) {
      return { ok: false, error: 'ORIGIN_FRAME_MISMATCH' };
    }
    if (method === 'kat_lockStatus') return { ok: true, result: { locked: this.#locked } };
    if (this.#locked || !this.#signer) return { ok: false, error: 'VAULT_LOCKED' };
    if (method === 'kat_getAccounts') return { ok: true, result: { accounts: [this.#signer.publicId] } };
    if (method === 'kat_signPsbt') {
      // Only signing path. Packet validated by the PSBT barrier; summary
      // derived from packet bytes. Page can never confirm.
      this.#prunePending();
      const payload = validatePsbtPacket(params.packet, this.#now());
      if (!payload.ok) return payload;
      if (this.#usedNonces.has(payload.fields.nonce)) return { ok: false, error: 'NONCE_REPLAY' };
      if (this.#pending.has(id)) return { ok: false, error: 'DUPLICATE_REQUEST_ID' };
      for (const p of this.#pending.values()) {
        if (p.nonce === payload.fields.nonce) return { ok: false, error: 'NONCE_ALREADY_PENDING' };
      }
      if (this.#pending.size >= 16) return { ok: false, error: 'TOO_MANY_PENDING' };
      this.#pending.set(id, { canonical: payload.canonical, nonce: payload.fields.nonce, summary: payload.fields.summary, fields: payload.fields, expiresAt: payload.fields.expiresAt, origin: sender.origin });
      return { ok: true, result: { status: 'PENDING_USER_CONFIRMATION', requestId: id, summary: payload.fields.summary } };
    }
    return { ok: false, error: 'IPC_UNKNOWN_METHOD' };
  }

  pendingForUi() {
    this.#prunePending();
    return [...this.#pending.entries()].map(([requestId, p]) =>
      ({ requestId, summary: p.summary, origin: p.origin, expiresAt: p.expiresAt,
        breakdown: p.fields ? { chainId: p.fields.chainId, inputs: p.fields.inputs,
          outputs: p.fields.outputs, feeSat: p.fields.feeSat,
          inSumSat: p.fields.inSumSat, outSumSat: p.fields.outSumSat,
          protectedInputCount: p.fields.protectedInputCount } : null }));
  }
  // Extension-UI-only cancellation (mid-prompt close/cancel). Page cannot call this.
  cancelFromExtensionUi(requestId) {
    if (!this.#pending.delete(requestId)) return { ok: false, error: 'NO_PENDING_REQUEST' };
    return { ok: true, result: { cancelled: requestId } };
  }

  // Only extension UI context may call this (background enforces sender.id === runtime.id).
  async confirmFromExtensionUi(requestId, { userApproved } = {}) {
    const pending = this.#pending.get(requestId);
    if (!pending) return { ok: false, error: 'NO_PENDING_REQUEST' };
    this.#pending.delete(requestId);
    if (userApproved !== true) return { ok: false, error: 'USER_REJECTED' };
    if (this.#locked || !this.#signer) return { ok: false, error: 'VAULT_LOCKED' };
    if (pending.expiresAt <= this.#now()) return { ok: false, error: 'PAYLOAD_EXPIRED_AT_CONFIRM' };
    if (this.#usedNonces.has(pending.nonce)) return { ok: false, error: 'NONCE_REPLAY' };
    if (this.#usedNonces.size >= MAX_NONCES) return { ok: false, error: 'NONCE_STORE_FULL_FAIL_CLOSED' };
    this.#usedNonces.add(pending.nonce); // burn nonce before signing: replay-proof even on error
    const signer = this.#signer;
    let signature;
    try { signature = await signer.sign(pending.canonical); }
    catch { return { ok: false, error: 'SIGNER_FAILED_FAIL_CLOSED' }; }
    // Lock (or signer swap) during async signing discards the signature.
    if (this.#locked || this.#signer !== signer) return { ok: false, error: 'VAULT_LOCKED_DURING_SIGN' };
    if (typeof signature !== 'string' || signature.length === 0) return { ok: false, error: 'SIGNER_BAD_OUTPUT' };
    return { ok: true, result: { signature, canonical: pending.canonical } };
  }
}
