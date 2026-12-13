// WalletConnect v2 session protocol — local MODEL only. No relay, no network,
// no real session keys. Sessions store no unblinded signing tokens or raw
// credentials: id, origin, chains, methods, expiry only.
import { validatePsbtPacket } from '../../hal/src/psbt.js';
import { isOriginAllowed, normalizeOrigin } from '../../extension/src/origin.js';

export const WC_CHAINS = Object.freeze(['eip155:11155111', 'kat:regtest', 'kat:testnet']); // no mainnet
export const WC_METHODS = Object.freeze(['personal_sign', 'eth_sendTransaction', 'kat_signPsbt']);
export const WC_EVENTS = Object.freeze(['accountsChanged', 'chainChanged']);
const fail = (error) => ({ ok: false, error });

function originOf(url) {
  try {
    const u = new URL(url);
    if (u.protocol !== 'https:' || u.username || u.password) return null;
    return u.origin;
  } catch { return null; }
}

// Translate a request into human-readable parameters. Unknown/blind payloads reject.
export function translateRequest(method, params, now = Date.now()) {
  if (!WC_METHODS.includes(method)) return fail('WC_METHOD_NOT_ALLOWED');
  if (!params || typeof params !== 'object' || Array.isArray(params)) return fail('WC_BAD_PARAMS');
  if (method === 'personal_sign') {
    if (typeof params.message !== 'string' || params.message.length === 0 || params.message.length > 2000) {
      return fail('WC_BAD_MESSAGE');
    }
    // Reject hex-blob blind signing: user must see readable text.
    if (/^0x[0-9a-fA-F]+$/.test(params.message.trim())) return fail('WC_BLIND_SIGNING_REJECTED');
    return { ok: true, summary: `Sign message:\n${params.message}`, payloadType: 'EIP155_PERSONAL_SIGN' };
  }
  if (method === 'eth_sendTransaction') {
    const { to, valueWei, data } = params;
    if (typeof to !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(to)) return fail('WC_BAD_RECIPIENT');
    if (typeof valueWei !== 'string' || !/^\d+$/.test(valueWei)) return fail('WC_BAD_VALUE');
    if (data !== undefined && data !== '0x') return fail('WC_CONTRACT_DATA_NOT_SUPPORTED');
    return { ok: true, summary: `Send ${valueWei} wei to ${to}`, payloadType: 'EIP155_TRANSACTION' };
  }
  const v = validatePsbtPacket(params.packet, now);
  if (!v.ok) return v;
  return { ok: true, summary: v.summary, payloadType: 'KAT_PSBT', canonical: v.canonical };
}

export class WalletConnectSessions {
  #sessions = new Map(); #pending = new Map(); #usedRequestIds = new Set();
  #failLock; #audit; #now; #sign; #maxSessions;
  constructor({ failLock = null, audit = null, now = () => Date.now(), sign = null, maxSessions = 8 } = {}) {
    this.#failLock = failLock; this.#audit = audit; this.#now = now; this.#sign = sign;
    this.#maxSessions = maxSessions;
  }
  get activeCount() { return this.#sessions.size; }
  // Approval workflow: exact chains/permissions/provenance shown before approval.
  async propose(proposal) {
    const open = this.#failLock?.assertOpen(); if (open && !open.ok) return open;
    if (!proposal || typeof proposal !== 'object') return fail('WC_BAD_PROPOSAL');
    const { id, origin, proposer, chains, methods, events = [] } = proposal;
    if (typeof id !== 'string' || id.length < 8 || id.length > 128) return fail('WC_BAD_SESSION_ID');
    if (this.#sessions.has(id)) return fail('WC_DUPLICATE_SESSION');
    if (this.#sessions.size >= this.#maxSessions) return fail('WC_TOO_MANY_SESSIONS');
    const o = originOf(origin ?? '');
    // Byte-exact allowlist (audit fix 2026-12-13): any-https is NOT enough.
    if (!o || o !== origin || !isOriginAllowed(origin) || normalizeOrigin(origin) !== origin) {
      await this.#failLock?.trip('WC_ORIGIN_NOT_ALLOWLISTED'); return fail('WC_ORIGIN_NOT_ALLOWLISTED'); }
    // Provenance: proposer URL origin must exactly match connection origin.
    if (!proposer || originOf(proposer.url ?? '') !== o
      || typeof proposer.name !== 'string' || proposer.name.length === 0 || proposer.name.length > 80) {
      await this.#failLock?.trip('WC_PROVENANCE_MISMATCH');
      return fail('WC_PROVENANCE_NOT_VERIFIED');
    }
    if (!Array.isArray(chains) || chains.length === 0 || chains.some((c) => !WC_CHAINS.includes(c))) {
      return fail('WC_CHAIN_NOT_ALLOWED');
    }
    if (!Array.isArray(methods) || methods.length === 0 || methods.some((m) => !WC_METHODS.includes(m))) {
      return fail('WC_METHOD_NOT_ALLOWED');
    }
    if (!Array.isArray(events) || events.some((e) => !WC_EVENTS.includes(e))) return fail('WC_EVENT_NOT_ALLOWED');
    const pending = { id, origin: o, chains: [...chains], methods: [...methods], events: [...events] };
    this.#pending.set(id, pending);
    return { ok: true, approvalPrompt: {
      dapp: proposer.name, origin: o, chains: [...chains], methods: [...methods], events: [...events],
      warning: 'Verify this dApp origin before approving. No mainnet chains.',
    }, _pending: pending };
  }
  async approve(pending, { userApproved, ttlMs = 3_600_000 } = {}) {
    if (userApproved !== true) return fail('USER_REJECTED_SESSION');
    // Audit fix: only a pending proposal issued by propose() can be approved;
    // caller-forged pending objects are rejected and consumed proposals die.
    const issued = pending && this.#pending.get(pending.id);
    if (!issued || issued !== pending || this.#sessions.has(pending.id)) {
      await this.#failLock?.trip('WC_FORGED_PENDING'); return fail('WC_BAD_SESSION'); }
    this.#pending.delete(pending.id);
    const session = { ...pending, expiresAt: this.#now() + Math.min(ttlMs, 86_400_000) };
    this.#sessions.set(session.id, session);
    await this.#audit?.append({ type: 'WC_SESSION_APPROVED', sessionId: session.id, result: 'OK' });
    return { ok: true, sessionId: session.id, expiresAt: session.expiresAt };
  }
  async request({ sessionId, requestId, origin, chainId, method, params, userApproved }) {
    const open = this.#failLock?.assertOpen(); if (open && !open.ok) return open;
    const s = this.#sessions.get(sessionId);
    if (!s) return fail('WC_UNKNOWN_SESSION');
    if (s.expiresAt <= this.#now()) { this.#sessions.delete(sessionId); return fail('WC_SESSION_EXPIRED'); }
    // Rapid origin change / anomaly: terminate session immediately + latch halt.
    if (origin !== s.origin) {
      this.#sessions.delete(sessionId);
      await this.#failLock?.trip('WC_ORIGIN_CHANGE');
      await this.#audit?.append({ type: 'WC_SESSION_TERMINATED', sessionId, result: 'ORIGIN_CHANGE' });
      return fail('WC_ORIGIN_CHANGE_TERMINATED');
    }
    if (!s.chains.includes(chainId)) return fail('WC_CHAIN_NOT_IN_SESSION');
    if (!s.methods.includes(method)) return fail('WC_METHOD_NOT_IN_SESSION');
    if (typeof requestId !== 'string' || requestId.length < 8) return fail('WC_BAD_REQUEST_ID');
    if (this.#usedRequestIds.has(requestId)) return fail('WC_REQUEST_REPLAY');
    const t = translateRequest(method, params, this.#now());
    if (!t.ok) { await this.#failLock?.trip(`WC_MALFORMED_FRAME:${t.error}`); return t; }
    if (userApproved !== true) return { ok: true, status: 'PENDING_USER_CONFIRMATION', summary: t.summary };
    this.#usedRequestIds.add(requestId); // burn before signing
    if (typeof this.#sign !== 'function') return fail('WC_NO_SIGNER_CONFIGURED');
    let signature;
    try { signature = await this.#sign({ method, chainId, summary: t.summary, canonical: t.canonical ?? t.summary }); }
    catch { await this.#failLock?.trip('WC_SIGNER_EXCEPTION'); return fail('WC_SIGN_FAIL_CLOSED'); }
    await this.#audit?.append({ type: 'WC_REQUEST_SIGNED', sessionId, payloadType: t.payloadType, result: 'OK', chainId });
    return { ok: true, signature, summary: t.summary };
  }
  async terminate(sessionId, reason = 'USER') {
    const existed = this.#sessions.delete(sessionId);
    if (existed) await this.#audit?.append({ type: 'WC_SESSION_TERMINATED', sessionId, result: reason });
    return { ok: existed };
  }
  // Manual kill switch: revokes every active session immediately.
  async killSwitch() {
    const n = this.#sessions.size;
    this.#sessions.clear(); this.#pending.clear();
    await this.#audit?.append({ type: 'WC_KILL_SWITCH', result: `REVOKED_${n}` });
    return { ok: true, revoked: n };
  }
  // Test/inspection surface: proves no tokens/credentials are cached.
  snapshotForTest() { return [...this.#sessions.values()].map((s) => ({ ...s })); }
}
