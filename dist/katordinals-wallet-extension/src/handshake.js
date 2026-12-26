// Portal<->wallet authorization handshake (pre-audit model).
//
// Honest channel note: window.postMessage is NOT encrypted and any page
// script can forge same-origin messages. So this layer never trusts the
// page: the background derives origin from the browser sender, the
// content bridge (isolated world) holds the ephemeral session key, and
// the page only ever receives an unprivileged request proxy AFTER
// (1) exact-origin allowlist match, (2) nonce challenge-response HMAC
// from the isolated bridge, and (3) explicit user consent in the
// extension permission modal. Every later request is revalidated
// against the authorized session; exposure of the proxy grants nothing
// by itself. No real keys: session keys are ephemeral test material.
import { isOriginAllowed, normalizeOrigin, DEFAULT_ALLOWLIST } from './origin.js';

export const HANDSHAKE_CHAINS = Object.freeze(['kat:regtest', 'kat:testnet']);
export const HANDSHAKE_TTL_MS = 60_000;
export const SESSION_TTL_MS = 15 * 60_000;

// Immutable fallback states: frozen, no error/stack/trace fields, ever.
// Locked/uninstalled/revoked all collapse to these two shapes.
export const UNAUTHORIZED_STATE = Object.freeze({ state: 'UNAUTHORIZED', authorized: false });
export const LOCKED_STATE = Object.freeze({ state: 'LOCKED', authorized: false });

const isPlainObject = (v) => typeof v === 'object' && v !== null && !Array.isArray(v)
  && Object.getPrototypeOf(v) === Object.prototype;
const HEX = /^[0-9a-f]{32,128}$/;

// Permission modal model: exactly what popup.html renders (textContent
// only). Origin, chains, and PSBT parameters verbatim — no blind consent.
export function buildPermissionPrompt({ origin, chains, psbt } = {}) {
  const o = normalizeOrigin(origin);
  if (!o) return { ok: false, error: 'PROMPT_BAD_ORIGIN' };
  if (!Array.isArray(chains) || chains.length === 0 || chains.length > 4
    || chains.some((c) => !HANDSHAKE_CHAINS.includes(c))) {
    return { ok: false, error: 'PROMPT_CHAIN_NOT_ALLOWED' }; // mainnet rejected here
  }
  let psbtView = null;
  if (psbt !== undefined) {
    if (!isPlainObject(psbt)) return { ok: false, error: 'PROMPT_BAD_PSBT' };
    const { summary, recipient, amount, fee, inputs, outputs } = psbt;
    if (typeof summary !== 'string' || summary.length < 8 || summary.length > 280) {
      return { ok: false, error: 'PROMPT_PSBT_SUMMARY_REQUIRED' };
    }
    if (typeof recipient !== 'string' || !/^[A-Za-z0-9:_-]{3,128}$/.test(recipient)) {
      return { ok: false, error: 'PROMPT_PSBT_BAD_RECIPIENT' };
    }
    if (typeof amount !== 'string' || !/^(0|[1-9]\d*)(\.\d{1,8})?$/.test(amount)) {
      return { ok: false, error: 'PROMPT_PSBT_BAD_AMOUNT' };
    }
    if (fee !== undefined && (typeof fee !== 'string' || !/^(0|[1-9]\d*)(\.\d{1,8})?$/.test(fee))) {
      return { ok: false, error: 'PROMPT_PSBT_BAD_FEE' };
    }
    for (const [k, v] of [['inputs', inputs], ['outputs', outputs]]) {
      if (v !== undefined && (!Number.isSafeInteger(v) || v < 0 || v > 10000)) {
        return { ok: false, error: `PROMPT_PSBT_BAD_${k.toUpperCase()}` };
      }
    }
    psbtView = Object.freeze({ summary, recipient, amount,
      fee: fee ?? null, inputs: inputs ?? null, outputs: outputs ?? null });
  }
  return { ok: true, prompt: Object.freeze({
    kind: 'KAT_PERMISSION_REQUEST', origin: o,
    chains: Object.freeze([...chains]), psbt: psbtView,
    warning: 'Only approve if you opened this site. Keys never leave the extension vault.',
  }) };
}

// Background-side authority. mac(keyHex, message) -> hex is injected
// (node:crypto HMAC-SHA256 in tests, WebCrypto adapter in browser);
// randomHex(bytes) -> hex likewise. onSyncBreak(signal) fires on any
// bypass probe so Nexus can break treasury sync (stasis, visual only).
export class HandshakeAuthority {
  #allowlist; #mac; #randomHex; #now; #onSyncBreak;
  #challenges = new Map(); // challengeId -> {origin, nonce, expiresAt}
  #pendingConsent = new Map(); // consentId -> {origin, chains, prompt, expiresAt}
  #sessions = new Map(); // sessionId -> {origin, chains, expiresAt, revoked}
  #decided = new Map(); // consentId -> {result, origin, expiresAt} single-delivery to bridge
  #locked = true;
  constructor({ allowlist = DEFAULT_ALLOWLIST, mac, randomHex,
    now = () => Date.now(), onSyncBreak = null } = {}) {
    if (typeof mac !== 'function' || typeof randomHex !== 'function') {
      throw new Error('HANDSHAKE_CRYPTO_REQUIRED');
    }
    this.#allowlist = allowlist; this.#mac = mac; this.#randomHex = randomHex;
    this.#now = now; this.#onSyncBreak = onSyncBreak;
  }
  get locked() { return this.#locked; }
  unlock() { this.#locked = false; return { ok: true }; }
  // Lock/uninstall/revoke: sessions die, fallback is immutable LOCKED.
  lockAll() {
    this.#locked = true;
    this.#sessions.clear(); this.#challenges.clear(); this.#pendingConsent.clear(); this.#decided.clear();
    return LOCKED_STATE;
  }
  // Disconnect All Sites: every session/challenge/consent dies, but the
  // vault itself stays unlocked (unlike lockAll). Sites must reconnect
  // with fresh consent; the persisted connected-sites list is cleared
  // by the background alongside this.
  disconnectAll() {
    const origins = [...new Set([...this.#sessions.values()].map((s) => s.origin))];
    this.#sessions.clear(); this.#challenges.clear();
    this.#pendingConsent.clear(); this.#decided.clear();
    return Object.freeze({ state: 'DISCONNECTED', authorized: false,
      origins: Object.freeze(origins) });
  }
  // Revoking an origin kills its sessions AND any in-flight handshake
  // for it: a consent/challenge/decided result created before the
  // disconnect must never mint a session after it. Works locked too
  // (revocation never requires unlock); reconnect needs fresh consent.
  #revokeOrigin(o) {
    for (const [id, s] of this.#sessions) if (s.origin === o) this.#sessions.delete(id);
    for (const [id, c] of this.#challenges) if (c.origin === o) this.#challenges.delete(id);
    for (const [id, p] of this.#pendingConsent) if (p.origin === o) this.#pendingConsent.delete(id);
    for (const [id, d] of this.#decided) if (d.origin === o) this.#decided.delete(id);
  }
  revoke(origin) {
    this.#revokeOrigin(normalizeOrigin(origin));
    return UNAUTHORIZED_STATE;
  }
  // disconnect(): revoke exactly this session (origin must match).
  revokeSession(sessionId, senderOrigin) {
    const s = this.#sessions.get(sessionId);
    if (!s || normalizeOrigin(senderOrigin) !== s.origin) return UNAUTHORIZED_STATE;
    this.#revokeOrigin(s.origin);
    return Object.freeze({ state: 'DISCONNECTED', authorized: false, origin: s.origin });
  }
  // Auto-reconnect after page reload: same session, new tab binding.
  touchSession(sessionId, senderOrigin, tabId) {
    const auth = this.authorizeRequest({ sessionId, senderOrigin });
    if (!auth.authorized) return auth;
    const s = this.#sessions.get(sessionId);
    if (s && Number.isInteger(tabId)) s.tabId = tabId;
    return auth;
  }
  // Live sessions for event fan-out (accountsChanged/networkChanged).
  // Tab ids only; session ids never leave the background.
  sessionTabs() {
    const out = [];
    for (const s of this.#sessions.values()) {
      if (s.expiresAt > this.#now() && Number.isInteger(s.tabId)) {
        out.push(Object.freeze({ tabId: s.tabId, origin: s.origin,
          chains: Object.freeze([...s.chains]) }));
      }
    }
    return out;
  }
  #probe(reason) {
    // Bypass probe -> Nexus treasury sync break. Signal only; consensus
    // untouched, treasury view goes stasis until operator review.
    try {
      this.#onSyncBreak?.(Object.freeze({
        type: 'NEXUS_TREASURY_SYNC_BREAK', reason, at: this.#now(),
        treasuryView: 'STASIS_LOCKED', consensusTouched: false,
      }));
    } catch { /* signal sink failure never opens the gate */ }
    return UNAUTHORIZED_STATE;
  }
  // Step 1: portal (via isolated bridge) presents claimed origin; the
  // browser-derived sender origin must byte-match it and the allowlist.
  // The bridge REGISTERs its ephemeral session key here (background-only
  // channel, never page-visible). Previously the key was supplied in the
  // same message as the proof, so anyone could mint a key + valid proof:
  // the challenge-response authenticated nothing.
  beginHandshake({ claimedOrigin, senderOrigin, chains, embedded,
    sessionKeyHex, tabId } = {}) {
    try {
      if (this.#locked) return LOCKED_STATE;
      if (embedded === true) return this.#probe('EMBEDDED_FRAME');
      const claimed = normalizeOrigin(claimedOrigin);
      const sender = normalizeOrigin(senderOrigin);
      if (!claimed || !sender || claimed !== sender) return this.#probe('ORIGIN_MISMATCH');
      if (!isOriginAllowed(sender, this.#allowlist)) return this.#probe('ORIGIN_NOT_WHITELISTED');
      if (!Array.isArray(chains) || chains.length === 0
        || chains.some((c) => !HANDSHAKE_CHAINS.includes(c))) {
        return this.#probe('CHAIN_NOT_ALLOWED'); // mainnet broadcast attempt
      }
      if (typeof sessionKeyHex !== 'string' || !HEX.test(sessionKeyHex)) {
        return this.#probe('BRIDGE_KEY_NOT_REGISTERED');
      }
      if (this.#challenges.size >= 64) return UNAUTHORIZED_STATE;
      const challengeId = this.#randomHex(16);
      const nonce = this.#randomHex(32);
      this.#challenges.set(challengeId, {
        origin: sender, chains: [...chains], nonce, sessionKeyHex,
        tabId: Number.isInteger(tabId) ? tabId : null,
        expiresAt: this.#now() + HANDSHAKE_TTL_MS,
      });
      return Object.freeze({ state: 'CHALLENGE', challengeId, nonce,
        origin: sender, chains: Object.freeze([...chains]) });
    } catch { return UNAUTHORIZED_STATE; }
  }
  // Step 2: isolated bridge answers HMAC(sessionKey, challenge) and the
  // user-consent prompt is created. Provider is NOT exposed yet.
  async answerChallenge({ challengeId, sessionKeyHex, proofHex, senderOrigin, psbt } = {}) {
    try {
      if (this.#locked) return LOCKED_STATE;
      const ch = this.#challenges.get(challengeId);
      if (!ch) return this.#probe('UNKNOWN_CHALLENGE');
      this.#challenges.delete(challengeId); // single-use, burned pre-verify
      if (ch.expiresAt <= this.#now()) return UNAUTHORIZED_STATE;
      if (normalizeOrigin(senderOrigin) !== ch.origin) return this.#probe('ORIGIN_SWITCH_MID_HANDSHAKE');
      // A key supplied at answer time is never trusted; if present it
      // must equal the key registered at begin (key-swap = probe).
      if (sessionKeyHex !== undefined && sessionKeyHex !== ch.sessionKeyHex) {
        return this.#probe('BRIDGE_KEY_SWAP');
      }
      if (typeof proofHex !== 'string' || !HEX.test(proofHex)) {
        return this.#probe('BAD_PROOF_SHAPE');
      }
      const expected = await this.#mac(ch.sessionKeyHex,
        `KAT-HANDSHAKE|${ch.origin}|${ch.chains.join(',')}|${ch.nonce}`);
      let diff = expected.length ^ proofHex.length;
      for (let i = 0; i < Math.min(expected.length, proofHex.length); i++) {
        diff |= expected.charCodeAt(i) ^ proofHex.charCodeAt(i);
      }
      if (diff !== 0) return this.#probe('BAD_PROOF_MAC');
      const built = buildPermissionPrompt({ origin: ch.origin, chains: ch.chains, psbt });
      if (!built.ok) return UNAUTHORIZED_STATE;
      const consentId = this.#randomHex(16);
      this.#pendingConsent.set(consentId, {
        origin: ch.origin, chains: ch.chains, prompt: built.prompt,
        tabId: ch.tabId ?? null,
        expiresAt: this.#now() + HANDSHAKE_TTL_MS,
      });
      return Object.freeze({ state: 'PENDING_USER_CONSENT', consentId, prompt: built.prompt });
    } catch { return UNAUTHORIZED_STATE; }
  }
  // Step 3: extension UI only (background enforces sender). Approval
  // creates the session; only now may the bridge expose the provider.
  decideConsent(consentId, { userApproved, fromExtensionUi } = {}) {
    try {
      if (fromExtensionUi !== true) return this.#probe('CONSENT_NOT_FROM_EXTENSION_UI');
      const pending = this.#pendingConsent.get(consentId);
      if (!pending) return UNAUTHORIZED_STATE;
      this.#pendingConsent.delete(consentId);
      if (this.#locked) return LOCKED_STATE;
      if (userApproved !== true) {
        this.#decided.set(consentId, { result: UNAUTHORIZED_STATE,
          origin: pending.origin, expiresAt: this.#now() + HANDSHAKE_TTL_MS });
        return UNAUTHORIZED_STATE;
      }
      if (pending.expiresAt <= this.#now()) return UNAUTHORIZED_STATE;
      const sessionId = this.#randomHex(16);
      this.#sessions.set(sessionId, {
        origin: pending.origin, chains: pending.chains,
        tabId: pending.tabId ?? null,
        expiresAt: this.#now() + SESSION_TTL_MS, revoked: false,
      });
      const result = Object.freeze({ state: 'AUTHORIZED', authorized: true, sessionId,
        origin: pending.origin, chains: Object.freeze([...pending.chains]) });
      // Bridge polls for this exactly once (consentId known only to the
      // isolated bridge + background); popup response carries no session.
      this.#decided.set(consentId, { result, origin: pending.origin,
        expiresAt: this.#now() + HANDSHAKE_TTL_MS });
      return Object.freeze({ state: 'AUTHORIZED', authorized: true,
        origin: pending.origin, chains: Object.freeze([...pending.chains]) });
    } catch { return UNAUTHORIZED_STATE; }
  }
  pendingConsentsForUi() {
    return [...this.#pendingConsent.entries()]
      .filter(([, p]) => p.expiresAt > this.#now())
      .map(([consentId, p]) => ({ consentId, prompt: p.prompt }));
  }
  // Isolated-bridge poll: origin must match, delivery is single-use.
  pollConsent({ consentId, senderOrigin } = {}) {
    try {
      if (this.#locked) return LOCKED_STATE;
      const d = this.#decided.get(consentId);
      if (!d) return Object.freeze({ state: 'PENDING_USER_CONSENT' });
      if (normalizeOrigin(senderOrigin) !== d.origin) return this.#probe('CONSENT_POLL_ORIGIN_MISMATCH');
      this.#decided.delete(consentId);
      if (d.expiresAt <= this.#now()) return UNAUTHORIZED_STATE;
      return d.result;
    } catch { return UNAUTHORIZED_STATE; }
  }
  // Every provider request revalidates session + origin + chain.
  authorizeRequest({ sessionId, senderOrigin, chain } = {}) {
    try {
      if (this.#locked) return LOCKED_STATE;
      const s = this.#sessions.get(sessionId);
      if (!s || s.revoked) return this.#probe('NO_AUTHORIZED_SESSION');
      if (s.expiresAt <= this.#now()) { this.#sessions.delete(sessionId); return UNAUTHORIZED_STATE; }
      if (normalizeOrigin(senderOrigin) !== s.origin) return this.#probe('SESSION_ORIGIN_MISMATCH');
      if (chain !== undefined && !s.chains.includes(chain)) return this.#probe('CHAIN_NOT_IN_SESSION');
      return Object.freeze({ state: 'AUTHORIZED', authorized: true,
        origin: s.origin, chains: Object.freeze([...s.chains]) });
    } catch { return UNAUTHORIZED_STATE; }
  }
  // Provider exposure gate: null until an authorized session exists.
  // Caller must present the browser-derived sender origin; previously
  // this authorized against the session's own origin (self-check), so
  // possession of a sessionId alone exposed the provider from anywhere.
  exposeProvider(sessionId, requestFn, senderOrigin) {
    const auth = this.authorizeRequest({ sessionId, senderOrigin });
    if (!auth.authorized || typeof requestFn !== 'function') return null;
    return Object.freeze({
      isKatordinalsWallet: true, sessionId,
      origin: auth.origin, chains: auth.chains,
      request: (method, params) => requestFn(method, params, sessionId),
    });
  }
}
