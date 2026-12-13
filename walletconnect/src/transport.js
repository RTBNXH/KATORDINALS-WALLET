// WalletConnect v2 TRANSPORT layer — simulated relay only. No projectId, no
// network, no real relay credentials. WalletConnect is a non-custodial
// messenger: it carries encrypted envelopes between dApp and extension and
// never holds private keys or signing internals. All payloads are stripped
// of dApp wrappers and fed to the deterministic BIP-174 parser via the HAL;
// the ledger/parsing logic is unaltered by this layer.
import { DEFAULT_ALLOWLIST, isOriginAllowed, normalizeOrigin } from '../../extension/src/origin.js';

export const WC_TRANSPORT_ORIGINS = DEFAULT_ALLOWLIST; // rtbnxh.github.io, 8ie8ieengine.xyz
export const WC_TRANSPORT_CHAINS = Object.freeze(['kat:regtest', 'kat:testnet']); // no mainnet
export const WC_TRANSPORT_METHODS = Object.freeze(['kat_signPsbt']);
const CHAIN_MAP = Object.freeze({ 'kat:regtest': 'kat-regtest', 'kat:testnet': 'kat-testnet' });
const MAX_PSBT_B64 = 700_000;
const fail = (error, extra = {}) => ({ ok: false, error, ...extra });
const b64 = (bytes) => Buffer.from(bytes).toString('base64');
const unb64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));

// --- Simulated relay: in-memory topic bus. A real relay needs a Reown
// projectId (operator-supplied via build config, never hardcoded); without
// simulated mode this refuses to connect rather than pretending.
export class SimulatedRelay {
  #subs = new Map(); #simulated; #projectId;
  constructor({ simulated = true, projectId = null } = {}) {
    this.#simulated = simulated; this.#projectId = projectId;
  }
  get configured() { return this.#simulated || typeof this.#projectId === 'string'; }
  subscribe(topic, handler) {
    if (!this.configured) return fail('RELAY_NOT_CONFIGURED');
    if (!this.#subs.has(topic)) this.#subs.set(topic, new Set());
    this.#subs.get(topic).add(handler);
    return { ok: true };
  }
  async publish(topic, envelope) {
    if (!this.configured) return fail('RELAY_NOT_CONFIGURED');
    const handlers = this.#subs.get(topic) ?? new Set();
    let last = fail('RELAY_NO_SUBSCRIBER');
    for (const h of handlers) last = await h(envelope);
    return last;
  }
}

// --- Encrypted channel model: ephemeral ECDH P-256 -> AES-256-GCM, AAD binds
// topic+origin+sequence. Session keys live in private fields, never exported,
// never in snapshots/storage. (Real WC v2 uses X25519/ChaChaPoly via relay;
// this models the same boundary locally.)
class EncryptedEndpoint {
  #key; #topic; #origin; #seq = 0; #seenSeq = new Set();
  constructor(key, topic, origin) { this.#key = key; this.#topic = topic; this.#origin = origin; }
  async encrypt(plaintext) {
    const seq = ++this.#seq;
    const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
    const aad = new TextEncoder().encode(`${this.#topic}|${this.#origin}|${seq}`);
    const ct = await globalThis.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad }, this.#key,
      new TextEncoder().encode(JSON.stringify(plaintext)));
    return { topic: this.#topic, seq, iv: b64(iv), ciphertext: b64(new Uint8Array(ct)) };
  }
  async decrypt(envelope) {
    if (!envelope || envelope.topic !== this.#topic
      || !Number.isInteger(envelope.seq) || envelope.seq < 1
      || typeof envelope.iv !== 'string' || typeof envelope.ciphertext !== 'string'
      || envelope.ciphertext.length > 1_000_000
      || !/^[A-Za-z0-9+/]+={0,2}$/.test(envelope.iv) || envelope.iv.length % 4 !== 0
      || !/^[A-Za-z0-9+/]+={0,2}$/.test(envelope.ciphertext)
      || envelope.ciphertext.length % 4 !== 0
      || unb64(envelope.iv).length !== 12
      || b64(unb64(envelope.iv)) !== envelope.iv
      || b64(unb64(envelope.ciphertext)) !== envelope.ciphertext) {
      return fail('WC_BAD_ENVELOPE');
    }
    if (this.#seenSeq.has(envelope.seq)) return fail('WC_ENVELOPE_REPLAY');
    const aad = new TextEncoder().encode(`${this.#topic}|${this.#origin}|${envelope.seq}`);
    try {
      const pt = await globalThis.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: unb64(envelope.iv), additionalData: aad }, this.#key,
        unb64(envelope.ciphertext));
      this.#seenSeq.add(envelope.seq); // burn only after authentic decryption
      return { ok: true, message: JSON.parse(new TextDecoder().decode(pt)) };
    } catch { return fail('WC_DECRYPT_FAIL_CLOSED'); }
  }
}

async function deriveChannel(topic, origin) {
  const subtle = globalThis.crypto.subtle;
  const a = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveKey']);
  const b = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveKey']);
  const params = { name: 'AES-GCM', length: 256 };
  const keyA = await subtle.deriveKey({ name: 'ECDH', public: b.publicKey }, a.privateKey, params, false, ['encrypt', 'decrypt']);
  const keyB = await subtle.deriveKey({ name: 'ECDH', public: a.publicKey }, b.privateKey, params, false, ['encrypt', 'decrypt']);
  return { wallet: new EncryptedEndpoint(keyA, topic, origin),
    dapp: new EncryptedEndpoint(keyB, topic, origin) };
}

// --- BIP-174 interception: strip dApp wrappers, extract exactly one PSBT.
// Ambiguous/multiple candidates, dApp-supplied confirmation, or unknown
// signing fields reject. Raw bytes go straight to the deterministic parser.
export function extractPsbtFromJsonRpc(rpc) {
  if (!rpc || typeof rpc !== 'object' || Array.isArray(rpc)) return fail('WC_BAD_JSONRPC');
  if (rpc.jsonrpc !== '2.0') return fail('WC_BAD_JSONRPC_VERSION');
  if (typeof rpc.id !== 'string' && typeof rpc.id !== 'number') return fail('WC_BAD_JSONRPC_ID');
  if (rpc.method !== 'kat_signPsbt') return fail('WC_METHOD_NOT_ALLOWED');
  const params = rpc.params;
  if (!params || typeof params !== 'object' || Array.isArray(params)) return fail('WC_BAD_PARAMS');
  const candidates = [];
  const chainClaims = new Set();
  const encodingClaims = new Set();
  const collect = (obj, path) => {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return;
    if ('confirmed' in obj || 'userApproved' in obj || 'confirmationToken' in obj) {
      candidates.push({ error: 'WC_DAPP_CANNOT_CONFIRM' }); return;
    }
    // Conflicting wrapper claims never resolve silently: every chain /
    // encoding asserted anywhere in the wrapper must agree exactly.
    if (obj.chainId !== undefined) chainClaims.add(obj.chainId);
    if (obj.psbtEncoding !== undefined) encodingClaims.add(obj.psbtEncoding);
    if (typeof obj.psbt === 'string') {
      candidates.push({ psbt: obj.psbt, encoding: obj.psbtEncoding ?? 'base64',
        chainId: obj.chainId ?? params.chainId, path });
    }
  };
  collect(params, 'params');
  collect(params.request?.params, 'params.request.params');
  collect(params.params, 'params.params');
  collect(params.request, 'params.request');
  const bad = candidates.find((c) => c.error);
  if (bad) return fail(bad.error);
  if (chainClaims.size > 1) return fail('WC_CHAIN_CONFLICT');
  if (encodingClaims.size > 1) return fail('WC_ENCODING_CONFLICT');
  if (candidates.length === 0) return fail('WC_PSBT_MISSING');
  if (candidates.length > 1) return fail('WC_PSBT_AMBIGUOUS_WRAPPER');
  const { psbt, encoding, chainId } = candidates[0];
  if (!WC_TRANSPORT_CHAINS.includes(chainId)) {
    return fail(typeof chainId === 'string' && chainId.includes('mainnet')
      ? 'WC_MAINNET_REJECTED' : 'WC_CHAIN_NOT_ALLOWED');
  }
  let bytes;
  if (encoding === 'base64') {
    if (psbt.length === 0 || psbt.length > MAX_PSBT_B64
      || !/^[A-Za-z0-9+/]+={0,2}$/.test(psbt) || psbt.length % 4 !== 0) return fail('WC_PSBT_BAD_BASE64');
    bytes = unb64(psbt);
    if (b64(bytes) !== psbt) return fail('WC_PSBT_BAD_BASE64'); // canonical only
  } else if (encoding === 'hex') {
    if (psbt.length === 0 || psbt.length > MAX_PSBT_B64 || psbt.length % 2 !== 0
      || !/^[0-9a-fA-F]+$/.test(psbt)) return fail('WC_PSBT_BAD_HEX');
    bytes = new Uint8Array(Buffer.from(psbt, 'hex'));
  } else return fail('WC_PSBT_BAD_ENCODING');
  return { ok: true, bytes, chainId, parserChainId: CHAIN_MAP[chainId] };
}

export class WalletConnectTransport {
  #hal; #deviceId; #account; #failLock; #audit; #relay; #now;
  #sessions = new Map(); #pending = new Map(); #pendingSign = new Map(); #usedRpcIds = new Set();
  constructor({ hal, deviceId = 'ledger', account = null, failLock = null,
    audit = null, relay = new SimulatedRelay(), now = () => Date.now() } = {}) {
    this.#hal = hal; this.#deviceId = deviceId; this.#account = account;
    this.#failLock = failLock; this.#audit = audit; this.#relay = relay; this.#now = now;
  }
  get activeCount() { return this.#sessions.size; }

  // Session scoping + origin verification. Allowlist is byte-exact; spoofed,
  // subdomain, credentialed, http, and null origins block + latch.
  async propose(proposal) {
    const open = this.#failLock?.assertOpen(); if (open && !open.ok) return open;
    if (!this.#relay.configured) return fail('RELAY_NOT_CONFIGURED');
    if (!proposal || typeof proposal !== 'object') return fail('WC_BAD_PROPOSAL');
    const { id, origin, proposer, chains, methods } = proposal;
    if (typeof id !== 'string' || id.length < 8 || id.length > 128) return fail('WC_BAD_SESSION_ID');
    if (this.#sessions.has(id) || this.#pending.has(id)) return fail('WC_DUPLICATE_SESSION');
    if (!origin || !isOriginAllowed(origin) || normalizeOrigin(origin) !== origin) {
      await this.#failLock?.trip('WC_ORIGIN_NOT_ALLOWLISTED');
      await this.#audit?.append({ type: 'WC_ORIGIN_BLOCKED', result: 'NOT_ALLOWLISTED' });
      return fail('WC_ORIGIN_NOT_ALLOWLISTED');
    }
    if (!proposer || normalizeOrigin(proposer.url ?? '') !== origin
      || typeof proposer.name !== 'string' || !proposer.name || proposer.name.length > 80) {
      await this.#failLock?.trip('WC_PROVENANCE_MISMATCH');
      return fail('WC_PROVENANCE_NOT_VERIFIED');
    }
    if (!Array.isArray(chains) || chains.length === 0
      || chains.some((c) => !WC_TRANSPORT_CHAINS.includes(c))) return fail('WC_CHAIN_NOT_ALLOWED');
    if (!Array.isArray(methods) || methods.length === 0
      || methods.some((m) => !WC_TRANSPORT_METHODS.includes(m))) return fail('WC_METHOD_NOT_ALLOWED');
    if (new Set(chains).size !== chains.length
      || new Set(methods).size !== methods.length) return fail('WC_DUPLICATE_PERMISSION');
    const pending = { id, origin, chains: [...chains], methods: [...methods] };
    this.#pending.set(id, pending);
    return { ok: true, approvalPrompt: { dapp: proposer.name, origin,
      chains: [...chains], methods: [...methods],
      warning: 'Non-custodial transport only. Keys never leave the extension. No mainnet.' } };
  }

  async approve(sessionId, { userApproved, ttlMs = 3_600_000 } = {}) {
    const open = this.#failLock?.assertOpen(); if (open && !open.ok) return open;
    const pending = this.#pending.get(sessionId);
    if (!pending) return fail('WC_UNKNOWN_SESSION');
    this.#pending.delete(sessionId);
    if (userApproved !== true) return fail('USER_REJECTED_SESSION');
    // NaN/Infinity/non-positive TTL previously produced expiresAt=NaN,
    // which never compares <= now: a session that never expires.
    if (!Number.isFinite(ttlMs) || ttlMs <= 0) return fail('WC_BAD_TTL');
    const topic = `kat-wc-${sessionId}`;
    const channel = await deriveChannel(topic, pending.origin);
    const session = { ...pending, topic, expiresAt: this.#now() + Math.min(ttlMs, 86_400_000),
      walletEndpoint: channel.wallet, dappEndpoint: channel.dapp };
    this.#sessions.set(sessionId, session);
    this.#relay.subscribe(topic, (envelope) => this.#receive(sessionId, envelope));
    await this.#audit?.append({ type: 'WC_TRANSPORT_SESSION_APPROVED', sessionId, result: 'OK' });
    // dApp side of the simulated channel (test harness / pairing peer).
    return { ok: true, sessionId, expiresAt: session.expiresAt,
      sendFromDapp: async (rpc, opts = {}) => {
        const envelope = await session.dappEndpoint.encrypt({ rpc, origin: pending.origin });
        const res = await this.#relay.publish(topic, envelope);
        // Harness-only UI simulation: approval is a LOCAL extension-UI call,
        // never a field on the wire envelope (audit fix 2026-12-13).
        if (opts.userApproved === true && res && res.status === 'PENDING_USER_CONFIRMATION') {
          return this.confirmFromExtensionUi(sessionId, rpc.id,
            { confirmedDisplay: res.display, ...opts });
        }
        return res;
      },
      confirmFromExtensionUi: (rpcId, opts) => this.confirmFromExtensionUi(sessionId, rpcId, opts),
      // Raw envelope access for adversarial tests (tamper/replay).
      encryptForTest: (rpc, origin = pending.origin) =>
        session.dappEndpoint.encrypt({ rpc, origin }),
      publishRaw: (envelope) => this.#relay.publish(topic, envelope) };
  }

  async #receive(sessionId, envelope) {
    const { _opts: _wireOpts, ...wire } = envelope ?? {}; // wire approval flags ignored by design
    const session = this.#sessions.get(sessionId);
    if (!session) return fail('WC_UNKNOWN_SESSION');
    if (session.expiresAt <= this.#now()) { this.#sessions.delete(sessionId); return fail('WC_SESSION_EXPIRED'); }
    const open = this.#failLock?.assertOpen(); if (open && !open.ok) return open;
    const dec = await session.walletEndpoint.decrypt(wire);
    if (!dec.ok) {
      await this.#failLock?.trip(`WC_TRANSPORT:${dec.error}`);
      return dec;
    }
    const { rpc, origin } = dec.message ?? {};
    if (origin !== session.origin) {
      this.#sessions.delete(sessionId);
      await this.#failLock?.trip('WC_ORIGIN_CHANGE');
      return fail('WC_ORIGIN_CHANGE_TERMINATED');
    }
    const rpcKey = `${sessionId}:${rpc?.id}`;
    // Conflicting authorization guard, checked BEFORE rendering: a second
    // request reusing an rpc id (pending or already signed) must never
    // overwrite the pending render the user is reviewing — that was a
    // silent-substitution path (benign shown, malicious signed).
    if (this.#usedRpcIds.has(rpcKey) || this.#pendingSign.has(rpcKey)) {
      await this.#failLock?.trip('WC_REQUEST_REPLAY');
      return fail('WC_REQUEST_REPLAY');
    }
    if (this.#pendingSign.size >= 16) return fail('WC_TOO_MANY_PENDING');
    const extracted = extractPsbtFromJsonRpc(rpc);
    if (!extracted.ok) {
      await this.#failLock?.trip(`WC_PAYLOAD:${extracted.error}`);
      await this.#audit?.append({ type: 'WC_TRANSPORT_REJECT', sessionId, result: extracted.error });
      return extracted;
    }
    if (!session.chains.includes(extracted.chainId)) return fail('WC_CHAIN_NOT_IN_SESSION');
    // Deterministic BIP-174 parser + human-readable, hash-bound rendering.
    const prep = await this.#hal.prepareRawPsbt(extracted.bytes,
      { chainId: extracted.parserChainId, account: this.#account });
    if (!prep.ok) return prep; // HAL already latched + Nexus stasis
    this.#pendingSign.set(rpcKey, { sessionId, bytes: extracted.bytes,
      parserChainId: extracted.parserChainId, chainId: extracted.chainId, display: prep.display });
    return { ok: true, status: 'PENDING_USER_CONFIRMATION', summary: prep.summary,
      display: prep.display, fingerprint: prep.fingerprint };
  }

  // Extension-UI ONLY: the sole path from pending render to signature.
  // Approval flags arriving on the relay wire are never honored.
  async confirmFromExtensionUi(sessionId, rpcId, { userApproved, userConfirmedOnDevice, confirmedDisplay } = {}) {
    const rpcKey = `${sessionId}:${rpcId}`;
    const pending = this.#pendingSign.get(rpcKey);
    if (!pending) return fail('WC_NO_PENDING_REQUEST');
    this.#pendingSign.delete(rpcKey);
    const open = this.#failLock?.assertOpen(); if (open && !open.ok) return open;
    const session = this.#sessions.get(sessionId);
    if (!session) return fail('WC_UNKNOWN_SESSION');
    if (session.expiresAt <= this.#now()) {
      this.#sessions.delete(sessionId);
      return fail('WC_SESSION_EXPIRED');
    }
    if (userApproved !== true) return fail('USER_REJECTED');
    // The extension UI must present the exact display it rendered;
    // confirming blind (no display) is not an authorization.
    if (!confirmedDisplay || typeof confirmedDisplay.renderHash !== 'string') {
      return fail('WC_CONFIRMED_DISPLAY_REQUIRED');
    }
    if (this.#usedRpcIds.has(rpcKey)) return fail('WC_REQUEST_REPLAY');
    this.#usedRpcIds.add(rpcKey); // burn before signing
    const signed = await this.#hal.signRawPsbt({ deviceId: this.#deviceId,
      bytes: pending.bytes, chainId: pending.parserChainId, account: this.#account,
      display: confirmedDisplay,
      userConfirmedOnDevice: userConfirmedOnDevice === true, userApproved: true });
    if (signed.ok) {
      await this.#audit?.append({ type: 'WC_TRANSPORT_SIGNED', sessionId,
        payloadType: 'PSBT', result: 'OK', chainId: pending.chainId });
    }
    return signed;
  }

  async killSwitch() {
    const n = this.#sessions.size;
    this.#sessions.clear(); this.#pending.clear(); this.#pendingSign.clear();
    await this.#audit?.append({ type: 'WC_TRANSPORT_KILL_SWITCH', result: `REVOKED_${n}` });
    return { ok: true, revoked: n };
  }
  // Inspection surface: proves no keys/tokens/credentials in session state.
  snapshotForTest() {
    return [...this.#sessions.values()].map(({ id, origin, chains, methods, expiresAt }) =>
      ({ id, origin, chains, methods, expiresAt }));
  }
}
