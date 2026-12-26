// Shared wallet lifecycle / auto-lock logic. Unlocked material is
// memory-only in the background worker: it is NEVER cached in
// chrome.storage.session (or any storage) for worker-restart restore.
// Pure and testable: no chrome.*, no DOM, no secrets. The extension
// background and the desktop/Android shell (same popup+background via
// tools/build-shell-www.mjs) both drive this module; only the timer
// transport differs (chrome.alarms + chrome.idle in the extension,
// 5s heartbeat + visibilitychange where alarms are absent).
//
// Auto-lock options are minutes: [0, 1, 5, 15, 60, 'never'], default 15.
//   0       = lock when the wallet window closes (popup port disconnect
//             in the extension, visibilitychange->hidden in the shell).
//             It is NOT time-based: a 0-minute time expiry would lock
//             before any approval screen could be used, so isExpired()
//             never reports 0 as time-expired; the close event locks.
//   'never' = no time expiry (manual Lock Now / OS lock still lock).
//             The UI must warn before this is chosen.

export const AUTO_LOCK_OPTIONS = Object.freeze([0, 1, 5, 15, 60, 'never']);
export const DEFAULT_AUTO_LOCK_MINUTES = 15;
export const TOUCH_DEBOUNCE_MS = 5_000;
export const HEARTBEAT_MS = 5_000;
export const AUTO_LOCK_ALARM = 'VAULT_AUTO_LOCK';
export const QUEUE_TTL_MS = 120_000; // matches provider request timeout
export const QUEUE_MAX = 16;

export function normalizeAutoLock(value) {
  return AUTO_LOCK_OPTIONS.includes(value) ? value : DEFAULT_AUTO_LOCK_MINUTES;
}

export const DISPLAY_MODES = Object.freeze(['popup', 'sidepanel']);
export function normalizeDisplayMode(v) {
  return DISPLAY_MODES.includes(v) ? v : 'popup';
}
export function sidePanelSupported(chromeLike) {
  return !!(chromeLike && chromeLike.sidePanel
    && typeof chromeLike.sidePanel.setPanelBehavior === 'function');
}

// Milliseconds until time-expiry, or null when not time-based (0/never).
export function autoLockTimeoutMs(value) {
  const v = normalizeAutoLock(value);
  return typeof v === 'number' && v > 0 ? v * 60_000 : null;
}

export function autoLockLabel(value) {
  const v = normalizeAutoLock(value);
  if (v === 0) return 'Immediately when the wallet window closes';
  if (v === 'never') return 'Never (not recommended)';
  return v === 1 ? 'After 1 minute idle' : `After ${v} minutes idle`;
}

// Timestamp validation: the FIRST check on every state query/request.
// Expired -> caller locks before returning any account data.
export function isExpired(now, lastActiveAt, timeoutMinutes) {
  const timeoutMs = autoLockTimeoutMs(timeoutMinutes);
  if (timeoutMs === null) return false; // 0 (close-based) or never
  if (!Number.isFinite(now)) return true; // broken clock: fail closed
  if (!Number.isFinite(lastActiveAt)) return true; // unlocked w/o stamp
  if (now < lastActiveAt) return false; // clock skew backwards: not idle
  return now - lastActiveAt >= timeoutMs;
}

// When the auto-lock alarm/heartbeat deadline falls, or null.
export function autoLockDeadline(lastActiveAt, timeoutMinutes) {
  const timeoutMs = autoLockTimeoutMs(timeoutMinutes);
  if (timeoutMs === null || !Number.isFinite(lastActiveAt)) return null;
  return lastActiveAt + timeoutMs;
}

// Boot / mount routing. Sanitized public state in, screen name out.
export function bootRoute({ hasVault, unlocked, expired } = {}) {
  if (!hasVault) return 'onboarding';
  if (!unlocked || expired) return 'unlock';
  return 'dashboard';
}

// Strip anything secret-shaped before state reaches UI/dApp surfaces.
// Public addresses, origins, chains and settings survive; mnemonic /
// passphrase / private / seed / secret / session-id shaped keys do not,
// at any depth.
const SECRET_KEY = /mnemonic|passphrase|password|private|seed|secret|session_?id|recovery_?code/i;
export function sanitizePublicState(value, depth = 0) {
  if (depth > 8) return null;
  if (Array.isArray(value)) return value.map((v) => sanitizePublicState(v, depth + 1));
  if (!value || typeof value !== 'object') return value;
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (SECRET_KEY.test(k)) continue;
    out[k] = sanitizePublicState(v, depth + 1);
  }
  return out;
}

// touchSession debouncer: user activity in the UI may fire constantly;
// the session timestamp (and alarm reschedule) updates at most once per
// interval. Injected clock keeps it pure/testable.
export function createTouchDebouncer({ intervalMs = TOUCH_DEBOUNCE_MS,
  now = () => Date.now(), onTouch = null } = {}) {
  let lastFiredAt = null;
  return Object.freeze({
    touch() {
      const t = now();
      if (lastFiredAt !== null && t - lastFiredAt < intervalMs) return false;
      lastFiredAt = t;
      if (onTouch) onTouch(t);
      return true;
    },
    reset() { lastFiredAt = null; },
    get lastFiredAt() { return lastFiredAt; },
  });
}

// Only these dApp request kinds may wait out a locked vault. Message
// signing and sends are rejected by design elsewhere and are NEVER
// queued here either — a queued blind-sign/send would resurrect a
// capability this wallet deliberately does not have.
export const QUEUEABLE_KINDS = Object.freeze(['connect', 'psbt']);
export function queueableKind(request = {}) {
  if (request.kind === 'connect' || request.method === 'connect'
    || request.method === 'kat_connect') return 'connect';
  if (request.kind === 'psbt' || request.method === 'kat_signPsbt') return 'psbt';
  return null; // signMessage / send / disconnect / anything else
}

// Pending dApp requests while locked. Entries hold only public routing
// data (origin, chains, validated PSBT packet + summary); approval
// still happens in the popup after unlock, never automatically.
export class PendingRequestQueue {
  #entries = new Map(); // id -> entry
  #now; #ttlMs; #max;
  constructor({ now = () => Date.now(), ttlMs = QUEUE_TTL_MS, max = QUEUE_MAX } = {}) {
    this.#now = now; this.#ttlMs = ttlMs; this.#max = max;
  }
  #prune() {
    const t = this.#now();
    for (const [id, e] of this.#entries) {
      if (e.expiresAt <= t) this.#entries.delete(id);
    }
  }
  // Track an already-pending approval (unlocked kat_signPsbt) so its
  // approve/reject decision can be delivered single-use to the
  // requesting origin via poll(). Without this the page only ever saw
  // PENDING_USER_CONFIRMATION and never the signed result.
  trackDecision(id, origin) {
    if (typeof id !== 'string' || !id || typeof origin !== 'string' || !origin) {
      return { ok: false, error: 'BAD_QUEUE_REQUEST' };
    }
    this.#prune();
    if (this.#entries.has(id)) return { ok: false, error: 'DUPLICATE_REQUEST_ID' };
    if (this.#entries.size >= this.#max * 2) return { ok: false, error: 'QUEUE_FULL' };
    this.#entries.set(id, { id, kind: 'psbt', origin, chains: null, packet: null,
      summary: null, state: 'awaiting-approval', result: null,
      queuedAt: this.#now(), expiresAt: this.#now() + this.#ttlMs });
    return { ok: true, id };
  }
  enqueue(request = {}) {
    const kind = queueableKind(request);
    if (!kind) return { ok: false, error: 'NOT_QUEUEABLE' };
    if (typeof request.id !== 'string' || !request.id
      || typeof request.origin !== 'string' || !request.origin) {
      return { ok: false, error: 'BAD_QUEUE_REQUEST' };
    }
    this.#prune();
    // Connect retries from the same origin are one pending request.
    if (kind === 'connect') {
      for (const e of this.#entries.values()) {
        if (e.kind === 'connect' && e.origin === request.origin && e.state === 'queued') {
          e.expiresAt = this.#now() + this.#ttlMs;
          return { ok: true, queued: true, id: e.id, pendingCount: this.count };
        }
      }
    }
    if (this.#entries.has(request.id)) return { ok: false, error: 'DUPLICATE_REQUEST_ID' };
    if (this.count >= this.#max) return { ok: false, error: 'QUEUE_FULL' };
    const entry = {
      id: request.id, kind, origin: request.origin,
      chains: Array.isArray(request.chains) ? [...request.chains] : null,
      packet: kind === 'psbt' ? request.packet ?? null : null,
      summary: typeof request.summary === 'string' ? request.summary : null,
      state: 'queued', result: null,
      queuedAt: this.#now(), expiresAt: this.#now() + this.#ttlMs,
    };
    this.#entries.set(entry.id, entry);
    return { ok: true, queued: true, id: entry.id, pendingCount: this.count };
  }
  get count() { this.#prune(); return [...this.#entries.values()]
    .filter((e) => e.state === 'queued').length; }
  get(id) { return this.#entries.get(id) ?? null; }
  // Sanitized view for the popup badge/list: no packet bytes, no secrets.
  listForUi() {
    this.#prune();
    return [...this.#entries.values()]
      .filter((e) => e.state === 'queued')
      .map((e) => ({ id: e.id, kind: e.kind, origin: e.origin,
        chains: e.chains, summary: e.summary, expiresAt: e.expiresAt }));
  }
  // Unlock happened: hand queued entries to the caller for approval
  // routing (connect -> consent prompt via bridge retry; psbt ->
  // replay into the vault pending-sign prompt). Entries stay tracked
  // until decided so the dApp can poll for its single-use result.
  drainForApproval() {
    this.#prune();
    const out = [];
    for (const e of this.#entries.values()) {
      if (e.state !== 'queued') continue;
      e.state = 'awaiting-approval';
      out.push(e);
    }
    return out;
  }
  // Lock while an approval is on screen: awaiting entries are decided
  // locked; still-queued entries keep waiting for the next unlock.
  failAwaitingApproval(result) {
    for (const e of this.#entries.values()) {
      if (e.state === 'awaiting-approval') {
        if (e.kind === 'psbt') { e.state = 'decided'; e.result = result;
          e.expiresAt = this.#now() + this.#ttlMs; }
        else this.#entries.delete(e.id);
      }
    }
  }
  decide(id, result) {
    const e = this.#entries.get(id);
    if (!e) return { ok: false, error: 'NO_QUEUED_REQUEST' };
    e.state = 'decided';
    e.result = result;
    e.expiresAt = this.#now() + this.#ttlMs;
    return { ok: true };
  }
  // Single-use result delivery to the requesting origin only.
  poll(id, origin) {
    const e = this.#entries.get(id);
    if (!e || e.origin !== origin) return { state: 'UNAUTHORIZED', authorized: false };
    if (e.state !== 'decided') return { state: 'PENDING' };
    this.#entries.delete(id);
    if (e.expiresAt <= this.#now()) return { ok: false, error: 'QUEUED_REQUEST_EXPIRED' };
    return e.result;
  }
  remove(id) { return this.#entries.delete(id); }
  // Disconnect-from-site: queued requests for the revoked origin die
  // with the session, so unlock can never resurrect them.
  removeOrigin(origin) {
    let n = 0;
    for (const [id, e] of this.#entries) {
      if (e.origin === origin) { this.#entries.delete(id); n++; }
    }
    return n;
  }
  clear() { this.#entries.clear(); }
}
