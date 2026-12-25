// KAT testnet gateway discovery + read-only balance/status.
// The popup discovers the CURRENT gateway from the portal page
// (KAT_GATEWAY=...) instead of hardcoding a tunnel that will go
// stale. Accepted remote hosts, exactly two shapes: the permanent
// named tunnel gateway.8ie8ieengine.xyz (stable-gateway prep
// 2026-12-17) and, during transition, quick tunnels
// <words>.trycloudflare.com. No other remote host is ever fetched,
// so a tampered portal page cannot point balance reads elsewhere.
// v25 candidate chain (2026-12-17 UNKNOWN on all three wallets):
// 1) LOCAL gateway http://127.0.0.1:19887 first - on the operator
//    PC the KAT app gateway is right there, so balance works even
//    when the quick tunnel churned and the portal still points at
//    a dead hostname. Identity-checked: /status must say
//    chain=test + a *gateway* environment before its balance is
//    trusted. Short 1.5s probe; on a phone it just fails fast.
// 2) Portal-discovered tunnel. 3) Stable gateway host (once the
//    named tunnel exists) even if portal discovery itself fails.
// Read-only GETs only: this module never claims, signs, or sends
// anything. Any failure returns honest UNKNOWN fields — never
// an invented 0.
export const PORTAL_URL = 'https://8ie8ieengine.xyz/';
export const STABLE_GATEWAY = 'https://gateway.8ie8ieengine.xyz';
export const LOCAL_GATEWAY = 'http://127.0.0.1:19887';

export function validateGatewayUrl(raw) {
  let u;
  try { u = new URL(raw); } catch { return null; }
  if (u.protocol !== 'https:' || u.username || u.password || u.port) return null;
  if (u.hostname !== 'gateway.8ie8ieengine.xyz'
      && !/^[a-z0-9][a-z0-9-]*\.trycloudflare\.com$/.test(u.hostname)) return null;
  if (u.pathname !== '/' && u.pathname !== '') return null;
  if (u.search || u.hash) return null;
  return u.origin;
}

export function parseGatewayFromPortal(html) {
  if (typeof html !== 'string' || html.length > 2_000_000) return null;
  const m = html.match(/KAT_GATEWAY\s*=\s*["']([^"']+)["']/);
  return m ? validateGatewayUrl(m[1].trim()) : null;
}

export function formatKat(balanceKat) {
  if (typeof balanceKat !== 'number' || !Number.isFinite(balanceKat)
      || balanceKat < 0) return null;
  return balanceKat.toFixed(8) + ' KAT';
}

const nonNegInt = (v) => (Number.isInteger(v) && v >= 0 ? v : null);

export function parseStatus(json) {
  if (!json || json.ok !== true) return null;
  return {
    chain: typeof json.chain === 'string' ? json.chain : null,
    height: nonNegInt(json.height) ?? nonNegInt(json.indexerHeight),
    mempoolTx: nonNegInt(json.mempoolTx),
    peers: nonNegInt(json.peers),
    environment: typeof json.environment === 'string' ? json.environment : null,
  };
}

export function parseBalance(json, address) {
  if (!json || json.ok !== true) return null;
  if (json.address && json.address !== address) return null;
  if (typeof json.balanceKat !== 'number'
      || !Number.isFinite(json.balanceKat) || json.balanceKat < 0) return null;
  return {
    balanceKat: json.balanceKat,
    height: nonNegInt(json.height) ?? nonNegInt(json.indexerHeight),
    utxoCount: nonNegInt(json.utxoCount),
  };
}

async function getJson(fetchImpl, url, timeoutMs) {
  const r = await fetchImpl(url, {
    method: 'GET', credentials: 'omit', referrerPolicy: 'no-referrer',
    // Chromium Private Network Access: declare loopback intent for
    // the local gateway so WebView2 does not silently block it.
    ...(url.startsWith('http://127.0.0.1:')
      ? { targetAddressSpace: 'loopback' } : {}),
    signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout
      ? AbortSignal.timeout(timeoutMs) : undefined,
  });
  if (!r || !r.ok) throw new Error('HTTP_' + (r ? r.status : 'NO_RESPONSE'));
  return r.json();
}

// Returns { ok, gateway, chain, height, mempoolTx, balanceKat,
// utxoCount, error } with null = UNKNOWN. error names the exact
// failing step (discovery/http/timeout) so the popup can show WHY
// balance is UNKNOWN instead of a silent offline label.
// Balance reads the gateway INDEXER route /address/<tkat1> first:
// instant in-memory UTXO view, no faucet scantxoutset (which is
// slow under RandomX mining load, errors when a scan is already
// in progress, and timed out the old 8s extension fetch -> the
// 2026-12-17 UNKNOWN balance). Faucet-proxied
// /api/address/<tkat1>/balance stays as fallback for old gateways.
export async function fetchGatewayState({
  address, fetchImpl = fetch, portalUrl = PORTAL_URL, timeoutMs = 15000,
  localGateway = LOCAL_GATEWAY,
  // Desktop (Tauri) only: native loopback read via the Rust
  // gateway_local_get command (hardcoded 127.0.0.1:19887, path
  // allowlist). WebView2 fetch to loopback can be PNA/mixed-content
  // blocked even with correct CSP/CORS — extension worked, desktop
  // UNKNOWN (2026-12-17, height 171). Native first, web fetch
  // fallback, identity check unchanged either way.
  tauriInvoke = (typeof globalThis !== 'undefined'
    && globalThis.__TAURI__?.core?.invoke) || null,
} = {}) {
  const unknown = { ok: false, gateway: null, chain: null, height: null,
    mempoolTx: null, balanceKat: null, utxoCount: null, error: null };
  if (!address || !/^tkat1[a-z0-9]+$/.test(address)) {
    return { ...unknown, error: 'bad-address' };
  }
  const enc = encodeURIComponent(address);
  const errors = [];
  const tryCandidate = async (gateway, tmo, requireIdentity,
    fetchFn = fetchImpl) => {
    const balanceOnce = async () => {
      try {
        const j = await getJson(fetchFn, gateway + '/address/' + enc, tmo);
        const b = parseBalance(j, address);
        if (b) return b;
        throw new Error('BAD_INDEXER_BALANCE');
      } catch (e1) {
        const j = await getJson(fetchFn,
          gateway + '/api/address/' + enc + '/balance', tmo)
          .catch((e2) => { throw new Error(errName(e1) + '/' + errName(e2)); });
        const b = parseBalance(j, address);
        if (!b) throw new Error('BAD_FAUCET_BALANCE');
        return b;
      }
    };
    const [statusR, balanceR] = await Promise.allSettled([
      getJson(fetchFn, gateway + '/status', tmo),
      balanceOnce(),
    ]);
    const status = statusR.status === 'fulfilled' ? parseStatus(statusR.value) : null;
    const balance = balanceR.status === 'fulfilled' ? balanceR.value : null;
    if (requireIdentity && !(status && status.chain === 'test'
        && status.environment && status.environment.includes('gateway'))) {
      errors.push('local-not-kat-gateway');
      return null;
    }
    if (!status && !balance) {
      errors.push('gateway-' + errName(statusR.reason) + '/' + errName(balanceR.reason));
      return null;
    }
    return {
      ok: true, gateway,
      error: !balance ? 'balance-' + errName(balanceR.reason)
        : !status ? 'status-' + errName(statusR.reason) : null,
      chain: status ? status.chain : null,
      height: status && status.height !== null ? status.height
        : (balance ? balance.height : null),
      mempoolTx: status ? status.mempoolTx : null,
      balanceKat: balance ? balance.balanceKat : null,
      utxoCount: balance ? balance.utxoCount : null,
    };
  };
  // 1) Local app gateway (same PC). Balance here = done, no tunnel needed.
  // Desktop: native Rust loopback read first (bypasses WebView2
  // PNA/CORS/CSP fetch blocks), then plain web fetch as fallback.
  if (localGateway && tauriInvoke) {
    const nativeFetch = async (url) => {
      const path = new URL(url).pathname;
      const text = await tauriInvoke('gateway_local_get', { path });
      return { ok: true, status: 200, json: async () => JSON.parse(text) };
    };
    const localNative = await tryCandidate(localGateway, timeoutMs, true,
      nativeFetch)
      .catch((e) => { errors.push('local-native-' + errName(e)); return null; });
    if (localNative && localNative.balanceKat !== null) return localNative;
    if (localNative) errors.push('local-native-balance-unknown');
  }
  if (localGateway) {
    const local = await tryCandidate(localGateway, Math.min(timeoutMs, 4000), true)
      .catch((e) => { errors.push('local-' + errName(e)); return null; });
    if (local && local.balanceKat !== null) return local;
    if (local) errors.push('local-balance-unknown');
  }
  // 2) Portal-discovered tunnel (current public link).
  let gateway = null;
  try {
    const r = await fetchImpl(portalUrl, {
      method: 'GET', credentials: 'omit', referrerPolicy: 'no-referrer',
      cache: 'no-store',
      signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout
        ? AbortSignal.timeout(timeoutMs) : undefined,
    });
    if (!r || !r.ok) errors.push('portal-http-' + (r ? r.status : 'none'));
    else gateway = parseGatewayFromPortal(await r.text());
    if (r && r.ok && !gateway) errors.push('portal-no-gateway');
  } catch (e) {
    errors.push('portal-' + errName(e));
  }
  const candidates = [...new Set([gateway, STABLE_GATEWAY].filter(Boolean))];
  let partial = null;
  for (const gw of candidates) {
    const got = await tryCandidate(gw, timeoutMs, false)
      .catch((e) => { errors.push('gateway-' + errName(e)); return null; });
    if (got && got.balanceKat !== null) return got;
    if (got && !partial) partial = got;
  }
  if (partial) return partial;
  return { ...unknown, gateway: gateway || null,
    error: errors.join(';').slice(0, 160) || 'gateway-unreachable' };
}

function errName(e) {
  if (!e) return 'unknown';
  if (e.name === 'TimeoutError' || e.name === 'AbortError') return 'timeout';
  return String(e.message || e.name || 'error').slice(0, 60);
}

// --- Portfolio + broadcast (wallet profile / Send) ---
// Portfolio is the gateway indexer address view: balance,
// spendable, UTXOs (protected flags), inscriptions, rune
// balances, activity. Same candidate chain as balance reads.
// Broadcast relays an already wallet-signed tx; the gateway
// re-verifies chain=test before relay. Nothing here signs.
// Big rune amounts travel as decimal strings (premine "0" is a
// real value, never dropped as falsy). Accept string/number/bigint
// shaped input, normalize to string, null when absent/malformed.
const amountStr = (v) => {
  if (typeof v === 'string' && /^\d+$/.test(v.trim())) return v.trim();
  if (Number.isInteger(v) && v >= 0) return String(v);
  return null;
};
const strOrNull = (v) => (typeof v === 'string' && v ? v : null);

// Etched-by-you runes: runes this address etched, whether or not
// it holds a balance (premine 0 etches hold nothing yet must
// still show). Tolerates an absent field (older gateway):
// etchedRunesKnown=false so the popup can say UNKNOWN instead of
// claiming "none". Malformed entries are dropped, never invented.
export function parseEtchedRunes(json) {
  if (!json || !Array.isArray(json.etchedRunes)) {
    return { etchedRunes: [], etchedRunesKnown: false };
  }
  const etchedRunes = json.etchedRunes
    .filter((r) => r && typeof r === 'object'
      && (strOrNull(r.id) || strOrNull(r.spacedName) || strOrNull(r.name)))
    .map((r) => ({
      id: strOrNull(r.id),
      name: strOrNull(r.name),
      spacedName: strOrNull(r.spacedName) || strOrNull(r.name),
      symbol: strOrNull(r.symbol),
      divisibility: nonNegInt(r.divisibility) ?? 0,
      premine: amountStr(r.premine),
      supply: amountStr(r.supply),
      mints: amountStr(r.mints),
      burned: amountStr(r.burned),
      maxSupply: amountStr(r.maxSupply),
      number: nonNegInt(r.number),
      turbo: r.turbo === true,
      cenotaph: r.cenotaph === true,
      height: nonNegInt(r.height),
      etchingTxid: strOrNull(r.etchingTxid) || strOrNull(r.txid),
      timestamp: nonNegInt(r.timestamp),
      terms: r.terms && typeof r.terms === 'object' ? {
        amount: amountStr(r.terms.amount),
        cap: amountStr(r.terms.cap),
        mintable: r.terms.mintable === true,
        heightStart: nonNegInt(r.terms.heightStart),
        heightEnd: nonNegInt(r.terms.heightEnd),
        offsetStart: nonNegInt(r.terms.offsetStart),
        offsetEnd: nonNegInt(r.terms.offsetEnd),
      } : null,
    }));
  return { etchedRunes, etchedRunesKnown: true };
}

const ACTIVITY_LABELS = {
  coinbase: 'Mining reward', mining: 'Mining reward',
  etch: 'Rune etch', etched: 'Rune etch', 'rune-etch': 'Rune etch',
  mint: 'Rune mint', 'rune-mint': 'Rune mint',
  inscribe: 'Inscription', inscription: 'Inscription',
  'inscribe-commit': 'Inscription commit',
  'inscribe-reveal': 'Inscription reveal',
  send: 'Sent', sent: 'Sent', 'transfer-out': 'Sent',
  receive: 'Received', received: 'Received', 'transfer-in': 'Received',
  faucet: 'Faucet claim', 'faucet-claim': 'Faucet claim',
  'forge-fee': 'FORGE service fee', 'service-fee': 'Service fee',
  change: 'Change', self: 'Self transfer', burn: 'Burn',
  transfer: 'Transfer',
};
// Human label for one activity row. Prefers the gateway's own
// type when it sends one; otherwise derives from coinbase/delta
// (older gateways send only received/sent/delta). Unknown types
// are humanized, never hidden.
export function activityTypeLabel(a) {
  if (!a || typeof a !== 'object') return 'Transfer';
  const type = typeof a.type === 'string'
    ? a.type.trim().toLowerCase().replace(/[_\s]+/g, '-') : '';
  if (type && ACTIVITY_LABELS[type]) return ACTIVITY_LABELS[type];
  if (type) return type.replace(/-/g, ' ')
    .replace(/\b\w/g, (c) => c.toUpperCase());
  if (a.coinbase === true) return 'Mining reward';
  const delta = Number.isInteger(a.deltaSat) ? a.deltaSat
    : (nonNegInt(a.receivedSat) ?? 0) - (nonNegInt(a.sentSat) ?? 0);
  if (delta > 0) return 'Received';
  if (delta < 0) return 'Sent';
  return 'Transfer';
}

export function parsePortfolio(json, address) {
  if (!json || json.ok !== true || json.address !== address) return null;
  if (typeof json.balanceKat !== 'number' || !Number.isFinite(json.balanceKat)) {
    return null;
  }
  const arr = (v) => (Array.isArray(v) ? v : []);
  const { etchedRunes, etchedRunesKnown } = parseEtchedRunes(json);
  return {
    address,
    balanceKat: json.balanceKat,
    balanceSat: nonNegInt(json.balanceSat),
    spendableSat: nonNegInt(json.spendableSat),
    utxoCount: nonNegInt(json.utxoCount),
    protectedUtxoCount: nonNegInt(json.protectedUtxoCount),
    utxos: arr(json.utxos),
    utxosTruncated: json.utxosTruncated === true,
    inscriptionCount: nonNegInt(json.inscriptionCount) ?? arr(json.inscriptions).length,
    inscriptions: arr(json.inscriptions)
      .filter((i) => i && typeof i === 'object' && strOrNull(i.id))
      .map((i) => ({
        id: i.id, contentType: strOrNull(i.contentType),
        number: nonNegInt(i.number) ?? nonNegInt(i.inscriptionNumber),
        size: nonNegInt(i.size), height: nonNegInt(i.height),
        confirmations: nonNegInt(i.confirmations),
        owner: strOrNull(i.owner), burned: i.burned === true,
        // Location outpoint (for rune-send inscription-overlap refusal).
        // contentUrl/previewUrl from the gateway are NOT trusted or
        // carried: preview URLs are derived in preview.js from the
        // validated inscription id + validated gateway origin only.
        location: i.location && /^[0-9a-f]{64}$/.test(i.location.txid ?? '')
          && Number.isInteger(i.location.vout) && i.location.vout >= 0
          ? { txid: i.location.txid, vout: i.location.vout } : null,
      })),
    inscriptionsTruncated: json.inscriptionsTruncated === true,
    runeBalances: arr(json.runeBalances)
      .filter((r) => r && typeof r === 'object'
        && (strOrNull(r.id) || strOrNull(r.spacedName) || strOrNull(r.name)))
      .map((r) => ({
        id: strOrNull(r.id), name: strOrNull(r.name),
        spacedName: strOrNull(r.spacedName) || strOrNull(r.name),
        symbol: strOrNull(r.symbol),
        divisibility: nonNegInt(r.divisibility) ?? 0,
        amount: amountStr(r.amount),
        displayAmount: strOrNull(r.displayAmount) || amountStr(r.amount),
      })),
    // Rune balances per outpoint: which UTXO carries which rune.
    // Required to build a rune transfer without burning other runes
    // riding the same UTXO. Malformed entries dropped, never invented.
    runeOutpoints: arr(json.runeOutpoints)
      .filter((o) => o && typeof o === 'object'
        && /^[0-9a-f]{64}$/.test(o.txid ?? '')
        && Number.isInteger(o.vout) && o.vout >= 0
        && Array.isArray(o.balances))
      .map((o) => ({ txid: o.txid, vout: o.vout,
        balances: o.balances
          .filter((b) => b && typeof b === 'object'
            && typeof b.id === 'string' && /^[0-9]+:[0-9]+$/.test(b.id)
            && amountStr(b.amount) !== null)
          .map((b) => ({ id: b.id, amount: amountStr(b.amount) })) }))
      .filter((o) => o.balances.length),
    runeOutpointsKnown: Array.isArray(json.runeOutpoints),
    etchedRunes,
    etchedRunesKnown,
    etchedRuneCount: nonNegInt(json.etchedRuneCount) ?? etchedRunes.length,
    activity: arr(json.activity)
      .filter((a) => a && typeof a === 'object' && strOrNull(a.txid))
      .map((a) => ({
        txid: a.txid,
        type: strOrNull(a.type),
        label: activityTypeLabel(a),
        height: nonNegInt(a.height),
        confirmations: nonNegInt(a.confirmations),
        receivedSat: nonNegInt(a.receivedSat),
        sentSat: nonNegInt(a.sentSat),
        deltaSat: Number.isInteger(a.deltaSat) ? a.deltaSat : null,
        coinbase: a.coinbase === true,
        runeName: strOrNull(a.runeName) || strOrNull(a.spacedName),
        runeId: strOrNull(a.runeId),
        inscriptionId: strOrNull(a.inscriptionId),
      })),
    height: nonNegInt(json.indexerHeight) ?? nonNegInt(json.height),
  };
}

async function gatewayCandidates({ fetchImpl, portalUrl, timeoutMs, localGateway }) {
  const out = [];
  if (localGateway) out.push({ gateway: localGateway, local: true });
  let discovered = null;
  try {
    const r = await fetchImpl(portalUrl, {
      method: 'GET', credentials: 'omit', referrerPolicy: 'no-referrer',
      cache: 'no-store',
      signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout
        ? AbortSignal.timeout(timeoutMs) : undefined,
    });
    if (r && r.ok) discovered = parseGatewayFromPortal(await r.text());
  } catch { /* stable host below still tried */ }
  for (const gw of [...new Set([discovered, STABLE_GATEWAY].filter(Boolean))]) {
    out.push({ gateway: gw, local: false });
  }
  return out;
}

export async function fetchGatewayPortfolio({
  address, fetchImpl = fetch, portalUrl = PORTAL_URL, timeoutMs = 15000,
  localGateway = LOCAL_GATEWAY,
  tauriInvoke = (typeof globalThis !== 'undefined'
    && globalThis.__TAURI__?.core?.invoke) || null,
} = {}) {
  if (!address || !/^tkat1[a-z0-9]+$/.test(address)) {
    return { ok: false, error: 'bad-address', portfolio: null, gateway: null };
  }
  const enc = encodeURIComponent(address);
  const errors = [];
  const tryFetch = async (gateway, tmo, fetchFn) => {
    const [statusR, addrR] = await Promise.allSettled([
      getJson(fetchFn, gateway + '/status', tmo),
      getJson(fetchFn, gateway + '/address/' + enc, tmo),
    ]);
    const status = statusR.status === 'fulfilled' ? parseStatus(statusR.value) : null;
    const portfolio = addrR.status === 'fulfilled'
      ? parsePortfolio(addrR.value, address) : null;
    return { status, portfolio,
      forgeFeeRecipient: statusR.status === 'fulfilled'
        && typeof statusR.value?.forgeFeeRecipient === 'string'
        ? statusR.value.forgeFeeRecipient : null };
  };
  const nativeFetch = tauriInvoke ? async (url) => {
    const path = new URL(url).pathname;
    const text = await tauriInvoke('gateway_local_get', { path });
    return { ok: true, status: 200, json: async () => JSON.parse(text) };
  } : null;
  const candidates = await gatewayCandidates(
    { fetchImpl, portalUrl, timeoutMs, localGateway });
  for (const { gateway, local } of candidates) {
    const attempts = local && nativeFetch
      ? [[nativeFetch, timeoutMs], [fetchImpl, 4000]]
      : [[fetchImpl, local ? 4000 : timeoutMs]];
    for (const [fn, tmo] of attempts) {
      try {
        const { status, portfolio, forgeFeeRecipient } =
          await tryFetch(gateway, tmo, fn);
        if (local && !(status && status.chain === 'test'
            && status.environment && status.environment.includes('gateway'))) {
          errors.push('local-not-kat-gateway'); continue;
        }
        if (portfolio) {
          return { ok: true, gateway, portfolio,
            chain: status ? status.chain : null,
            height: status ? status.height : portfolio.height,
            forgeFeeRecipient, error: null };
        }
        errors.push('portfolio-' + gateway);
      } catch (e) { errors.push(errName(e)); }
    }
  }
  return { ok: false, gateway: null, portfolio: null,
    error: errors.join(';').slice(0, 160) || 'gateway-unreachable' };
}

export async function broadcastSignedTx({
  txHex, gateway = null, fetchImpl = fetch, portalUrl = PORTAL_URL,
  timeoutMs = 20000, localGateway = LOCAL_GATEWAY,
} = {}) {
  if (typeof txHex !== 'string' || !/^[0-9a-f]+$/i.test(txHex)
      || txHex.length % 2 !== 0) {
    return { ok: false, error: 'BAD_TX_HEX', txid: null };
  }
  const candidates = gateway
    ? [{ gateway, local: gateway === localGateway }]
    : await gatewayCandidates({ fetchImpl, portalUrl, timeoutMs, localGateway });
  const errors = [];
  for (const { gateway: gw } of candidates) {
    try {
      const r = await fetchImpl(gw + '/api/tx/broadcast', {
        method: 'POST', credentials: 'omit', referrerPolicy: 'no-referrer',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ txHex: txHex.toLowerCase() }),
        ...(gw.startsWith('http://127.0.0.1:')
          ? { targetAddressSpace: 'loopback' } : {}),
        signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout
          ? AbortSignal.timeout(timeoutMs) : undefined,
      });
      const j = await r.json().catch(() => null);
      if (r.ok && j && j.ok === true && /^[0-9a-f]{64}$/.test(j.txid ?? '')) {
        return { ok: true, txid: j.txid, gateway: gw, error: null };
      }
      errors.push((j && j.error) || ('HTTP_' + r.status));
      // A node rejection is final for this tx — do not retry other
      // gateways with the same bytes.
      if (j && j.error === 'BROADCAST_REJECTED') break;
    } catch (e) { errors.push(errName(e)); }
  }
  return { ok: false, txid: null,
    error: errors.join(';').slice(0, 160) || 'broadcast-unreachable' };
}
