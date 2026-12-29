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
    height: nonNegInt(json.height), // no indexerHeight fallback: malformed tip must not pass (022)
    mempoolTx: nonNegInt(json.mempoolTx),
    peers: nonNegInt(json.peers),
    peerDiversity: (json.peerDiversity && typeof json.peerDiversity === 'object'
      && !Array.isArray(json.peerDiversity)) ? json.peerDiversity : null,
    bestHash: /^[0-9a-f]{64}$/i.test(json.bestHash ?? '')
      ? json.bestHash.toLowerCase()
      : /^[0-9a-f]{64}$/i.test(json.bestblockhash ?? '')
        ? json.bestblockhash.toLowerCase() : null,
    genesisHash: /^[0-9a-f]{64}$/i.test(json.genesisHash ?? '')
      ? json.genesisHash.toLowerCase() : null,
    indexerHeight: nonNegInt(json.indexerHeight),
    indexerLag: nonNegInt(json.indexerLag)
      ?? (nonNegInt(json.height) !== null && nonNegInt(json.indexerHeight) !== null
        ? Math.max(0, json.height - json.indexerHeight) : null),
    inscriptions: nonNegInt(json.inscriptions) ?? nonNegInt(json.inscriptionCount),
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
    height: nonNegInt(json.height), // no indexerHeight fallback: malformed tip must not pass (022)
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
  etch: 'KatRune forge (etch)', etched: 'KatRune forge (etch)', 'rune-etch': 'KatRune forge (etch)',
  mint: 'KatRune mint', 'rune-mint': 'KatRune mint',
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
        // Explicit asset classification metadata only (KATLAS plot /
        // character / domain); absent = unclassified Katordinal.
        kind: strOrNull(i.kind) || strOrNull(i.category),
        name: strOrNull(i.name), domain: strOrNull(i.domain),
        characterName: strOrNull(i.characterName),
        plotId: nonNegInt(i.plotId) ?? nonNegInt(i.katlasPlotId),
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
    // Optional dedicated asset arrays. Absent field stays null so the
    // UI shows UNKNOWN — NOT INDEXED, never an invented zero.
    domains: Array.isArray(json.domains) ? json.domains
      .filter((d) => d && typeof d === 'object'
        && (strOrNull(d.name) || strOrNull(d.domain)))
      .map((d) => ({ name: strOrNull(d.name) || strOrNull(d.domain),
        id: strOrNull(d.id),
        txid: /^[0-9a-f]{64}$/.test(d.txid ?? '') ? d.txid : null,
        vout: Number.isInteger(d.vout) && d.vout >= 0 ? d.vout : null })) : null,
    katlasPlots: Array.isArray(json.katlasPlots) || Array.isArray(json.katlas)
      ? (json.katlasPlots || json.katlas)
        .filter((d) => d && typeof d === 'object')
        .map((d) => ({ plotId: nonNegInt(d.plotId) ?? nonNegInt(d.katlasPlotId)
            ?? nonNegInt(d.id), name: strOrNull(d.name),
          id: strOrNull(d.inscriptionId) || strOrNull(d.id) })) : null,
    characters: Array.isArray(json.characters) ? json.characters
      .filter((d) => d && typeof d === 'object'
        && (strOrNull(d.characterName) || strOrNull(d.name) || strOrNull(d.id)))
      .map((d) => ({ characterName: strOrNull(d.characterName)
          || strOrNull(d.name), id: strOrNull(d.id) })) : null,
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
  gateways, subtle, nowSec, nowMs,
} = {}) {
  if (typeof txHex !== 'string' || !/^[0-9a-f]+$/i.test(txHex)
      || txHex.length % 2 !== 0) {
    return { ok: false, error: 'BAD_TX_HEX', txid: null };
  }
  // Fresh witness-bound value gate immediately before any broadcast
  // POST, on every caller path (KAT-2026-011/022). No POST on block.
  const { gate } = await requireValueGate(
    { fetchImpl, gateways, subtle, nowSec, nowMs });
  if (!gate.allowed) {
    return { ok: false, txid: null,
      error: 'GATEWAY_VALUE_GATE_BLOCKED: ' + gate.reason };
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


// --- Gateway list (2026-12-29, portal parity) ---
// Display-only cross-check, same three gateways the portal shows:
// gateway1 = AWS primary (unsigned — no witness endpoint yet),
// gateway2/3 = RAK read-only gateways with pinned Ed25519 witness
// pubkeys. This list NEVER changes which gateway balance/send reads
// use (fetchGatewayState above is untouched); authorizeValueAction
// blocks buy/broadcast/send unless witnesses verify + bind. It labels
// warns when gateways disagree, and gates value actions (above).
// RAK indexer parity is incomplete
// (441 vs 944 inscriptions at install), so a secondary reporting
// fewer inscriptions than the primary is labeled DEGRADED PARITY,
// never presented as complete. Testnet only — mainnet not live.
// 1 KAT = 100,000,000 Katoshi (display unit only).
export const KAT_GENESIS_HASH =
  '00000000099973128de7aa365e79c0ef1493fd8f1e7ece02b0d7e3ed18f4d878';
export const KAT_GATEWAYS = Object.freeze([
  Object.freeze({ id: 'gateway1', label: 'Gateway 1', primary: true,
    base: STABLE_GATEWAY, witnessPubkey: null,
    source: 'AWS primary · unsigned' }),
  Object.freeze({ id: 'gateway2', label: 'Gateway 2', primary: false,
    base: 'https://gateway2.8ie8ieengine.xyz',
    witnessPubkey: 'de61b69009e0e3f63ff15b90df22b7123809be73f6abbbaa4560f1370a4d8433',
    source: 'RAK read-only · witness pinned' }),
  Object.freeze({ id: 'gateway3', label: 'Gateway 3', primary: false,
    base: 'https://gateway3.8ie8ieengine.xyz',
    witnessPubkey: '2892389f35abb4155dd6484aef5769717d84e735661a14166df53c9520164992',
    source: 'RAK read-only · witness pinned' }),
]);

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  return '{' + Object.keys(value).sort().map((k) =>
    JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}
const hexBytes = (hex) => Uint8Array.from(
  hex.match(/../g).map((h) => parseInt(h, 16)));
function b64Bytes(b64) {
  const bin = atob(b64);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

// VERIFIED only when the pinned pubkey, chain, genesis, gateway id
// and expiry all match AND the Ed25519 signature checks out.
// UNVERIFIED = this runtime lacks WebCrypto Ed25519 (labeled, never
// faked). INVALID = a check that could run, failed.
export async function verifyGatewayWitness(gateway, w, nowSec, subtleIn) {
  const now = nowSec ?? Math.floor(Date.now() / 1000);
  if (!w || typeof w !== 'object') return 'INVALID';
  if (w.chain !== 'test' || w.genesisHash !== KAT_GENESIS_HASH
      || w.gateway !== gateway.id || !gateway.witnessPubkey
      || w.pubkey !== gateway.witnessPubkey
      || typeof w.sig !== 'string' || !w.sig) return 'INVALID';
  if (!Number.isSafeInteger(w.height) || w.height < 0
      || !/^[0-9a-f]{64}$/i.test(w.bestHash ?? '')) return 'INVALID';
  if (w.sigAlg !== undefined && w.sigAlg !== 'ed25519-canonical-json')
    return 'INVALID';
  if (typeof w.expiresAt !== 'number' || !Number.isFinite(w.expiresAt)
      || typeof w.observedAt !== 'number' || !Number.isFinite(w.observedAt))
    return 'INVALID';
  if (w.expiresAt <= now || now - w.observedAt > 180
      || w.observedAt > now + 60 || w.expiresAt - w.observedAt > 240)
    return 'INVALID';
  let sig;
  try { sig = b64Bytes(w.sig); } catch { return 'INVALID'; }
  if (sig.length !== 64) return 'INVALID';
  const subtle = subtleIn ?? globalThis.crypto?.subtle;
  if (!subtle?.importKey) return 'UNVERIFIED';
  const signed = { ...w };
  delete signed.sig; delete signed.pubkey; delete signed.sigAlg;
  let key;
  try {
    key = await subtle.importKey('raw', hexBytes(gateway.witnessPubkey),
      { name: 'Ed25519' }, false, ['verify']);
  } catch { return 'UNVERIFIED'; }
  try {
    const ok = await subtle.verify({ name: 'Ed25519' }, key, sig,
      new TextEncoder().encode(canonicalJson(signed)));
    return ok ? 'VERIFIED' : 'INVALID';
  } catch { return 'INVALID'; }
}

/* Phase 2 Sybil/eclipse (KAT-2026-002/028): peer COUNT alone passed
   simulated eclipses. Gateways report peerDiversity from katd
   getpeerinfo; the verdict is recomputed here from the numbers (a
   supplied verdict string is never trusted). Missing/malformed =
   UNKNOWN and blocks value actions exactly like eclipse-risk.
   seedSources is honest: 1 public P2P seed today (AWS anchor;
   gateway2/3 are HTTP witnesses, NOT P2P seeds). */
export const BOOTSTRAP_SEEDS = [
  { kind: 'p2p', host: 'testnet-seed.8ie8ieengine.xyz', port: 19333,
    role: 'public seed (AWS anchor)', public: true },
  { kind: 'p2p', host: '3.143.3.104', port: 19333,
    role: 'same anchor, IP fallback — not a second seed', public: true },
  { kind: 'http-witness', host: 'gateway.8ie8ieengine.xyz',
    role: 'gateway1 HTTP primary (unsigned)', public: true },
  { kind: 'http-witness', host: 'gateway2.8ie8ieengine.xyz',
    role: 'gateway2 HTTP witness (RAK Node1) — NOT a P2P seed', public: true },
  { kind: 'http-witness', host: 'gateway3.8ie8ieengine.xyz',
    role: 'gateway3 HTTP witness (RAK Node2) — NOT a P2P seed', public: true },
  { kind: 'p2p-lan', host: '192.168.1.160', port: 19333,
    role: 'RAK Node1 P2P (LAN only)', public: false },
  { kind: 'p2p-lan', host: '192.168.1.223', port: 19333,
    role: 'RAK Node2 P2P (LAN only)', public: false }
];
/* DNS seed stub — NOT live. seed.8ie8ieengine.xyz does not exist;
   keep dnsseed=0 until Ivan creates it over >=2 public P2P seeds in
   distinct failure domains with a fresh crawler. */
export const DNS_SEED_PLAN = { host: 'seed.8ie8ieengine.xyz', live: false };

export function evaluatePeerDiversity(d) {
  var unknown = function (r) { return { verdict: 'unknown', reasons: [r] }; };
  if (!d || typeof d !== 'object' || Array.isArray(d))
    return unknown('peer diversity missing (gateway pre-v2.2?)');
  var fields = ['total', 'inbound', 'outbound', 'distinctGroups',
    'largestGroup', 'seedSources'];
  for (var i = 0; i < fields.length; i++) {
    var v = d[fields[i]];
    if (!Number.isSafeInteger(v) || v < 0)
      return unknown('peer diversity field ' + fields[i] + ' missing/malformed');
  }
  if (d.inbound + d.outbound !== d.total || d.distinctGroups > d.total ||
      d.largestGroup > d.total ||
      (d.total > 0 && (d.distinctGroups === 0 || d.largestGroup === 0)))
    return unknown('peer diversity fields inconsistent');
  var asnKnown = d.asnKnown === true;
  if (asnKnown && (!Number.isSafeInteger(d.distinctAsns) ||
      d.distinctAsns < 0 || d.distinctAsns > d.total))
    return unknown('peer diversity ASN fields inconsistent');
  var reasons = [];
  if (d.total < 2)
    reasons.push('only ' + d.total + ' peer(s) — eclipse/partition risk');
  if (d.distinctGroups < 2)
    reasons.push('all peers in one netgroup (/16) — Sybil eclipse risk');
  if (d.outbound < 1 && !(d.inbound >= 3 && d.distinctGroups >= 3))
    reasons.push('no outbound peer and not a diverse seed (inbound ' +
      d.inbound + ', netgroups ' + d.distinctGroups + ')');
  if (d.total >= 4 && d.largestGroup * 4 > d.total * 3)
    reasons.push('one netgroup holds ' + d.largestGroup + '/' + d.total +
      ' peers (>75%)');
  if (asnKnown && d.distinctAsns < 2)
    reasons.push('all peers in one ASN — Sybil eclipse risk');
  if (reasons.length) return { verdict: 'eclipse-risk', reasons: reasons };
  var warnings = [];
  if (!asnKnown)
    warnings.push('ASN diversity unverified (no asmap) — netgroup check only');
  if (d.seedSources < 2)
    warnings.push('single public P2P seed source — bootstrap single ' +
      'point of failure (KAT-2026-056)');
  return { verdict: 'ok', reasons: warnings };
}

// Value gate (KAT-2026-011/022): buy/broadcast/send may proceed ONLY
// on a fresh probe where primary + BOTH secondaries answer with strict
// chain/genesis/height/hash, both witnesses VERIFIED and bound exactly
// to their status AND to the primary height/hash. UNVERIFIED,
// fetch-fail, stale, malformed, disagreement, or any height gap (no
// ancestry proof available, so exact equality) blocks. Display
// agreement alone never authorizes value.
export function authorizeValueAction(rows, nowMs = Date.now()) {
  const block = (reason) => ({ allowed: false, reason });
  if (!Array.isArray(rows) || rows.length !== KAT_GATEWAYS.length)
    return block('gateway probe incomplete');
  const primary = rows.find((r) => r.primary);
  const secondaries = rows.filter((r) => !r.primary);
  if (!primary || secondaries.length !== 2)
    return block('gateway probe incomplete');
  for (const r of rows) {
    if (!r.ok) return block(r.id + ' unreachable/malformed: '
      + (r.error || 'error'));
    if (r.chain !== 'test' || r.genesisHash !== KAT_GENESIS_HASH
        || !Number.isSafeInteger(r.height) || r.height < 0
        || !/^[0-9a-f]{64}$/.test(r.bestHash ?? ''))
      return block(r.id + ' status malformed');
    if (typeof r.probedAt !== 'number' || nowMs - r.probedAt > 15000
        || r.probedAt > nowMs + 5000)
      return block(r.id + ' probe stale — re-probe required');
    if (r.height !== primary.height || r.bestHash !== primary.bestHash)
      return block('gateways disagree (height/hash != primary)');
  }
  for (const r of secondaries) {
    if (r.witness !== 'VERIFIED')
      return block(r.id + ' witness ' + (r.witness || 'UNVERIFIED')
        + ' — value actions blocked');
    if (r.witnessHeight !== primary.height
        || r.witnessHash !== primary.bestHash)
      return block(r.id + ' witness not bound to primary');
    if (typeof r.witnessExpiresAt !== 'number'
        || r.witnessExpiresAt * 1000 <= nowMs)
      return block(r.id + ' witness expired');
  }
  // Phase 2 eclipse gate (fail-closed): peer diversity ok on every
  // gateway node; UNKNOWN (pre-v2.2) blocks like eclipse-risk.
  for (const r of rows) {
    const div = evaluatePeerDiversity(r.peerDiversity);
    if (div.verdict !== 'ok')
      return block(r.id + ' peer diversity ' + div.verdict.toUpperCase()
        + ' — eclipse check failed: ' + div.reasons.join('; '));
  }
  return { allowed: true,
    reason: 'primary + both witnesses VERIFIED and bound at height '
      + primary.height };
}

export async function requireValueGate(opts = {}) {
  const list = await fetchGatewayList(opts);
  return { ...list, gate: authorizeValueAction(list.gateways, opts.nowMs) };
}

// Probes /status on all three gateways (+ /witness on the pinned
// secondaries). Returns rows for display plus a disagreement
// warning: different best hash at the same height, or a height
// gap > 5 between answering gateways (portal rule).
export async function fetchGatewayList({
  fetchImpl = fetch, timeoutMs = 4000, gateways = KAT_GATEWAYS,
  nowSec, nowMs, subtle,
} = {}) {
  const probe = async (gw) => {
    const row = { id: gw.id, label: gw.label, base: gw.base,
      source: gw.source, primary: !!gw.primary, ok: false,
      height: null, peers: null, lag: null, inscriptions: null,
      peerDiversity: null,
      bestHash: null, genesisHash: null, chain: null, probedAt: null,
      witnessHeight: null, witnessHash: null,
      witnessExpiresAt: null, witnessObservedAt: null,
      witness: gw.witnessPubkey ? 'UNVERIFIED' : 'UNSIGNED', error: null };
    try {
      const s = parseStatus(await getJson(fetchImpl, gw.base + '/status', timeoutMs));
      row.probedAt = nowMs ?? Date.now();
      if (!s) { row.error = 'bad-status'; return row; }
      row.chain = s.chain; row.genesisHash = s.genesisHash;
      row.height = s.height; row.peers = s.peers; row.lag = s.indexerLag;
      row.inscriptions = s.inscriptions; row.bestHash = s.bestHash;
      row.peerDiversity = s.peerDiversity;
      if (s.chain !== 'test' || s.genesisHash !== KAT_GENESIS_HASH
          || s.height === null || !s.bestHash) {
        row.error = 'status-malformed'; return row;
      }
      row.ok = true;
      if (gw.witnessPubkey) {
        try {
          const w = await getJson(fetchImpl, gw.base + '/witness', timeoutMs);
          row.witness = await verifyGatewayWitness(gw, w, nowSec, subtle);
          row.witnessHeight = Number.isSafeInteger(w?.height) ? w.height : null;
          row.witnessHash = /^[0-9a-f]{64}$/i.test(w?.bestHash ?? '')
            ? w.bestHash.toLowerCase() : null;
          row.witnessExpiresAt = w?.expiresAt ?? null;
          row.witnessObservedAt = w?.observedAt ?? null;
          if (row.witness === 'INVALID') {
            row.ok = false; row.error = 'witness-invalid';
          } else if (row.witnessHeight !== row.height
              || row.witnessHash !== row.bestHash) {
            row.witness = 'INVALID'; row.ok = false;
            row.error = 'witness-not-bound-to-status';
          }
        } catch { row.witness = 'UNVERIFIED'; }
      }
      return row;
    } catch (e) { row.error = errName(e); return row; }
  };
  const rows = await Promise.all(gateways.map(probe));
  const good = rows.filter((r) => r.ok && r.height !== null);
  let disagreement = false, warning = null;
  for (const a of good) for (const b of good) {
    if (a.height === b.height && a.bestHash && b.bestHash
        && a.bestHash !== b.bestHash) disagreement = true;
  }
  const heights = good.map((r) => r.height);
  const gap = heights.length ? Math.max(...heights) - Math.min(...heights) : 0;
  if (gap > 5) disagreement = true;
  if (disagreement) {
    warning = 'WARNING: GATEWAYS DISAGREE — '
      + (gap > 5 ? 'height gap ' + gap + ' > 5' : 'different best hash at same height')
      + '. Treat gateway data as unverified.';
  }
  const primary = rows.find((r) => r.primary);
  const degraded = !!(primary?.ok && primary.inscriptions !== null
    && rows.some((r) => !r.primary && r.ok && r.inscriptions !== null
      && r.inscriptions < primary.inscriptions));
  const gate = authorizeValueAction(rows, nowMs);
  return { gateways: rows, disagreement, warning, degradedParity: degraded,
    valueAuthorized: gate.allowed,
    valueBlockReason: gate.allowed ? null : gate.reason };
}
