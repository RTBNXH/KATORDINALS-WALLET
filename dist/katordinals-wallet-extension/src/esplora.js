// Bitcoin Testnet data via keyless Esplora APIs (network selector,
// 2026-12-26). Providers, in order: mempool.space testnet, then
// blockstream.info testnet — both keyless and CORS-open; the label
// of the provider that actually answered is carried in every result
// so the UI can name its data source. Read + broadcast only; this
// module never signs. Any failure returns honest UNKNOWN fields —
// never an invented 0. UTXOs are returned ONLY for the requested
// address (single-network view; callers must not mix networks).
export const ESPLORA_PROVIDERS = Object.freeze([
  Object.freeze({ id: 'mempool-testnet', label: 'mempool.space (testnet)',
    base: 'https://mempool.space/testnet/api' }),
  Object.freeze({ id: 'blockstream-testnet', label: 'blockstream.info (testnet)',
    base: 'https://blockstream.info/testnet/api' }),
]);

const nonNegInt = (v) => (Number.isInteger(v) && v >= 0 ? v : null);
const hex64 = (v) => (typeof v === 'string' && /^[0-9a-f]{64}$/.test(v) ? v : null);

export function parseEsploraAddress(json, address) {
  if (!json || typeof json !== 'object' || json.address !== address) return null;
  const cs = json.chain_stats, ms = json.mempool_stats;
  if (!cs || typeof cs !== 'object') return null;
  const funded = nonNegInt(cs.funded_txo_sum), spent = nonNegInt(cs.spent_txo_sum);
  if (funded === null || spent === null) return null;
  const mFunded = ms ? nonNegInt(ms.funded_txo_sum) ?? 0 : 0;
  const mSpent = ms ? nonNegInt(ms.spent_txo_sum) ?? 0 : 0;
  return {
    address,
    confirmedSat: funded - spent,
    unconfirmedSat: mFunded - mSpent,
    balanceSat: funded - spent + (mFunded - mSpent),
    txCount: (nonNegInt(cs.tx_count) ?? 0) + (ms ? nonNegInt(ms.tx_count) ?? 0 : 0),
  };
}

export function parseEsploraUtxos(json) {
  if (!Array.isArray(json)) return null;
  const out = [];
  for (const u of json) {
    if (!u || typeof u !== 'object') return null;
    const txid = hex64(u.txid);
    if (!txid || !Number.isInteger(u.vout) || u.vout < 0
        || !Number.isSafeInteger(u.value) || u.value <= 0) return null;
    out.push({ txid, vout: u.vout, valueSat: u.value,
      confirmed: u.status?.confirmed === true,
      blockHeight: nonNegInt(u.status?.block_height) });
  }
  return out;
}

export function parseEsploraTxs(json, address) {
  if (!Array.isArray(json)) return null;
  const out = [];
  for (const tx of json) {
    if (!tx || typeof tx !== 'object' || !hex64(tx.txid)) continue;
    let receivedSat = 0, sentSat = 0;
    for (const vin of Array.isArray(tx.vin) ? tx.vin : []) {
      if (vin?.prevout?.scriptpubkey_address === address
          && Number.isSafeInteger(vin.prevout.value)) sentSat += vin.prevout.value;
    }
    for (const vout of Array.isArray(tx.vout) ? tx.vout : []) {
      if (vout?.scriptpubkey_address === address
          && Number.isSafeInteger(vout.value)) receivedSat += vout.value;
    }
    out.push({ txid: tx.txid,
      confirmed: tx.status?.confirmed === true,
      blockHeight: nonNegInt(tx.status?.block_height),
      feeSat: nonNegInt(tx.fee),
      receivedSat, sentSat, deltaSat: receivedSat - sentSat });
  }
  return out;
}

async function getJson(fetchImpl, url, timeoutMs) {
  const r = await fetchImpl(url, { method: 'GET', credentials: 'omit',
    referrerPolicy: 'no-referrer',
    signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout
      ? AbortSignal.timeout(timeoutMs) : undefined });
  if (!r || !r.ok) throw new Error('HTTP_' + (r ? r.status : 'NO_RESPONSE'));
  return r.json();
}
async function getText(fetchImpl, url, timeoutMs) {
  const r = await fetchImpl(url, { method: 'GET', credentials: 'omit',
    referrerPolicy: 'no-referrer',
    signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout
      ? AbortSignal.timeout(timeoutMs) : undefined });
  if (!r || !r.ok) throw new Error('HTTP_' + (r ? r.status : 'NO_RESPONSE'));
  return r.text();
}

// Full single-address view for Bitcoin Testnet: balance, UTXOs,
// history, chain height. First provider that answers wins and is
// named; providers are never mixed within one view.
export async function fetchEsploraAddressState({
  address, fetchImpl = fetch, timeoutMs = 15000,
  providers = ESPLORA_PROVIDERS,
} = {}) {
  const unknown = { ok: false, provider: null, providerLabel: null,
    address, balanceSat: null, confirmedSat: null, unconfirmedSat: null,
    utxos: null, history: null, height: null, error: null };
  if (!address || !/^tb1p[a-z0-9]+$/.test(address)) {
    return { ...unknown, error: 'bad-address' };
  }
  const enc = encodeURIComponent(address);
  const errors = [];
  for (const p of providers) {
    try {
      const [addrJ, utxoJ, txsJ, heightT] = await Promise.all([
        getJson(fetchImpl, p.base + '/address/' + enc, timeoutMs),
        getJson(fetchImpl, p.base + '/address/' + enc + '/utxo', timeoutMs),
        getJson(fetchImpl, p.base + '/address/' + enc + '/txs', timeoutMs)
          .catch(() => null),
        getText(fetchImpl, p.base + '/blocks/tip/height', timeoutMs)
          .catch(() => null),
      ]);
      const addr = parseEsploraAddress(addrJ, address);
      const utxos = parseEsploraUtxos(utxoJ);
      if (!addr || !utxos) { errors.push(p.id + ':bad-shape'); continue; }
      const height = heightT !== null && /^\d+$/.test(String(heightT).trim())
        ? Number(String(heightT).trim()) : null;
      return { ok: true, provider: p.id, providerLabel: p.label,
        address, balanceSat: addr.balanceSat,
        confirmedSat: addr.confirmedSat, unconfirmedSat: addr.unconfirmedSat,
        txCount: addr.txCount, utxos,
        history: txsJ ? parseEsploraTxs(txsJ, address) : null,
        height, error: null };
    } catch (e) {
      errors.push(p.id + ':' + String(e?.message || 'error').slice(0, 40));
    }
  }
  return { ...unknown, error: errors.join(';').slice(0, 160) || 'esplora-unreachable' };
}

export async function fetchEsploraFeeEstimates({
  fetchImpl = fetch, timeoutMs = 10000, providers = ESPLORA_PROVIDERS,
} = {}) {
  for (const p of providers) {
    try {
      const j = await getJson(fetchImpl, p.base + '/fee-estimates', timeoutMs);
      const pick = (k) => (typeof j?.[k] === 'number' && Number.isFinite(j[k])
        && j[k] > 0 ? j[k] : null);
      const out = { provider: p.id, providerLabel: p.label,
        fast: pick('1'), medium: pick('3'), slow: pick('6') };
      if (out.fast !== null || out.medium !== null || out.slow !== null) return out;
    } catch { /* next provider */ }
  }
  return { provider: null, providerLabel: null, fast: null, medium: null, slow: null };
}

export async function broadcastEsploraTx({
  txHex, fetchImpl = fetch, timeoutMs = 20000, providers = ESPLORA_PROVIDERS,
} = {}) {
  if (typeof txHex !== 'string' || !/^[0-9a-f]+$/i.test(txHex)
      || txHex.length % 2 !== 0) {
    return { ok: false, error: 'BAD_TX_HEX', txid: null, provider: null };
  }
  const errors = [];
  for (const p of providers) {
    try {
      const r = await fetchImpl(p.base + '/tx', { method: 'POST',
        credentials: 'omit', referrerPolicy: 'no-referrer',
        headers: { 'content-type': 'text/plain' }, body: txHex.toLowerCase(),
        signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout
          ? AbortSignal.timeout(timeoutMs) : undefined });
      const text = r ? await r.text().catch(() => '') : '';
      const txid = hex64(String(text).trim().toLowerCase());
      if (r && r.ok && txid) return { ok: true, txid, provider: p.id,
        providerLabel: p.label, error: null };
      errors.push(p.id + ':' + String(text || ('HTTP_' + (r ? r.status : 'none')))
        .slice(0, 80));
      // A node rejection of the tx bytes is final — do not retry
      // the same bytes against another provider.
      if (r && !r.ok && text) break;
    } catch (e) {
      errors.push(p.id + ':' + String(e?.message || 'error').slice(0, 40));
    }
  }
  return { ok: false, txid: null, provider: null,
    error: errors.join(';').slice(0, 160) || 'broadcast-unreachable' };
}
