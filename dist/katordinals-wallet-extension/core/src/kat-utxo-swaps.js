// KAT UTXO partitioning + inscription/Rune transfer + atomic-swap mechanics.
// DoggyMarket-style mechanics translated to KAT: cardinal vs protected UTXOs,
// inscription transfer, Runes two-step transfer model, SIGHASH_SINGLE|
// ANYONECANPAY (0x83) listing/buying. Pure model code: builds PSBT packets for
// the existing kat_signPsbt barrier. No broadcast, no mainnet, signature bytes
// simulated/audit-gated. Amounts are KAT sats (1 KAT = 100,000,000 sat).
export const POSTAGE_SAT = 10000; // inscription postage / dust guard
export const MARKET_FEE_BPS = 150; // 1.5% buyer-side, approved 2026-12-01
export const SIGHASH_SINGLE_ANYONECANPAY = 0x83;
// Descendant-chain guard: nodes reject chains past NODE_DESCENDANT_LIMIT
// (Bitcoin-family default 25); the wallet targets a safer ceiling and
// never selects an input whose spend would push the chain past it.
export const DESCENDANT_TARGET_MAX = 20;
export const NODE_DESCENDANT_LIMIT = 25;
export const MAX_FEE_RATE_SAT_VB = 1000;
const HEX64 = /^[0-9a-f]{64}$/;
const fail = (error) => ({ ok: false, error });
const isUtxo = (u) => u && typeof u === 'object' && HEX64.test(u.txid ?? '')
  && Number.isInteger(u.vout) && u.vout >= 0
  && Number.isSafeInteger(u.amountSat) && u.amountSat > 0;
const outpointOf = (u) => `${u.txid}:${u.vout}`;
// Non-empty in any shape an indexer might report balances in:
// array, Map/Set, plain object map, or a non-blank string.
const hasEntries = (v) => {
  if (Array.isArray(v)) return v.length > 0;
  if (v instanceof Map || v instanceof Set) return v.size > 0;
  if (typeof v === 'string') return v.trim().length > 0;
  if (v && typeof v === 'object') return Object.keys(v).length > 0;
  return false;
};
const hasDomain = (u) => u.domain === true || hasEntries(u.domain)
  || hasEntries(u.domains) || hasEntries(u.domainName);
const hasRunes = (u) => hasEntries(u.runeBalances) || hasEntries(u.runes)
  || hasEntries(u.runeBalance) || hasEntries(u.rune);
// Immature coinbase cannot be spent until >100 confirmations. Missing
// confirmation count on a coinbase UTXO is treated as immature
// (unknown maturity must never be spent), matching transfer.js.
const immatureCoinbase = (u) => (u.coinbase === true || u.isCoinbase === true)
  && !(Number(u.confirmations) > 100);

// Protected = anything that must never fund a plain payment/fee:
// inscribed, rune-bearing, .kat-domain-bearing, locked/flagged
// protected, spendable===false, immature coinbase, or at/below
// postage (unindexed-inscription guard).
export function classifyUtxo(u) {
  if (!isUtxo(u)) return 'invalid';
  const inscribed = u.inscribed === true || hasEntries(u.inscriptions);
  if (inscribed || u.locked === true || u.protected === true
    || u.spendable === false || u.immature === true
    || hasDomain(u) || hasRunes(u) || immatureCoinbase(u)
    || u.amountSat <= POSTAGE_SAT) return 'protected';
  return 'cardinal';
}

// Unconfirmed chain depth of a UTXO. Explicit indexer fields
// (ancestorCount / descendantCount / chainDepth) win when higher;
// a confirmed UTXO with no such fields is depth 0, an unconfirmed
// one at least 1 (spending it extends a mempool chain). Spending a
// depth-d input creates depth d+1, so selection requires
// d + 1 <= DESCENDANT_TARGET_MAX.
export function utxoChainDepth(u) {
  if (!u || typeof u !== 'object') return 0;
  let depth = Number(u.confirmations) > 0 ? 0 : 1;
  for (const f of ['ancestorCount', 'descendantCount', 'chainDepth']) {
    const v = Number(u[f]);
    if (Number.isFinite(v) && v > depth) depth = Math.floor(v);
  }
  return depth;
}
export function partitionUtxos(utxos) {
  const cardinal = [], protectedUtxos = [], invalid = [];
  for (const u of Array.isArray(utxos) ? utxos : []) {
    const c = classifyUtxo(u);
    if (c === 'cardinal') cardinal.push(u);
    else if (c === 'protected') protectedUtxos.push(u);
    else invalid.push(u);
  }
  return { cardinal, protected: protectedUtxos, invalid,
    cardinalSat: cardinal.reduce((s, u) => s + u.amountSat, 0),
    protectedSat: protectedUtxos.reduce((s, u) => s + u.amountSat, 0) };
}
// Rough vsize: 68 vB/input (Taproot keypath), 43 vB/output, 11 overhead.
export const estimateVsize = (nIn, nOut) => 11 + 68 * nIn + 43 * nOut;
export const feeFor = (nIn, nOut, feeRateSatVb = 2) =>
  Math.ceil(estimateVsize(nIn, nOut) * feeRateSatVb);

// Coin selection over CARDINAL UTXOs only. Protected UTXOs (inscribed /
// rune / domain / locked / immature / postage) are never selected, even
// when they are the largest — that is the whole point. Inputs whose
// spend would exceed DESCENDANT_TARGET_MAX chain depth are also
// excluded. Preference: lowest chain depth (confirmed first), then
// largest; if that order cannot fund (e.g. fee-drag from many small
// inputs at a high rate) a largest-first pass over the same eligible
// pool is tried before failing. Every return carries a dry-run
// exclusion proof: excludedProtected {count, sat, outpoints},
// excludedDescendant {count, sat, outpoints}, and depth (deepest
// selected input; resultingDepth = depth + 1 on success).
// feeRateSatVb accepts a number or a congestionFeeRate() result.
const normalizeFeeRate = (r) => {
  const v = Number(r && typeof r === 'object' ? (r.satPerVb ?? r.feeRateSatVb) : r);
  return Number.isFinite(v) && v > 0 ? Math.min(v, MAX_FEE_RATE_SAT_VB) : 2;
};
function trySelect(pool, targetSat, feeRateSatVb, extraInputs, outputs) {
  const picked = []; let sum = 0;
  for (const u of pool) {
    picked.push(u); sum += u.amountSat;
    const fee = feeFor(extraInputs + picked.length, outputs, feeRateSatVb);
    if (sum >= targetSat + fee) return { inputs: picked, inputSat: sum, feeSat: fee };
  }
  return null;
}
export function selectCardinal(utxos, targetSat,
  { feeRateSatVb = 2, feeRateSatPerVb, extraInputs = 0, outputs = 2 } = {}) {
  const rate = normalizeFeeRate(feeRateSatPerVb ?? feeRateSatVb);
  const { cardinal, protected: protectedUtxos, invalid } = partitionUtxos(utxos);
  const eligible = [], tooDeep = [];
  for (const u of cardinal)
    (utxoChainDepth(u) + 1 > DESCENDANT_TARGET_MAX ? tooDeep : eligible).push(u);
  const proofFields = {
    excludedProtected: { count: protectedUtxos.length,
      sat: protectedUtxos.reduce((s, u) => s + u.amountSat, 0),
      outpoints: protectedUtxos.map(outpointOf) },
    excludedDescendant: { count: tooDeep.length,
      sat: tooDeep.reduce((s, u) => s + u.amountSat, 0),
      outpoints: tooDeep.map(outpointOf) },
    excludedInvalidCount: invalid.length,
  };
  const byPreference = [...eligible].sort((a, b) =>
    utxoChainDepth(a) - utxoChainDepth(b)
    || (Number(b.confirmations) > 0) - (Number(a.confirmations) > 0)
    || b.amountSat - a.amountSat
    || outpointOf(a).localeCompare(outpointOf(b)));
  const byLargest = [...eligible].sort((a, b) =>
    b.amountSat - a.amountSat || utxoChainDepth(a) - utxoChainDepth(b));
  const sel = trySelect(byPreference, targetSat, rate, extraInputs, outputs)
    || trySelect(byLargest, targetSat, rate, extraInputs, outputs);
  if (sel) {
    const changeSat = sel.inputSat - targetSat - sel.feeSat;
    const depth = Math.max(0, ...sel.inputs.map(utxoChainDepth));
    return { ok: true, inputs: sel.inputs, inputSat: sel.inputSat,
      feeSat: sel.feeSat, feeRateSatVb: rate,
      changeSat: changeSat > POSTAGE_SAT ? changeSat : 0,
      dustToFeeSat: changeSat > POSTAGE_SAT ? 0 : changeSat,
      depth, maxSelectedDepth: depth, resultingDepth: depth + 1,
      ...proofFields,
      proof: 'Cardinal UTXOs Protected — 0 Inscriptions at Risk' };
  }
  // Distinct failure: funding exists, but only by spending inputs
  // already too deep in an unconfirmed chain. Never silently spend
  // them (node descendant limit) and never call it plain insufficiency.
  if (tooDeep.length > 0) {
    const allCardinal = [...cardinal].sort((a, b) => b.amountSat - a.amountSat);
    const deepOnly = [...tooDeep].sort((a, b) => b.amountSat - a.amountSat);
    if (trySelect(allCardinal, targetSat, rate, extraInputs, outputs)
      || trySelect(deepOnly, targetSat, rate, extraInputs, outputs)) {
      return { ok: false, error: 'DESCENDANT_LIMIT',
        detail: `Funding requires inputs at chain depth >= ${DESCENDANT_TARGET_MAX} `
          + `(wallet target max ${DESCENDANT_TARGET_MAX}, node limit ${NODE_DESCENDANT_LIMIT}); `
          + 'wait for confirmation / confirm split first — nothing selected.',
        depth: 0, maxSelectedDepth: 0, resultingDepth: null,
        deepestExcludedDepth: Math.max(...tooDeep.map(utxoChainDepth)),
        ...proofFields };
    }
  }
  return { ok: false, error: 'INSUFFICIENT_CARDINAL',
    detail: 'Eligible cardinal UTXOs cannot cover target + fee; '
      + 'protected and too-deep UTXOs are never spent.',
    depth: 0, maxSelectedDepth: 0, resultingDepth: null, ...proofFields };
}

// Fan-out plan (e.g. splitting one UTXO into n outputs / sending n
// chained txs): batches of at most batchMax (clamped to
// DESCENDANT_TARGET_MAX), with a confirmation wait between batches so
// no unconfirmed chain ever approaches the node descendant limit.
// Returns {ok, total, batchMax, batchCount, batchSizes,
// batches:[{index,count,confirmBefore}], confirmBetween:true}.
export function planFanout(n, batchMax = DESCENDANT_TARGET_MAX) {
  if (!Number.isSafeInteger(n) || n < 0) return fail('BAD_FANOUT');
  const cap = Number.isSafeInteger(batchMax) && batchMax > 0
    ? Math.min(batchMax, DESCENDANT_TARGET_MAX) : DESCENDANT_TARGET_MAX;
  const batchSizes = [];
  for (let left = n; left > 0; left -= cap) batchSizes.push(Math.min(cap, left));
  return { ok: true, total: n, batchMax: cap, batchCount: batchSizes.length,
    batchSizes, confirmBetween: true,
    batches: batchSizes.map((count, index) =>
      ({ index, count, confirmBefore: index > 0 })) };
}

// Congestion-aware fee rate. API: congestionFeeRate(mempool, baseRate=2)
// -> {satPerVb, feeRateSatVb (alias), baseRate, capped, reason}.
// Pass satPerVb straight to selectCardinal({feeRateSatVb}).
// mempool may be null/unknown (returns baseRate, invents nothing), a
// txCount number, or {txCount|count|size|mempoolTx,
// totalVsize|vsize|totalBytes|bytes, tiers|feeTiers|liveTiers|
// priorityTiers|feeEstimates, recommendedFeeRate|feeRateSatVb|satPerVb}.
// Backlog model: ~1,000,000 vB per block (txCount-only estimates
// 250 vB/tx); rate = baseRate * (1 + backlogBlocks), floored by any
// live tier rate provided (fast/high/next-block tier if named, else
// the highest), never below baseRate, capped at 1000 sat/vB.
const tierRateOf = (t) => {
  const v = Number(t && typeof t === 'object'
    ? (t.satPerVb ?? t.feeRateSatVb ?? t.feeRateSatPerVb ?? t.feeRate ?? t.rate ?? t.value)
    : t);
  return Number.isFinite(v) && v > 0 ? v : null;
};
function liveTierRate(mempool) {
  const direct = tierRateOf(mempool.recommendedFeeRate ?? mempool.feeRateSatVb
    ?? mempool.feeRateSatPerVb ?? mempool.satPerVb ?? mempool.minFeeRate);
  const tiers = mempool.tiers ?? mempool.feeTiers ?? mempool.liveTiers
    ?? mempool.priorityTiers ?? mempool.feeEstimates;
  const entries = Array.isArray(tiers)
    ? tiers.map((t) => [String(t?.name ?? t?.label ?? t?.tier ?? ''), tierRateOf(t)])
    : (tiers && typeof tiers === 'object'
      ? Object.entries(tiers).map(([k, t]) => [k, tierRateOf(t)]) : []);
  const named = entries.filter(([k, v]) => v !== null
    && /fast|high|next|priority|urgent/i.test(k)).map(([, v]) => v);
  const all = entries.map(([, v]) => v).filter((v) => v !== null);
  const tier = named.length ? Math.max(...named)
    : (all.length ? Math.max(...all) : null);
  const best = [direct, tier].filter((v) => v !== null);
  return best.length ? Math.max(...best) : null;
}
export function congestionFeeRate(mempool, baseRate = 2) {
  const base = Number.isFinite(Number(baseRate)) && Number(baseRate) > 0
    ? Number(baseRate) : 2;
  const m = typeof mempool === 'number' ? { txCount: mempool }
    : (mempool && typeof mempool === 'object' ? mempool : null);
  if (!m) return { satPerVb: Math.min(base, MAX_FEE_RATE_SAT_VB),
    feeRateSatVb: Math.min(base, MAX_FEE_RATE_SAT_VB), baseRate: base,
    capped: base > MAX_FEE_RATE_SAT_VB,
    reason: 'mempool unknown — base rate, no live data invented' };
  const txCountRaw = m.txCount ?? m.count ?? m.size ?? m.mempoolTx
    ?? (Array.isArray(m.txs) ? m.txs.length : undefined);
  const vsizeRaw = m.totalVsize ?? m.vsize ?? m.totalBytes ?? m.bytes;
  const txCount = Number.isFinite(Number(txCountRaw)) && Number(txCountRaw) >= 0
    ? Number(txCountRaw) : null;
  const totalVsize = Number.isFinite(Number(vsizeRaw)) && Number(vsizeRaw) >= 0
    ? Number(vsizeRaw) : (txCount !== null ? txCount * 250 : null);
  const reasons = [];
  let rate = base;
  if (totalVsize !== null && totalVsize > 0) {
    const backlogBlocks = totalVsize / 1000000;
    const congestion = base * (1 + backlogBlocks);
    if (congestion > rate) rate = congestion;
    reasons.push(`mempool backlog ~${backlogBlocks.toFixed(2)} block(s)`
      + (txCount !== null ? `, txCount=${txCount}` : '')
      + `, totalVsize=${Math.round(totalVsize)}`);
  }
  const tier = liveTierRate(m);
  if (tier !== null) {
    if (tier > rate) rate = tier;
    reasons.push(`live tier ${tier} sat/vB`);
  }
  if (reasons.length === 0)
    reasons.push(totalVsize === 0 || txCount === 0
      ? 'mempool empty — base rate' : 'no congestion signal — base rate');
  const capped = rate > MAX_FEE_RATE_SAT_VB;
  const satPerVb = Math.min(MAX_FEE_RATE_SAT_VB,
    Math.max(base, Math.ceil(rate * 10) / 10));
  return { satPerVb, feeRateSatVb: satPerVb, baseRate: base, capped,
    reason: reasons.join('; ') + (capped ? `; capped at ${MAX_FEE_RATE_SAT_VB} sat/vB` : '') };
}
const packetInput = (u, flags = {}) => ({ txid: u.txid, vout: u.vout,
  amountSat: u.amountSat, ...flags });
function makePacket(chainId, inputs, outputs, feeSat, nonce, expiresAt) {
  return { version: 1, chainId, inputs, outputs, feeSat, nonce, expiresAt };
}
const meta = (o) => ({ chainId: o.chainId ?? 'kat-testnet', // testnet default
  nonce: o.nonce ?? 'kat-drawer-nonce-0001',
  expiresAt: o.expiresAt ?? Date.now() + 15 * 60 * 1000,
  feeRateSatVb: o.feeRateSatVb ?? 2 });

// Inscription transfer: Input 0 inscribed, Output 0 recipient postage,
// cardinal inputs cover fee (+ postage top-up), change back to sender.
export function buildInscriptionTransfer({ inscriptionUtxo, utxos, recipient, changeAddress, ...opts }) {
  if (classifyUtxo(inscriptionUtxo) !== 'protected' || inscriptionUtxo.inscribed !== true)
    return fail('NOT_INSCRIBED_UTXO');
  if (!recipient || !changeAddress) return fail('BAD_ADDRESS');
  const m = meta(opts);
  const postageOut = Math.max(POSTAGE_SAT, inscriptionUtxo.amountSat);
  const topUp = postageOut - inscriptionUtxo.amountSat;
  const sel = selectCardinal(utxos, topUp, { feeRateSatVb: m.feeRateSatVb, extraInputs: 1, outputs: 2 });
  if (!sel.ok) return sel;
  const feeSat = sel.feeSat + sel.dustToFeeSat;
  const outputs = [{ address: recipient, amountSat: postageOut }];
  if (sel.changeSat > 0) outputs.push({ address: changeAddress, amountSat: sel.changeSat });
  const inputs = [packetInput(inscriptionUtxo, { inscribed: true }),
    ...sel.inputs.map((u) => packetInput(u))];
  const inSum = inputs.reduce((s, i) => s + i.amountSat, 0);
  const outSum = outputs.reduce((s, o) => s + o.amountSat, 0);
  if (inSum !== outSum + feeSat) return fail('VALUE_MISMATCH');
  return { ok: true, kind: 'inscription-transfer', proof: sel.proof,
    excludedProtected: sel.excludedProtected,
    excludedDescendant: sel.excludedDescendant, depth: sel.depth,
    packet: makePacket(m.chainId, inputs, outputs, feeSat, m.nonce, m.expiresAt) };
}

// KAT Runes two-step transfer model (simulation-labelled: no indexer/gateway).
export function runesTransferPlan({ ticker, amount, available, transferable = 0 }) {
  if (!ticker || !Number.isSafeInteger(amount) || amount <= 0) return fail('BAD_RUNES_TRANSFER');
  if (amount > available + transferable) return fail('INSUFFICIENT_RUNES');
  const needInscribe = Math.max(0, amount - transferable);
  return { ok: true, simulation: true,
    label: 'SIMULATION — no indexer/gateway; nothing inscribed or broadcast',
    steps: [
      ...(needInscribe > 0 ? [{ step: 1, action: 'inscribe-transfer-intent',
        payload: { p: 'kat-runes', op: 'transfer', tick: ticker, amt: String(needInscribe) },
        postageSat: POSTAGE_SAT, to: 'self' }] : []),
      { step: needInscribe > 0 ? 2 : 1, action: 'send-transferable-utxo',
        amount, postageSat: POSTAGE_SAT }],
    availableAfter: available - needInscribe, transferableAfter: transferable + needInscribe - amount };
}

// Atomic swap listing: seller Input 0 inscribed, Output 0 price to seller,
// signed 0x83 (simulated bytes, audit-gated). Buyer appends cardinal inputs.
export function buildSwapListing({ inscriptionUtxo, priceSat, sellerAddress, inscriptionId }) {
  if (classifyUtxo(inscriptionUtxo) !== 'protected' || inscriptionUtxo.inscribed !== true)
    return fail('NOT_INSCRIBED_UTXO');
  if (!Number.isSafeInteger(priceSat) || priceSat <= POSTAGE_SAT || !sellerAddress)
    return fail('BAD_LISTING');
  return { ok: true, kind: 'swap-listing', sighash: SIGHASH_SINGLE_ANYONECANPAY,
    signature: 'SIMULATED — audit-gated, not a real signature',
    listing: { inscriptionId: inscriptionId ?? null,
      input0: packetInput(inscriptionUtxo, { inscribed: true }),
      output0: { address: sellerAddress, amountSat: priceSat }, priceSat } };
}
export function buildSwapBuy({ listing, utxos, buyerAddress, treasuryAddress, ...opts }) {
  if (!listing?.input0 || !listing?.output0 || listing.priceSat !== listing.output0.amountSat)
    return fail('BAD_LISTING');
  if (!buyerAddress) return fail('BAD_ADDRESS');
  const m = meta(opts);
  const marketFeeSat = Math.ceil(listing.priceSat * MARKET_FEE_BPS / 10000);
  const need = listing.priceSat + marketFeeSat + POSTAGE_SAT - listing.input0.amountSat;
  const sel = selectCardinal(utxos, Math.max(0, need),
    { feeRateSatVb: m.feeRateSatVb, extraInputs: 1, outputs: treasuryAddress ? 4 : 3 });
  if (!sel.ok) return sel;
  const feeSat = sel.feeSat + sel.dustToFeeSat;
  const outputs = [listing.output0,
    { address: buyerAddress, amountSat: POSTAGE_SAT }];
  if (treasuryAddress && marketFeeSat > 0)
    outputs.push({ address: treasuryAddress, amountSat: marketFeeSat });
  if (sel.changeSat > 0) outputs.push({ address: buyerAddress, amountSat: sel.changeSat });
  const inputs = [listing.input0, ...sel.inputs.map((u) => packetInput(u))];
  const inSum = inputs.reduce((s, i) => s + i.amountSat, 0);
  const outSum = outputs.reduce((s, o) => s + o.amountSat, 0);
  if (inSum !== outSum + feeSat + (treasuryAddress ? 0 : marketFeeSat))
    return fail('VALUE_MISMATCH');
  return { ok: true, kind: 'swap-buy', proof: sel.proof, marketFeeSat,
    excludedProtected: sel.excludedProtected,
    excludedDescendant: sel.excludedDescendant, depth: sel.depth,
    packet: makePacket(m.chainId, inputs, outputs, feeSat + (treasuryAddress ? 0 : marketFeeSat), m.nonce, m.expiresAt) };
}
