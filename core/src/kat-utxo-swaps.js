// KAT UTXO partitioning + inscription/Rune transfer + atomic-swap mechanics.
// DoggyMarket-style mechanics translated to KAT: cardinal vs protected UTXOs,
// inscription transfer, Runes two-step transfer model, SIGHASH_SINGLE|
// ANYONECANPAY (0x83) listing/buying. Pure model code: builds PSBT packets for
// the existing kat_signPsbt barrier. No broadcast, no mainnet, signature bytes
// simulated/audit-gated. Amounts are KAT sats (1 KAT = 100,000,000 sat).
export const POSTAGE_SAT = 10000; // inscription postage / dust guard
export const MARKET_FEE_BPS = 150; // 1.5% buyer-side, approved 2026-12-01
export const SIGHASH_SINGLE_ANYONECANPAY = 0x83;
const HEX64 = /^[0-9a-f]{64}$/;
const fail = (error) => ({ ok: false, error });
const isUtxo = (u) => u && typeof u === 'object' && HEX64.test(u.txid ?? '')
  && Number.isInteger(u.vout) && u.vout >= 0
  && Number.isSafeInteger(u.amountSat) && u.amountSat > 0;

// Protected = inscribed/locked/rare-sat/push-envelope/rune/domain-bearing,
// spendable===false, immature coinbase, unclassified, or at/below
// postage (unindexed-inscription guard). KAT-2026-015: rare-sat-only
// and unclassified UTXOs are never cardinal.
const nonEmpty = (v) => (Array.isArray(v) && v.length > 0)
  || (v && typeof v === 'object' && Object.keys(v).length > 0)
  || (typeof v === 'string' && v.length > 0) || v === true;
export function classifyUtxo(u) {
  if (!isUtxo(u)) return 'invalid';
  const inscribed = u.inscribed === true
    || (Array.isArray(u.inscriptions) && u.inscriptions.length > 0);
  if (inscribed || u.locked === true || u.protected === true
      || u.spendable === false || u.protectionUnknown === true
      || u.hasClassified === false || u.classified === false
      || u.unclassified === true
      || nonEmpty(u.rareSat) || nonEmpty(u.rareSats) || nonEmpty(u.rare_sat)
      || nonEmpty(u.runes) || nonEmpty(u.runeBalances)
      || nonEmpty(u.domain) || nonEmpty(u.domains) || nonEmpty(u.katDomain)
      || u.pushEnvelope === true || u.push_envelope === true
      || u.hasPushEnvelope === true || u.rareSatOnly === true
      || u.isRareSat === true
      || nonEmpty(u.pushEnvelopes) || nonEmpty(u.envelopes)
      || (u.coinbase === true
        && !(Number.isInteger(u.confirmations) && u.confirmations >= 100))
      || u.amountSat <= POSTAGE_SAT) return 'protected';
  return 'cardinal';
}
// Classification evidence: a gateway UTXO is spendable only when the
// indexer explicitly classified it (hasClassified) or explicitly
// reports protected/spendable booleans. Flag-stripped/unclassified
// responses fail closed in plain-send selection (transfer.js).
export function hasClassificationEvidence(u) {
  return !!u && (u.hasClassified === true
    || (typeof u.protected === 'boolean' && typeof u.spendable === 'boolean'));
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

// Largest-first coin selection over CARDINAL UTXOs only. Protected UTXOs are
// never selected, even when they are the largest — that is the whole point.
export function selectCardinal(utxos, targetSat, { feeRateSatVb = 2, extraInputs = 0, outputs = 2 } = {}) {
  const { cardinal } = partitionUtxos(utxos);
  const sorted = [...cardinal].sort((a, b) => b.amountSat - a.amountSat);
  const picked = []; let sum = 0;
  for (const u of sorted) {
    picked.push(u); sum += u.amountSat;
    const fee = feeFor(extraInputs + picked.length, outputs, feeRateSatVb);
    if (sum >= targetSat + fee) {
      const changeSat = sum - targetSat - fee;
      return { ok: true, inputs: picked, inputSat: sum, feeSat: fee,
        changeSat: changeSat > POSTAGE_SAT ? changeSat : 0,
        dustToFeeSat: changeSat > POSTAGE_SAT ? 0 : changeSat,
        proof: 'Cardinal UTXOs Protected — 0 Inscriptions at Risk' };
    }
  }
  return fail('INSUFFICIENT_CARDINAL');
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
    packet: makePacket(m.chainId, inputs, outputs, feeSat + (treasuryAddress ? 0 : marketFeeSat), m.nonce, m.expiresAt) };
}

// Descendant-chain guard used by extension/src/transfer.js (these
// exports were missing on main — transfer.js failed to load).
// Depth = unconfirmed ancestor chain length when the indexer reports
// it; confirmed UTXOs are depth 0. Unconfirmed with unknown depth is
// treated as at-the-limit (fail-closed: never selected for plain send).
export const DESCENDANT_TARGET_MAX = 20;
export function utxoChainDepth(u) {
  if (!u || typeof u !== 'object') return DESCENDANT_TARGET_MAX;
  for (const k of ['chainDepth', 'depth', 'ancestorCount', 'ancestors']) {
    if (Number.isInteger(u[k]) && u[k] >= 0) return u[k];
  }
  if (Number.isInteger(u.confirmations) && u.confirmations > 0) return 0;
  if (u.confirmed === true) return 0;
  return DESCENDANT_TARGET_MAX;
}
