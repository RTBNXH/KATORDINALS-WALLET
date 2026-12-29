// Plain KAT Send: coin selection + transfer packet v3 builder.
// TESTNET ONLY. Plain-send selection reuses the core guards in
// core/src/kat-utxo-swaps.js (classifyUtxo / utxoChainDepth):
// protected UTXOs (inscribed / rune-bearing / .kat-domain-bearing /
// locked / spendable===false / immature coinbase / at-or-below
// postage) and inputs whose spend would push an unconfirmed chain
// past DESCENDANT_TARGET_MAX are NEVER selected. Preference:
// confirmed / lowest chain depth first, then largest (largest-first
// retry only if that order cannot fund, mirroring core
// selectCardinal). Fee is exact key-path vsize x rate; dust change
// folds into the fee only by re-pricing the rate-checked packet
// (change < 330 Katoshi is dropped and the packet is rebuilt without
// a change output at the same rate — fee stays exact).
// Import layout: ../../core resolves in the repo (extension/src)
// and in desktop/Android www (extension/src + core/src siblings);
// tools/package-extension.mjs rewrites it to ../core in the zip.
import { forgeKeyPathVsize, exactFeeSat, isTestnetTaprootAddress }
  from './psbt-packet.js';
import { classifyUtxo, hasClassificationEvidence, utxoChainDepth, DESCENDANT_TARGET_MAX }
  from '../../core/src/kat-utxo-swaps.js';

export const TRANSFER_DUST_SAT = 330;

const outpointOf = (u) => u.txid + ':' + u.vout;
const byPreference = (a, b) => utxoChainDepth(a) - utxoChainDepth(b)
  || (Number(b.confirmations) > 0) - (Number(a.confirmations) > 0)
  || b.valueSat - a.valueSat
  || outpointOf(a).localeCompare(outpointOf(b));
const byLargest = (a, b) => b.valueSat - a.valueSat
  || utxoChainDepth(a) - utxoChainDepth(b)
  || outpointOf(a).localeCompare(outpointOf(b));

// Dry-run plain-send selection with exclusion proof (same shape as
// core selectCardinal): eligible inputs in preference order, plus
// excludedProtected / excludedDescendant {count, Katoshi, outpoints}.
// opts.excludeOutpoints: extra outpoints known protected from
// portfolio data (runeOutpoints / inscription locations) even when
// the UTXO object itself carries no rune/inscription fields.
export function spendableUtxoSelection(utxos, { excludeOutpoints } = {}) {
  const excluded = excludeOutpoints instanceof Set
    ? excludeOutpoints : new Set(excludeOutpoints ?? []);
  const eligible = [], tooDeep = [], protectedUtxos = [];
  let excludedInvalidCount = 0;
  for (const u of Array.isArray(utxos) ? utxos : []) {
    // Core classify reads amountSat; gateway UTXOs carry valueSat.
    const cls = u && typeof u === 'object'
      ? classifyUtxo({ ...u, amountSat: u.valueSat }) : 'invalid';
    if (cls === 'invalid') { excludedInvalidCount++; continue; }
    if (cls === 'protected' || !hasClassificationEvidence(u)
        || excluded.has(outpointOf(u))) {
      protectedUtxos.push(u); continue;
    }
    (utxoChainDepth(u) + 1 > DESCENDANT_TARGET_MAX
      ? tooDeep : eligible).push(u);
  }
  eligible.sort(byPreference); tooDeep.sort(byPreference);
  const proof = (list) => ({ count: list.length,
    sat: list.reduce((s, u) => s + u.valueSat, 0),
    outpoints: list.map(outpointOf) });
  return { eligible, tooDeep,
    excludedProtected: proof(protectedUtxos),
    excludedDescendant: proof(tooDeep), excludedInvalidCount };
}

export function spendableUtxos(utxos, opts) {
  return spendableUtxoSelection(utxos, opts).eligible;
}

export function buildTransferPacket({
  account, destination, amountSat, feeRateSatPerVb = 1, utxos,
  runeOutpoints, inscriptions,
  now = Date.now(), nonce,
} = {}) {
  const fail = (code, detail) => {
    const e = new Error(code); e.code = code; e.detail = detail; return e;
  };
  if (!isTestnetTaprootAddress(account ?? '')) {
    throw fail('PSBT_BAD_INPUT_ADDRESS', 'sender is not a tkat1p testnet account');
  }
  if (typeof destination === 'string' && destination.startsWith('kat1')) {
    throw fail('PSBT_MAINNET_ADDRESS_REJECTED',
      'kat1 mainnet address — KAT testnet (tkat1p) only, nothing sent');
  }
  if (!isTestnetTaprootAddress(destination ?? '')) {
    throw fail('PSBT_BAD_DESTINATION',
      'destination must be a checksum-valid tkat1p testnet address');
  }
  if (!Number.isSafeInteger(amountSat) || amountSat < TRANSFER_DUST_SAT) {
    throw fail('PSBT_BAD_TRANSFER_AMOUNT',
      'amount must be at least 330 Katoshi (0.00000330 KAT)');
  }
  if (typeof feeRateSatPerVb !== 'number' || !Number.isFinite(feeRateSatPerVb)
      || feeRateSatPerVb <= 0 || feeRateSatPerVb > 1000) {
    throw fail('PSBT_BAD_FEE_RATE', 'fee rate must be 0.1–1000 Katoshi/vB');
  }
  // Portfolio-known protected outpoints (rune-bearing / inscribed)
  // are excluded even if the UTXO objects carry no such fields.
  const excludeOutpoints = new Set([
    ...(Array.isArray(runeOutpoints) ? runeOutpoints : [])
      .filter((o) => o && /^[0-9a-f]{64}$/.test(o.txid ?? '')
        && Number.isInteger(o.vout))
      .map((o) => o.txid + ':' + o.vout),
    ...(Array.isArray(inscriptions) ? inscriptions : [])
      .filter((i) => i?.location
        && /^[0-9a-f]{64}$/.test(i.location.txid ?? '')
        && Number.isInteger(i.location.vout))
      .map((i) => i.location.txid + ':' + i.location.vout),
  ]);
  const sel = spendableUtxoSelection(utxos, { excludeOutpoints });
  const attempt = (pool) => {
    const inputs = [];
    let inSum = 0;
    for (const u of pool) {
      inputs.push(u); inSum += u.valueSat;
      // Price with change first; if change would be dust, price
      // without it and let the exact-fee check decide.
      const feeC = exactFeeSat(forgeKeyPathVsize(
        { inputCount: inputs.length,
          outputs: [{ role: 'payment' }, { role: 'change' }],
          sighashType: 0 }), feeRateSatPerVb);
      const change = inSum - amountSat - feeC;
      if (change >= TRANSFER_DUST_SAT) {
        return { inputs, changeSat: change, feeSat: feeC };
      }
      const feeN = exactFeeSat(forgeKeyPathVsize(
        { inputCount: inputs.length, outputs: [{ role: 'payment' }],
          sighashType: 0 }), feeRateSatPerVb);
      if (inSum === amountSat + feeN) {
        return { inputs, changeSat: 0, feeSat: feeN };
      }
      // Overpaying into fee beyond the exact rate is refused by the
      // packet barrier, so keep adding inputs until change is
      // non-dust (or the pool runs out).
    }
    return null;
  };
  const built = attempt(sel.eligible)
    || attempt([...sel.eligible].sort(byLargest));
  if (built) {
    return packet({ account, destination, amountSat, feeRateSatPerVb,
      inputs: built.inputs, changeSat: built.changeSat,
      feeSat: built.feeSat, now, nonce });
  }
  // Failure carries the dry-run exclusion proof; the packet shape
  // itself is unchanged (validator rejects unknown fields).
  const counts = 'excluded ' + sel.excludedProtected.count
    + ' protected and ' + sel.excludedDescendant.count
    + ' too-deep UTXO(s)';
  const withProof = (e) => { e.excludedProtected = sel.excludedProtected;
    e.excludedDescendant = sel.excludedDescendant;
    e.excludedInvalidCount = sel.excludedInvalidCount; return e; };
  // Distinct failure: only too-deep inputs could fund this. Never
  // spend them (node descendant limit), never call it insufficiency.
  if (sel.tooDeep.length > 0) {
    const withDeep = [...sel.eligible, ...sel.tooDeep];
    if (attempt([...withDeep].sort(byPreference))
        || attempt([...withDeep].sort(byLargest))) {
      throw withProof(fail('DESCENDANT_LIMIT',
        'funding needs UTXOs already deep in an unconfirmed chain '
        + '(spending one would pass depth ' + DESCENDANT_TARGET_MAX
        + ') — wait for confirmation / confirm split first; '
        + counts + ' — nothing sent'));
    }
  }
  const inSum = sel.eligible.reduce((s, u) => s + u.valueSat, 0);
  const need = amountSat + exactFeeSat(forgeKeyPathVsize(
    { inputCount: Math.max(1, sel.eligible.length),
      outputs: [{ role: 'payment' }, { role: 'change' }], sighashType: 0 }),
    feeRateSatPerVb);
  throw withProof(fail('INSUFFICIENT_TESTNET_FUNDS',
    'spendable ' + inSum + ' Katoshi, need about ' + need
    + ' Katoshi (amount + network fee); ' + counts
    + '; protected/inscription/rune/domain UTXOs, immature coinbase '
    + 'and too-deep chain inputs are never spent — nothing sent'));
}

function packet({ account, destination, amountSat, feeRateSatPerVb,
  inputs, changeSat, feeSat, now, nonce }) {
  if (feeSat > 1000000) {
    const e = new Error('FEE_TOO_HIGH'); e.code = 'FEE_TOO_HIGH';
    e.detail = 'fee ' + feeSat + ' Katoshi exceeds the wallet cap — nothing sent';
    throw e;
  }
  const outputs = [{ role: 'payment', address: destination, amountSat }];
  if (changeSat >= TRANSFER_DUST_SAT) {
    outputs.push({ role: 'change', address: account, amountSat: changeSat });
  }
  return {
    version: 3, chainId: 'kat-testnet', sighashType: 0,
    transfer: { destination, amountSat, feeRateSatPerVb },
    inputs: inputs.map((u) => ({ txid: u.txid, vout: u.vout,
      amountSat: u.valueSat, address: account })),
    outputs, feeSat,
    nonce: nonce || [...crypto.getRandomValues(new Uint8Array(16))]
      .map((b) => b.toString(16).padStart(2, '0')).join(''),
    expiresAt: now + 300000,
  };
}

// Parse a user-entered KAT amount ("1.5") to exact Katoshi.
// Rejects exponent/negative/>8 decimals — no float rounding.
export function parseKatAmount(text) {
  const m = /^(\d+)(?:\.(\d{1,8}))?$/.exec(String(text ?? '').trim());
  if (!m) return null;
  const sat = BigInt(m[1]) * 100000000n
    + BigInt((m[2] ?? '').padEnd(8, '0') || '0');
  if (sat <= 0n || sat > BigInt(Number.MAX_SAFE_INTEGER)) return null;
  return Number(sat);
}

// --- Rune transfer (Send runes), packet v5, TESTNET ONLY ---
// Rune-bearing UTXOs come from the gateway indexer's runeOutpoints
// (which UTXO carries which rune); cardinal fee inputs are plain
// spendable UTXOs. Remainder of the sent rune and any OTHER runes
// riding the selected inputs return to the sender via the
// rune-change output + runestone pointer. A selected UTXO that
// also carries an inscription is refused: spending it would move
// the inscription to the destination output.
import { encodeRunestone, hexOfBytes, parseRuneId } from './forge-runes.js';

export const RUNE_POSTAGE_SAT = 330;

// Parse a user-entered rune display amount ("10.00") to exact raw
// units for the rune's divisibility. No floats, no exponent.
export function parseRuneDisplayAmount(text, divisibility) {
  if (!Number.isInteger(divisibility) || divisibility < 0
      || divisibility > 38) return null;
  const m = /^(\d+)(?:\.(\d+))?$/.exec(String(text ?? '').trim());
  if (!m) return null;
  const frac = m[2] ?? '';
  if (frac.length > divisibility) return null;
  const raw = BigInt(m[1]) * 10n ** BigInt(divisibility)
    + BigInt(frac.padEnd(divisibility, '0') || '0');
  if (raw <= 0n || raw > (1n << 128n) - 1n) return null;
  return raw.toString();
}
export function formatRuneDisplayAmount(raw, divisibility) {
  let v;
  try { v = BigInt(raw); } catch { return null; }
  if (v < 0n || !Number.isInteger(divisibility) || divisibility < 0) return null;
  if (divisibility === 0) return v.toString();
  const base = 10n ** BigInt(divisibility);
  const whole = v / base, frac = (v % base).toString()
    .padStart(divisibility, '0').replace(/0+$/, '');
  return frac ? whole + '.' + frac : whole.toString();
}

export function buildRuneTransferPacket({
  account, destination, runeId, amountRaw, name = null,
  feeRateSatPerVb = 1, utxos, runeOutpoints, runeOutpointsKnown = true,
  inscriptions = [], now = Date.now(), nonce,
} = {}) {
  const fail = (code, detail) => {
    const e = new Error(code); e.code = code; e.detail = detail; return e;
  };
  if (!isTestnetTaprootAddress(account ?? '')) {
    throw fail('PSBT_BAD_INPUT_ADDRESS', 'sender is not a tkat1p testnet account');
  }
  if (typeof destination === 'string' && destination.startsWith('kat1')) {
    throw fail('PSBT_MAINNET_ADDRESS_REJECTED',
      'kat1 mainnet address — KAT testnet (tkat1p) only, nothing sent');
  }
  if (!isTestnetTaprootAddress(destination ?? '')) {
    throw fail('PSBT_BAD_DESTINATION',
      'destination must be a checksum-valid tkat1p testnet address');
  }
  let parsedId;
  try { parsedId = parseRuneId(runeId); } catch {
    throw fail('RUNE_BAD_ID', 'bad rune id — nothing sent');
  }
  if (typeof amountRaw !== 'string' || !/^[1-9][0-9]*$/.test(amountRaw)) {
    throw fail('PSBT_BAD_RUNE_AMOUNT', 'enter a rune amount above zero');
  }
  const amount = BigInt(amountRaw);
  if (typeof feeRateSatPerVb !== 'number' || !Number.isFinite(feeRateSatPerVb)
      || feeRateSatPerVb <= 0 || feeRateSatPerVb > 1000) {
    throw fail('PSBT_BAD_FEE_RATE', 'fee rate must be 0.1–1000 Katoshi/vB');
  }
  if (!runeOutpointsKnown || !Array.isArray(runeOutpoints)) {
    throw fail('RUNE_OUTPOINTS_UNKNOWN',
      'gateway does not report which UTXOs carry this rune — '
      + 'refusing to guess, nothing sent');
  }
  const utxoByOutpoint = new Map((Array.isArray(utxos) ? utxos : [])
    .filter((u) => u && /^[0-9a-f]{64}$/.test(u.txid ?? '')
      && Number.isInteger(u.vout)
      && Number.isSafeInteger(u.valueSat) && u.valueSat > 0)
    .map((u) => [u.txid + ':' + u.vout, u]));
  const inscribedOutpoints = new Set((Array.isArray(inscriptions)
    ? inscriptions : [])
    .filter((i) => i?.location)
    .map((i) => i.location.txid + ':' + i.location.vout));
  // Candidates carrying this rune, largest first (fewest inputs).
  const candidates = [];
  for (const o of runeOutpoints) {
    const mine = (o.balances ?? []).find((b) => b.id === runeId);
    if (!mine) continue;
    const u = utxoByOutpoint.get(o.txid + ':' + o.vout);
    if (!u) continue; // indexer/UTXO view disagree: never invent value
    candidates.push({ utxo: u, amount: BigInt(mine.amount),
      otherRunes: (o.balances ?? []).some((b) => b.id !== runeId
        && BigInt(b.amount) > 0n) });
  }
  candidates.sort((a, b) => (b.amount > a.amount ? 1 : -1));
  const runeInputs = [];
  let runeTotal = 0n, otherRunes = false;
  for (const c of candidates) {
    if (runeTotal >= amount) break;
    const op = c.utxo.txid + ':' + c.utxo.vout;
    if (inscribedOutpoints.has(op)) {
      throw fail('RUNE_UTXO_INSCRIBED',
        'a UTXO carrying this rune also carries an inscription — '
        + 'sending would move the inscription too; refused, nothing sent');
    }
    runeInputs.push(c.utxo); runeTotal += c.amount;
    otherRunes = otherRunes || c.otherRunes;
  }
  if (runeTotal < amount) {
    throw fail('INSUFFICIENT_RUNE_BALANCE',
      'rune balance on spendable UTXOs is ' + runeTotal
      + ' raw units, need ' + amount + ' — nothing sent');
  }
  const remainder = runeTotal - amount;
  const needRuneChange = remainder > 0n || otherRunes;
  const runestoneHex = hexOfBytes(encodeRunestone({
    pointer: needRuneChange ? 2 : 1,
    edicts: [{ block: parsedId.block, tx: parsedId.tx,
      amount: amountRaw, output: 1 }],
  }));
  const baseOutputs = [
    { role: 'opreturn', amountSat: 0, dataHex: runestoneHex },
    { role: 'destination', address: destination, amountSat: RUNE_POSTAGE_SAT },
    ...(needRuneChange
      ? [{ role: 'rune-change', address: account, amountSat: RUNE_POSTAGE_SAT }]
      : []),
  ];
  const runeInSat = runeInputs.reduce((n, u) => n + u.valueSat, 0);
  // Cardinal fee inputs are plain KAT: same core guards as plain
  // send, and EVERY rune-bearing / inscribed outpoint is excluded
  // (not just the selected rune inputs) so runes riding an unmarked
  // UTXO can never be spent as fee. Rune inputs themselves are the
  // intentional protected spend and stay exempt.
  const sel = spendableUtxoSelection(utxos, { excludeOutpoints: new Set([
    ...runeOutpoints.map((o) => o.txid + ':' + o.vout),
    ...inscribedOutpoints,
  ]) });
  const cardinalPool = sel.eligible
    .filter((u) => !runeInputs.includes(u));
  const tryBuild = (cardinalInputs) => {
    const inputs = [...runeInputs, ...cardinalInputs];
    const inSat = runeInSat
      + cardinalInputs.reduce((n, u) => n + u.valueSat, 0);
    const withChange = [...baseOutputs, { role: 'change' }];
    const feeC = exactFeeSat(forgeKeyPathVsize(
      { inputCount: inputs.length, outputs: withChange, sighashType: 0 }),
      feeRateSatPerVb);
    const change = inSat
      - baseOutputs.reduce((n, o) => n + o.amountSat, 0) - feeC;
    if (change >= TRANSFER_DUST_SAT) {
      return { inputs, feeSat: feeC, changeSat: change };
    }
    const feeN = exactFeeSat(forgeKeyPathVsize(
      { inputCount: inputs.length, outputs: baseOutputs, sighashType: 0 }),
      feeRateSatPerVb);
    if (inSat === baseOutputs.reduce((n, o) => n + o.amountSat, 0) + feeN) {
      return { inputs, feeSat: feeN, changeSat: 0 };
    }
    return null;
  };
  const attemptCardinal = (pool) => {
    let b = tryBuild([]);
    const picked = [];
    for (const u of pool) {
      if (b) break;
      picked.push(u); b = tryBuild(picked);
    }
    return b;
  };
  const built = attemptCardinal(cardinalPool)
    || attemptCardinal([...cardinalPool].sort(byLargest));
  if (!built) {
    const counts = 'excluded ' + sel.excludedProtected.count
      + ' protected and ' + sel.excludedDescendant.count
      + ' too-deep UTXO(s)';
    const withProof = (e) => { e.excludedProtected = sel.excludedProtected;
      e.excludedDescendant = sel.excludedDescendant;
      e.excludedInvalidCount = sel.excludedInvalidCount; return e; };
    const deepPool = sel.tooDeep.filter((u) => !runeInputs.includes(u));
    if (deepPool.length > 0) {
      const withDeep = [...cardinalPool, ...deepPool];
      if (attemptCardinal([...withDeep].sort(byPreference))
          || attemptCardinal([...withDeep].sort(byLargest))) {
        throw withProof(fail('DESCENDANT_LIMIT',
          'postage + fee needs UTXOs already deep in an unconfirmed '
          + 'chain (spending one would pass depth '
          + DESCENDANT_TARGET_MAX + ') — wait for confirmation / '
          + 'confirm split first; ' + counts + ' — nothing sent'));
      }
    }
    throw withProof(fail('INSUFFICIENT_TESTNET_FUNDS',
      'not enough spendable KAT for postage + network fee; '
      + counts + ' — nothing sent'));
  }
  if (built.feeSat > 1000000) {
    throw fail('FEE_TOO_HIGH', 'fee exceeds the wallet cap — nothing sent');
  }
  const outputs = baseOutputs.map((o) => o.role === 'opreturn'
    ? { role: 'opreturn', amountSat: 0, dataHex: o.dataHex }
    : { role: o.role, address: o.address, amountSat: o.amountSat });
  if (built.changeSat >= TRANSFER_DUST_SAT) {
    outputs.push({ role: 'change', address: account,
      amountSat: built.changeSat });
  }
  return {
    version: 5, chainId: 'kat-testnet', sighashType: 0,
    runeTransfer: { runeId, amount: amountRaw,
      ...(name ? { name } : {}), destination, feeRateSatPerVb },
    inputs: built.inputs.map((u) => ({ txid: u.txid, vout: u.vout,
      amountSat: u.valueSat, address: account,
      ...(runeInputs.includes(u) ? { locked: true } : {}) })),
    outputs, feeSat: built.feeSat,
    nonce: nonce || [...crypto.getRandomValues(new Uint8Array(16))]
      .map((b) => b.toString(16).padStart(2, '0')).join(''),
    expiresAt: now + 300000,
    // Builder-only facts for the review screen (stripped before the
    // packet barrier: background deletes this key before validate).
    _review: { runeTotalRaw: runeTotal.toString(),
      remainderRaw: remainder.toString(), otherRunes,
      runeChangeSat: needRuneChange ? RUNE_POSTAGE_SAT : 0,
      changeSat: built.changeSat,
      excludedProtected: sel.excludedProtected,
      excludedDescendant: sel.excludedDescendant },
  };
}
