// KATRUNES / asset-selector model (2026-12-29). Display + inventory
// only: internal/API names (runes, runeBalances, runeId, /runes,
// runestone encoding) are unchanged for compatibility. Katoshi is a
// display unit: 1 KAT = 100,000,000 Katoshi. Bitcoin views keep sat.
//
// Fail-closed rule: a category is only sendable through a verified
// PSBT builder for that exact asset type. KAT and KatRunes have
// builders; Katordinals / KATLAS plots / characters / domains are
// protected-UTXO assets with no verified single-asset transfer
// builder in this wallet yet, so selecting them blocks with a clear
// reason — never a fake transfer, never spent as plain KAT.

export const DOMAIN_TLDS = ['.kat', '.kom', '.rom', '.8ie'];

export const ASSET_CATEGORIES = [
  { id: 'kat', label: 'KAT', sendable: true, protectedAsset: false },
  { id: 'katrunes', label: 'KATRUNES', sendable: true, protectedAsset: true },
  { id: 'katordinals', label: 'Katordinals', sendable: false, protectedAsset: true },
  { id: 'katlas', label: 'KATLAS plots', sendable: false, protectedAsset: true },
  { id: 'characters', label: 'Characters', sendable: false, protectedAsset: true },
  { id: 'domains', label: 'Domains (.kat/.kom/.rom/.8ie)', sendable: false, protectedAsset: true },
];

export const PROTECTED_WARNING =
  'Protected UTXO asset (incl. Rare KATs — milestone-moment Katoshi; ' +
  'API alias rare-sat/rareSats kept) — never spend as plain KAT. Moving it requires ' +
  'selecting its exact UTXO and a verified PSBT for that asset type.';

export function formatKatoshi(sat) {
  if (!Number.isInteger(sat) || sat < 0) return 'UNKNOWN Katoshi';
  return sat.toLocaleString('en-US') + ' Katoshi';
}
export function formatKatWithKatoshi(sat) {
  if (!Number.isInteger(sat) || sat < 0) return 'UNKNOWN';
  const kat = (sat / 1e8).toFixed(8).replace(/\.?0+$/, '') || '0';
  return kat + ' KAT (' + formatKatoshi(sat) + ')';
}

const str = (v) => (typeof v === 'string' && v.trim() ? v.trim() : null);
export function domainTld(name) {
  const n = str(name)?.toLowerCase();
  if (!n) return null;
  return DOMAIN_TLDS.find((t) => n.endsWith(t) && n.length > t.length) || null;
}

// Classify one gateway item by EXPLICIT metadata only. Content type
// or a bare inscription id never proves plot/character/domain —
// unclassified inscriptions stay Katordinals, subsets stay UNKNOWN.
export function classifyAsset(item) {
  if (!item || typeof item !== 'object') return null;
  const kind = String(item.kind || item.category || item.assetType || '')
    .toLowerCase().replace(/[\s_-]+/g, '');
  if (['katlas', 'katlasplot', 'plot'].includes(kind)
      || Number.isInteger(item.plotId) || Number.isInteger(item.katlasPlotId))
    return 'katlas';
  if (['character', 'characters'].includes(kind) || item.character === true
      || str(item.characterName)) return 'characters';
  const domainName = str(item.domain) || str(item.domainName)
    || (domainTld(item.name) ? str(item.name) : null);
  if (['domain', 'domains', 'katdomain'].includes(kind) || domainTld(domainName))
    return 'domains';
  if (['katrune', 'katrunes', 'rune', 'runes'].includes(kind)) return 'katrunes';
  if (['katordinal', 'katordinals', 'inscription', 'inscriptions', 'ordinal']
      .includes(kind) || str(item.id)) return 'katordinals';
  return null;
}

const arrOrNull = (v) => (Array.isArray(v) ? v : null);
const itemLabel = (i) => str(i?.domain) || str(i?.domainName) || str(i?.name)
  || str(i?.characterName)
  || (Number.isInteger(i?.plotId) ? 'KATLAS plot ' + i.plotId : null)
  || (Number.isInteger(i?.katlasPlotId) ? 'KATLAS plot ' + i.katlasPlotId : null)
  || (Number.isInteger(i?.number) ? '#' + i.number : null)
  || str(i?.id) || 'UNKNOWN item';

// Inventory cards from a gateway portfolio/address payload. A field
// the gateway does not report yields count=null (UNKNOWN — NOT
// INDEXED), never an invented zero.
export function buildAssetInventory(pf) {
  const p = pf && typeof pf === 'object' ? pf : {};
  const inscriptions = arrOrNull(p.inscriptions);
  const runeBalances = arrOrNull(p.runeBalances);
  const classified = { katlas: [], characters: [], domains: [] };
  let anyClassified = false;
  for (const i of inscriptions || []) {
    const c = classifyAsset(i);
    if (c && classified[c]) { classified[c].push(i); anyClassified = true; }
  }
  // Dedicated gateway arrays, when present, are authoritative.
  const dedicated = {
    katlas: arrOrNull(p.katlasPlots) ?? arrOrNull(p.katlas),
    characters: arrOrNull(p.characters),
    domains: arrOrNull(p.domains),
  };
  const subset = (id) => {
    if (dedicated[id]) return dedicated[id];
    if (anyClassified || (inscriptions && inscriptions.length === 0))
      return classified[id];
    return null; // inscriptions exist but carry no classification
  };
  const spendableSat = Number.isInteger(p.spendableSat) ? p.spendableSat : null;
  const balanceSat = Number.isInteger(p.balanceSat) ? p.balanceSat : null;
  const protectedCount = Number.isInteger(p.protectedUtxoCount)
    ? p.protectedUtxoCount : null;
  const cards = [];
  const card = (id, count, detail, items) => {
    const cat = ASSET_CATEGORIES.find((c) => c.id === id);
    cards.push({ id, label: cat.label, count, detail,
      items: (items || []).map((i) => ({ label: itemLabel(i),
        id: str(i?.id), outpoint: i?.location
          ? i.location.txid + ':' + i.location.vout
          : (str(i?.txid) && Number.isInteger(i?.vout)
            ? i.txid + ':' + i.vout : null) })),
      protectedAsset: cat.protectedAsset, sendable: cat.sendable,
      warning: cat.protectedAsset ? PROTECTED_WARNING : null });
  };
  card('kat', null,
    'Spendable ' + formatKatWithKatoshi(spendableSat)
    + (balanceSat !== null ? ' · balance ' + formatKatWithKatoshi(balanceSat) : '')
    + (protectedCount !== null
      ? ' · ' + protectedCount + ' protected UTXO(s) excluded from plain sends' : '')
    + ' · testnet, no value. 1 KAT = 100,000,000 Katoshi.', []);
  card('katrunes', runeBalances ? runeBalances.length : null,
    runeBalances
      ? (runeBalances.length
        ? runeBalances.slice(0, 3).map((r) =>
            (r.spacedName || r.name || r.id || 'UNKNOWN KatRune') + ' · '
            + (r.displayAmount ?? r.amount ?? 'UNKNOWN')).join(' · ')
        : 'No KatRune balances at this address.')
      : 'UNKNOWN — gateway does not report KatRune balances here.',
    runeBalances || []);
  const inscCount = Number.isInteger(p.inscriptionCount)
    ? p.inscriptionCount : (inscriptions ? inscriptions.length : null);
  card('katordinals', inscCount,
    inscCount === null ? 'UNKNOWN — gateway does not report inscriptions here.'
      : inscCount + ' Katordinal inscription(s). ' + PROTECTED_WARNING,
    inscriptions || []);
  for (const id of ['katlas', 'characters', 'domains']) {
    const items = subset(id);
    let detail;
    if (items === null)
      detail = 'UNKNOWN — NOT INDEXED by this gateway view; not claimed as none. '
        + PROTECTED_WARNING;
    else if (id === 'domains') {
      const byTld = DOMAIN_TLDS.map((t) =>
        t + ' ' + items.filter((i) =>
          domainTld(i?.domain || i?.domainName || i?.name) === t).length).join(' · ');
      detail = items.length + ' domain(s): ' + byTld + '. ' + PROTECTED_WARNING;
    } else {
      detail = items.length + ' ' + (id === 'katlas' ? 'KATLAS plot(s)' : 'character(s)')
        + (items.length ? ': ' + items.slice(0, 3).map(itemLabel).join(' · ') : '')
        + '. ' + PROTECTED_WARNING;
    }
    card(id, items ? items.length : null, detail, items || []);
  }
  return cards;
}

export function sendSelectorOptions() {
  return ASSET_CATEGORIES.map((c) => ({ value: c.id, label: c.label,
    sendable: c.sendable,
    note: c.sendable ? null
      : 'Protected — transfer blocked until a verified PSBT builder exists' }));
}

// Gate every send selection. Returns {ok:true} only for categories
// with a verified builder; everything else fails closed.
export function assertSendAllowed(categoryId) {
  const cat = ASSET_CATEGORIES.find((c) => c.id === categoryId)
    // legacy selector values stay accepted at the boundary
    || (categoryId === 'rune' ? ASSET_CATEGORIES[1] : null);
  if (!cat) return { ok: false, code: 'ASSET_UNKNOWN_CATEGORY',
    reason: 'Unknown asset category — nothing sent.' };
  if (!cat.sendable) return { ok: false, code: 'ASSET_TRANSFER_NOT_VERIFIED',
    reason: cat.label + ' transfer is blocked fail-closed: no verified '
      + 'single-asset PSBT builder for this protected UTXO type in this '
      + 'wallet yet. Nothing was signed or sent, and the asset was not '
      + 'spent as plain KAT.' };
  return { ok: true, category: cat.id };
}
