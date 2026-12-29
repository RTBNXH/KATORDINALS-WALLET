// KATRUNES rename + all-wallet asset selector (extension surface):
// inventory cards, domain TLDs, UNKNOWN subsets, protected warnings,
// fail-closed PSBT gate, Katoshi display, declutter caps retained,
// Bitcoin Runes label untouched. Offline, reads repo files only.
import assert from 'node:assert';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ASSET_CATEGORIES, DOMAIN_TLDS, assertSendAllowed,
  buildAssetInventory, classifyAsset, domainTld, formatKatWithKatoshi,
  sendSelectorOptions } from '../extension/src/assets.js';
import { parsePortfolio } from '../extension/src/gateway.js';

assert.deepEqual(DOMAIN_TLDS, ['.kat', '.kom', '.rom', '.8ie']);
assert.deepEqual(ASSET_CATEGORIES.map((c) => c.id),
  ['kat', 'katrunes', 'katordinals', 'katlas', 'characters', 'domains']);
assert.equal(formatKatWithKatoshi(1), '0.00000001 KAT (1 Katoshi)');
assert.equal(domainTld('x.8ie'), '.8ie');
assert.equal(classifyAsset({ kind: 'katlas-plot' }), 'katlas');
assert.equal(classifyAsset({ name: 'a.rom' }), 'domains');

const addr = 'tkat1ptest';
const pf = parsePortfolio({ ok: true, address: addr, balanceKat: 2,
  balanceSat: 200000000, spendableSat: 150000000, protectedUtxoCount: 1,
  inscriptionCount: 2,
  inscriptions: [{ id: 'a'.repeat(64) + 'i0', number: 1 },
    { id: 'b'.repeat(64) + 'i0', number: 2, kind: 'character',
      characterName: 'Kujo' }],
  runeBalances: [{ id: '1:1', spacedName: 'FORGE•KAT', displayAmount: '5' }],
  domains: [{ name: 'store.kat' }, { name: 'x.kom' }],
  katlasPlots: [{ plotId: 50005000 }] }, addr);
assert.ok(pf, 'portfolio parses');
const cards = Object.fromEntries(
  buildAssetInventory(pf).map((c) => [c.id, c]));
assert.match(cards.kat.detail, /150,000,000 Katoshi/);
assert.equal(cards.katrunes.count, 1);
assert.equal(cards.katordinals.count, 2);
assert.equal(cards.katlas.count, 1);
assert.equal(cards.characters.count, 1);
assert.equal(cards.domains.count, 2);
assert.match(cards.domains.detail, /\.kat 1 · \.kom 1 · \.rom 0 · \.8ie 0/);
assert.match(cards.katordinals.warning, /never spend as plain KAT/);

// No subset fields at all -> UNKNOWN, never invented zero.
const bare = Object.fromEntries(buildAssetInventory(
  { inscriptions: [{ id: 'x1i0' }], runeBalances: [] }).map((c) => [c.id, c]));
assert.equal(bare.katlas.count, null);
assert.match(bare.characters.detail, /UNKNOWN — NOT INDEXED/);

assert.deepEqual(sendSelectorOptions().map((o) => o.value),
  ['kat', 'katrunes', 'katordinals', 'katlas', 'characters', 'domains']);
assert.equal(assertSendAllowed('kat').ok, true);
assert.equal(assertSendAllowed('katrunes').ok, true);
for (const id of ['katordinals', 'katlas', 'characters', 'domains']) {
  const r = assertSendAllowed(id);
  assert.equal(r.ok, false);
  assert.equal(r.code, 'ASSET_TRANSFER_NOT_VERIFIED');
  assert.match(r.reason, /Nothing was signed or sent/);
}

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const html = readFileSync(join(root, 'extension/popup.html'), 'utf8');
const js = readFileSync(join(root, 'extension/popup.js'), 'utf8');
const css = readFileSync(join(root, 'extension/popup.css'), 'utf8');
for (const v of ['kat', 'katrunes', 'katordinals', 'katlas', 'characters', 'domains'])
  assert.match(html, new RegExp('value="' + v + '"'), 'selector has ' + v);
assert.match(html, />KATRUNES</);
assert.doesNotMatch(html, /<option value="rune">Runes<\/option>/);
assert.match(html, /Ordinals \/ Runes: UNKNOWN/,
  'Bitcoin Runes keep their name');
assert.match(html, /sat\/vB/, 'Bitcoin fee unit stays sat');
assert.match(js, /assertSendAllowed/, 'send path is gated fail-closed');
assert.match(js, /buildAssetInventory/, 'inventory cards rendered');
assert.doesNotMatch(js, /'Send runes/);
assert.match(js, /LIST_PAGE=\{inscriptions:12,runes:10/,
  'declutter page caps retained (no doom scroll)');
assert.match(css, /max-height:46vh/, 'bounded asset panel retained');
console.log('PASS asset-selector: KATRUNES/Katoshi, 6 cards + selector, ' +
  'TLDs, UNKNOWN subsets, protected/fail-closed, declutter retained');
