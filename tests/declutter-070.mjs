// KAT-2026-070 extension declutter regression (static, no vault/network).
import { readFileSync } from 'node:fs';
const js = readFileSync(new URL('../extension/popup.js', import.meta.url), 'utf8');
const css = readFileSync(new URL('../extension/popup.css', import.meta.url), 'utf8');
const html = readFileSync(new URL('../extension/popup.html', import.meta.url), 'utf8');
const man = JSON.parse(readFileSync(new URL('../extension/manifest.json', import.meta.url), 'utf8'));
let pass = 0, fail = 0;
const t = (name, ok) => { ok ? pass++ : fail++; console.log((ok ? 'PASS ' : 'FAIL ') + name); };
// No unbounded list renders remain in the asset panel / BTC history.
t('inscriptions paged (no slice 48)', js.includes('slice(0,listShown.inscriptions)') && !js.includes('slice(0,48)'));
t('activity paged', js.includes('pf.activity.slice(0,listShown.activity)'));
t('rune balances paged both tabs', js.includes('slice(0,listShown.runes)') && js.includes('slice(0,listShown.assetsRunes)'));
t('etched runes paged', js.includes('pf.etchedRunes.slice(0,listShown.etched)'));
t('btc history capped 10', js.includes('s.history.slice(0,10)') && !js.includes('s.history.slice(0,25)'));
t('show-more buttons wired', (js.match(/moreButton\(/g) || []).length >= 6);
t('page state in render signature', js.includes('JSON.stringify(listShown)'));
t('counts stay full totals', js.includes("head('Inscriptions · '+(pf.inscriptionCount??pf.inscriptions.length))"));
// Bounded scroll regions + sticky tabs.
t('asset panel bounded scroll', /#asset-panel\{max-height:46vh;overflow-y:auto/.test(css));
t('btc history bounded scroll', /#btc-history\{max-height:38vh;overflow-y:auto/.test(css));
t('asset tabs sticky', /\.asset-tabs\{position:sticky/.test(css));
// Settings collapsible, ids unique (vault wiring untouched).
t('settings sections collapsible', (html.match(/settings-sec/g) || []).length === 6);
for (const id of ['disconnect-all', 'lock', 'view-phrase', 'settings-apply', 'asset-panel'])
  t('unique id ' + id, html.split('id="' + id + '"').length === 2);
// Version bumped, permissions unchanged.
t('version 0.5.2', man.version === '0.5.2');
t('permissions unchanged', JSON.stringify(man.permissions) === JSON.stringify(['storage', 'alarms', 'idle', 'sidePanel']));
console.log(`declutter-070: ${pass} pass, ${fail} fail`);
process.exit(fail ? 1 : 0);
