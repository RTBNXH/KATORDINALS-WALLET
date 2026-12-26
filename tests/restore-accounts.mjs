// Restore accounts (hotfix 0.5.1): importing an existing phrase
// must give back the account the user had. Pre-0.5.0 extension
// vaults are LEGACY coin 3001; 0.5.0 imports defaulted to coin 1
// and showed an empty wallet. Tests: both derivations offered,
// funded-account defaulting (mock gateway), legacy default when
// empty/unreachable, signing from the selected 3001 path, and
// create-new staying coin 1. Test phrase is the public BIP39
// abandon/about vector — not a real wallet, never funded.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  walletNetworkAddresses, createTaprootSigner,
  createKatTestnetTaprootSigner, verifySchnorr, bip86Path,
} from '../extension/src/kat-core.js';
import {
  summarizeKatPortfolio, chooseImportDefaultCoinType,
  buildRestorePreview, RESTORE_ACCOUNT_DEFS,
} from '../extension/src/restore-accounts.js';

const PHRASE = 'abandon abandon abandon abandon abandon abandon '
  + 'abandon abandon abandon abandon abandon about';
const LEGACY_ADDR = 'tkat1p7rljyt78cmevxwy7ewv4sv2ntfdefrhngmp924upxjmas2v5c6jsr0ff6s';
const PRIMARY_ADDR = 'tkat1p8wpt9v4frpf3tkn0srd97pksgsxc5hs52lafxwru9kgeephvs7rqjluzml';

const pf = (over = {}) => ({ ok: true, portfolio: {
  balanceSat: 0, balanceKat: 0, inscriptionCount: 0,
  runeBalances: [], ...over } });
const DOWN = { ok: false, portfolio: null, error: 'gateway-unreachable' };

// --- Both derivations are offered, exactly labelled ---
const addrs = await walletNetworkAddresses(PHRASE, { account: 0 });
assert.equal(addrs.katTestLegacy.address, LEGACY_ADDR);
assert.equal(addrs.katTestPrimary.address, PRIMARY_ADDR);
assert.deepEqual(RESTORE_ACCOUNT_DEFS.map((d) => d.coinType), [3001, 1]);
assert.match(RESTORE_ACCOUNT_DEFS[0].label, /LEGACY coin 3001/);
assert.match(RESTORE_ACCOUNT_DEFS[1].label, /PRIMARY coin 1/);

// --- Portfolio summaries: funded detection, UNKNOWN never 0 ---
assert.equal(summarizeKatPortfolio(pf({ balanceSat: 5000 })).funded, true);
assert.equal(summarizeKatPortfolio(pf({ inscriptionCount: 2 })).funded, true);
assert.equal(summarizeKatPortfolio(pf({ runeBalances: [{ id: '1:0' }] })).funded, true);
assert.equal(summarizeKatPortfolio(pf()).funded, false);
assert.equal(summarizeKatPortfolio(pf()).known, true);
const down = summarizeKatPortfolio(DOWN);
assert.equal(down.known, false);
assert.equal(down.funded, false);
assert.equal(down.balanceSat, null, 'unreachable balance is UNKNOWN, not 0');
assert.equal(summarizeKatPortfolio(null).known, false);

// --- Default selection (mock gateway portfolios) ---
const preview = (primaryPf, legacyPf) => buildRestorePreview({
  addresses: addrs,
  portfolios: { katTestPrimary: primaryPf, katTestLegacy: legacyPf } });
// Legacy funded (DeWayn's case) -> LEGACY default, offered first.
let p = preview(pf(), pf({ balanceSat: 123456, inscriptionCount: 3 }));
assert.equal(p.defaultCoinType, 3001);
assert.equal(p.accounts[0].coinType, 3001);
assert.equal(p.accounts[0].address, LEGACY_ADDR);
assert.equal(p.accounts[0].funded, true);
assert.equal(p.accounts[1].address, PRIMARY_ADDR);
// Coin 1 funded only -> coin 1 default.
p = preview(pf({ balanceSat: 777 }), pf());
assert.equal(p.defaultCoinType, 1);
// Both empty -> LEGACY default (restore-faithful).
p = preview(pf(), pf());
assert.equal(p.defaultCoinType, 3001);
// Both funded -> LEGACY default for imports.
p = preview(pf({ balanceSat: 5 }), pf({ balanceSat: 9 }));
assert.equal(p.defaultCoinType, 3001);
// Gateway unreachable -> LEGACY default, balances UNKNOWN.
p = preview(DOWN, DOWN);
assert.equal(p.defaultCoinType, 3001);
assert.equal(p.accounts.every((a) => a.known === false), true);
assert.equal(chooseImportDefaultCoinType({ funded: true }, { funded: false }), 1);
assert.equal(chooseImportDefaultCoinType({ funded: false }, { funded: true }), 3001);
assert.equal(chooseImportDefaultCoinType(null, null), 3001);

// --- Selected account signs from its own path ---
const msg = new Uint8Array(32).fill(7);
const legacySigner = await createTaprootSigner(PHRASE,
  { derivation: 'katTestLegacy' });
assert.equal(legacySigner.address, LEGACY_ADDR);
assert.equal(legacySigner.path, "m/86'/3001'/0'/0/0");
const sig = await legacySigner.signSchnorr(msg);
assert.equal(await verifySchnorr(legacySigner.outputKeyHex, msg, sig), true,
  'legacy selection signs from the 3001 path');
legacySigner.destroy();
// The original pre-0.5.0 signer (existing vaults, byte-for-byte)
// derives the same legacy address for the same phrase.
const origSigner = await createKatTestnetTaprootSigner(PHRASE, {});
assert.equal(origSigner.address, LEGACY_ADDR);
assert.equal(origSigner.path, "m/86'/3001'/0'/0/0");
origSigner.destroy();
// Coin 1 selection signs from the coin-1 path for the primary address.
const primarySigner = await createTaprootSigner(PHRASE,
  { derivation: 'katTestPrimary' });
assert.equal(primarySigner.address, PRIMARY_ADDR);
assert.equal(primarySigner.path, "m/86'/1'/0'/0/0");
primarySigner.destroy();

// --- Create-new still defaults to coin 1 ---
assert.equal(bip86Path(1, 0), "m/86'/1'/0'/0/0");
const bg = readFileSync(new URL('../extension/background.js', import.meta.url), 'utf8');
assert.match(bg, /\[1,3001\]\.includes\(coinType\) \? coinType : 1/,
  'background import honours picker coinType, defaults coin 1');
assert.ok(bg.includes('KAT_UI_SET_KAT_ACCOUNT'), 'account switcher message');
assert.ok(bg.includes('katCoin'), 'active KAT coin pref wired');
assert.match(bg, /prefs\.katCoin \?\? \(parsed\.coinType === 1 \? 1 : 3001\)/,
  'describeMaterial: prefs override, else vault coin type (legacy stays legacy)');
const popup = readFileSync(new URL('../extension/popup.js', import.meta.url), 'utf8');
const html = readFileSync(new URL('../extension/popup.html', import.meta.url), 'utf8');
for (const id of ['restore-picker', 'restore-accounts',
  'kat-account-switch', 'settings-kat-account-switch'])
  assert.ok(html.includes(`id="${id}"`), `html has ${id}`);
assert.ok(popup.includes('renderRestorePicker'), 'picker rendered before import');
assert.ok(popup.includes('buildRestorePreview'), 'picker uses shared preview logic');
assert.ok(popup.includes('KAT_UI_SET_KAT_ACCOUNT'), 'switcher wired in popup');
const gate = popup.indexOf('Restore picker gate');
assert.ok(gate > popup.indexOf("$('import-finish')"),
  'picker gate lives in the import handler');
assert.ok(gate < popup.indexOf("type:'KAT_UI_IMPORT'"),
  'picker gate runs before the import message is sent');

console.log('restore-accounts: all tests passed');
