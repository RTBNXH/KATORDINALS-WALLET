// Gateway list + Katoshi display labels (2026-12-29). Offline:
// mock fetch only, no network, no keys. Display-only feature —
// balance/send gateway selection is covered by existing tests.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { KAT_GATEWAYS, KAT_GENESIS_HASH, fetchGatewayList }
  from '../extension/src/gateway.js';

assert.equal(KAT_GATEWAYS.length, 3);
assert.equal(KAT_GATEWAYS[0].base, 'https://gateway.8ie8ieengine.xyz');
assert.equal(KAT_GATEWAYS[0].witnessPubkey, null); // AWS primary, unsigned
assert.equal(KAT_GATEWAYS[1].witnessPubkey,
  'de61b69009e0e3f63ff15b90df22b7123809be73f6abbbaa4560f1370a4d8433');
assert.equal(KAT_GATEWAYS[2].witnessPubkey,
  '2892389f35abb4155dd6484aef5769717d84e735661a14166df53c9520164992');

const status = (over = {}) => ({ ok: true, chain: 'test', height: 4676,
  indexerHeight: 4676, peers: 3, bestHash: 'aa'.repeat(32),
  inscriptions: 944, environment: 'kat-testnet-gateway', ...over });
const witness = (gw, over = {}) => ({ chain: 'test', genesisHash: KAT_GENESIS_HASH,
  gateway: gw.id, pubkey: gw.witnessPubkey, sig: 'AAAA',
  height: 4676, bestHash: 'aa'.repeat(32),
  expiresAt: Math.floor(Date.now() / 1000) + 3600, ...over });
function mockFetch(statusByHost, witnessByHost = {}) {
  return async (url) => {
    const u = new URL(url);
    const body = u.pathname === '/witness'
      ? witnessByHost[u.hostname] : statusByHost[u.hostname];
    if (!body) throw new Error('unreachable');
    return { ok: true, status: 200, json: async () => body };
  };
}
const hosts = KAT_GATEWAYS.map((g) => new URL(g.base).hostname);

// Agreeing gateways, RAK degraded parity (441 vs 944 labeled).
let r = await fetchGatewayList({ fetchImpl: mockFetch(
  { [hosts[0]]: status(), [hosts[1]]: status({ inscriptions: 441 }),
    [hosts[2]]: status({ inscriptions: 441 }) }) });
assert.equal(r.gateways.length, 3);
assert.equal(r.gateways[0].witness, 'UNSIGNED');
assert.equal(r.gateways[0].height, 4676);
assert.equal(r.gateways[1].peers, 3);
assert.equal(r.gateways[1].lag, 0);
assert.equal(r.disagreement, false);
assert.equal(r.degradedParity, true);
// No witness answer: UNVERIFIED (labeled, never faked), row still ok.
assert.equal(r.gateways[1].witness, 'UNVERIFIED');
assert.equal(r.gateways[1].ok, true);

// Height gap > 5 = disagreement warning.
r = await fetchGatewayList({ fetchImpl: mockFetch(
  { [hosts[0]]: status(), [hosts[1]]: status({ height: 4660, indexerHeight: 4660 }) }) });
assert.equal(r.disagreement, true);
assert.match(r.warning, /GATEWAYS DISAGREE/);
assert.equal(r.gateways[2].ok, false); // unreachable, UNKNOWN not invented
assert.equal(r.gateways[2].height, null);

// Same height, different best hash = disagreement.
r = await fetchGatewayList({ fetchImpl: mockFetch(
  { [hosts[0]]: status(), [hosts[1]]: status({ bestHash: 'bb'.repeat(32) }) }) });
assert.equal(r.disagreement, true);

// Wrong pinned pubkey = witness INVALID, row not ok.
r = await fetchGatewayList({ fetchImpl: mockFetch(
  { [hosts[0]]: status(), [hosts[1]]: status() },
  { [hosts[1]]: witness(KAT_GATEWAYS[1], { pubkey: '00'.repeat(32) }) }) });
assert.equal(r.gateways[1].witness, 'INVALID');
assert.equal(r.gateways[1].ok, false);

// Manifest must allow gateway2/3 or the popup fetch is blocked.
const manifest = readFileSync(new URL('../extension/manifest.json', import.meta.url), 'utf8');
for (const h of hosts) assert.ok(manifest.includes(h), h);

// Katoshi: KAT fee labels renamed, Bitcoin Testnet keeps sat/vB.
const html = readFileSync(new URL('../extension/popup.html', import.meta.url), 'utf8');
assert.ok(html.includes('Fee rate (Katoshi/vB)'));
assert.ok(html.includes('id="dash-gateway-list"'));
const btcBlock = html.slice(html.indexOf('id="btc-fee-rate"'));
assert.ok(btcBlock.includes('sat/vB') && !btcBlock.slice(0, 400).includes('Katoshi'));
const popup = readFileSync(new URL('../extension/popup.js', import.meta.url), 'utf8');
assert.ok(popup.includes('Katoshi/vB') && popup.includes('DEGRADED PARITY'));
assert.ok(popup.includes('s.warning'));
console.log('gateway-list: PASS');
