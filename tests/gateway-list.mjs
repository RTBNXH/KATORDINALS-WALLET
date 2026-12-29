// Gateway list + Katoshi display labels (2026-12-29). Offline:
// mock fetch only, no network, no keys. Display-only feature —
// balance/send gateway selection is covered by existing tests.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { KAT_GATEWAYS, KAT_GENESIS_HASH, fetchGatewayList,
  authorizeValueAction, broadcastSignedTx, evaluatePeerDiversity,
  BOOTSTRAP_SEEDS, DNS_SEED_PLAN }
  from '../extension/src/gateway.js';
import { classifyUtxo } from '../core/src/kat-utxo-swaps.js';
import { spendableUtxoSelection } from '../extension/src/transfer.js';

assert.equal(KAT_GATEWAYS.length, 3);
assert.equal(KAT_GATEWAYS[0].base, 'https://gateway.8ie8ieengine.xyz');
assert.equal(KAT_GATEWAYS[0].witnessPubkey, null); // AWS primary, unsigned
assert.equal(KAT_GATEWAYS[1].witnessPubkey,
  'de61b69009e0e3f63ff15b90df22b7123809be73f6abbbaa4560f1370a4d8433');
assert.equal(KAT_GATEWAYS[2].witnessPubkey,
  '2892389f35abb4155dd6484aef5769717d84e735661a14166df53c9520164992');

const DIVERSITY_OK = { v: 1, total: 3, inbound: 1, outbound: 2,
  distinctGroups: 3, largestGroup: 1, asnKnown: false, distinctAsns: null,
  seedSources: 1, verdict: 'ok' };
const status = (over = {}) => ({ ok: true, chain: 'test', genesisHash: KAT_GENESIS_HASH, height: 4676,
  indexerHeight: 4676, peers: 3, peerDiversity: { ...DIVERSITY_OK },
  bestHash: 'aa'.repeat(32),
  inscriptions: 944, environment: 'kat-testnet-gateway', ...over });
const witness = (gw, over = {}) => ({ chain: 'test', genesisHash: KAT_GENESIS_HASH,
  gateway: gw.id, pubkey: gw.witnessPubkey, sig: 'AAAA',
  height: 4676, bestHash: 'aa'.repeat(32), sigAlg: 'ed25519-canonical-json',
  observedAt: Math.floor(Date.now() / 1000),
  expiresAt: Math.floor(Date.now() / 1000) + 120, ...over });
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
assert.equal(r.valueAuthorized, false); // UNVERIFIED blocks value (011)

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

// --- Value gate (KAT-2026-011/022) + broadcast + 015 ---
// Malformed status variants block + row not ok.
for (const over of [{ height: null }, { height: '4676' },
    { genesisHash: '00'.repeat(32) }, { genesisHash: null },
    { bestHash: null }, { chain: 'main' }]) {
  const m = await fetchGatewayList({ fetchImpl: mockFetch(
    { [hosts[0]]: status(over), [hosts[1]]: status(), [hosts[2]]: status() }) });
  assert.equal(m.gateways[0].ok, false, JSON.stringify(over));
  assert.equal(m.valueAuthorized, false, JSON.stringify(over));
}
// Witness malformed/stale/unbound blocks.
for (const wover of [{ expiresAt: 'soon' }, { observedAt: null },
    { height: 4675 }, { bestHash: 'bb'.repeat(32) }, { sig: 'AAAA' }]) {
  const m = await fetchGatewayList({ fetchImpl: mockFetch(
    { [hosts[0]]: status(), [hosts[1]]: status(), [hosts[2]]: status() },
    { [hosts[1]]: witness(KAT_GATEWAYS[1], wover),
      [hosts[2]]: witness(KAT_GATEWAYS[2]) }) });
  assert.equal(m.valueAuthorized, false, JSON.stringify(wover));
}

// Real Ed25519 test keypairs as pinned keys: VERIFIED+bound allows
// broadcast POST; tamper/disagreement/fetch-fail = no POST at all.
function canon(v) { if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
  return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}'; }
async function signedSetup({ tamper = false, height3 = 4676, down3 = false } = {}) {
  const gws = [{ ...KAT_GATEWAYS[0] }], bodies = {};
  bodies[gws[0].base + '/status'] = status();
  for (const id of ['gateway2', 'gateway3']) {
    const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
    const raw = Buffer.from(await crypto.subtle.exportKey('raw', kp.publicKey)).toString('hex');
    const gw = { id, label: id, base: 'https://' + id + '.example',
      primary: false, witnessPubkey: raw, source: 'test' };
    gws.push(gw);
    const h = id === 'gateway3' ? height3 : 4676;
    const w = { chain: 'test', genesisHash: KAT_GENESIS_HASH, gateway: id,
      pubkey: raw, height: h, bestHash: 'aa'.repeat(32),
      sigAlg: 'ed25519-canonical-json',
      observedAt: Math.floor(Date.now() / 1000),
      expiresAt: Math.floor(Date.now() / 1000) + 120 };
    const signed = { ...w }; delete signed.pubkey; delete signed.sigAlg;
    const sig = Buffer.from(await crypto.subtle.sign({ name: 'Ed25519' },
      kp.privateKey, new TextEncoder().encode(canon(signed))));
    if (tamper && id === 'gateway2') sig[0] ^= 1;
    w.sig = sig.toString('base64');
    bodies[gw.base + '/status'] = status({ height: h, indexerHeight: h });
    bodies[gw.base + '/witness'] = w;
    if (down3 && id === 'gateway3') delete bodies[gw.base + '/status'];
  }
  let posts = 0;
  const fetchImpl = async (url, opts) => {
    if (opts?.method === 'POST') { posts++;
      return { ok: true, status: 200,
        json: async () => ({ ok: true, txid: 'cd'.repeat(32) }) }; }
    const body = bodies[url];
    if (!body) throw new Error('unreachable ' + url);
    return { ok: true, status: 200, json: async () => body };
  };
  return { gws, fetchImpl, posts: () => posts };
}
let env = await signedSetup();
let list = await fetchGatewayList({ fetchImpl: env.fetchImpl, gateways: env.gws });
assert.equal(list.gateways[1].witness, 'VERIFIED');
assert.equal(list.valueAuthorized, true, list.valueBlockReason);
assert.equal(authorizeValueAction(list.gateways, Date.now() + 60000).allowed, false);
let bc = await broadcastSignedTx({ txHex: '00ff', gateway: 'https://gateway.8ie8ieengine.xyz',
  fetchImpl: env.fetchImpl, gateways: env.gws });
assert.equal(bc.ok, true); assert.equal(env.posts(), 1);
for (const opts of [{ tamper: true }, { height3: 4677 }, { down3: true }]) {
  env = await signedSetup(opts);
  bc = await broadcastSignedTx({ txHex: '00ff', gateway: 'https://gateway.8ie8ieengine.xyz',
    fetchImpl: env.fetchImpl, gateways: env.gws });
  assert.equal(bc.ok, false, JSON.stringify(opts));
  assert.match(bc.error, /GATEWAY_VALUE_GATE_BLOCKED/);
  assert.equal(env.posts(), 0, 'no POST when blocked ' + JSON.stringify(opts));
}

// 015: rare-sat-only / unclassified / flag-stripped never cardinal.
const U = (over = {}) => ({ txid: 'ab'.repeat(32), vout: 0,
  amountSat: 500000, valueSat: 500000, confirmations: 10, ...over });
assert.equal(classifyUtxo(U({ rareSats: ['uncommon'] })), 'protected');
assert.equal(classifyUtxo(U({ rareSat: true })), 'protected');
assert.equal(classifyUtxo(U({ hasClassified: false })), 'protected');
assert.equal(classifyUtxo(U({ spendable: false })), 'protected');
assert.equal(classifyUtxo(U({ coinbase: true, confirmations: 3 })), 'protected');
assert.equal(classifyUtxo(U({ protected: false, spendable: true })), 'cardinal');
let sel = spendableUtxoSelection([
  U({ vout: 0 }), // flag-stripped: no classification evidence
  U({ vout: 1, rareSats: ['rare'], protected: false, spendable: true }),
  U({ vout: 2, protected: false, spendable: true }),
  U({ vout: 3, hasClassified: true }),
]);
assert.deepEqual(sel.eligible.map((u) => u.vout), [2, 3]);
assert.equal(sel.excludedProtected.count, 2);

// Phase 2 eclipse gate (fail-closed): mutate VERIFIED rows.
{
  const ecl = { ...DIVERSITY_OK, total: 8, inbound: 0, outbound: 8,
    distinctGroups: 1, largestGroup: 8 };
  env = await signedSetup();
  list = await fetchGatewayList({ fetchImpl: env.fetchImpl, gateways: env.gws });
  assert.equal(list.valueAuthorized, true, list.valueBlockReason);
  list.gateways[0].peerDiversity = ecl;
  const gate = authorizeValueAction(list.gateways);
  assert.equal(gate.allowed, false);
  assert.match(gate.reason, /peer diversity ECLIPSE-RISK/);
  delete list.gateways[0].peerDiversity;
  list.gateways[1].peerDiversity = { ...DIVERSITY_OK };
  assert.match(authorizeValueAction(list.gateways).reason,
    /peer diversity UNKNOWN/);
  assert.equal(evaluatePeerDiversity(DIVERSITY_OK).verdict, 'ok');
  assert.equal(DNS_SEED_PLAN.live, false);
  assert.ok(BOOTSTRAP_SEEDS.filter((e) => /gateway[23]\./.test(e.host))
    .every((e) => e.kind !== 'p2p'));
}

console.log('gateway-list: PASS');
