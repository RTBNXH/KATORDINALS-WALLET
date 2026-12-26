// Network selector (2026-12-26): derivation vectors, network
// model, mocked Esplora reads/broadcast, and a full mocked
// Bitcoin Testnet send (build -> BIP341 sign -> witness verify).
// Test phrase is the public BIP39 abandon/about vector — not a
// real wallet, never funded.
import assert from 'node:assert/strict';
import {
  walletNetworkAddresses, createTaprootSigner, verifySchnorr,
} from '../extension/src/kat-core.js';
import {
  UI_NETWORKS, normalizeUiNetwork, isSelectableNetwork, uiNetwork,
} from '../extension/src/networks.js';
import {
  parseEsploraAddress, parseEsploraUtxos, parseEsploraTxs,
  fetchEsploraAddressState, broadcastEsploraTx,
} from '../extension/src/esplora.js';
import {
  buildBtcTestnetSend, signBtcTestnetSend, decodeTbSegwitScript,
} from '../extension/src/btc-send.js';
import { forgeSighashes } from '../extension/src/forge-psbt.js';

const PHRASE = 'abandon abandon abandon abandon abandon abandon '
  + 'abandon abandon abandon abandon abandon about';

// --- Derivation vectors (BIP86, test seed only) ---
const addrs = await walletNetworkAddresses(PHRASE, { account: 0 });
assert.equal(addrs.katTestPrimary.address,
  'tkat1p8wpt9v4frpf3tkn0srd97pksgsxc5hs52lafxwru9kgeephvs7rqjluzml');
assert.equal(addrs.katTestPrimary.path, "m/86'/1'/0'/0/0");
assert.equal(addrs.katTestLegacy.address,
  'tkat1p7rljyt78cmevxwy7ewv4sv2ntfdefrhngmp924upxjmas2v5c6jsr0ff6s');
assert.equal(addrs.katTestLegacy.path, "m/86'/3001'/0'/0/0");
assert.equal(addrs.btcTest.address,
  'tb1p8wpt9v4frpf3tkn0srd97pksgsxc5hs52lafxwru9kgeephvs7rqlqt9zj');
assert.equal(addrs.btcTest.path, "m/86'/1'/0'/0/0");
// Same witness program across KAT coin 1 and BTC testnet coin 1 —
// only the HRP (and therefore the bech32m checksum) differs.
// Legacy 3001 is a different key entirely.
import { decodeKatTaprootAddress } from '../extension/src/psbt-packet.js';
const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
assert.equal(hex(decodeKatTaprootAddress(addrs.katTestPrimary.address, 'tkat')),
  hex(decodeKatTaprootAddress(addrs.btcTest.address, 'tb')));
assert.notEqual(hex(decodeKatTaprootAddress(addrs.katTestLegacy.address, 'tkat')),
  hex(decodeKatTaprootAddress(addrs.btcTest.address, 'tb')));
// No mainnet signer/address can be constructed.
await assert.rejects(() => createTaprootSigner(PHRASE, { derivation: 'btcMain' }),
  /DERIVATION_NOT_ALLOWED/);
await assert.rejects(() => walletNetworkAddresses('not a real phrase'),
  /INVALID_MNEMONIC/);

// --- Network model ---
assert.deepEqual(UI_NETWORKS.filter((n) => n.selectable).map((n) => n.id),
  ['katTest', 'btcTest']);
assert.equal(uiNetwork('katMain').status, 'locked');
assert.equal(uiNetwork('btcMain').status, 'locked');
assert.equal(uiNetwork('fractalMain').status, 'locked');
assert.equal(uiNetwork('fractalTest').status, 'not-configured');
assert.equal(isSelectableNetwork('katMain'), false);
assert.equal(isSelectableNetwork('fractalTest'), false);
assert.equal(normalizeUiNetwork('katMain'), 'katTest'); // locked never active
assert.equal(normalizeUiNetwork('btcMain'), 'katTest');
assert.equal(normalizeUiNetwork('btcTest'), 'btcTest');
assert.equal(normalizeUiNetwork(undefined), 'katTest');

// --- Esplora parsers ---
const ADDR = addrs.btcTest.address;
const addrJson = { address: ADDR,
  chain_stats: { funded_txo_count: 2, funded_txo_sum: 150000,
    spent_txo_count: 1, spent_txo_sum: 50000, tx_count: 3 },
  mempool_stats: { funded_txo_count: 0, funded_txo_sum: 0,
    spent_txo_count: 0, spent_txo_sum: 0, tx_count: 0 } };
const parsedAddr = parseEsploraAddress(addrJson, ADDR);
assert.equal(parsedAddr.balanceSat, 100000);
assert.equal(parseEsploraAddress(addrJson, 'tb1pqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0qqqq'), null);
const TXID_A = 'aa'.repeat(32), TXID_B = 'bb'.repeat(32);
const utxos = parseEsploraUtxos([
  { txid: TXID_A, vout: 0, value: 80000, status: { confirmed: true, block_height: 100 } },
  { txid: TXID_B, vout: 1, value: 20000, status: { confirmed: false } }]);
assert.equal(utxos.length, 2);
assert.equal(parseEsploraUtxos([{ txid: 'zz', vout: 0, value: 1 }]), null);
const txs = parseEsploraTxs([{ txid: TXID_A, fee: 200,
  status: { confirmed: true, block_height: 100 },
  vin: [{ prevout: { scriptpubkey_address: ADDR, value: 80000 } }],
  vout: [{ scriptpubkey_address: ADDR, value: 30000 },
         { scriptpubkey_address: 'tb1qother', value: 49800 }] }], ADDR);
assert.equal(txs[0].deltaSat, -50000);

// --- Mocked Esplora state: first provider down, second answers ---
const mockFetch = (mode) => async (url, opts = {}) => {
  if (String(url).includes('mempool.space')) throw new Error('down');
  const json = (v) => ({ ok: true, status: 200, json: async () => v,
    text: async () => JSON.stringify(v) });
  if (opts.method === 'POST' && String(url).endsWith('/tx')) {
    return { ok: true, status: 200, text: async () => TXID_B,
      json: async () => { throw new Error('not json'); } };
  }
  if (String(url).endsWith('/utxo')) return json([
    { txid: TXID_A, vout: 0, value: 80000, status: { confirmed: true, block_height: 100 } }]);
  if (String(url).endsWith('/txs')) return json([]);
  if (String(url).endsWith('/blocks/tip/height')) {
    return { ok: true, status: 200, text: async () => '2500000',
      json: async () => 2500000 };
  }
  if (String(url).includes('/address/')) return json(addrJson);
  throw new Error('unexpected ' + url);
};
const st = await fetchEsploraAddressState({ address: ADDR, fetchImpl: mockFetch() });
assert.equal(st.ok, true);
assert.equal(st.provider, 'blockstream-testnet'); // fallback, labelled
assert.equal(st.balanceSat, 100000);
assert.equal(st.utxos.length, 1);
assert.equal(st.height, 2500000);
const bad = await fetchEsploraAddressState({ address: 'bc1qmainnet',
  fetchImpl: mockFetch() });
assert.equal(bad.ok, false); assert.equal(bad.error, 'bad-address');
const bc = await broadcastEsploraTx({ txHex: '00ff', fetchImpl: mockFetch() });
assert.equal(bc.ok, true); assert.equal(bc.txid, TXID_B);
assert.equal(bc.provider, 'blockstream-testnet');

// --- BTC testnet send: build + sign + witness signature verifies ---
const built = buildBtcTestnetSend({ account: ADDR,
  destination: ADDR, amountSat: 50000, feeRateSatPerVb: 1,
  utxos: [{ txid: TXID_A, vout: 0, valueSat: 80000, confirmed: true },
          { txid: TXID_B, vout: 1, valueSat: 20000, confirmed: false }] });
assert.equal(built.inputs.length, 1); // unconfirmed UTXO never selected
assert.equal(built.changeSat, 80000 - 50000 - built.feeSat);
assert.ok(built.feeSat > 0);
assert.throws(() => buildBtcTestnetSend({ account: ADDR,
  destination: 'bc1qmainnetaddress', amountSat: 1000,
  utxos: built.inputs.map((i) => ({ ...i, valueSat: 80000, confirmed: true })) }),
  /BTC_MAINNET_ADDRESS_REJECTED|BTC_BAD_DESTINATION/);
assert.throws(() => buildBtcTestnetSend({ account: ADDR,
  destination: addrs.katTestPrimary.address, amountSat: 1000,
  utxos: [{ txid: TXID_A, vout: 0, valueSat: 80000, confirmed: true }] }),
  /BTC_BAD_DESTINATION/); // KAT address never valid on BTC network
const signer = await createTaprootSigner(PHRASE, { derivation: 'btcTest' });
assert.equal(signer.address, ADDR);
const signed = await signBtcTestnetSend(built, signer);
assert.match(signed.txHex, /^[0-9a-f]+$/);
assert.match(signed.txid, /^[0-9a-f]{64}$/);
// Extract the single witness signature and verify it against the
// independently recomputed BIP341 sighash.
const txBytes = new Uint8Array(signed.txHex.match(/../g).map((h) => parseInt(h, 16)));
// layout: version(4) marker(2) inputs outputs witnesses locktime(4)
let off = 6;
const nIn = txBytes[off]; off += 1;
off += nIn * 41;
const nOut = txBytes[off]; off += 1;
for (let i = 0; i < nOut; i++) { const sl = txBytes[off + 8]; off += 8 + 1 + sl; }
const witCount = txBytes[off]; off += 1;
const sigLen = txBytes[off]; off += 1;
assert.equal(witCount, 1); assert.equal(sigLen, 64);
const sigHex = [...txBytes.slice(off, off + 64)]
  .map((b) => b.toString(16).padStart(2, '0')).join('');
const signerScript = new Uint8Array([0x51, 0x20,
  ...new Uint8Array(signer.outputKeyHex.match(/../g).map((h) => parseInt(h, 16)))]);
const outputScripts = built.outputs.map((o) => decodeTbSegwitScript(o.address));
const sighashes = await forgeSighashes(
  { inputs: built.inputs, outputs: built.outputs, sighashType: 0 },
  signerScript, outputScripts);
assert.equal(await verifySchnorr(signer.outputKeyHex, sighashes[0], sigHex), true);
signer.destroy();
await assert.rejects(() => signer.signSchnorr(new Uint8Array(32)),
  /SIGNER_DESTROYED/);

console.log('network-selector: ALL PASS');
