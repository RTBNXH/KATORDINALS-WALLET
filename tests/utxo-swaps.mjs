// KAT UTXO partitioning / inscription transfer / Runes plan / atomic swap tests.
import assert from 'node:assert';
import { classifyUtxo, partitionUtxos, selectCardinal, buildInscriptionTransfer,
  runesTransferPlan, buildSwapListing, buildSwapBuy, POSTAGE_SAT } from '../core/src/kat-utxo-swaps.js';
import { validatePsbtPacket } from '../extension/src/psbt-packet.js';
let n = 0; const ok = (name) => { n++; console.log('ok', name); };
const tx = (c) => c.repeat(64);
const insc = { txid: tx('a'), vout: 0, amountSat: 5000000, inscribed: true, inscriptions: ['x i0'] };
const dust = { txid: tx('b'), vout: 1, amountSat: POSTAGE_SAT };
const card1 = { txid: tx('c'), vout: 0, amountSat: 200000 };
const card2 = { txid: tx('d'), vout: 2, amountSat: 300000 };
assert.equal(classifyUtxo(insc), 'protected'); ok('inscribed protected');
assert.equal(classifyUtxo(dust), 'protected'); ok('dust/postage protected');
assert.equal(classifyUtxo(card1), 'cardinal'); ok('plain cardinal');
const part = partitionUtxos([insc, dust, card1, card2, { bad: 1 }]);
assert.equal(part.cardinal.length, 2); assert.equal(part.protected.length, 2);
assert.equal(part.invalid.length, 1); ok('partition counts');
// Inscribed UTXO is largest by far — must never be selected for fees/payments.
const sel = selectCardinal([insc, dust, card1, card2], 100000);
assert.equal(sel.ok, true);
assert.ok(sel.inputs.every((u) => u.txid !== insc.txid && u.txid !== dust.txid));
assert.match(sel.proof, /0 Inscriptions at Risk/); ok('inscribed never selected even when largest');
assert.equal(selectCardinal([insc], 1000).error, 'INSUFFICIENT_CARDINAL');
ok('only-inscribed wallet cannot pay fees');
// KAT-2026-015: rare-sat-only / push-envelope / unclassified never cardinal.
for (const flag of [{ rareSats: ['uncommon'] }, { rareSatOnly: true },
                    { pushEnvelope: true }, { push_envelope: true },
                    { hasPushEnvelope: true }, { pushEnvelopes: [{}] },
                    { unclassified: true }, { hasClassified: false },
                    { protectionUnknown: true }, { spendable: false }]) {
  assert.equal(classifyUtxo({ ...card1, ...flag }), 'protected',
    JSON.stringify(flag));
}
ok('rare/push/unclassified protected');
assert.equal(selectCardinal([{ ...card1, pushEnvelope: true }], 1000).error,
  'INSUFFICIENT_CARDINAL');
ok('only-push-envelope wallet cannot pay fees');
const tr = buildInscriptionTransfer({ inscriptionUtxo: insc, utxos: [card1, card2],
  recipient: 'tkat1recipient000000', changeAddress: 'tkat1sender000000000' });
assert.equal(tr.ok, true); assert.equal(tr.packet.inputs[0].inscribed, true);
assert.equal(tr.packet.outputs[0].address, 'tkat1recipient000000');
assert.equal(validatePsbtPacket(tr.packet).ok, true); ok('inscription transfer packet passes barrier');
assert.equal(buildInscriptionTransfer({ inscriptionUtxo: card1, utxos: [card2],
  recipient: 'tkat1recipient000000', changeAddress: 'tkat1sender000000000' }).ok, false);
ok('non-inscribed transfer rejected');
const plan = runesTransferPlan({ ticker: 'RTBNXH•GENESIS', amount: 50, available: 100 });
assert.equal(plan.ok, true); assert.equal(plan.simulation, true);
assert.equal(plan.steps.length, 2); assert.equal(plan.availableAfter, 50);
ok('runes two-step plan labelled simulation');
assert.equal(runesTransferPlan({ ticker: 'X', amount: 999, available: 1 }).ok, false);
ok('runes overdraw rejected');
const listing = buildSwapListing({ inscriptionUtxo: { ...insc, amountSat: POSTAGE_SAT },
  priceSat: 1000000, sellerAddress: 'tkat1seller000000000', inscriptionId: tx('a') + 'i0' });
assert.equal(listing.ok, true); assert.equal(listing.sighash, 0x83);
assert.match(listing.signature, /SIMULATED/); ok('listing 0x83 simulated signature labelled');
const buy = buildSwapBuy({ listing: listing.listing, utxos: [insc, card1, card2,
  { txid: tx('e'), vout: 0, amountSat: 2000000 }],
  buyerAddress: 'tkat1buyer0000000000', treasuryAddress: 'tkat1treasury0000000' });
assert.equal(buy.ok, true); assert.equal(buy.marketFeeSat, 15000);
assert.equal(buy.packet.outputs[0].amountSat, 1000000);
assert.equal(buy.packet.outputs[1].address, 'tkat1buyer0000000000');
assert.ok(buy.packet.inputs.slice(1).every((i) => i.txid !== insc.txid));
assert.equal(validatePsbtPacket(buy.packet).ok, true); ok('swap buy packet passes barrier, cardinal only');
const tampered = { ...listing.listing, priceSat: 1 };
assert.equal(buildSwapBuy({ listing: tampered, utxos: [card2],
  buyerAddress: 'tkat1buyer0000000000' }).ok, false); ok('price tamper rejected');
console.log(n + ' utxo-swaps tests passed');
