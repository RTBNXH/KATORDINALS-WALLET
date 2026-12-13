import assert from 'node:assert';
import { runStress, STRESS_VENDORS } from '../tools/psbt-webhid-stress.mjs';

const r1 = await runStress();
const r2 = await runStress();
assert.equal(r1.ok, true, JSON.stringify(r1.failures.slice(0, 5)));
assert.deepEqual(r1.perVendor, r2.perVendor, 'stress corpus must be deterministic');
assert.deepEqual(r1.totals, r2.totals);

for (const vendor of STRESS_VENDORS) {
  const m = r1.perVendor[vendor];
  assert.equal(m.honestSigned, m.honestAttempted, `${vendor} honest flow`);
  assert.equal(m.honestBytesExact, m.honestAttempted, `${vendor} device bytes exact`);
  assert.equal(m.anomalyRejected, m.anomalyTotal, `${vendor} anomalies rejected`);
  assert.equal(m.anomalyDeviceBytes, 0, `${vendor} zero bytes to hardware on anomaly`);
  assert.equal(m.staleDisplaySigned, 0, `${vendor} no stale-display signing`);
  for (const [name, c] of Object.entries(m.categories)) {
    assert.equal(c.rejected, c.total, `${vendor}/${name} rejected`);
    assert.equal(c.deviceBytes, 0, `${vendor}/${name} device bytes`);
    if (name !== 'device-guard') {
      assert.equal(c.latched, c.total, `${vendor}/${name} latched halt`);
      assert.equal(c.nexus, c.total, `${vendor}/${name} Nexus stasis`);
    }
  }
  console.log(`ok stress ${vendor}: honest ${m.honestSigned}/${m.honestAttempted}, `
    + `anomalies ${m.anomalyRejected}/${m.anomalyTotal}, latched ${m.anomalyLatched}, `
    + `nexus ${m.anomalyNexus}, deviceBytes 0`);
}
assert.ok(r1.totals.anomalyTotal >= 2000, 'large deterministic corpus');
console.log(`psbt-webhid-stress PASS totals=${JSON.stringify(r1.totals)}`);
