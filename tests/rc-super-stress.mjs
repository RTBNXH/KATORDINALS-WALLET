// RC super stress regression (2026-12-13): combined cross-repo harness
// in kat-five-guardians/tools/rc-super-stress.mjs. Requires sibling
// checkout; skips honestly if absent.
import assert from 'node:assert';
import { existsSync } from 'node:fs';

const harnessPath = new URL(
  '../../kat-five-guardians/tools/rc-super-stress.mjs', import.meta.url);
if (!existsSync(harnessPath)) {
  console.log('skip rc-super-stress: sibling kat-five-guardians absent');
  process.exit(0);
}
const { runRcSuperStress } = await import(harnessPath);
const r = await runRcSuperStress();
assert.equal(r.pass, true, r.findings.join('\n'));
assert.equal(r.totals.accepted, 0);
assert.equal(r.totals.crashes, 0);
assert.ok(r.totals.cases >= 2000, `cases=${r.totals.cases}`);
console.log(`ok rc super stress ${r.totals.cases}/${r.totals.cases} ` +
  'zero accepted, zero crashes');
console.log('rc-super-stress 1 test passed');
