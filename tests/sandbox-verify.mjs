// Sandbox E2E gate: packaged extension files executed in vm contexts
// (headless Chromium BLOCKED on this machine — see tools/sandbox-verify.mjs).
import assert from 'node:assert';
import { runSandboxVerification } from '../tools/sandbox-verify.mjs';

const r = await runSandboxVerification();
assert.equal(r.passed, r.checks.length,
  r.checks.filter((c) => !c.pass).map((c) => c.name).join('; '));
assert.ok(r.checks.length >= 14, 'sandbox checks: ' + r.checks.length);
console.log(`sandbox-verify: ${r.passed}/${r.checks.length} packaged-extension `
  + 'flow checks OK (vm/DOM stub, not real-browser proof)');
process.exit(0); // background auto-lock timers still pending
