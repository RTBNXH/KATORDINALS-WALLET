// Faucet signing-boundary tests (simulated, no keys/funds/mainnet).
import assert from 'node:assert';
import { createFaucetSigner } from '../hal/src/faucet-signer.js';
let n = 0; const ok = (name) => { n++; console.log('ok', name); };
const payload = (over = {}) => ({ kind: 'kat_faucet_drip', chain: 'kat-regtest',
  address: 'kat1' + 'q'.repeat(24), amountSat: 10000, feeSat: 500, changeSat: 0,
  inputs: ['a'.repeat(64) + ':0'], nonce: 'nonce-xxxx-1', simulation: true, ...over });

const sign = createFaucetSigner({ operatorConfirmed: true });
assert.equal(sign(payload()).ok, true); ok('honest drip simulated proof');
assert.equal(sign(payload()).code, 'NONCE_REPLAY'); ok('replay rejected');
assert.equal(createFaucetSigner({})(payload({ nonce: 'nonce-xxxx-2' })).code, 'UNAUTHORIZED');
ok('no operator confirmation fail closed');
for (const [name, p] of [
  ['mainnet', payload({ chain: 'kat-mainnet', nonce: 'nonce-xxxx-3' })],
  ['amount tamper', payload({ amountSat: 999999, nonce: 'nonce-xxxx-4' })],
  ['bad address', payload({ address: 'evil', nonce: 'nonce-xxxx-5' })],
  ['dup inputs', payload({ inputs: ['a'.repeat(64) + ':0', 'a'.repeat(64) + ':0'], nonce: 'nonce-xxxx-6' })],
  ['key smuggle', payload({ seed: 'x', nonce: 'nonce-xxxx-7' })],
  ['malformed', null],
]) { assert.equal(sign(p).ok, false, name); ok('reject ' + name); }
console.log(n + ' faucet tests passed');
