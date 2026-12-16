// Cross-repo integration: portal (kat-five-guardians website/index.html)
// <-> KATORDINALS WALLET provider + WalletConnect session model.
// Simulated only: no relay/projectId, no real keys. Portal locked to
// KAT Testnet (kat:testnet, tkat1); wallet WC model still regtest/testnet.
// Requires sibling checkout ../kat-five-guardians; skips honestly if absent.
import assert from 'node:assert';
import { existsSync, readFileSync } from 'node:fs';
import vm from 'node:vm';
import { WalletConnectSessions, WC_CHAINS, WC_METHODS, translateRequest } from '../walletconnect/src/session.js';

const portalPath = new URL('../../kat-five-guardians/website/index.html', import.meta.url);
if (!existsSync(portalPath)) {
  console.log('skip portal-integration: sibling kat-five-guardians checkout absent');
  process.exit(0);
}
const idx = readFileSync(portalPath, 'utf8');
assert.ok(idx.includes('BEGIN GENERATED KATORDINALS WALLET'), 'portal wallet wiring present');
assert.ok(idx.includes('RELAY_NOT_CONFIGURED') && idx.includes('MAINNET_REJECTED'));
assert.ok(idx.includes('__katordinalsConnect') && idx.includes('NEXUS_TREASURY_SYNC_BREAK'), 'handshake client + sync break');
assert.ok(!idx.includes('innerHTML'), 'portal has no innerHTML sink');
const script = idx.match(/BEGIN GENERATED KATORDINALS WALLET JS[\s\S]*?<script>([\s\S]*?)<\/script>/)[1];
const tick = async () => { await new Promise((r) => setImmediate(r)); await new Promise((r) => setImmediate(r)); };
const mk = (attrs = {}) => ({ hidden: true, textContent: '', value: 'kat:testnet', _l: {}, _a: attrs,
  addEventListener(ev, fn) { this._l[ev] = fn; },
  getAttribute(k) { return this._a[k]; }, click() { return this._l.click && this._l.click(); } });
function loadPortal(provider) {
  const els = {};
  for (const id of ['kw', 'kw-status', 'kw-prompt', 'kw-approve', 'kw-chain', 'hm-connect']) els[id] = mk();
  const btns = ['ext', 'sign', 'wc', 'approve', 'reject', 'kill'].map((a) => mk({ 'data-kw': a }));
  const sandbox = { console, crypto: globalThis.crypto,
    document: { getElementById: (id) => els[id] || null,
      querySelectorAll: (sel) => (sel === '[data-kw]' ? btns : []) } };
  sandbox.window = { location: { protocol: 'https:', origin: 'https://rtbnxh.github.io' } };
  if (provider) sandbox.window.katordinals = provider;
  vm.createContext(sandbox); vm.runInContext(script, sandbox);
  return { els, btns, W: sandbox.window.__katWallet };
}
let n = 0; const ok = (name) => { n++; console.log('ok', name); };

// 1. No provider: fail closed, WC simulated flow + kill switch.
{
  const { els, btns, W } = loadPortal(null);
  assert.equal(W.providerDetected(), false);
  assert.deepEqual([...W.chains], ['kat:testnet'], 'portal locked testnet only');
  assert.ok(idx.includes('id="kw-testnet-banner"') && idx.includes('TESTNET'), 'visible TESTNET banner');
  els['hm-connect'].click();
  assert.ok(els['kw-status'].textContent.includes('WALLET_UNAVAILABLE'));
  btns[2].click();
  assert.ok(els['kw-prompt'].textContent.includes('RELAY_NOT_CONFIGURED'));
  assert.ok(els['kw-prompt'].textContent.includes('Chains: kat:testnet'));
  // Legacy EVM pruned 2026-12-13: portal prompt must offer kat_signPsbt
  // only. DEPENDENCY: guardians sibling must match in website/index.html
  // (methods:["kat_signPsbt"]); this assertion is the new expectation.
  assert.ok(els['kw-prompt'].textContent.includes('Permissions (methods): kat_signPsbt\n'),
    'portal prompt methods kat_signPsbt only');
  assert.ok(!els['kw-prompt'].textContent.includes('personal_sign'));
  assert.ok(!els['kw-prompt'].textContent.includes('eth_sendTransaction'));
  assert.ok(els['kw-prompt'].textContent.includes('https://rtbnxh.github.io'));
  btns[3].click(); assert.equal(W.sessions(), 1);
  btns[5].click(); assert.equal(W.sessions(), 0, 'kill switch revokes');
  ok('portal no-provider fail-closed + simulated WC + kill switch');
}
// 2. Provider bridge: connect + request-only signing, exact prompt.
{
  const calls = [];
  const provider = { isKatordinalsWallet: true,
    request: async (method, params) => { calls.push([method, params]);
      if (method === 'kat_lockStatus') return { locked: false };
      if (method === 'kat_getAccounts') return { accounts: ['tkat1testnetaccount000'] };
      if (method === 'kat_signPsbt') return { signature: 'sig-' + params.packet.nonce };
      throw new Error('WALLET_UNKNOWN_METHOD'); } };
  const { els, btns } = loadPortal(provider);
  btns[0].click(); await tick();
  assert.ok(els['kw-status'].textContent.includes('Connected (request-only)'));
  btns[1].click(); await tick();
  const sign = calls.find((c) => c[0] === 'kat_signPsbt');
  assert.ok(sign && sign[1].packet.chainId === 'kat-testnet' && sign[1].packet.feeSat === 500, 'PSBT packet chain/fee');
  assert.ok(sign[1].packet.nonce.length >= 16 && sign[1].packet.expiresAt > Date.now());
  assert.ok(!('confirmed' in sign[1]) && !('userApproved' in sign[1]),
    'portal cannot confirm; extension UI only');
  assert.ok(els['kw-prompt'].textContent.includes('confirm in extension UI only'));
  assert.ok(els['kw-status'].textContent.includes('Signature received'));
  // Mainnet: rejected before any provider request.
  const before = calls.length;
  els['kw-chain'].value = 'kat:mainnet';
  btns[1].click(); await tick();
  assert.ok(els['kw-status'].textContent.includes('MAINNET_REJECTED'));
  assert.equal(calls.length, before, 'mainnet sends zero requests');
  ok('portal<->provider connect/sign request-only, mainnet rejected pre-request');
}
// 3. Locked vault + bad provider shape fail closed.
{
  const locked = { isKatordinalsWallet: true,
    request: async () => ({ locked: true }) };
  const a = loadPortal(locked);
  a.btns[0].click(); await tick();
  assert.ok(a.els['kw-status'].textContent.includes('WALLET_LOCKED'));
  const spoof = { isKatordinalsWallet: false, request: async () => ({ locked: false }) };
  const b = loadPortal(spoof);
  assert.equal(b.W.providerDetected(), false, 'spoofed provider shape rejected');
  ok('locked vault + spoofed provider fail closed');
}
// 4. WalletConnect session model with portal origin/chains: identical guardrails.
{
  assert.ok(!WC_CHAINS.some((c) => c.includes('mainnet')), 'no mainnet WC chain');
  assert.deepEqual([...WC_CHAINS], ['kat:regtest', 'kat:testnet']);
  assert.deepEqual([...WC_METHODS], ['kat_signPsbt']);
  assert.equal(translateRequest('personal_sign', { message: 'hi' }).error, 'WC_METHOD_NOT_ALLOWED');
  assert.equal(translateRequest('eth_sendTransaction', { to: '0x' + '1'.repeat(40) }).error,
    'WC_METHOD_NOT_ALLOWED');
  const wc = new WalletConnectSessions({ sign: async () => 'sig' });
  const bad = await wc.propose({ id: 'portal-session-1', origin: 'https://rtbnxh.github.io',
    proposer: { name: '8IE8IE Engine', url: 'https://rtbnxh.github.io' },
    chains: ['kat:mainnet'], methods: ['kat_signPsbt'] });
  assert.equal(bad.ok, false); assert.equal(bad.error, 'WC_CHAIN_NOT_ALLOWED');
  const evm = await wc.propose({ id: 'portal-session-evm1', origin: 'https://rtbnxh.github.io',
    proposer: { name: '8IE8IE Engine', url: 'https://rtbnxh.github.io' },
    chains: ['eip155:11155111'], methods: ['personal_sign'] });
  assert.equal(evm.ok, false);
  assert.ok(['WC_CHAIN_NOT_ALLOWED', 'WC_METHOD_NOT_ALLOWED'].includes(evm.error));
  const good = await wc.propose({ id: 'portal-session-1', origin: 'https://rtbnxh.github.io',
    proposer: { name: '8IE8IE Engine', url: 'https://rtbnxh.github.io' },
    chains: ['kat:regtest'], methods: ['kat_signPsbt'],
    events: ['accountsChanged', 'chainChanged'] });
  assert.equal(good.ok, true);
  assert.deepEqual(good.approvalPrompt.chains, ['kat:regtest']);
  assert.equal(good.approvalPrompt.origin, 'https://rtbnxh.github.io');
  const approved = await wc.approve(good._pending, { userApproved: true });
  assert.equal(approved.ok, true); assert.equal(wc.activeCount, 1);
  const killed = await wc.killSwitch();
  assert.equal(killed.revoked, 1); assert.equal(wc.activeCount, 0);
  ok('WC session model portal origin/chains, mainnet rejected, kill switch');
}
console.log(`portal-integration ${n}/4 PASS`);
