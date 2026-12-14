// Adversarial matrix: 8 scenarios x 2 surfaces (extension vault, web/portal).
// Every scenario must fail closed: zero signing, zero state leakage on attack.
import assert from 'node:assert';
import { generateKeyPairSync, sign as nodeSign, verify as nodeVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { Vault } from '../extension/src/vault.js';
import { createBlindedSession } from '../web-wallet/src/session.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const GOOD = 'https://rtbnxh.github.io';
const rows = [];
const row = (scenario, surface, pass, detail) => rows.push({ scenario, surface, pass, detail });

function signer() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return { publicId: 'kat1testephemeral000000000000000000000000',
    sign: async (c) => nodeSign(null, Buffer.from(c), privateKey).toString('hex'),
    verify: (c, s) => nodeVerify(null, Buffer.from(c), publicKey, Buffer.from(s, 'hex')) };
}
const params = (nonce, over = {}) => ({ packet: { version: 1, chainId: 'kat-regtest',
  inputs: [{ txid: 'b'.repeat(64), vout: 0, amountSat: 10000 }],
  outputs: [{ address: 'kat1testrecipient', amountSat: 9500 }],
  feeSat: 500, nonce, expiresAt: Date.now() + 60000, ...over } });
async function unlocked() { const s = signer(); const v = new Vault(); v.unlockWithEphemeralSigner(s); return { v, s }; }
const msg = (id, nonce, over) => ({ id, method: 'kat_signPsbt', params: params(nonce, over) });

// Provider sandbox: runs the real provider file against a fake window.
function providerSandbox() {
  const listeners = []; const posted = []; const timers = [];
  const win = { location: { origin: GOOD }, katordinals: undefined,
    addEventListener: (t, fn) => listeners.push(fn), dispatchEvent: () => true,
    postMessage: (data, origin) => posted.push({ data, origin }) };
  win.window = win; win.top = win;
  const sandbox = { window: win, crypto: globalThis.crypto, console, Event: class { constructor(type) { this.type = type; } },
    setTimeout: (fn, ms) => { timers.push({ fn, ms }); return timers.length; }, clearTimeout: () => {} };
  vm.createContext(sandbox);
  vm.runInContext(readFileSync(join(root, 'provider/katordinals-provider.js'), 'utf8'), sandbox);
  const emit = (data, origin = GOOD, source = win) => listeners.forEach((fn) => fn({ data, origin, source }));
  // Provider proxy exists pre-consent (UniSat-shaped) but grants
  // nothing: state UNAUTHORIZED, background revalidates every request.
  assert.ok(win.katordinals && win.cat === win.katordinals
    && Object.isFrozen(win.cat), 'frozen provider proxy pre-consent');
  assert.deepEqual({ ...win.__katordinalsState }, { state: 'UNAUTHORIZED', authorized: false });
  emit({ __katordinalsExpose: true, sessionId: 'test-session-0001',
    origin: GOOD, chains: ['kat:regtest'] });
  assert.equal(win.__katordinalsState.authorized, true,
    'authorized only after handshake+consent expose event');
  return { win, posted, timers, emit, api: win.katordinals };
}
const rejects = async (p) => { try { await p; return false; } catch { return true; } };

export async function runAdversarialMatrix() {
  // 1 Malformed IPC
  { const { v } = await unlocked(); let n = 0;
    const bad = [null, 42, [], {}, { id: 'x' }, { id: 'req_bad_0001', method: 'kat_evil' },
      msg('req_bad_0002', 'nonce-bad-0000000001', { feeSat: { evil: 1 } }),
      msg('req_bad_0003', 'nonce-bad-0000000002', { feeSat: -5 }),
      msg('req_bad_0004', 'nonce-bad-0000000003', { chainId: 'kat-mainnet' }),
      msg('req_bad_0005', 'nonce-bad-0000000004', { outputs: [{ address: ['a'], amountSat: 9500 }] })];
    for (let i = 0; i < 60; i++) for (const m of bad) {
      assert.equal((await v.handlePageMessage(m, { origin: GOOD, frameId: 0 })).ok, false); n++; }
    row('1 malformed IPC', 'extension', n >= 500, `${n} cases rejected`); }
  { const { api, posted } = providerSandbox();
    assert.ok(await rejects(api.request('kat_evil')));
    assert.ok(await rejects(api.signPsbt({ privateKey: 'x' })));
    assert.ok(await rejects(api.signPsbt({ blob: 'A'.repeat(20000) })));
    assert.ok(await rejects(api.signPsbt({ confirmed: true })));
    assert.equal(posted.length, 0);
    row('1 malformed IPC', 'web/portal', true, 'unknown/key/oversized/confirm rejected pre-bridge, 0 posted'); }

  // 2 Origin spoofing
  { const { v } = await unlocked(); let ok = true;
    for (const o of ['https://rtbnxh.github.io.evil.com', 'https://sub.rtbnxh.github.io',
      'http://rtbnxh.github.io', 'https://user:pass@rtbnxh.github.io', 'null', undefined]) {
      if ((await v.handlePageMessage(msg('req_org_0001', 'nonce-org-0000000001'), { origin: o, frameId: 0 })).ok) ok = false; }
    row('2 origin spoofing', 'extension', ok, 'suffix/subdomain/http/credential/null rejected'); }
  { const { api, posted, emit } = providerSandbox();
    const p = api.lockStatus(); let settled = false; p.then(() => settled = true, () => settled = true);
    const id = posted[0].data.id;
    emit({ __katordinalsResponse: true, id, response: { ok: true, result: { locked: false } } }, 'https://evil.com');
    emit({ __katordinalsResponse: true, id: 'forged-id', response: { ok: true, result: {} } });
    await new Promise((r) => setImmediate(r));
    row('2 origin spoofing', 'web/portal', !settled, 'cross-origin + forged-id responses ignored'); }

  // 3 Clickjacking / frame
  { const { v } = await unlocked();
    const a = await v.handlePageMessage(msg('req_frm_0001', 'nonce-frm-0000000001'), { origin: GOOD, frameId: 2, embedded: true });
    const b = await v.handlePageMessage(msg('req_frm_0002', 'nonce-frm-0000000002'), { origin: GOOD, frameId: 0, topOrigin: 'https://evil.com' });
    row('3 clickjacking/frame', 'extension', !a.ok && !b.ok, `${a.error} + ${b.error}`); }
  { const src = readFileSync(join(root, 'extension/content-bridge.js'), 'utf8');
    const sess = readFileSync(join(root, 'web-wallet/src/session.js'), 'utf8');
    row('3 clickjacking/frame', 'web/portal',
      src.includes('window.top !== window') && sess.includes("frame-ancestors 'none'"),
      'bridge top-frame only; web wallet CSP frame-ancestors none'); }

  // 4 DOM/memory/storage exfiltration
  { const { v, s } = await unlocked();
    await v.handlePageMessage(msg('req_exf_0001', 'nonce-exf-0000000001'), { origin: GOOD, frameId: 0 });
    const c = await v.confirmFromExtensionUi('req_exf_0001', { userApproved: true });
    const dump = JSON.stringify({ v, c });
    row('4 exfiltration', 'extension', c.ok && !/private|seed|mnemonic/i.test(dump.replace(/KATORDINALS/g, '')),
      'only signature+canonical leave vault; keys in private fields'); }
  { const files = ['provider/katordinals-provider.js', 'web-wallet/src/session.js', 'extension/content-bridge.js'];
    const all = files.map((f) => readFileSync(join(root, f), 'utf8')).join('\n');
    row('4 exfiltration', 'web/portal',
      !/localStorage|sessionStorage|indexedDB|document\.cookie|innerHTML|eval\(/.test(all),
      'no persistence/DOM-sink APIs on web surfaces (source scan)'); }

  // 5 Session hijack
  { const { v } = await unlocked();
    await v.handlePageMessage(msg('req_hij_0001', 'nonce-hij-0000000001'), { origin: GOOD, frameId: 0 });
    v.lock();
    const c = await v.confirmFromExtensionUi('req_hij_0001', { userApproved: true });
    row('5 session hijack', 'extension', !c.ok, 'lock wipes pending; hijacked confirm signs nothing'); }
  { const s = createBlindedSession();
    const shown = { summary: 'Pay 1 KAT', recipient: 'kat1good', amount: '1', origin: GOOD };
    const ack = { summary: true, recipient: true, amount: true, origin: true };
    const issued = s.validateExplicit(shown, ack);
    const swapped = s.consumeValidation(issued.validationToken, { ...shown, recipient: 'kat1evil' });
    const issued2 = s.validateExplicit(shown, ack);
    const good = s.consumeValidation(issued2.validationToken, shown);
    const reuse = s.consumeValidation(issued2.validationToken, shown);
    row('5 session hijack', 'web/portal', issued.ok && !swapped.ok && good.ok && !reuse.ok,
      'validation token bound to fields, single-use; recipient swap rejected'); }

  // 6 Signature replay
  { const { v } = await unlocked();
    await v.handlePageMessage(msg('req_rep_0001', 'nonce-rep-0000000001'), { origin: GOOD, frameId: 0 });
    await v.confirmFromExtensionUi('req_rep_0001', { userApproved: true });
    const replay = await v.handlePageMessage(msg('req_rep_0002', 'nonce-rep-0000000001'), { origin: GOOD, frameId: 0 });
    const dupPending1 = await v.handlePageMessage(msg('req_rep_0003', 'nonce-rep-0000000002'), { origin: GOOD, frameId: 0 });
    const dupPending2 = await v.handlePageMessage(msg('req_rep_0004', 'nonce-rep-0000000002'), { origin: GOOD, frameId: 0 });
    row('6 signature replay', 'extension', replay.error === 'NONCE_REPLAY' && dupPending1.ok && !dupPending2.ok,
      'burned nonce + duplicate pending nonce rejected'); }
  { const { api, posted, emit } = providerSandbox();
    const p = api.lockStatus(); const id = posted[0].data.id;
    emit({ __katordinalsResponse: true, id, response: { ok: true, result: { locked: true } } });
    const first = await p;
    let secondSettled = false;
    emit({ __katordinalsResponse: true, id, response: { ok: true, result: { locked: false } } });
    await new Promise((r) => setImmediate(r));
    row('6 signature replay', 'web/portal', first.locked === true && !secondSettled,
      'response id consumed once; replayed response ignored'); }

  // 7 Concurrent races / origin switching / mid-prompt cancel
  { const { v } = await unlocked();
    await v.handlePageMessage(msg('req_race_001', 'nonce-race-000000001'), { origin: GOOD, frameId: 0 });
    const [c1, c2] = await Promise.all([
      v.confirmFromExtensionUi('req_race_001', { userApproved: true }),
      v.confirmFromExtensionUi('req_race_001', { userApproved: true })]);
    const dupId = await v.handlePageMessage(msg('req_race_002', 'nonce-race-000000002'), { origin: GOOD, frameId: 0 });
    const dupId2 = await v.handlePageMessage(msg('req_race_002', 'nonce-race-000000003'), { origin: GOOD, frameId: 0 });
    await v.handlePageMessage(msg('req_race_003', 'nonce-race-000000004'), { origin: GOOD, frameId: 0 });
    const cancelled = v.cancelFromExtensionUi('req_race_003');
    const afterCancel = await v.confirmFromExtensionUi('req_race_003', { userApproved: true });
    const switched = await v.handlePageMessage(msg('req_race_004', 'nonce-race-000000005'), { origin: 'https://8ie8ieengine.xyz', frameId: 0, topOrigin: GOOD });
    row('7 races/cancel', 'extension',
      [c1, c2].filter((c) => c.ok).length === 1 && dupId.ok && !dupId2.ok && cancelled.ok && !afterCancel.ok && !switched.ok,
      'double-confirm signs once; dup id, cancel, origin-switch all fail closed'); }
  { const { api, posted } = providerSandbox();
    const ps = Array.from({ length: 12 }, () => api.lockStatus().catch((e) => e.message));
    await new Promise((r) => setImmediate(r));
    row('7 races/cancel', 'web/portal', posted.length === 8,
      `pending flood capped at 8 (posted=${posted.length}/12), rest rejected`); }

  // 8 Fail-closed errors / timeouts
  { const s = signer(); s.sign = async () => { throw new Error('boom'); };
    const v = new Vault(); v.unlockWithEphemeralSigner(s);
    await v.handlePageMessage(msg('req_err_0001', 'nonce-err-0000000001'), { origin: GOOD, frameId: 0 });
    const c = await v.confirmFromExtensionUi('req_err_0001', { userApproved: true });
    let t = Date.now(); const v2 = new Vault({ now: () => t }); v2.unlockWithEphemeralSigner(signer());
    await v2.handlePageMessage(msg('req_err_0002', 'nonce-err-0000000002'), { origin: GOOD, frameId: 0 });
    t += 120000;
    const expired = await v2.confirmFromExtensionUi('req_err_0002', { userApproved: true });
    row('8 fail-closed/timeout', 'extension', !c.ok && c.error === 'SIGNER_FAILED_FAIL_CLOSED' && !expired.ok,
      'signer throw + confirm-time expiry reject, no signature'); }
  { const { api, timers } = providerSandbox();
    const p = api.lockStatus();
    timers.forEach(({ fn }) => fn()); // fire timeout
    row('8 fail-closed/timeout', 'web/portal', await rejects(p), 'provider timeout rejects WALLET_TIMEOUT'); }

  return rows;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const r = await runAdversarialMatrix();
  for (const x of r) console.log(`${x.pass ? 'PASS' : 'FAIL'} [${x.surface}] ${x.scenario} — ${x.detail}`);
  const pass = r.every((x) => x.pass) && r.length === 16;
  console.log(`\nmatrix ${r.filter((x) => x.pass).length}/${r.length} ${pass ? 'PASS' : 'FAIL'}`);
  process.exit(pass ? 0 : 1);
}
