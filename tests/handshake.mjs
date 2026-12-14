// Adversarial authorization-handshake tests: origin/domain handshake
// before provider exposure, permission modal, regtest isolation,
// immutable LOCKED/UNAUTHORIZED fallback, bypass-probe sync break.
// Simulated only: ephemeral test session keys, no real keys/mainnet.
import assert from 'node:assert';
import { createHmac, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { HandshakeAuthority, buildPermissionPrompt,
  UNAUTHORIZED_STATE, LOCKED_STATE } from '../extension/src/handshake.js';

let n = 0; const ok = (name) => { n++; console.log('ok', name); };
const GOOD = 'https://rtbnxh.github.io';
const mac = (keyHex, msg) => createHmac('sha256', Buffer.from(keyHex, 'hex'))
  .update(msg).digest('hex');
const randomHex = (b) => randomBytes(b).toString('hex');
function authority(signals = []) {
  const a = new HandshakeAuthority({ mac, randomHex,
    onSyncBreak: (s) => signals.push(s) });
  a.unlock();
  return a;
}
const PSBT = { summary: 'KAT portal test signature — no funds move',
  recipient: 'kat1regtestaccount000', amount: '0', fee: '0.0001', inputs: 1, outputs: 1 };
async function toConsent(a, { origin = GOOD, chains = ['kat:regtest'] } = {}) {
  const key = randomHex(32); // registered at begin, never sent with proof
  const begin = a.beginHandshake({ claimedOrigin: origin, senderOrigin: origin,
    chains, sessionKeyHex: key });
  assert.equal(begin.state, 'CHALLENGE');
  const proof = mac(key, `KAT-HANDSHAKE|${begin.origin}|${begin.chains.join(',')}|${begin.nonce}`);
  return a.answerChallenge({ challengeId: begin.challengeId,
    proofHex: proof, senderOrigin: origin, psbt: PSBT });
}

// 1. Happy path: handshake -> consent modal exact fields -> authorized
//    session -> provider exposure only after consent.
{
  const signals = []; const a = authority(signals);
  assert.equal(a.exposeProvider('nope', () => {}), null, 'no exposure pre-handshake');
  const consent = await toConsent(a);
  assert.equal(consent.state, 'PENDING_USER_CONSENT');
  assert.equal(consent.prompt.origin, GOOD);
  assert.deepEqual([...consent.prompt.chains], ['kat:regtest']);
  assert.equal(consent.prompt.psbt.recipient, PSBT.recipient);
  assert.equal(consent.prompt.psbt.amount, '0');
  const pageDecide = a.decideConsent(consent.consentId,
    { userApproved: true, fromExtensionUi: false });
  assert.equal(pageDecide.state, 'UNAUTHORIZED', 'page cannot consent');
  assert.equal(signals.at(-1).type, 'NEXUS_TREASURY_SYNC_BREAK');
  const consent2 = await toConsent(a);
  const decided = a.decideConsent(consent2.consentId,
    { userApproved: true, fromExtensionUi: true });
  assert.equal(decided.state, 'AUTHORIZED');
  assert.equal(decided.sessionId, undefined, 'popup response carries no session');
  const auth = a.pollConsent({ consentId: consent2.consentId, senderOrigin: GOOD });
  assert.equal(auth.state, 'AUTHORIZED');
  assert.equal(a.pollConsent({ consentId: consent2.consentId, senderOrigin: GOOD }).state,
    'PENDING_USER_CONSENT', 'consent delivery single-use');
  const provider = a.exposeProvider(auth.sessionId, (m, p, sid) => ({ m, sid }), GOOD);
  assert.equal(a.exposeProvider(auth.sessionId, () => {}, 'https://evil.example'), null,
    'sessionId alone does not expose provider from another origin');
  assert.equal(provider.isKatordinalsWallet, true);
  assert.ok(Object.isFrozen(provider));
  assert.equal(a.authorizeRequest({ sessionId: auth.sessionId,
    senderOrigin: GOOD, chain: 'kat:regtest' }).authorized, true);
  ok('handshake+consent exposes provider only after approval');
}
// 2. Origin spoofing / whitelist / embedded / mainnet: probe + sync break.
{
  const signals = []; const a = authority(signals);
  for (const [claimed, sender, chains, embedded] of [
    ['https://rtbnxh.github.io', 'https://evil.example', ['kat:regtest'], false],
    ['https://evil.example', 'https://evil.example', ['kat:regtest'], false],
    ['https://rtbnxh.github.io.evil.example', 'https://rtbnxh.github.io.evil.example', ['kat:regtest'], false],
    [GOOD, GOOD, ['kat:mainnet'], false],
    [GOOD, GOOD, ['kat:regtest'], true],
    ['null', 'null', ['kat:regtest'], false],
  ]) {
    const r = a.beginHandshake({ claimedOrigin: claimed, senderOrigin: sender, chains, embedded });
    assert.equal(r, UNAUTHORIZED_STATE, `${claimed}/${chains}`);
    assert.ok(Object.isFrozen(r) && !('error' in r) && !('stack' in r));
  }
  assert.equal(signals.length, 6, 'every bypass probe breaks treasury sync');
  assert.ok(signals.every((s) => s.treasuryView === 'STASIS_LOCKED'
    && s.consensusTouched === false));
  ok('spoof/non-whitelist/mainnet/embedded probes -> UNAUTHORIZED + sync break');
}
// 3. Forged/replayed proof, origin switch mid-handshake, expired challenge.
{
  const signals = []; const a = authority(signals);
  const begin = a.beginHandshake({ claimedOrigin: GOOD, senderOrigin: GOOD,
    chains: ['kat:regtest'], sessionKeyHex: randomHex(32) });
  const forged = await a.answerChallenge({ challengeId: begin.challengeId,
    proofHex: randomHex(32), senderOrigin: GOOD });
  assert.equal(forged, UNAUTHORIZED_STATE);
  const replay = await a.answerChallenge({ challengeId: begin.challengeId,
    proofHex: randomHex(32), senderOrigin: GOOD });
  assert.equal(replay, UNAUTHORIZED_STATE, 'challenge single-use');
  const key = randomHex(32);
  const b2 = a.beginHandshake({ claimedOrigin: GOOD, senderOrigin: GOOD,
    chains: ['kat:regtest'], sessionKeyHex: key });
  const proof = mac(key, `KAT-HANDSHAKE|${b2.origin}|kat:regtest|${b2.nonce}`);
  const switched = await a.answerChallenge({ challengeId: b2.challengeId,
    proofHex: proof, senderOrigin: 'https://8ie8ieengine.xyz' });
  assert.equal(switched, UNAUTHORIZED_STATE, 'origin switch rejected');
  assert.ok(signals.length >= 3);
  ok('forged/replayed proof + origin switch fail closed');
}
// 4. Locked / revoked / rejected consent: immutable fallback, no traces.
{
  const a = new HandshakeAuthority({ mac, randomHex }); // starts locked
  assert.equal(a.beginHandshake({ claimedOrigin: GOOD, senderOrigin: GOOD,
    chains: ['kat:regtest'] }), LOCKED_STATE);
  a.unlock();
  const consent = await toConsent(a);
  assert.equal(a.decideConsent(consent.consentId,
    { userApproved: false, fromExtensionUi: true }), UNAUTHORIZED_STATE);
  const consent2 = await toConsent(a);
  a.decideConsent(consent2.consentId, { userApproved: true, fromExtensionUi: true });
  const auth = a.pollConsent({ consentId: consent2.consentId, senderOrigin: GOOD });
  assert.equal(a.revoke(GOOD), UNAUTHORIZED_STATE);
  assert.equal(a.authorizeRequest({ sessionId: auth.sessionId, senderOrigin: GOOD }),
    UNAUTHORIZED_STATE, 'revoked session dead');
  const consent3 = await toConsent(a);
  a.decideConsent(consent3.consentId, { userApproved: true, fromExtensionUi: true });
  const auth3 = a.pollConsent({ consentId: consent3.consentId, senderOrigin: GOOD });
  assert.equal(a.lockAll(), LOCKED_STATE);
  assert.equal(a.authorizeRequest({ sessionId: auth3.sessionId, senderOrigin: GOOD }),
    LOCKED_STATE, 'lock kills sessions');
  for (const s of [LOCKED_STATE, UNAUTHORIZED_STATE]) {
    assert.ok(Object.isFrozen(s));
    assert.deepEqual(Object.keys(s).sort(), ['authorized', 'state']);
  }
  ok('locked/revoked/rejected -> immutable LOCKED/UNAUTHORIZED, zero traces');
}
// 5. Permission prompt validation: mainnet/blind PSBT rejected.
{
  assert.equal(buildPermissionPrompt({ origin: GOOD, chains: ['kat:mainnet'] }).ok, false);
  assert.equal(buildPermissionPrompt({ origin: GOOD, chains: ['kat:regtest'],
    psbt: { recipient: 'x', amount: '0' } }).ok, false, 'blind PSBT rejected');
  const good = buildPermissionPrompt({ origin: GOOD,
    chains: ['kat:regtest', 'kat:testnet'], psbt: PSBT });
  assert.equal(good.ok, true);
  assert.ok(Object.isFrozen(good.prompt) && Object.isFrozen(good.prompt.psbt));
  ok('permission modal exact origin/chains/PSBT, mainnet+blind rejected');
}
// 6. Source invariants: provider gated, popup textContent, no innerHTML.
{
  const read = (p) => readFileSync(new URL(p, import.meta.url), 'utf8');
  const provider = read('../provider/katordinals-provider.js');
  assert.ok(provider.includes('__katordinalsExpose'), 'exposure gated on handshake');
  assert.ok(provider.includes('__katordinalsState'), 'immutable fallback state');
  assert.ok(!provider.includes('innerHTML'));
  const popup = read('../extension/popup.js');
  assert.ok(popup.includes('perm-origin') && popup.includes('textContent'));
  assert.ok(!popup.includes('innerHTML'));
  const bg = read('../extension/background.js');
  assert.ok(bg.includes('KAT_HANDSHAKE_BEGIN') && bg.includes('KAT_CONSENT_FROM_UI'));
  assert.ok(bg.includes('UNAUTHORIZED_STATE'), 'no error traces to page');
  const bridge = read('../extension/content-bridge.js');
  assert.ok(bridge.includes('NOT encrypted'), 'honest postMessage note');
  ok('source invariants: gated exposure, modal, honest channel note');
}
console.log(`handshake ${n}/6 PASS`);
