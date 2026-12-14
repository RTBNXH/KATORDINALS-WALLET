// Extension UI: onboarding + the only confirmation/consent surface.
// All request fields rendered via textContent only.
const $ = (id) => document.getElementById(id);
const send = (msg) => new Promise((resolve) =>
  chrome.runtime.sendMessage(msg, (r) =>
    resolve(chrome.runtime.lastError ? { ok: false, error: 'UNAUTHORIZED' } : r)));
let currentRequestId = null;
let currentConsentId = null;

async function refresh() {
  const r = await send({ type: 'KAT_UI_STATE' });
  if (!r || !r.ok) { $('status').textContent = 'Locked. UNAUTHORIZED.'; return; }
  const s = r.result;
  $('status').textContent = s.unlocked
    ? 'Unlocked (test wallet). Auto-locks in 5 minutes.'
    : s.hasWallet ? 'Locked. Enter passphrase to unlock.'
    : 'No wallet yet. Create or restore a test wallet.';
  $('onboard').hidden = s.unlocked;
  $('onboard-title').textContent = s.hasWallet ? 'Unlock test wallet' : 'Create test wallet';
  $('create').hidden = s.hasWallet;
  $('restore').hidden = s.hasWallet;
  $('pass2-row').hidden = s.hasWallet;
  $('unlock').hidden = !s.hasWallet;
  const consent = s.pendingConsents && s.pendingConsents[0];
  if (consent) {
    currentConsentId = consent.consentId;
    $('perm-origin').textContent = String(consent.prompt.origin);
    $('perm-chains').textContent = consent.prompt.chains.join(', ');
    $('perm-warning').textContent = String(consent.prompt.warning);
    $('permission').hidden = false;
  } else { currentConsentId = null; $('permission').hidden = true; }
  const sign = s.pendingSigns && s.pendingSigns[0];
  if (sign) {
    currentRequestId = sign.requestId;
    $('summary').textContent = 'Origin: ' + sign.origin + '\n' + sign.summary;
    $('prompt').hidden = false;
  } else { currentRequestId = null; $('prompt').hidden = true; }
}
function passphraseOk() {
  const p = $('pass').value;
  if (p.length < 12) { $('status').textContent = 'Passphrase needs 12+ characters.'; return null; }
  return p;
}
$('create').addEventListener('click', async () => {
  const p = passphraseOk(); if (!p) return;
  if (p !== $('pass2').value) { $('status').textContent = 'Passphrases do not match.'; return; }
  $('status').textContent = 'Creating… (key derivation takes a moment)';
  const r = await send({ type: 'KAT_UI_CREATE', passphrase: p });
  $('pass').value = ''; $('pass2').value = '';
  if (r && r.ok) {
    $('recovery-out').hidden = false;
    $('recovery-out').textContent =
      'WRITE THIS TEST RECOVERY CODE DOWN NOW (shown once):\n' + r.result.recoveryCode;
  } else $('status').textContent = 'Create failed closed: ' + ((r && r.error) || 'UNAUTHORIZED');
  refresh();
});
$('restore').addEventListener('click', async () => {
  const p = passphraseOk(); if (!p) return;
  if ($('restore-row').hidden) { $('restore-row').hidden = false; $('status').textContent = 'Paste recovery code, then tap Restore again.'; return; }
  $('status').textContent = 'Restoring…';
  const r = await send({ type: 'KAT_UI_RESTORE', passphrase: p, recoveryCode: $('recovery').value });
  $('pass').value = ''; $('recovery').value = '';
  if (!r || !r.ok) $('status').textContent = 'Restore failed closed: ' + ((r && r.error) || 'UNAUTHORIZED');
  refresh();
});
$('unlock').addEventListener('click', async () => {
  const p = passphraseOk(); if (!p) return;
  $('status').textContent = 'Unlocking…';
  const r = await send({ type: 'KAT_UI_UNLOCK', passphrase: p });
  $('pass').value = '';
  if (!r || !r.ok) $('status').textContent = 'Unlock failed closed.';
  refresh();
});
$('approve').addEventListener('click', async () => {
  if (currentRequestId) await send({ type: 'KAT_CONFIRM_FROM_UI', requestId: currentRequestId, userApproved: true });
  refresh();
});
$('reject').addEventListener('click', async () => {
  if (currentRequestId) await send({ type: 'KAT_CONFIRM_FROM_UI', requestId: currentRequestId, userApproved: false });
  refresh();
});
$('perm-approve').addEventListener('click', async () => {
  if (currentConsentId) await send({ type: 'KAT_CONSENT_FROM_UI', consentId: currentConsentId, userApproved: true });
  refresh();
});
$('perm-reject').addEventListener('click', async () => {
  if (currentConsentId) await send({ type: 'KAT_CONSENT_FROM_UI', consentId: currentConsentId, userApproved: false });
  refresh();
});
$('lock').addEventListener('click', async () => { await send({ type: 'KAT_LOCK' }); refresh(); });
refresh();
setInterval(refresh, 1500);
