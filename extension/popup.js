// Extension UI: the only confirmation/consent surface. All request fields
// rendered via textContent only (origin/chains/PSBT verbatim, no HTML sink).
let currentRequestId = null;
let currentConsentId = null;
const $ = (id) => document.getElementById(id);
function decide(userApproved) {
  if (!currentRequestId) return;
  chrome.runtime.sendMessage({ type: 'KAT_CONFIRM_FROM_UI', requestId: currentRequestId, userApproved }, () => {
    currentRequestId = null; $('prompt').hidden = true;
  });
}
function decideConsent(userApproved) {
  if (!currentConsentId) return;
  chrome.runtime.sendMessage({ type: 'KAT_CONSENT_FROM_UI', consentId: currentConsentId, userApproved }, () => {
    currentConsentId = null; $('permission').hidden = true;
  });
}
$('approve').addEventListener('click', () => decide(true));
$('reject').addEventListener('click', () => decide(false));
$('perm-approve').addEventListener('click', () => decideConsent(true));
$('perm-reject').addEventListener('click', () => decideConsent(false));
$('lock').addEventListener('click', () => chrome.runtime.sendMessage({ type: 'KAT_LOCK' }));
// Background pushes pending prompts here in full build; scaffold keeps the
// rendering path textContent-only (no HTML-string injection anywhere).
window.__katShowPrompt = (requestId, summary) => {
  currentRequestId = requestId;
  $('summary').textContent = String(summary);
  $('prompt').hidden = false;
};
window.__katShowPermission = (consentId, prompt) => {
  currentConsentId = consentId;
  $('perm-origin').textContent = String(prompt.origin);
  $('perm-chains').textContent = prompt.chains.join(', ');
  $('perm-psbt').textContent = prompt.psbt
    ? `summary: ${prompt.psbt.summary}\nrecipient: ${prompt.psbt.recipient}\namount: ${prompt.psbt.amount}\nfee: ${prompt.psbt.fee ?? 'UNKNOWN'}\ninputs: ${prompt.psbt.inputs ?? 'UNKNOWN'} outputs: ${prompt.psbt.outputs ?? 'UNKNOWN'}`
    : 'connect only — no PSBT in this request';
  $('perm-warning').textContent = String(prompt.warning);
  $('permission').hidden = false;
};
