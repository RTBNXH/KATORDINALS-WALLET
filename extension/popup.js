// Extension UI: the only confirmation surface. Summary rendered via textContent only.
let currentRequestId = null;
const $ = (id) => document.getElementById(id);
function decide(userApproved) {
  if (!currentRequestId) return;
  chrome.runtime.sendMessage({ type: 'KAT_CONFIRM_FROM_UI', requestId: currentRequestId, userApproved }, () => {
    currentRequestId = null; $('prompt').hidden = true;
  });
}
$('approve').addEventListener('click', () => decide(true));
$('reject').addEventListener('click', () => decide(false));
$('lock').addEventListener('click', () => chrome.runtime.sendMessage({ type: 'KAT_LOCK' }));
// Background pushes pending request summary here in full build; scaffold keeps
// the rendering path textContent-only (no HTML-string injection anywhere).
window.__katShowPrompt = (requestId, summary) => {
  currentRequestId = requestId;
  $('summary').textContent = String(summary);
  $('prompt').hidden = false;
};
