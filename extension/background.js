// Background service worker: the ONLY context that may hold keys / sign.
// Page messages arrive via content bridge; confirmation only from extension UI.
import { Vault } from './src/vault.js';

const vault = new Vault();
const AUTO_LOCK_MS = 5 * 60 * 1000;
let lockTimer = null;
function armAutoLock() {
  clearTimeout(lockTimer);
  lockTimer = setTimeout(() => vault.lock(), AUTO_LOCK_MS);
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      const fromExtensionUi = sender.id === chrome.runtime.id && !sender.tab;
      if (msg && msg.type === 'KAT_CONFIRM_FROM_UI') {
        if (!fromExtensionUi) return sendResponse({ ok: false, error: 'CONFIRM_UI_ONLY' });
        armAutoLock();
        return sendResponse(await vault.confirmFromExtensionUi(msg.requestId, { userApproved: msg.userApproved === true }));
      }
      if (msg && msg.type === 'KAT_CANCEL_FROM_UI') {
        if (!fromExtensionUi) return sendResponse({ ok: false, error: 'CANCEL_UI_ONLY' });
        return sendResponse(vault.cancelFromExtensionUi(msg.requestId));
      }
      if (msg && msg.type === 'KAT_LOCK') {
        if (!fromExtensionUi) return sendResponse({ ok: false, error: 'LOCK_UI_ONLY' });
        return sendResponse(vault.lock());
      }
      // Page-originated request: derive origin from sender, never from message body.
      const senderOrigin = sender.origin || (sender.url ? new URL(sender.url).origin : null);
      let topOrigin;
      try { topOrigin = sender.tab?.url ? new URL(sender.tab.url).origin : undefined; } catch { topOrigin = 'invalid'; }
      const result = await vault.handlePageMessage(msg, {
        origin: senderOrigin,
        topOrigin,
        frameId: sender.frameId,
        embedded: sender.frameId !== 0,
      });
      sendResponse(result);
    } catch {
      sendResponse({ ok: false, error: 'VAULT_INTERNAL_FAIL_CLOSED' });
    }
  })();
  return true; // async response
});

// Production unlock (passphrase -> KDF -> decrypt keystore in-memory only) is
// design-gated pending external audit. No key generation/persistence in scaffold.
