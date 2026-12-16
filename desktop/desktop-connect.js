// Desktop connect approval overlay (Tauri only).
// Shows the exact requesting origin; Approve returns ONLY the public
// account address + network via loopback callback / copy code.
// No seed, key, or password is read or sent here.
(function () {
  var invoke = window.__TAURI__ && window.__TAURI__.core && window.__TAURI__.core.invoke;
  if (!invoke) return;
  var shownNonce = null;
  function el(id) { return document.getElementById(id); }
  function currentAccount() {
    var a = (el("receive-full") || {}).textContent || "";
    a = a.trim();
    // Testnet default tkat1; bcrt1 regtest explicit. kat1 mainnet rejected.
    return /^(tkat1|bcrt1)[a-z0-9]{10,}$/.test(a) ? a : null;
  }
  function currentNetwork() {
    var v = (el("network-pill") || {}).value || "";
    // Pill values are katTest/katRegtest; katMain/mainnet -> null (blocked).
    if (v === "katRegtest" || v === "regtest") return "regtest";
    if (v === "katTest" || v === "testnet" || v === "") return "testnet";
    return null;
  }
  function overlay(p) {
    var old = el("desktop-connect-overlay");
    if (old) old.remove();
    var box = document.createElement("div");
    box.id = "desktop-connect-overlay";
    box.setAttribute("role", "dialog");
    box.style.cssText = "position:fixed;inset:0;z-index:9999;background:rgba(0,0,0,.8);display:flex;align-items:center;justify-content:center;padding:16px";
    var card = document.createElement("div");
    card.style.cssText = "background:#141414;color:#fff;border:1px solid #7c4a03;border-radius:16px;padding:20px;max-width:440px;width:100%";
    var acct = currentAccount();
    card.innerHTML =
      "<h3 style='margin:0 0 8px'>Connect desktop wallet?</h3>" +
      "<p style='color:#d4d4d4;line-height:1.5'><b id='dc-origin'></b> wants your public account address on <b id='dc-chain'></b>. Testnet/regtest only, no real funds. Your recovery words and keys never leave this app.</p>" +
      "<p id='dc-acct' style='font-family:monospace;word-break:break-all;font-size:12px;color:#a3a3a3'></p>" +
      "<p id='dc-status' aria-live='polite' style='color:#fbbf24;font-size:13px'></p>" +
      "<div style='display:flex;gap:8px;flex-wrap:wrap;margin-top:12px'>" +
      "<button id='dc-approve' style='min-height:44px;padding:10px 16px;border-radius:10px;border:0;background:#f59e0b;color:#000;font-weight:800;cursor:pointer'>Approve</button>" +
      "<button id='dc-reject' style='min-height:44px;padding:10px 16px;border-radius:10px;border:1px solid #444;background:#1a1a1a;color:#fff;font-weight:700;cursor:pointer'>Reject</button></div>" +
      "<div id='dc-code-wrap' hidden style='margin-top:12px'><p style='font-size:13px;color:#a3a3a3'>If the portal does not connect automatically, paste this code there:</p>" +
      "<textarea id='dc-code' readonly rows='4' style='width:100%;background:#0a0a0a;color:#fff;border:1px solid #333;border-radius:10px;padding:8px;font-family:monospace;font-size:11px'></textarea>" +
      "<button id='dc-copy' style='min-height:40px;margin-top:8px;padding:8px 14px;border-radius:10px;border:1px solid #444;background:#1a1a1a;color:#fff;font-weight:700;cursor:pointer'>Copy code</button></div>";
    box.append(card);
    document.body.append(box);
    el("dc-origin").textContent = p.origin;
    el("dc-chain").textContent = p.chain;
    el("dc-acct").textContent = acct ? "Account: " + acct
      : "Unlock or create your wallet first, then Approve enables.";
    el("dc-approve").disabled = !acct || !currentNetwork();
    el("dc-reject").onclick = function () {
      invoke("reject_connect").catch(function () {});
      box.remove(); shownNonce = null;
    };
    el("dc-approve").onclick = async function () {
      var account = currentAccount();
      if (!account || !currentNetwork()) { el("dc-status").textContent = "MAINNET_REJECTED — unlock a KAT Testnet (tkat1) wallet first."; return; }
      try {
        var r = await invoke("approve_connect", { account: account, network: currentNetwork() });
        // Record as a connected site so Settings lists it and
        // Disconnect there revokes it (incl. this desktop session).
        try {
          chrome.runtime.sendMessage({ type: "KAT_UI_RECORD_DESKTOP_SITE",
            origin: p.origin, chains: [p.chain] }, function () {});
        } catch (e) { /* list is best-effort; portal disconnect still clears */ }
        el("dc-status").textContent = "Approved — portal should connect automatically. Keep this app open a few seconds. Disconnect anytime in Settings > Connected sites.";
        el("dc-code-wrap").hidden = false;
        el("dc-code").value = r.code;
        el("dc-approve").disabled = true;
        el("dc-copy").onclick = function () {
          navigator.clipboard && navigator.clipboard.writeText(r.code);
          el("dc-status").textContent = "Code copied — paste it in the portal.";
        };
      } catch (e) {
        el("dc-status").textContent = "Failed closed: " + String(e);
      }
    };
  }
  async function poll() {
    try {
      var p = await invoke("get_pending_connect");
      if (p && p.nonce !== shownNonce) { shownNonce = p.nonce; overlay(p); }
    } catch (e) { /* fail closed, no overlay */ }
  }
  poll();
  setInterval(poll, 1500);
})();
