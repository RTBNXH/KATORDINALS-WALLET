// Build shared desktop/Android www bundle from extension UI + core.
// Pre-audit testnet/regtest scaffold: vault logic runs in-page behind a
// chrome.* shim (storage.local -> localStorage). Final desktop vault moves
// behind the Rust command boundary; Android behind Keystore plugin.
import { cpSync, mkdirSync, readFileSync, writeFileSync, rmSync } from "node:fs";
const root = new URL("..", import.meta.url).pathname;
for (const target of ["desktop/www", "android/www"]) {
  const out = root + target;
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out + "/extension/src", { recursive: true });
  mkdirSync(out + "/core/src", { recursive: true });
  mkdirSync(out + "/hal/src", { recursive: true });
  for (const f of ["popup.html","popup.css","popup.js","background.js"])
    cpSync(root+"extension/"+f, out+"/extension/"+f);
  cpSync(root+"extension/src", out+"/extension/src", { recursive: true });
  cpSync(root+"extension/icons", out+"/extension/icons", { recursive: true });
  cpSync(root+"core/src", out+"/core/src", { recursive: true });
  cpSync(root+"hal/src", out+"/hal/src", { recursive: true });
  let html = readFileSync(out+"/extension/popup.html","utf8");
  html = html.replace("</body>",
    '<script src="../platform-shim.js"></script>' +
    '<script type="module" src="background.js"></script></body>');
  // popup.js script tag already present; shim must load first
  html = html.replace('<script src="../platform-shim.js"></script>','');
  html = html.replace(/<script[^>]*popup\.js[^>]*><\/script>/,
    '<script src="../platform-shim.js"></script>$&');
  if (target === "desktop/www") {
    // Desktop expanded view: layout-only stylesheet, same DOM/vault.
    cpSync(root+"desktop/expanded.css", out+"/extension/expanded.css");
    cpSync(root+"desktop/desktop-connect.js", out+"/extension/desktop-connect.js");
    html = html.replace("</body>", '<script src="desktop-connect.js"></script></body>');
    html = html.replace('<link rel="stylesheet" href="popup.css">',
      '<link rel="stylesheet" href="popup.css">' +
      '<link rel="stylesheet" href="expanded.css">');
  }
  writeFileSync(out+"/extension/popup.html", html);
  writeFileSync(out+"/index.html",
    '<!doctype html><meta charset="utf-8"><title>KATORDINALS WALLET</title>' +
    '<script>location.replace("extension/popup.html")</script>');
  writeFileSync(out+"/platform-shim.js", String.raw`// chrome.* shim for desktop/Android shells. Fail-closed: only UI message
// types from this same page are dispatched; no provider injection.
(function(){
  const listeners=[];
  // Local vs session stores are SEPARATE namespaces: lockVault clears
  // storage.session on every lock and must never wipe the vault blob
  // in storage.local. Session data is memory-only in the shell.
  const makeStore=(prefix,persist)=>{
    const mem=new Map();
    return {
      async get(key){ const o={}; const keys=Array.isArray(key)?key:[key];
        for(const k of keys){ const v=persist?localStorage.getItem(prefix+k)
          :(mem.has(k)?mem.get(k):null);
          if(v!==null&&v!==undefined) o[k]=JSON.parse(v); } return o; },
      async set(obj){ for(const [k,v] of Object.entries(obj)){
        if(persist) localStorage.setItem(prefix+k, JSON.stringify(v));
        else mem.set(k, JSON.stringify(v)); } },
      async remove(key){ for(const k of (Array.isArray(key)?key:[key])){
        if(persist) localStorage.removeItem(prefix+k); else mem.delete(k); } },
      async clear(){ if(persist){ for(const k of Object.keys(localStorage))
          if(k.startsWith(prefix)) localStorage.removeItem(k); } else mem.clear(); },
      async setAccessLevel(){},
    };
  };
  const store=makeStore("kat:",true);
  const sessionStore=makeStore("kat-session:",false);
  // No chrome.alarms / chrome.idle in the shell by design: auto-lock
  // runs on the background 5s heartbeat + popup visibilitychange.
  window.chrome={
    runtime:{ id:"katordinals-shell", lastError:null,
      getURL:(path)=>new URL(path,location.href).href,
      connect:()=>({ name:"kat-ui", onDisconnect:{ addListener(){} },
        onMessage:{ addListener(){} }, postMessage(){}, disconnect(){} }),
      onMessage:{ addListener(fn){ listeners.push(fn); } },
      sendMessage(msg, cb){
        const sender={ id:"katordinals-shell", url:location.href, frameId:0 };
        let done=false;
        const sendResponse=(r)=>{ if(!done){done=true; cb&&cb(r);} };
        for(const fn of listeners) fn(msg, sender, sendResponse);
        setTimeout(()=>sendResponse({ok:false,error:"NO_HANDLER"}), 10000);
      } },
    storage:{ local:store, session:sessionStore },
    tabs:{ sendMessage(){ return Promise.reject(new Error("no tabs in shell")); },
           query(){ return Promise.resolve([]); } },
  };
})();
`);
  console.log("built", target);
}
