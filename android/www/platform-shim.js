// chrome.* shim for desktop/Android shells. Fail-closed: only UI message
// types from this same page are dispatched; no provider injection.
(function(){
  const listeners=[];
  const store={
    async get(key){ const o={}; const keys=Array.isArray(key)?key:[key];
      for(const k of keys){ const v=localStorage.getItem("kat:"+k);
        if(v!==null) o[k]=JSON.parse(v); } return o; },
    async set(obj){ for(const [k,v] of Object.entries(obj))
      localStorage.setItem("kat:"+k, JSON.stringify(v)); },
    async remove(key){ for(const k of (Array.isArray(key)?key:[key]))
      localStorage.removeItem("kat:"+k); },
  };
  window.chrome={
    runtime:{ id:"katordinals-shell", lastError:null,
      onMessage:{ addListener(fn){ listeners.push(fn); } },
      sendMessage(msg, cb){
        const sender={ id:"katordinals-shell", url:location.href, frameId:0 };
        let done=false;
        const sendResponse=(r)=>{ if(!done){done=true; cb&&cb(r);} };
        for(const fn of listeners) fn(msg, sender, sendResponse);
        setTimeout(()=>sendResponse({ok:false,error:"NO_HANDLER"}), 10000);
      } },
    storage:{ local:store, session:store },
    tabs:{ sendMessage(){ return Promise.reject(new Error("no tabs in shell")); },
           query(){ return Promise.resolve([]); } },
  };
})();
