// KATORDINALS popup: real BIP39/BIP86 KAT setup + dashboard/settings.
// Secrets exist only in this extension page during setup/view, or in the
// background vault. Nothing secret is logged or sent to a web page.
import { generateMnemonic, validateMnemonic, normalizeMnemonic, katAddressesForMnemonic, parseKatPath } from './src/kat-core.js';
import { bootRoute } from './src/vault-lifecycle.js';
const $=(id)=>document.getElementById(id);
const send=(msg)=>new Promise((resolve)=>chrome.runtime.sendMessage(msg,(r)=>resolve(chrome.runtime.lastError?{ok:false,error:'UNAUTHORIZED'}:r)));
let state=null, screen='welcome', currentRequestId=null, currentConsentId=null;
let draftPhrase='', verifyPositions=[], selectedNetwork='katTest', importMode='phrase', discoveryStart=0;
const trunc=(a)=>a&&a.length>18?a.slice(0,10)+'…'+a.slice(-6):(a||'UNKNOWN');
function setStatus(t){$('status').textContent=t;}
function show(name){
  screen=name;
  for(const s of ['welcome','unlock','create','import','dashboard','settings']) $('screen-'+s).hidden=s!==name;
  $('bottom-nav').hidden=!(state?.unlocked&&['dashboard','settings'].includes(name));
  document.querySelectorAll('[data-nav]').forEach(b=>b.classList.toggle('on',b.dataset.nav===name));
}
function passwordScore(p){
  let score=0; if(p.length>=12)score++; if(p.length>=16)score++;
  if(/[a-z]/.test(p)&&/[A-Z]/.test(p))score++; if(/\d/.test(p))score++; if(/[^A-Za-z0-9]/.test(p))score++;
  return score;
}
function renderStrength(){
  const p=$('create-pass').value,score=passwordScore(p);
  $('strength-bar').style.width=(score*20)+'%';
  $('strength-bar').style.background=score<2?'#ef4444':score<4?'#f59e0b':'#10b981';
  $('strength-text').textContent=p.length<12?'Use at least 12 characters.':score<3?'Okay — longer and more varied is stronger.':'Strong local password.';
}
function validPassword(pass,confirm,ack){
  if(pass.length<12){setStatus('Password needs 12+ characters.');return false;}
  if(pass!==confirm){setStatus('Passwords do not match.');return false;}
  if(!ack){setStatus('Confirm you understand the password is local-only.');return false;}
  return true;
}
function phraseGrid(el,phrase){
  el.replaceChildren(...phrase.split(' ').map((w,i)=>{
    const s=document.createElement('span');const b=document.createElement('b');b.textContent=(i+1)+'.';
    s.append(b,document.createTextNode(w));return s;
  }));
}
async function renderAddressOptions(){
  const addrs=await katAddressesForMnemonic(draftPhrase,{account:0});
  const labels={katTest:'Taproot Testnet (tkat1…) — default',katRegtest:'Taproot Regtest — local development only'};
  $('address-options').replaceChildren(...Object.entries(addrs).map(([id,v])=>{
    const b=document.createElement('button');b.type='button';b.className='option'+(id===selectedNetwork?' selected':'');
    const title=document.createElement('b');title.textContent=labels[id];
    const addr=document.createElement('span');addr.className='mono';addr.textContent=v.address+' · '+v.path;
    b.append(title,addr);b.onclick=()=>{selectedNetwork=id;renderAddressOptions();};return b;
  }));
}
function createStep(n){
  $('create-step-label').textContent=`Create · Step ${n} of 5`;
  for(let i=1;i<=5;i++) $('create-step-'+i).hidden=i!==n;
}
function renderDashboard(){
  const w=state?.wallet; if(!w)return;
  $('account-pill').textContent=`Wallet 1 / Account ${(w.account??0)+1}${w.kind==='legacy-recovery-code'?' · Legacy':''}`;
  const net=['katTest','katRegtest'].includes(w.network)?w.network:'katTest'; // legacy katMain coerced to testnet
  $('network-pill').value=net; $('settings-network').value=net;
  $('settings-account').value=String(Math.min(w.account??0,2));
  const addr=w.addresses?.[net]||w.addresses?.katTest||'UNKNOWN';
  $('dash-address').textContent=trunc(addr); $('receive-full').textContent=addr;
  $('settings-address').textContent=addr+' · '+(w.path||'');
}
function renderSignBreakdown(b){
  const box=$('sign-breakdown');box.replaceChildren();
  const warn=$('sign-warning');warn.hidden=true;warn.textContent='';
  if(!b)return;
  const div=document.createElement('div');div.className='breakdown';
  const line=(label,text)=>{const l=document.createElement('p');l.className='label';l.textContent=label;
    const v=document.createElement('p');v.className='mono';v.textContent=text;div.append(l,v);};
  line('Chain',String(b.chainId));
  line('You send',b.outputs.map(o=>o.amountSat+' sat → '+o.address).join('\n'));
  line('Inputs',b.inputs.length+' UTXO(s) totalling '+b.inSumSat+' sat');
  line('Network fee',b.feeSat+' sat');
  box.append(div);
  if(b.protectedInputCount>0){
    warn.hidden=false;
    warn.textContent='WARNING: '+b.protectedInputCount+' inscribed/locked UTXO(s) are included as inputs. Signing spends the collectible UTXO — reject unless you mean to move it.';
  }
}
let connectedSitesJson='';
// Desktop shell: also clear the Rust desktop-connect session
// (pending + loopback result) so disconnect kills that mode too.
async function clearDesktopConnect(){
  try{await window.__TAURI__?.core?.invoke('disconnect_connect');}catch{/* extension: no Tauri */}
}
async function disconnectSite(origin){
  const r=await send({type:'KAT_UI_DISCONNECT_SITE',origin});
  await clearDesktopConnect();
  connectedSitesJson='';await refresh();
  setStatus(r?.ok?`Disconnected ${origin}. It must reconnect with your approval.`:'Disconnect failed closed.');
}
async function disconnectAllSites(){
  const r=await send({type:'KAT_UI_DISCONNECT_ALL'});
  await clearDesktopConnect();
  connectedSitesJson='';await refresh();
  setStatus(r?.ok?'All sites disconnected. They must reconnect with your approval.':'Disconnect failed closed.');
}
function renderSitesInto(box,sites){
  if(!box)return;
  if(!sites.length){const p=document.createElement('p');p.className='hint';
    p.textContent='No sites connected. Sites you approve appear here and stay listed while locked; disconnecting revokes them.';
    box.replaceChildren(p);return;}
  box.replaceChildren(...sites.map(site=>{
    const div=document.createElement('div');div.className='option';
    const b=document.createElement('b');b.textContent=site.origin;
    const span=document.createElement('span');
    span.textContent=(site.chains||[]).join(', ')+(site.lastConnectedAt?' · last connected '+new Date(site.lastConnectedAt).toLocaleString():'');
    const btn=document.createElement('button');btn.className='secondary';btn.textContent='Disconnect';
    btn.onclick=()=>disconnectSite(site.origin);
    div.append(b,span,btn);return div;
  }));
}
function renderConnectedSites(){
  const sites=state?.connectedSites||[];
  const json=JSON.stringify(sites);
  if(json===connectedSitesJson)return;
  connectedSitesJson=json;
  renderSitesInto($('connected-sites'),sites);
  renderSitesInto($('connected-sites-locked'),sites);
}
function renderSecurity(){
  const sel=$('settings-autolock');
  const val=String(state.autoLockMinutes??15);
  if(document.activeElement!==sel)sel.value=val;
  $('autolock-never-warning').hidden=sel.value!=='never';
  $('autolock-status').textContent='Auto-lock: '+(state.autoLockLabel||val)
    +(state.autoLockDeadline?' · locks at '+new Date(state.autoLockDeadline).toLocaleTimeString():'');
  renderConnectedSites();
}
async function refresh(){
  // Mount/poll queries sanitized public state only; the background
  // validates the session timestamp first and locks if expired.
  const r=await send({type:'KAT_UI_STATE'});
  if(!r?.ok){setStatus('Locked. UNAUTHORIZED.');return;}
  state=r.result;
  renderConnectedSites(); // locked too: revocation needs no unlock
  $('create-replace-row').hidden=!state.hasWallet;
  $('import-replace-row').hidden=!state.hasWallet;
  $('lock-now').hidden=!state.unlocked;
  const pending=state.pendingRequestCount||0;
  $('pending-badge').hidden=!(pending>0&&!state.unlocked);
  if(pending>0)$('pending-badge').textContent=pending+' Pending Request'+(pending===1?'':'s')
    +' waiting — unlock to review: '+(state.pendingRequests||[]).map(x=>x.kind+' from '+x.origin).join('; ');
  const route=state.route||bootRoute({hasVault:state.hasWallet,unlocked:state.unlocked});
  if(state.unlocked){
    setStatus('Unlocked. Auto-lock: '+(state.autoLockLabel||'After 15 minutes idle')+'. Balance 0.00000000 KAT testnet (starting balance — gateway not connected).');
    renderDashboard();renderSecurity();
    if(['welcome','unlock','create','import'].includes(screen)) show('dashboard');
  }else if(screen==='dashboard'||screen==='settings'){
    show(route==='onboarding'?'welcome':'unlock');
    setStatus(state.hasWallet?'Locked. Enter password to unlock.':'No wallet yet. Create or import one.');
  }else if(screen==='welcome'||screen==='unlock'){
    show(route==='onboarding'?'welcome':'unlock');
    setStatus(state.hasWallet?'Locked. Enter password to unlock.':'No wallet yet. Create or import one.');
  }
  const consent=state.pendingConsents?.[0];
  if(consent){currentConsentId=consent.consentId;
    $('perm-origin').textContent=String(consent.prompt.origin);
    try{$('perm-host').textContent=new URL(consent.prompt.origin).hostname;}catch{$('perm-host').textContent=String(consent.prompt.origin);}
    $('perm-chains').textContent=consent.prompt.chains.join(', ');$('perm-warning').textContent=String(consent.prompt.warning);
    $('permission').hidden=false;}
  else{currentConsentId=null;$('permission').hidden=true;}
  const sign=state.pendingSigns?.[0];
  if(sign){currentRequestId=sign.requestId;
    $('sign-origin').textContent=String(sign.origin);
    $('summary').textContent='Origin: '+sign.origin+'\n'+sign.summary;
    renderSignBreakdown(sign.breakdown);
    $('prompt').hidden=false;}
  else{currentRequestId=null;$('prompt').hidden=true;}
}
$('welcome-create').onclick=()=>{show('create');createStep(1);};
$('welcome-import').onclick=()=>show('import');
$('unlock-import').onclick=()=>show('import');
document.querySelectorAll('.back-home').forEach(b=>b.onclick=()=>show(state?.hasWallet?'unlock':'welcome'));
$('create-pass').addEventListener('input',renderStrength);
$('create-next-1').onclick=async()=>{
  if(!validPassword($('create-pass').value,$('create-pass2').value,$('create-local-ack').checked))return;
  draftPhrase=await generateMnemonic();
  phraseGrid($('phrase-grid'),draftPhrase);$('phrase-grid').classList.add('blurred');$('phrase-reveal').textContent='Reveal';
  createStep(2);setStatus('Save the 12 words offline before continuing.');
};
$('phrase-reveal').onclick=()=>{
  const hidden=$('phrase-grid').classList.toggle('blurred');
  $('phrase-reveal').textContent=hidden?'Reveal':'Hide';
};
$('phrase-copy').onclick=async()=>{try{await navigator.clipboard.writeText(draftPhrase);setStatus('Phrase copied. Paste it only into your offline backup.');}catch{setStatus('Copy failed — write the words down.');}};
$('create-next-2').onclick=()=>{
  const picks=new Set();while(picks.size<3)picks.add(Math.floor(Math.random()*12));
  verifyPositions=[...picks].sort((a,b)=>a-b);
  $('verify-prompt').textContent='Enter words '+verifyPositions.map(i=>'#'+(i+1)).join(', ')+' from your backup.';
  $('verify-inputs').replaceChildren(...verifyPositions.map(i=>{
    const label=document.createElement('label');label.textContent='Word #'+(i+1);
    const input=document.createElement('input');input.className='verify-word';input.autocomplete='off';input.spellcheck=false;
    label.append(input);return label;
  }));
  createStep(3);
};
$('create-next-3').onclick=async()=>{
  const words=draftPhrase.split(' ');
  const answers=[...document.querySelectorAll('.verify-word')].map(i=>i.value.trim().toLowerCase());
  if(!verifyPositions.every((pos,i)=>answers[i]===words[pos])){setStatus('Those words do not match. Check your written backup.');return;}
  await renderAddressOptions();createStep(4);
};
$('create-next-4').onclick=()=>createStep(5);
$('create-finish').onclick=async()=>{
  if(![...document.querySelectorAll('.safety')].every(x=>x.checked)){setStatus('Complete every safety acknowledgement.');return;}
  if(state?.hasWallet&&!$('create-replace').checked){setStatus('Confirm replacement of the existing wallet.');return;}
  setStatus('Creating encrypted vault…');
  const r=await send({type:'KAT_UI_CREATE',passphrase:$('create-pass').value,mnemonic:draftPhrase,
    account:0,network:selectedNetwork,replaceExisting:!!state?.hasWallet});
  draftPhrase='';$('phrase-grid').replaceChildren();$('create-pass').value='';$('create-pass2').value='';
  if(!r?.ok){setStatus('Create failed closed: '+(r?.error||'UNAUTHORIZED'));return;}
  setStatus('Wallet created.');await refresh();show('dashboard');
};
function setImportMode(mode){
  importMode=mode;
  for(const m of ['phrase','key','legacy']){
    $('import-'+m+'-pane').hidden=m!==mode;
    $('import-tab-'+m).classList.toggle('on',m===mode);
  }
}
$('import-tab-phrase').onclick=()=>setImportMode('phrase');
$('import-tab-key').onclick=()=>setImportMode('key');
$('import-tab-legacy').onclick=()=>setImportMode('legacy');
$('import-preset').onchange=()=>{
  if($('import-preset').value==='kat')$('import-path').value="m/86'/3001'/0'/0/0";
};
async function renderDiscovery(){
  const phrase=normalizeMnemonic($('import-phrase').value);
  if(!(await validateMnemonic(phrase))){setStatus('Enter a valid 12 or 24-word recovery phrase.');return;}
  let parsed;try{parsed=parseKatPath($('import-path').value);}catch(e){setStatus(e.message);return;}
  const network=$('import-network').value;
  const rows=[];
  for(let i=0;i<3;i++){
    const account=discoveryStart+i;
    const path=`m/86'/3001'/${account}'/${parsed.change}/${parsed.index}`;
    const addrs=await katAddressesForMnemonic(phrase,{passphrase:$('import-bip39-pass').value,account,path});
    const div=document.createElement('div');div.className='option';
    const b=document.createElement('b');b.textContent='Account '+(account+1)+' · 0.00000000 KAT testnet';
    const s=document.createElement('span');s.className='mono';s.textContent=addrs[network].address+' · '+path;
    const choose=document.createElement('button');choose.className='secondary';choose.textContent='Use Account '+(account+1);
    choose.onclick=()=>{$('import-path').value=path;setStatus('Selected Account '+(account+1)+'.');renderDiscovery();};
    div.append(b,s,choose);rows.push(div);
  }
  $('discovery').replaceChildren(...rows);$('import-scan-more').hidden=false;
  setStatus('Account previews derived locally. Starting balance 0.00000000 KAT testnet without a gateway.');
}
$('import-discover').onclick=()=>{discoveryStart=0;renderDiscovery();};
$('import-scan-more').onclick=()=>{discoveryStart+=3;renderDiscovery();};
$('import-finish').onclick=async()=>{
  if(!validPassword($('import-pass').value,$('import-pass2').value,$('import-local-ack').checked))return;
  if(state?.hasWallet&&!$('import-replace').checked){setStatus('Confirm replacement of the existing wallet.');return;}
  let r;
  if(importMode==='legacy'){
    r=await send({type:'KAT_UI_RESTORE',passphrase:$('import-pass').value,recoveryCode:$('legacy-code').value,replaceExisting:!!state?.hasWallet});
  }else if(importMode==='key'){
    setStatus('Private-key import is unavailable until audit.');return;
  }else{
    const phrase=normalizeMnemonic($('import-phrase').value);
    if(!(await validateMnemonic(phrase))){setStatus('Enter a valid 12 or 24-word recovery phrase.');return;}
    let parsed;try{parsed=parseKatPath($('import-path').value);}catch(e){setStatus(e.message);return;}
    r=await send({type:'KAT_UI_IMPORT',passphrase:$('import-pass').value,mnemonic:phrase,
      bip39Passphrase:$('import-bip39-pass').value,account:parsed.account,path:parsed.path,
      network:$('import-network').value,replaceExisting:!!state?.hasWallet});
  }
  $('import-phrase').value='';$('import-bip39-pass').value='';$('legacy-code').value='';
  $('import-pass').value='';$('import-pass2').value='';
  if(!r?.ok){setStatus('Import failed closed: '+(r?.error||'UNAUTHORIZED'));return;}
  setStatus('Wallet imported.');await refresh();show('dashboard');
};
$('unlock').onclick=async()=>{
  const r=await send({type:'KAT_UI_UNLOCK',passphrase:$('unlock-pass').value});
  $('unlock-pass').value='';
  if(!r?.ok){setStatus('Unlock failed closed.');return;}
  await refresh();show('dashboard');
};
$('unlock-pass').addEventListener('keydown',e=>{if(e.key==='Enter')$('unlock').click();});
async function applyPrefs(network,account){
  const r=await send({type:'KAT_UI_SET_PREFS',network,account});
  if(!r?.ok){setStatus('Network/account switch failed closed: '+(r?.error||'UNAUTHORIZED'));await refresh();return;}
  setStatus('Network/account updated. dApp sessions were revoked for the switch.');
  await refresh();renderDashboard();
}
$('network-pill').onchange=()=>applyPrefs($('network-pill').value,state?.wallet?.account??0);
$('account-pill').onclick=()=>show('settings');
$('settings-apply').onclick=()=>applyPrefs($('settings-network').value,Number($('settings-account').value));
$('copy-address').onclick=async()=>{
  const addr=state?.wallet?.addresses?.[state.wallet.network];
  try{await navigator.clipboard.writeText(addr);setStatus('Address copied.');}catch{setStatus('Copy failed — open Receive and copy the full address.');}
};
$('dash-address').onclick=()=>{$('receive-full').hidden=false;};
$('quick-receive').onclick=()=>{$('receive-full').hidden=false;setStatus('Receive address shown. Check the network before sharing it.');};
document.querySelectorAll('.asset-tab').forEach(b=>b.onclick=()=>{
  document.querySelectorAll('.asset-tab').forEach(x=>x.classList.toggle('on',x===b));
  $('asset-panel').textContent=b.dataset.tab==='tokens'
    ?'0.00000000 KAT testnet starting balance — gateway not connected, no amount beyond zero claimed.'
    :b.dataset.tab==='collectibles'
    ?'Collectibles UNKNOWN until a KATORDINALS indexer is connected. Protected UTXOs are never spent as plain KAT.'
    :'Activity UNKNOWN until a read-only gateway is connected.';
});
document.querySelectorAll('[data-nav]').forEach(b=>b.onclick=()=>show(b.dataset.nav));
$('view-phrase').onclick=async()=>{
  const r=await send({type:'KAT_UI_VIEW_PHRASE',passphrase:$('view-pass').value});
  $('view-pass').value='';
  if(!r?.ok){setStatus('Phrase view failed closed.');return;}
  const out=$('view-phrase-out');out.hidden=false;
  if(r.result.kind==='bip39')phraseGrid(out,r.result.mnemonic);
  else out.textContent='Legacy recovery code: '+r.result.recoveryCode;
  setStatus('Recovery material shown in the extension only. Hide it when done.');
};
async function lockNow(){await send({type:'KAT_LOCK'});$('view-phrase-out').replaceChildren();$('view-phrase-out').hidden=true;connectedSitesJson='';await refresh();}
$('lock').onclick=lockNow;
$('lock-now').onclick=lockNow;
$('settings-autolock').onchange=async()=>{
  const raw=$('settings-autolock').value;
  $('autolock-never-warning').hidden=raw!=='never';
  const r=await send({type:'KAT_UI_SET_AUTOLOCK',autoLockMinutes:raw==='never'?'never':Number(raw)});
  if(!r?.ok){setStatus('Auto-lock change failed closed: '+(r?.error||'UNAUTHORIZED'));}
  await refresh();
  if(r?.ok)setStatus('Auto-lock set: '+r.result.autoLockLabel+'.');
};
$('disconnect-all').onclick=disconnectAllSites;
$('disconnect-all-locked').onclick=disconnectAllSites;
// Real UI activity extends the session; the background debounces
// touches to one per 5s. State polls above deliberately do not touch.
let lastTouchSent=0;
function noteActivity(){
  const now=Date.now();
  if(!state?.unlocked||now-lastTouchSent<5000)return;
  lastTouchSent=now;send({type:'KAT_UI_TOUCH'});
}
if(typeof document.addEventListener==='function'){
  document.addEventListener('pointerdown',noteActivity);
  document.addEventListener('keydown',noteActivity);
  document.addEventListener('visibilitychange',async()=>{
    if(document.hidden){
      // Shell (no chrome.alarms): 0 = lock when the window hides/closes.
      // Extension: the popup port disconnect below handles close.
      if(state?.unlocked&&state.autoLockMinutes===0&&!(typeof chrome!=='undefined'&&chrome.alarms))await lockNow();
    }else await refresh(); // revalidate timestamp on return
  });
}
// Popup port: background locks on last-window close when auto-lock=0.
try{if(typeof chrome!=='undefined'&&chrome.runtime&&typeof chrome.runtime.connect==='function')chrome.runtime.connect({name:'kat-ui'});}catch{}
$('approve').onclick=async()=>{if(currentRequestId)await send({type:'KAT_CONFIRM_FROM_UI',requestId:currentRequestId,userApproved:true});refresh();};
$('reject').onclick=async()=>{if(currentRequestId)await send({type:'KAT_CONFIRM_FROM_UI',requestId:currentRequestId,userApproved:false});refresh();};
const approvalMode=typeof location!=='undefined'?new URLSearchParams(location.search).get('approval'):null;
async function decideConsent(approved){
  if(currentConsentId)await send({type:'KAT_CONSENT_FROM_UI',consentId:currentConsentId,userApproved:approved});
  await refresh();
  // Approval window: decision made, close so the portal pill is visible.
  if(approvalMode&&!state?.pendingConsents?.length)setTimeout(()=>window.close(),600);
}
$('perm-approve').onclick=()=>decideConsent(true);
$('perm-reject').onclick=()=>decideConsent(false);
refresh();setInterval(refresh,1500);
