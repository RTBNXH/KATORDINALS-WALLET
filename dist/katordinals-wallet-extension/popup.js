// KATORDINALS popup: real BIP39/BIP86 KAT setup + dashboard/settings.
// Secrets exist only in this extension page during setup/view, or in the
// background vault. Nothing secret is logged or sent to a web page.
import { generateMnemonic, validateMnemonic, normalizeMnemonic, diagnoseMnemonic, katAddressesForMnemonic, parseKatPath, parseBip86Path, bip86Path, walletNetworkAddresses } from './src/kat-core.js';
import { buildRestorePreview } from './src/restore-accounts.js';
import { bootRoute } from './src/vault-lifecycle.js';
import { fetchGatewayState, fetchGatewayPortfolio, fetchGatewayList, formatKat } from './src/gateway.js';
import { UI_NETWORKS, uiNetwork, normalizeUiNetwork } from './src/networks.js';
import { fetchEsploraAddressState, fetchEsploraFeeEstimates } from './src/esplora.js';
import qrcode from './src/qrcode.js';
import { fetchInscriptionContent, sandboxHtml, classifyContent, runePreview }
  from './src/preview.js';
import { formatRuneDisplayAmount } from './src/transfer.js';
import { assertSendAllowed, buildAssetInventory } from './src/assets.js';
const $=(id)=>document.getElementById(id);
const send=(msg)=>new Promise((resolve)=>chrome.runtime.sendMessage(msg,(r)=>resolve(chrome.runtime.lastError?{ok:false,error:'UNAUTHORIZED'}:r)));
let state=null, screen='welcome', currentRequestId=null, currentConsentId=null;
let restoreSelection=null, restorePreview=null;
let draftPhrase='', verifyPositions=[], selectedNetwork='katTest', importMode='phrase', discoveryStart=0;
const trunc=(a)=>a&&a.length>18?a.slice(0,10)+'…'+a.slice(-6):(a||'UNKNOWN');
function setStatus(t){$('status').textContent=t;}
// Errors must be visible where the button is — the status line sits at
// the top of a long form, so a top-only error reads as "nothing happened".
function formError(id,t,fieldId){
  setStatus(t);
  const box=$(id); if(box){box.textContent=t;box.hidden=false;box.scrollIntoView({block:'nearest'});}
  if(fieldId&&$(fieldId)){$(fieldId).classList.add('field-bad');$(fieldId).focus?.();}
}
function clearFormError(id){const box=$(id);if(box){box.hidden=true;box.textContent='';}
  document.querySelectorAll('.field-bad').forEach(e=>e.classList.remove('field-bad'));}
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
function validPassword(pass,confirm,ack,errId,ids){
  if(pass.length<12){formError(errId,'Password needs 12+ characters — this is a NEW local password you choose now.',ids?.[0]);return false;}
  if(pass!==confirm){formError(errId,'Passwords do not match — retype the same new password in both boxes.',ids?.[1]);return false;}
  if(!ack){formError(errId,'Tick the checkbox: you understand this password is local-only and cannot be recovered.',ids?.[2]);return false;}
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
  // New wallets open on the coin-1 PRIMARY KAT testnet address;
  // the regtest preview keeps the original derivation map.
  const netAddrs=await walletNetworkAddresses(draftPhrase,{account:0});
  addrs.katTest={address:netAddrs.katTestPrimary.address,path:netAddrs.katTestPrimary.path};
  const labels={katTest:'Taproot Testnet (tkat1…) — primary coin 1, default',katRegtest:'Taproot Regtest — local development only'};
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
// --- Network selector (DeWayn 2026-12-26, every surface) ---
// The header pill shows the ACTIVE UI network and opens the Select
// Network modal. prefs.uiNetwork (persisted by the background,
// non-secret) is the source of truth; locked / not-configured
// networks are listed but can never become active.
function activeUiNetwork(){
  return normalizeUiNetwork(state?.prefs?.uiNetwork||state?.wallet?.uiNetwork||'katTest');
}
function drawQr(canvas,text){
  if(!canvas||!text)return;
  try{
    const qr=qrcode(0,'M'); qr.addData(text); qr.make();
    const n=qr.getModuleCount(), cell=Math.max(2,Math.floor(196/(n+2)));
    const size=cell*(n+2);
    canvas.width=size; canvas.height=size;
    const ctx=canvas.getContext('2d');
    ctx.fillStyle='#fff'; ctx.fillRect(0,0,size,size);
    ctx.fillStyle='#000';
    for(let r=0;r<n;r++)for(let c=0;c<n;c++)
      if(qr.isDark(r,c))ctx.fillRect((c+1)*cell,(r+1)*cell,cell,cell);
    canvas.hidden=false;
  }catch{ canvas.hidden=true; }
}
function renderNetworkModal(){
  const list=$('network-list'); if(!list)return;
  const active=activeUiNetwork();
  list.replaceChildren(...UI_NETWORKS.map((n)=>{
    const b=document.createElement('button'); b.type='button';
    b.className='option'+(n.id===active?' selected':'');
    b.disabled=!n.selectable;
    const t=document.createElement('b');
    t.textContent=n.label+(n.id===active?' · ACTIVE':'')
      +(n.status==='locked'?' · NOT LIVE':n.status==='not-configured'?' · NOT CONFIGURED':'');
    const s=document.createElement('span'); s.textContent=n.note;
    b.append(t,s);
    if(n.selectable&&n.id!==active)b.onclick=()=>switchUiNetwork(n.id);
    return b;
  }));
}
async function switchUiNetwork(id){
  // Mid-send switch cancels the draft on the background too; the
  // notice names it instead of silently dropping the send.
  if(pendingSendId){await send({type:'KAT_UI_SEND_CANCEL',sendId:pendingSendId});pendingSendId=null;}
  if(pendingBtcSendId){await send({type:'KAT_UI_BTC_SEND_CANCEL',sendId:pendingBtcSendId});pendingBtcSendId=null;}
  $('send-panel').hidden=true; $('btc-send-panel').hidden=true;
  const r=await send({type:'KAT_UI_SET_UI_NETWORK',uiNetwork:id});
  if(!r?.ok){setStatus('Network switch refused: '+(r?.detail||r?.error||'UNAUTHORIZED'));return;}
  if(state?.prefs)state.prefs.uiNetwork=id;
  if(state?.wallet)state.wallet.uiNetwork=id;
  $('network-modal').hidden=true;
  setStatus('Network: '+uiNetwork(id).label
    +(r.result?.cancelledDrafts?.length?' — in-progress send cancelled by the switch.':''));
  await refresh();
}
// --- KAT account switcher (hotfix 0.5.1) ---
// Both derivations of the seed are always available; the switcher
// picks the ACTIVE one (address, balance, portfolio, signing path).
// The background stores the choice as a prefs override and rebuilds
// the signer — the encrypted material is never rewritten.
async function switchKatAccount(coinType){
  const r=await send({type:'KAT_UI_SET_KAT_ACCOUNT',coinType});
  if(!r?.ok){setStatus('Account switch failed closed: '+(r?.error||'UNAUTHORIZED'));await refresh();return;}
  setStatus(coinType===3001
    ?'KAT account: LEGACY coin 3001 active — sending now signs from '+bip86Path(3001,state?.wallet?.account??0)+'.'
    :'KAT account: PRIMARY coin 1 active — sending now signs from '+bip86Path(1,state?.wallet?.account??0)+'.');
  await refresh();
}
function renderKatAccountSwitch(){
  const coin=state?.wallet?.katCoin;
  for(const id of ['kat-account-switch','settings-kat-account-switch']){
    const box=$(id); if(!box)continue;
    if(!coin){box.replaceChildren();continue;}
    const rows=[
      {coinType:3001,data:coin.legacy,label:'LEGACY coin 3001 — pre-update extension address'},
      {coinType:1,data:coin.primary,label:'PRIMARY coin 1 — new standard'}];
    box.replaceChildren(...rows.map(({coinType,data,label})=>{
      const b=document.createElement('button');b.type='button';
      const active=coin.activeCoinType===coinType;
      b.className='option'+(active?' selected':'');
      const t=document.createElement('b');
      t.textContent=label+(active?' · ACTIVE':'');
      const s=document.createElement('span');s.className='mono';
      s.textContent=(data?.address||'UNKNOWN')+' · '+(data?.path||'');
      b.append(t,s);
      if(!active)b.onclick=()=>switchKatAccount(coinType);
      return b;
    }));
  }
}
function renderDashboard(){
  const w=state?.wallet; if(!w)return;
  $('account-pill').textContent=`Wallet 1 / Account ${(w.account??0)+1}${w.kind==='legacy-recovery-code'?' · Legacy':''}`;
  const net=['katTest','katRegtest'].includes(w.network)?w.network:'katTest'; // legacy katMain coerced to testnet
  $('settings-network').value=net;
  $('settings-account').value=String(Math.min(w.account??0,2));
  const addr=w.addresses?.[net]||w.addresses?.katTest||'UNKNOWN';
  $('dash-address').textContent=trunc(addr); $('receive-full').textContent=addr;
  $('settings-address').textContent=addr+' · '+(w.path||'');
  // Network selector state: pill label + which view is visible.
  const ui=activeUiNetwork();
  $('network-pill').textContent=uiNetwork(ui).label+' ▾';
  $('kat-view').hidden=ui!=='katTest';
  $('btc-view').hidden=ui!=='btcTest';
  // Coin-type label: primary coin 1 vs legacy 3001, never silent.
  const coin=w.katCoin;
  const coinText=coin
    ?(coin.activeCoinType===1
      ?'KAT address: PRIMARY coin 1 · '+coin.primary.path
        +' · Legacy coin 3001 address also derived: '+trunc(coin.legacy.address)
        +' — switch accounts below or in Settings.'
      :'KAT address: LEGACY coin 3001 · '+coin.legacy.path
        +' (this vault predates coin 1 — kept, labelled, not switched)'
        +' · Primary coin 1 address: '+trunc(coin.primary.address)
        +' — switch accounts below or in Settings.')
    :'';
  const cn=$('kat-coin-note'); if(cn){cn.hidden=!coinText;cn.textContent=coinText;}
  const scn=$('settings-coin-note'); if(scn)scn.textContent=coinText;
  renderKatAccountSwitch();
  const btcAddr=w.btcTest?.address||'UNKNOWN';
  $('btc-address').textContent=trunc(btcAddr); $('btc-receive-full').textContent=btcAddr;
  if(ui==='btcTest')refreshBtc();
}
// Live testnet balance/height/mempool from the read-only gateway,
// discovered via the portal's KAT_GATEWAY (tunnel host changes on
// desktop restart). UNKNOWN/offline on any failure — never a
// hardcoded or invented amount. Polls ~15s while unlocked.
let gatewayState=null,gatewayInFlight=false,gatewayLastFetch=0,gatewayAddress=null;
let gatewayListState=null,gatewayListInFlight=false,gatewayListLastFetch=0;
let portfolioState=null,portfolioInFlight=false,pendingSendId=null;
function renderGateway(){
  const bal=$('dash-balance'),label=$('dash-balance-label'),line=$('dash-gateway-status');
  if(!bal||!label||!line)return;
  const g=gatewayState;
  const height=g&&g.height!==null&&g.height!==undefined?g.height:'UNKNOWN';
  const mempool=g&&g.mempoolTx!==null&&g.mempoolTx!==undefined?g.mempoolTx+' tx':'UNKNOWN';
  line.textContent='Height '+height+' · Mempool '+mempool
    +(g&&g.gateway?' · Gateway '+g.gateway.replace('https://',''):'');
  if(g&&g.ok&&formatKat(g.balanceKat)){
    bal.textContent=formatKat(g.balanceKat);
    label.textContent='Testnet balance — live from the read-only gateway (confirmed UTXOs). Testnet coins have no value.';
  }else if(g&&!g.ok){
    bal.textContent='UNKNOWN';
    label.textContent='Testnet balance UNKNOWN — gateway offline/unreachable'+(g.error?' ('+g.error+')':'')+'. No amount is invented; retrying.';
  }else if(g&&g.ok){
    bal.textContent='UNKNOWN';
    label.textContent='Testnet balance UNKNOWN — gateway answered status but not balance'+(g.error?' ('+g.error+')':'')+'. No amount is invented.';
  }else{
    bal.textContent='UNKNOWN';
    label.textContent='Testnet balance UNKNOWN — connecting to the read-only gateway…';
  }
  renderAssetPanel();
}

// Gateway list (portal parity): gateway1 AWS primary unsigned,
// gateway2/3 RAK witness-pinned. Display only — balance/send still
// read the single gateway above; disagreement is a warning label,
// not a gate. All strings via textContent.
function renderGatewayList(){
  const box=$('dash-gateway-list');if(!box)return;
  const s=gatewayListState;
  if(!s){box.textContent='Gateways: checking gateway1/2/3…';return;}
  const lines=s.gateways.map((r)=>{
    const host=r.base.replace('https://','');
    if(!r.ok)return r.label+' · '+r.source+' · '+host+' — UNREACHABLE'
      +(r.error?' ('+r.error+')':'')+' · height UNKNOWN · peers UNKNOWN · lag UNKNOWN';
    let line=r.label+' · '+r.source+' · witness '+r.witness+' · '+host
      +' — height '+(r.height??'UNKNOWN')+' · peers '+(r.peers??'UNKNOWN')
      +' · lag '+(r.lag??'UNKNOWN');
    const primary=s.gateways.find((x)=>x.primary);
    if(!r.primary&&primary?.inscriptions!=null&&r.inscriptions!=null
        &&r.inscriptions<primary.inscriptions)
      line+=' · DEGRADED PARITY (inscriptions '+r.inscriptions+' vs '+primary.inscriptions+')';
    return line;
  });
  if(s.warning)lines.push(s.warning);
  box.textContent='Gateways (KAT Testnet):\n'+lines.join('\n');
  box.style.whiteSpace='pre-line';
}
async function refreshGatewayList(force=false){
  if(gatewayListInFlight)return;
  if(!force&&Date.now()-gatewayListLastFetch<15000)return;
  gatewayListInFlight=true;gatewayListLastFetch=Date.now();
  try{gatewayListState=await fetchGatewayList({});}catch{gatewayListState=null;}
  gatewayListInFlight=false;renderGatewayList();
}
function assetTab(){return document.querySelector?.('.asset-tab.on')?.dataset.tab||'assets';}
// Live portfolio tabs: Assets / Inscriptions / KATRUNES / Activity.
// Internal/API names (runes, runeBalances, runeId) unchanged.
// All gateway strings go through textContent only.
// Etched-by-you runes render even at premine/balance 0; when an
// older gateway omits etchedRunes the tab says UNKNOWN, not none.
// --- Inscription previews (sandboxed) ---
// Content bytes are fetched from the validated gateway and rendered
// locally: images via blob: <img>, HTML in an iframe with
// sandbox="allow-scripts" and NO allow-same-origin (opaque origin,
// injected no-network CSP — see src/preview.js), text via
// textContent. Cache is per inscription id for this popup session;
// blob URLs are revoked on lock.
const previewCache=new Map(); // id -> {status,kind,url,text,error}
let selectedInscriptionId=null;
// KAT-2026-070 declutter: every long list renders one page at a time
// (Show more), never the whole portfolio — no doom scroll, no 48
// preview iframes at once. Page sizes are render caps only; counts
// and totals always show the full number.
const LIST_PAGE={inscriptions:12,runes:10,etched:10,activity:10,assetsRunes:10};
const listShown={...LIST_PAGE};
function moreButton(key,total,label){
  if(listShown[key]>=total)return null;
  const btn=document.createElement('button');btn.className='secondary show-more';
  btn.textContent='Show more '+label+' ('+listShown[key]+' of '+total+')';
  btn.onclick=()=>{listShown[key]+=LIST_PAGE[key];assetPanelSig='';renderAssetPanel();};
  return btn;
}
let assetPanelSig='';
function previewGateway(){return portfolioState?.gateway||gatewayState?.gateway||null;}
function loadPreview(id){
  const prior=previewCache.get(id);
  if(prior&&!(prior.status==='error'&&prior.error==='gateway UNKNOWN'))return;
  const gw=previewGateway();
  if(!gw){previewCache.set(id,{status:'error',error:'gateway UNKNOWN'});return;}
  previewCache.set(id,{status:'loading'});
  fetchInscriptionContent({gateway:gw,id}).then((r)=>{
    if(!r.ok){previewCache.set(id,{status:'error',error:r.error});}
    else if(r.kind==='text'){
      previewCache.set(id,{status:'ok',kind:'text',
        text:new TextDecoder().decode(r.bytes).slice(0,20000)});
    }else if(r.kind==='html'){
      const html=sandboxHtml(new TextDecoder().decode(r.bytes));
      const url=URL.createObjectURL(new Blob([html],{type:'text/html'}));
      previewCache.set(id,{status:'ok',kind:'html',url});
    }else if(['image','audio','video'].includes(r.kind)){
      const url=URL.createObjectURL(new Blob([r.bytes],
        {type:r.contentType||'application/octet-stream'}));
      previewCache.set(id,{status:'ok',kind:r.kind,url});
    }else{
      previewCache.set(id,{status:'ok',kind:'unknown',
        error:'preview unavailable for '+(r.contentType||'unknown type')});
    }
    assetPanelSig='';renderAssetPanel();
  }).catch(()=>{previewCache.set(id,{status:'error',error:'fetch failed'});
    assetPanelSig='';renderAssetPanel();});
}
function previewBox(inscription,detail=false){
  const box=document.createElement('div');box.className='preview-box';
  const cached=previewCache.get(inscription.id);
  if(!cached||cached.status==='loading'){
    box.textContent=cached?'Loading preview…':'Preview queued…';
    loadPreview(inscription.id);return box;
  }
  if(cached.status==='error'){
    box.textContent='Preview UNKNOWN — '+cached.error;return box;
  }
  if(cached.kind==='image'){
    const img=document.createElement('img');img.src=cached.url;
    img.alt='Inscription '+(inscription.number??inscription.id);
    box.append(img);
  }else if(cached.kind==='html'){
    const frame=document.createElement('iframe');
    frame.setAttribute('sandbox','allow-scripts');
    frame.src=cached.url;
    frame.title='Sandboxed inscription preview';
    if(detail)frame.style.pointerEvents='auto';
    box.append(frame);
  }else if(cached.kind==='video'||cached.kind==='audio'){
    const media=document.createElement(cached.kind);
    media.src=cached.url;media.controls=detail;media.muted=!detail;
    box.append(media);
  }else if(cached.kind==='text'){
    const pre=document.createElement('pre');pre.textContent=cached.text;
    box.append(pre);
  }else{
    box.textContent=cached.error||'Preview unavailable';
  }
  return box;
}
function renderAssetPanel(){
  const panel=$('asset-panel');if(!panel)return;
  const tab=assetTab();const g=gatewayState;
  // Skip identical re-renders (15s poll) so preview iframes/images
  // are not torn down and refetched under the user.
  const sig=tab+'|'+JSON.stringify(portfolioState?.portfolio??null)
    +'|'+selectedInscriptionId+'|'+JSON.stringify(listShown)+'|'+(g?.height??'');
  if(sig===assetPanelSig&&panel.childNodes?.length)return;
  assetPanelSig=sig;
  const net=['katTest','katRegtest'].includes(state?.wallet?.network)?state.wallet.network:'katTest';
  const addr=state?.wallet?.addresses?.[net]||'';
  const raw=portfolioState?.portfolio;
  const pf=raw&&raw.address===addr?raw:null; // never show another account's portfolio
  const height=g&&g.height!==null&&g.height!==undefined?g.height:'UNKNOWN';
  const head=(t)=>{const h=document.createElement('p');h.className='asset-head';h.textContent=t;return h;};
  const row=(title,detail)=>{const d=document.createElement('div');d.className='asset-row';
    const b=document.createElement('b');b.textContent=title;
    const s=document.createElement('span');s.textContent=detail;d.append(b,s);return d;};
  const empty=(t)=>{const p=document.createElement('p');p.className='asset-empty';p.textContent=t;return p;};
  const runeName=(r)=>r.spacedName||r.name||r.id||'UNKNOWN KatRune';
  if(!pf){
    const names={assets:'Assets',inscriptions:'Inscriptions',runes:'KATRUNES',activity:'Activity'};
    panel.replaceChildren(empty(tab==='assets'&&g&&g.ok&&formatKat(g.balanceKat)
      ?formatKat(g.balanceKat)+' testnet — live from the read-only gateway at height '+height+'. Loading portfolio…'
      :(names[tab]||'Assets')+' UNKNOWN — gateway '+(g?'offline/unreachable or portfolio not loaded yet':'connecting')
        +'. No amount is invented; auto-refreshing every 15s while open.'));
    return;
  }
  const idx='indexer height '+(pf.height??'UNKNOWN');
  if(tab==='assets'){
    // Inventory cards first (6 max — declutter, no doom scroll):
    // KAT / KATRUNES / Katordinals / KATLAS / characters / domains.
    const inv=document.createElement('div');inv.className='inventory-grid';
    for(const c of buildAssetInventory(pf)){
      const d=document.createElement('div');d.className='inventory-card';
      const b=document.createElement('b');
      b.textContent=c.label+' · '+(c.count===null?'UNKNOWN':c.count);
      const sp=document.createElement('span');sp.textContent=c.detail;
      d.append(b,sp);
      if(c.items.length){const it=document.createElement('span');
        it.textContent=c.items.slice(0,4).map((i)=>i.label).join(' · ');
        d.append(it);}
      const btn=document.createElement('button');btn.className='secondary';
      btn.textContent=c.sendable?'Send':'Send (protected)';
      btn.onclick=()=>openAssetSend(c.id);
      d.append(btn);inv.append(d);
    }
    const nodes=[inv,head('KAT testnet'),
      row(formatKat(pf.balanceKat)||'UNKNOWN',
        'spendable '+((pf.spendableSat??0)/1e8).toFixed(8)+' KAT · '
        +(pf.utxoCount??'UNKNOWN')+' UTXO(s)'
        +(pf.protectedUtxoCount!==null&&pf.protectedUtxoCount!==undefined
          ?' · '+pf.protectedUtxoCount+' protected (Katordinal/KatRune/KATLAS/character/domain)':'')
        +' · '+idx+'. Testnet coins have no value.'),
      head('Inscriptions'),
      row(String(pf.inscriptionCount??pf.inscriptions.length)+' inscription(s)',
        'Open the Inscriptions tab for the list. Protected UTXOs are never spent as plain KAT.'),
      head('KATRUNES')];
    if(pf.runeBalances.length)for(const r of pf.runeBalances.slice(0,listShown.assetsRunes))
      nodes.push(row(runeName(r)+' · '+(r.displayAmount??'UNKNOWN')+(r.symbol?' '+r.symbol:''),
        'balance · id '+(r.id||'UNKNOWN')));
    else nodes.push(empty('No KatRune balances at this address ('+idx+').'));
    {const m=moreButton('assetsRunes',pf.runeBalances.length,'KatRunes');if(m)nodes.push(m);}
    nodes.push(empty(pf.etchedRunesKnown
      ?pf.etchedRuneCount+' KatRune(s) forged (etched) by you — see the KATRUNES tab (shown even at premine 0).'
       :'KatRunes forged (etched) by you: UNKNOWN — this gateway does not report etchedRunes yet.'));
    panel.replaceChildren(...nodes);return;
  }
  if(tab==='inscriptions'){
    const nodes=[head('Inscriptions · '+(pf.inscriptionCount??pf.inscriptions.length))];
    const selected=pf.inscriptions.find((i)=>i.id===selectedInscriptionId);
    if(selected){
      const detail=document.createElement('div');detail.className='preview-detail';
      detail.append(previewBox(selected,true));
      const meta=document.createElement('p');meta.className='hint mono';
      meta.textContent='#'+(selected.number??'UNKNOWN')+' · '+selected.id
        +'\n'+(selected.contentType||'unknown type')+' · '
        +(selected.size!==null&&selected.size!==undefined?selected.size+' B':'size UNKNOWN')
        +' · height '+(selected.height??'UNKNOWN')+' · '
        +(selected.confirmations??'UNKNOWN')+' conf'
        +(selected.burned?' · BURNED':'')
        +(classifyContent(selected.contentType)==='html'
          ?'\nHTML runs sandboxed (opaque origin, no network, no wallet access). Recursive content is not fetched.':'');
      const close=document.createElement('button');close.className='secondary';
      close.textContent='Close preview';
      close.onclick=()=>{selectedInscriptionId=null;assetPanelSig='';renderAssetPanel();};
      detail.append(meta,close);nodes.push(detail);
    }
    if(pf.inscriptions.length){
      const grid=document.createElement('div');grid.className='tile-grid';
      for(const i of pf.inscriptions.slice(0,listShown.inscriptions)){
        const tile=document.createElement('button');tile.className='tile';
        tile.append(previewBox(i));
        const name=document.createElement('span');name.className='tile-name';
        name.textContent='#'+(i.number??'?')+' '+(i.contentType||'unknown');
        const sub=document.createElement('span');sub.className='tile-sub';
        sub.textContent=trunc(i.id)+' · '+(i.size??'UNKNOWN')+' B';
        tile.append(name,sub);
        tile.onclick=()=>{selectedInscriptionId=i.id;assetPanelSig='';renderAssetPanel();};
        grid.append(tile);
      }
      nodes.push(grid);
      {const m=moreButton('inscriptions',pf.inscriptions.length,'inscriptions');if(m)nodes.push(m);}
    }else nodes.push(empty('No inscriptions at this address ('+idx+'). Protected UTXOs are never spent as plain KAT.'));
    if(pf.inscriptionsTruncated)nodes.push(empty('List truncated by the gateway — count above is the full total.'));
    panel.replaceChildren(...nodes);return;
  }
  if(tab==='runes'){
    const nodes=[head('KatRune balances')];
    if(pf.runeBalances.length){
      const grid=document.createElement('div');grid.className='tile-grid';
      for(const r of pf.runeBalances.slice(0,listShown.runes)){
        const pv=runePreview(r);
        const tile=document.createElement('div');tile.className='tile';
        const box=document.createElement('div');box.className='preview-box';
        const sym=document.createElement('span');sym.className='rune-symbol';
        sym.textContent=pv?.symbol||'ᚱ';box.append(sym);
        const name=document.createElement('span');name.className='tile-name';
        name.textContent=runeName(r);
        const sub=document.createElement('span');sub.className='tile-sub';
        sub.textContent=(r.displayAmount??'UNKNOWN')+(r.symbol?' '+r.symbol:'')
          +' · id '+(r.id||'UNKNOWN');
        const sendBtn=document.createElement('button');
        sendBtn.className='primary';sendBtn.textContent='Send';
        sendBtn.disabled=!r.id;
        sendBtn.onclick=()=>openRuneSend(r.id);
        tile.append(box,name,sub,sendBtn);grid.append(tile);
      }
      nodes.push(grid);
      {const m=moreButton('runes',pf.runeBalances.length,'KatRune balances');if(m)nodes.push(m);}
    }
    else nodes.push(empty('No KatRune balances at this address ('+idx+'). A premine-0 forge (etch) holds no balance until minted.'));
    nodes.push(head('Forged by you (etched)'));
    if(!pf.etchedRunesKnown)
      nodes.push(empty('UNKNOWN — this gateway does not report etchedRunes yet (older gateway). '
        +'Balances above are live; etched-by-you is not claimed as none.'));
    else if(pf.etchedRunes.length){for(const r of pf.etchedRunes.slice(0,listShown.etched))
      nodes.push(row(runeName(r)+(r.symbol?' · '+r.symbol:''),
        'id '+(r.id||'UNKNOWN')
        +' · premine '+(r.premine??'UNKNOWN')
        +' · supply '+(r.supply??'UNKNOWN')
        +' · mints '+(r.mints??'UNKNOWN')
        +(r.terms?' · mint amount '+(r.terms.amount??'UNKNOWN')
          +' / cap '+(r.terms.cap??'UNKNOWN')
          +' · '+(r.terms.mintable?'mintable now':'not mintable now'):' · no mint terms')
        +' · forged (etched) at height '+(r.height??'UNKNOWN')
        +(r.etchingTxid?' · forge (etching) tx '+r.etchingTxid:'')
        +(r.cenotaph?' · CENOTAPH':'')));
      const m=moreButton('etched',pf.etchedRunes.length,'forged KatRunes');if(m)nodes.push(m);}
    else nodes.push(empty('No KatRunes forged (etched) by this address yet ('+idx+').'));
    panel.replaceChildren(...nodes);return;
  }
  const nodes=[head('Activity')];
  if(pf.activity.length){for(const a of pf.activity.slice(0,listShown.activity)){
    const delta=a.deltaSat!==null&&a.deltaSat!==undefined
      ?(a.deltaSat>=0?'+':'')+(a.deltaSat/1e8).toFixed(8)+' KAT':'amount UNKNOWN';
    nodes.push(row((a.label||'Transfer')+' · '+delta,
      'height '+(a.height??'UNKNOWN')+' · '+(a.confirmations??'UNKNOWN')+' conf'
      +(a.runeName?' · KatRune '+a.runeName:'')
      +(a.runeId?' · KatRune id '+a.runeId:'')
      +(a.inscriptionId?' · inscription '+a.inscriptionId:'')
      +(a.receivedSat&&a.sentSat?' · received '+(a.receivedSat/1e8).toFixed(8)
        +' / sent '+(a.sentSat/1e8).toFixed(8)+' KAT':'')
      +' · tx '+a.txid));
  }const m=moreButton('activity',pf.activity.length,'activity');if(m)nodes.push(m);
  }else nodes.push(empty('No confirmed activity at this address yet ('+idx+').'));
  panel.replaceChildren(...nodes);
}
async function refreshPortfolio(){
  if(!state?.unlocked||portfolioInFlight)return;
  const net=['katTest','katRegtest'].includes(state.wallet?.network)?state.wallet.network:'katTest';
  const addr=state.wallet?.addresses?.[net]||'';
  if(net!=='katTest'||!/^tkat1[a-z0-9]+$/.test(addr))return;
  portfolioInFlight=true;
  try{const r=await fetchGatewayPortfolio({address:addr});
    if(r.ok)portfolioState=r;}catch{/* keep last known; UNKNOWN labels stay honest */}
  portfolioInFlight=false;renderAssetPanel();
}
async function refreshGateway(force=false){
  if(!state?.unlocked||gatewayInFlight)return;
  const net=['katTest','katRegtest'].includes(state.wallet?.network)?state.wallet.network:'katTest';
  const addr=state.wallet?.addresses?.[net]||'';
  if(net!=='katTest'||!/^tkat1[a-z0-9]+$/.test(addr)){
    gatewayState={ok:false,gateway:null,height:null,mempoolTx:null,balanceKat:null};
    gatewayListState=null;renderGateway();
    const gl=$('dash-gateway-list');if(gl)gl.textContent='Gateways: KAT Testnet only.';
    return;
  }
  if(!force&&addr===gatewayAddress&&Date.now()-gatewayLastFetch<15000)return;
  gatewayInFlight=true;gatewayAddress=addr;gatewayLastFetch=Date.now();
  refreshGatewayList(force);
  try{gatewayState=await fetchGatewayState({address:addr});}
  catch{gatewayState={ok:false,gateway:null,height:null,mempoolTx:null,balanceKat:null};}
  gatewayInFlight=false;
  if(state?.unlocked&&gatewayAddress===addr){renderGateway();refreshPortfolio();}
}
function renderSignBreakdown(b){
  const box=$('sign-breakdown');box.replaceChildren();
  const warn=$('sign-warning');warn.hidden=true;warn.textContent='';
  const title=$('sign-title');const note=$('sign-note');
  if(title)title.textContent=b?.market
    ?'MARKET '+b.market.action.toUpperCase()+' — review & sign (TESTNET)'
    :b?.runeTransfer
    ?'Send KATRUNES — review & sign (TESTNET)'
    :b?.transfer
    ?'Send KAT — review & sign (TESTNET)'
    :b?.forge?'FORGE '+b.forge.action+' — review & sign (TESTNET)':'Review transaction';
  if(note)note.textContent=b?.market
    ?'KAT TESTNET ONLY (tkat1) — testnet coins have no value. '
      +(b.market.action==='list'
        ?'Approving creates a listing: a buyer who completes it pays the price to you and receives the asset. Your signature commits only to the price output; listing expiry is portal policy, not on-chain.'
        :b.market.action==='buy'
        ?'Approving signs the completed sale (price + 1.5% market fee + network fee). The seller signature was verified by this wallet. The site broadcasts; the wallet does not.'
        :'Approving signs a BIP340 ownership proof to cancel your listing — no transaction, no funds move.')
      +' Rejecting signs nothing. The site cannot see your phrase, password, or keys.'
    :b?.runeTransfer
    ?'KAT TESTNET ONLY (tkat1) — testnet coins/KatRunes have no value. Approving on this screen signs nothing; you sign on the next screen and the signed tx returns to the site above, which broadcasts it. KatRune remainder/other KatRunes return to you via the KatRune-change output.'
    :b?.transfer
    ?'KAT TESTNET ONLY (tkat1) — testnet coins have no value. Approving returns a signed tx to the site above, which broadcasts it; the wallet does not broadcast site requests. Protected Katordinal/KatRune/KATLAS/character/domain UTXOs are never spent by a Send.'
    :b?.forge
    ?'KAT TESTNET ONLY (tkat1) — testnet coins have no value. Mainnet kat1 destinations are rejected. Approving returns a signed PSBT/tx to the site above; the wallet does not broadcast. Rejecting signs nothing. The site cannot see your phrase, password, or keys.'
    :'Pre-audit testnet/regtest only. Legacy packet signature bytes are simulated until external audit — nothing is broadcast.';
  if(!b)return;
  const div=document.createElement('div');div.className='breakdown';
  const line=(label,text)=>{const l=document.createElement('p');l.className='label';l.textContent=label;
    const v=document.createElement('p');v.className='mono';v.textContent=text;div.append(l,v);};
  if(b.market){
    const m=b.market, kat=(sat)=>(sat/1e8).toFixed(8)+' KAT ('+sat+' Katoshi)';
    line('Asset',m.asset.kind+' '+m.asset.id+(m.asset.name?' ('+m.asset.name+')':'')
      +(m.asset.kind==='rune'?' · amount '+m.asset.runeAmount+' raw units':'')
      +' · '+m.asset.txid+':'+m.asset.vout+' · '+m.asset.amountSat+' Katoshi postage');
    line('Price',kat(m.priceSat)+' to seller '+m.seller);
    line('Market fee (1.5%)',kat(m.marketFeeSat)+' to '+m.marketFeeRecipient);
    if(m.action==='buy'){
      line('Network fee',kat(b.feeSat)+' at '+m.feeRateSatPerVb+' Katoshi/vB');
      line('TOTAL you pay',kat(m.totalSat)+' (price + market fee + network fee)');
      line('Buyer (you)',m.buyer);
    }
    if(m.action==='list')line('Buyer will pay',kat(m.totalSat)+' (price + market fee) plus network fee');
    if(m.listingExpiresAt)line('Listing expires',new Date(m.listingExpiresAt).toLocaleString()+' (portal policy — signature stays valid on-chain while the asset UTXO is unspent)');
    if(m.action==='cancel')line('Cancel listing',m.listingId+' · BIP340 ownership proof only, no funds move');
    line('Network','KAT TESTNET ONLY — tkat1 addresses, no real funds');
  }
  if(b.transfer){
    line('Send',(b.transfer.amountSat/1e8).toFixed(8)+' KAT ('+b.transfer.amountSat+' Katoshi)');
    line('Destination',b.transfer.destination);
    line('Network','KAT TESTNET ONLY — tkat1 addresses, no real funds');
  }
  if(b.runeTransfer){
    line('Send KATRUNES',b.runeTransfer.amount+' raw units of '
      +(b.runeTransfer.name?b.runeTransfer.name+' ':'')
      +'('+b.runeTransfer.runeId+')');
    line('Destination',b.runeTransfer.destination
      +' · postage '+b.runeTransfer.postageSat+' Katoshi');
    line('KatRune change',b.runeTransfer.runeChangeSat
      ?'Remainder/other KatRunes return to you · postage '
        +b.runeTransfer.runeChangeSat+' Katoshi'
      :'None — full amount sent');
    line('Network','KAT TESTNET ONLY — tkat1 addresses, no real funds');
  }
  if(b.forge){
    line('FORGE action',b.forge.action==='etch'
      ?'Forge a KatRune (etch) '+b.forge.name+(b.forge.symbol?' · symbol '+b.forge.symbol:'')
        +' · divisibility '+(b.forge.divisibility??0)
        +' · premine '+(b.forge.premine??'0')
        +(b.forge.terms?' · mint terms cap '+(b.forge.terms.cap??'none')
          +' amount '+(b.forge.terms.amount??'none')
          +' height '+(b.forge.terms.heightStart??'open')+'..'+(b.forge.terms.heightEnd??'open')
          +' offset '+(b.forge.terms.offsetStart??'open')+'..'+(b.forge.terms.offsetEnd??'open')
          :' · no mint terms')
        +(b.forge.turbo?' · turbo':'')
        +' · single-tx testnet etch (no name-commitment tx; indexer-enforced uniqueness)'
      :b.forge.action==='mint'
      ?'Mint rune id '+b.forge.runeId+' · no service fee'
      :'Inscribe '+String(b.forge.phase||'').toUpperCase()+' '+b.forge.contentType
        +' · '+b.forge.payloadBytes+' bytes · content sha256 '+b.forge.contentHash
        +(b.forge.name?' · '+b.forge.name:''));
    if(b.forgePrepare&&b.forgePrepare.commitAddress)line('Commit address (wallet-derived)',
      b.forgePrepare.commitAddress+' · reveal '+b.forgePrepare.revealVsize
      +' vB · reveal fee '+b.forgePrepare.revealFeeSat+' Katoshi · postage '
      +b.forgePrepare.postageSat+' Katoshi · reserve '+b.forgePrepare.reserveSat+' Katoshi');
    if(b.forgePrepare&&b.forgePrepare.runestoneScriptHex)line('Runestone (wallet-derived)',
      b.forgePrepare.runestoneScriptHex+' · '+b.forgePrepare.vsize+' vB · network fee '
      +b.forgePrepare.feeSat+' Katoshi at '+b.forgePrepare.feeRateSatPerVb+' Katoshi/vB · postage '
      +b.forgePrepare.postageSat+' Katoshi to your wallet (KatRune-bearing)');
    if(b.forge.action==='etch')line('FORGE service fee',
      '0.001 KAT ('+b.forge.serviceFeeSat+' Katoshi) to '+b.forge.serviceFeeRecipient);
    line('Network','KAT TESTNET ONLY — tkat1 addresses, no real funds');
    line('Destination',String(b.destination||b.forge.destination||'UNKNOWN'));
  }
  line('Chain',String(b.chainId));
  line('Inputs ('+b.inputs.length+', '+b.inSumSat+' Katoshi total)',
    b.inputs.map((i,n)=>(n+1)+'. '+i.txid+':'+i.vout+' — '+i.amountSat+' Katoshi'
      +(i.address?' from '+i.address:'')
      +(i.inscribed?' [INSCRIBED]':'')+(i.locked?' [LOCKED]':'')).join('\n'));
  line('Outputs',b.outputs.map(o=>o.role==='opreturn'
    ?'OP_RETURN data ('+(o.dataHex.length/2)+' bytes): '+o.dataHex.slice(0,96)+(o.dataHex.length>96?'…':'')+' — 0 Katoshi'
    :o.role==='commit'?'Commit: '+o.amountSat
      +' Katoshi → wallet-derived commit address (postage + reveal fee reserve)'
    :(o.role==='forge-fee'?'FORGE service fee: ':o.role==='destination'?'Destination (postage, KatRune-bearing): ':o.role==='asset'?'Asset: ':o.role==='seller-payment'?'Seller payment: ':o.role==='market-fee'?'Market fee: ':o.role==='rune-change'?'KatRune change (postage): ':o.role==='change'?'Change: ':'Send ')
      +o.amountSat+' Katoshi → '+o.address).join('\n'));
  if(b.forge||b.transfer||b.runeTransfer||b.market?.action==='buy')line('Change',b.changeAddress
    ?b.changeSat+' Katoshi back to your wallet '+b.changeAddress
    :'None — all value goes to the destination and fee');
  line('Network fee',b.feeSat+' Katoshi');
  if(b.sighashLabel)line('Sighash',b.market?b.sighashLabel:b.sighashLabel+' — NONE/SINGLE/ANYONECANPAY are rejected');
  if(b.expiresAt)line('Expires',new Date(b.expiresAt).toLocaleString());
  box.append(div);
  if(b.market&&b.market.action!=='cancel'){
    warn.hidden=false;
    warn.textContent=b.market.action==='list'
      ?'WARNING: listing this asset — any buyer who completes the sale receives it and you receive the price. Reject unless you mean to sell it at this price.'
      :'WARNING: buying this asset — the total above leaves your wallet when the site broadcasts. Reject unless the asset, price, fee and total are exactly right.';
  }else if(b.protectedInputCount>0&&!b.runeTransfer){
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
  const dm=$('settings-display-mode');
  if(document.activeElement!==dm)dm.value=state.displayMode==='sidepanel'?'sidepanel':'popup';
  const supported=state.sidePanelSupported===true
    ||(typeof chrome!=='undefined'&&!!chrome.sidePanel);
  const spOpt=dm.querySelector?.('option[value="sidepanel"]');if(spOpt)spOpt.disabled=!supported;
  $('open-side-panel').disabled=!supported;
  $('display-mode-status').textContent=!supported
    ?'Side panel is not available in this browser/app — the wallet opens as a popup/window here. Desktop and Android keep their own window open beside your work.'
    :dm.value==='sidepanel'
    ?'Side panel on: the toolbar button and approval requests open the wallet in the sidebar, beside the page — sign without leaving YouTube or the site.'
    :'Side panel keeps the wallet open beside the page you are on — review and sign without leaving YouTube or the site. Approvals open in the sidebar too.';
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
    const balText=gatewayState&&gatewayState.ok&&formatKat(gatewayState.balanceKat)
      ?' Balance '+formatKat(gatewayState.balanceKat)+' testnet (live gateway).'
      :' Balance UNKNOWN until the testnet gateway answers.';
    setStatus('Unlocked. Auto-lock: '+(state.autoLockLabel||'After 15 minutes idle')+'.'+balText);
    renderDashboard();renderSecurity();renderGateway();refreshGateway();
    if(['welcome','unlock','create','import'].includes(screen)) show('dashboard');
  }else if(screen==='dashboard'||screen==='settings'){
    if(gatewayState||portfolioState){gatewayState=null;gatewayAddress=null;portfolioState=null;renderGateway();}
    btcState=null;pendingBtcSendId=null;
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
  if(sign){
    if(sign.requestId!==currentRequestId){
      currentRequestId=sign.requestId;signStep=1;renderSignStep();
    }
    currentSign=sign;
    $('sign-origin').textContent=String(sign.origin);
    $('sign-origin-2').textContent=String(sign.origin);
    $('summary').textContent='Origin: '+sign.origin+'\n'+sign.summary;
    renderSignBreakdown(sign.breakdown);
    renderSignRecap(sign);
    $('prompt').hidden=false;}
  else{currentRequestId=null;currentSign=null;signStep=1;renderSignStep();
    $('prompt').hidden=true;}
}
$('welcome-create').onclick=()=>{show('create');createStep(1);};
$('welcome-import').onclick=()=>show('import');
$('unlock-import').onclick=()=>show('import');
document.querySelectorAll('.back-home').forEach(b=>b.onclick=()=>show(state?.hasWallet?'unlock':'welcome'));
$('create-pass').addEventListener('input',renderStrength);
$('create-next-1').onclick=async()=>{
  clearFormError('create-pass-error');
  if(!validPassword($('create-pass').value,$('create-pass2').value,$('create-local-ack').checked,'create-pass-error',['create-pass','create-pass2','create-local-ack']))return;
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
  clearFormError('create-error');
  if(![...document.querySelectorAll('.safety')].every(x=>x.checked)){formError('create-error','Tick every safety checkbox above, then press Create wallet.');return;}
  if(state?.hasWallet&&!$('create-replace').checked){formError('create-error','A wallet already exists here — tick "Replace the existing wallet" to continue.','create-replace');return;}
  setStatus('Creating encrypted vault…');$('create-finish').disabled=true;$('create-finish').textContent='Creating…';
  const r=await send({type:'KAT_UI_CREATE',passphrase:$('create-pass').value,mnemonic:draftPhrase,
    account:0,network:selectedNetwork,replaceExisting:!!state?.hasWallet});
  $('create-finish').disabled=false;$('create-finish').textContent='Create wallet';
  if(!r?.ok){formError('create-error','Create failed: '+(r?.error||'UNAUTHORIZED')+'. Nothing was changed — your entries are still here, try again.');return;}
  draftPhrase='';$('phrase-grid').replaceChildren();$('create-pass').value='';$('create-pass2').value='';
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
  invalidateRestorePicker();
  if($('import-preset').value==='kat')$('import-path').value="m/86'/1'/0'/0/0";
  if($('import-preset').value==='legacy')$('import-path').value="m/86'/3001'/0'/0/0";
};
// --- Restore account picker (hotfix 0.5.1) ---
// A restored phrase has TWO KAT testnet accounts (legacy coin 3001
// + primary coin 1). Before the vault is created, both are derived
// locally and checked against the gateway, and the user picks —
// the funded one is pre-selected, LEGACY 3001 when neither is
// funded or the gateway is unreachable (UNKNOWN, never shown as 0).
function invalidateRestorePicker(){
  restoreSelection=null; restorePreview=null;
  const picker=$('restore-picker'); if(picker)picker.hidden=true;
}
function drawRestoreAccounts(){
  const box=$('restore-accounts'); if(!box||!restorePreview)return;
  box.replaceChildren(...restorePreview.accounts.map((a)=>{
    const b=document.createElement('button');b.type='button';
    b.className='option'+(restoreSelection===a.coinType?' selected':'');
    const t=document.createElement('b');
    t.textContent=a.label+(restorePreview.defaultCoinType===a.coinType?' · suggested':'');
    const addr=document.createElement('span');addr.className='mono';
    addr.textContent=(a.address||'UNKNOWN')+' · '+(a.path||'');
    const bal=document.createElement('span');
    bal.textContent=a.known
      ?(formatKat(a.balanceKat)??'balance UNKNOWN')+' · '
        +(a.inscriptionCount??'UNKNOWN')+' inscription(s) · '
        +(a.runeCount??'UNKNOWN')+' KatRune balance(s)'
      :'Balance UNKNOWN — gateway unreachable (not zero)';
    b.append(t,addr,bal);
    b.onclick=()=>{restoreSelection=a.coinType;
      $('import-path').value=a.path;drawRestoreAccounts();
      setStatus('Account selected: '+a.label+'. Press Import wallet to finish.');};
    return b;
  }));
}
async function renderRestorePicker(phrase,parsed){
  setStatus('Checking both accounts for this phrase against the gateway…');
  $('import-finish').disabled=true;$('import-finish').textContent='Checking accounts…';
  try{
    const addrs=await walletNetworkAddresses(phrase,{
      passphrase:$('import-bip39-pass').value,
      account:parsed.account,change:parsed.change,index:parsed.index});
    const [legacyPf,primaryPf]=await Promise.all([
      fetchGatewayPortfolio({address:addrs.katTestLegacy.address}).catch(()=>null),
      fetchGatewayPortfolio({address:addrs.katTestPrimary.address}).catch(()=>null)]);
    restorePreview=buildRestorePreview({addresses:addrs,
      portfolios:{katTestLegacy:legacyPf,katTestPrimary:primaryPf}});
    restoreSelection=restorePreview.defaultCoinType;
    const chosen=restorePreview.accounts.find((a)=>a.coinType===restoreSelection);
    if(chosen)$('import-path').value=chosen.path;
    drawRestoreAccounts();
    $('restore-picker').hidden=false;
    $('restore-picker').scrollIntoView({block:'nearest'});
    setStatus('Pick your account above — the funded one is pre-selected — then press Import wallet to finish.');
  }finally{
    $('import-finish').disabled=false;$('import-finish').textContent='Import wallet';
  }
}
async function renderDiscovery(){
  const phrase=normalizeMnemonic($('import-phrase').value);
  const diag=await diagnoseMnemonic(phrase);
  if(!diag.ok){formError('import-error',diag.message,'import-phrase');return;}
  let parsed;try{parsed=parseBip86Path($('import-path').value);}catch(e){formError('import-error','Derivation path must be a BIP86 path with coin 1 (primary) or coin 3001 (legacy).','import-path');return;}
  const network=$('import-network').value;
  const rows=[];
  for(let i=0;i<3;i++){
    const account=discoveryStart+i;
    const path=`m/86'/${parsed.coinType}'/${account}'/${parsed.change}/${parsed.index}`;
    // Coin 1 previews come from the network-address derivation;
    // coin 3001 (legacy) and regtest from the original KAT map.
    let addr;
    if(network==='katTest'&&parsed.coinType===1){
      addr=(await walletNetworkAddresses(phrase,{passphrase:$('import-bip39-pass').value,account,change:parsed.change,index:parsed.index})).katTestPrimary.address;
    }else{
      const addrs=await katAddressesForMnemonic(phrase,{passphrase:$('import-bip39-pass').value,account,path:parsed.coinType===3001?path:null});
      addr=addrs[network].address;
    }
    const div=document.createElement('div');div.className='option';
    const b=document.createElement('b');b.textContent='Account '+(account+1)+' · balance UNKNOWN (checked live after unlock)';
    const s=document.createElement('span');s.className='mono';s.textContent=addr+' · '+path;
    const choose=document.createElement('button');choose.className='secondary';choose.textContent='Use Account '+(account+1);
    choose.onclick=()=>{$('import-path').value=path;setStatus('Selected Account '+(account+1)+'.');renderDiscovery();};
    div.append(b,s,choose);rows.push(div);
  }
  $('discovery').replaceChildren(...rows);$('import-scan-more').hidden=false;
  setStatus('Account previews derived locally. Balance is UNKNOWN here — it is read live from the gateway after unlock.');
}
$('import-discover').onclick=()=>{discoveryStart=0;renderDiscovery();};
$('import-scan-more').onclick=()=>{discoveryStart+=3;renderDiscovery();};
$('import-finish').onclick=async()=>{
  clearFormError('import-error');
  if(!validPassword($('import-pass').value,$('import-pass2').value,$('import-local-ack').checked,'import-error',['import-pass','import-pass2','import-local-ack']))return;
  if(state?.hasWallet&&!$('import-replace').checked){formError('import-error','A wallet already exists on this device — tick "Replace the existing wallet" above, then press Import wallet.','import-replace');return;}
  let r;
  if(importMode==='legacy'){
    if(!$('legacy-code').value.trim()){formError('import-error','Paste the 64-character legacy recovery code.','legacy-code');return;}
    r=await send({type:'KAT_UI_RESTORE',passphrase:$('import-pass').value,recoveryCode:$('legacy-code').value,replaceExisting:!!state?.hasWallet});
  }else if(importMode==='key'){
    formError('import-error','Private-key import is unavailable until audit — use the Recovery phrase tab.');return;
  }else{
    const phrase=normalizeMnemonic($('import-phrase').value);
    const diag=await diagnoseMnemonic(phrase);
    if(!diag.ok){formError('import-error',diag.message,'import-phrase');return;}
    let parsed;try{parsed=parseBip86Path($('import-path').value);}catch(e){formError('import-error','Derivation path must be a BIP86 path with coin 1 (primary) or coin 3001 (legacy).','import-path');return;}
    // Restore picker gate (0.5.1): with the untouched default path
    // and no account picked yet, show the two-account picker FIRST
    // — a restored wallet must land on the account the user had.
    // An explicit advanced path (legacy preset / custom / discovery
    // choice) is already the user's choice and imports directly.
    if($('import-network').value==='katTest'&&restoreSelection===null
      &&parsed.path==="m/86'/1'/0'/0/0"){
      await renderRestorePicker(phrase,parsed);return;
    }
    if(restoreSelection!==null){
      parsed={...parsed,coinType:restoreSelection,
        path:bip86Path(restoreSelection,parsed.account,parsed.change,parsed.index)};
    }
    setStatus('Importing — encrypting vault, this can take a few seconds…');
    $('import-finish').disabled=true;$('import-finish').textContent='Importing…';
    r=await send({type:'KAT_UI_IMPORT',passphrase:$('import-pass').value,mnemonic:phrase,
      bip39Passphrase:$('import-bip39-pass').value,account:parsed.account,path:parsed.path,
      network:$('import-network').value,replaceExisting:!!state?.hasWallet});
    $('import-finish').disabled=false;$('import-finish').textContent='Import wallet';
  }
  if(!r?.ok){formError('import-error','Import failed: '+(r?.error||'UNAUTHORIZED')+'. Nothing was changed and your entries are still here — fix the item above and press Import wallet again.');return;}
  invalidateRestorePicker();
  $('import-phrase').value='';$('import-bip39-pass').value='';$('legacy-code').value='';
  $('import-pass').value='';$('import-pass2').value='';
  setStatus('Wallet imported.');await refresh();show('dashboard');
};
// Live phrase check while typing/pasting (count + validity, no words echoed).
let phraseHintTimer=null;
$('import-phrase').addEventListener('input',()=>{
  invalidateRestorePicker();
  clearTimeout(phraseHintTimer);
  phraseHintTimer=setTimeout(async()=>{
    const hint=$('import-phrase-hint');if(!hint)return;
    if(!$('import-phrase').value.trim()){hint.textContent='12 or 24 words. Numbered lists and commas are OK.';return;}
    const d=await diagnoseMnemonic($('import-phrase').value);
    hint.textContent=d.ok?`✓ ${d.message} Now set a new local password below.`:'✗ '+d.message;
    hint.style.color=d.ok?'#10b981':'#fca5a5';
  },350);
});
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
$('network-pill').onclick=()=>{renderNetworkModal();$('network-modal').hidden=false;};
$('network-close').onclick=()=>{$('network-modal').hidden=true;};
$('account-pill').onclick=()=>show('settings');
$('settings-apply').onclick=()=>applyPrefs($('settings-network').value,Number($('settings-account').value));
$('copy-address').onclick=async()=>{
  const addr=state?.wallet?.addresses?.[state.wallet.network];
  try{await navigator.clipboard.writeText(addr);setStatus('Address copied.');}catch{setStatus('Copy failed — open Receive and copy the full address.');}
};
$('dash-address').onclick=()=>{$('receive-full').hidden=false;};
$('show-qr').onclick=()=>{const a=$('receive-full').textContent;drawQr($('receive-qr'),a);$('receive-full').hidden=false;setStatus('QR shown for your KAT Testnet address.');};
$('quick-receive').onclick=()=>{$('receive-full').hidden=false;const n=$('receive-note');if(n)n.hidden=false;drawQr($('receive-qr'),$('receive-full').textContent);setStatus('Receive address shown. Check the network before sharing it.');};
$('quick-portfolio').onclick=()=>{refreshGateway(true);refreshPortfolio();setStatus('Portfolio refreshing from the gateway indexer…');};
// --- Bitcoin Testnet view (Esplora, provider named) ---
// Balance/UTXOs/history are read live for the tb1p address only —
// a separate fetch from the KAT gateway, never merged with it.
// UNKNOWN on any failure; no amount is invented.
let btcState=null,btcInFlight=false,btcLastFetch=0,pendingBtcSendId=null,pendingBtcResult=null;
const fmtBtc=(sat)=>sat===null||sat===undefined?'UNKNOWN':(sat/1e8).toFixed(8)+' tBTC';
function renderBtc(){
  const s=btcState;
  $('btc-status-line').textContent='Height '+(s?.height??'UNKNOWN')
    +' · Provider '+(s?.providerLabel||'UNKNOWN')
    +' · UTXOs '+(s?.utxos?String(s.utxos.length):'UNKNOWN');
  if(s&&s.ok){
    $('btc-balance').textContent=fmtBtc(s.balanceSat);
    $('btc-balance-label').textContent='Bitcoin Testnet balance — live from '
      +s.providerLabel+' (confirmed '+fmtBtc(s.confirmedSat)
      +' · unconfirmed '+fmtBtc(s.unconfirmedSat)+'). Testnet coins have no value.';
  }else{
    $('btc-balance').textContent='UNKNOWN';
    $('btc-balance-label').textContent='Bitcoin Testnet balance UNKNOWN — Esplora '
      +(s?'unreachable ('+(s.error||'error')+')':'connecting')+'. No amount is invented.';
  }
  const hist=$('btc-history'); if(!hist)return;
  if(!s||!s.ok||!Array.isArray(s.history)){
    hist.replaceChildren(Object.assign(document.createElement('p'),
      {className:'asset-empty',textContent:'History UNKNOWN — Esplora has not answered yet.'}));
    return;
  }
  if(!s.history.length){
    hist.replaceChildren(Object.assign(document.createElement('p'),
      {className:'asset-empty',textContent:'No transactions at this tb1p address yet (provider height '+(s.height??'UNKNOWN')+').'}));
    return;
  }
  hist.replaceChildren(...s.history.slice(0,10).map((a)=>{
    const d=document.createElement('div');d.className='asset-row';
    const b=document.createElement('b');
    b.textContent=(a.deltaSat>=0?'Received':'Sent')+' · '
      +(a.deltaSat>=0?'+':'')+(a.deltaSat/1e8).toFixed(8)+' tBTC';
    const sp=document.createElement('span');
    sp.textContent=(a.confirmed?'confirmed · height '+(a.blockHeight??'UNKNOWN'):'UNCONFIRMED')
      +' · fee '+(a.feeSat??'UNKNOWN')+' sat · tx '+a.txid;
    d.append(b,sp);return d;
  }));
}
async function refreshBtc(force=false){
  if(!state?.unlocked||btcInFlight||activeUiNetwork()!=='btcTest')return;
  const addr=state.wallet?.btcTest?.address||'';
  if(!/^tb1p[a-z0-9]+$/.test(addr))return;
  if(!force&&Date.now()-btcLastFetch<15000)return;
  btcInFlight=true;btcLastFetch=Date.now();
  try{
    btcState=await fetchEsploraAddressState({address:addr});
    const fees=await fetchEsploraFeeEstimates({});
    if(fees.provider){
      $('btc-fee-estimates').textContent='Live fee estimates ('+fees.providerLabel+'): '
        +'fast '+(fees.fast??'—')+' · medium '+(fees.medium??'—')
        +' · slow '+(fees.slow??'—')+' sat/vB. The fixed choices above still apply.';
    }
  }catch{btcState={ok:false,error:'fetch failed'};}
  btcInFlight=false;renderBtc();
}
$('btc-copy-address').onclick=async()=>{
  try{await navigator.clipboard.writeText(state?.wallet?.btcTest?.address||'');setStatus('Bitcoin Testnet address copied.');}catch{setStatus('Copy failed — open Receive and copy the full address.');}
};
$('btc-address').onclick=()=>{$('btc-receive-full').hidden=false;};
$('btc-show-qr').onclick=()=>{drawQr($('btc-qr'),state?.wallet?.btcTest?.address||'');$('btc-receive-full').hidden=false;setStatus('QR shown for your Bitcoin Testnet address.');};
$('btc-receive').onclick=()=>{$('btc-receive-full').hidden=false;$('btc-receive-note').hidden=false;drawQr($('btc-qr'),state?.wallet?.btcTest?.address||'');setStatus('Receive address shown. Check the network before sharing it.');};
$('btc-explorer').onclick=()=>{const a=state?.wallet?.btcTest?.address;if(a)window.open('https://mempool.space/testnet/address/'+a,'_blank');};
function btcSendError(t){const e=$('btc-send-error');e.textContent=t||'';e.hidden=!t;if(t)setStatus(t);}
function btcSendStage(stage){
  $('btc-send-form').hidden=stage!=='enter';
  $('btc-send-review-step').hidden=stage!=='review';
  $('btc-send-sign-step').hidden=stage!=='sign';
  $('btc-send-prepare').hidden=stage!=='enter';
  $('btc-send-approve').hidden=stage!=='review';
  $('btc-send-back').hidden=stage!=='sign';
  $('btc-send-confirm').hidden=stage!=='sign';
  $('btc-send-step-label').textContent=stage==='enter'?'Step 1 of 3 — Enter'
    :stage==='review'?'Step 2 of 3 — Review & approve':'Step 3 of 3 — Signature';
}
$('btc-send-open').onclick=()=>{const p=$('btc-send-panel');p.hidden=!p.hidden;
  if(!p.hidden){btcSendStage('enter');$('btc-destination').focus?.();}};
$('btc-send-cancel').onclick=async()=>{
  if(pendingBtcSendId)await send({type:'KAT_UI_BTC_SEND_CANCEL',sendId:pendingBtcSendId});
  pendingBtcSendId=null;pendingBtcResult=null;btcSendStage('enter');
  btcSendError('');$('btc-send-panel').hidden=true;
  setStatus('Bitcoin Testnet send cancelled — nothing signed.');};
$('btc-send-prepare').onclick=async()=>{
  btcSendError('');$('btc-send-prepare').disabled=true;$('btc-send-prepare').textContent='Checking UTXOs…';
  const r=await send({type:'KAT_UI_BTC_SEND_PREPARE',
    destination:$('btc-destination').value,
    amountBtc:$('btc-amount').value,
    feeRateSatPerVb:Number($('btc-fee-rate').value)});
  $('btc-send-prepare').disabled=false;$('btc-send-prepare').textContent='Review send';
  if(!r?.ok){btcSendError('Send refused: '+(r?.detail||r?.error||'UNAUTHORIZED'));return;}
  pendingBtcSendId=r.result.sendId;pendingBtcResult=r.result;
  $('btc-send-review').textContent='Send '+(r.result.amountSat/1e8).toFixed(8)
    +' tBTC to '+r.result.destination
    +'\nNetwork fee '+r.result.feeSat+' sat ('+r.result.vsize+' vB × '
    +r.result.feeRateSatPerVb+' sat/vB)'
    +'\nChange back to you: '+(r.result.changeSat/1e8).toFixed(8)+' tBTC'
    +'\nBalance '+(r.result.balanceSat===null||r.result.balanceSat===undefined?'UNKNOWN':(r.result.balanceSat/1e8).toFixed(8)+' tBTC')
    +' · data '+r.result.providerLabel
    +'\nBITCOIN TESTNET ONLY — coins have no value. Ordinals/Runes are NOT INDEXED by this wallet.';
  btcSendStage('review');
  setStatus('Step 2 of 3: review and approve. Nothing is signed yet.');};
$('btc-send-approve').onclick=()=>{
  if(!pendingBtcSendId||!pendingBtcResult){btcSendError('Review the send first.');return;}
  $('btc-send-signature').textContent=$('btc-send-review').textContent
    +'\nExpires '+new Date(pendingBtcResult.expiresAt).toLocaleTimeString();
  btcSendStage('sign');
  setStatus('Step 3 of 3: sign to broadcast this exact transaction.');};
$('btc-send-back').onclick=()=>{btcSendStage('review');setStatus('Back to review. Nothing is signed yet.');};
$('btc-send-confirm').onclick=async()=>{
  if(!pendingBtcSendId){btcSendError('Review the send first.');return;}
  $('btc-send-confirm').disabled=true;$('btc-send-confirm').textContent='Broadcasting…';
  const r=await send({type:'KAT_UI_BTC_SEND_CONFIRM',sendId:pendingBtcSendId});
  $('btc-send-confirm').disabled=false;$('btc-send-confirm').textContent='Sign & broadcast';
  pendingBtcSendId=null;pendingBtcResult=null;
  if(!r?.ok){btcSendError('Broadcast failed: '+(r?.detail||r?.error||'UNAUTHORIZED'));btcSendStage('enter');return;}
  btcSendStage('enter');$('btc-send-panel').hidden=true;
  setStatus('tBTC sent on Bitcoin Testnet. Tx '+r.result.txid+' — view it on mempool.space/testnet.');
  btcLastFetch=0;refreshBtc(true);};
function sendError(t){const e=$('send-error');e.textContent=t||'';e.hidden=!t;if(t)setStatus(t);}
// --- Send (KAT + runes): Enter -> Review & approve -> Signature ---
// Approve alone signs nothing; only the Signature screen's
// Sign & broadcast sends KAT_UI_SEND_CONFIRM to the background.
let pendingSendResult=null;
function populateRuneSelect(selectedId){
  const sel=$('send-rune');if(!sel)return;
  const balances=portfolioState?.portfolio?.runeBalances||[];
  sel.replaceChildren(...balances.map((r)=>{
    const o=document.createElement('option');o.value=r.id||'';
    o.textContent=(r.spacedName||r.name||r.id)+' · '
      +(r.displayAmount??'UNKNOWN')+(r.symbol?' '+r.symbol:'')
      +' ('+(r.id||'UNKNOWN')+')';
    return o;
  }));
  if(selectedId)sel.value=selectedId;
  updateSendAssetUi();
}
function populateItemSelect(){
  const cat=$('send-asset').value;
  const card=buildAssetInventory(portfolioState?.portfolio||{})
    .find((c)=>c.id===cat);
  const items=card?.items||[];
  $('send-item').replaceChildren(...items.map((i)=>{
    const o=document.createElement('option');o.value=i.id||i.label;
    o.textContent=i.label+(i.outpoint?' · '+i.outpoint:'');return o;}));
  $('send-item-row').hidden=!items.length||cat==='kat'||cat==='katrunes';
}
function openAssetSend(cat){
  $('send-panel').hidden=false;
  $('send-asset').value=cat;
  populateRuneSelect();populateItemSelect();updateSendAssetUi();
  sendStage('enter');$('send-destination').focus?.();
  const gate=assertSendAllowed(cat);
  setStatus(gate.ok?'Send: enter destination and amount, then Review send.'
    :gate.reason);
}
function updateSendAssetUi(){
  const cat=$('send-asset').value;
  const isRune=cat==='katrunes';
  $('send-rune-row').hidden=!isRune;
  populateItemSelect();
  const titles={kat:'Send KAT testnet',katrunes:'Send KATRUNES (testnet)',
    katordinals:'Send Katordinal (protected)',katlas:'Send KATLAS plot (protected)',
    characters:'Send character (protected)',domains:'Send domain (protected)'};
  $('send-title').textContent=titles[cat]||'Send (testnet)';
  const bal=(portfolioState?.portfolio?.runeBalances||[])
    .find((r)=>r.id===$('send-rune').value);
  $('send-amount-label').textContent=isRune
    ?'Amount ('+(bal?(bal.spacedName||bal.name||bal.id):'KatRunes')
      +', balance '+(bal?.displayAmount??'UNKNOWN')
      +(bal?.symbol?' '+bal.symbol:'')+')'
    :'Amount (KAT)';
  $('send-amount').placeholder=isRune?'10.00':'1.5';
  const gate=assertSendAllowed(cat);
  $('send-hint').textContent=!gate.ok?gate.reason
    :isRune
    ?'tkat1p destinations only — mainnet kat1 is rejected. Remainder and any other KatRunes on the spent UTXO return to you. Review and approve the exact amount and fee, then sign on a separate screen.'
    :'tkat1p destinations only — mainnet kat1 is rejected. Katordinal/KatRune/KATLAS/character/domain UTXOs are protected and never spent as plain KAT. You review and approve the exact fee, then sign on a separate screen.';
}
function openRuneSend(runeId){
  $('send-panel').hidden=false;
  $('send-asset').value='katrunes';
  populateRuneSelect(runeId);
  sendStage('enter');
  $('send-destination').focus?.();
  setStatus('Send KATRUNES: enter destination and amount, then Review send.');
}
function sendStage(stage){
  $('send-form').hidden=stage!=='enter';
  $('send-review-step').hidden=stage!=='review';
  $('send-sign-step').hidden=stage!=='sign';
  $('send-prepare').hidden=stage!=='enter';
  $('send-approve').hidden=stage!=='review';
  $('send-back').hidden=stage!=='sign';
  $('send-confirm').hidden=stage!=='sign';
  $('send-step-label').textContent=stage==='enter'
    ?'Step 1 of 3 — Enter'
    :stage==='review'?'Step 2 of 3 — Review & approve'
    :'Step 3 of 3 — Signature';
}
$('send-asset').onchange=()=>{populateRuneSelect();populateItemSelect();updateSendAssetUi();};
$('send-rune').onchange=updateSendAssetUi;
$('quick-send').onclick=()=>{const p=$('send-panel');p.hidden=!p.hidden;
  if(!p.hidden){populateRuneSelect();sendStage('enter');
    $('send-destination').focus?.();}};
$('send-cancel').onclick=async()=>{
  if(pendingSendId)await send({type:'KAT_UI_SEND_CANCEL',sendId:pendingSendId});
  pendingSendId=null;pendingSendResult=null;sendStage('enter');
  sendError('');$('send-panel').hidden=true;
  setStatus('Send cancelled — nothing signed.');};
$('send-prepare').onclick=async()=>{
  const gate=assertSendAllowed($('send-asset').value);
  if(!gate.ok){sendError(gate.reason);return;}
  sendError('');$('send-prepare').disabled=true;$('send-prepare').textContent='Checking UTXOs…';
  const isRune=$('send-asset').value==='katrunes';
  const r=await send({type:'KAT_UI_SEND_PREPARE',
    kind:isRune?'rune':'kat',
    runeId:isRune?$('send-rune').value:undefined,
    destination:$('send-destination').value,
    amountKat:isRune?undefined:$('send-amount').value,
    amountRune:isRune?$('send-amount').value:undefined,
    feeRateSatPerVb:Number($('send-fee-rate').value)});
  $('send-prepare').disabled=false;$('send-prepare').textContent='Review send';
  if(!r?.ok){sendError('Send refused: '+(r?.detail||r?.error||'UNAUTHORIZED'));return;}
  pendingSendId=r.result.sendId;pendingSendResult=r.result;
  const rev=$('send-review');
  if(r.result.kind==='rune'){
    const rv=r.result.review||{};
    rev.textContent='Send '
      +(formatRuneDisplayAmount(r.result.amountRaw,rv.divisibility??0)
        ??r.result.amountRaw)
      +' '+(rv.runeName||r.result.runeId)
      +(rv.symbol?' '+rv.symbol:'')
      +' ('+r.result.amountRaw+' raw units, KatRune '+r.result.runeId+')'
      +'\nTo '+r.result.destination
      +'\nKatRune remainder back to you: '
      +(formatRuneDisplayAmount(rv.remainderRaw??'0',rv.divisibility??0)??'0')
      +(rv.otherRunes?' (plus other KatRunes on the UTXO return to you)':'')
      +'\nPostage 330 Katoshi to destination'
      +(rv.runeChangeSat?' + 330 Katoshi KatRune-change postage':'')
      +'\nNetwork fee '+r.result.feeSat+' Katoshi ('+r.result.vsize
      +' vB × '+r.result.feeRateSatPerVb+' Katoshi/vB)'
      +'\nKAT change back to you: '+(r.result.changeSat/1e8).toFixed(8)+' KAT'
      +'\nKAT TESTNET ONLY — coins and KatRunes have no value.';
  }else{
    rev.textContent='Send '+(r.result.amountSat/1e8).toFixed(8)+' KAT to '+r.result.destination
      +'\nNetwork fee '+r.result.feeSat+' Katoshi ('+r.result.vsize+' vB × '+r.result.feeRateSatPerVb+' Katoshi/vB)'
      +'\nChange back to you: '+(r.result.changeSat/1e8).toFixed(8)+' KAT'
      +'\nBalance '+(r.result.balanceKat??'UNKNOWN')+' KAT · spendable '+((r.result.spendableSat??0)/1e8).toFixed(8)+' KAT'
      +'\nKAT TESTNET ONLY — coins have no value.';
  }
  sendStage('review');
  setStatus('Step 2 of 3: review and approve. Nothing is signed yet.');};
$('send-approve').onclick=()=>{
  if(!pendingSendId||!pendingSendResult){sendError('Review the send first.');return;}
  // Approve only advances to the Signature screen — no signing here.
  $('send-signature').textContent=$('send-review').textContent
    +'\nExpires '+new Date(pendingSendResult.expiresAt).toLocaleTimeString();
  sendStage('sign');
  setStatus('Step 3 of 3: sign to broadcast this exact transaction.');};
$('send-back').onclick=()=>{sendStage('review');
  setStatus('Back to review. Nothing is signed yet.');};
$('send-confirm').onclick=async()=>{
  if(!pendingSendId){sendError('Review and approve the send first.');return;}
  $('send-confirm').disabled=true;$('send-confirm').textContent='Signing…';
  const r=await send({type:'KAT_UI_SEND_CONFIRM',sendId:pendingSendId});
  pendingSendId=null;pendingSendResult=null;
  $('send-confirm').disabled=false;$('send-confirm').textContent='Sign & broadcast';
  sendStage('enter');
  if(!r?.ok){sendError(r?.detail||('Send failed closed: '+(r?.error||'UNAUTHORIZED')));return;}
  sendError('');
  setStatus(r.result.kind==='rune'
    ?'Sent '+r.result.amountRaw+' raw units of KatRune '+r.result.runeId
      +' testnet to '+r.result.destination+' — txid '+r.result.txid
      +' (mempool; confirms when mined).'
    :'Sent '+(r.result.amountSat/1e8).toFixed(8)+' KAT testnet — txid '+r.result.txid+' (mempool; confirms when mined).');
  refreshGateway(true);};
document.querySelectorAll('.asset-tab').forEach(b=>b.onclick=()=>{
  document.querySelectorAll('.asset-tab').forEach(x=>x.classList.toggle('on',x===b));
  renderAssetPanel();refreshPortfolio();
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
async function lockNow(){gatewayState=null;gatewayAddress=null;portfolioState=null;pendingSendId=null;pendingSendResult=null;
  for(const v of previewCache.values())if(v.url)try{URL.revokeObjectURL(v.url);}catch{}
  previewCache.clear();selectedInscriptionId=null;assetPanelSig='';
  renderGateway();await send({type:'KAT_LOCK'});$('view-phrase-out').replaceChildren();$('view-phrase-out').hidden=true;connectedSitesJson='';await refresh();}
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
$('settings-display-mode').onchange=async()=>{
  const mode=$('settings-display-mode').value;
  const r=await send({type:'KAT_UI_SET_DISPLAY_MODE',displayMode:mode});
  await refresh();
  setStatus(r?.ok?(mode==='sidepanel'
    ?'Side panel on. Click the wallet toolbar button — it opens in the sidebar beside your page.'
    :'Popup mode on. The toolbar button opens the wallet popup.')
    :'Display change failed closed: '+(r?.error||'UNAUTHORIZED'));
};
$('open-side-panel').onclick=async()=>{
  // Direct user gesture: the one context chrome.sidePanel.open trusts.
  try{
    const win=await chrome.windows.getCurrent();
    await chrome.sidePanel.open({windowId:win.id});
    setStatus('Side panel open beside your page.');
  }catch{setStatus('Could not open the side panel here — popup mode still works.');}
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
// Two-step approve-then-sign (UniSat-style): Step 1 Review &
// approve signs NOTHING; Step 2 Signature is the only place
// KAT_CONFIRM_FROM_UI with userApproved=true is sent. Reject works
// from either step. A changed pending request resets to Step 1.
let signStep=1,currentSign=null;
function renderSignStep(){
  const a=$('sign-step-approve'),s=$('sign-step-sign');
  if(a)a.hidden=signStep!==1;
  if(s)s.hidden=signStep!==2;
}
function renderSignRecap(sign){
  const box=$('sign-recap');if(!box)return;
  const b=sign.breakdown||{};
  const kat=(sat)=>(sat/1e8).toFixed(8)+' KAT ('+sat+' Katoshi)';
  const lines=[];
  if(b.market)lines.push('MARKET '+b.market.action.toUpperCase()+' '
    +b.market.asset.kind+' '+b.market.asset.id
    +' · price '+kat(b.market.priceSat)
    +(b.market.totalSat?' · total '+kat(b.market.totalSat):''));
  else if(b.runeTransfer)lines.push('Send '+b.runeTransfer.amount
    +' raw units of '+(b.runeTransfer.name||b.runeTransfer.runeId)
    +' to '+b.runeTransfer.destination);
  else if(b.transfer)lines.push('Send '+kat(b.transfer.amountSat)
    +' to '+b.transfer.destination);
  else if(b.forge)lines.push('FORGE '+b.forge.action
    +(b.forge.name?' '+b.forge.name:'')
    +(b.forge.runeId?' rune '+b.forge.runeId:'')
    +' · destination '+String(b.destination||b.forge.destination||'UNKNOWN'));
  else lines.push('Chain '+String(b.chainId||'UNKNOWN'));
  lines.push('Network fee '+kat(b.feeSat??0));
  if(b.sighashLabel)lines.push('Sighash '+b.sighashLabel);
  if(sign.expiresAt)lines.push('Expires '+new Date(sign.expiresAt).toLocaleTimeString());
  lines.push('KAT TESTNET ONLY — no real funds.');
  const div=document.createElement('div');div.className='breakdown';
  for(const text of lines){
    const p=document.createElement('p');p.className='mono';p.textContent=text;
    div.append(p);
  }
  box.replaceChildren(div);
}
async function decideSign(approved){
  const id=currentRequestId;if(!id)return;
  currentRequestId=null;currentSign=null;signStep=1;renderSignStep();
  $('approve').disabled=true;$('reject').disabled=true;
  $('sign-confirm').disabled=true;
  const r=await send({type:'KAT_CONFIRM_FROM_UI',requestId:id,userApproved:approved});
  $('approve').disabled=false;$('reject').disabled=false;
  $('sign-confirm').disabled=false;
  setStatus(approved
    ?(r?.ok?'Approved — signed result returned to the requesting site.':'Approval failed closed: '+(r?.error||'UNAUTHORIZED'))
    :'Rejected — nothing was signed.');
  await refresh();
  if(approvalMode&&!state?.pendingSigns?.length)setTimeout(()=>window.close(),600);
}
$('approve').onclick=()=>{
  if(!currentRequestId||!currentSign)return;
  if(currentSign.expiresAt&&currentSign.expiresAt<=Date.now()){
    setStatus('Request expired — nothing signed. Ask the site to retry.');
    decideSign(false);return;
  }
  signStep=2;renderSignStep();renderSignRecap(currentSign);
  setStatus('Step 2 of 2: signature. Nothing is signed yet.');
};
$('sign-back').onclick=()=>{signStep=1;renderSignStep();
  setStatus('Step 1 of 2: review & approve. Nothing is signed yet.');};
$('sign-confirm').onclick=()=>decideSign(true);
$('reject').onclick=()=>decideSign(false);
$('sign-reject-2').onclick=()=>decideSign(false);
const approvalMode=typeof location!=='undefined'?new URLSearchParams(location.search).get('approval'):null;
async function decideConsent(approved){
  if(currentConsentId)await send({type:'KAT_CONSENT_FROM_UI',consentId:currentConsentId,userApproved:approved});
  await refresh();
  // Approval window: decision made, close so the portal pill is visible.
  if(approvalMode&&!state?.pendingConsents?.length)setTimeout(()=>window.close(),600);
}
$('perm-approve').onclick=()=>decideConsent(true);
$('perm-reject').onclick=()=>decideConsent(false);
refresh();
// Live portfolio auto-refresh: every 15s while the wallet is open
// and unlocked (Assets/Inscriptions/Runes/Activity + balance),
// on the same 1.5s state-poll timer (every 10th tick).
// refreshGateway(true) chains refreshPortfolio(); in-flight
// guards in both keep a slow gateway from stacking requests.
const AUTO_REFRESH_MS=15000;
let pollTicks=0;
setInterval(()=>{refresh();
  if(++pollTicks%(AUTO_REFRESH_MS/1500)===0
    &&state?.unlocked&&!document.hidden)refreshGateway(true);},1500);
