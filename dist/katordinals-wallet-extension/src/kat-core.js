
// Real KAT wallet core for the extension: BIP39 + BIP32/BIP86 Taproot.
// Pure JS + WebCrypto. No Buffer, no WASM, no mock derivation, no logging.
// TESTNET default (tkat1); regtest explicit local only. No katMain:
// mainnet is not derived, displayed, or carried in separated test state.
// Coin types (2026-12-26 network-selector work): KAT testnet PRIMARY
// is BIP86 coin type 1 (same path shape as the web wallet / paper
// wallet, tkat1p). Coin type 3001 is the LEGACY testnet derivation
// every vault created before this change used — it is detected,
// scanned and labelled, never silently switched: an existing vault
// keeps unlocking to its legacy 3001 address, a new vault's primary
// address is coin 1. Mainnet coin 3001 (kat1) is NOT derived here.
export const KAT_COIN_TYPES = Object.freeze({ primary: 1, legacy: 3001 });
export const KAT_NETWORKS = {
  katTest:{id:'katTest',label:'KAT Testnet',hrp:'tkat',coinType:3001},
  katRegtest:{id:'katRegtest',label:'KAT Regtest',hrp:'bcrt',coinType:3001},
};
const WORDS = "abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual adapt add addict address adjust admit adult advance advice aerobic affair afford afraid again age agent agree ahead aim air airport aisle alarm album alcohol alert alien all alley allow almost alone alpha already also alter always amateur amazing among amount amused analyst anchor ancient anger angle angry animal ankle announce annual another answer antenna antique anxiety any apart apology appear apple approve april arch arctic area arena argue arm armed armor army around arrange arrest arrive arrow art artefact artist artwork ask aspect assault asset assist assume asthma athlete atom attack attend attitude attract auction audit august aunt author auto autumn average avocado avoid awake aware away awesome awful awkward axis baby bachelor bacon badge bag balance balcony ball bamboo banana banner bar barely bargain barrel base basic basket battle beach bean beauty because become beef before begin behave behind believe below belt bench benefit best betray better between beyond bicycle bid bike bind biology bird birth bitter black blade blame blanket blast bleak bless blind blood blossom blouse blue blur blush board boat body boil bomb bone bonus book boost border boring borrow boss bottom bounce box boy bracket brain brand brass brave bread breeze brick bridge brief bright bring brisk broccoli broken bronze broom brother brown brush bubble buddy budget buffalo build bulb bulk bullet bundle bunker burden burger burst bus business busy butter buyer buzz cabbage cabin cable cactus cage cake call calm camera camp can canal cancel candy cannon canoe canvas canyon capable capital captain car carbon card cargo carpet carry cart case cash casino castle casual cat catalog catch category cattle caught cause caution cave ceiling celery cement census century cereal certain chair chalk champion change chaos chapter charge chase chat cheap check cheese chef cherry chest chicken chief child chimney choice choose chronic chuckle chunk churn cigar cinnamon circle citizen city civil claim clap clarify claw clay clean clerk clever click client cliff climb clinic clip clock clog close cloth cloud clown club clump cluster clutch coach coast coconut code coffee coil coin collect color column combine come comfort comic common company concert conduct confirm congress connect consider control convince cook cool copper copy coral core corn correct cost cotton couch country couple course cousin cover coyote crack cradle craft cram crane crash crater crawl crazy cream credit creek crew cricket crime crisp critic crop cross crouch crowd crucial cruel cruise crumble crunch crush cry crystal cube culture cup cupboard curious current curtain curve cushion custom cute cycle dad damage damp dance danger daring dash daughter dawn day deal debate debris decade december decide decline decorate decrease deer defense define defy degree delay deliver demand demise denial dentist deny depart depend deposit depth deputy derive describe desert design desk despair destroy detail detect develop device devote diagram dial diamond diary dice diesel diet differ digital dignity dilemma dinner dinosaur direct dirt disagree discover disease dish dismiss disorder display distance divert divide divorce dizzy doctor document dog doll dolphin domain donate donkey donor door dose double dove draft dragon drama drastic draw dream dress drift drill drink drip drive drop drum dry duck dumb dune during dust dutch duty dwarf dynamic eager eagle early earn earth easily east easy echo ecology economy edge edit educate effort egg eight either elbow elder electric elegant element elephant elevator elite else embark embody embrace emerge emotion employ empower empty enable enact end endless endorse enemy energy enforce engage engine enhance enjoy enlist enough enrich enroll ensure enter entire entry envelope episode equal equip era erase erode erosion error erupt escape essay essence estate eternal ethics evidence evil evoke evolve exact example excess exchange excite exclude excuse execute exercise exhaust exhibit exile exist exit exotic expand expect expire explain expose express extend extra eye eyebrow fabric face faculty fade faint faith fall false fame family famous fan fancy fantasy farm fashion fat fatal father fatigue fault favorite feature february federal fee feed feel female fence festival fetch fever few fiber fiction field figure file film filter final find fine finger finish fire firm first fiscal fish fit fitness fix flag flame flash flat flavor flee flight flip float flock floor flower fluid flush fly foam focus fog foil fold follow food foot force forest forget fork fortune forum forward fossil foster found fox fragile frame frequent fresh friend fringe frog front frost frown frozen fruit fuel fun funny furnace fury future gadget gain galaxy gallery game gap garage garbage garden garlic garment gas gasp gate gather gauge gaze general genius genre gentle genuine gesture ghost giant gift giggle ginger giraffe girl give glad glance glare glass glide glimpse globe gloom glory glove glow glue goat goddess gold good goose gorilla gospel gossip govern gown grab grace grain grant grape grass gravity great green grid grief grit grocery group grow grunt guard guess guide guilt guitar gun gym habit hair half hammer hamster hand happy harbor hard harsh harvest hat have hawk hazard head health heart heavy hedgehog height hello helmet help hen hero hidden high hill hint hip hire history hobby hockey hold hole holiday hollow home honey hood hope horn horror horse hospital host hotel hour hover hub huge human humble humor hundred hungry hunt hurdle hurry hurt husband hybrid ice icon idea identify idle ignore ill illegal illness image imitate immense immune impact impose improve impulse inch include income increase index indicate indoor industry infant inflict inform inhale inherit initial inject injury inmate inner innocent input inquiry insane insect inside inspire install intact interest into invest invite involve iron island isolate issue item ivory jacket jaguar jar jazz jealous jeans jelly jewel job join joke journey joy judge juice jump jungle junior junk just kangaroo keen keep ketchup key kick kid kidney kind kingdom kiss kit kitchen kite kitten kiwi knee knife knock know lab label labor ladder lady lake lamp language laptop large later latin laugh laundry lava law lawn lawsuit layer lazy leader leaf learn leave lecture left leg legal legend leisure lemon lend length lens leopard lesson letter level liar liberty library license life lift light like limb limit link lion liquid list little live lizard load loan lobster local lock logic lonely long loop lottery loud lounge love loyal lucky luggage lumber lunar lunch luxury lyrics machine mad magic magnet maid mail main major make mammal man manage mandate mango mansion manual maple marble march margin marine market marriage mask mass master match material math matrix matter maximum maze meadow mean measure meat mechanic medal media melody melt member memory mention menu mercy merge merit merry mesh message metal method middle midnight milk million mimic mind minimum minor minute miracle mirror misery miss mistake mix mixed mixture mobile model modify mom moment monitor monkey monster month moon moral more morning mosquito mother motion motor mountain mouse move movie much muffin mule multiply muscle museum mushroom music must mutual myself mystery myth naive name napkin narrow nasty nation nature near neck need negative neglect neither nephew nerve nest net network neutral never news next nice night noble noise nominee noodle normal north nose notable note nothing notice novel now nuclear number nurse nut oak obey object oblige obscure observe obtain obvious occur ocean october odor off offer office often oil okay old olive olympic omit once one onion online only open opera opinion oppose option orange orbit orchard order ordinary organ orient original orphan ostrich other outdoor outer output outside oval oven over own owner oxygen oyster ozone pact paddle page pair palace palm panda panel panic panther paper parade parent park parrot party pass patch path patient patrol pattern pause pave payment peace peanut pear peasant pelican pen penalty pencil people pepper perfect permit person pet phone photo phrase physical piano picnic picture piece pig pigeon pill pilot pink pioneer pipe pistol pitch pizza place planet plastic plate play please pledge pluck plug plunge poem poet point polar pole police pond pony pool popular portion position possible post potato pottery poverty powder power practice praise predict prefer prepare present pretty prevent price pride primary print priority prison private prize problem process produce profit program project promote proof property prosper protect proud provide public pudding pull pulp pulse pumpkin punch pupil puppy purchase purity purpose purse push put puzzle pyramid quality quantum quarter question quick quit quiz quote rabbit raccoon race rack radar radio rail rain raise rally ramp ranch random range rapid rare rate rather raven raw razor ready real reason rebel rebuild recall receive recipe record recycle reduce reflect reform refuse region regret regular reject relax release relief rely remain remember remind remove render renew rent reopen repair repeat replace report require rescue resemble resist resource response result retire retreat return reunion reveal review reward rhythm rib ribbon rice rich ride ridge rifle right rigid ring riot ripple risk ritual rival river road roast robot robust rocket romance roof rookie room rose rotate rough round route royal rubber rude rug rule run runway rural sad saddle sadness safe sail salad salmon salon salt salute same sample sand satisfy satoshi sauce sausage save say scale scan scare scatter scene scheme school science scissors scorpion scout scrap screen script scrub sea search season seat second secret section security seed seek segment select sell seminar senior sense sentence series service session settle setup seven shadow shaft shallow share shed shell sheriff shield shift shine ship shiver shock shoe shoot shop short shoulder shove shrimp shrug shuffle shy sibling sick side siege sight sign silent silk silly silver similar simple since sing siren sister situate six size skate sketch ski skill skin skirt skull slab slam sleep slender slice slide slight slim slogan slot slow slush small smart smile smoke smooth snack snake snap sniff snow soap soccer social sock soda soft solar soldier solid solution solve someone song soon sorry sort soul sound soup source south space spare spatial spawn speak special speed spell spend sphere spice spider spike spin spirit split spoil sponsor spoon sport spot spray spread spring spy square squeeze squirrel stable stadium staff stage stairs stamp stand start state stay steak steel stem step stereo stick still sting stock stomach stone stool story stove strategy street strike strong struggle student stuff stumble style subject submit subway success such sudden suffer sugar suggest suit summer sun sunny sunset super supply supreme sure surface surge surprise surround survey suspect sustain swallow swamp swap swarm swear sweet swift swim swing switch sword symbol symptom syrup system table tackle tag tail talent talk tank tape target task taste tattoo taxi teach team tell ten tenant tennis tent term test text thank that theme then theory there they thing this thought three thrive throw thumb thunder ticket tide tiger tilt timber time tiny tip tired tissue title toast tobacco today toddler toe together toilet token tomato tomorrow tone tongue tonight tool tooth top topic topple torch tornado tortoise toss total tourist toward tower town toy track trade traffic tragic train transfer trap trash travel tray treat tree trend trial tribe trick trigger trim trip trophy trouble truck true truly trumpet trust truth try tube tuition tumble tuna tunnel turkey turn turtle twelve twenty twice twin twist two type typical ugly umbrella unable unaware uncle uncover under undo unfair unfold unhappy uniform unique unit universe unknown unlock until unusual unveil update upgrade uphold upon upper upset urban urge usage use used useful useless usual utility vacant vacuum vague valid valley valve van vanish vapor various vast vault vehicle velvet vendor venture venue verb verify version very vessel veteran viable vibrant vicious victory video view village vintage violin virtual virus visa visit visual vital vivid vocal voice void volcano volume vote voyage wage wagon wait walk wall walnut want warfare warm warrior wash wasp waste water wave way wealth weapon wear weasel weather web wedding weekend weird welcome west wet whale what wheat wheel when where whip whisper wide width wife wild will win window wine wing wink winner winter wire wisdom wise wish witness wolf woman wonder wood wool word work world worry worth wrap wreck wrestle wrist write wrong yard year yellow you young youth zebra zero zone zoo".split(' ');
const WORD_INDEX = new Map(WORDS.map((w,i)=>[w,i]));
const enc = new TextEncoder();
// Accept how people actually paste a phrase: numbered lists
// ("1. word 2. word"), commas/semicolons, line breaks, capitals.
// Only numbering/punctuation is stripped — unknown words still fail
// validation, nothing is silently dropped or corrected.
export const normalizeMnemonic = (m)=>String(m||'').normalize('NFKD').toLowerCase()
  .replace(/[#]?\d+\s*[.):\-]\s*/g,' ')
  .replace(/[,;|/]+/g,' ')
  .replace(/[^a-z\s]/g,' ')
  .trim().replace(/\s+/g,' ');
// Specific, safe diagnosis for the import UI: counts/positions only,
// never echoes the words themselves.
export async function diagnoseMnemonic(mnemonic){
  const words=normalizeMnemonic(mnemonic).split(' ').filter(Boolean);
  if(!words.length) return {ok:false,code:'EMPTY',count:0,message:'Paste or type your 12 or 24 recovery words.'};
  if(![12,15,18,21,24].includes(words.length))
    return {ok:false,code:'WORD_COUNT',count:words.length,
      message:`Found ${words.length} word${words.length===1?'':'s'} — a recovery phrase is 12 or 24 words. Check for a missing or extra word.`};
  const bad=words.findIndex(w=>!WORD_INDEX.has(w));
  if(bad>=0) return {ok:false,code:'UNKNOWN_WORD',count:words.length,position:bad+1,
    message:`Word #${bad+1} is not a standard recovery word — check its spelling.`};
  if(!(await validateMnemonic(words.join(' '))))
    return {ok:false,code:'CHECKSUM',count:words.length,
      message:'Words look valid but the phrase checksum fails — a word is wrong or out of order. Check against your written backup.'};
  return {ok:true,code:'OK',count:words.length,message:`${words.length}-word phrase valid.`};
}
async function sha256(bytes){return new Uint8Array(await crypto.subtle.digest('SHA-256',bytes));}
async function hmac(key,data,hash='SHA-512'){
  const k=await crypto.subtle.importKey('raw',key,{name:'HMAC',hash},false,['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC',k,data));
}
export async function generateMnemonic(strength=128){
  if(![128,160,192,224,256].includes(strength)) throw new Error('BAD_ENTROPY_STRENGTH');
  const entropy=crypto.getRandomValues(new Uint8Array(strength/8));
  const hash=await sha256(entropy);
  const bits=[];
  for(const b of entropy) for(let i=7;i>=0;i--) bits.push((b>>i)&1);
  for(let i=0;i<strength/32;i++) bits.push((hash[0]>>(7-i))&1);
  const words=[];
  for(let i=0;i<bits.length;i+=11){
    let idx=0; for(let j=0;j<11;j++) idx=(idx<<1)|bits[i+j];
    words.push(WORDS[idx]);
  }
  entropy.fill(0); hash.fill(0);
  return words.join(' ');
}
export async function validateMnemonic(mnemonic){
  const words=normalizeMnemonic(mnemonic).split(' ').filter(Boolean);
  if(![12,15,18,21,24].includes(words.length)) return false;
  const bits=[];
  for(const w of words){
    const idx=WORD_INDEX.get(w); if(idx===undefined) return false;
    for(let i=10;i>=0;i--) bits.push((idx>>i)&1);
  }
  const entropyBits=bits.length*32/33, checksumBits=bits.length-entropyBits;
  const entropy=new Uint8Array(entropyBits/8);
  for(let i=0;i<entropyBits;i++) if(bits[i]) entropy[i>>3]|=1<<(7-(i&7));
  const hash=await sha256(entropy);
  let ok=true;
  for(let i=0;i<checksumBits;i++) if(bits[entropyBits+i]!==((hash[0]>>(7-i))&1)) ok=false;
  entropy.fill(0); hash.fill(0);
  return ok;
}
export async function mnemonicToSeed(mnemonic,passphrase=''){
  const key=await crypto.subtle.importKey('raw',enc.encode(normalizeMnemonic(mnemonic)),'PBKDF2',false,['deriveBits']);
  const bits=await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-512',salt:enc.encode('mnemonic'+String(passphrase||'').normalize('NFKD')),iterations:2048},key,512);
  return new Uint8Array(bits);
}
// secp256k1 (BigInt, affine; setup-time derivation only)
const P=(1n<<256n)-(1n<<32n)-977n;
const N=0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const G={x:0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
         y:0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n};
const mod=(a,m=P)=>((a%m)+m)%m;
function modInv(a,m=P){let [or,r]=[mod(a,m),m],[os,s]=[1n,0n];while(r){const q=or/r;[or,r]=[r,or-q*r];[os,s]=[s,os-q*s];}return mod(os,m);}
function pointAdd(a,b){
  if(!a) return b; if(!b) return a;
  if(a.x===b.x && mod(a.y+b.y)===0n) return null;
  const lam=a.x===b.x&&a.y===b.y?mod(3n*a.x*a.x*modInv(2n*a.y)):mod((b.y-a.y)*modInv(b.x-a.x));
  const x=mod(lam*lam-a.x-b.x); return {x,y:mod(lam*(a.x-x)-a.y)};
}
function pointMul(k,point=G){let r=null,a=point;k=mod(k,N);while(k){if(k&1n)r=pointAdd(r,a);a=pointAdd(a,a);k>>=1n;}return r;}
const bytesToBig=(b)=>BigInt('0x'+([...b].map(x=>x.toString(16).padStart(2,'0')).join('')||'0'));
function bigToBytes(v,len=32){const out=new Uint8Array(len);for(let i=len-1;i>=0;i--){out[i]=Number(v&255n);v>>=8n;}return out;}
function compressed(point){const out=new Uint8Array(33);out[0]=(point.y&1n)?3:2;out.set(bigToBytes(point.x),1);return out;}
async function ckdPriv(node,index){
  const data=new Uint8Array(37);
  if(index>=0x80000000){data.set(node.priv,1);}else{data.set(compressed(pointMul(bytesToBig(node.priv))));}
  new DataView(data.buffer).setUint32(33,index>>>0,false);
  const I=await hmac(node.chain,data);
  const child=(bytesToBig(I.slice(0,32))+bytesToBig(node.priv))%N;
  if(child===0n) throw new Error('BIP32_INVALID_CHILD');
  const out={priv:bigToBytes(child),chain:I.slice(32)}; I.fill(0); data.fill(0); return out;
}
export function parseKatPath(path){
  const m=String(path||"m/86'/3001'/0'/0/0").trim().match(/^m\/86'\/3001'\/(\d+)'\/([01])\/(\d+)$/);
  if(!m) throw new Error("Only KAT BIP86 paths m/86'/3001'/account'/change/index are supported");
  const account=Number(m[1]),change=Number(m[2]),index=Number(m[3]);
  if(account>=0x80000000||index>=0x80000000) throw new Error('DERIVATION_INDEX_TOO_LARGE');
  return {account,change,index,path:`m/86'/3001'/${account}'/${change}/${index}`};
}
const BECH32='qpzry9x8gf2tvdw0s3jn54khce6mua7l';
function bech32Polymod(values){const gen=[0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3];let chk=1;for(const v of values){const top=chk>>25;chk=((chk&0x1ffffff)<<5)^v;for(let i=0;i<5;i++)if((top>>i)&1)chk^=gen[i];}return chk;}
function hrpExpand(hrp){const out=[];for(const c of hrp)out.push(c.charCodeAt(0)>>5);out.push(0);for(const c of hrp)out.push(c.charCodeAt(0)&31);return out;}
function convertBits(data,from,to,pad=true){let acc=0,bits=0;const out=[],max=(1<<to)-1;for(const v of data){acc=(acc<<from)|v;bits+=from;while(bits>=to){bits-=to;out.push((acc>>bits)&max);}}if(pad&&bits)out.push((acc<<(to-bits))&max);return out;}
function bech32mEncode(hrp,witnessVersion,program){
  const data=[witnessVersion,...convertBits(program,8,5)];
  const pm=bech32Polymod([...hrpExpand(hrp),...data,0,0,0,0,0,0])^0x2bc830a3;
  const checksum=[0,1,2,3,4,5].map(i=>(pm>>(5*(5-i)))&31);
  return hrp+'1'+[...data,...checksum].map(v=>BECH32[v]).join('');
}
async function taggedHash(tag,data){
  const th=await sha256(enc.encode(tag));
  const msg=new Uint8Array(th.length*2+data.length);msg.set(th);msg.set(th,th.length);msg.set(data,th.length*2);
  const out=await sha256(msg); th.fill(0); msg.fill(0); return out;
}
export async function deriveKatTaproot(seed,{network='katTest',account=0,change=0,index=0,path=null}={}){
  const net=KAT_NETWORKS[network]; if(!net) throw new Error('UNKNOWN_KAT_NETWORK');
  const parsed=path?parseKatPath(path):parseKatPath(`m/86'/3001'/${account}'/${change}/${index}`);
  const I=await hmac(enc.encode('Bitcoin seed'),seed);
  let node={priv:I.slice(0,32),chain:I.slice(32)}; I.fill(0);
  for(const idx of [86+0x80000000,3001+0x80000000,parsed.account+0x80000000,parsed.change,parsed.index]){
    const next=await ckdPriv(node,idx); node.priv.fill(0); node.chain.fill(0); node=next;
  }
  const internal=pointMul(bytesToBig(node.priv));
  const xonly=bigToBytes(internal.x);
  const tweak=await taggedHash('TapTweak',xonly);
  const tweaked=pointAdd(internal.y%2n===0n?internal:{x:internal.x,y:P-internal.y},pointMul(bytesToBig(tweak)));
  const outputKey=bigToBytes(tweaked.x);
  const address=bech32mEncode(net.hrp,1,outputKey);
  node.priv.fill(0); node.chain.fill(0); tweak.fill(0);
  return {address,path:parsed.path,network:net.id,account:parsed.account,change:parsed.change,index:parsed.index};
}
// --- Generic BIP86 derivation (network selector, 2026-12-26) ---
// One derivation core for every LIVE test network the selector
// offers: KAT Testnet primary (tkat, coin 1), KAT Testnet legacy
// (tkat, coin 3001, detection only for existing vaults) and Bitcoin
// Testnet (tb, coin 1). Mainnet HRPs ('kat', 'bc') are refused by
// construction — the allowlist below has no mainnet entry.
export const TAPROOT_DERIVATIONS = Object.freeze({
  katTestPrimary: Object.freeze({ hrp: 'tkat', coinType: 1 }),
  katTestLegacy: Object.freeze({ hrp: 'tkat', coinType: 3001 }),
  btcTest: Object.freeze({ hrp: 'tb', coinType: 1 }),
});
export function parseBip86Path(path){
  const m=String(path||'').trim()
    .match(/^m\/86'\/(\d+)'\/(\d+)'\/([01])\/(\d+)$/);
  if(!m) throw new Error('BAD_BIP86_PATH');
  const coinType=Number(m[1]),account=Number(m[2]),
    change=Number(m[3]),index=Number(m[4]);
  if(![1,3001].includes(coinType)) throw new Error('BAD_BIP86_COIN_TYPE');
  if(account>=0x80000000||index>=0x80000000) throw new Error('DERIVATION_INDEX_TOO_LARGE');
  return {coinType,account,change,index,
    path:`m/86'/${coinType}'/${account}'/${change}/${index}`};
}
export function bip86Path(coinType,account=0,change=0,index=0){
  return `m/86'/${coinType}'/${account}'/${change}/${index}`;
}
async function deriveNodePath(seed,indices){
  const I=await hmac(enc.encode('Bitcoin seed'),seed);
  let node={priv:I.slice(0,32),chain:I.slice(32)}; I.fill(0);
  for(const idx of indices){
    const next=await ckdPriv(node,idx);
    node.priv.fill(0); node.chain.fill(0); node=next;
  }
  return node;
}
export async function deriveTaprootAddress(seed,{hrp,coinType,account=0,change=0,index=0}={}){
  const spec=Object.values(TAPROOT_DERIVATIONS)
    .find((d)=>d.hrp===hrp&&d.coinType===coinType);
  if(!spec) throw new Error('DERIVATION_NOT_ALLOWED');
  const node=await deriveNodePath(seed,
    [86+0x80000000,coinType+0x80000000,account+0x80000000,change,index]);
  try{
    const internal=pointMul(bytesToBig(node.priv));
    const xonly=bigToBytes(internal.x);
    const tweak=await taggedHash('TapTweak',xonly);
    const tweaked=pointAdd(internal.y%2n===0n?internal
      :{x:internal.x,y:P-internal.y},pointMul(bytesToBig(tweak)));
    tweak.fill(0);
    return { address: bech32mEncode(hrp,1,bigToBytes(tweaked.x)),
      path: bip86Path(coinType,account,change,index), hrp, coinType,
      account, change, index };
  } finally { node.priv.fill(0); node.chain.fill(0); }
}
// Every address the network selector can show for one phrase:
// KAT primary (coin 1), KAT legacy (coin 3001, detection/label) and
// Bitcoin Testnet (tb, coin 1). No mainnet address is derived.
export async function walletNetworkAddresses(mnemonic,
  {passphrase='',account=0,change=0,index=0}={}){
  if(!(await validateMnemonic(mnemonic))) throw new Error('INVALID_MNEMONIC');
  const seed=await mnemonicToSeed(mnemonic,passphrase);
  try{
    const [primary,legacy,btcTest]=await Promise.all([
      deriveTaprootAddress(seed,{...TAPROOT_DERIVATIONS.katTestPrimary,account,change,index}),
      deriveTaprootAddress(seed,{...TAPROOT_DERIVATIONS.katTestLegacy,account,change,index}),
      deriveTaprootAddress(seed,{...TAPROOT_DERIVATIONS.btcTest,account,change,index}),
    ]);
    return Object.freeze({ katTestPrimary: primary,
      katTestLegacy: legacy, btcTest });
  } finally { seed.fill(0); }
}

// --- BIP340 Schnorr (Taproot key-path) ---
// The tweaked private key never leaves this closure: callers get the
// testnet address, the internal x-only key (public, for PSBT
// tap_internal_key), and signSchnorr(hash32) -> 64-byte signature hex.
// There is deliberately no key/seed export. destroy() zeroizes.
const hexOf=(b)=>[...b].map(x=>x.toString(16).padStart(2,'0')).join('');
const bytesOfHex=(h)=>new Uint8Array(h.match(/../g).map(x=>parseInt(x,16)));
function liftX(x){
  if(x>=P) return null;
  const y2=mod(x*x*x+7n);
  let y=1n,base=y2,exp=(P+1n)/4n;
  while(exp){if(exp&1n)y=mod(y*base);base=mod(base*base);exp>>=1n;}
  if(mod(y*y)!==y2) return null;
  return {x,y:(y&1n)?P-y:y}; // even-y representative
}
export async function verifySchnorr(xonlyHex,msg32,sigHex){
  try{
    if(!/^[0-9a-f]{64}$/.test(xonlyHex)||!/^[0-9a-f]{128}$/.test(sigHex)
      ||!(msg32 instanceof Uint8Array)||msg32.length!==32) return false;
    const Ppt=liftX(BigInt('0x'+xonlyHex)); if(!Ppt) return false;
    const r=BigInt('0x'+sigHex.slice(0,64)), s=BigInt('0x'+sigHex.slice(64));
    if(r>=P||s>=N) return false;
    const eBytes=await taggedHash('BIP0340/challenge',
      new Uint8Array([...bytesOfHex(sigHex.slice(0,64)),...bytesOfHex(xonlyHex),...msg32]));
    const e=mod(bytesToBig(eBytes),N); eBytes.fill(0);
    const R=pointAdd(pointMul(s),pointMul(mod(N-e,N),Ppt));
    return !!R&&(R.y&1n)===0n&&R.x===r;
  }catch{return false;}
}
async function schnorrSign(tweakedPriv,outputKey,msg32){
  const d=bytesToBig(tweakedPriv);
  const aux=crypto.getRandomValues(new Uint8Array(32));
  const auxHash=await taggedHash('BIP0340/aux',aux); aux.fill(0);
  const t=bigToBytes(d^bytesToBig(auxHash)); auxHash.fill(0);
  const rand=await taggedHash('BIP0340/nonce',new Uint8Array([...t,...outputKey,...msg32]));
  t.fill(0);
  let k=mod(bytesToBig(rand),N); rand.fill(0);
  if(k===0n) throw new Error('SCHNORR_NONCE_FAIL');
  const R=pointMul(k);
  if(R.y&1n) k=N-k;
  const eBytes=await taggedHash('BIP0340/challenge',
    new Uint8Array([...bigToBytes(R.x),...outputKey,...msg32]));
  const e=mod(bytesToBig(eBytes),N); eBytes.fill(0);
  const sig=hexOf(bigToBytes(R.x))+hexOf(bigToBytes(mod(k+e*d,N)));
  if(!(await verifySchnorr(hexOf(outputKey),msg32,sig))) throw new Error('SCHNORR_SELF_VERIFY_FAIL');
  return sig;
}
// BIP341 script-path output key: Q = lift_x(internal) +
// hash_TapTweak(internal || merkleRoot) * G. Public-key math only —
// used to derive the FORGE inscription commit address in-wallet.
// merkleRootHex is the single TapLeaf hash for a one-leaf tree.
export async function taprootScriptPathOutput(internalKeyHex,merkleRootHex){
  if(!/^[0-9a-f]{64}$/.test(internalKeyHex??'')
    ||!/^[0-9a-f]{64}$/.test(merkleRootHex??'')) throw new Error('BAD_TAPROOT_KEYS');
  const internal=liftX(BigInt('0x'+internalKeyHex));
  if(!internal) throw new Error('BAD_TAPROOT_KEYS');
  const tweak=await taggedHash('TapTweak',
    new Uint8Array([...bytesOfHex(internalKeyHex),...bytesOfHex(merkleRootHex)]));
  const t=bytesToBig(tweak); tweak.fill(0);
  if(t>=N) throw new Error('BAD_TAPROOT_TWEAK');
  const q=pointAdd(internal,pointMul(t));
  if(!q) throw new Error('BAD_TAPROOT_TWEAK');
  return Object.freeze({outputKeyHex:hexOf(bigToBytes(q.x)),
    parity:Number(q.y&1n)});
}
export function encodeKatTaprootAddress(hrp,outputKeyHex){
  if(!['tkat','bcrt'].includes(hrp)||!/^[0-9a-f]{64}$/.test(outputKeyHex??''))
    throw new Error('BAD_TAPROOT_ADDRESS');
  return bech32mEncode(hrp,1,bytesOfHex(outputKeyHex));
}
// TESTNET ONLY signer factory for FORGE PSBT approval. Regtest/mainnet
// signing objects are never constructed here.
export async function createKatTestnetTaprootSigner(mnemonic,{passphrase='',account=0,path=null}={}){
  if(!(await validateMnemonic(mnemonic))) throw new Error('INVALID_MNEMONIC');
  const parsed=path?parseKatPath(path):parseKatPath(`m/86'/3001'/${account}'/0/0`);
  const seed=await mnemonicToSeed(mnemonic,passphrase);
  let node=null;
  try{
    const I=await hmac(enc.encode('Bitcoin seed'),seed);
    node={priv:I.slice(0,32),chain:I.slice(32)}; I.fill(0);
    for(const idx of [86+0x80000000,3001+0x80000000,parsed.account+0x80000000,parsed.change,parsed.index]){
      const next=await ckdPriv(node,idx); node.priv.fill(0); node.chain.fill(0); node=next;
    }
    const internal=pointMul(bytesToBig(node.priv));
    const xonly=bigToBytes(internal.x);
    const tweak=await taggedHash('TapTweak',xonly);
    const d0=internal.y%2n===0n?bytesToBig(node.priv):N-bytesToBig(node.priv);
    let tweakedPriv=bigToBytes(mod(d0+bytesToBig(tweak),N)); tweak.fill(0);
    // BIP341 parity: the spending key is negated when the output
    // point has odd y, so the x-only key's even-y representative is
    // the one the BIP340 signature verifies against.
    const outputPoint=pointMul(bytesToBig(tweakedPriv));
    if(outputPoint.y&1n) tweakedPriv=bigToBytes(N-bytesToBig(tweakedPriv));
    const outputKey=bigToBytes(outputPoint.x);
    const address=bech32mEncode(KAT_NETWORKS.katTest.hrp,1,outputKey);
    // Internal (untweaked, even-y) key: signs the inscription reveal
    // tapscript `<internal> OP_CHECKSIG OP_FALSE OP_IF "ord" …`.
    // Same closure-only rule as the tweaked key — never exported.
    const internalPriv=bigToBytes(d0);
    let destroyed=false;
    return Object.freeze({
      address, network:'katTest', path:parsed.path,
      internalKeyHex:hexOf(xonly), outputKeyHex:hexOf(outputKey),
      signSchnorr:async(msg32)=>{
        if(destroyed) throw new Error('SIGNER_DESTROYED');
        if(!(msg32 instanceof Uint8Array)||msg32.length!==32) throw new Error('BAD_SIGHASH');
        return schnorrSign(tweakedPriv,outputKey,msg32);
      },
      signSchnorrInternal:async(msg32)=>{
        if(destroyed) throw new Error('SIGNER_DESTROYED');
        if(!(msg32 instanceof Uint8Array)||msg32.length!==32) throw new Error('BAD_SIGHASH');
        return schnorrSign(internalPriv,xonly,msg32);
      },
      destroy:()=>{destroyed=true;tweakedPriv.fill(0);internalPriv.fill(0);},
    });
  } finally {
    seed.fill(0);
    if(node){node.priv.fill(0);node.chain.fill(0);}
  }
}
// Generic Taproot key-path signer for the LIVE test networks
// (network selector): KAT Testnet primary coin 1 (tkat) and Bitcoin
// Testnet coin 1 (tb). Same closure-only rule as the KAT signer:
// the tweaked private key never leaves this closure, there is no
// key/seed export, destroy() zeroizes. Mainnet HRPs are refused —
// TAPROOT_DERIVATIONS has no mainnet entry, so no mainnet signer
// can be constructed. Legacy coin 3001 signing stays on
// createKatTestnetTaprootSigner above (existing vaults, unchanged).
export async function createTaprootSigner(mnemonic,
  {passphrase='',derivation='btcTest',account=0,change=0,index=0}={}){
  const spec=TAPROOT_DERIVATIONS[derivation];
  if(!spec) throw new Error('DERIVATION_NOT_ALLOWED');
  if(!(await validateMnemonic(mnemonic))) throw new Error('INVALID_MNEMONIC');
  const seed=await mnemonicToSeed(mnemonic,passphrase);
  let node=null;
  try{
    node=await deriveNodePath(seed,
      [86+0x80000000,spec.coinType+0x80000000,account+0x80000000,change,index]);
    const internal=pointMul(bytesToBig(node.priv));
    const xonly=bigToBytes(internal.x);
    const tweak=await taggedHash('TapTweak',xonly);
    const d0=internal.y%2n===0n?bytesToBig(node.priv):N-bytesToBig(node.priv);
    let tweakedPriv=bigToBytes(mod(d0+bytesToBig(tweak),N)); tweak.fill(0);
    const outputPoint=pointMul(bytesToBig(tweakedPriv));
    if(outputPoint.y&1n) tweakedPriv=bigToBytes(N-bytesToBig(tweakedPriv));
    const outputKey=bigToBytes(outputPoint.x);
    const address=bech32mEncode(spec.hrp,1,outputKey);
    const internalPriv=bigToBytes(d0);
    let destroyed=false;
    return Object.freeze({
      address, derivation, hrp:spec.hrp, coinType:spec.coinType,
      path:bip86Path(spec.coinType,account,change,index),
      internalKeyHex:hexOf(xonly), outputKeyHex:hexOf(outputKey),
      signSchnorr:async(msg32)=>{
        if(destroyed) throw new Error('SIGNER_DESTROYED');
        if(!(msg32 instanceof Uint8Array)||msg32.length!==32) throw new Error('BAD_SIGHASH');
        return schnorrSign(tweakedPriv,outputKey,msg32);
      },
      signSchnorrInternal:async(msg32)=>{
        if(destroyed) throw new Error('SIGNER_DESTROYED');
        if(!(msg32 instanceof Uint8Array)||msg32.length!==32) throw new Error('BAD_SIGHASH');
        return schnorrSign(internalPriv,xonly,msg32);
      },
      destroy:()=>{destroyed=true;tweakedPriv.fill(0);internalPriv.fill(0);},
    });
  } finally {
    seed.fill(0);
    if(node){node.priv.fill(0);node.chain.fill(0);}
  }
}
export async function katAddressesForMnemonic(mnemonic,{passphrase='',account=0,path=null}={}){
  if(!(await validateMnemonic(mnemonic))) throw new Error('INVALID_MNEMONIC');
  const seed=await mnemonicToSeed(mnemonic,passphrase);
  try{
    const out={};
    for(const id of Object.keys(KAT_NETWORKS)) out[id]=await deriveKatTaproot(seed,{network:id,account,path});
    return out;
  } finally { seed.fill(0); }
}
