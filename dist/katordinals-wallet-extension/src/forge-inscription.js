// FORGE Ordinals inscription commit/reveal — TESTNET (tkat1p) only.
//
// Real tapscript envelope, no simulation:
//   script = <internal x-only> OP_CHECKSIG
//            OP_FALSE OP_IF "ord" <push 0x01> <content-type>
//            OP_0 <body chunk <=520B>… OP_ENDIF
// Commit output = P2TR script-path address for that single leaf
// (BIP341 TapLeaf/TapTweak, leaf version 0xc0). Reveal spends the
// commit UTXO script-path: witness [sig, script, control block],
// sig = BIP340 by the internal key over the BIP341 script-path
// sighash (ext_flag=1, key_version=0, codesep_pos=0xffffffff).
//
// Keys never enter this module: it receives the signer closure from
// kat-core (internalKeyHex + signSchnorrInternal) only. The wallet
// derives the commit address itself from the exact payload, so a
// requesting site cannot substitute a commit script/address it
// controls — it can only ask, the user approves hash/amounts, and
// the derivation is deterministic from the user's own key.
import { decodeKatTaprootAddress } from './psbt-packet.js';
import { taprootScriptPathOutput, encodeKatTaprootAddress, verifySchnorr }
  from './kat-core.js';

export const MAX_INSCRIPTION_PAYLOAD = 65536;
export const INSCRIPTION_CHUNK = 520; // tapscript push limit
export const DEFAULT_POSTAGE_SAT = 330;

const hexOf = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const bytesOfHex = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
const u32le = (n) => new Uint8Array(
  [n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >>> 24) & 0xff]);
const u64le = (n) => { const b = new Uint8Array(8); let v = BigInt(n);
  for (let i = 0; i < 8; i++) { b[i] = Number(v & 0xffn); v >>= 8n; } return b; };
const varint = (n) => n < 0xfd ? new Uint8Array([n])
  : n <= 0xffff ? concat(new Uint8Array([0xfd]), u32le(n).slice(0, 2))
  : concat(new Uint8Array([0xfe]), u32le(n));
const varBytes = (b) => concat(varint(b.length), b);
async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}
async function taggedHash(tag, data) {
  const th = await sha256(new TextEncoder().encode(tag));
  return sha256(concat(th, th, data));
}
export async function sha256Hex(bytes) { return hexOf(await sha256(bytes)); }

// Minimal data push (<=520 B). Empty push is OP_0 — the ord body tag.
function push(data) {
  if (data.length === 0) return new Uint8Array([0x00]);
  if (data.length < 76) return concat(new Uint8Array([data.length]), data);
  if (data.length <= 255) return concat(new Uint8Array([0x4c, data.length]), data);
  return concat(new Uint8Array([0x4d]), u32le(data.length).slice(0, 2), data);
}
const pushOverhead = (n) => n === 0 ? 1 : n < 76 ? 1 : n <= 255 ? 2 : 3;

export function buildInscriptionScript({ internalKeyHex, contentType, payload }) {
  if (!/^[0-9a-f]{64}$/.test(internalKeyHex ?? '')) {
    throw new Error('INSCRIPTION_BAD_INTERNAL_KEY');
  }
  if (typeof contentType !== 'string'
    || !/^[\w.+-]+\/[\w.+-]+$/.test(contentType) || contentType.length > 64) {
    throw new Error('INSCRIPTION_BAD_CONTENT_TYPE');
  }
  if (!(payload instanceof Uint8Array) || payload.length === 0) {
    throw new Error('INSCRIPTION_PAYLOAD_EMPTY');
  }
  if (payload.length > MAX_INSCRIPTION_PAYLOAD) {
    throw new Error('INSCRIPTION_PAYLOAD_TOO_LARGE');
  }
  const parts = [
    push(bytesOfHex(internalKeyHex)), new Uint8Array([0xac]), // OP_CHECKSIG
    new Uint8Array([0x00, 0x63]), // OP_FALSE OP_IF
    push(new TextEncoder().encode('ord')),
    push(new Uint8Array([0x01])), // tag 1: content-type
    push(new TextEncoder().encode(contentType)),
    new Uint8Array([0x00]), // OP_0: body tag (empty push)
  ];
  for (let i = 0; i < payload.length; i += INSCRIPTION_CHUNK) {
    parts.push(push(payload.slice(i, i + INSCRIPTION_CHUNK)));
  }
  parts.push(new Uint8Array([0x68])); // OP_ENDIF
  return concat(...parts);
}

// Strict inverse of buildInscriptionScript (ord envelope parse).
// Rejects non-minimal/oversized pushes, unknown structure, trailing
// bytes — anything this wallet did not itself construct.
export function parseInscriptionScript(script) {
  const fail = () => { throw new Error('INSCRIPTION_SCRIPT_INVALID'); };
  if (!(script instanceof Uint8Array) || script.length < 40) fail();
  let o = 0;
  const readPush = () => {
    if (o >= script.length) fail();
    const op = script[o++];
    if (op === 0x00) return new Uint8Array(0);
    let len;
    if (op < 0x4c) len = op;
    else if (op === 0x4c) { if (o >= script.length) fail(); len = script[o++]; }
    else if (op === 0x4d) {
      if (o + 2 > script.length) fail();
      len = script[o] | (script[o + 1] << 8); o += 2;
    } else fail();
    if (len > INSCRIPTION_CHUNK || o + len > script.length) fail();
    if (pushOverhead(len) !== (op < 0x4c ? 1 : op === 0x4c ? 2 : 3)) fail();
    const data = script.slice(o, o + len); o += len;
    return data;
  };
  const internal = readPush();
  if (internal.length !== 32) fail();
  if (script[o++] !== 0xac) fail(); // OP_CHECKSIG
  if (script[o++] !== 0x00 || script[o++] !== 0x63) fail(); // OP_FALSE OP_IF
  if (new TextDecoder().decode(readPush()) !== 'ord') fail();
  const tag = readPush();
  if (tag.length !== 1 || tag[0] !== 0x01) fail();
  const contentType = new TextDecoder().decode(readPush());
  if (!/^[\w.+-]+\/[\w.+-]+$/.test(contentType)) fail();
  if (readPush().length !== 0) fail(); // body tag
  const chunks = [];
  let bodyLen = 0;
  while (o < script.length && script[o] !== 0x68) {
    const chunk = readPush();
    if (chunk.length === 0) fail();
    chunks.push(chunk); bodyLen += chunk.length;
    if (bodyLen > MAX_INSCRIPTION_PAYLOAD) fail();
  }
  if (script[o++] !== 0x68 || o !== script.length) fail(); // OP_ENDIF, exact end
  if (bodyLen === 0) fail();
  // Chunking must be canonical: all but the last chunk are full.
  for (let i = 0; i < chunks.length - 1; i++) {
    if (chunks[i].length !== INSCRIPTION_CHUNK) fail();
  }
  return Object.freeze({ internalKeyHex: hexOf(internal), contentType,
    body: concat(...chunks), chunkCount: chunks.length });
}

// Exact reveal size accounting (must match the assembled tx byte for
// byte — tests assert vsize against the real signed reveal, incl.
// the 62,248 B Audio Studio One payload).
export function inscriptionScriptLength(payloadBytes, contentType) {
  let len = 33 + 1 + 2 + 4 + 2 // key push, CHECKSIG, FALSE/IF, "ord", tag1
    + pushOverhead(contentType.length) + contentType.length + 1 + 1; // ct, OP_0, ENDIF
  for (let left = payloadBytes; left > 0; left -= INSCRIPTION_CHUNK) {
    const n = Math.min(INSCRIPTION_CHUNK, left);
    len += pushOverhead(n) + n;
  }
  return len;
}
export function revealTxVsize({ payloadBytes, contentType, change = false,
  sighashType = 0 }) {
  const scriptLen = inscriptionScriptLength(payloadBytes, contentType);
  const witness = 1 // stack item count
    + 1 + 64 + (sighashType === 0 ? 0 : 1) // signature (+sighash byte)
    + varint(scriptLen).length + scriptLen
    + 1 + 33; // control block
  const outputs = change ? 2 : 1;
  const stripped = 4 + 1 + 41 + 1 + outputs * 43 + 4;
  const weight = stripped * 4 + 2 + witness; // marker+flag in witness weight
  return Math.ceil(weight / 4);
}

export async function deriveCommit({ internalKeyHex, contentType, payload }) {
  const script = buildInscriptionScript({ internalKeyHex, contentType, payload });
  const leafHash = await taggedHash('TapLeaf',
    concat(new Uint8Array([0xc0]), varBytes(script)));
  const { outputKeyHex, parity } =
    await taprootScriptPathOutput(internalKeyHex, hexOf(leafHash));
  const commitAddress = encodeKatTaprootAddress('tkat', outputKeyHex);
  const controlBlock = concat(
    new Uint8Array([0xc0 | parity]), bytesOfHex(internalKeyHex));
  return Object.freeze({
    script, scriptHex: hexOf(script), leafHashHex: hexOf(leafHash),
    outputKeyHex, parity, commitAddress,
    commitScriptPubKey: concat(new Uint8Array([0x51, 0x20]),
      bytesOfHex(outputKeyHex)),
    controlBlock, controlBlockHex: hexOf(controlBlock),
  });
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64REV = new Map([...B64].map((c, i) => [c, i]));
export function decodeBase64Strict(s) {
  if (typeof s !== 'string' || s.length === 0 || s.length % 4 !== 0
    || !/^[A-Za-z0-9+/]+={0,2}$/.test(s)) throw new Error('INSCRIPTION_BAD_PAYLOAD_B64');
  const pad = s.endsWith('==') ? 2 : s.endsWith('=') ? 1 : 0;
  const out = new Uint8Array((s.length / 4) * 3 - pad);
  let o = 0;
  for (let i = 0; i < s.length; i += 4) {
    const v = [0, 1, 2, 3].map((j) => s[i + j] === '=' ? 0 : B64REV.get(s[i + j]));
    if (v.some((x) => x === undefined)) throw new Error('INSCRIPTION_BAD_PAYLOAD_B64');
    const n = (v[0] << 18) | (v[1] << 12) | (v[2] << 6) | v[3];
    if (o < out.length) out[o++] = (n >> 16) & 0xff;
    if (o < out.length) out[o++] = (n >> 8) & 0xff;
    if (o < out.length) out[o++] = n & 0xff;
  }
  return out;
}

// Validate a FORGE inscribe packet's economics against the exact
// payload + this signer's key. Runs BEFORE the approval prompt
// (prepare) and again inside signing — the popup only ever shows a
// packet whose commit address/reserve/fee already verified.
// fields = validated packet fields (psbt-packet.js); signer = kat-core
// testnet signer closure. Returns derivation info for UI/result.
export async function prepareInscription(fields, signer) {
  const forge = fields?.forge;
  if (!forge || forge.action !== 'inscribe'
    || !['commit', 'reveal'].includes(forge.phase)) {
    throw new Error('INSCRIPTION_BAD_PHASE');
  }
  if (!signer || !decodeKatTaprootAddress(signer.address ?? '', 'tkat')
    || !/^[0-9a-f]{64}$/.test(signer.internalKeyHex ?? '')) {
    throw new Error('FORGE_SIGNER_UNAVAILABLE');
  }
  const payload = decodeBase64Strict(forge.payloadBase64);
  if (payload.length !== forge.payloadBytes) throw new Error('INSCRIPTION_PAYLOAD_SIZE_MISMATCH');
  if (payload.length > MAX_INSCRIPTION_PAYLOAD) throw new Error('INSCRIPTION_PAYLOAD_TOO_LARGE');
  if ((await sha256Hex(payload)) !== forge.contentHash) {
    throw new Error('INSCRIPTION_CONTENT_HASH_MISMATCH');
  }
  const postageSat = forge.postageSat ?? DEFAULT_POSTAGE_SAT;
  const feeRate = forge.feeRateSatPerVb;
  const vsizeNoChange = revealTxVsize({ payloadBytes: payload.length,
    contentType: forge.contentType, change: false, sighashType: fields.sighashType });
  const vsizeChange = revealTxVsize({ payloadBytes: payload.length,
    contentType: forge.contentType, change: true, sighashType: fields.sighashType });
  const commit = await deriveCommit({ internalKeyHex: signer.internalKeyHex,
    contentType: forge.contentType, payload });
  // Reserve funds postage + exact no-change reveal fee at the agreed
  // rate (standard reveal: postage output only). An overfunded
  // commit may still reveal with a change output (checked below).
  const revealFeeSat = Math.ceil(vsizeNoChange * feeRate);
  const reserveSat = postageSat + revealFeeSat;
  const info = { phase: forge.phase, payload, commit, postageSat,
    feeRateSatPerVb: feeRate, revealVsize: vsizeNoChange,
    revealVsizeNoChange: vsizeNoChange, revealFeeSat, reserveSat,
    commitAddress: commit.commitAddress, payloadBytes: payload.length };
  if (forge.phase === 'commit') {
    const commitOuts = fields.outputs.filter((o) => o.role === 'commit');
    if (commitOuts.length !== 1 || fields.outputs.length > 3) {
      throw new Error('INSCRIPTION_BAD_COMMIT_OUTPUT');
    }
    if (commitOuts[0].amountSat !== reserveSat) {
      throw new Error('INSCRIPTION_RESERVE_MISMATCH');
    }
    for (const i of fields.inputs) {
      if (i.address !== signer.address) throw new Error('PSBT_INPUT_NOT_OWNED');
    }
  } else {
    if (fields.inputs.length !== 1) throw new Error('INSCRIPTION_BAD_REVEAL_INPUT');
    const input = fields.inputs[0];
    if (input.address !== commit.commitAddress) {
      throw new Error('INSCRIPTION_COMMIT_ADDRESS_MISMATCH');
    }
    const dest = fields.outputs.filter((o) => o.role === 'destination');
    const change = fields.outputs.filter((o) => o.role === 'change');
    if (dest.length !== 1 || dest[0].address !== forge.destination
      || dest[0].amountSat !== postageSat || change.length > 1
      || fields.outputs.length !== dest.length + change.length) {
      throw new Error('INSCRIPTION_BAD_REVEAL_OUTPUT');
    }
    if (change.length && change[0].address !== signer.address) {
      throw new Error('PSBT_CHANGE_NOT_OWNED');
    }
    const exactFee = Math.ceil(
      (change.length ? vsizeChange : vsizeNoChange) * feeRate);
    // No-change reveal may fold <330 sat dust slack into the fee;
    // anything else must be the exact vsize fee. No overpay channel.
    const feeOk = change.length
      ? fields.feeSat === exactFee
      : fields.feeSat >= exactFee && fields.feeSat < exactFee + 330;
    if (!feeOk) throw new Error('INSCRIPTION_REVEAL_FEE_MISMATCH');
    info.revealFeeSat = fields.feeSat;
    info.revealVsize = change.length ? vsizeChange : vsizeNoChange;
  }
  return Object.freeze(info);
}

// BIP341 script-path sighash for the single-input reveal.
export async function revealSighash({ fields, commit, sighashType }) {
  const input = fields.inputs[0];
  const prevouts = concat(bytesOfHex(input.txid).reverse(), u32le(input.vout));
  const amounts = u64le(input.amountSat);
  const scripts = varBytes(commit.commitScriptPubKey);
  const sequences = u32le(0xfffffffd);
  const outputs = concat(...fields.outputs.map((o) => concat(u64le(o.amountSat),
    varBytes(concat(new Uint8Array([0x51, 0x20]),
      decodeKatTaprootAddress(o.address, 'tkat'))))));
  const [shaPrevouts, shaAmounts, shaScripts, shaSeq, shaOutputs] =
    await Promise.all([prevouts, amounts, scripts, sequences, outputs].map(sha256));
  const msg = concat(
    new Uint8Array([0x00, sighashType]), u32le(2), u32le(0),
    shaPrevouts, shaAmounts, shaScripts, shaSeq, shaOutputs,
    new Uint8Array([0x02]), // spend_type: script path (ext_flag=1), no annex
    u32le(0),
    bytesOfHex(commit.leafHashHex),
    new Uint8Array([0x00]), // key_version
    u32le(0xffffffff)); // codesep_pos: none
  return taggedHash('TapSighash', msg);
}

// Assemble + sign the reveal. Caller (forge-psbt) supplies validated
// fields + prepareInscription info; signature self-verifies against
// the internal key before anything returns to the requesting site.
export async function signRevealTx({ fields, info, signer }) {
  if (typeof signer.signSchnorrInternal !== 'function') {
    throw new Error('FORGE_SIGNER_UNAVAILABLE');
  }
  const { commit } = info;
  const sighash = await revealSighash(
    { fields, commit, sighashType: fields.sighashType });
  const sigHex = await signer.signSchnorrInternal(sighash);
  if (!/^[0-9a-f]{128}$/.test(sigHex ?? '')
    || !(await verifySchnorr(signer.internalKeyHex, sighash, sigHex))) {
    throw new Error('SIGNER_BAD_OUTPUT');
  }
  const sig = fields.sighashType === 0 ? bytesOfHex(sigHex)
    : concat(bytesOfHex(sigHex), new Uint8Array([fields.sighashType]));
  const input = fields.inputs[0];
  const outScript = (o) => concat(new Uint8Array([0x51, 0x20]),
    decodeKatTaprootAddress(o.address, 'tkat'));
  const unsignedTx = concat(u32le(2), varint(1),
    bytesOfHex(input.txid).reverse(), u32le(input.vout),
    new Uint8Array([0x00]), u32le(0xfffffffd),
    varint(fields.outputs.length),
    ...fields.outputs.map((o) => concat(u64le(o.amountSat), varBytes(outScript(o)))),
    u32le(0));
  const witness = concat(new Uint8Array([0x03]),
    varBytes(sig), varBytes(commit.script), varBytes(commit.controlBlock));
  const tx = concat(u32le(2), new Uint8Array([0x00, 0x01]),
    unsignedTx.slice(4, -4), witness, u32le(0));
  const txid = hexOf((await sha256(await sha256(unsignedTx))).reverse());
  const weight = unsignedTx.length * 4 + 2 + witness.length;
  return Object.freeze({ unsignedTx, tx, txHex: hexOf(tx), txid,
    inscriptionId: txid + 'i0', witnessBytes: witness.length,
    vsize: Math.ceil(weight / 4), sigHex, sighash });
}
