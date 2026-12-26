// FORGE Runes runestone encoder/decoder — zero dependencies.
// Byte-for-byte the `ord` reference enciphering (the normative Runes
// spec): scriptPubKey = OP_RETURN OP_13 <push(payload)>, payload is
// LEB128 u128 integers: tag/value field pairs, then optional Body(0)
// + delta-encoded edicts. Field order matches ord's Runestone::
// encipher: Flags, Rune, Divisibility, Spacers, Symbol, Premine,
// Amount, Cap, HeightStart, HeightEnd, OffsetStart, OffsetEnd,
// Mint, Pointer, Body+edicts.
//
// KAT TESTNET ADAPTATION — name commitment (labelled, deliberate):
// Upstream ord requires, for a non-reserved name, a commitment (data
// push of the rune value as little-endian bytes, trailing zeros
// elided) in an input tapscript whose spent output has >= 6
// confirmations, or the etching is ignored. That is a two-tx,
// 6-confirmation anti-front-running flow. KAT testnet FORGE etch is
// SINGLE-TX: no commitment tx, no commitment input. Uniqueness is
// enforced by the KAT rune indexer instead (first confirmed etch of
// a name wins; later etches of the same name are ignored/not
// indexed). Front-running a broadcast-but-unmined etch is therefore
// possible on testnet — accepted for testnet only (coins/names have
// no value). This adaptation MUST NOT carry to mainnet: mainnet
// etch requires the real ord commitment flow (runeCommitmentBytes
// below is provided for that future flow and for indexer checks).
// The portal must surface this: single-tx, indexer-enforced
// uniqueness, name is only yours once the etch confirms and the
// indexer reads it back. See docs/FORGE-RUNES-2026-12-17.md.

export const RUNE_TAGS = Object.freeze({
  Body: 0, Divisibility: 1, Flags: 2, Spacers: 3, Rune: 4, Symbol: 5,
  Premine: 6, Cap: 8, Amount: 10, HeightStart: 12, HeightEnd: 14,
  OffsetStart: 16, OffsetEnd: 18, Mint: 20, Pointer: 22,
});
export const RUNE_FLAGS = Object.freeze({ Etching: 1, Terms: 2, Turbo: 4 });
export const RUNE_RESERVED = 6402364363415443603228541259936211926n; // A×27
export const RUNE_MAX_DIVISIBILITY = 38;
export const RUNE_MAX_SPACERS = 0b111111111111111111111111111; // 27 bits
const U128_MAX = (1n << 128n) - 1n;
const U64_MAX = (1n << 64n) - 1n;
const fail = (code) => { throw new Error(code); };
const isPlain = (v) => !!v && typeof v === 'object' && !Array.isArray(v);

// --- LEB128 u128 (ord varint) ---
export function encodeLeb128(value) {
  let v = typeof value === 'bigint' ? value : BigInt(value);
  if (v < 0n || v > U128_MAX) fail('RUNE_VARINT_OVERFLOW');
  const out = [];
  do {
    let b = Number(v & 0x7fn);
    v >>= 7n;
    if (v > 0n) b |= 0x80;
    out.push(b);
  } while (v > 0n);
  return new Uint8Array(out);
}
export function decodeLeb128(bytes, offset = 0) {
  let value = 0n, shift = 0n, i = offset;
  for (;;) {
    if (i >= bytes.length) fail('RUNE_VARINT_TRUNCATED');
    // ord varint: at most 19 bytes; the 19th may carry only 2 bits.
    if (i - offset > 18) fail('RUNE_VARINT_OVERFLOW');
    const b = bytes[i++];
    if (i - offset === 19 && (b & 0x7c) !== 0) fail('RUNE_VARINT_OVERFLOW');
    value |= BigInt(b & 0x7f) << shift;
    if (value > U128_MAX) fail('RUNE_VARINT_OVERFLOW');
    if ((b & 0x80) === 0) break;
    shift += 7n;
  }
  return { value, next: i };
}

// --- rune names: modified base-26, optional • spacers ---
// Accepts "KILLAHAUDIO" or spaced "KILLAH•AUDIO" (• = U+2022 only,
// strictly between letters). Returns { letters, spacers, value }.
export function parseRuneName(name) {
  if (typeof name !== 'string' || name.length < 1 || name.length > 55) {
    fail('RUNE_BAD_NAME');
  }
  if (!/^[A-Z](?:\u2022?[A-Z])*$/.test(name)) fail('RUNE_BAD_NAME');
  const letters = name.replaceAll('\u2022', '');
  if (letters.length > 28) fail('RUNE_BAD_NAME');
  let spacers = 0, li = -1;
  for (const c of name) {
    if (c === '\u2022') spacers |= 1 << li;
    else li++;
  }
  let value = 0n;
  for (let i = 0; i < letters.length; i++) {
    if (i > 0) value += 1n;
    value = value * 26n + BigInt(letters.charCodeAt(i) - 65);
    if (value > U128_MAX) fail('RUNE_BAD_NAME');
  }
  // Reserved names (A×27 and above) are allocated by the protocol,
  // never etched by name.
  if (value >= RUNE_RESERVED) fail('RUNE_NAME_RESERVED');
  if (spacers > RUNE_MAX_SPACERS) fail('RUNE_BAD_NAME');
  return Object.freeze({ letters, spacers, value });
}
export function runeValueToName(value) {
  let v = BigInt(value);
  if (v < 0n || v > U128_MAX) fail('RUNE_BAD_NAME');
  let name = '';
  for (;;) {
    name = String.fromCharCode(65 + Number(v % 26n)) + name;
    if (v < 26n) break;
    v = v / 26n - 1n;
  }
  return name;
}
export function spacedRuneName(letters, spacers = 0) {
  let out = '';
  for (let i = 0; i < letters.length; i++) {
    out += letters[i];
    if (i < letters.length - 1 && (spacers & (1 << i))) out += '\u2022';
  }
  return out;
}
// ord commitment bytes: rune value LE, trailing zero bytes elided.
// Not used by KAT testnet single-tx etch (see header); exported for
// the future mainnet commitment flow / indexer verification.
export function runeCommitmentBytes(name) {
  let v = parseRuneName(name).value;
  const out = [];
  while (v > 0n) { out.push(Number(v & 0xffn)); v >>= 8n; }
  return new Uint8Array(out);
}

// --- amount fields: decimal strings (u128 exceeds JS safe ints) ---
export function parseRuneAmount(v, code = 'RUNE_BAD_AMOUNT') {
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v) || v < 0) fail(code);
    return BigInt(v);
  }
  if (typeof v !== 'string' || !/^(0|[1-9][0-9]*)$/.test(v)) fail(code);
  const n = BigInt(v);
  if (n > U128_MAX) fail(code);
  return n;
}
const optAmount = (v, code) => (v === undefined || v === null ? null : parseRuneAmount(v, code));
function optU64(v, code = 'RUNE_BAD_TERMS') {
  if (v === undefined || v === null) return null;
  const n = parseRuneAmount(v, code);
  if (n > U64_MAX) fail(code);
  return n;
}

// Normalize + validate etch params from a FORGE packet. Unknown keys
// fail closed. Returns canonical params with BigInt amounts.
export function normalizeEtchParams(forge) {
  if (!isPlain(forge)) fail('RUNE_BAD_ETCH');
  const { letters, spacers, value } = parseRuneName(forge.name);
  let divisibility = null;
  if (forge.divisibility !== undefined && forge.divisibility !== null) {
    if (!Number.isInteger(forge.divisibility)
      || forge.divisibility < 0 || forge.divisibility > RUNE_MAX_DIVISIBILITY) {
      fail('RUNE_BAD_DIVISIBILITY');
    }
    divisibility = forge.divisibility;
  }
  let symbol = null;
  if (forge.symbol !== undefined && forge.symbol !== null) {
    const chars = typeof forge.symbol === 'string' ? [...forge.symbol] : [];
    if (chars.length !== 1) fail('RUNE_BAD_SYMBOL');
    const cp = chars[0].codePointAt(0);
    if (cp < 0x21 || cp === 0x7f || (cp >= 0xd800 && cp <= 0xdfff)) fail('RUNE_BAD_SYMBOL');
    symbol = cp;
  }
  const premine = optAmount(forge.premine, 'RUNE_BAD_PREMINE');
  let terms = null;
  if (forge.terms !== undefined && forge.terms !== null) {
    if (!isPlain(forge.terms)) fail('RUNE_BAD_TERMS');
    const allowed = ['cap', 'amount', 'heightStart', 'heightEnd', 'offsetStart', 'offsetEnd'];
    for (const k of Object.keys(forge.terms)) if (!allowed.includes(k)) fail('RUNE_BAD_TERMS');
    terms = {
      cap: optAmount(forge.terms.cap, 'RUNE_BAD_TERMS'),
      amount: optAmount(forge.terms.amount, 'RUNE_BAD_TERMS'),
      heightStart: optU64(forge.terms.heightStart),
      heightEnd: optU64(forge.terms.heightEnd),
      offsetStart: optU64(forge.terms.offsetStart),
      offsetEnd: optU64(forge.terms.offsetEnd),
    };
    if (Object.values(terms).every((v) => v === null)) fail('RUNE_BAD_TERMS');
    if (terms.cap === 0n || terms.amount === 0n) fail('RUNE_BAD_TERMS');
    if (terms.heightStart !== null && terms.heightEnd !== null
      && terms.heightStart >= terms.heightEnd) fail('RUNE_BAD_TERMS');
    if (terms.offsetStart !== null && terms.offsetEnd !== null
      && terms.offsetStart >= terms.offsetEnd) fail('RUNE_BAD_TERMS');
  }
  if (forge.turbo !== undefined && typeof forge.turbo !== 'boolean') fail('RUNE_BAD_ETCH');
  // Supply must fit u128 or ord cenotaphs the etching.
  const supply = (premine ?? 0n) + (terms?.cap ?? 0n) * (terms?.amount ?? 0n);
  if (supply > U128_MAX) fail('RUNE_SUPPLY_OVERFLOW');
  if (supply === 0n) fail('RUNE_BAD_ETCH'); // etch of nothing
  return Object.freeze({
    letters, spacers, runeValue: value,
    spacedName: spacedRuneName(letters, spacers),
    divisibility, symbol, premine, terms,
    turbo: forge.turbo === true, supply,
  });
}

export function parseRuneId(runeId) {
  if (typeof runeId !== 'string' || !/^[0-9]+:[0-9]+$/.test(runeId)) fail('RUNE_BAD_ID');
  const [block, tx] = runeId.split(':').map((s) => {
    if (s.length > 1 && s.startsWith('0')) fail('RUNE_BAD_ID');
    return Number(s);
  });
  // 0:0 is the in-tx etch placeholder, never a mintable rune.
  if (!Number.isSafeInteger(block) || !Number.isSafeInteger(tx)
    || block < 1 || tx < 0 || tx > 0xffffffff) fail('RUNE_BAD_ID');
  return Object.freeze({ block, tx, text: block + ':' + tx });
}

function normalizeEdicts(edicts) {
  if (edicts === undefined || edicts === null) return [];
  if (!Array.isArray(edicts) || edicts.length > 32) fail('RUNE_BAD_EDICT');
  return edicts.map((e) => {
    if (!isPlain(e)) fail('RUNE_BAD_EDICT');
    const block = e.block, tx = e.tx;
    if (!Number.isSafeInteger(block) || !Number.isSafeInteger(tx)
      || block < 0 || tx < 0 || tx > 0xffffffff
      || (block === 0 && tx !== 0)) fail('RUNE_BAD_EDICT');
    if (!Number.isSafeInteger(e.output) || e.output < 0 || e.output > 0xffffffff) {
      fail('RUNE_BAD_EDICT');
    }
    return { block, tx, amount: parseRuneAmount(e.amount, 'RUNE_BAD_EDICT'), output: e.output };
  }).sort((a, b) => a.block - b.block || a.tx - b.tx);
}

// Generic runestone encipher (ord field order). etching is the
// normalizeEtchParams result (or null); mint is parseRuneId result.
export function encodeRunestone({ etching = null, mint = null, pointer = null, edicts = [] } = {}) {
  const ints = [];
  const field = (tag, v) => { if (v !== null && v !== undefined) ints.push(BigInt(tag), BigInt(v)); };
  if (etching) {
    let flags = RUNE_FLAGS.Etching;
    if (etching.terms) flags |= RUNE_FLAGS.Terms;
    if (etching.turbo) flags |= RUNE_FLAGS.Turbo;
    field(RUNE_TAGS.Flags, flags);
    field(RUNE_TAGS.Rune, etching.runeValue);
    field(RUNE_TAGS.Divisibility, etching.divisibility);
    if (etching.spacers) field(RUNE_TAGS.Spacers, etching.spacers);
    field(RUNE_TAGS.Symbol, etching.symbol);
    field(RUNE_TAGS.Premine, etching.premine);
    if (etching.terms) {
      field(RUNE_TAGS.Amount, etching.terms.amount);
      field(RUNE_TAGS.Cap, etching.terms.cap);
      field(RUNE_TAGS.HeightStart, etching.terms.heightStart);
      field(RUNE_TAGS.HeightEnd, etching.terms.heightEnd);
      field(RUNE_TAGS.OffsetStart, etching.terms.offsetStart);
      field(RUNE_TAGS.OffsetEnd, etching.terms.offsetEnd);
    }
  }
  if (mint) {
    // ord encipher: Mint tag repeated, one tag/value pair per part
    // (block, then tx). A single tag + two values deciphers as a
    // cenotaph in ord/the KAT rune indexer — never emit that.
    ints.push(BigInt(RUNE_TAGS.Mint), BigInt(mint.block),
      BigInt(RUNE_TAGS.Mint), BigInt(mint.tx));
  }
  if (pointer !== null && pointer !== undefined) {
    if (!Number.isSafeInteger(pointer) || pointer < 0 || pointer > 0xffffffff) {
      fail('RUNE_BAD_POINTER');
    }
    field(RUNE_TAGS.Pointer, pointer);
  }
  const sorted = normalizeEdicts(edicts);
  if (sorted.length) {
    ints.push(BigInt(RUNE_TAGS.Body));
    let prev = { block: 0, tx: 0 };
    for (const e of sorted) {
      const blockDelta = e.block - prev.block;
      ints.push(BigInt(blockDelta),
        BigInt(blockDelta === 0 ? e.tx - prev.tx : e.tx),
        e.amount, BigInt(e.output));
      prev = e;
    }
  }
  const payloadParts = ints.map(encodeLeb128);
  const payload = new Uint8Array(payloadParts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of payloadParts) { payload.set(p, o); o += p.length; }
  const push = payload.length < 76 ? new Uint8Array([payload.length])
    : payload.length <= 255 ? new Uint8Array([0x4c, payload.length])
    : new Uint8Array([0x4d, payload.length & 0xff, payload.length >> 8]);
  const script = new Uint8Array(2 + push.length + payload.length);
  script[0] = 0x6a; // OP_RETURN
  script[1] = 0x5d; // OP_13
  script.set(push, 2);
  script.set(payload, 2 + push.length);
  return script;
}

export const hexOfBytes = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
export function bytesOfHex(h) {
  if (typeof h !== 'string' || h.length % 2 || !/^[0-9a-f]*$/.test(h)) fail('RUNE_BAD_HEX');
  return new Uint8Array(h.match(/../g)?.map((x) => parseInt(x, 16)) ?? []);
}

// Strict decipher for verification/tests: exact OP_RETURN OP_13 +
// data pushes only; unknown even tags / flags are cenotaph flaws.
export function decodeRunestoneScript(script) {
  if (!(script instanceof Uint8Array) || script.length < 3
    || script[0] !== 0x6a || script[1] !== 0x5d) fail('RUNE_NOT_RUNESTONE');
  const payload = [];
  let i = 2;
  while (i < script.length) {
    const op = script[i++];
    let len;
    if (op < 0x4c) len = op;
    else if (op === 0x4c) { if (i >= script.length) fail('RUNE_BAD_SCRIPT'); len = script[i++]; }
    else if (op === 0x4d) {
      if (i + 2 > script.length) fail('RUNE_BAD_SCRIPT');
      len = script[i] | (script[i + 1] << 8); i += 2;
    } else fail('RUNE_BAD_SCRIPT'); // non-push opcode: cenotaph
    if (i + len > script.length) fail('RUNE_BAD_SCRIPT');
    payload.push(...script.slice(i, i + len));
    i += len;
  }
  const bytes = new Uint8Array(payload);
  const ints = [];
  for (let o = 0; o < bytes.length;) {
    const { value, next } = decodeLeb128(bytes, o);
    ints.push(value); o = next;
  }
  const fields = new Map();
  const edicts = [];
  let p = 0, prev = { block: 0n, tx: 0n };
  while (p < ints.length) {
    const tag = ints[p++];
    if (tag === 0n) {
      if ((ints.length - p) % 4 !== 0) fail('RUNE_BAD_EDICT');
      while (p < ints.length) {
        const [bd, txd, amount, output] = ints.slice(p, p + 4); p += 4;
        const block = prev.block + bd;
        const tx = bd === 0n ? prev.tx + txd : txd;
        if (block === 0n && tx !== 0n) fail('RUNE_BAD_EDICT');
        edicts.push({ block, tx, amount, output });
        prev = { block, tx };
      }
      break;
    }
    if (p >= ints.length) fail('RUNE_TRUNCATED_FIELD');
    // Mint is two tag/value pairs with the tag repeated (block, tx).
    if (tag === BigInt(RUNE_TAGS.Mint)) {
      const vals = fields.get('mint') ?? [];
      if (vals.length >= 2) fail('RUNE_DUPLICATE_FIELD');
      vals.push(ints[p++]);
      fields.set('mint', vals);
    } else {
      if (fields.has(tag)) fail('RUNE_DUPLICATE_FIELD');
      fields.set(tag, ints[p++]);
    }
  }
  const knownEven = new Set([2n, 4n, 6n, 8n, 10n, 12n, 14n, 16n, 18n, 20n, 22n]);
  for (const tag of fields.keys()) {
    if (typeof tag === 'bigint' && tag % 2n === 0n && !knownEven.has(tag)) {
      fail('RUNE_UNRECOGNIZED_EVEN_TAG');
    }
  }
  const flags = fields.get(2n) ?? 0n;
  if (flags & ~7n) fail('RUNE_UNRECOGNIZED_FLAG');
  const get = (tag) => fields.get(BigInt(tag)) ?? null;
  return Object.freeze({
    flags,
    etching: (flags & 1n) ? Object.freeze({
      runeValue: get(RUNE_TAGS.Rune),
      divisibility: get(RUNE_TAGS.Divisibility),
      spacers: get(RUNE_TAGS.Spacers),
      symbol: get(RUNE_TAGS.Symbol),
      premine: get(RUNE_TAGS.Premine),
      terms: (flags & 2n) ? Object.freeze({
        amount: get(RUNE_TAGS.Amount), cap: get(RUNE_TAGS.Cap),
        heightStart: get(RUNE_TAGS.HeightStart), heightEnd: get(RUNE_TAGS.HeightEnd),
        offsetStart: get(RUNE_TAGS.OffsetStart), offsetEnd: get(RUNE_TAGS.OffsetEnd),
      }) : null,
      turbo: !!(flags & 4n),
    }) : null,
    mint: fields.has('mint')
      ? (fields.get('mint').length === 2
        ? Object.freeze({ block: fields.get('mint')[0], tx: fields.get('mint')[1] })
        : fail('RUNE_TRUNCATED_FIELD')) : null,
    pointer: get(RUNE_TAGS.Pointer),
    edicts: Object.freeze(edicts),
  });
}
