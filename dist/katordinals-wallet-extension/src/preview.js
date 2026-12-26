// Inscription / rune previews for the shared wallet UI
// (extension popup + side panel, desktop/Android shell www).
// TESTNET ONLY, read-only: this module fetches inscription content
// bytes from the already-validated KAT gateway and classifies them
// for safe local rendering. It never signs, never sends keys, and
// never trusts a gateway-supplied URL: the content URL is derived
// here from the validated gateway origin + validated inscription id.
//
// Why fetch-then-render instead of <iframe src=gateway/preview/id>:
// the gateway serves content with `frame-ancestors 'self'`, so an
// extension/desktop origin cannot frame it (verified live
// 2026-12-22). Fetching the bytes (extension host_permissions /
// gateway CORS reflection for the Tauri origin) and rendering
// locally works on every surface:
//   image/*            -> <img> from a blob: URL (SVG as <img> runs
//                         no script)
//   text/html          -> <iframe sandbox="allow-scripts"> with a
//                         blob: URL; NO allow-same-origin, so the
//                         document gets an opaque origin and cannot
//                         reach the wallet DOM, storage, or keys.
//                         A CSP <meta> is injected first: no network
//                         (connect-src 'none'), no external loads —
//                         recursive /r/ references render honestly
//                         as missing, never fetched.
//   text/*, json       -> <pre> via textContent only
//   audio/*, video/*   -> native player from a blob: URL
//   anything else      -> honest UNKNOWN tile, nothing executed.
import { validateGatewayUrl, LOCAL_GATEWAY } from './gateway.js';

export const INSCRIPTION_ID_RE = /^[0-9a-f]{64}i[0-9]+$/;
export const PREVIEW_MAX_BYTES = 5_000_000;

export function isInscriptionId(id) {
  return typeof id === 'string' && INSCRIPTION_ID_RE.test(id);
}

// Gateway origin must be one the wallet already trusts for reads:
// the stable/portal-discovered https gateway, or the local app
// gateway. Anything else returns null (preview UNKNOWN).
export function validatedPreviewGateway(gateway) {
  if (gateway === LOCAL_GATEWAY) return LOCAL_GATEWAY;
  return validateGatewayUrl(gateway ?? '');
}

export function inscriptionContentUrl(gateway, id) {
  const gw = validatedPreviewGateway(gateway);
  if (!gw || !isInscriptionId(id)) return null;
  return gw + '/content/' + id;
}

export function classifyContent(contentType) {
  const ct = String(contentType ?? '').toLowerCase().split(';')[0].trim();
  if (ct === 'text/html' || ct === 'application/xhtml+xml') return 'html';
  if (ct.startsWith('image/')) return 'image';
  if (ct.startsWith('audio/')) return 'audio';
  if (ct.startsWith('video/')) return 'video';
  if (ct.startsWith('text/') || ct === 'application/json'
      || ct.endsWith('+json')) return 'text';
  return 'unknown';
}

// CSP injected into sandboxed HTML inscriptions. Inline script/style
// (the inscription's own DAW/app code) runs; the network does not.
export const SANDBOX_CSP = "default-src 'none'; img-src data: blob:; "
  + "media-src data: blob:; style-src 'unsafe-inline'; "
  + "script-src 'unsafe-inline'; font-src data:; connect-src 'none'; "
  + "frame-src 'none'; form-action 'none'; base-uri 'none'";

export function sandboxHtml(html) {
  const meta = '<meta http-equiv="Content-Security-Policy" content="'
    + SANDBOX_CSP + '">';
  const text = String(html ?? '');
  const head = text.search(/<head[^>]*>/i);
  if (head >= 0) {
    const end = text.indexOf('>', head) + 1;
    return text.slice(0, end) + meta + text.slice(end);
  }
  return meta + text;
}

// Fetch one inscription's content bytes. Returns
// { ok, kind, contentType, bytes:Uint8Array } or
// { ok:false, error } with an honest reason — never fake content.
export async function fetchInscriptionContent({
  gateway, id, fetchImpl = fetch, timeoutMs = 15000,
  maxBytes = PREVIEW_MAX_BYTES,
} = {}) {
  const url = inscriptionContentUrl(gateway, id);
  if (!url) return { ok: false, error: 'PREVIEW_BAD_GATEWAY_OR_ID' };
  let r;
  try {
    r = await fetchImpl(url, {
      method: 'GET', credentials: 'omit', referrerPolicy: 'no-referrer',
      ...(url.startsWith('http://127.0.0.1:')
        ? { targetAddressSpace: 'loopback' } : {}),
      signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout
        ? AbortSignal.timeout(timeoutMs) : undefined,
    });
  } catch (e) {
    return { ok: false, error: 'PREVIEW_FETCH_FAILED' };
  }
  if (!r || !r.ok) return { ok: false, error: 'PREVIEW_HTTP_' + (r ? r.status : 'NONE') };
  const declared = Number(r.headers?.get?.('content-length'));
  if (Number.isFinite(declared) && declared > maxBytes) {
    return { ok: false, error: 'PREVIEW_TOO_LARGE' };
  }
  let buf;
  try { buf = await r.arrayBuffer(); } catch {
    return { ok: false, error: 'PREVIEW_READ_FAILED' };
  }
  if (!buf || buf.byteLength > maxBytes) {
    return { ok: false, error: 'PREVIEW_TOO_LARGE' };
  }
  const contentType = String(r.headers?.get?.('content-type') ?? '')
    .split(';')[0].trim().toLowerCase() || null;
  return { ok: true, kind: classifyContent(contentType), contentType,
    bytes: new Uint8Array(buf) };
}

// Rune tile data: runes have no content bytes; the preview is the
// symbol/name identity (ord-style), derived only from indexer
// fields already parsed by gateway.js. Never invented.
export function runePreview(rune) {
  if (!rune || typeof rune !== 'object') return null;
  const name = rune.spacedName || rune.name || rune.id || null;
  if (!name) return null;
  return {
    kind: 'rune',
    symbol: typeof rune.symbol === 'string' && rune.symbol
      ? [...rune.symbol][0] : 'ᚱ',
    name,
    id: rune.id ?? null,
    divisibility: Number.isInteger(rune.divisibility) ? rune.divisibility : 0,
    displayAmount: rune.displayAmount ?? rune.amount ?? null,
  };
}
