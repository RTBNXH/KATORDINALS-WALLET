// WebHID hardware bridge — navigator.hid.requestDevice is reachable ONLY
// inside a user-gesture click handler (browser requirement + security
// boundary). PSBT canonical bytes pass to the device in deterministic
// chunks; raw master keys never enter browser memory — signing happens
// on-device, only the signature returns. Simulated HID devices exercise
// the identical path in tests; no real device/SDK claims.
import { validatePsbtPacket } from './psbt.js';
import { bytesToHex } from '../../core/src/bytes.js';
import { parsePsbt, verifyRenderBinding, PsbtParseError } from './psbt-parser.js';

export const HID_VENDOR_FILTERS = Object.freeze({
  ledger: Object.freeze([{ vendorId: 0x2c97 }]),
  secux: Object.freeze([{ vendorId: 0x0483 }]),
  keepkey: Object.freeze([{ vendorId: 0x2b24 }]),
  safepal: Object.freeze([{ vendorId: 0x0483 }]),
});
const CHUNK = 64;
const fail = (error) => ({ ok: false, error });

export function chunkBytes(bytes, size = CHUNK) {
  const out = [];
  for (let i = 0; i < bytes.length; i += size) out.push(bytes.slice(i, i + size));
  return out;
}

// Simulated HID device: records reports, returns deterministic signature.
export function createSimulatedHidDevice(vendor) {
  const reports = [];
  return {
    vendor, simulated: true, opened: false, reports,
    vendorId: HID_VENDOR_FILTERS[vendor]?.[0]?.vendorId,
    async open() { this.opened = true; },
    async close() { this.opened = false; },
    async sendReport(reportId, data) {
      if (!this.opened) throw new Error('HID_NOT_OPEN');
      reports.push([reportId, [...data]]);
    },
    async signDigest() {
      const digest = await globalThis.crypto.subtle.digest('SHA-256',
        new TextEncoder().encode(`SIM-HID:${vendor}:${reports.flatMap(([, d]) => d).join(',')}`));
      return `SIMULATED-HID-${vendor}-${bytesToHex(digest)}`;
    },
  };
}

// The ONLY entry point: returns a click handler. requestDevice is called
// synchronously inside the gesture; calling sign() outside a handler, or
// without a fresh gesture token, fails closed.
export function createWebHidBridge({ navigatorHid, vendor, now = Date.now,
  failLock = null, onNexusSyncBreak = null } = {}) {
  const filters = HID_VENDOR_FILTERS[vendor];
  if (!filters) throw new Error('HID_UNKNOWN_VENDOR');
  let device = null;
  let gestureAt = 0;
  const usedAuthorizations = new Set(); // renderHash / packet canonical
  async function latch(code) {
    await failLock?.trip(`WEBHID:${code}`);
    try { onNexusSyncBreak?.({ type: 'NEXUS_TREASURY_SYNC_BREAK',
      reason: code, stasisLocked: true }); } catch { /* signal must not unblock */ }
  }
  async function requestDeviceInGesture() {
    if (!navigatorHid?.requestDevice) return fail('HID_UNAVAILABLE');
    if (now() - gestureAt > 1000) return fail('HID_USER_GESTURE_REQUIRED');
    const devices = await navigatorHid.requestDevice({ filters });
    if (!devices?.length) return fail('HID_NO_DEVICE_SELECTED');
    const candidate = devices[0];
    // Vendor substitution guard: a returned device whose vendorId does
    // not match the requested filter is never opened or labelled as the
    // requested vendor. (SecuX/SafePal share an STM vendorId — productId
    // attestation remains a BLOCKED real-device gate, see report.)
    if (typeof candidate.vendorId === 'number'
      && !filters.some((f) => f.vendorId === candidate.vendorId)) {
      await latch('HID_VENDOR_MISMATCH');
      return fail('HID_VENDOR_MISMATCH');
    }
    device = candidate;
    await device.open();
    return { ok: true, vendor };
  }
  return Object.freeze({
    vendor,
    // Bind to a button: el.addEventListener('click', bridge.clickHandler(fn))
    clickHandler(onResult) {
      return async (event) => {
        // Only a real trusted gesture (or the explicit simulated-gesture
        // test marker) counts. A bare {} / synthetic event object is not
        // a gesture — previously it slipped past the isTrusted check.
        if (!event || (event.isTrusted !== true
          && event.simulatedGesture !== true)) {
          return onResult?.(fail('HID_UNTRUSTED_GESTURE'));
        }
        gestureAt = now();
        const r = await requestDeviceInGesture();
        return onResult?.(r);
      };
    },
    async signPsbt(packet, { userConfirmedOnDevice } = {}) {
      const open = failLock?.assertOpen(); if (open && !open.ok) return open;
      if (!device?.opened) return fail('HID_DEVICE_NOT_CONNECTED');
      if (userConfirmedOnDevice !== true) return fail('DEVICE_CONFIRMATION_REQUIRED');
      const v = validatePsbtPacket(packet, now());
      if (!v.ok) return v;
      // Reject any key-shaped field smuggled into the packet.
      if (/private|seed|mnemonic/i.test(JSON.stringify(packet))) return fail('HID_KEY_MATERIAL_FORBIDDEN');
      if (usedAuthorizations.has(v.canonical)) {
        await latch('HID_AUTHORIZATION_REPLAY');
        return fail('HID_AUTHORIZATION_REPLAY');
      }
      usedAuthorizations.add(v.canonical); // reserve before first report
      const bytes = new TextEncoder().encode(v.canonical);
      try {
        for (const chunk of chunkBytes(bytes)) {
          await device.sendReport(0, chunk);
        }
      } catch {
        usedAuthorizations.delete(v.canonical);
        await latch('HID_DEVICE_EXCEPTION');
        return fail('HID_DEVICE_EXCEPTION');
      }
      const signature = await device.signDigest();
      return { ok: true, signature, vendor, transport: 'webhid',
        summary: v.summary, chunks: chunkBytes(bytes).length };
    },
    // Raw-PSBT path: hardware receives bytes ONLY after the immutable
    // parser + human-render binding verify inside this bridge. The device
    // signs exactly what the human saw; any anomaly = zero reports sent.
    async signVerifiedRawPsbt({ bytes, display, chainId, account = null,
      userConfirmedOnDevice } = {}) {
      const open = failLock?.assertOpen(); if (open && !open.ok) return open;
      if (!device?.opened) return fail('HID_DEVICE_NOT_CONNECTED');
      if (userConfirmedOnDevice !== true) return fail('DEVICE_CONFIRMATION_REQUIRED');
      let analysis;
      try {
        verifyRenderBinding(bytes, display, chainId);
        analysis = parsePsbt(bytes, { chainId, account });
        if (analysis.renderHash !== display.renderHash) {
          throw new PsbtParseError('PSBT_RENDER_BINDING_BROKEN');
        }
      } catch (e) {
        // Malformed/conflicting payload: zero device bytes + stasis latch
        // (when wired; HAL also latches on this path).
        const code = e instanceof PsbtParseError ? e.code : 'PSBT_PARSER_EXCEPTION';
        await latch(code);
        return fail(code);
      }
      if (usedAuthorizations.has(analysis.renderHash)) {
        await latch('HID_AUTHORIZATION_REPLAY');
        return fail('HID_AUTHORIZATION_REPLAY');
      }
      usedAuthorizations.add(analysis.renderHash);
      // Exact verified bytes, copied into chunks synchronously before any
      // await: caller mutation after this point cannot substitute what
      // the device receives. Reports are an ordered stream (reportId is
      // a report type, not a sequence number — no i%256 wrap ambiguity).
      const chunks = chunkBytes(new Uint8Array(bytes));
      try {
        for (const chunk of chunks) await device.sendReport(0, chunk);
      } catch {
        usedAuthorizations.delete(analysis.renderHash);
        await latch('HID_DEVICE_EXCEPTION');
        return fail('HID_DEVICE_EXCEPTION');
      }
      const signature = await device.signDigest();
      return { ok: true, signature, vendor, transport: 'webhid',
        summary: analysis.display.lines.join('\n'), feeSat: analysis.feeSat,
        feeRateSatVb: analysis.feeRateSatVb, renderHash: analysis.renderHash,
        chunks: chunks.length };
    },
    async disconnect() { await device?.close?.(); device = null; return { ok: true }; },
    get connected() { return !!device?.opened; },
  });
}

// HAL adapter backed exclusively by the WebHID bridge. Refuses the legacy
// packet/canonical path: raw bytes + human display are mandatory, and the
// displayed fingerprint must equal the render hash being signed.
export function createWebHidHalAdapter(vendor, navigatorHid, opts = {}) {
  const bridge = createWebHidBridge({ navigatorHid, vendor, ...opts });
  return Object.freeze({
    id: vendor, vendor, transportKind: 'webhid', simulated: true, bridge,
    clickHandler: (onResult) => bridge.clickHandler(onResult),
    get connected() { return bridge.connected; },
    async signPsbt({ bytes, display, chainId, account, fingerprint,
      displayedFingerprint, userConfirmedOnDevice } = {}) {
      if (!bytes || !display) return fail('PSBT_RAW_RENDER_REQUIRED');
      if (!fingerprint || fingerprint !== displayedFingerprint
        || fingerprint !== display.renderHash) {
        return fail('DEVICE_FINGERPRINT_MISMATCH');
      }
      return bridge.signVerifiedRawPsbt({ bytes, display, chainId, account,
        userConfirmedOnDevice });
    },
  });
}
