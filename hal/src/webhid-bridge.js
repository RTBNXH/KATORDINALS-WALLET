// WebHID hardware bridge — navigator.hid.requestDevice is reachable ONLY
// inside a user-gesture click handler (browser requirement + security
// boundary). PSBT canonical bytes pass to the device in deterministic
// chunks; raw master keys never enter browser memory — signing happens
// on-device, only the signature returns. Simulated HID devices exercise
// the identical path in tests; no real device/SDK claims.
import { validatePsbtPacket } from './psbt.js';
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
    async open() { this.opened = true; },
    async close() { this.opened = false; },
    async sendReport(reportId, data) {
      if (!this.opened) throw new Error('HID_NOT_OPEN');
      reports.push([reportId, [...data]]);
    },
    async signDigest() {
      const digest = await globalThis.crypto.subtle.digest('SHA-256',
        new TextEncoder().encode(`SIM-HID:${vendor}:${reports.flatMap(([, d]) => d).join(',')}`));
      return `SIMULATED-HID-${vendor}-${Buffer.from(digest).toString('hex')}`;
    },
  };
}

// The ONLY entry point: returns a click handler. requestDevice is called
// synchronously inside the gesture; calling sign() outside a handler, or
// without a fresh gesture token, fails closed.
export function createWebHidBridge({ navigatorHid, vendor, now = Date.now } = {}) {
  const filters = HID_VENDOR_FILTERS[vendor];
  if (!filters) throw new Error('HID_UNKNOWN_VENDOR');
  let device = null;
  let gestureAt = 0;
  async function requestDeviceInGesture() {
    if (!navigatorHid?.requestDevice) return fail('HID_UNAVAILABLE');
    if (now() - gestureAt > 1000) return fail('HID_USER_GESTURE_REQUIRED');
    const devices = await navigatorHid.requestDevice({ filters });
    if (!devices?.length) return fail('HID_NO_DEVICE_SELECTED');
    device = devices[0];
    await device.open();
    return { ok: true, vendor };
  }
  return Object.freeze({
    vendor,
    // Bind to a button: el.addEventListener('click', bridge.clickHandler(fn))
    clickHandler(onResult) {
      return async (event) => {
        if (!event || event.isTrusted === false && event.simulatedGesture !== true) {
          return onResult?.(fail('HID_UNTRUSTED_GESTURE'));
        }
        gestureAt = now();
        const r = await requestDeviceInGesture();
        return onResult?.(r);
      };
    },
    async signPsbt(packet, { userConfirmedOnDevice } = {}) {
      if (!device?.opened) return fail('HID_DEVICE_NOT_CONNECTED');
      if (userConfirmedOnDevice !== true) return fail('DEVICE_CONFIRMATION_REQUIRED');
      const v = validatePsbtPacket(packet, now());
      if (!v.ok) return v;
      // Reject any key-shaped field smuggled into the packet.
      if (/private|seed|mnemonic/i.test(JSON.stringify(packet))) return fail('HID_KEY_MATERIAL_FORBIDDEN');
      const bytes = new TextEncoder().encode(v.canonical);
      for (const [i, chunk] of chunkBytes(bytes).entries()) {
        await device.sendReport(i % 256, chunk);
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
        return fail(e instanceof PsbtParseError ? e.code : 'PSBT_PARSER_EXCEPTION');
      }
      const chunks = chunkBytes(bytes);
      for (const [i, chunk] of chunks.entries()) {
        await device.sendReport(i % 256, chunk);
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
