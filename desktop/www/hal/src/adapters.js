import { bytesToHex } from '../../core/src/bytes.js';
// Vendor adapters — SIMULATED transports only. No vendor SDKs, no real
// devices, no compatibility claims. Each adapter is isolated: it receives
// only a validated packet + canonical bytes and requires on-device user
// confirmation of the exact packet fingerprint before "signing".
export const VENDOR_ADAPTERS = Object.freeze({
  ledger: { vendor: 'Ledger', transports: ['webusb', 'hid'] },
  secux: { vendor: 'SecuX', transports: ['webusb', 'webbluetooth'] },
  keepkey: { vendor: 'KeepKey', transports: ['webusb'] },
  safepal: { vendor: 'SafePal', transports: ['webbluetooth'] },
});

export function createSimulatedTransport(kind, { failWith = null } = {}) {
  let connected = false;
  return {
    kind, simulated: true,
    async connect() {
      if (failWith) return { ok: false, error: failWith };
      connected = true; return { ok: true };
    },
    async disconnect() { connected = false; return { ok: true }; },
    get connected() { return connected; },
  };
}

export function createVendorAdapter(id, transport) {
  const spec = VENDOR_ADAPTERS[id];
  if (!spec) throw new Error('HAL_UNKNOWN_VENDOR');
  if (!transport || !spec.transports.includes(transport.kind)) throw new Error('HAL_TRANSPORT_NOT_SUPPORTED');
  return Object.freeze({
    id, vendor: spec.vendor, transportKind: transport.kind, simulated: true,
    async signPsbt({ canonical, fingerprint, displayedFingerprint, userConfirmedOnDevice }) {
      if (!transport.connected) return { ok: false, error: 'DEVICE_NOT_CONNECTED' };
      if (userConfirmedOnDevice !== true) return { ok: false, error: 'DEVICE_CONFIRMATION_REQUIRED' };
      // What the device displayed must be exactly what is signed (anti-redirect).
      if (!fingerprint || fingerprint !== displayedFingerprint) {
        return { ok: false, error: 'DEVICE_FINGERPRINT_MISMATCH' };
      }
      const digest = await globalThis.crypto.subtle.digest(
        'SHA-256', new TextEncoder().encode(`SIMULATED:${id}:${canonical}`));
      return { ok: true, signature: `SIMULATED-${id}-${bytesToHex(digest)}`,
        device: id, transport: transport.kind };
    },
  });
}
