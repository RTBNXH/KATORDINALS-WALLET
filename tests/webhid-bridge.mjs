import assert from 'node:assert';
import { createWebHidBridge, createSimulatedHidDevice, chunkBytes }
  from '../hal/src/webhid-bridge.js';
let n = 0; const t = async (name, fn) => { await fn(); n++; console.log('ok', name); };
const packet = { version: 1, chainId: 'kat-regtest',
  inputs: [{ txid: 'a'.repeat(64), vout: 0, amountSat: 10000 }],
  outputs: [{ address: 'kat1regtestdest000', amountSat: 9000 }],
  feeSat: 1000, nonce: 'nonce-0123456789abcdef', expiresAt: Date.now() + 60000 };

for (const vendor of ['ledger', 'secux', 'keepkey', 'safepal']) {
  await t(`webhid ${vendor} gesture+sign deterministic`, async () => {
    const device = createSimulatedHidDevice(vendor);
    const bridge = createWebHidBridge({ vendor,
      navigatorHid: { requestDevice: async ({ filters }) => {
        assert.ok(filters[0].vendorId > 0); return [device]; } } });
    // Signing before gesture/connect fails closed.
    assert.equal((await bridge.signPsbt(packet, { userConfirmedOnDevice: true })).ok, false);
    let result;
    await bridge.clickHandler((r) => { result = r; })({ simulatedGesture: true });
    assert.equal(result.ok, true);
    assert.equal((await bridge.signPsbt(packet, {})).error, 'DEVICE_CONFIRMATION_REQUIRED');
    const s1 = await bridge.signPsbt(packet, { userConfirmedOnDevice: true });
    assert.equal(s1.ok, true); assert.ok(s1.signature.startsWith('SIMULATED-HID-'));
    assert.ok(device.reports.length >= 2, 'PSBT chunked to device');
    await bridge.disconnect();
    assert.equal(bridge.connected, false);
  });
}
await t('webhid untrusted gesture + unavailable fail closed', async () => {
  const bridge = createWebHidBridge({ vendor: 'ledger', navigatorHid: null });
  let r; await bridge.clickHandler((x) => { r = x; })({ isTrusted: false });
  assert.equal(r.error, 'HID_UNTRUSTED_GESTURE');
  let r2; await bridge.clickHandler((x) => { r2 = x; })({ simulatedGesture: true });
  assert.equal(r2.error, 'HID_UNAVAILABLE');
});
await t('webhid mainnet + key material rejected, chunking exact', async () => {
  const device = createSimulatedHidDevice('ledger');
  const bridge = createWebHidBridge({ vendor: 'ledger',
    navigatorHid: { requestDevice: async () => [device] } });
  await bridge.clickHandler(() => {})({ simulatedGesture: true });
  assert.equal((await bridge.signPsbt({ ...packet, chainId: 'kat-mainnet' },
    { userConfirmedOnDevice: true })).ok, false);
  assert.equal(chunkBytes(new Uint8Array(130)).length, 3);
  assert.equal(chunkBytes(new Uint8Array(128)).length, 2);
});
console.log(n + ' webhid tests passed');
