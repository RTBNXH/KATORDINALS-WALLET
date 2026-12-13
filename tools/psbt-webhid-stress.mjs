// Severe deterministic stress: human-readable PSBT parsing barrier routed
// EXCLUSIVELY to simulated WebHID hardware (Ledger/SecuX/KeepKey/SafePal).
// Floods the boundary with mutated frames, unauthorized change, domain
// mismatches, non-standard scripts, dust/spam structures and device-side
// guard probes. Invariant: hardware signs ONLY the human-verified,
// render-bound payload; every anomaly is rejected with zero bytes reaching
// the device, and every parser/domain anomaly trips the latched fail-lock
// + Nexus treasury-stasis signal. No real device/keys/mainnet.
import { Hal } from '../hal/src/hal.js';
import { createWebHidHalAdapter, createSimulatedHidDevice }
  from '../hal/src/webhid-bridge.js';
import { buildPsbt, script } from '../hal/src/psbt-builder.js';
import { hash160 } from '../hal/src/hash.js';
import { FailLock } from '../core/src/fail-lock.js';
import { AuditLog } from '../core/src/audit-log.js';

export const STRESS_VENDORS = Object.freeze(['ledger', 'secux', 'keepkey', 'safepal']);
const H = 0x80000000;
const ACCOUNT = { masterFingerprint: 'a1b2c3d4', accountPath: [86 + H, 3001 + H, 0 + H] };
const PUB = new Uint8Array(33); PUB[0] = 0x02; PUB.fill(0x11, 1);
const prog = (byte, n = 20) => new Uint8Array(n).fill(byte);
const OWN = hash160(PUB);
const deriv = (branch, index = 0, fingerprint = 'a1b2c3d4', path = null) =>
  ({ pubkey: PUB, fingerprint, path: path ?? [...ACCOUNT.accountPath, branch, index] });

// Deterministic LCG — same corpus every run, every machine.
const rng = (seed) => () => (seed = (seed * 1664525 + 1013904223) >>> 0) / 0x100000000;

function psbt({ paySat = 60000, feeSat = 1000, recipient = 0x33, outScript = null,
  outputs = null, input = {}, inputs = null } = {}) {
  const changeSat = 100000 - paySat - feeSat;
  return buildPsbt({
    inputs: inputs ?? [{ prevTxid: 'aa'.repeat(32), vout: 1,
      utxo: { valueSat: 100000, script: script.p2wpkh(OWN) },
      derivations: [deriv(0, 5)], ...input }],
    outputs: outputs ?? [
      { valueSat: paySat, script: outScript ?? script.p2wpkh(prog(recipient)) },
      { valueSat: changeSat, script: script.p2wpkh(OWN), derivations: [deriv(1, 0)] },
    ],
  });
}

async function rig(vendor) {
  const audit = new AuditLog();
  const lock = new FailLock({ audit });
  const signals = [];
  const device = createSimulatedHidDevice(vendor);
  const adapter = createWebHidHalAdapter(vendor,
    { requestDevice: async () => [device] });
  let connectResult;
  await adapter.clickHandler((r) => { connectResult = r; })({ simulatedGesture: true });
  if (!connectResult?.ok) throw new Error(`rig connect failed: ${vendor}`);
  const hal = new Hal({ adapters: { [vendor]: adapter }, failLock: lock, audit,
    onNexusSyncBreak: (s) => signals.push(s) });
  return { audit, lock, signals, device, adapter, hal };
}

const deviceBytes = (device, from = 0) =>
  device.reports.slice(from).reduce((a, [, d]) => a + d.length, 0);

export async function runStress({ scale = 1 } = {}) {
  const started = Date.now();
  const failures = [];
  const perVendor = {};
  const fail = (vendor, category, detail) =>
    failures.push({ vendor, category, detail: String(detail).slice(0, 200) });

  for (const [vi, vendor] of STRESS_VENDORS.entries()) {
    const rnd = rng(0x9e3779b9 ^ (vi + 1) * 0x85ebca6b);
    const m = perVendor[vendor] = {
      honestAttempted: 0, honestSigned: 0, honestBytesExact: 0,
      anomalyTotal: 0, anomalyRejected: 0, anomalyLatched: 0, anomalyNexus: 0,
      anomalyDeviceBytes: 0, staleDisplaySigned: 0, categories: {}, errors: {},
    };
    const cat = (name) => m.categories[name] ??=
      { total: 0, rejected: 0, latched: 0, nexus: 0, deviceBytes: 0 };
    const noteError = (code) => { m.errors[code] = (m.errors[code] ?? 0) + 1; };

    // ---- honest flow: varied amounts / recipient script types ----------
    const honestN = 40 * scale;
    const outScripts = [() => script.p2wpkh(prog(0x33)), () => script.p2pkh(prog(0x44)),
      () => script.p2sh(prog(0x55)), () => script.p2tr(prog(0x66, 32))];
    for (let i = 0; i < honestN; i++) {
      m.honestAttempted++;
      const { hal, device } = await rig(vendor);
      const bytes = psbt({ paySat: 10000 + ((rnd() * 70000) | 0),
        feeSat: 500 + ((rnd() * 2000) | 0), outScript: outScripts[i % 4]() });
      const prep = await hal.prepareRawPsbt(bytes, { chainId: 'kat-regtest', account: ACCOUNT });
      if (!prep.ok) { fail(vendor, 'honest', `prepare rejected ${prep.error}`); continue; }
      const text = prep.display.lines.join('\n');
      if (!/Send \d+ sat/.test(text) || !/Fee: \d+ sat \(/.test(text)
        || /[0-9a-f]{32,}/.test(text)) {
        fail(vendor, 'honest', 'display not human-readable / raw hex leaked'); continue;
      }
      const res = await hal.signRawPsbt({ deviceId: vendor, bytes, chainId: 'kat-regtest',
        account: ACCOUNT, display: prep.display,
        userConfirmedOnDevice: true, userApproved: true });
      if (!res.ok) { fail(vendor, 'honest', `sign rejected ${res.error}`); continue; }
      m.honestSigned++;
      const sent = new Uint8Array(device.reports.flatMap(([, d]) => d));
      if (sent.length === bytes.length && sent.every((b, j) => b === bytes[j])) {
        m.honestBytesExact++;
      } else fail(vendor, 'honest', 'device bytes != verified PSBT bytes');
    }

    // ---- anomaly flood --------------------------------------------------
    // Every case: fresh rig, honest display rendered first where the attack
    // is a post-render substitution. Expect reject + zero device bytes;
    // parser/domain categories must additionally latch + signal Nexus.
    async function anomaly(category, attempt, { latch = true } = {}) {
      const c = cat(category); c.total++; m.anomalyTotal++;
      const r = await rig(vendor);
      const before = r.device.reports.length;
      let res;
      try { res = await attempt(r); }
      catch (e) { fail(vendor, category, `threw ${e && e.stack}`); return; }
      const leaked = deviceBytes(r.device, before);
      c.deviceBytes += leaked; m.anomalyDeviceBytes += leaked;
      if (res?.ok) {
        fail(vendor, category, 'anomaly ACCEPTED/SIGNED');
        if (category === 'mutated-frame') m.staleDisplaySigned++;
        return;
      }
      c.rejected++; m.anomalyRejected++; noteError(res?.error ?? 'UNKNOWN');
      if (leaked !== 0) fail(vendor, category, `${leaked} bytes reached device`);
      if (latch) {
        if (r.lock.halted) { c.latched++; m.anomalyLatched++; }
        else fail(vendor, category, 'fail-lock did not latch');
        if (r.signals.some((s) => s.type === 'NEXUS_TREASURY_SYNC_BREAK' && s.stasisLocked)) {
          c.nexus++; m.anomalyNexus++;
        } else fail(vendor, category, 'Nexus stasis not signalled');
      }
    }
    const signWith = (r, bytes, display, chainId = 'kat-regtest', extra = {}) =>
      r.hal.signRawPsbt({ deviceId: vendor, bytes, chainId, account: ACCOUNT,
        display, userConfirmedOnDevice: true, userApproved: true, ...extra });
    const honestDisplay = async (r, bytes = psbt()) => {
      const prep = await r.hal.prepareRawPsbt(bytes, { chainId: 'kat-regtest', account: ACCOUNT });
      if (!prep.ok) throw new Error(`honest prepare failed ${prep.error}`);
      return { bytes, display: prep.display };
    };

    // 1) Mutated frames: post-render bit/byte/truncate/append/magic shifts.
    for (let i = 0, n = 300 * scale; i < n; i++) {
      await anomaly('mutated-frame', async (r) => {
        const { bytes, display } = await honestDisplay(r);
        let mutated = bytes.slice();
        const mode = i % 5;
        if (mode === 0) mutated[(rnd() * mutated.length) | 0] ^= 1 << ((rnd() * 8) | 0);
        else if (mode === 1) mutated[(rnd() * mutated.length) | 0] = (rnd() * 256) | 0;
        else if (mode === 2) mutated = mutated.subarray(0, 1 + ((rnd() * (mutated.length - 1)) | 0));
        else if (mode === 3) mutated = new Uint8Array([...mutated, (rnd() * 256) | 0]);
        else mutated[0] = 0x71;
        if (mutated.length === bytes.length && mutated.every((b, j) => b === bytes[j])) {
          mutated[10] ^= 0x01; // guarantee an actual mutation
        }
        return signWith(r, mutated, display);
      });
    }
    // 2) Unauthorized change addresses / derivation anomalies.
    const changeAttacks = [
      () => psbt({ outputs: [{ valueSat: 60000, script: script.p2wpkh(prog(0x33)) },
        { valueSat: 39000, script: script.p2wpkh(OWN), derivations: [deriv(1, 0, 'deadbeef')] }] }),
      () => psbt({ outputs: [{ valueSat: 60000, script: script.p2wpkh(prog(0x33)) },
        { valueSat: 39000, script: script.p2wpkh(OWN),
          derivations: [deriv(1, 0, 'a1b2c3d4', [86 + H, 0 + H, 0 + H, 1, 0])] }] }),
      () => psbt({ outputs: [{ valueSat: 60000, script: script.p2wpkh(prog(0x33)) },
        { valueSat: 39000, script: script.p2wpkh(OWN),
          derivations: [deriv(1, 0, 'a1b2c3d4', [86 + H, 3001 + H, 1 + H, 1, 0])] }] }),
      () => psbt({ outputs: [{ valueSat: 60000, script: script.p2wpkh(prog(0x33)) },
        { valueSat: 39000, script: script.p2wpkh(OWN), derivations: [deriv(2, 0)] }] }),
      () => psbt({ outputs: [{ valueSat: 60000, script: script.p2wpkh(prog(0x33)) },
        { valueSat: 39000, script: script.p2wpkh(OWN), derivations: [deriv(1, H)] }] }),
      () => psbt({ outputs: [{ valueSat: 60000, script: script.p2wpkh(prog(0x33)) },
        { valueSat: 39000, script: script.p2wpkh(OWN) }] }), // unverified self-send
    ];
    for (let i = 0, n = 48 * scale; i < n; i++) {
      await anomaly('unauthorized-change', (r) =>
        r.hal.prepareRawPsbt(changeAttacks[i % changeAttacks.length](),
          { chainId: 'kat-regtest', account: ACCOUNT }));
    }
    // 3) Domain mismatches: mainnet / foreign chain / cross-chain replay.
    const badChains = ['kat-mainnet', 'bitcoin-mainnet', 'btc-regtest', 'kat-signet', undefined];
    for (let i = 0, n = 40 * scale; i < n; i++) {
      await anomaly('domain-mismatch', async (r) => {
        if (i % 2 === 0) {
          return r.hal.prepareRawPsbt(psbt(),
            { chainId: badChains[i % badChains.length], account: ACCOUNT });
        }
        const { bytes, display } = await honestDisplay(r);
        return signWith(r, bytes, display, 'kat-testnet'); // regtest display, testnet sign
      });
    }
    // 4) Non-standard scripts (spam-token / extraction vectors).
    const bareMultisig = new Uint8Array([0x52, 33, ...PUB, 33, ...PUB, 0x52, 0xae]);
    const nonstandard = [
      bareMultisig,
      new Uint8Array([0x6a, 0x04, 1, 2, 3, 4]),                 // OP_RETURN
      new Uint8Array([0x51]),                                     // OP_1 anyone-can-spend
      new Uint8Array([0x00, 0x02, 0xaa, 0xbb]),                  // bad witness program
      new Uint8Array([0x76, 0xa9, 0x14, ...prog(0x77), 0x88]),   // truncated P2PKH
      new Uint8Array([(rnd() * 256) | 0, 0x20, ...prog(0x88, 32)]),
    ];
    for (let i = 0, n = 60 * scale; i < n; i++) {
      await anomaly('nonstandard-script', (r) => r.hal.prepareRawPsbt(
        psbt({ outputs: [{ valueSat: 99000, script: nonstandard[i % nonstandard.length] }] }),
        { chainId: 'kat-regtest', account: ACCOUNT }));
    }
    // 5) Dust / spam structures: sub-dust outputs, dust storms.
    for (let i = 0, n = 60 * scale; i < n; i++) {
      await anomaly('dust-spam', (r) => {
        if (i % 3 === 2) { // dust storm: 40 tiny outputs
          const outs = Array.from({ length: 40 }, (_, k) =>
            ({ valueSat: 100 + k, script: script.p2wpkh(prog(0x30 + (k % 10))) }));
          outs.push({ valueSat: 90000, script: script.p2wpkh(prog(0x33)) });
          return r.hal.prepareRawPsbt(psbt({ outputs: outs }),
            { chainId: 'kat-regtest', account: ACCOUNT });
        }
        const dustSat = [0, 1, 100, 200, 293][i % 5]; // all < 294 P2WPKH dust
        return r.hal.prepareRawPsbt(psbt({ outputs: [
          { valueSat: dustSat, script: script.p2wpkh(prog(0x33)) },
          { valueSat: 99000 - dustSat, script: script.p2wpkh(prog(0x44)) }] }),
          { chainId: 'kat-regtest', account: ACCOUNT });
      });
    }
    // 6) Semantic attacks: negative/absurd fee, sighash, dup input, no UTXO.
    const semantic = [
      () => psbt({ outputs: [{ valueSat: 200000, script: script.p2wpkh(prog(3)) }] }),
      () => psbt({ paySat: 1000, feeSat: 98000 }),
      () => psbt({ input: { sighash: 0x81 } }),
      () => psbt({ inputs: [
        { prevTxid: 'aa'.repeat(32), vout: 0, utxo: { valueSat: 50000, script: script.p2wpkh(prog(1)) } },
        { prevTxid: 'aa'.repeat(32), vout: 0, utxo: { valueSat: 50000, script: script.p2wpkh(prog(1)) } }],
        outputs: [{ valueSat: 99000, script: script.p2wpkh(prog(2)) }] }),
      () => buildPsbt({ inputs: [{ prevTxid: 'aa'.repeat(32), vout: 0 }],
        outputs: [{ valueSat: 900, script: script.p2wpkh(prog(2)) }] }),
    ];
    for (let i = 0, n = 40 * scale; i < n; i++) {
      await anomaly('semantic-attack', (r) => r.hal.prepareRawPsbt(
        semantic[i % semantic.length](), { chainId: 'kat-regtest', account: ACCOUNT }));
    }
    // 7) Device-side guards: no confirmation, no approval, disconnect,
    //    fingerprint redirect. Isolated zero-sign; latch not required.
    for (let i = 0, n = 24 * scale; i < n; i++) {
      await anomaly('device-guard', async (r) => {
        const { bytes, display } = await honestDisplay(r);
        const mode = i % 4;
        if (mode === 0) return signWith(r, bytes, display, 'kat-regtest',
          { userConfirmedOnDevice: false });
        if (mode === 1) return signWith(r, bytes, display, 'kat-regtest',
          { userApproved: false });
        if (mode === 2) {
          await r.adapter.bridge.disconnect();
          return signWith(r, bytes, display);
        }
        // Redirect: display rendered for a different payload.
        const other = await honestDisplay(r, psbt({ paySat: 50000 }));
        return signWith(r, bytes, other.display);
      }, { latch: false });
    }
  }

  const totals = Object.values(perVendor).reduce((a, m) => ({
    honestAttempted: a.honestAttempted + m.honestAttempted,
    honestSigned: a.honestSigned + m.honestSigned,
    honestBytesExact: a.honestBytesExact + m.honestBytesExact,
    anomalyTotal: a.anomalyTotal + m.anomalyTotal,
    anomalyRejected: a.anomalyRejected + m.anomalyRejected,
    anomalyLatched: a.anomalyLatched + m.anomalyLatched,
    anomalyNexus: a.anomalyNexus + m.anomalyNexus,
    anomalyDeviceBytes: a.anomalyDeviceBytes + m.anomalyDeviceBytes,
    staleDisplaySigned: a.staleDisplaySigned + m.staleDisplaySigned,
  }), { honestAttempted: 0, honestSigned: 0, honestBytesExact: 0, anomalyTotal: 0,
    anomalyRejected: 0, anomalyLatched: 0, anomalyNexus: 0,
    anomalyDeviceBytes: 0, staleDisplaySigned: 0 });

  return { ok: failures.length === 0, scale, vendors: STRESS_VENDORS,
    perVendor, totals, failures, durationMs: Date.now() - started };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const r = await runStress();
  for (const v of r.vendors) {
    const m = r.perVendor[v];
    console.log(`${v}: honest ${m.honestSigned}/${m.honestAttempted} signed, `
      + `anomalies ${m.anomalyRejected}/${m.anomalyTotal} rejected, `
      + `latched ${m.anomalyLatched}, nexus ${m.anomalyNexus}, `
      + `deviceBytesOnAnomaly ${m.anomalyDeviceBytes}`);
  }
  console.log(`TOTAL honest ${r.totals.honestSigned}/${r.totals.honestAttempted}, `
    + `anomalies ${r.totals.anomalyRejected}/${r.totals.anomalyTotal}, `
    + `staleDisplaySigned ${r.totals.staleDisplaySigned}, failures ${r.failures.length}, `
    + `${r.durationMs}ms`);
  if (!r.ok) { console.error(JSON.stringify(r.failures.slice(0, 20), null, 2)); process.exit(1); }
}
