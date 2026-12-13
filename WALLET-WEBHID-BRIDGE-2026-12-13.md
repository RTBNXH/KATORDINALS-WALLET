# Wallet WebHID Bridge — 2026-12-13

`hal/src/webhid-bridge.js`: `navigator.hid.requestDevice` is reachable
only inside a user-gesture click handler (`bridge.clickHandler(fn)`,
bound via `addEventListener('click', …)`); untrusted gestures and
missing WebHID fail closed. Vendor filters: Ledger, SecuX, KeepKey,
SafePal. PSBT canonical bytes pass to the device in deterministic
64-byte HID report chunks; on-device confirmation required; signing
happens on-device — raw master keys never enter browser memory, and
key-shaped packet fields are rejected. Mainnet packets rejected by
the existing PSBT validator.

Simulated HID devices (`createSimulatedHidDevice`) exercise the
identical path: tests/webhid-bridge.mjs 6/6 (all four vendors
gesture+sign, untrusted/unavailable fail-closed, mainnet rejection,
exact chunking). Full `npm test` green.

Blockers: physical device tests in a real browser/extension context,
vendor SDK/APDU framing, external audit gating mainnet/store.
