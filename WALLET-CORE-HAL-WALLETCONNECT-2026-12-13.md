# KATORDINALS WALLET — Core / HAL / WalletConnect (2026-12-13)

Local simulation/spec only. **No real keys, devices, relay, or mainnet.**
Mainnet/store release gated pending external audit + DeWayn sign-off.
Frozen KAT-Five-Guardians baseline `183fd3c` untouched.

## 1. Vault storage & encryption (`core/src/vault-storage.js`)
- PBKDF2-HMAC-SHA256, **600,000 iterations** default (modern OWASP guidance;
  floor enforced 100,000, ceiling 2,000,000 anti-DoS; downgraded blobs rejected).
- AES-256-GCM, random 16-byte salt + 12-byte IV, schema-bound AAD.
- Encrypted blobs persist **exclusively in `chrome.storage.local`** via an
  adapter that refuses any other area. No DOM/localStorage/sessionStorage path.
- Raw material transient in background context only; zeroize helper provided.
- Wrong passphrase / tampered blob / extra fields → fail closed, no partial material.

## 2. Hardware Abstraction Layer (`hal/src/`)
- Universal standardized PSBT packet (`psbt.js`): structured inputs/outputs,
  exact value accounting (inputs = outputs + fee), duplicate-outpoint rejection,
  nonce + expiry, human-readable summary derived from the packet (no blind signing).
  Chains allowlisted `kat-regtest`/`kat-testnet`; mainnet rejected.
- Isolated vendor adapters (`adapters.js`) — **simulated transports only, no
  vendor SDKs or compatibility claims**: Ledger (WebUSB/HID), SecuX
  (WebUSB/WebBluetooth), KeepKey (WebUSB), SafePal (WebBluetooth).
- On-device confirmation required; displayed fingerprint must equal packet
  fingerprint — mismatch (signing redirect) trips the latched halt.
- HAL (`hal.js`): prepare → summary/fingerprint → user approval → nonce burned
  before signing → adapter sign → audit receipt.

## 3. WalletConnect v2 session model (`walletconnect/src/session.js`)
- Local model only — no relay/network/session keys.
- Approval workflow shows exact chains, methods, events, dApp name + origin
  before approval; provenance URL origin must byte-match connection origin.
- Chains allowlisted (Sepolia + KAT regtest/testnet; `eip155:1` rejected),
  methods/events allowlisted, session cap + TTL.
- Payload translation to human-readable summaries: `personal_sign` (hex-blob
  blind signing rejected), `eth_sendTransaction` (contract data rejected in
  model), `kat_signPsbt` via HAL packet validation.
- Origin change mid-session → session terminated + latched halt. Malformed
  frames → halt. Request-id replay rejected; ids burned before signing.
- Sessions cache **no unblinded tokens/credentials** (id/origin/chains/methods/
  expiry only — asserted in tests). Manual kill switch revokes all sessions.

## 4. Fail-locked containment & auditing (`core/src/`)
- `FailLock`: unverified/malformed/redirect signals latch a wallet-wide halt;
  normal recovery never clears it; explicit authenticated operator reset only.
- `AuditLog`: write-only (append + digest, no read/export API), hash-chained,
  allowlisted fields, secret-shaped data rejected, **zero telemetry** (no network I/O).

## Verification
`npm test` — all suites green:
- `tests/run.mjs` 8/8, `tests/adversarial.mjs` matrix 16/16
- `tests/core-hal-walletconnect.mjs` **7/7** (vault roundtrip/adversarial,
  4-vendor HAL, HAL redirect halt, WalletConnect approval/kill-switch,
  spoofing/mainnet/blind-sign/origin-change, audit log)
- `tools/node-broadcast-simulation.mjs` PASS

## Blockers / sign-off before real integration
Production keystore/KDF review, real PSBT serialization, vendor SDK/device
testing, WalletConnect relay + project credentials, portal provider wiring,
external audit. None authorized or attempted here.
