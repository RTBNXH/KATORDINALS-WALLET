# KATORDINALS WALLET — Portal Authorization Handshake (2026-12-13)

Pre-audit, simulated only. No real keys, no mainnet, frozen Guardians
baseline `183fd3c` untouched (post-freeze portal wiring).

## Honest channel note

`window.postMessage` is **not encrypted** and same-origin page scripts
can forge messages. The handshake therefore never trusts the page:
background derives origin from the browser sender, the isolated content
bridge holds the ephemeral session key, and every request is
revalidated background-side. Forging an expose message grants no
signing capability.

## Flow

1. **Origin/domain handshake** — portal passes claimed origin + chains
   via the isolated bridge; background requires byte-exact match with
   browser sender origin and the whitelist
   (`https://rtbnxh.github.io`, `https://8ie8ieengine.xyz`), top frame
   only, chains `kat:regtest`/`kat:testnet` only.
2. **Challenge-response** — background issues single-use nonce;
   isolated bridge answers HMAC-SHA256(sessionKey, origin|chains|nonce).
   Forged/replayed proof or mid-handshake origin switch fails closed.
3. **Explicit user consent** — `popup.html` permission modal shows exact
   origin, requested chains, and PSBT parameters (summary, recipient,
   amount, fee, inputs/outputs) via textContent only. Page cannot
   consent; only extension UI decides.
4. **Provider exposure** — `window.katordinals` is defined only after
   AUTHORIZED consent. Before that only a frozen fallback state exists.
5. **Regtest isolation** — non-whitelisted URLs and any mainnet chain
   rejected at handshake, prompt, session, and portal layers.
6. **Fallback & latch** — locked/uninstalled/revoked/rejected collapse
   to immutable frozen `LOCKED` / `UNAUTHORIZED` states with no error
   traces. Any bypass probe (spoofed origin, mainnet attempt, forged
   proof, page consent attempt, spoofed provider) emits
   `NEXUS_TREASURY_SYNC_BREAK`: Nexus treasury view stasis-locks,
   consensus untouched.

## Files

- `extension/src/handshake.js` — HandshakeAuthority, permission prompt
  model, immutable fallback states, sync-break signal.
- `extension/background.js` — handshake/consent routing, session gate
  before vault, sync-break status.
- `extension/content-bridge.js` — isolated handshake client, session
  key holder, provider exposure relay.
- `extension/popup.html` / `popup.js` — permission modal.
- `provider/katordinals-provider.js` — gated exposure,
  `__katordinalsConnect`, frozen `__katordinalsState`.
- Guardians portal — handshake client, fallback states, sync-break
  integration into Kingdom Co-Op/Nexus treasury stasis.

## Verification

- `node tests/handshake.mjs` — 6/6 adversarial (happy path, spoof/
  whitelist/mainnet/embedded probes, forged/replayed proof, origin
  switch, locked/revoked/rejected fallback, prompt validation,
  source invariants).
- `npm test` — full wallet suite green (8/8 + matrix 16/16 +
  core/HAL/WC 7/7 + broadcast PASS + portal-integration 4/4 +
  WebHID 6/6 + handshake 6/6).
- Guardians: tests 118/118, site 143/143, index 261,987 B (<262 KB),
  website/docs/lite byte-identical, build idempotent.

## Blockers / sign-off

Real-browser extension test, production unlock/keystore design,
consent-decision delivery channel in full build, external audit
gating mainnet/store. Simulated HMAC session keys are test material,
never real keys.
