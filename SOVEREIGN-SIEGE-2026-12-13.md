# Sovereign Siege — Wallet Transport / BIP-174 / WebHID (2026-12-13)

Executive-report section. Scope: `katordinals-wallet` transport
(WalletConnect simulated relay + legacy sessions), BIP-174 PSBT parsing
barrier, HAL, WebHID bridge, portal authorization handshake, fail-lock /
Nexus stasis latch. Method: exploit-first — every finding below was
proven against the pre-fix code with a live probe, then fixed, then
locked in as a regression in `tests/sovereign-siege.mjs` (wired into
`npm test`). Simulated/regtest only. No real keys, no mainnet, no push.

## Verdict

**GO (pre-audit, simulated/regtest) after fixes. NO-GO mainnet / store /
real funds** — unchanged; external audit and the BLOCKED live gates
(real HID device + productId attestation, real browser extension test,
Reown relay/projectId, gateway hosting) still gate any live use.

Seven authorization-bypass / silent-substitution defects were found and
closed. All suites green (below). Zero device bytes on every anomaly
path exercised; stasis latch holds until authenticated operator reset.

## Findings (proven pre-fix → fix)

1. **HIGH — Fake change (BIP-174).** A derivation entry was honoured on
   fingerprint + path alone; the claimed pubkey was never bound to the
   output script. An attacker output carrying the victim fingerprint and
   a change-branch path rendered as *"Change … back to your wallet"*.
   Fix: derivation pubkey must control the script — `hash160(pubkey)`
   equals the P2PKH/P2WPKH program (directly or inside the hash-bound
   redeem/witness script) or the pubkey is a multisig member;
   conflicting change+receive claims reject (`PSBT_DERIVATION_CONFLICT`,
   no last-entry-wins); P2TR derivation claims are unbindable (tweaked
   output key) and reject (`PSBT_DERIVATION_UNBINDABLE`).
2. **HIGH — Pending-render overwrite (transport).** A second request
   reusing an rpc id before user confirmation silently overwrote the
   pending render: benign PSBT shown, malicious PSBT signed on confirm.
   Fix: replay/pending check before rendering; overwrite probe latches
   stasis (`WC_REQUEST_REPLAY`); pending queue capped.
3. **HIGH — Vacuous handshake MAC.** The session key was supplied in the
   same message as the proof, so anyone could mint a key and a valid
   proof — the challenge-response authenticated nothing. Fix: the
   isolated bridge registers its ephemeral key at BEGIN (background-only
   channel); ANSWER carries proof only; key-swap is a probe; proof
   compared in constant time. `exposeProvider` also authorized against
   the session's own origin (self-check) — it now requires the
   browser-derived sender origin.
4. **MEDIUM — Authorization replay (HAL + WebHID).** The same rendered
   PSBT could be signed repeatedly under one authorization. Fix:
   render hash reserved before the adapter/device await (concurrent
   replay cannot race), burned on success, released only on refusal;
   replay = `PSBT_AUTHORIZATION_REPLAY` / `HID_AUTHORIZATION_REPLAY`,
   zero device bytes, latch + Nexus stasis signal.
5. **MEDIUM — Immortal session (TTL).** `ttlMs: NaN` produced
   `expiresAt: NaN`, which never compares `<= now`. Fix: finite,
   positive TTL required in both transport and legacy sessions
   (`WC_BAD_TTL`); approve also refuses while latched.
6. **MEDIUM — Confirm-path gaps (transport).** Confirmation after
   session expiry still signed; blind confirmation (no rendered display
   presented) was accepted; conflicting wrapper chain/encoding claims
   resolved silently to the inner value. Fix: confirm revalidates
   latch + session existence/expiry and requires the exact rendered
   display (`WC_CONFIRMED_DISPLAY_REQUIRED`); wrapper conflicts reject
   (`WC_CHAIN_CONFLICT` / `WC_ENCODING_CONFLICT`); duplicate
   chain/method permissions reject; envelope IV/ciphertext must be
   canonical base64 with a 12-byte IV.
7. **MEDIUM — WebHID gesture/vendor/latch.** A bare `{}` event object
   passed the gesture check; a returned device with a non-matching
   `vendorId` was opened and labelled as the requested vendor; a
   malformed payload to the bridge alone did not latch. Fix: only
   `isTrusted === true` (or the explicit simulated-gesture marker)
   counts; vendorId mismatch refuses before open
   (`HID_VENDOR_MISMATCH`); malformed/conflicting payloads latch
   fail-lock + Nexus stasis when wired (HAL already latched), with zero
   reports sent. Device bytes are the exact verified bytes copied into
   chunks synchronously before any await (caller mutation cannot
   substitute), sent as an ordered report stream (no reportId wrap).

## Stasis latch verification

After any probe above: latch trips once (first reason retained),
normal traffic does not clear it, unauthenticated reset is refused,
honest signing is blocked at transport, HAL, and WebHID layers, and
only `operatorReset({operatorAuthenticated: true})` reopens — after
which honest flow succeeds and replay is still refused. Handshake
probes emit `NEXUS_TREASURY_SYNC_BREAK` / `STASIS_LOCKED` (visual
treasury stasis; consensus untouched, per the locked architecture).

## Suites (all green, `npm test`, 2026-12-13)

run + adversarial matrix 16/16 · core-hal-walletconnect 7 ·
node-broadcast simulation PASS · portal-integration 4/4 · webhid-bridge
6 · handshake 6/6 · psbt-barrier 9 (fuzz 1000 mutations: 792 rejected,
207 accepted-with-different-render-hash, 0 crashes) · psbt-webhid-stress
160/160 honest exact-bytes, 2288/2288 anomalies rejected, 0 anomaly
device bytes, 0 stale-display signed · walletconnect-transport 8 ·
keystore-unlock 9 · final-audit 3 · rc-super-stress 2008/2008 ·
faucet 9 · **sovereign-siege 7 (new)**.

Fixture note: honest-PSBT fixtures previously used a derivation pubkey
that did not control the change script (the exact fake-change shape);
they now use `hash160(pubkey)` as the own-program. The same fixture
correction was applied to the sibling harness
`kat-five-guardians/tools/rc-super-stress.mjs` (handshake key
registration + own-program) so the cross-repo suite stays green — that
file needs to ride along with the next Guardians push; nothing was
pushed from this work.

## Residual / BLOCKED (honest limits)

- SecuX and SafePal share the STM `vendorId 0x0483`; vendorId checking
  cannot distinguish them — real-device `productId` attestation is a
  BLOCKED live gate. No real HID device has been exercised.
- `userApproved` / `userConfirmedOnDevice` / `operatorAuthenticated`
  are in-process booleans: the trust boundary is the caller (extension
  UI sender enforcement in `background.js`), not the flag itself.
  Real-browser extension test remains BLOCKED.
- HAL/WebHID authorization burn is per instance: re-signing the
  identical PSBT after a successful sign requires a fresh instance /
  operator decision by design (identical-input re-sign is replay).
- Taproot change cannot be derivation-verified in this barrier and is
  rejected if claimed; unclaimed taproot payment outputs still render
  as payments. BIP-371 taproot input support remains out of scope.
- Handshake key registration still ultimately rests on the
  browser-derived sender origin + explicit user consent; the MAC binds
  the answer to the bridge that began the handshake, nothing more.
- External audit still gates mainnet/store/real funds. Nothing here is
  "unhackable"; this is a local simulated/regtest verification.
