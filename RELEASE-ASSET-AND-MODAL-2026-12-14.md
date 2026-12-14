# Release asset + Connect Wallet modal + node modes — 2026-12-14

Source commits: Wallet `5e94b91`, Guardians `5f0410a`. Not pushed
(parent verifies/pushes). Pre-audit, testnet/regtest only, no real
funds, mainnet NO-GO.

## Extension release asset (Wallet)
- `npm run package` rebuilds deterministically: load-unpacked folder
  `dist/katordinals-wallet-extension/` (17 files) +
  `dist/katordinals-wallet-extension.zip`.
- New `RELEASE-MANIFEST.json` inside the package and
  `dist/release-manifest.json` beside the zip: version (0.2.0,
  asserted equal in manifest.json/package.json), source commits,
  per-file SHA-256 + bytes, and zip SHA-256 + bytes in the dist copy
  (a manifest cannot hash itself). No timestamps; rebuild is
  byte-identical. `KAT_WALLET_COMMIT`/`KAT_GUARDIANS_COMMIT` env
  overrides for later releases.
- `tests/extension-package.mjs` verifies every hash + pinned commits.
- Honest limit: zip is a binary — attaching it (with
  release-manifest.json) to the GitHub release is still a manual
  step; it cannot ride a text-only push. Real-browser sideload on
  the operator's machine remains the proof.

## Portal Connect Wallet dual-option modal (Guardians)
- Connect Wallet now opens a modal (z-8800, Escape/outside/Cancel
  close, focus managed): **Browser extension (window.cat)** or
  **Built-in web wallet**.
- Detection fail-closed: absent extension disables the extension
  option with install/sideload hint; spoofed `window.cat` (missing
  `isKatordinalsWallet`/`request`) disables it, reports
  `SPOOFED_PROVIDER`, latches Nexus sync-break. Presence is not
  authorization; consent stays in the extension popup.
- Built-in web wallet is ephemeral/session-only: no keys in the
  page, nothing stored, state stays UNAUTHORIZED, signing refused
  `WEB_WALLET_SIGNING_UNAVAILABLE` — `kat_signPsbt` only via the
  extension. No blind signing anywhere.
- Generated via `tools/build-website.mjs` only; website/docs/lite
  byte-identical. Single-file cap raised honestly 276→280 KB.
- UI regression: modal open/disabled-absent/Escape/web-choice/
  web-sign-refused/spoofed-disabled/cancel checks added.

## Node setup modes (Guardians)
- Default **beginner**: automated regtest startup, zero decisions,
  `--dry-run`/`--daemon` only; manual katd flags refused exit 3
  with a `--advanced` hint.
- **Advanced** (`--advanced`/`--manual`/`--mode=advanced`):
  allowlisted manual override flags pass through; mainnet/testnet/
  signet and non-loopback binds still refused. Loopback RPC/ZMQ,
  0600 config outside repo, BLOCKED exit 2 with no binary — all
  unchanged. `.bat` mirrors `.sh` (untested on Windows).
- README documents both modes; tests cover default/advanced/refusal.
