# KATORDINALS WALLET

Dual-layer wallet: extension vault (keys isolated in background) + unprivileged
portal provider bridge + optional ephemeral web wallet design.
Pre-audit scaffold — **mainnet gated pending external audit**. No real keys/seeds.

- Architecture: `KATORDINALS-WALLET-ARCHITECTURE.md`
- Security policy: `SECURITY.md`
- Provider API: `provider/PROVIDER-API.md`
- Tests: `node tests/run.mjs`
- Core/HAL/WalletConnect report: `WALLET-CORE-HAL-WALLETCONNECT-2026-12-13.md`
- Authorization handshake report: `WALLET-AUTHORIZATION-HANDSHAKE-2026-12-13.md`
- PSBT parsing barrier report: `PSBT-PARSING-BARRIER-2026-12-13.md`
- PSBT + WebHID stress report: `PSBT-WEBHID-STRESS-2026-12-13.md`
- WalletConnect transport report: `WALLETCONNECT-TRANSPORT-2026-12-13.md`
- Sovereign siege report: `SOVEREIGN-SIEGE-2026-12-13.md`
- Full tests: `npm test`
- Portal integration: `tests/portal-integration.mjs` (cross-repo, simulated WC, RELAY_NOT_CONFIGURED)

## RC super stress (2026-12-13)
Cross-repo harness in kat-five-guardians `tools/rc-super-stress.mjs`
(2,008 cases, zero accepted/crashes) wired into `npm test` via
`tests/rc-super-stress.mjs` (skips if sibling absent). Fixes: strict
serialized-origin shape, recursive IPC/provider forbidden-key scan.
Sign-off: kat-five-guardians `RC-SIGNOFF-2026-12-13.md` — GO pre-audit
freeze, NO-GO mainnet/store until BLOCKED live gates clear.

Faucet signing boundary (simulated): `hal/src/faucet-signer.js`, tests `tests/faucet.mjs`; see kat-five-guardians `FAUCET-2026-12-13.md`.

Total-coverage readiness audit (2026-12-13): GO final sovereign threat
simulation (local/regtest/model), NO-GO live/mainnet/store — BLOCKED gates
explicit. See [READINESS-AUDIT-2026-12-13.md](READINESS-AUDIT-2026-12-13.md);
cross-repo copy in `RTBNXH/KAT-Five-Guardians`.

- [KAT Full Audit 2026-12-14](KAT-FULL-AUDIT-2026-12-14.md) — whole-project audit: GO pre-audit freeze, NO-GO mainnet/live.
- [Sideload + injection 2026-12-14](SIDELOAD-AND-INJECTION-2026-12-14.md) — zero-build package (`npm run package` -> dist folder+zip), popup create/restore/unlock onboarding, window.cat provider injection on 8ie8ieengine.xyz + rtbnxh.github.io, kat_signPsbt only, no Buffer in MV3 code.
