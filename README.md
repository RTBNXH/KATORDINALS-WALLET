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
- Full tests: `npm test`
- Portal integration: `tests/portal-integration.mjs` (cross-repo, simulated WC, RELAY_NOT_CONFIGURED)
