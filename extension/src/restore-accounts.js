// Restore accounts (hotfix 0.5.1, 2026-12-26): a RESTORED phrase
// must give back the account the user actually had. Every vault
// created by the extension up to 0.4.3 derived ONLY the legacy coin
// 3001 address (m/86'/3001'/0'/0/0); 0.5.0 made new vaults open on
// coin 1, so importing an old phrase landed on a different, empty
// address and looked like the account was gone. The funds were
// never lost — they sit at the legacy address.
//
// Import therefore derives BOTH KAT testnet accounts from the
// phrase, checks each against the gateway, and lets the user pick
// BEFORE the vault is created. The default is the FUNDED account;
// when neither is funded (or the gateway is unreachable) the
// default is LEGACY coin 3001 — the restore-faithful choice for an
// import. Balances are UNKNOWN (null) when the gateway does not
// answer — never presented as 0.
export const RESTORE_ACCOUNT_DEFS = Object.freeze([
  Object.freeze({ coinType: 3001, key: 'katTestLegacy',
    label: 'LEGACY coin 3001 — pre-update extension address' }),
  Object.freeze({ coinType: 1, key: 'katTestPrimary',
    label: 'PRIMARY coin 1 — new standard' }),
]);

// fetchGatewayPortfolio result -> activity summary for one address.
// result is { ok, portfolio } | null/undefined (gateway.js shape).
export function summarizeKatPortfolio(result) {
  const pf = result && result.ok === true ? result.portfolio : null;
  if (!pf || typeof pf !== 'object') {
    return Object.freeze({ known: false, funded: false,
      balanceSat: null, balanceKat: null,
      inscriptionCount: null, runeCount: null });
  }
  const balanceSat = Number.isSafeInteger(pf.balanceSat) && pf.balanceSat >= 0
    ? pf.balanceSat : null;
  const balanceKat = typeof pf.balanceKat === 'number'
    && Number.isFinite(pf.balanceKat) && pf.balanceKat >= 0
    ? pf.balanceKat : null;
  const inscriptionCount = Number.isSafeInteger(pf.inscriptionCount)
    && pf.inscriptionCount >= 0 ? pf.inscriptionCount : null;
  const runeCount = Array.isArray(pf.runeBalances)
    ? pf.runeBalances.length : null;
  const funded = (balanceSat !== null && balanceSat > 0)
    || (inscriptionCount !== null && inscriptionCount > 0)
    || (runeCount !== null && runeCount > 0);
  return Object.freeze({ known: true, funded,
    balanceSat, balanceKat, inscriptionCount, runeCount });
}

// Which account an IMPORT opens on by default: the funded one.
// Coin 1 wins only when it alone is funded; legacy funded, both
// funded, neither funded, or gateway UNKNOWN all default to the
// legacy 3001 account — that is the address a restored pre-0.5.0
// wallet actually used.
export function chooseImportDefaultCoinType(primary, legacy) {
  if (primary?.funded === true && legacy?.funded !== true) return 1;
  return 3001;
}

// addresses: walletNetworkAddresses() output. portfolios: map of
// derivation key -> fetchGatewayPortfolio result (or null).
export function buildRestorePreview({ addresses, portfolios } = {}) {
  const accounts = RESTORE_ACCOUNT_DEFS.map((def) => {
    const derived = addresses?.[def.key] ?? null;
    return Object.freeze({ coinType: def.coinType, key: def.key,
      label: def.label,
      address: derived?.address ?? null, path: derived?.path ?? null,
      ...summarizeKatPortfolio(portfolios?.[def.key]) });
  });
  const byCoin = Object.fromEntries(accounts.map((a) => [a.coinType, a]));
  return Object.freeze({ accounts,
    defaultCoinType: chooseImportDefaultCoinType(byCoin[1], byCoin[3001]) });
}
