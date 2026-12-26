# Restore hotfix — v0.5.1 (2026-12-26)

**Bug (DeWayn, live test 00:47 ET):** importing his existing
mnemonic into extension 0.5.0 did not restore his main account.

**Root cause:** 0.5.0 made imports/new vaults open on the coin 1
primary address, but every pre-update extension account is the
LEGACY coin 3001 address — the import showed a different, empty
account. Funds were never lost; they sit at the legacy address.

## Fix — restore semantics

- **Import picker:** with the default derivation path, Import first
  derives BOTH KAT testnet accounts (coin 1 `m/86'/1'/0'/0/0` and
  legacy 3001 `m/86'/3001'/0'/0/0`), checks both against the KAT
  gateway, and shows a picker BEFORE the vault is created: both
  addresses labelled, live balance / inscription / rune counts per
  address (UNKNOWN when the gateway is unreachable — never 0).
  Default selection is the FUNDED account; legacy-funded, both
  funded, neither funded, or gateway down all default to LEGACY
  3001 for imports. An explicit advanced path (legacy preset,
  custom, discovery pick) is already a choice and imports directly.
- **Account switcher:** Dashboard + Settings show both accounts
  with the active one marked; switching stores a prefs override
  (`katCoin`) and rebuilds the signer — sending signs from the
  SELECTED account's path. The encrypted material is never
  rewritten, so pre-0.5.0 vaults keep working byte-for-byte.
- **Create-new** still defaults to coin 1 primary (legacy remains
  available in the switcher).
- Pure selection logic lives in `extension/src/restore-accounts.js`
  (shared by the popup; covered by `tests/restore-accounts.mjs`:
  derivation vectors, mock-gateway defaulting matrix, BIP340
  signature verified from the legacy 3001 signer).

Shared www rebuilt for desktop/Android; extension zip and Android
debug APK rebuilt at 0.5.1. Desktop bundle build remains blocked
on this VM (GTK dev libraries absent) — source only, no fake exe.
v0.4.3 tag untouched.

## DeWayn's steps

1. Unzip the 0.5.1 extension zip OVER the same folder the browser
   loads from → chrome://extensions → KATORDINALS WALLET → Reload.
2. If the wallet is still on the wrong (empty coin 1) account:
   Settings → **KAT account** → tap **LEGACY coin 3001** — your
   original address, balance and assets return. Nothing to re-import.
3. Or import the phrase again: after entering it, the picker shows
   both accounts with live balances — LEGACY is pre-selected when
   it is the funded one — then press Import wallet.
