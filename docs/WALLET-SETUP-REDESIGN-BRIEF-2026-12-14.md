# Wallet setup redesign brief (2026-12-14)

DeWayn: fix how the wallet sets up for new and old users because the wallet
is not working properly. Pasted UniSat-style architecture brief received:
360x600 extension card, obsidian/amber design system, 5 flows (welcome,
create, import/recovery, dashboard, settings/address switcher), modular
state, no secret logging, UTXO-protection microcopy.

Fork to confirm before build:
1. Platform: KATORDINALS extension only, standalone KAT Wallet only, or both.
2. Chain/address model: KAT kat1/tkat/bcrt with coin type 3001, or exact
   Bitcoin bc1p/bc1q/3/1 formats from the paste.
3. Crypto: real existing vault/BIP39 derivation, or mock derivation UI only.

Current extension popup audit: minimal create/restore screen, 64-hex
recovery code instead of BIP39 phrase, no welcome choice cards, no phrase
verification, no address-format selection, no dashboard/settings flow.

Confirmed fork (DeWayn, 2026-12-14): both extension and standalone,
real KAT wallet only. Bitcoin bc1p/bc1q/3/1 formats and mock derivation
from the paste are dropped. Native/Nested/Legacy, private-key import,
QR, gateway balances, send/UTXO management in extension, hardware
wallet, and private-key export remain unavailable until real backend/
crypto support and audit exist. Legacy extension 64-hex recovery and
standalone encrypted-mnemonic vaults are preserved.
