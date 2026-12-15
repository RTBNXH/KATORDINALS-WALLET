# KAT embedded drawer + UTXO/swap mechanics (2026-12-14)

DoggyMarket-style mechanics translated to KAT (not Dogecoin): kat1/tkat/bcrt
Taproot coin type 3001, KATORDINALS inscriptions, KAT Runes, KAT sats,
kat_signPsbt barrier. Local only, not pushed, DeWayn review first.

- Lib: `core/src/kat-utxo-swaps.js` — cardinal vs protected partitioning
  (inscribed/locked or <=10,000 sat postage), cardinal-only coin selection,
  inscription transfer packet, Runes two-step plan (simulation-labelled),
  0x83 SIGHASH_SINGLE|ANYONECANPAY listing/buy with 1.5% buyer-side market
  fee. Signature bytes simulated/audit-gated; no broadcast, no real funds.
- Portal drawer: More -> KAT Wallet Drawer; pill UNKNOWN balance, tabs
  Runes/Inscriptions/Collections/Activity honest UNKNOWN, cardinal-protection
  badge, simulation confirmation. Keys in extension vault, never seed in portal.
- Tests: utxo-swaps 13/13, portal 134, check-site pass, RC stress 2,009/2,009,
  extension package + sandbox 24/24.
