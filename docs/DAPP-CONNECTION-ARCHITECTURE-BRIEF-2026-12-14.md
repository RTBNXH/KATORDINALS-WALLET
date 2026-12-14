# Wallet-to-dApp connection architecture brief (2026-12-14)

Pasted UniSat-style provider brief received: Part A provider API
(requestAccounts/getAccounts/disconnect/getNetwork/getBalance/signMessage/
signPsbt/sendBitcoin/events), Part B approval modal UX (connect/message/PSBT),
Part C React/TypeScript useWalletConnect hook + ConnectWalletButton,
deliverables ASCII diagram + walkthrough + code + sandbox.

Current real state: window.cat exists and was detected by the live portal in
DeWayn's Opera screenshot 2026-12-14. Provider methods today:
kat_getAccounts, kat_signPsbt, kat_lockStatus only. signMessage deliberately
rejected (blind-signing paths deleted 2026-12-14); no sendBitcoin/broadcast
backend; balances UNKNOWN without gateway; portal is vanilla JS, not React.

Fork to confirm: build into real window.cat + portal (vanilla, honest
unavailable states), React/TS sandbox only, or full UniSat surface including
signMessage/sendBitcoin.
