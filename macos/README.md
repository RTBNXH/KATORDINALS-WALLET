# KATORDINALS Wallet — Mac (future)

**Status: placeholder. Nothing here yet, and nothing is being built
for Mac right now.**

This folder exists so the project has a home ready for a Mac version
later, without anyone having to rearrange things. The desktop plan
(see `../desktop/`) starts with Windows; Mac comes after.

## What would happen later

- A Mac version would do the same things as the other versions:
  create a wallet, restore one from your recovery words, show your
  KAT address, lock itself when you walk away.
- The same recovery words would open the same wallet on Mac, Windows,
  browser, and phone. One wallet, every device.
- Your recovery words and keys would stay on your Mac, locked behind
  your password. They would never be sent anywhere or synced between
  devices.
- The download would be a normal Mac installer that works on both
  newer Apple-silicon Macs and older Intel ones, signed and approved
  by Apple so macOS opens it without warnings. That signing step is
  something DeWayn has to arrange when the time comes.

## What to use today

The browser extension is the working wallet right now — see
`../browser-extension/`. It is for testing only (testnet and regtest)
until the outside security audit is done. No real money.
