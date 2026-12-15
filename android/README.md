# KATORDINALS Wallet — Android App

This folder is for the wallet as an app on an Android phone.

**Status: planned, not built yet.** There is no app to download here
today. The browser extension (see `../browser-extension/`) is the
working wallet right now. This folder holds the plan so the phone app
can be built later without changing how the wallet works.

**Please read this first:** like every version of this wallet, the
Android app will be for testing only (testnet and regtest) until the
outside security audit is done. No real money.

## What it will do

- Everything the browser extension does: create a wallet, restore one
  from your recovery words, show your KAT address.
- Unlock with your fingerprint or face, if your phone supports it,
  on top of your password.
- The same recovery words will open the same wallet on your phone, in
  your browser, and on your computer. One wallet, every device.

Your recovery words and keys will stay on your phone, locked behind
your password and your phone's built-in security. They are never sent
anywhere, and they never sync between devices — you restore the wallet
on each device yourself.

## How setup will work (once it is built)

1. Download the app file (an `.apk`) from the official RTBNXH page —
   nowhere else. Wallet apps from random sites are a common scam.
2. Open the file and allow the install when Android asks.
3. Open the wallet, then either create a new wallet (write your
   recovery words down on paper) or restore one you already have.

Putting the app in the Google Play store comes later, after the
outside security audit. Until then, the direct download is the only
official copy, and its fingerprint (a code that proves the file was
not tampered with) will be published next to it.

## Where things will live

- The app will work on most Android phones from the last several
  years, not just the newest ones.
- The shared wallet brain (the part that handles keys and addresses)
  already exists in this project and will be reused as-is, so the
  phone app and the extension can never disagree about your wallet.
- The full plan is in the Guardians project:
  `KAT-MULTIPLATFORM-ARCHITECTURE-2026-12-14.md`.
