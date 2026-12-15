# KATORDINALS Wallet — Desktop App

This folder is for the wallet as a regular program on your computer —
the kind you install and open from your desktop, no browser needed.

**Status: first build done 2026-12-14 (Linux binary; Windows .exe
cross-compile attempted).** Unsigned, pre-audit testnet/regtest only.
Binaries live in `dist/` locally and attach to a GitHub Release;
`dist/SHA256SUMS.txt` + `RELEASE-MANIFEST.md` are the checksum record.
The browser extension (see `../browser-extension/`) remains the
working wallet.

**Please read this first:** like every version of this wallet, the
desktop app will be for testing only (testnet and regtest) until the
outside security audit is done. No real money.

## What it will do

- Everything the browser extension does: create a wallet, restore one
  from your recovery words, show your KAT address, lock itself when
  you walk away.
- The same recovery words will open the same wallet here, in the
  browser, and on your phone. One wallet, every device.
- It may also pair with a KAT node running on the same computer, so
  the wallet can talk to your own node instead of someone else's.

Your recovery words and keys will stay on your computer, locked behind
your password. They are never sent anywhere, and they never sync
between devices — you restore the wallet on each device yourself.

## How setup will work (once it is built)

1. Download the installer for your computer.
2. Run it and follow the steps on screen.
3. Open the wallet, then either create a new wallet (write your
   recovery words down on paper) or restore one you already have.

Signing the installer so Windows trusts it is a step DeWayn has to
arrange (a signing certificate). Until then, there is no official
download — do not install wallet programs from anywhere else.

## Where things will live

- Windows is the first desktop target. Mac and Linux have their own
  placeholder folders (`../macos/` and `../linux/`) for later.
- The shared wallet brain (the part that handles keys and addresses)
  already exists in this project and will be reused as-is, so the
  desktop app and the extension can never disagree about your wallet.
- The full plan is in the Guardians project:
  `KAT-MULTIPLATFORM-ARCHITECTURE-2026-12-14.md`.
