# KATORDINALS Wallet — Browser Extension

This is the wallet that lives inside your web browser. It is the main
wallet today, and the one that actually works right now.

**Please read this first:** the wallet is for testing only (testnet and
regtest). It has not had its outside security audit yet. Do not put real
money in it.

## What it does

- Creates a wallet for you, or brings back a wallet you already made
  with your recovery words.
- Shows your KAT address so you can receive test coins.
- Connects to the 8IE8IE Engine website when you click "Connect Wallet"
  there, and asks your permission before it shares anything.
- Locks itself after 5 minutes so nobody can use it if you walk away.

Your recovery words and keys stay inside the extension. Websites can
ask the wallet to do things, but they can never see your words or keys.

## How to set it up

1. Download the extension zip file:
   `dist/katordinals-wallet-extension.zip` (in this project folder).
2. Unzip it somewhere you can find it again.
3. Open your browser's extensions page:
   - Chrome / Brave / Opera / Edge: type `chrome://extensions`
     (in Opera: `opera://extensions`)
4. Turn on **Developer mode** (usually a switch in the corner).
5. Click **Load unpacked** and choose the unzipped folder.
6. The wallet icon appears in your browser toolbar. Click it.

## How to use it

1. **New wallet:** click "Create," write your recovery words down on
   paper, and keep that paper somewhere safe. Nobody from RTBNXH will
   ever ask for those words. If someone asks, it is a scam.
2. **Wallet you already have:** click "Restore" and type your recovery
   words.
3. **Connect to the website:** go to the 8IE8IE Engine portal, click
   "Connect Wallet," and approve the pop-up from the extension.
4. **Lock it:** close the pop-up, or just wait — it locks itself after
   5 minutes.

## Where the code lives

The extension code itself is in the `extension/` folder at the top of
this project. It stays there so nothing breaks. This folder is the
plain-language guide for it.

## If something goes wrong

- **No wallet icon?** Check the puzzle-piece menu in your toolbar and
  pin the wallet.
- **Website says "wallet not found"?** Reload the website after
  installing the extension, then click "Connect Wallet" again.
- **Forgot your password?** Your recovery words are the only way back
  in. That is by design — nobody else can unlock your wallet for you.
