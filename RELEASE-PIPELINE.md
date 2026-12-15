# Release pipeline — KATORDINALS WALLET

Pre-audit, testnet/regtest only, **NO REAL FUNDS**. Builds are
**unsigned** (Windows SmartScreen / Android unknown-source warnings
are expected) until signing certificates + outside audit land.

## Exact release artifacts

| Artifact | Built by | Contents |
|---|---|---|
| `katordinals-wallet-<v>-windows.zip` | Tauri/cargo (windows-gnu locally, windows-latest in CI) | exe + `WebView2Loader.dll` + README — **never a bare exe** |
| `katordinals-wallet-extension-v<v>.zip` | `tools/package-extension.mjs` | MV3 extension, load-unpacked ready |
| `katordinals-wallet-<v>-debug.apk` | `tools/build-android-apk.sh` | debug-signed APK (not Play) |
| `SHA256SUMS.txt`, `release-manifest.json` | `tools/release-verify.mjs` | checksums for every artifact |

Versions currently differ per platform (desktop 0.4.3, extension
0.4.2, Android 0.4.0); each artifact is named from its own manifest
and recorded in `release-manifest.json`.

## Publish path (GitHub Actions)

`.github/workflows/release.yml`: push a `v*` tag (or run manually) →
`verify` (pre-commit verification + full test suite) → three build
jobs in parallel → `publish` downloads the exact artifacts, runs
strict artifact verification, writes checksums, and publishes a
GitHub **pre-release**. Verification failure = nothing publishes.

⚠️ The workflow file itself must be committed by a human with
`workflow` scope — the Muse GitHub App gets 403 on
`.github/workflows/`. Until then, use the local pipeline and attach
`release/` files to a GitHub Release manually.

## Local pipeline

```sh
git config core.hooksPath .githooks   # once: strict pre-commit gate
npm run release:verify                # scan source + current artifacts
sh tools/release.sh                   # test, build all three, verify, checksum -> release/
sh tools/release.sh --verify-only     # verify current artifacts only
```

## Strict verification (`tools/release-verify.mjs`, zero deps)

Any finding exits 1 and blocks commit/publish:

1. **Secret scan** — source and artifact bytes (ASCII + UTF-16LE
   strings, zip/APK entries inflated): PEM private keys, xprv/tprv,
   cloud/GitHub/API tokens, assigned credential literals, known
   BIP39 test phrase, and keystore/`.env`/`.pem`/`.key` files
   anywhere in the release tree.
2. **Node-RPC isolation** — no `rpcuser`/`rpcpassword`/`rpcauth`,
   no node RPC ports (8332/18332/18443/9332/19332), no
   katd/bitcoind references, no node JSON-RPC method names, no
   cookie-auth paths. The only loopback allowed is the
   desktop-connect callback `127.0.0.1:17331` (public address +
   network only). Wallet never holds node RPC credentials.
3. **Debug symbols / sensitive state** — no `.pdb`/`.map`/`.dSYM`
   entries, no PDB paths, no ELF DWARF sections, no source-map
   references, no vault/session files, no build-machine home paths
   in binary strings (builds use `--remap-path-prefix` + stripped
   release profile).
4. **Static analysis** — no `eval`, `new Function`, `document.write`,
   or `innerHTML` sinks in shipped source (one allowlisted static
   template in `desktop/desktop-connect.js`; origin/account are set
   via `textContent`). Dev-only `tests/`/`tools/` harnesses are
   exempt from source scan and are never shipped; artifact bytes
   are always scanned with no exemptions.
5. **Artifact shape** — Windows zip must contain exe +
   `WebView2Loader.dll` + README; extension zip must contain
   `manifest.json`; APK must contain `AndroidManifest.xml` +
   `classes.dex`.

## Verification record (2026-12-15)

First run caught the locally built v0.4.3 exe leaking build-machine
home paths in its strings. Fixed by path-remapped build from a
neutral staging dir (`tools/release.sh`); rebuilt exe has zero
`/home/` strings. All three current artifacts now pass every gate:

- `katordinals-wallet-0.4.3-windows.zip` 4,782,877 B
  sha256 `d4d2d0b788777dd13c3c9a2d3b8e6ebfdb9f54f12e18e5fd4203c8e3406b889e`
- `katordinals-wallet-extension-v0.4.2.zip` 176,647 B
  sha256 `26958374e892f283298dff38efab8ef115d1e7e87322fd77c276ef19e09422cf`
- `katordinals-wallet-0.4.0-debug.apk` 138,040 B
  sha256 `fcf59708a1b6856eef29ba38c5962a5bd1e4d1365a1038801b221df13a6cd583`

Staged in `release/` with `SHA256SUMS.txt` + `release-manifest.json`,
ready to attach to a GitHub pre-release (or publish via CI tag once
the workflow file is committed with workflow scope).
