# KAT Signed Update Manifest — Spec v2 (KAT-2026-071, Phase F)

One signed manifest format for every KAT surface: Pi node/wallet, TV/console
(watch-only), Portable/desktop, browser extension, desktop wallet. Goal:
every user gets a **refresh/update notice** that is safe — no hacks, no
leaks, no silent installs. **Notify. Verify. Ask. Only then act.**

Canonical implementation: Pi `update/kat_update.py` (schema 1 origin, now
schema 2). JS surfaces share `update-manifest.mjs` (TV `lib/`, extension
`extension/src/`). Portable (PowerShell, no Ed25519 runtime) is notice +
SHA-256 only and must never install on an unverified signature.

## Hard rules (all surfaces)

1. **No auto-update, ever.** Checking only produces a notice. Installing /
   refreshing / replacing files requires explicit user approval in a
   separate step. Consensus-classified and wallet releases are never
   auto-applied; they get an extra warning, not less friction.
2. **Fail closed.** Missing/invalid signature, wrong pinned key, hash
   mismatch, expired manifest, wrong surface/channel/network/platform, or
   no pinned key configured ⇒ no "verified update" notice, no install path.
   HTTPS alone is never trusted.
3. **Offline = silent.** Network failure, timeout, or unconfigured endpoint
   produces no banner, no error nag, no retry loop. Check at most once per
   24 h automatically (manual check exempt). Skip / decline / remind-later
   (default 7 days) suppress that version.
4. **No leaks.** The check sends no wallet address, seed, balance, node ID,
   or telemetry — a plain HTTPS GET of a static JSON file. Manifest and
   notes are plain text, rendered as text (never HTML), length-capped.
5. **No key material in the check.** Update code never reads seeds,
   passwords, or wallet files. TV stays watch-only: banner + notes only,
   approval/install happens on the phone/desktop, never seed entry on TV.
6. **Rollback is declared up front.** Every manifest names the rollback
   version and how to get back; clients keep the previous version until
   the new one is health-checked (Pi) or keep the old folder/package
   (Portable/extension sideload). Downgrade manifests are never offered
   as "updates"; rollback is an explicit user action only.

## Manifest schema 2 (JSON object)

| field | type | rule |
|---|---|---|
| `schema` | int | `2` (Pi also accepts legacy schema-1/absent; JS surfaces require 2) |
| `surface` | string | `pi-node` \| `tv` \| `portable` \| `extension` \| `desktop` \| `wallet` |
| `version` | string | semver `X.Y.Z`, the release being offered |
| `channel` | string | `stable` \| `beta` — client only accepts its configured channel |
| `network` | string | e.g. `kat-testnet`; must match client |
| `platforms` | string[] | e.g. `["linux-aarch64"]`, or `["any"]` |
| `commit` | string | 40-hex git commit the package was built from |
| `release_date` | string | `YYYY-MM-DD` |
| `issued_at` / `expires_at` | int | unix seconds; expired manifest is rejected (anti-replay of stale notices) |
| `package_url` | string | `https://` only (file:// only for local/manual Pi testing) |
| `package_sha256` | string | 64-hex SHA-256 of the package file |
| `signature` | string | 128-hex Ed25519 signature (see Signing) |
| `min_version` | string | minimum installed version that may step directly; below it = manual step-upgrade notice, no direct install |
| `classification` | string | `security` \| `bugfix` \| `consensus` \| `optional` \| `feature` |
| `migrations` | string[] | declared migrations; non-empty requires extra explicit opt-in |
| `release_notes` | string | plain text, ≤ 2000 chars |
| `operator_action_required` | bool | true ⇒ notice says manual action needed |
| `rollback` | object | `{version, package_url?, package_sha256?, notes}` — version+notes required; url/sha256 both or neither, https + 64-hex |

Unknown fields are allowed and are covered by the signature (forward
compat), but clients must ignore fields they don't understand. Values must
be strings, integers, booleans, arrays, or objects — **no floats** (canonical
encoding must be identical in Python and JS).

## Signing

- Ed25519 (RFC 8032) over the **canonical manifest**: the manifest object
  without `signature`, JSON-encoded with keys sorted recursively,
  separators `,` and `:`, non-ASCII escaped as `\uXXXX` (Python
  `json.dumps(..., sort_keys=True, separators=(",",":"))` default;
  JS lib replicates byte-for-byte, cross-tested).
- The **public key is pinned in client config** (`trusted_ed25519_pubkey_hex`
  / `trustedPubkeyHex`), shipped with the client or set by the operator —
  never fetched from the same server as the manifest.
- Empty pinned key = update checking **unconfigured**: silent, fail-closed.
  This is the current state on every surface until Ivan provides the key.
- Package integrity: SHA-256 checked after download, before any install /
  unzip / sideload step. Mismatch = reject and delete/ignore the package.

## Key custody (BLOCKER — Ivan)

No release signing key exists yet, and agents must not generate or hold the
production one. Ivan generates it offline
(`update/tools/sign_release.py keygen`), keeps `seed_hex` offline/secret
(never in git, chat, gateway, or CI), publishes only `public_key_hex` to be
pinned in clients, and signs each release manifest offline. Key compromise
= release compromise; rotation = ship clients pinning the new key, signed
notice under the old key if still trusted. Until then every surface ships
the checker disabled-by-default (no endpoint, no key ⇒ no network call).

## Client check flow (all surfaces)

1. If endpoint or pinned key unconfigured, or last check < 24 h ago, or
   version skipped/declined/remind-later active ⇒ silent no-op.
2. GET manifest (https, ≤ 256 KiB, timeout ≤ 10 s). Any failure ⇒ silent
   `offline` (state unchanged except last-check timestamp).
3. Validate schema/fields → verify Ed25519 signature against pinned key →
   surface/channel/network/platform match → not expired → version newer
   than installed (else up-to-date/downgrade-blocked) → `min_version` gate.
4. Show notice: current → available version, classification (consensus =
   prominent warning), notes, commit, rollback version, and choices
   **View / Remind later / Skip this version**. The notice itself never
   downloads or installs.
5. Only on explicit approval does the surface-specific step happen:
   Pi `accept-install --yes` (stage → hash-verify → health-check →
   auto-rollback on failure); TV: user refreshes/reloads after approving
   on phone (banner is notice-only); Portable: user downloads, hash-checks
   (`check-update.ps1 -PackageFile`), unzips to a **new** folder, keeps
   old folder as rollback; Extension: user sideloads/updates via store,
   lib only verifies + notifies.

## Rollback per surface

- **Pi:** previous version dir preserved, atomic symlink switch, health
  check (RPC blocks/headers/peers), auto-rollback on failure,
  `kat_update.py rollback` manual. Wallet/chain/config (`~/.kat`) untouched.
- **TV:** nothing installed on TV; rollback = serve/load previous build;
  pairing/session unaffected.
- **Portable:** old folder kept untouched until new folder proven;
  rollback = run old folder's `KAT-APP.bat`. Chain/wallet data dirs are
  never inside the package folder being replaced.
- **Extension:** keep previous package; rollback = reinstall previous
  version. Vault storage is not migrated by an update notice.

## Evidence level

Offline unit tests only (SF/LT): signature tamper, hash mismatch, expiry,
channel/surface mismatch, downgrade, min-version, skip/remind suppression,
offline silence, canonical-encoding Python↔JS parity. Hardware/live
verification (HV) is **unverified** until Ivan signs a real manifest with
the production key and each surface shows the notice on real hardware.

## Extension surface note
`extension/src/update-manifest.mjs` is lib-only (no UI wiring yet — popup
work is owned separately). When wired: current version from
`chrome.runtime.getManifest().version`, state in `chrome.storage.local`,
notice in popup, update via store/sideload only after explicit approval.
Blocker before enabling: manifest host must be added to
`content_security_policy.connect-src` in `extension/manifest.json`, and
Ivan's pinned public key + manifest URL configured (empty = silent).
