# FORGE Rune Etch/Mint Signing — KAT TESTNET ONLY (2026-12-17)

Wallet side only. The wallet re-derives the runestone, verifies the
whole tx, signs after explicit popup approval, and returns
`{signedPsbtHex, txHex, txid, …}`. **The wallet never broadcasts**;
keys never leave the wallet. Portal broadcasts via gateway and
polls confirmation + indexer read-back. `tkat1p` only; any `kat1`
mainnet address → `PSBT_MAINNET_ADDRESS_REJECTED`.

Encoder: `extension/src/forge-runes.js` (zero-dep; OP_RETURN OP_13,
LEB128 u128, ord encipher field order: Flags, Rune, Divisibility,
Spacers, Symbol, Premine, Amount, Cap, HeightStart/End,
OffsetStart/End, Mint, Pointer, Body+delta edicts).
Packet barrier: `extension/src/psbt-packet.js`.
Prepare/sign verification: `extension/src/forge-psbt.js`
(`prepareRuneForge`, run before the popup and again at signing).

## Name commitment — KAT testnet adaptation (labelled)

Upstream ord requires a name commitment (rune value LE bytes,
trailing zeros elided, pushed in an input tapscript spending an
output with ≥6 confirmations) or the etching is ignored. **KAT
testnet etch is single-tx: no commitment tx, no commitment input.**
Uniqueness is indexer-enforced: first confirmed etch of a name
wins, later etches of the same name are not indexed. Front-running
a broadcast-but-unmined etch is possible on testnet — accepted,
testnet names/coins have no value. Portal must label this in UI:
name is only yours once the etch confirms and the indexer reads it
back. **Mainnet must implement the real ord commitment flow**
(`runeCommitmentBytes()` in forge-runes.js is provided for that).

## Fees (etch re-locked 2026-12-18)

- Etch: **0.001 KAT flat service fee** (100,000 sat; DeWayn
  2026-12-18, superseding the 2026-12-17 25 KAT fee) to the
  wallet-pinned recipient
  `tkat1p7tcc4f0hgaxnta4c2lhmp44azwjerzcu9cnmzyxu0cmedwgcv7qqsmnajj`
  **+ network fee** exact `ceil(vsize × feeRateSatPerVb)`.
  A different recipient/amount is rejected
  (`PSBT_BAD_FORGE_SERVICE_FEE`) even if self-consistent.
- Mint: **network fee only**, exact `ceil(vsize × rate)`. Any
  service fee field/output → `PSBT_BAD_FORGE_SERVICE_FEE`.
- No dust fold: fee must be exact; include a change output or
  exact inputs. Postage (default 330 sat) is the rune-bearing
  output value to the user's own address, not a fee.

## Exact packet shape portal must send

`kat_signPsbt` with packet v2. Amounts `premine`/`cap`/`amount`/
height/offset are **decimal strings** (u128). `dataHex` is the
**full runestone scriptPubKey hex** (`6a5d…`), which must equal
the wallet-derived script byte-for-byte
(`PSBT_RUNESTONE_MISMATCH` otherwise) — portal should build it
with the same encoder rules; the wallet is authoritative.

Etch:

```json
{
  "version": 2, "chainId": "kat-testnet", "sighashType": 0,
  "forge": {
    "action": "etch", "phase": "etch",
    "name": "KILLAH•AUDIO•TOOLS",
    "divisibility": 2, "symbol": "K",
    "premine": "1000000",
    "terms": { "cap": "21000", "amount": "1000",
               "heightStart": "…", "heightEnd": "…",
               "offsetStart": "0", "offsetEnd": "100000" },
    "turbo": false,
    "destination": "<user tkat1p — must be signer's own>",
    "postageSat": 330, "feeRateSatPerVb": 2,
    "serviceFeeSat": 100000,
    "serviceFeeRecipient": "tkat1p7tcc4f0hgaxnta4c2lhmp44azwjerzcu9cnmzyxu0cmedwgcv7qqsmnajj"
  },
  "inputs":  [{ "txid": "<64hex>", "vout": 0, "amountSat": 0,
                "address": "<user tkat1p>" }],
  "outputs": [
    { "role": "opreturn",    "amountSat": 0, "dataHex": "6a5d…" },
    { "role": "destination", "address": "<user tkat1p>", "amountSat": 330 },
    { "role": "forge-fee",   "address": "tkat1p7tcc…najj", "amountSat": 100000 },
    { "role": "change",      "address": "<user tkat1p>", "amountSat": 0 }
  ],
  "feeSat": 0, "nonce": "<16-128 chars>", "expiresAt": 0
}
```

Mint: same envelope, `"forge": { "action": "mint", "phase":
"mint", "runeId": "123:4", "destination": "<user tkat1p>",
"postageSat": 330, "feeRateSatPerVb": 1 }` (no service-fee
fields), outputs exactly
`[opreturn, destination(postage), change?]`.

Rules enforced fail-closed (named errors): exact output layout/
order (`PSBT_BAD_RUNE_OUTPUTS`), runestone pointer = 1 (postage
output), postage amount = `postageSat` to signer self
(`PSBT_BAD_POSTAGE`, `PSBT_DESTINATION_NOT_SELF`), inputs owned +
explicit address, inscribed/locked inputs refused
(`PSBT_PROTECTED_INPUT`), value conservation
(`PSBT_VALUE_MISMATCH`), exact network fee (`PSBT_FEE_MISMATCH`),
name A–Z with `•` spacers only, non-reserved (`RUNE_BAD_NAME`,
`RUNE_NAME_RESERVED`), divisibility ≤ 38, supply
`premine + cap×amount` fits u128 (`RUNE_SUPPLY_OVERFLOW`), terms
cap/amount > 0, start < end (`RUNE_BAD_TERMS`), mint id
`block:tx`, block ≥ 1 (`RUNE_BAD_ID`), sighash DEFAULT/ALL only,
≤10 min expiry, single-use nonce.

Optional etch fields: `divisibility`, `symbol` (1 char),
`premine`, `terms` (any subset; presence sets Terms flag),
`turbo`. Etch supply must be > 0. `postageSat` optional
(330–1,000,000). Change output optional.

Result on approval: `{signedPsbtHex, signedPsbtBase64, txHex,
txid, chainId:'kat-testnet', testnetOnly:true, sighashType,
phase:'etch'|'mint', action, name (etch), runeId (mint),
runestoneScriptHex, pointer:1, postageSat, destination,
serviceFeeSat, serviceFeeRecipient, vsize, feeSat, canonical}`.
Reject → `USER_REJECTED`, nothing signed.

## Tests

`node tests/forge-runes.mjs` — LEB128/name/spacer/commitment
vectors, etch/mint/edict script round-trips, etch + mint packet
approve with BIP341 sighash/BIP340 verify and runestone verbatim
in tx, negatives (wrong fee recipient/amount, tampered runestone,
kat1, cap overflow, invalid name, fee/postage/layout/phase,
mint service fee, protected input, destination-not-self),
sign-time re-verify. Full `npm test` includes it.
