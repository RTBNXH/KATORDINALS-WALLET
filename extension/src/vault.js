// Vault core: keys live only in private fields of this closure/class instance,
// inside the extension background context. Never exported, never persisted here,
// never sent over IPC. Signer is injected (WebCrypto in browser, node:crypto in tests).
import { isOriginAllowed, DEFAULT_ALLOWLIST } from './origin.js';
import { validateIpcMessage } from './ipc.js';
import { validatePsbtPacket, isTestnetTaprootAddress,
  MARKET_FEE_RECIPIENT } from './psbt-packet.js';

const MAX_NONCES = 4096;

// kat_signMarketPsbt params -> packet v4. Translation only: every
// field is revalidated by the packet barrier, so a tampered
// translation gains nothing. Unknown keys fail closed.
export function marketParamsToPacket(params) {
  const fail = (error) => ({ ok: false, error });
  if (!params || typeof params !== 'object' || Array.isArray(params)) {
    return fail('PSBT_BAD_MARKET');
  }
  const allowed = new Set(['action', 'chainId', 'asset', 'seller', 'buyer',
    'priceSat', 'marketFeeSat', 'marketFeeRecipient', 'listingExpiresAt',
    'listingId', 'sellerSigHex', 'feeRateSatPerVb', 'psbt', 'nonce',
    'expiresAt']);
  for (const k of Object.keys(params)) {
    if (!allowed.has(k)) return fail('PSBT_UNKNOWN_FIELD');
  }
  const market = {
    action: params.action, asset: params.asset, seller: params.seller,
    priceSat: params.priceSat, marketFeeSat: params.marketFeeSat,
    marketFeeRecipient: params.marketFeeRecipient ?? MARKET_FEE_RECIPIENT,
  };
  for (const k of ['buyer', 'listingExpiresAt', 'listingId',
    'sellerSigHex', 'feeRateSatPerVb']) {
    if (params[k] !== undefined) market[k] = params[k];
  }
  if (params.action === 'cancel') {
    if (params.psbt !== undefined && params.psbt !== null) {
      return fail('PSBT_BAD_MARKET');
    }
    return { ok: true, packet: {
      version: 4, chainId: params.chainId ?? 'kat-testnet', market,
      sighashType: 0, inputs: [], outputs: [], feeSat: 0,
      nonce: params.nonce, expiresAt: params.expiresAt } };
  }
  const psbt = params.psbt;
  if (!psbt || typeof psbt !== 'object' || Array.isArray(psbt)) {
    return fail('PSBT_BAD_MARKET_PSBT');
  }
  for (const k of Object.keys(psbt)) {
    if (!['inputs', 'outputs', 'feeSat', 'sighashType'].includes(k)) {
      return fail('PSBT_UNKNOWN_FIELD');
    }
  }
  return { ok: true, packet: {
    version: 4, chainId: params.chainId ?? 'kat-testnet', market,
    sighashType: psbt.sighashType, inputs: psbt.inputs,
    outputs: psbt.outputs, feeSat: psbt.feeSat,
    nonce: params.nonce, expiresAt: params.expiresAt } };
}

export class Vault {
  #signer = null;          // { sign(canonical)->Promise<string>, publicId: string }
  #locked = true;
  #usedNonces = new Set();
  #pending = new Map();    // requestId -> { canonical, origin, expiresAt }
  #allowlist;
  #now;
  constructor({ allowlist = DEFAULT_ALLOWLIST, now = () => Date.now() } = {}) {
    this.#allowlist = allowlist; this.#now = now;
  }
  // Test/dev only: ephemeral in-memory signer. Production unlock derives keys
  // from user passphrase inside background; that flow is design-gated (see spec).
  unlockWithEphemeralSigner(signer) {
    if (!signer || typeof signer.sign !== 'function' || typeof signer.publicId !== 'string') {
      return { ok: false, error: 'VAULT_BAD_SIGNER' };
    }
    this.#signer = signer; this.#locked = false;
    return { ok: true };
  }
  lock() { this.#signer = null; this.#locked = true; this.#pending.clear(); return { ok: true }; }
  // Stale-pending sweep (launch audit): expired sign requests must not
  // linger in the popup or count against the pending cap forever.
  #prunePending() {
    const now = this.#now();
    for (const [id, p] of this.#pending) if (p.expiresAt <= now) this.#pending.delete(id);
  }
  get locked() { return this.#locked; }

  // Entry point for page-originated IPC. sender = { origin, frameId, topOrigin, embedded }
  async handlePageMessage(msg, sender = {}) {
    try { return await this.#handle(msg, sender); }
    catch { return { ok: false, error: 'VAULT_INTERNAL_FAIL_CLOSED' }; }
  }
  async #handle(msg, sender) {
    const v = validateIpcMessage(msg);
    if (!v.ok) return v;
    const { id, method, params } = v.value;
    // Clickjacking / framing defense: signing prompts only for top-level frames
    // whose origin matches the sender origin exactly.
    if (sender.embedded === true || (sender.frameId !== undefined && sender.frameId !== 0)) {
      return { ok: false, error: 'FRAME_EMBEDDED_REJECTED' };
    }
    if (!isOriginAllowed(sender.origin, this.#allowlist)) return { ok: false, error: 'ORIGIN_NOT_ALLOWED' };
    if (sender.topOrigin !== undefined && sender.topOrigin !== sender.origin) {
      return { ok: false, error: 'ORIGIN_FRAME_MISMATCH' };
    }
    if (method === 'kat_lockStatus') return { ok: true, result: { locked: this.#locked } };
    if (this.#locked || !this.#signer) return { ok: false, error: 'VAULT_LOCKED' };
    if (method === 'kat_getAccounts') return { ok: true, result: { accounts: [this.#signer.publicId] } };
    if (method === 'kat_signPsbt' || method === 'kat_signMarketPsbt') {
      // Only signing paths. Packet validated by the PSBT barrier;
      // summary derived from packet bytes. Page can never confirm.
      // kat_signMarketPsbt is packet v4 with a market-shaped params
      // envelope (marketParamsToPacket) — same barrier, same popup.
      this.#prunePending();
      let packet = params.packet;
      if (method === 'kat_signMarketPsbt') {
        const translated = marketParamsToPacket(params);
        if (!translated.ok) return translated;
        packet = translated.packet;
      }
      const payload = validatePsbtPacket(packet, this.#now());
      if (!payload.ok) return payload;
      let forgePrepare = null;
      if (payload.fields.market) {
        // MARKET testnet only, own side only: list/cancel seller
        // must be this wallet, buy buyer must be this wallet (the
        // seller is someone else, their 0x83 sig verified in
        // prepare). Fail closed before any approval prompt.
        const m = payload.fields.market;
        if (!isTestnetTaprootAddress(this.#signer.publicId)) {
          return { ok: false, error: 'PSBT_MARKET_TESTNET_ONLY' };
        }
        if (typeof this.#signer.signMarketPsbt !== 'function'
            || typeof this.#signer.prepareMarketPsbt !== 'function') {
          return { ok: false, error: 'MARKET_SIGNER_UNAVAILABLE' };
        }
        if ((m.action === 'list' || m.action === 'cancel')
            && m.seller !== this.#signer.publicId) {
          return { ok: false, error: 'PSBT_MARKET_NOT_SELLER' };
        }
        if (m.action === 'buy' && m.buyer !== this.#signer.publicId) {
          return { ok: false, error: 'PSBT_MARKET_NOT_BUYER' };
        }
        try {
          forgePrepare = await this.#signer.prepareMarketPsbt(payload.fields);
        } catch (e) {
          const code = e && /^[A-Z][A-Z0-9_]{2,60}$/.test(e.message ?? '')
            ? e.message : null;
          return { ok: false, error: code ?? 'MARKET_PREPARE_FAILED' };
        }
        if (!forgePrepare || forgePrepare.phase !== 'market'
            || forgePrepare.action !== m.action
            || forgePrepare.assetId !== m.asset.id
            || forgePrepare.priceSat !== m.priceSat
            || forgePrepare.marketFeeSat !== m.marketFeeSat
            || forgePrepare.totalSat !== m.totalSat) {
          return { ok: false, error: 'MARKET_PREPARE_FAILED' };
        }
      }
      if (payload.fields.transfer) {
        // Plain Send (packet v3): testnet Taproot signer only,
        // inputs/change must be the signer's own, protected
        // inputs already refused by the packet barrier. Prepare
        // re-verifies economics before any approval prompt.
        if (!isTestnetTaprootAddress(this.#signer.publicId)) {
          return { ok: false, error: 'PSBT_TRANSFER_TESTNET_ONLY' };
        }
        if (typeof this.#signer.signTransferPsbt !== 'function'
            || typeof this.#signer.prepareTransferPsbt !== 'function') {
          return { ok: false, error: 'TRANSFER_SIGNER_UNAVAILABLE' };
        }
        for (const i of payload.fields.inputs) {
          if (i.address !== this.#signer.publicId) {
            return { ok: false, error: 'PSBT_INPUT_NOT_OWNED' };
          }
        }
        if (payload.fields.changeAddress !== null
          && payload.fields.changeAddress !== this.#signer.publicId) {
          return { ok: false, error: 'PSBT_CHANGE_NOT_OWNED' };
        }
        try {
          forgePrepare = await this.#signer.prepareTransferPsbt(payload.fields);
        } catch (e) {
          const code = e && /^[A-Z][A-Z0-9_]{2,60}$/.test(e.message ?? '')
            ? e.message : null;
          return { ok: false, error: code ?? 'TRANSFER_PREPARE_FAILED' };
        }
        if (!forgePrepare || forgePrepare.phase !== 'transfer'
            || forgePrepare.destination !== payload.fields.transfer.destination
            || forgePrepare.amountSat !== payload.fields.transfer.amountSat) {
          return { ok: false, error: 'TRANSFER_PREPARE_FAILED' };
        }
      }
      if (payload.fields.runeTransfer) {
        // Rune transfer (packet v5): testnet Taproot signer only,
        // inputs/rune-change/change must be the signer's own,
        // inscribed inputs already refused by the barrier.
        if (!isTestnetTaprootAddress(this.#signer.publicId)) {
          return { ok: false, error: 'PSBT_RUNE_TRANSFER_TESTNET_ONLY' };
        }
        if (typeof this.#signer.signRuneTransferPsbt !== 'function'
            || typeof this.#signer.prepareRuneTransferPsbt !== 'function') {
          return { ok: false, error: 'RUNE_TRANSFER_SIGNER_UNAVAILABLE' };
        }
        for (const i of payload.fields.inputs) {
          if (i.address !== this.#signer.publicId) {
            return { ok: false, error: 'PSBT_INPUT_NOT_OWNED' };
          }
        }
        for (const o of payload.fields.outputs) {
          if ((o.role === 'rune-change' || o.role === 'change')
              && o.address !== this.#signer.publicId) {
            return { ok: false, error: 'PSBT_CHANGE_NOT_OWNED' };
          }
        }
        try {
          forgePrepare = await this.#signer.prepareRuneTransferPsbt(payload.fields);
        } catch (e) {
          const code = e && /^[A-Z][A-Z0-9_]{2,60}$/.test(e.message ?? '')
            ? e.message : null;
          return { ok: false, error: code ?? 'RUNE_TRANSFER_PREPARE_FAILED' };
        }
        if (!forgePrepare || forgePrepare.phase !== 'rune-transfer'
            || forgePrepare.runeId !== payload.fields.runeTransfer.runeId
            || forgePrepare.amount !== payload.fields.runeTransfer.amount
            || forgePrepare.destination !== payload.fields.runeTransfer.destination) {
          return { ok: false, error: 'RUNE_TRANSFER_PREPARE_FAILED' };
        }
      }
      if (payload.fields.forge) {
        // FORGE testnet only, and only from this wallet's own tkat1p
        // account: the signer must be a checksum-valid testnet
        // Taproot address, declared input addresses (commit/etch)
        // and the change output must be that address, and a real
        // FORGE signer must exist — otherwise fail closed before any
        // approval prompt is shown (no simulated FORGE signature).
        // Reveal input is the wallet-derived commit address, checked
        // in prepare below against the exact payload + user key.
        if (!isTestnetTaprootAddress(this.#signer.publicId)) {
          return { ok: false, error: 'PSBT_FORGE_TESTNET_ONLY' };
        }
        if (typeof this.#signer.signForgePsbt !== 'function') {
          return { ok: false, error: 'FORGE_SIGNER_UNAVAILABLE' };
        }
        const isReveal = payload.fields.forge.action === 'inscribe'
          && payload.fields.forge.phase === 'reveal';
        for (const i of payload.fields.inputs) {
          if (!isReveal && i.address !== null
            && i.address !== this.#signer.publicId) {
            return { ok: false, error: 'PSBT_INPUT_NOT_OWNED' };
          }
        }
        if (payload.fields.changeAddress !== null
          && payload.fields.changeAddress !== this.#signer.publicId) {
          return { ok: false, error: 'PSBT_CHANGE_NOT_OWNED' };
        }
        {
          // Verify BEFORE the approval prompt: inscribe payload hash
          // + derived commit address + reserve/fee economics;
          // etch/mint wallet-derived runestone + exact layout/
          // postage/service-fee/network-fee. The user is never
          // asked to approve a packet that fails at signing.
          if (typeof this.#signer.prepareForgePsbt !== 'function') {
            return { ok: false, error: 'FORGE_SIGNER_UNAVAILABLE' };
          }
          try {
            forgePrepare = await this.#signer.prepareForgePsbt(payload.fields);
          } catch (e) {
            const code = e && /^[A-Z][A-Z0-9_]{2,60}$/.test(e.message ?? '')
              ? e.message : null;
            return { ok: false, error: code ?? 'FORGE_PREPARE_FAILED' };
          }
          const isInscribe = payload.fields.forge.action === 'inscribe';
          if (!forgePrepare || forgePrepare.phase !== payload.fields.forge.phase
            || (isInscribe
              && !isTestnetTaprootAddress(forgePrepare.commitAddress ?? ''))
            || (!isInscribe
              && forgePrepare.runestoneScriptHex
                !== payload.fields.forge.runestoneScriptHex)) {
            return { ok: false, error: 'FORGE_PREPARE_FAILED' };
          }
          if (isReveal && payload.fields.inputs[0].address
            !== forgePrepare.commitAddress) {
            return { ok: false, error: 'INSCRIPTION_COMMIT_ADDRESS_MISMATCH' };
          }
        }
      }
      if (this.#usedNonces.has(payload.fields.nonce)) return { ok: false, error: 'NONCE_REPLAY' };
      if (this.#pending.has(id)) return { ok: false, error: 'DUPLICATE_REQUEST_ID' };
      for (const p of this.#pending.values()) {
        if (p.nonce === payload.fields.nonce) return { ok: false, error: 'NONCE_ALREADY_PENDING' };
      }
      if (this.#pending.size >= 16) return { ok: false, error: 'TOO_MANY_PENDING' };
      const summary = payload.fields.transfer || payload.fields.runeTransfer
        ? payload.fields.summary
          + '\nTx: ' + forgePrepare.vsize + ' vB, network fee '
          + forgePrepare.feeSat + ' Katoshi at '
          + forgePrepare.feeRateSatPerVb + ' Katoshi/vB'
        : payload.fields.market
        ? payload.fields.summary
          + (payload.fields.market.action === 'buy'
            ? '\nTx: ' + forgePrepare.vsize + ' vB (seller signature verified)'
            : payload.fields.market.action === 'cancel'
            ? '\nCancel message:\n' + forgePrepare.cancelMessage
            : '')
        : !forgePrepare ? payload.fields.summary
        : payload.fields.forge.action === 'inscribe'
        ? payload.fields.summary
          + '\nCommit address (wallet-derived): ' + forgePrepare.commitAddress
          + '\nReveal: ' + forgePrepare.revealVsize + ' vB, fee '
          + forgePrepare.revealFeeSat + ' Katoshi, postage '
          + forgePrepare.postageSat + ' Katoshi, reserve '
          + forgePrepare.reserveSat + ' Katoshi'
        : payload.fields.summary
          + '\nRunestone (wallet-derived): ' + forgePrepare.runestoneScriptHex
          + '\nTx: ' + forgePrepare.vsize + ' vB, network fee '
          + forgePrepare.feeSat + ' Katoshi at ' + forgePrepare.feeRateSatPerVb
          + ' Katoshi/vB, postage ' + forgePrepare.postageSat
          + ' Katoshi to your wallet';
      this.#pending.set(id, { canonical: payload.canonical, nonce: payload.fields.nonce, summary, fields: payload.fields, forgePrepare, expiresAt: payload.fields.expiresAt, origin: sender.origin });
      return { ok: true, result: { status: 'PENDING_USER_CONFIRMATION', requestId: id, summary } };
    }
    return { ok: false, error: 'IPC_UNKNOWN_METHOD' };
  }

  pendingForUi() {
    this.#prunePending();
    return [...this.#pending.entries()].map(([requestId, p]) =>
      ({ requestId, summary: p.summary, origin: p.origin, expiresAt: p.expiresAt,
        breakdown: p.fields ? { chainId: p.fields.chainId, inputs: p.fields.inputs,
          outputs: p.fields.outputs, feeSat: p.fields.feeSat,
          inSumSat: p.fields.inSumSat, outSumSat: p.fields.outSumSat,
          // Payload bytes never go to the popup UI — hash + size only.
          forge: p.fields.forge
            ? { ...p.fields.forge, payloadBase64: undefined } : null,
          transfer: p.fields.transfer ?? null,
          runeTransfer: p.fields.runeTransfer ?? null,
          market: p.fields.market ?? null,
          forgePrepare: p.forgePrepare ?? null,
          sighashType: p.fields.sighashType,
          sighashLabel: p.fields.sighashLabel,
          destination: p.fields.destination,
          changeSat: p.fields.changeSat, changeAddress: p.fields.changeAddress,
          expiresAt: p.fields.expiresAt,
          protectedInputCount: p.fields.protectedInputCount } : null }));
  }
  // Extension-UI-only cancellation (mid-prompt close/cancel). Page cannot call this.
  cancelFromExtensionUi(requestId) {
    if (!this.#pending.delete(requestId)) return { ok: false, error: 'NO_PENDING_REQUEST' };
    return { ok: true, result: { cancelled: requestId } };
  }

  // Only extension UI context may call this (background enforces sender.id === runtime.id).
  async confirmFromExtensionUi(requestId, { userApproved } = {}) {
    const pending = this.#pending.get(requestId);
    if (!pending) return { ok: false, error: 'NO_PENDING_REQUEST' };
    this.#pending.delete(requestId);
    if (userApproved !== true) return { ok: false, error: 'USER_REJECTED' };
    if (this.#locked || !this.#signer) return { ok: false, error: 'VAULT_LOCKED' };
    if (pending.expiresAt <= this.#now()) return { ok: false, error: 'PAYLOAD_EXPIRED_AT_CONFIRM' };
    if (this.#usedNonces.has(pending.nonce)) return { ok: false, error: 'NONCE_REPLAY' };
    if (this.#usedNonces.size >= MAX_NONCES) return { ok: false, error: 'NONCE_STORE_FULL_FAIL_CLOSED' };
    this.#usedNonces.add(pending.nonce); // burn nonce before signing: replay-proof even on error
    const signer = this.#signer;
    if (pending.fields?.market) {
      // MARKET: result whitelisted field-by-field per action.
      // list -> signed listing PSBT + sellerSigHex, txHex null
      // (incomplete); buy -> signed PSBT + final txHex/txid;
      // cancel -> BIP340 signature over the canonical message.
      const m = pending.fields.market;
      let signed;
      try { signed = await signer.signMarketPsbt(pending.fields, pending.canonical); }
      catch (e) {
        const code = e && /^[A-Z][A-Z0-9_]{2,60}$/.test(e.message ?? '')
          ? e.message : null;
        return { ok: false, error: code ?? 'SIGNER_FAILED_FAIL_CLOSED' };
      }
      if (this.#locked || this.#signer !== signer) return { ok: false, error: 'VAULT_LOCKED_DURING_SIGN' };
      const intOrNull = (v) => Number.isSafeInteger(v) && v >= 0 ? v : null;
      if (!signed || typeof signed !== 'object'
        || signed.chainId !== 'kat-testnet' || signed.testnetOnly !== true
        || signed.phase !== 'market' || signed.action !== m.action
        || signed.assetId !== m.asset.id
        || signed.priceSat !== m.priceSat
        || signed.marketFeeSat !== m.marketFeeSat
        || signed.seller !== m.seller) {
        return { ok: false, error: 'SIGNER_BAD_OUTPUT' };
      }
      if (m.action === 'cancel') {
        if (!/^[0-9a-f]{128}$/.test(signed.signatureHex ?? '')
          || !/^[0-9a-f]{64}$/.test(signed.publicKeyHex ?? '')
          || signed.message !== pending.forgePrepare?.cancelMessage
          || !/^[0-9a-f]{64}$/.test(signed.messageHashHex ?? '')) {
          return { ok: false, error: 'SIGNER_BAD_OUTPUT' };
        }
        return { ok: true, result: {
          action: 'cancel', phase: 'market',
          chainId: 'kat-testnet', testnetOnly: true,
          assetKind: m.asset.kind, assetId: m.asset.id,
          seller: m.seller, priceSat: m.priceSat,
          marketFeeSat: m.marketFeeSat, listingId: m.listingId,
          signatureHex: signed.signatureHex,
          publicKeyHex: signed.publicKeyHex,
          message: signed.message, messageHashHex: signed.messageHashHex,
          signedPsbtHex: null, signedPsbtBase64: null,
          txHex: null, txid: null, canonical: pending.canonical } };
      }
      if (!/^[0-9a-f]+$/.test(signed.signedPsbtHex ?? '')
        || !signed.signedPsbtHex.startsWith('70736274ff')
        || !/^[0-9a-f]{128}$/.test(signed.sellerSigHex ?? '')) {
        return { ok: false, error: 'SIGNER_BAD_OUTPUT' };
      }
      if (m.action === 'buy' && (!/^[0-9a-f]+$/.test(signed.txHex ?? '')
        || !/^[0-9a-f]{64}$/.test(signed.txid ?? '')
        || signed.sellerSigHex !== m.sellerSigHex
        || signed.buyer !== m.buyer)) {
        return { ok: false, error: 'SIGNER_BAD_OUTPUT' };
      }
      return { ok: true, result: {
        action: m.action, phase: 'market',
        chainId: 'kat-testnet', testnetOnly: true,
        sighashType: m.action === 'list' ? 0x83 : 0,
        assetKind: m.asset.kind, assetId: m.asset.id,
        seller: m.seller, buyer: m.buyer,
        priceSat: m.priceSat, marketFeeSat: m.marketFeeSat,
        marketFeeRecipient: m.marketFeeRecipient,
        totalSat: m.totalSat, feeSat: intOrNull(signed.feeSat),
        vsize: intOrNull(signed.vsize),
        listingExpiresAt: m.listingExpiresAt, listingId: m.listingId,
        sellerSigHex: signed.sellerSigHex,
        signedPsbtHex: signed.signedPsbtHex,
        signedPsbtBase64: typeof signed.signedPsbtBase64 === 'string'
          ? signed.signedPsbtBase64 : null,
        txHex: m.action === 'buy' ? signed.txHex : null,
        txid: m.action === 'buy' ? signed.txid : null,
        canonical: pending.canonical } };
    }
    if (pending.fields?.transfer) {
      let signed;
      try { signed = await signer.signTransferPsbt(pending.fields, pending.canonical); }
      catch (e) {
        const code = e && /^[A-Z][A-Z0-9_]{2,60}$/.test(e.message ?? '')
          ? e.message : null;
        return { ok: false, error: code ?? 'SIGNER_FAILED_FAIL_CLOSED' };
      }
      if (this.#locked || this.#signer !== signer) return { ok: false, error: 'VAULT_LOCKED_DURING_SIGN' };
      if (!signed || typeof signed !== 'object'
        || !/^[0-9a-f]+$/.test(signed.signedPsbtHex ?? '')
        || !signed.signedPsbtHex.startsWith('70736274ff')
        || !/^[0-9a-f]+$/.test(signed.txHex ?? '')
        || signed.chainId !== 'kat-testnet' || signed.testnetOnly !== true
        || signed.phase !== 'transfer'
        || signed.destination !== pending.fields.transfer.destination
        || signed.amountSat !== pending.fields.transfer.amountSat
        || !/^[0-9a-f]{64}$/.test(signed.txid ?? '')) {
        return { ok: false, error: 'SIGNER_BAD_OUTPUT' };
      }
      const intOrNull = (v) => Number.isSafeInteger(v) && v >= 0 ? v : null;
      return { ok: true, result: {
        signedPsbtHex: signed.signedPsbtHex,
        signedPsbtBase64: typeof signed.signedPsbtBase64 === 'string' ? signed.signedPsbtBase64 : null,
        txHex: signed.txHex, txid: signed.txid,
        chainId: 'kat-testnet', testnetOnly: true,
        sighashType: pending.fields.sighashType,
        phase: 'transfer', action: 'transfer',
        destination: signed.destination, amountSat: signed.amountSat,
        vsize: intOrNull(signed.vsize), feeSat: intOrNull(signed.feeSat),
        canonical: pending.canonical } };
    }
    if (pending.fields?.runeTransfer) {
      let signed;
      try { signed = await signer.signRuneTransferPsbt(pending.fields, pending.canonical); }
      catch (e) {
        const code = e && /^[A-Z][A-Z0-9_]{2,60}$/.test(e.message ?? '')
          ? e.message : null;
        return { ok: false, error: code ?? 'SIGNER_FAILED_FAIL_CLOSED' };
      }
      if (this.#locked || this.#signer !== signer) return { ok: false, error: 'VAULT_LOCKED_DURING_SIGN' };
      if (!signed || typeof signed !== 'object'
        || !/^[0-9a-f]+$/.test(signed.signedPsbtHex ?? '')
        || !signed.signedPsbtHex.startsWith('70736274ff')
        || !/^[0-9a-f]+$/.test(signed.txHex ?? '')
        || signed.chainId !== 'kat-testnet' || signed.testnetOnly !== true
        || signed.phase !== 'rune-transfer'
        || signed.runeId !== pending.fields.runeTransfer.runeId
        || signed.amount !== pending.fields.runeTransfer.amount
        || signed.destination !== pending.fields.runeTransfer.destination
        || !/^[0-9a-f]{64}$/.test(signed.txid ?? '')) {
        return { ok: false, error: 'SIGNER_BAD_OUTPUT' };
      }
      const intOrNull = (v) => Number.isSafeInteger(v) && v >= 0 ? v : null;
      return { ok: true, result: {
        signedPsbtHex: signed.signedPsbtHex,
        signedPsbtBase64: typeof signed.signedPsbtBase64 === 'string' ? signed.signedPsbtBase64 : null,
        txHex: signed.txHex, txid: signed.txid,
        chainId: 'kat-testnet', testnetOnly: true,
        sighashType: pending.fields.sighashType,
        phase: 'rune-transfer', action: 'rune-transfer',
        runeId: signed.runeId, amount: signed.amount,
        destination: signed.destination,
        vsize: intOrNull(signed.vsize), feeSat: intOrNull(signed.feeSat),
        canonical: pending.canonical } };
    }
    if (pending.fields?.forge) {
      // FORGE: signed PSBT/txHex exist only on this explicit-approve
      // path. The signer result is whitelisted field-by-field so no
      // key/seed-shaped value can ride back to the page.
      let signed;
      try { signed = await signer.signForgePsbt(pending.fields, pending.canonical); }
      catch (e) {
        const code = e && /^[A-Z][A-Z0-9_]{2,60}$/.test(e.message ?? '') ? e.message : null;
        return { ok: false, error: code ?? 'SIGNER_FAILED_FAIL_CLOSED' };
      }
      if (this.#locked || this.#signer !== signer) return { ok: false, error: 'VAULT_LOCKED_DURING_SIGN' };
      if (!signed || typeof signed !== 'object'
        || !/^[0-9a-f]+$/.test(signed.signedPsbtHex ?? '')
        || !signed.signedPsbtHex.startsWith('70736274ff')
        || !/^[0-9a-f]+$/.test(signed.txHex ?? '')
        || signed.chainId !== 'kat-testnet' || signed.testnetOnly !== true) {
        return { ok: false, error: 'SIGNER_BAD_OUTPUT' };
      }
      const txid = /^[0-9a-f]{64}$/.test(signed.txid ?? '') ? signed.txid : null;
      const intOrNull = (v) => Number.isSafeInteger(v) && v >= 0 ? v : null;
      // Inscribe results must carry the phase + wallet-derived commit
      // address matching prepare; reveal inscriptionId binds txid.
      if (pending.fields.forge.action === 'etch'
        || pending.fields.forge.action === 'mint') {
        if (signed.phase !== pending.fields.forge.phase
          || signed.runestoneScriptHex
            !== pending.forgePrepare?.runestoneScriptHex
          || !txid) {
          return { ok: false, error: 'SIGNER_BAD_OUTPUT' };
        }
      }
      if (pending.fields.forge.action === 'inscribe') {
        if (signed.phase !== pending.fields.forge.phase
          || signed.commitAddress !== pending.forgePrepare?.commitAddress
          || !txid
          || (signed.phase === 'commit'
            && (signed.commitTxid !== txid || intOrNull(signed.commitVout) === null))
          || (signed.phase === 'reveal'
            && signed.inscriptionId !== txid + 'i0')) {
          return { ok: false, error: 'SIGNER_BAD_OUTPUT' };
        }
      }
      return { ok: true, result: {
        signedPsbtHex: signed.signedPsbtHex,
        signedPsbtBase64: typeof signed.signedPsbtBase64 === 'string' ? signed.signedPsbtBase64 : null,
        txHex: signed.txHex, txid,
        chainId: 'kat-testnet', testnetOnly: true,
        sighashType: pending.fields.sighashType,
        phase: ['commit', 'reveal', 'etch', 'mint'].includes(signed.phase)
          ? signed.phase : null,
        action: ['etch', 'mint', 'inscribe'].includes(signed.action)
          ? signed.action : pending.fields.forge.action,
        name: typeof signed.name === 'string' && signed.name.length <= 55
          ? signed.name : null,
        runeId: /^[0-9]+:[0-9]+$/.test(signed.runeId ?? '') ? signed.runeId : null,
        runestoneScriptHex: /^[0-9a-f]+$/.test(signed.runestoneScriptHex ?? '')
          ? signed.runestoneScriptHex : null,
        pointer: intOrNull(signed.pointer),
        serviceFeeSat: intOrNull(signed.serviceFeeSat),
        serviceFeeRecipient: isTestnetTaprootAddress(signed.serviceFeeRecipient ?? '')
          ? signed.serviceFeeRecipient : null,
        vsize: intOrNull(signed.vsize),
        feeSat: intOrNull(signed.feeSat),
        commitAddress: isTestnetTaprootAddress(signed.commitAddress ?? '')
          ? signed.commitAddress : null,
        commitTxid: /^[0-9a-f]{64}$/.test(signed.commitTxid ?? '')
          ? signed.commitTxid : null,
        commitVout: intOrNull(signed.commitVout),
        commitAmountSat: intOrNull(signed.commitAmountSat),
        inscriptionId: txid && signed.inscriptionId === txid + 'i0'
          ? signed.inscriptionId : null,
        payloadBytes: intOrNull(signed.payloadBytes),
        postageSat: intOrNull(signed.postageSat),
        revealVsize: intOrNull(signed.revealVsize),
        revealFeeSat: intOrNull(signed.revealFeeSat),
        witnessBytes: intOrNull(signed.witnessBytes),
        destination: isTestnetTaprootAddress(signed.destination ?? '')
          ? signed.destination : null,
        canonical: pending.canonical } };
    }
    let signature;
    try { signature = await signer.sign(pending.canonical); }
    catch { return { ok: false, error: 'SIGNER_FAILED_FAIL_CLOSED' }; }
    // Lock (or signer swap) during async signing discards the signature.
    if (this.#locked || this.#signer !== signer) return { ok: false, error: 'VAULT_LOCKED_DURING_SIGN' };
    if (typeof signature !== 'string' || signature.length === 0) return { ok: false, error: 'SIGNER_BAD_OUTPUT' };
    return { ok: true, result: { signature, canonical: pending.canonical } };
  }
}
