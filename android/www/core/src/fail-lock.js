// Fail-locked containment: any unverified signal, malformed frame, or signing
// redirection latches a wallet-wide halt. Recovery/normal traffic NEVER clears
// it; only an explicit authenticated operator reset does.
export class FailLock {
  #halted = false; #reason = null; #audit;
  constructor({ audit = null } = {}) { this.#audit = audit; }
  get halted() { return this.#halted; }
  get reason() { return this.#reason; }
  async trip(reason) {
    if (!this.#halted) {
      this.#halted = true;
      this.#reason = typeof reason === 'string' ? reason.slice(0, 80) : 'UNSPECIFIED';
      await this.#audit?.append({ type: 'FAIL_LOCK_TRIP', result: this.#reason });
    }
    return { ok: false, error: 'WALLET_HALTED_LATCHED', reason: this.#reason };
  }
  assertOpen() {
    return this.#halted
      ? { ok: false, error: 'WALLET_HALTED_LATCHED', reason: this.#reason }
      : { ok: true };
  }
  async operatorReset({ operatorAuthenticated } = {}) {
    if (operatorAuthenticated !== true) {
      await this.#audit?.append({ type: 'FAIL_LOCK_RESET_REJECTED', result: 'UNAUTHENTICATED' });
      return { ok: false, error: 'OPERATOR_AUTH_REQUIRED' };
    }
    this.#halted = false; this.#reason = null;
    await this.#audit?.append({ type: 'FAIL_LOCK_RESET', result: 'OPERATOR' });
    return { ok: true };
  }
}
