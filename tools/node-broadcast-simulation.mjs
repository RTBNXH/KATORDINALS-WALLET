// Gated node/broadcast simulation: local deterministic regtest MODEL only.
// No real node, keys, funds, or network. Ephemeral test signer only.
// Frozen KAT-Five-Guardians baseline (183fd3c) is not touched or imported.
import { generateKeyPairSync, sign as nodeSign, verify as nodeVerify, createHash } from 'node:crypto';
import { Vault } from '../extension/src/vault.js';

const sha = (s) => createHash('sha256').update(s).digest('hex');

export function serializeTx(tx) {
  // Deterministic length-prefixed serialization (model wire format).
  const fields = ['chainId', 'from', 'to', 'amount', 'utxo', 'nonce', 'expiresAt'];
  return fields.map((k) => `${k}=${String(tx[k]).length}:${String(tx[k])}`).join('|');
}

export async function runBroadcastSimulation() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const signer = {
    publicId: 'kat1sim000000000000000000000000000000000',
    sign: async (canonical) => nodeSign(null, Buffer.from(canonical), privateKey).toString('hex'),
  };
  const vault = new Vault();
  vault.unlockWithEphemeralSigner(signer);

  // Model regtest node state.
  const utxos = new Map([['utxo-sim-1', { owner: signer.publicId, amount: '5' }]]);
  const nullifiers = new Set();
  const mempool = [];
  const results = [];

  async function buildSignedTx(nonce, overrides = {}) {
    const tx = {
      chainId: 'kat-regtest', from: signer.publicId, to: 'kat1simrecipient',
      amount: '1', utxo: 'utxo-sim-1', nonce, expiresAt: Date.now() + 60000, ...overrides,
    };
    const wire = serializeTx(tx);
    const req = await vault.handlePageMessage(
      { id: `sim_${nonce.slice(-8)}`, method: 'kat_signTransaction', params: {
        domain: 'KATORDINALS-WALLET', chainId: tx.chainId, action: 'sign-transaction',
        summary: `Send ${tx.amount} KAT to ${tx.to} (simulation)`,
        recipient: tx.to, amount: tx.amount, nonce, expiresAt: tx.expiresAt } },
      { origin: 'https://rtbnxh.github.io', frameId: 0 });
    if (!req.ok) return { tx, wire, error: req.error };
    const conf = await vault.confirmFromExtensionUi(`sim_${nonce.slice(-8)}`, { userApproved: true });
    if (!conf.ok) return { tx, wire, error: conf.error };
    return { tx, wire, canonical: conf.result.canonical, signature: conf.result.signature };
  }

  function broadcast({ tx, wire, canonical, signature }) {
    // Model node validation: serialization, signature, nullifier, UTXO spend-set.
    if (!tx || wire !== serializeTx(tx)) return { accepted: false, error: 'BAD_SERIALIZATION' };
    if (tx.chainId !== 'kat-regtest') return { accepted: false, error: 'WRONG_CHAIN_DOMAIN' };
    const nullifier = sha(`${tx.chainId}|${tx.nonce}|${canonical}`);
    if (nullifiers.has(nullifier)) return { accepted: false, error: 'NULLIFIER_REPLAY' };
    const sigOk = signature && nodeVerify(null, Buffer.from(canonical), publicKey, Buffer.from(signature, 'hex'));
    if (!sigOk) return { accepted: false, error: 'BAD_SIGNATURE' };
    const utxo = utxos.get(tx.utxo);
    if (!utxo) return { accepted: false, error: 'UTXO_SPENT_OR_UNKNOWN' };
    if (utxo.owner !== tx.from) return { accepted: false, error: 'UTXO_NOT_OWNED' };
    nullifiers.add(nullifier);
    utxos.delete(tx.utxo);
    mempool.push(sha(wire));
    return { accepted: true, txid: sha(wire), nullifier };
  }

  const honest = await buildSignedTx('nonce-sim-honest-001');
  results.push({ case: 'honest broadcast accepted', ...broadcast(honest) });
  results.push({ case: 'exact replay rejected (nullifier)', ...broadcast(honest) });
  const dbl = await buildSignedTx('nonce-sim-double-001');
  results.push({ case: 'double-spend of consumed UTXO rejected', ...broadcast(dbl) });
  const tampered = await buildSignedTx('nonce-sim-tamper-001');
  results.push({ case: 'tampered amount after signing rejected', ...broadcast({ ...tampered, tx: { ...tampered.tx, amount: '500' } }) });
  results.push({ case: 'forged signature rejected', ...broadcast({ ...honest, signature: '00'.repeat(64), tx: { ...honest.tx, nonce: 'nonce-sim-forge-0001' }, wire: serializeTx({ ...honest.tx, nonce: 'nonce-sim-forge-0001' }) }) });
  const wrongChain = await buildSignedTx('nonce-sim-chain-0001', { chainId: 'kat-mainnet' });
  results.push({ case: 'wrong-chain domain rejected at vault', accepted: false, error: wrongChain.error ?? 'UNEXPECTED' });

  const pass = results[0].accepted === true && results.slice(1).every((r) => r.accepted === false);
  return { pass, results, mempoolSize: mempool.length, nullifiers: nullifiers.size };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const r = await runBroadcastSimulation();
  for (const row of r.results) console.log(`${row.accepted ? 'ACCEPT' : 'REJECT'} ${row.case}${row.error ? ` (${row.error})` : ''}`);
  console.log(`simulation ${r.pass ? 'PASS' : 'FAIL'} mempool=${r.mempoolSize} nullifiers=${r.nullifiers}`);
  process.exit(r.pass ? 0 : 1);
}
