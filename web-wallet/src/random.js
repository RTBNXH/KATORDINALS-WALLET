export function randomBytes(n) {
  if (!Number.isSafeInteger(n) || n < 1 || n > 65536) throw new Error('BAD_RANDOM_LENGTH');
  const buf = new Uint8Array(n);
  globalThis.crypto.getRandomValues(buf);
  return [...buf].map((b) => b.toString(16).padStart(2, '0')).join('');
}
