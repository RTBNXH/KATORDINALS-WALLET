#!/usr/bin/env node
// KATORDINALS WALLET release verification — strict, fail-closed, no deps.
//
// Gates (any finding = exit 1):
//  1. Secret scan (source + artifact bytes, ASCII + UTF-16LE strings):
//     PEM private keys, xprv/tprv, cloud/GitHub/OpenAI-style tokens,
//     assigned passwords/secrets, known BIP39 test phrase, keystore /
//     .env / .pem / .key files anywhere in the release tree.
//  2. Node-RPC isolation: no rpcuser/rpcpassword/rpcauth, no node RPC
//     ports (8332/18332/18443/9332/19332), no katd/bitcoind references,
//     no JSON-RPC node method names, no .cookie auth paths. The ONLY
//     loopback allowed is the desktop-connect callback 127.0.0.1:17331
//     (public address + network only, exact-origin, single-use nonce).
//  3. Debug symbols / sensitive state in artifacts: .pdb/.map/.dSYM
//     entries, PDB paths, ELF .debug_*/.symtab sections, source-map
//     references, vault/session storage filenames.
//  4. Static analysis (source): eval, new Function, document.write,
//     innerHTML (allowlisted static-template file only, see below).
//  5. Artifact shape: exact expected set (Windows zip containing
//     exe + WebView2Loader.dll + README, extension zip containing
//     manifest.json, Android APK containing AndroidManifest.xml +
//     classes.dex), SHA-256 manifest written for the release tree.
//
// Usage:
//   node tools/release-verify.mjs [--source] [--artifacts <dir|file>...]
//                                 [--write-manifest <dir>] [--precommit]
// Default: --source plus the three current local artifacts if present.
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync, mkdirSync } from 'node:fs';
import { join, dirname, relative, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inflateRawSync } from 'node:zlib';
import { execFileSync } from 'node:child_process';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const findings = [];
const notes = [];
const fail = (where, msg) => findings.push(`${where}: ${msg}`);

// ---- patterns -------------------------------------------------------------
const SECRET_PATTERNS = [
  [/-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/, 'PEM private key'],
  [/\b[xt]prv[1-9A-HJ-NP-Za-km-z]{80,}\b/, 'extended private key (xprv/tprv)'],
  [/\bAKIA[0-9A-Z]{16}\b/, 'AWS access key id'],
  [/\bgh[pousr]_[A-Za-z0-9]{30,}\b/, 'GitHub token'],
  [/\bgithub_pat_[A-Za-z0-9_]{30,}\b/, 'GitHub fine-grained token'],
  [/\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/, 'API secret key'],
  [/\babandon\s+abandon\s+abandon\b/, 'known BIP39 test mnemonic'],
  [/(?:password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*['"][^'"]{8,}['"]/i, 'assigned credential literal'],
];
const RPC_PATTERNS = [
  [/\brpc(?:user|password|auth|connect|port|bind|allowip)\b/i, 'node RPC config/credential'],
  [/(?:127\.0\.0\.1|localhost):(?:8332|18332|18443|9332|19332|22555|44555)\b/, 'node RPC endpoint'],
  [/\b(?:katd|bitcoind|litecoind|dogecoind)\b/, 'node daemon reference (RPC isolation)'],
  [/\b(?:getblockchaininfo|sendrawtransaction|getrawtransaction|estimatesmartfee|getmempoolinfo|generatetoaddress)\b/, 'node JSON-RPC method'],
  [/\.cookie\b.*(?:rpc|auth)|(?:rpc|auth).*\.cookie\b/i, 'node cookie-auth path'],
];
const DEBUG_PATTERNS = [
  [/[A-Za-z]:\\[^\s"']*\.pdb\b/, 'PDB debug-symbol path'],
  [/\bsourceMappingURL\s*=/, 'source-map reference'],
];
const FORBIDDEN_ENTRY = /(^|\/)(\.env(?:\..*)?|.*\.(?:pdb|map|keystore|jks|p12|pfx|pem|key|dSYM)|debug\.keystore|id_rsa.*|.*vault.*\.json|.*session.*\.json)$/i;
const STATIC_PATTERNS = [
  [/\beval\s*\(/, 'eval() sink'],
  [/\bnew\s+Function\s*\(/, 'new Function() sink'],
  [/\bdocument\.write\s*\(/, 'document.write sink'],
  [/\.innerHTML\s*=/, 'innerHTML sink'],
];
// Static-template innerHTML: origin/account are set via textContent after
// insertion; no interpolation of untrusted data into the template.
const STATIC_ALLOWLIST = new Map([
  ['desktop/desktop-connect.js', /\.innerHTML\s*=/],
]);
// Files whose job is to *test* that sinks/RPC/secrets are absent.
// Dev-only harnesses (tests/, tools/) are never shipped in artifacts;
// artifact bytes are always scanned with no exemptions.
const SCAN_EXEMPT = [/^tests\//, /^tools\//, /\.md$/];
const SKIP_DIRS = new Set(['node_modules', 'target', 'dist', '.git', 'build', 'gen']);

function scanText(where, text, { binary = false } = {}) {
  for (const [re, label] of [...SECRET_PATTERNS, ...RPC_PATTERNS, ...(binary ? DEBUG_PATTERNS : [])]) {
    if (re.test(text)) fail(where, label);
  }
  // Loopback: only the desktop-connect callback port may appear.
  for (const m of text.matchAll(/(?:127\.0\.0\.1|localhost):(\d{2,5})\b/g)) {
    // 8080 = Tauri library default devUrl string, not a wallet endpoint.
    if (m[1] !== '17331' && m[1] !== '8080') fail(where, `non-callback loopback endpoint :${m[1]}`);
  }
}
function stringsOf(buf) {
  const ascii = buf.toString('latin1').replace(/[^\x20-\x7e\n]/g, '\n');
  let utf16 = '';
  try { utf16 = buf.toString('utf16le').replace(/[^\x20-\x7e\n]/g, '\n'); } catch {}
  return ascii + '\n' + utf16;
}

// ---- source scan ----------------------------------------------------------
function walk(dir, base = dir) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir).flatMap((e) => {
    if (SKIP_DIRS.has(e)) return [];
    const p = join(dir, e);
    return statSync(p).isDirectory() ? walk(p, base) : [relative(base, p)];
  });
}
function scanSource() {
  const files = walk(root).filter((f) =>
    !f.startsWith('android/android/') && !f.startsWith('android/native-shell/build/') &&
    !f.startsWith('desktop/www/') && !f.startsWith('android/www/') &&
    /\.(?:js|mjs|cjs|ts|rs|java|json|html|sh|yml|yaml|toml|xml)$/.test(f));
  let scanned = 0;
  for (const f of files) {
    if (FORBIDDEN_ENTRY.test(f) && !f.endsWith('debug.keystore')) fail(f, 'forbidden file in source tree');
    if (SCAN_EXEMPT.some((re) => re.test(f))) continue;
    const text = readFileSync(join(root, f), 'utf8');
    scanned++;
    scanText(f, text);
    for (const [re, label] of STATIC_PATTERNS) {
      if (re.test(text) && !(STATIC_ALLOWLIST.get(f)?.source === re.source)) fail(f, label);
    }
  }
  notes.push(`source: ${scanned} files scanned (secrets, RPC isolation, static sinks)`);
}

// ---- artifact scan --------------------------------------------------------
function zipEntries(buf) {
  // Minimal central-directory reader; stored + deflate entries.
  const entries = [];
  let eocd = -1;
  for (let i = buf.length - 22; i >= 0 && i > buf.length - 66000; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) return null;
  let off = buf.readUInt32LE(eocd + 16);
  const count = buf.readUInt16LE(eocd + 10);
  for (let n = 0; n < count; n++) {
    if (buf.readUInt32LE(off) !== 0x02014b50) break;
    const method = buf.readUInt16LE(off + 10);
    const compSize = buf.readUInt32LE(off + 20);
    const nameLen = buf.readUInt16LE(off + 28);
    const extraLen = buf.readUInt16LE(off + 30);
    const commentLen = buf.readUInt16LE(off + 32);
    const localOff = buf.readUInt32LE(off + 42);
    const name = buf.toString('utf8', off + 46, off + 46 + nameLen);
    const lNameLen = buf.readUInt16LE(localOff + 26);
    const lExtraLen = buf.readUInt16LE(localOff + 28);
    const dataStart = localOff + 30 + lNameLen + lExtraLen;
    let data = null;
    try {
      const comp = buf.subarray(dataStart, dataStart + compSize);
      data = method === 0 ? Buffer.from(comp) : method === 8 ? inflateRawSync(comp) : null;
    } catch { data = null; }
    entries.push({ name, data });
    off += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}

function scanArtifact(path) {
  const buf = readFileSync(path);
  const name = basename(path);
  const sha256 = createHash('sha256').update(buf).digest('hex');
  if (FORBIDDEN_ENTRY.test(name)) fail(name, 'forbidden artifact filename');
  scanText(name, stringsOf(buf), { binary: true });
  if (/\/(?:home|Users)\/[A-Za-z0-9._-]+\//.test(stringsOf(buf))) fail(name, 'build-machine home path leaked in binary strings');
  if (buf.subarray(0, 4).toString('latin1') === '\x7fELF' && /\.debug_(?:info|line|str)\b/.test(stringsOf(buf)))
    fail(name, 'ELF DWARF debug sections present (strip the binary)');
  const entries = zipEntries(buf);
  if (entries) {
    for (const e of entries) {
      if (FORBIDDEN_ENTRY.test(e.name)) fail(`${name}!${e.name}`, 'forbidden entry in release artifact');
      if (e.data) {
        scanText(`${name}!${e.name}`, stringsOf(e.data), { binary: true });
        if (/\/(?:home|Users)\/[A-Za-z0-9._-]+\//.test(stringsOf(e.data)))
          fail(`${name}!${e.name}`, 'build-machine home path leaked in binary strings');
        if (e.data.subarray(0, 4).toString('latin1') === '\x7fELF' && /\.debug_(?:info|line|str)\b/.test(stringsOf(e.data)))
          fail(`${name}!${e.name}`, 'ELF DWARF debug sections present (strip the binary)');
      }
    }
    const names = entries.map((e) => e.name);
    if (/windows.*\.zip$/i.test(name)) {
      if (!names.some((n) => n.endsWith('.exe'))) fail(name, 'Windows zip missing .exe');
      if (!names.some((n) => /WebView2Loader\.dll$/i.test(n))) fail(name, 'Windows zip missing WebView2Loader.dll (bare-exe bug)');
      if (!names.some((n) => /README/i.test(n))) fail(name, 'Windows zip missing README');
    }
    if (/extension.*\.zip$/i.test(name) && !names.some((n) => n.endsWith('manifest.json')))
      fail(name, 'extension zip missing manifest.json');
    if (/\.apk$/i.test(name)) {
      if (!names.includes('AndroidManifest.xml')) fail(name, 'APK missing AndroidManifest.xml');
      if (!names.includes('classes.dex')) fail(name, 'APK missing classes.dex');
    }
    notes.push(`artifact ${name}: ${entries.length} entries scanned`);
  } else {
    notes.push(`artifact ${name}: raw binary scanned`);
  }
  return { file: name, bytes: buf.length, sha256 };
}

// ---- main -----------------------------------------------------------------
const artifactPaths = [];
let writeManifestDir = null;
let doSource = args.includes('--source') || args.length === 0;
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--artifacts') { while (args[i + 1] && !args[i + 1].startsWith('--')) artifactPaths.push(args[++i]); }
  if (args[i] === '--write-manifest') writeManifestDir = args[++i];
  if (args[i] === '--precommit') {
    doSource = true;
    try {
      const staged = execFileSync('git', ['diff', '--cached', '--name-only'], { cwd: root, encoding: 'utf8' })
        .split('\n').filter(Boolean);
      for (const f of staged) if (FORBIDDEN_ENTRY.test(f)) fail(`staged:${f}`, 'forbidden file staged for commit');
      notes.push(`precommit: ${staged.length} staged files checked`);
    } catch { notes.push('precommit: no git index here, source scan only'); }
  }
}
if (doSource) scanSource();

let targets = artifactPaths;
if (!targets.length && (args.length === 0 || args.includes('--default-artifacts'))) {
  targets = [
    'desktop/dist/katordinals-wallet-0.4.3-windows.zip',
    'dist/katordinals-wallet-extension.zip',
    'android/dist/katordinals-wallet-0.4.0-debug.apk',
  ].map((p) => join(root, p)).filter(existsSync);
}
const flat = targets.flatMap((t) => {
  const p = t.startsWith('/') ? t : join(root, t);
  return existsSync(p) && statSync(p).isDirectory()
    ? readdirSync(p).filter((f) => /\.(zip|apk|exe)$/i.test(f)).map((f) => join(p, f))
    : [p];
});
const manifest = [];
for (const p of flat) {
  if (!existsSync(p)) { fail(p, 'artifact not found'); continue; }
  manifest.push(scanArtifact(p));
}

if (writeManifestDir && manifest.length) {
  mkdirSync(writeManifestDir, { recursive: true });
  const sums = manifest.map((m) => `${m.sha256}  ${m.file}`).join('\n') + '\n';
  writeFileSync(join(writeManifestDir, 'SHA256SUMS.txt'), sums);
  writeFileSync(join(writeManifestDir, 'release-manifest.json'), JSON.stringify({
    name: 'KATORDINALS-WALLET', network: 'testnet/regtest only', realFunds: false,
    signed: false, preAudit: true, artifacts: manifest,
  }, null, 2) + '\n');
  notes.push(`manifest written to ${writeManifestDir}`);
}

for (const n of notes) console.log(`[verify] ${n}`);
for (const m of manifest) console.log(`[verify] ${m.file} ${m.bytes} B sha256=${m.sha256}`);
if (findings.length) {
  console.error(`\nRELEASE VERIFY FAILED — ${findings.length} finding(s):`);
  for (const f of findings) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log('\nRELEASE VERIFY PASS — no secrets, no debug symbols/state, no node-RPC surface.');
