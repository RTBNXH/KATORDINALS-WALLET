// Zero-build sideload packaging: copies extension/ + the core modules it
// imports into dist/katordinals-wallet-extension/ (load-unpacked ready)
// and a .zip of the same folder. No build step for the user: unzip,
// chrome://extensions -> Developer mode -> Load unpacked -> pick folder.
import { cpSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join, dirname, relative } from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const outDir = join(root, 'dist', 'katordinals-wallet-extension');
rmSync(join(root, 'dist'), { recursive: true, force: true });
mkdirSync(outDir, { recursive: true });
cpSync(join(root, 'extension'), outDir, { recursive: true });
// background.js imports ../core/src/* — preserve that relative layout.
mkdirSync(join(outDir, 'core', 'src'), { recursive: true });
for (const f of ['bytes.js', 'vault-storage.js', 'keystore-unlock.js', 'kat-utxo-swaps.js']) {
  cpSync(join(root, 'core', 'src', f), join(outDir, 'core', 'src', f));
}
// background imports core as ../core from extension root; in the package
// the manifest root IS the extension root, so rewrite to ./core.
const bg = join(outDir, 'background.js');
writeFileSync(bg, readFileSync(bg, 'utf8').replaceAll("'../core/src/", "'./core/src/"));
// extension/src/*.js import ../../core/src/* (repo layout); in the
// package src/ sits beside core/, so rewrite to ../core/src/.
for (const f of readdirSync(join(outDir, 'src'))) {
  if (!f.endsWith('.js')) continue;
  const fp = join(outDir, 'src', f);
  writeFileSync(fp, readFileSync(fp, 'utf8')
    .replaceAll("'../../core/src/", "'../core/src/"));
}
writeFileSync(join(outDir, 'README-SIDELOAD.txt'),
`KATORDINALS WALLET — pre-audit test extension
TESTNET/REGTEST ONLY. NO REAL FUNDS. Never fund it.

Install (Chrome/Edge/Brave):
1. Unzip (if you got the .zip).
2. Open chrome://extensions, turn on Developer mode.
3. Click "Load unpacked" and select this folder.
4. Click the KATORDINALS WALLET icon. New users: Create New Wallet,
   set a local password, save and verify the 12-word phrase, choose
   testnet/regtest, and finish the safety checklist. Returning users:
   unlock, or import a 12/24-word phrase. Old 64-hex recovery codes
   remain supported under Import > Legacy code.
5. Visit https://8ie8ieengine.xyz or https://rtbnxh.github.io/KAT-Five-Guardians/
   and click Connect Wallet, then approve in the extension popup.
`);

// Release manifest: version + source commits + per-file SHA-256, so a
// downloaded asset is verifiable against Wallet 5e94b91 / Guardians
// 5f0410a (override via env on later releases). Deterministic: no
// timestamps. The manifest cannot hash itself; dist/release-manifest.json
// (written after zipping) adds the zip hash.
const sha256=(buf)=>createHash('sha256').update(buf).digest('hex');
const extManifest=JSON.parse(readFileSync(join(outDir,'manifest.json'),'utf8'));
const pkgJson=JSON.parse(readFileSync(join(root,'package.json'),'utf8'));
if(extManifest.version!==pkgJson.version)
  throw new Error(`version mismatch manifest ${extManifest.version} != package ${pkgJson.version}`);
function walkFiles(dir){return readdirSync(dir).flatMap((e)=>{const p=join(dir,e);
  return statSync(p).isDirectory()?walkFiles(p):[p];}).sort();}
const releaseManifest={
  name:'katordinals-wallet-extension',version:extManifest.version,
  manifestVersion:extManifest.manifest_version,
  network:'testnet/regtest only',realFunds:false,
  sourceCommits:{wallet:process.env.KAT_WALLET_COMMIT||'5e94b91',
    guardians:process.env.KAT_GUARDIANS_COMMIT||'5f0410a'},
  files:walkFiles(outDir).map((f)=>{const data=readFileSync(f);return{
    path:relative(outDir,f).split('\\').join('/'),bytes:data.length,sha256:sha256(data)};}),
};
writeFileSync(join(outDir,'RELEASE-MANIFEST.json'),
  JSON.stringify(releaseManifest,null,2)+'\n');

// Minimal stored (no-compression) ZIP writer — deterministic, no deps.
const crcTable = Array.from({ length: 256 }, (_, n) => {
  let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0;
});
const crc32 = (buf) => { let c = 0xffffffff; for (const b of buf) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
function walk(dir) {
  return readdirSync(dir).flatMap((e) => {
    const p = join(dir, e);
    return statSync(p).isDirectory() ? walk(p) : [p];
  }).sort();
}
const files = walk(outDir);
const chunks = []; const central = []; let offset = 0;
for (const file of files) {
  const name = 'katordinals-wallet-extension/' + relative(outDir, file).split('\\').join('/');
  const data = readFileSync(file); const crc = crc32(data); const nameBuf = Buffer.from(name);
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4);
  local.writeUInt32LE(crc, 14); local.writeUInt32LE(data.length, 18);
  local.writeUInt32LE(data.length, 22); local.writeUInt16LE(nameBuf.length, 26);
  chunks.push(local, nameBuf, data);
  const cen = Buffer.alloc(46);
  cen.writeUInt32LE(0x02014b50, 0); cen.writeUInt16LE(20, 4); cen.writeUInt16LE(20, 6);
  cen.writeUInt32LE(crc, 16); cen.writeUInt32LE(data.length, 20);
  cen.writeUInt32LE(data.length, 24); cen.writeUInt16LE(nameBuf.length, 28);
  cen.writeUInt32LE(offset, 42);
  central.push(cen, nameBuf);
  offset += 30 + nameBuf.length + data.length;
}
const centralBuf = Buffer.concat(central);
const end = Buffer.alloc(22);
end.writeUInt32LE(0x06054b50, 0);
end.writeUInt16LE(files.length, 8); end.writeUInt16LE(files.length, 10);
end.writeUInt32LE(centralBuf.length, 12); end.writeUInt32LE(offset, 16);
const zipPath = join(root, 'dist', 'katordinals-wallet-extension.zip');
writeFileSync(zipPath, Buffer.concat([...chunks, centralBuf, end]));
const zipData=readFileSync(zipPath);
writeFileSync(join(root,'dist','release-manifest.json'),JSON.stringify({
  ...releaseManifest,
  zip:{file:'katordinals-wallet-extension.zip',bytes:zipData.length,sha256:sha256(zipData)},
},null,2)+'\n');
console.log(`packaged ${files.length} files -> ${outDir}`);
console.log(`zip -> ${zipPath} sha256=${sha256(zipData)}`);
console.log(`release manifest -> dist/release-manifest.json (v${extManifest.version}, wallet ${releaseManifest.sourceCommits.wallet}, guardians ${releaseManifest.sourceCommits.guardians})`);
