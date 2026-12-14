// Sideload package + injection + blind-sign/Buffer regression gate.
import assert from 'node:assert';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Vault } from '../extension/src/vault.js';
import { METHODS } from '../extension/src/ipc.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
execFileSync(process.execPath, [join(root, 'tools/package-extension.mjs')], { stdio: 'pipe' });
const pkg = join(root, 'dist', 'katordinals-wallet-extension');
assert.ok(existsSync(join(root, 'dist', 'katordinals-wallet-extension.zip')), 'zip exists');
const manifest = JSON.parse(readFileSync(join(pkg, 'manifest.json'), 'utf8'));
assert.equal(manifest.manifest_version, 3);
assert.deepEqual(manifest.content_scripts[0].matches,
  ['https://rtbnxh.github.io/*', 'https://8ie8ieengine.xyz/*']);
assert.deepEqual(manifest.web_accessible_resources[0].resources, ['inpage.js']);
for (const f of ['background.js', 'content-bridge.js', 'inpage.js', 'popup.html',
  'popup.js', 'src/vault.js', 'src/psbt-packet.js', 'core/src/keystore-unlock.js',
  'core/src/vault-storage.js', 'core/src/bytes.js', 'README-SIDELOAD.txt']) {
  assert.ok(existsSync(join(pkg, f)), `packaged ${f}`);
}
// Every relative import in packaged JS resolves inside the package.
const walk = (d) => readdirSync(d).flatMap((e) => {
  const p = join(d, e); return statSync(p).isDirectory() ? walk(p) : [p];
});
for (const file of walk(pkg).filter((f) => f.endsWith('.js'))) {
  const src = readFileSync(file, 'utf8');
  assert.ok(!/\bBuffer\b/.test(src.replace(/\/\/.*$/gm, '')), `no Buffer in ${file}`);
  assert.ok(!/kat_signMessage|kat_signTransaction/.test(src), `no blind-sign in ${file}`);
  for (const m of src.matchAll(/from '(\.[^']+)'/g)) {
    assert.ok(existsSync(join(dirname(file), m[1])), `${file} import ${m[1]} resolves`);
  }
}
// inpage identical to provider source (modulo header comment).
const inpage = readFileSync(join(root, 'extension/inpage.js'), 'utf8');
const provider = readFileSync(join(root, 'provider/katordinals-provider.js'), 'utf8');
assert.ok(inpage.endsWith(provider), 'inpage == provider');
assert.ok(provider.includes("'cat'") && provider.includes('signPsbt'), 'window.cat + signPsbt');
// Blind-sign methods rejected at vault boundary; kat_signPsbt only.
assert.deepEqual([...METHODS], ['kat_getAccounts', 'kat_signPsbt', 'kat_lockStatus']);
const vault = new Vault();
vault.unlockWithEphemeralSigner({ publicId: 'kat1testx', sign: async () => 'sig' });
for (const method of ['kat_signMessage', 'kat_signTransaction', 'personal_sign']) {
  const r = await vault.handlePageMessage(
    { id: 'req_blind_001', method, params: {} },
    { origin: 'https://8ie8ieengine.xyz', frameId: 0 });
  assert.equal(r.ok, false, `${method} rejected`);
}
// Onboarding surface present, honest labels.
const popup = readFileSync(join(pkg, 'popup.html'), 'utf8');
for (const s of ['Create new test wallet', 'Restore from recovery code', 'NO REAL FUNDS']) {
  assert.ok(popup.includes(s), `popup: ${s}`);
}
// Release manifest: version/commits pinned, every file hash verifies,
// zip hash in dist/release-manifest.json matches the actual asset.
const rel=JSON.parse(readFileSync(join(pkg,'RELEASE-MANIFEST.json'),'utf8'));
const distRel=JSON.parse(readFileSync(join(root,'dist','release-manifest.json'),'utf8'));
assert.equal(rel.version,manifest.version,'release version == manifest version');
assert.deepEqual(rel.sourceCommits,{wallet:'5e94b91',guardians:'5f0410a'});
assert.equal(rel.realFunds,false);
const sha=(b)=>createHash('sha256').update(b).digest('hex');
for(const f of rel.files){const data=readFileSync(join(pkg,f.path));
  assert.equal(data.length,f.bytes,f.path+' bytes');
  assert.equal(sha(data),f.sha256,f.path+' sha256');}
assert.ok(rel.files.length>=16,'manifest covers packaged files');
const zipData=readFileSync(join(root,'dist','katordinals-wallet-extension.zip'));
assert.equal(distRel.zip.sha256,sha(zipData),'zip sha256 verifies');
assert.equal(distRel.zip.bytes,zipData.length,'zip bytes verify');
console.log('extension-package: sideload zip/folder, injection, PSBT-only, no-Buffer OK');
