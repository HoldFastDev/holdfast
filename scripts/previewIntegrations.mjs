// Validate adapters against the exact installed candidate, preserving their pinned dependencies.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import assert from 'node:assert/strict';
const target = resolve(process.argv[2] ?? '.', 'node_modules/@holdfastdev/holdfast');
const manifest = JSON.parse(readFileSync(join(target,'package.json')));
assert.equal(manifest.version, JSON.parse(readFileSync('package.json')).version);
const dir = mkdtempSync(join(tmpdir(), 'hf-adapters-'));
const alias = Object.fromEntries(['sdk','mcp'].map(k =>
  [manifest.name+'/'+k, join(target, manifest.exports['./'+k]).replaceAll('\\','/')]));
const config = join(dir, 'preview.mjs');
writeFileSync(config, 'export default '+JSON.stringify({ resolve: { alias } }));
for (const name of ['agentkit','elizaos','goat']) {
  const cwd = resolve('integrations', name);
  const ts = join(dir, name+'.json');
  writeFileSync(ts, JSON.stringify({ extends: join(cwd,'tsconfig.json'), compilerOptions: {
    noEmit: true, typeRoots: [join(cwd,'node_modules/@types')],
    paths: Object.fromEntries(Object.entries(alias).map(([key,file])=>[key,[file.replace(/\.js$/,'.d.ts')]])),
  } }));
  console.log(name, manifest.version);
  for (const args of [['node_modules/typescript/bin/tsc','-p',ts],
    ['node_modules/vitest/vitest.mjs','run','--config',config]]) {
    execFileSync(process.execPath, args, { cwd, stdio: 'inherit', timeout: 150000 });
  }
}
