import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';
import { VERSION } from '../src/version.js';

function manifest(file: string) {
  return JSON.parse(readFileSync(new URL('../' + file, import.meta.url), 'utf8'));
}

const pkg = manifest('package.json');

test('runtime advertises the npm release', () => {
  expect(VERSION).toBe(pkg.version);
});

test('lockfile identifies the same root release', () => {
  const lock = manifest('package-lock.json');
  const release = { name: pkg.name, version: pkg.version };
  expect(lock).toMatchObject({ ...release, packages: { '': release } });
});

test('MCP registry points to the advertised npm release', () => {
  expect(manifest('server.json')).toMatchObject({
    name: pkg.mcpName,
    version: pkg.version,
    packages: expect.arrayContaining([
      expect.objectContaining({ registryType: 'npm', identifier: pkg.name, version: pkg.version }),
    ]),
  });
});
