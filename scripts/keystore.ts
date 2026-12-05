/**
 * Key management for firewall-held agent keys (key isolation).
 *
 *   npm run keys:new -- keys/my-agent.json       create a fresh key; prints its address only
 *   npm run keys:import -- keys/my-agent.json    encrypt an existing key (IMPORT_PRIVATE_KEY env var or hidden prompt)
 *   npm run keys:address -- keys/my-agent.json   print the address of a keystore (no password needed)
 *
 * The password comes from KEYSTORE_PASSWORD, SIGNER_KEYSTORE_PASSWORD (.env) or a hidden prompt.
 * The private key is never printed.
 * Point the agent's policy at the file: "signer": { "type": "keystore", "path": "keys/my-agent.json" }
 * and start the firewall with SIGNER_KEYSTORE_PASSWORD set.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { createInterface } from 'node:readline';
import { getAddress, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { encryptKeystore, MIN_PASSWORD_LENGTH } from '../src/signer/keystore.js';

function hiddenPrompt(question: string): Promise<string> {
  return new Promise((resolve) => {
    const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    const muted = rl as unknown as { _writeToOutput: (s: string) => void };
    let asked = false;
    muted._writeToOutput = (s: string) => {
      if (!asked) {
        process.stdout.write(s);
        asked = true;
      }
    };
    rl.question(question, (answer) => {
      rl.close();
      process.stdout.write('\n');
      resolve(answer);
    });
  });
}

async function password(): Promise<string> {
  try {
    process.loadEnvFile();
  } catch {
    // no .env
  }
  // Same password the firewall will use to unlock it, if one is already configured.
  const fromEnv = process.env.KEYSTORE_PASSWORD ?? process.env.SIGNER_KEYSTORE_PASSWORD;
  if (fromEnv) return fromEnv;
  if (!process.stdin.isTTY) throw new Error('set KEYSTORE_PASSWORD (no terminal to prompt on)');
  const first = await hiddenPrompt(`Keystore password (min ${MIN_PASSWORD_LENGTH} characters): `);
  const second = await hiddenPrompt('Repeat password: ');
  if (first !== second) throw new Error('passwords do not match');
  return first;
}

function write(path: string, privateKey: Hex, pw: string): void {
  const account = privateKeyToAccount(privateKey);
  const keystore = encryptKeystore(privateKey, account.address, pw);
  mkdirSync(dirname(path), { recursive: true });
  // 'wx': never overwrite an existing key file.
  writeFileSync(path, `${JSON.stringify(keystore, null, 2)}\n`, { flag: 'wx', mode: 0o600 });
  console.log(`✓ Wrote ${path}`);
  console.log(`  address: ${account.address}`);
  console.log('  Put this address in the agent policy as "agentAddress", fund it, and back the file + password up separately.');
}

async function main(): Promise<void> {
  const [command, path] = process.argv.slice(2);
  if (!command || !path) throw new Error('usage: keystore.ts <new|import|address> <file.json>');

  if (command === 'address') {
    const doc = JSON.parse(readFileSync(path, 'utf8')) as { address?: string };
    console.log(getAddress(`0x${String(doc.address ?? '').replace(/^0x/, '')}`));
    return;
  }
  if (command === 'new') {
    write(path, generatePrivateKey(), await password());
    return;
  }
  if (command === 'import') {
    let key = process.env.IMPORT_PRIVATE_KEY?.trim();
    if (!key && process.stdin.isTTY) key = (await hiddenPrompt('Private key to import (0x…): ')).trim();
    if (!key || !/^0x[0-9a-fA-F]{64}$/.test(key)) throw new Error('IMPORT_PRIVATE_KEY must be 0x followed by 64 hex characters');
    write(path, key as Hex, await password());
    return;
  }
  throw new Error(`unknown command "${command}" (use new, import or address)`);
}

main().catch((err: unknown) => {
  console.error(`✗ ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
