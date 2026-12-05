/**
 * Starts a local Anvil fork of Ethereum mainnet for the demo. Works on Windows, macOS and Linux.
 *
 * Uses MAINNET_RPC_URL if set (in the environment or .env), otherwise a free public endpoint.
 * Requires Foundry's `anvil` on PATH: https://getfoundry.sh
 */
import { spawn } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';

const PUBLIC_RPC = 'https://ethereum-rpc.publicnode.com';

function fromDotEnv(name: string): string | undefined {
  if (!existsSync('.env')) return undefined;
  for (const line of readFileSync('.env', 'utf8').split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
    if (m?.[1] === name && m[2] !== undefined) return m[2].replace(/^(['"])(.*)\1$/, '$2') || undefined;
  }
  return undefined;
}

const forkUrl = process.env.MAINNET_RPC_URL || fromDotEnv('MAINNET_RPC_URL') || PUBLIC_RPC;
const source = forkUrl === PUBLIC_RPC ? `${PUBLIC_RPC} (public; set MAINNET_RPC_URL for your own)` : 'MAINNET_RPC_URL';
console.log(`Forking Ethereum mainnet from ${source}`);

const anvil = spawn('anvil', ['--fork-url', forkUrl, '--chain-id', '1'], { stdio: 'inherit', shell: false });
anvil.on('error', (err: NodeJS.ErrnoException) => {
  if (err.code === 'ENOENT') console.error('✗ anvil not found. Install Foundry: https://getfoundry.sh');
  else console.error(`✗ could not start anvil: ${err.message}`);
  process.exit(1);
});
anvil.on('exit', (code) => process.exit(code ?? 0));
for (const sig of ['SIGINT', 'SIGTERM'] as const) process.on(sig, () => anvil.kill(sig));
