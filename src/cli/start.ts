/**
 * `holdfast start`: runs Holdfast from the folder `holdfast init` set up.
 *
 * Reads .env from the current folder, asks for any key password that is not set (without echoing
 * it), then starts the server.
 */
import { existsSync } from 'node:fs';
import { loadPolicyConfigFile } from '../engine/config.js';
import { askHidden } from './prompt.js';

/** Environment variables named by keystore signers that are not set. */
export function missingPasswordEnvs(policyPath: string, env: NodeJS.ProcessEnv = process.env): string[] {
  const missing = new Set<string>();
  for (const policy of loadPolicyConfigFile(policyPath).values()) {
    const signer = policy.signer;
    if (signer?.type === 'keystore' && !env[signer.passwordEnv]) missing.add(signer.passwordEnv);
  }
  return [...missing];
}

export async function main(args: string[]): Promise<void> {
  if (args.length > 0) {
    process.stderr.write('holdfast start takes no options: it reads .env in this folder.\n');
    process.exit(2);
  }
  if (!existsSync('.env') && !process.env.UPSTREAM_RPC_URL) {
    process.stderr.write('There is no Holdfast setup in this folder. Run `npx -y @holdfastdev/holdfast init` first,\nor run start from the folder where you did.\n');
    process.exit(1);
  }
  try {
    process.loadEnvFile();
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
  }
  const policyPath = process.env.POLICY_CONFIG_PATH?.trim() || 'config/policies.json';
  if (!existsSync(policyPath)) {
    process.stderr.write(`${policyPath} is missing. Run init again in an empty folder, or set POLICY_CONFIG_PATH.\n`);
    process.exit(1);
  }
  let missing: string[];
  try {
    missing = missingPasswordEnvs(policyPath);
  } catch (err) {
    process.stderr.write(`${policyPath}: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  }
  for (const name of missing) {
    if (!process.stdin.isTTY) {
      process.stderr.write(`Set ${name} to the key password (there is no terminal to ask on).\n`);
      process.exit(1);
    }
    process.env[name] = await askHidden(`Key password (${name}): `);
  }

  const host = process.env.HOST?.trim() || '127.0.0.1';
  const port = process.env.PORT?.trim() || '8787';
  const shown = host === '0.0.0.0' || host === '::' ? 'localhost' : host;
  process.stdout.write(`Starting Holdfast. Dashboard: http://${shown}:${port}/dashboard  (Ctrl+C to stop)\n`);
  await import('../index.js');
}
