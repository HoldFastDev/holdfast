import { writeFileSync } from 'node:fs';
import { loadPolicyConfigFile } from '../engine/config.js';
import { formatUnits, parseCap, planVault, transactionBuilderJson } from '../vault/plan.js';

const USAGE = 'Usage: holdfast vault plan --safe <address> --agent <id> --cap <TOKEN=amount> [--cap ...] [--policy <file>] [--out <file>]';

const usd = (micro: bigint) => '$' + (micro / 1_000_000n).toLocaleString('en-US') + '.' + (micro % 1_000_000n).toString().padStart(6, '0').slice(0, 2);

export async function main(args: string[]): Promise<void> {
  if (args[0] !== 'plan') throw new Error(USAGE);
  const caps: string[] = [];
  const options = new Map<string, string>();
  for (let i = 1; i < args.length; i += 2) {
    const key = args[i]!;
    const value = args[i + 1];
    if (!value || value.startsWith('--') || !['--safe', '--agent', '--cap', '--policy', '--out'].includes(key)) throw new Error(USAGE);
    if (key === '--cap') caps.push(value);
    else if (options.has(key)) throw new Error(USAGE);
    else options.set(key, value);
  }
  const safe = options.get('--safe');
  const agentId = options.get('--agent');
  if (!safe || !agentId) throw new Error(USAGE);
  const policies = loadPolicyConfigFile(options.get('--policy') ?? process.env.POLICY_CONFIG_PATH?.trim() ?? 'config/policies.json');
  const policy = policies.get(agentId);
  if (!policy) throw new Error(`No agent "${agentId}" in the policy file`);
  const plan = planVault(policy, safe, caps.map(c => parseCap(c, policy)));
  const out = options.get('--out') ?? `holdfast-vault-${plan.chainId}.json`;
  writeFileSync(out, transactionBuilderJson(plan, Date.now()) + '\n', { flag: 'wx' });

  console.log(`Safe ${plan.safe} on chain ${plan.chainId}`);
  console.log(`Agent key ${plan.delegate} may move at most, per 24-hour window:`);
  for (const c of plan.caps) console.log(`  ${formatUnits(c.amount, c.decimals).padStart(14)} ${c.symbol.padEnd(6)} (${usd(c.usd)} at your configured price)`);
  console.log(`Total ${usd(plan.dailyUsd)} per window. Windows reset at fixed times, so up to twice that can move in the hours around a reset.`);
  console.log(`\nWrote ${out}. Open your Safe, go to Apps > Transaction Builder, drag the file in, check each call and sign.`);
  console.log('Then keep funds in the Safe, not in the agent key. The cap holds even if the Holdfast host is compromised.');
}
