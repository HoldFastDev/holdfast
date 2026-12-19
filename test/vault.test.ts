import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decodeFunctionData, getAddress, parseAbi } from 'viem';
import { expect, it } from 'vitest';
import { parsePolicyConfig } from '../src/engine/config.js';
import { ALLOWANCE_ABI, ALLOWANCE_MODULE, parseCap, planVault, transactionBuilderJson } from '../src/vault/plan.js';
import { main } from '../src/cli/vault.js';
import { AGENT, USDC, policy as basePolicy } from './helpers/stack.js';

const SAFE = '0x1111111111111111111111111111111111111111';
const agent = (extra: Record<string, unknown> = {}) => parsePolicyConfig({ agents: { a: basePolicy({ chainId: 8453, ...extra }) } }).get('a')!;

it('plans an on-chain daily cap the Safe owners sign', () => {
  const p = agent();
  const plan = planVault(p, SAFE, [parseCap('USDC=500', p), parseCap('ETH=0.1', p)]);
  expect(plan.module).toBe(ALLOWANCE_MODULE[8453]);
  expect(plan.dailyUsd).toBe(800_000_000n);
  const [enable, delegate, usdc, eth] = plan.transactions;
  expect(enable!.to).toBe(SAFE);
  expect(decodeFunctionData({ abi: parseAbi(['function enableModule(address)']), data: enable!.data }).args).toEqual([plan.module]);
  expect(decodeFunctionData({ abi: ALLOWANCE_ABI, data: delegate!.data }).args).toEqual([AGENT]);
  expect(decodeFunctionData({ abi: ALLOWANCE_ABI, data: usdc!.data }).args).toEqual([AGENT, getAddress(USDC), 500_000_000n, 1440, 0]);
  expect(decodeFunctionData({ abi: ALLOWANCE_ABI, data: eth!.data }).args)
    .toEqual([AGENT, '0x0000000000000000000000000000000000000000', 10n ** 17n, 1440, 0]);
  const file = JSON.parse(transactionBuilderJson(plan, 1));
  expect(file).toMatchObject({ version: '1.0', chainId: '8453', transactions: [{ to: SAFE, value: '0' }, {}, {}, {}] });
});

it.each([
  ['unknown token', () => parseCap('DAI=5', agent())],
  ['too many decimals', () => parseCap('USDC=0.0000001', agent())],
  ['zero', () => parseCap('USDC=0', agent())],
  ['malformed', () => parseCap('USDC 5', agent())],
  ['caps over the daily limit', () => { const p = agent(); return planVault(p, SAFE, [parseCap('USDC=5001', p)]); }],
  ['duplicate token', () => { const p = agent(); return planVault(p, SAFE, [parseCap('USDC=1', p), parseCap('usdc=2', p)]); }],
  ['no caps', () => planVault(agent(), SAFE, [])],
  ['Safe is the agent key', () => { const p = agent(); return planVault(p, AGENT, [parseCap('USDC=1', p)]); }],
  ['bad Safe address', () => { const p = agent(); return planVault(p, '0x12', [parseCap('USDC=1', p)]); }],
  ['chain without the module', () => { const p = agent({ chainId: 56 }); return planVault(p, SAFE, [parseCap('USDC=1', p)]); }],
])('refuses %s', (_name, run) => { expect(run).toThrow(); });

it('writes the Transaction Builder file once and never overwrites it', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'hf-vault-'));
  const policyPath = join(dir, 'policies.json');
  writeFileSync(policyPath, JSON.stringify({ agents: { a: basePolicy({ chainId: 8453 }) } }));
  const out = join(dir, 'plan.json');
  const args = ['plan', '--safe', SAFE, '--agent', 'a', '--cap', 'USDC=250', '--policy', policyPath, '--out', out];
  await main(args);
  expect(JSON.parse(readFileSync(out, 'utf8')).transactions).toHaveLength(3);
  await expect(main(args)).rejects.toThrow();
  await expect(main(['plan', '--safe', SAFE])).rejects.toThrow('Usage');
});
