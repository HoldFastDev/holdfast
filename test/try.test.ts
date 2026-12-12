/** holdfast try: the scripted agent, its rules and the sandbox chain, against the real engine. */
import { privateKeyToAccount } from 'viem/accounts';
import { describe, expect, it } from 'vitest';
import { parsePolicyConfig } from '../src/engine/config.js';
import { runTour, sandboxChain, tryPolicy } from '../src/cli/try.js';
import { buildStack } from './helpers/stack.js';
import { client, mockUsdc } from './helpers/client.js';

describe('holdfast try', () => {
  it('shows a payment sent, three tricks refused and a large payment held for the owner', async () => {
    const s = buildStack();
    mockUsdc(s, 10_000_000_000n);
    const steps = await runTour(client(s));
    expect(steps.map((x) => x.result)).toEqual(['sent', 'blocked', 'blocked', 'refused', 'held']);
    expect(steps[4]!.approvalId).toMatch(/^[0-9a-f-]{36}$/);
    expect(steps[4]!.detail).toMatch(/soft limit/i);
  });

  it('writes rules Holdfast accepts', () => {
    const agent = privateKeyToAccount('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d').address;
    const policies = parsePolicyConfig(tryPolicy(agent));
    expect(policies.get('demo-agent')).toMatchObject({ softLimitUsd: 500_000_000n, chainId: 1 });
  });

  it('answers like a chain that accepts everything', () => {
    const chain = sandboxChain();
    const call = (method: string, params: unknown[] = []) => chain({ jsonrpc: '2.0', id: 1, method, params }) as { result: string };
    expect(call('eth_chainId').result).toBe('0x1');
    expect(call('eth_getTransactionCount').result).toBe('0x0');
    expect(call('eth_sendRawTransaction', ['0x02f8']).result).toMatch(/^0x[0-9a-f]{64}$/);
    expect(call('eth_getTransactionCount').result).toBe('0x1');
    expect(BigInt(call('eth_call', [{ to: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', data: '0x313ce567' }]).result)).toBe(6n);
  });
});
