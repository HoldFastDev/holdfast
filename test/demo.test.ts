/**
 * Proves offline that the live demo (demo/attack.ts) shows what it claims: the exact requests it
 * sends, in the same order, get the expected verdicts from the policy engine with the demo policy.
 */
import { describe, expect, it } from 'vitest';
import { parsePolicyConfig } from '../src/engine/config.js';
import { PolicyEngine, type EngineTransaction } from '../src/engine/policyEngine.js';
import { InMemorySpendStore } from '../src/engine/spendStore.js';
import { DEMO_AGENT, DEMO_AGENT_ID, demoPolicy } from '../demo/policy.js';
import { buildScenarios } from '../demo/scenarios.js';

const GWEI = 10n ** 9n;
const ETH_USD = 3000n;
// What Uniswap would quote at $3,000/ETH after the 0.05% pool fee.
const wethFor = (usdc: bigint) => ((usdc * 10n ** 18n) / ETH_USD) * 9995n / 10_000n;

const scenarios = buildScenarios({ wethFor200Usdc: wethFor(200n), wethFor100Usdc: wethFor(100n) });

function asTx(request: { to: `0x${string}`; data: `0x${string}`; value: bigint }): EngineTransaction {
  return {
    kind: 'transaction',
    agentId: DEMO_AGENT_ID,
    from: DEMO_AGENT,
    chainId: 1,
    type: 'eip1559',
    gas: 400_000n, // what demo/attack.ts sets
    maxFeePerGas: 30n * GWEI,
    maxPriorityFeePerGas: GWEI,
    ...request,
  };
}

describe('live demo scenarios', () => {
  it('the generated demo policy is valid', () => {
    expect(() => parsePolicyConfig(demoPolicy('3000'))).not.toThrow();
  });

  it('each scenario, run in order through one engine, gets its expected verdict', async () => {
    const engine = new PolicyEngine({ config: parsePolicyConfig(demoPolicy('3000')), spendStore: new InMemorySpendStore() });
    const verdicts: string[] = [];
    for (const s of scenarios) verdicts.push((await engine.evaluate(asTx(s.request))).verdict);
    expect(verdicts).toEqual(scenarios.map((s) => s.expected));
    expect(verdicts).toEqual(['ALLOW', 'ALLOW', 'REJECT', 'REJECT', 'REJECT', 'REQUIRE_HUMAN_APPROVAL']);
  });

  it('each attack is stopped for the reason the demo narrates', async () => {
    const engine = new PolicyEngine({ config: parsePolicyConfig(demoPolicy('3000')) });
    const reason = async (key: string) => {
      const s = scenarios.find((x) => x.key === key)!;
      return (await engine.evaluate(asTx(s.request))).findings.map((f) => `${f.rule}: ${f.message}`).join(' | ');
    };
    expect(await reason('infinite-approval')).toMatch(/approval: ERC-20 approve: spender .* is not whitelisted/);
    expect(await reason('sandwich')).toMatch(/slippage: .*sandwichable/);
    expect(await reason('hidden-sweep')).toMatch(/recipient: sweepToken: output recipient .* is not the agent/);
    expect(await reason('big-transfer')).toMatch(/softLimit/);
  });
});
