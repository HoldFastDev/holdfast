/**
 * Uniswap V4 swaps (the Universal Router's V4_SWAP command) and nested sub-plans: every action
 * decoded, debts and credits followed through the plan, and the same recipient, leftover and
 * slippage rules as any other Universal Router plan.
 */
import { encodeAbiParameters, encodeFunctionData, type AbiParameter, type Address, type Hex } from 'viem';
import { describe, expect, it } from 'vitest';
import { UNIVERSAL_ROUTER_ABI } from '../src/engine/abis.js';
import { parsePolicyConfig } from '../src/engine/config.js';
import { PolicyEngine, type EngineTransaction, type PolicyResult } from '../src/engine/policyEngine.js';
import { InMemorySpendStore } from '../src/engine/spendStore.js';
import { UR_CONTRACT_BALANCE } from '../src/engine/universalRouter.js';

const AGENT: Address = '0x1111111111111111111111111111111111111111';
const TREASURY: Address = '0x2222222222222222222222222222222222222222';
const ATTACKER: Address = '0xbadbadbadbadbadbadbadbadbadbadbadbadbad0';
const USDC: Address = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const WETH: Address = '0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2';
const PEPE: Address = '0x6982508145454ce325ddbe47a25d4ec3d2311933';
const UR: Address = '0x66a9893cc07d91d95644aedd05d03f95e1dba8af';
const PERMIT2: Address = '0x000000000022d473030f116ddee9f6b43ac78ba3';
const ETH: Address = '0x0000000000000000000000000000000000000000';
const NO_HOOKS: Address = ETH;
const ALLOWED_HOOK: Address = '0x4444444444444444444444444444444444440080';
const UNKNOWN_HOOK: Address = '0x5555555555555555555555555555555555550080';
const MSG_SENDER: Address = '0x0000000000000000000000000000000000000001';
const ADDRESS_THIS: Address = '0x0000000000000000000000000000000000000002';

const usdc = (n: number): bigint => BigInt(Math.round(n * 1e6));
const eth = (n: number): bigint => BigInt(Math.round(n * 1e6)) * 10n ** 12n;
const NOW = 1_765_000_000_000;

const policy = (extra: Record<string, unknown> = {}) =>
  parsePolicyConfig({
    agents: {
      a: {
        chainId: 1,
        agentAddress: AGENT,
        allowedContracts: [USDC, WETH, UR, PERMIT2, ALLOWED_HOOK],
        whitelistedSpenders: [UR, PERMIT2],
        allowedRecipients: [TREASURY],
        universalRouters: [UR],
        wrappedNative: WETH,
        nativeUsdPrice: '3000',
        tokens: {
          [USDC]: { standard: 'erc20', symbol: 'USDC', decimals: 6, priceUsd: '1' },
          [WETH]: { standard: 'erc20', symbol: 'WETH', decimals: 18, priceUsd: '3000' },
        },
        maxSingleApprovalUsd: 1000,
        softLimitUsd: 500,
        dailyLimitUsd: 2000,
        maxSlippageBps: 100,
        enforceMinOutput: true,
        ...extra,
      },
    },
  });

const P = (type: string, components?: AbiParameter[]): AbiParameter => (components ? { type, components } : { type }) as AbiParameter;
const enc = (types: AbiParameter[], values: unknown[]): Hex => (encodeAbiParameters as never as (t: AbiParameter[], v: unknown[]) => Hex)(types, values);

// ── V4 actions: [action byte, encoded params] ──
type Act = [number, Hex];
const POOL_KEY = P('tuple', [P('address'), P('address'), P('uint24'), P('int24'), P('address')]);
const PATH = P('tuple[]', [P('address'), P('uint24'), P('int24'), P('address'), P('bytes')]);
/** ETH/USDC 0.05%: currency0 is ETH (address 0), currency1 is USDC. */
const ethUsdc = (hooks: Address = NO_HOOKS) => [ETH, USDC, 500, 10, hooks];
const single = (type: number, key: unknown[], zeroForOne: boolean, amount: bigint, bound: bigint, layout: 'v1' | 'v2' = 'v1'): Act =>
  layout === 'v1'
    ? [type, enc([P('tuple', [POOL_KEY, P('bool'), P('uint128'), P('uint128'), P('bytes')])], [[key, zeroForOne, amount, bound, '0x']])]
    : [type, enc([P('tuple', [POOL_KEY, P('bool'), P('uint128'), P('uint128'), P('uint256'), P('bytes')])], [[key, zeroForOne, amount, bound, 0n, '0x']])];
const inSingle = (key: unknown[], zeroForOne: boolean, amountIn: bigint, minOut: bigint, layout: 'v1' | 'v2' = 'v1') => single(0x06, key, zeroForOne, amountIn, minOut, layout);
const outSingle = (key: unknown[], zeroForOne: boolean, amountOut: bigint, maxIn: bigint) => single(0x08, key, zeroForOne, amountOut, maxIn);
const inPath = (currencyIn: Address, hops: [Address, number, number, Address][], amountIn: bigint, minOut: bigint, layout: 'v1' | 'v2' = 'v1'): Act => {
  const path = hops.map(([c, fee, ts, hooks]) => [c, fee, ts, hooks, '0x']);
  return layout === 'v1'
    ? [0x07, enc([P('tuple', [P('address'), PATH, P('uint128'), P('uint128')])], [[currencyIn, path, amountIn, minOut]])]
    : [0x07, enc([P('tuple', [P('address'), PATH, P('uint256[]'), P('uint128'), P('uint128')])], [[currencyIn, path, hops.map(() => 0n), amountIn, minOut]])];
};
const settle = (c: Address, amount: bigint, payerIsUser: boolean): Act => [0x0b, enc([P('address'), P('uint256'), P('bool')], [c, amount, payerIsUser])];
const settleAll = (c: Address, max: bigint): Act => [0x0c, enc([P('address'), P('uint256')], [c, max])];
const take = (c: Address, to: Address, amount: bigint): Act => [0x0e, enc([P('address'), P('address'), P('uint256')], [c, to, amount])];
const takeAll = (c: Address, min: bigint): Act => [0x0f, enc([P('address'), P('uint256')], [c, min])];
const takePortion = (c: Address, to: Address, bips: bigint): Act => [0x10, enc([P('address'), P('address'), P('uint256')], [c, to, bips])];
const takePair = (c0: Address, c1: Address, to: Address): Act => [0x11, enc([P('address'), P('address'), P('address')], [c0, c1, to])];
const clearOrTake = (c: Address, max: bigint): Act => [0x13, enc([P('address'), P('uint256')], [c, max])];

// ── Universal Router commands: [command byte, encoded input] ──
type Cmd = [number, Hex];
const v4 = (...acts: Act[]): Cmd => [
  0x10,
  enc([P('bytes'), P('bytes[]')], [`0x${acts.map(([t]) => t.toString(16).padStart(2, '0')).join('')}`, acts.map(([, p]) => p)]),
];
const sweep = (token: Address, to: Address, min: bigint): Cmd => [0x04, enc([P('address'), P('address'), P('uint256')], [token, to, min])];
const transfer = (token: Address, to: Address, value: bigint): Cmd => [0x05, enc([P('address'), P('address'), P('uint256')], [token, to, value])];
const pull = (token: Address, to: Address, amount: bigint): Cmd => [0x02, enc([P('address'), P('address'), P('uint160')], [token, to, amount])];
const v3In = (to: Address, amountIn: bigint, minOut: bigint): Cmd => [
  0x00,
  enc([P('address'), P('uint256'), P('uint256'), P('bytes'), P('bool')], [to, amountIn, minOut, `${USDC}0001f4${WETH.slice(2)}`, true]),
];
const commandsOf = (cmds: Cmd[], flags: number[] = []): Hex => `0x${cmds.map(([c], i) => ((flags[i] ?? 0) | c).toString(16).padStart(2, '0')).join('')}`;
const subPlan = (cmds: Cmd[], flags: number[] = []): Cmd => [0x21, enc([P('bytes'), P('bytes[]')], [commandsOf(cmds, flags), cmds.map(([, i]) => i)])];

const run = (cmds: Cmd[], o: { value?: bigint; flags?: number[]; config?: ReturnType<typeof policy> } = {}): Promise<PolicyResult> =>
  new PolicyEngine({ config: o.config ?? policy(), spendStore: new InMemorySpendStore(), now: () => NOW }).evaluate({
    kind: 'transaction',
    agentId: 'a',
    from: AGENT,
    to: UR,
    value: o.value ?? 0n,
    chainId: 1,
    data: encodeFunctionData({ abi: UNIVERSAL_ROUTER_ABI, functionName: 'execute', args: [commandsOf(cmds, o.flags), cmds.map(([, i]) => i), 2n ** 32n] }),
  } satisfies EngineTransaction);
const msgs = (r: PolicyResult) => r.findings.map((f) => f.message).join('\n');

describe('Uniswap V4: normal swaps are allowed', () => {
  it('USDC → ETH, paid by the agent, collected by the agent (both struct layouts)', async () => {
    for (const layout of ['v1', 'v2'] as const) {
      const r = await run([v4(inSingle(ethUsdc(), false, usdc(100), eth(0.0331), layout), settleAll(USDC, usdc(100)), takeAll(ETH, eth(0.0331)))]);
      expect(r.verdict, `${layout}: ${msgs(r)}`).toBe('ALLOW');
      expect(r.txUsd).toBe(100);
      expect(r.calls).toContain('universalRouter.V4.SWAP_EXACT_IN_SINGLE');
    }
  });

  it('ETH → USDC, paid from the ETH sent with the call', async () => {
    const r = await run([v4(inSingle(ethUsdc(), true, eth(0.1), usdc(297)), settleAll(ETH, eth(0.1)), takeAll(USDC, usdc(297)))], { value: eth(0.1) });
    expect(r.verdict, msgs(r)).toBe('ALLOW');
    expect(r.txUsd).toBe(300);
  });

  it('exact output, with the unused ETH swept back', async () => {
    const r = await run([v4(outSingle(ethUsdc(), true, usdc(298), eth(0.1)), settleAll(ETH, eth(0.1)), takeAll(USDC, usdc(298))), sweep(ETH, MSG_SENDER, 0n)], {
      value: eth(0.1),
    });
    expect(r.verdict, msgs(r)).toBe('ALLOW');
  });

  it('multi-hop, both layouts', async () => {
    for (const layout of ['v1', 'v2'] as const) {
      const r = await run([
        v4(
          inPath(
            USDC,
            [
              [ETH, 500, 10, NO_HOOKS],
              [WETH, 100, 1, NO_HOOKS],
            ],
            usdc(100),
            eth(0.0331),
            layout,
          ),
          settleAll(USDC, usdc(100)),
          takeAll(WETH, eth(0.0331)),
        ),
      ]);
      expect(r.verdict, `${layout}: ${msgs(r)}`).toBe('ALLOW');
    }
  });

  it('an interface fee to an allowed recipient, the rest to the agent', async () => {
    const r = await run([v4(inSingle(ethUsdc(), false, usdc(100), eth(0.0332)), settleAll(USDC, usdc(100)), takePortion(ETH, TREASURY, 25n), takeAll(ETH, eth(0.0331)))]);
    expect(r.verdict, msgs(r)).toBe('ALLOW');
  });

  it('collected into the router, then swept to the agent with a floor', async () => {
    const r = await run([v4(inSingle(ethUsdc(), false, usdc(100), 0n), settleAll(USDC, usdc(100)), take(ETH, ADDRESS_THIS, 0n)), sweep(ETH, MSG_SENDER, eth(0.0331))]);
    expect(r.verdict, msgs(r)).toBe('ALLOW');
  });

  it('a pool with a hook the owner allowed', async () => {
    const r = await run([v4(inSingle(ethUsdc(ALLOWED_HOOK), false, usdc(100), eth(0.0331)), settleAll(USDC, usdc(100)), takeAll(ETH, eth(0.0331)))]);
    expect(r.verdict, msgs(r)).toBe('ALLOW');
  });

  it('a sub-plan with a normal swap is checked like the plan itself', async () => {
    const r = await run([subPlan([v3In(MSG_SENDER, usdc(100), eth(0.033))])]);
    expect(r.verdict, msgs(r)).toBe('ALLOW');
    expect(r.txUsd).toBe(100);
  });
});

describe('Uniswap V4: attacks are refused', () => {
  const refused = async (cmds: Cmd[], pattern: RegExp, o: { value?: bigint; flags?: number[] } = {}) => {
    const r = await run(cmds, o);
    expect(r.verdict, msgs(r)).toBe('REJECT');
    expect(msgs(r)).toMatch(pattern);
  };
  const swap100 = inSingle(ethUsdc(), false, usdc(100), eth(0.0331));
  const pay100 = settleAll(USDC, usdc(100));

  it('output taken to a stranger', () => refused([v4(swap100, pay100, take(ETH, ATTACKER, 0n))], /TAKE.*not the agent/));
  it('output taken as a pair to a stranger', () => refused([v4(swap100, pay100, takePair(ETH, USDC, ATTACKER))], /TAKE_PAIR.*not the agent/));
  it('a "fee" to a stranger', () => refused([v4(swap100, pay100, takePortion(ETH, ATTACKER, 5_000n), takeAll(ETH, 0n))], /TAKE_PORTION.*not the agent/));
  it('no price floor', () => refused([v4(inSingle(ethUsdc(), false, usdc(100), 0n), pay100, takeAll(ETH, 0n))], /floor/));
  it('exact output that overpays', () => refused([v4(outSingle(ethUsdc(), false, eth(0.01), usdc(300)), settleAll(USDC, usdc(300)), takeAll(ETH, eth(0.01)))], /floor/));
  it('output collected into the router and left there', () => refused([v4(swap100, pay100, take(ETH, ADDRESS_THIS, 0n))], /leaves ETH in the router/));
  it('ETH sent but never used', () => refused([v4(swap100, pay100, takeAll(ETH, eth(0.0331)))], /leaves ETH in the router/, { value: eth(0.1) }));
  it('swap into a token the owner never listed', () =>
    refused([v4(inSingle([PEPE, USDC, 3000, 60, NO_HOOKS], false, usdc(100), 1n), pay100, takeAll(PEPE, 1n))], /not in allowedContracts or tokens/));
  it('the agent pays an amount set by the router’s balance', () => refused([v4(swap100, settle(USDC, UR_CONTRACT_BALANCE, true), takeAll(ETH, 0n))], /router's own balance/));
  it('dirty encoding in a swap', () => {
    const [t, p] = swap100;
    return refused([v4([t, `0x${p.slice(2, 66)}ff${p.slice(68)}`])], /non-canonical/);
  });
  it('actions and params that do not line up', () => refused([[0x10, enc([P('bytes'), P('bytes[]')], ['0x060c', [swap100[1]]])]], /do not line up/));
  it('a sub-plan that pulls the agent’s tokens to a stranger', () => refused([subPlan([pull(USDC, ATTACKER, usdc(100))])], /sub-plan .*not the agent/));
  it('a sub-plan that drains the router to a stranger', () =>
    refused([pull(USDC, ADDRESS_THIS, usdc(100)), subPlan([transfer(USDC, ATTACKER, usdc(100))])], /TRANSFER.*not the agent/));
  it('a sub-plan marked allow-revert', () => refused([subPlan([v3In(MSG_SENDER, usdc(100), eth(0.033))])], /allow-revert/, { flags: [0x80] }));
  it('the output given up to the pool instead of collected', async () => {
    const r = await run([v4(swap100, pay100, clearOrTake(ETH, eth(0.03)))]);
    expect(r.verdict).toBe('REJECT');
    expect(msgs(r)).toMatch(/gives up to \$90 of ETH/);
    expect(msgs(r)).toMatch(/floor/);
  });
  it('a V4 swap inside a sub-plan, taken to a stranger', () => refused([subPlan([v4(swap100, pay100, take(ETH, ATTACKER, 0n))])], /not the agent/));
});

describe('Uniswap V4: what is not decoded goes to a human', () => {
  const held = async (cmds: Cmd[], pattern: RegExp) => {
    const r = await run(cmds);
    expect(r.verdict, msgs(r)).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(msgs(r)).toMatch(pattern);
  };
  it('a pool with a hook the owner did not allow', () =>
    held([v4(inSingle(ethUsdc(UNKNOWN_HOOK), false, usdc(100), eth(0.0331)), settleAll(USDC, usdc(100)), takeAll(ETH, eth(0.0331)))], /hook contract/));
  it('liquidity actions', () => held([v4([0x02, '0x'])], /MINT_POSITION is not a swap action/));
  it('a chain without a known PoolManager', async () => {
    const r = await new PolicyEngine({
      config: parsePolicyConfig({
        agents: { a: { chainId: 8453, agentAddress: AGENT, allowedContracts: [UR], universalRouters: [UR], wrappedNative: WETH, nativeUsdPrice: '3000', softLimitUsd: 500, dailyLimitUsd: 2000, whitelistedSpenders: [], allowedRecipients: [], maxSingleApprovalUsd: 1000 } },
      }),
      spendStore: new InMemorySpendStore(),
      now: () => NOW,
    }).evaluate({
      kind: 'transaction',
      agentId: 'a',
      from: AGENT,
      to: UR,
      value: 0n,
      chainId: 8453,
      data: encodeFunctionData({ abi: UNIVERSAL_ROUTER_ABI, functionName: 'execute', args: [commandsOf([v4(takeAll(ETH, 0n))]), [v4(takeAll(ETH, 0n))[1]], 2n ** 32n] }),
    });
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(msgs(r)).toMatch(/no uniswapV4PoolManager/);
  });
});
