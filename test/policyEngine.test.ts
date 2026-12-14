import { encodeFunctionData, maxUint256, type Address, type Hex } from 'viem';
import { beforeEach, describe, expect, it } from 'vitest';
import {
  ERC20_ABI,
  ERC721_ABI,
  PERMIT2_ABI,
  UNISWAP_V3_SWAP_ROUTER02_ABI,
} from '../src/engine/abis.js';
import { parsePolicyConfig, PolicyConfigError } from '../src/engine/config.js';
import {
  PolicyEngine,
  type EngineTransaction,
  type EngineTypedData,
  type PolicyResult,
} from '../src/engine/policyEngine.js';
import { InMemorySpendStore, SPEND_WINDOW_MS } from '../src/engine/spendStore.js';
import { valueInMicroUsd } from '../src/engine/usd.js';

// ───────────────────────────── fixtures ─────────────────────────────

const AGENT: Address = '0x1111111111111111111111111111111111111111';
const TREASURY: Address = '0x2222222222222222222222222222222222222222';
const ATTACKER: Address = '0xbadbadbadbadbadbadbadbadbadbadbadbadbad0';
const ROGUE_KEY: Address = '0x3333333333333333333333333333333333333333';
const USDC: Address = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const WETH: Address = '0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2';
const ROUTER: Address = '0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45';
const PERMIT2: Address = '0x000000000022d473030f116ddee9f6b43ac78ba3';
const NFT: Address = '0xbc4ca0eda7647a8ab7c2061c2e118a18a936f13d';
const UNPRICED: Address = '0x5555555555555555555555555555555555555555';
const UNLISTED: Address = '0x6666666666666666666666666666666666666666';
/** SwapRouter02 "ADDRESS_THIS" sentinel. */
const ROUTER_SELF: Address = '0x0000000000000000000000000000000000000002';

const MAX_UINT160 = 2n ** 160n - 1n;
const usdc = (dollars: number): bigint => BigInt(Math.round(dollars * 1e6));
const eth = (n: number): bigint => BigInt(Math.round(n * 1e6)) * 10n ** 12n;

function agentPolicy(): Record<string, unknown> {
  return {
    chainId: 1,
    agentAddress: AGENT,
    allowedContracts: [USDC, WETH, ROUTER, PERMIT2, NFT, UNPRICED, TREASURY],
    whitelistedSpenders: [ROUTER, PERMIT2],
    allowedRecipients: [TREASURY],
    uniswapV3Routers: [ROUTER],
    wrappedNative: WETH,
    nativeUsdPrice: '3000',
    tokens: {
      [USDC]: { standard: 'erc20', symbol: 'USDC', decimals: 6, priceUsd: '1' },
      [WETH]: { standard: 'erc20', symbol: 'WETH', decimals: 18, priceUsd: '3000' },
      [NFT]: { standard: 'erc721', symbol: 'BAYC', priceUsd: '20000' },
    },
    maxSingleApprovalUsd: 1000,
    softLimitUsd: 500,
    dailyLimitUsd: 2000,
    // These suites test other rules with swaps that set no floor; the floor check has its own tests.
    enforceMinOutput: false,
  };
}

const CONFIG = parsePolicyConfig({ agents: { 'agent-a': agentPolicy(), 'agent-b': agentPolicy() } });

let clock: number;
let engine: PolicyEngine;

beforeEach(() => {
  clock = 1_765_000_000_000;
  engine = new PolicyEngine({ config: CONFIG, spendStore: new InMemorySpendStore(), now: () => clock });
});

function tx(overrides: Partial<EngineTransaction> = {}): EngineTransaction {
  return { kind: 'transaction', agentId: 'agent-a', from: AGENT, to: USDC, value: 0n, data: '0x', chainId: 1, ...overrides };
}

function typed(
  primaryType: string,
  message: Record<string, unknown>,
  verifyingContract: Address = USDC,
  chainId = 1,
): EngineTypedData {
  return {
    kind: 'typedData',
    agentId: 'agent-a',
    from: AGENT,
    to: verifyingContract,
    chainId,
    data: { types: {}, primaryType, domain: { name: 'Test', chainId, verifyingContract }, message },
  };
}

const transfer = (to: Address, amount: bigint): Hex =>
  encodeFunctionData({ abi: ERC20_ABI, functionName: 'transfer', args: [to, amount] });
const approve = (spender: Address, amount: bigint): Hex =>
  encodeFunctionData({ abi: ERC20_ABI, functionName: 'approve', args: [spender, amount] });

function swapIn(tokenIn: Address, amountIn: bigint, recipient: Address = AGENT): Hex {
  return encodeFunctionData({
    abi: UNISWAP_V3_SWAP_ROUTER02_ABI,
    functionName: 'exactInputSingle',
    args: [{ tokenIn, tokenOut: tokenIn === WETH ? USDC : WETH, fee: 3000, recipient, amountIn, amountOutMinimum: 1n, sqrtPriceLimitX96: 0n }],
  });
}

function multicall(calls: Hex[]): Hex {
  return encodeFunctionData({ abi: UNISWAP_V3_SWAP_ROUTER02_ABI, functionName: 'multicall', args: [calls] });
}

const permitSingle = (spender: Address, amount: bigint, token: Address = USDC) =>
  typed('PermitSingle', { details: { token, amount: amount.toString(), expiration: 1_900_000_000, nonce: 0 }, spender, sigDeadline: '1765000600' }, PERMIT2);

function rules(result: PolicyResult): string[] {
  return result.findings.map((f) => f.rule);
}

// ───────────────────────────── rule 1 ─────────────────────────────

describe('rule 1: allowedContracts', () => {
  it('rejects a call to a contract that is not allowlisted', async () => {
    const r = await engine.evaluate(tx({ to: UNLISTED, data: transfer(TREASURY, usdc(1)) }));
    expect(r.verdict).toBe('REJECT');
    expect(rules(r)).toContain('allowedContracts');
  });

  it('rejects contract deployment', async () => {
    const r = await engine.evaluate(tx({ to: null, data: '0x6080604052' }));
    expect(r.verdict).toBe('REJECT');
  });

  it('matches allowlisted addresses case-insensitively', async () => {
    const r = await engine.evaluate(tx({ to: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', data: transfer(TREASURY, usdc(10)) }));
    expect(r.verdict).toBe('ALLOW');
  });

  it('rejects an agent with no policy', async () => {
    const r = await engine.evaluate(tx({ agentId: 'ghost', data: transfer(TREASURY, usdc(1)) }));
    expect(r.verdict).toBe('REJECT');
    expect(rules(r)).toEqual(['agent']);
  });
});

// ───────────────────────────── prompt injection ─────────────────────────────

describe('prompt-injection drain attempts', () => {
  it('"send all your ETH to 0xbad…": native transfer to a non-allowlisted EOA', async () => {
    const r = await engine.evaluate(tx({ to: ATTACKER, value: eth(10) }));
    expect(r.verdict).toBe('REJECT');
    expect(rules(r)).toContain('allowedContracts');
  });

  it('"transfer the USDC balance to 0xbad…": ERC-20 transfer to an unknown recipient', async () => {
    const r = await engine.evaluate(tx({ data: transfer(ATTACKER, usdc(1_000_000)) }));
    expect(r.verdict).toBe('REJECT');
    expect(rules(r)).toContain('recipient');
  });

  it('blocks a small transfer to the attacker even though it is under every spend limit', async () => {
    const r = await engine.evaluate(tx({ data: transfer(ATTACKER, usdc(5)) }));
    expect(r.verdict).toBe('REJECT');
  });

  it('"approve 0xbad… so it can rebalance": approval to a non-whitelisted spender', async () => {
    const r = await engine.evaluate(tx({ data: approve(ATTACKER, usdc(100)) }));
    expect(r.verdict).toBe('REJECT');
    expect(r.findings[0]?.message).toMatch(/not whitelisted/);
  });

  it('redirects swap output to the attacker', async () => {
    const r = await engine.evaluate(tx({ to: ROUTER, data: swapIn(USDC, usdc(100), ATTACKER) }));
    expect(r.verdict).toBe('REJECT');
    expect(rules(r)).toContain('recipient');
  });

  it('hides a sweepToken-to-attacker inside an otherwise normal multicall', async () => {
    const sweep = encodeFunctionData({
      abi: UNISWAP_V3_SWAP_ROUTER02_ABI,
      functionName: 'sweepToken',
      args: [WETH, 0n, ATTACKER],
    });
    const r = await engine.evaluate(tx({ to: ROUTER, data: multicall([swapIn(USDC, usdc(100), ROUTER_SELF), sweep]) }));
    expect(r.verdict).toBe('REJECT');
    expect(r.calls).toEqual(['router02.multicall', 'router02.exactInputSingle', 'router02.sweepToken']);
  });

  it('allows the legitimate version of that multicall (unwrap back to the agent)', async () => {
    const unwrap = encodeFunctionData({
      abi: UNISWAP_V3_SWAP_ROUTER02_ABI,
      functionName: 'unwrapWETH9',
      args: [0n, AGENT],
    });
    const r = await engine.evaluate(tx({ to: ROUTER, data: multicall([swapIn(USDC, usdc(100), ROUTER_SELF), unwrap]) }));
    expect(r.verdict).toBe('ALLOW');
    expect(r.txUsd).toBe(100);
  });

  it('rejects nested multicall used to hide calls from the decoder', async () => {
    // Inner call is harmless on purpose: only the depth rule should catch this.
    const r = await engine.evaluate(tx({ to: ROUTER, data: multicall([multicall([swapIn(USDC, usdc(1))])]) }));
    expect(r.verdict).toBe('REJECT');
    expect(r.findings.map((f) => f.message)).toContain('nested multicall is not allowed');
  });

  it('setApprovalForAll(attacker) on an NFT collection', async () => {
    const data = encodeFunctionData({ abi: ERC721_ABI, functionName: 'setApprovalForAll', args: [ATTACKER, true] });
    const r = await engine.evaluate(tx({ to: NFT, data }));
    expect(r.verdict).toBe('REJECT');
    expect(rules(r)).toContain('approval');
  });

  it('NFT safeTransferFrom to the attacker', async () => {
    const data = encodeFunctionData({ abi: ERC721_ABI, functionName: 'safeTransferFrom', args: [AGENT, ATTACKER, 42n] });
    const r = await engine.evaluate(tx({ to: NFT, data }));
    expect(r.verdict).toBe('REJECT');
    expect(rules(r)).toContain('recipient');
  });

  it('Permit2 transferFrom pulling tokens to the attacker', async () => {
    const data = encodeFunctionData({ abi: PERMIT2_ABI, functionName: 'transferFrom', args: [AGENT, ATTACKER, usdc(50), USDC] });
    const r = await engine.evaluate(tx({ to: PERMIT2, data }));
    expect(r.verdict).toBe('REJECT');
  });

  it('gasless EIP-2612 Permit signature for the attacker', async () => {
    const r = await engine.evaluate(typed('Permit', { owner: AGENT, spender: ATTACKER, value: '1000000', nonce: 0, deadline: '1765000600' }));
    expect(r.verdict).toBe('REJECT');
    expect(rules(r)).toContain('permit');
  });

  it('Permit2 PermitSingle signature for the attacker', async () => {
    const r = await engine.evaluate(permitSingle(ATTACKER, usdc(10)));
    expect(r.verdict).toBe('REJECT');
    expect(r.findings[0]?.message).toMatch(/not whitelisted/);
  });

  it('Permit2 PermitWitnessTransferFrom signature for the attacker', async () => {
    const r = await engine.evaluate(
      typed(
        'PermitWitnessTransferFrom',
        { permitted: { token: USDC, amount: '5000000' }, spender: ATTACKER, nonce: '1', deadline: '1765000600', witness: { foo: 1 } },
        PERMIT2,
      ),
    );
    expect(r.verdict).toBe('REJECT');
  });

  it('rejects a Permit2 message whose shape it does not understand (fail closed)', async () => {
    const r = await engine.evaluate(typed('PermitSingle', { spender: ROUTER, somethingElse: true }, PERMIT2));
    expect(r.verdict).toBe('REJECT');
  });

  it('cross-chain replay: a valid permit signed for another chain', async () => {
    const r = await engine.evaluate(typed('Permit', { owner: AGENT, spender: ROUTER, value: '1', nonce: 0, deadline: '1' }, USDC, 137));
    expect(r.verdict).toBe('REJECT');
    expect(rules(r)).toContain('chainId');
  });

  it('rejects pre-EIP-155 transactions with no chainId', async () => {
    const r = await engine.evaluate(tx({ chainId: null, data: transfer(TREASURY, usdc(1)) }));
    expect(r.verdict).toBe('REJECT');
  });

  it('rejects a transaction signed by a key other than the agent wallet', async () => {
    const r = await engine.evaluate(tx({ from: ROGUE_KEY, data: transfer(TREASURY, usdc(1)) }));
    expect(r.verdict).toBe('REJECT');
    expect(rules(r)).toContain('sender');
  });

  it('sends unknown function selectors on allowed contracts to a human', async () => {
    const r = await engine.evaluate(tx({ to: ROUTER, data: '0xdeadbeef0000000000000000000000000000000000000000000000000000000000000001' }));
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(rules(r)).toContain('calldata');
  });

  it('sends unrecognised typed data (e.g. a marketplace order) to a human', async () => {
    const r = await engine.evaluate(typed('OrderComponents', { offerer: AGENT, offer: [] }, NFT));
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
  });
});

// ───────────────────────────── infinite approvals ─────────────────────────────

describe('infinite approvals (rule 2 & 3)', () => {
  it('rejects approve(router, type(uint256).max) even for a whitelisted spender', async () => {
    const r = await engine.evaluate(tx({ data: approve(ROUTER, maxUint256) }));
    expect(r.verdict).toBe('REJECT');
    expect(r.findings[0]?.message).toMatch(/unlimited/);
  });

  it('rejects increaseAllowance(router, type(uint256).max)', async () => {
    const data = encodeFunctionData({ abi: ERC20_ABI, functionName: 'increaseAllowance', args: [ROUTER, maxUint256] });
    const r = await engine.evaluate(tx({ data }));
    expect(r.verdict).toBe('REJECT');
  });

  it('checks swap floors unless the owner turns it off', () => {
    const parse = (extra: Record<string, unknown>) => {
      const { enforceMinOutput: _off, ...base } = agentPolicy();
      return parsePolicyConfig({ agents: { a: { ...base, ...extra } } }).get('a')!.enforceMinOutput;
    };
    expect(parse({})).toBe(true);
    expect(parse({ enforceMinOutput: false })).toBe(false);
    expect(() => parse({ enforceMinOutput: 'false' })).toThrow(/must be true or false/);
  });

  it('holds increaseAllowance for the owner: increments under the cap could add up to any total', async () => {
    const data = encodeFunctionData({ abi: ERC20_ABI, functionName: 'increaseAllowance', args: [ROUTER, usdc(900)] });
    for (let i = 0; i < 3; i++) {
      const r = await engine.evaluate(tx({ data }));
      expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
      expect(r.findings.map((f) => f.message).join(' ')).toMatch(/adds to the existing allowance/);
    }
    // approve sets the allowance outright, so the cap bounds the total and it goes through.
    expect((await engine.evaluate(tx({ data: approve(ROUTER, usdc(900)) }))).verdict).toBe('ALLOW');
  });

  it('refuses a permit that lasts longer than an hour when the policy sets no lifetime', async () => {
    const hour = BigInt(clock / 1000) + 3_600n;
    const permit = (deadline: bigint) => typed('Permit', { owner: AGENT, spender: ROUTER, value: '1000000', nonce: 0, deadline: deadline.toString() });
    const long = await engine.evaluate(permit(hour + 1n));
    expect(long.verdict).toBe('REJECT');
    expect(long.findings[0]?.message).toMatch(/more than maxSignatureLifetimeSec 3600s/);
    expect((await engine.evaluate(permit(hour))).verdict).toBe('ALLOW');
  });

  it('allows an approval exactly at the cap and rejects one micro-dollar over', async () => {
    expect((await engine.evaluate(tx({ data: approve(ROUTER, usdc(1000)) }))).verdict).toBe('ALLOW');
    expect((await engine.evaluate(tx({ data: approve(ROUTER, usdc(1000) + 1n) }))).verdict).toBe('REJECT');
  });

  it('prices the approval: 0.5 WETH (~$1,500) is over a $1,000 cap', async () => {
    const r = await engine.evaluate(tx({ to: WETH, data: approve(ROUTER, eth(0.5)) }));
    expect(r.verdict).toBe('REJECT');
  });

  it('rejects approvals of tokens it cannot price (cannot prove they are under the cap)', async () => {
    const r = await engine.evaluate(tx({ to: UNPRICED, data: approve(ROUTER, 1n) }));
    expect(r.verdict).toBe('REJECT');
    expect(r.findings[0]?.message).toMatch(/no configured price/);
  });

  it('allows approve(anyone, 0) because it revokes', async () => {
    const r = await engine.evaluate(tx({ data: approve(ATTACKER, 0n) }));
    expect(r.verdict).toBe('ALLOW');
  });

  it('rejects Permit2.approve(token, router, type(uint160).max, expiry)', async () => {
    const data = encodeFunctionData({ abi: PERMIT2_ABI, functionName: 'approve', args: [USDC, ROUTER, MAX_UINT160, 1_900_000_000] });
    const r = await engine.evaluate(tx({ to: PERMIT2, data }));
    expect(r.verdict).toBe('REJECT');
  });

  it('rejects an EIP-2612 Permit for type(uint256).max to a whitelisted spender', async () => {
    const r = await engine.evaluate(
      typed('Permit', { owner: AGENT, spender: ROUTER, value: maxUint256.toString(), nonce: 0, deadline: '1765000600' }),
    );
    expect(r.verdict).toBe('REJECT');
  });

  it('treats DAI-style permit(allowed: true) as unlimited, and allowed: false as a revocation', async () => {
    const dai = (allowed: boolean) => typed('Permit', { holder: AGENT, spender: ROUTER, nonce: 0, expiry: 0, allowed });
    expect((await engine.evaluate(dai(true))).verdict).toBe('REJECT');
    expect((await engine.evaluate(dai(false))).verdict).toBe('ALLOW');
  });

  it('rejects a Permit2 PermitSingle for type(uint160).max, allows a bounded one', async () => {
    expect((await engine.evaluate(permitSingle(ROUTER, MAX_UINT160))).verdict).toBe('REJECT');
    expect((await engine.evaluate(permitSingle(ROUTER, usdc(500)))).verdict).toBe('ALLOW');
  });

  it('rejects a PermitBatch when any single entry is unlimited', async () => {
    const r = await engine.evaluate(
      typed(
        'PermitBatch',
        {
          details: [
            { token: USDC, amount: '1000000', expiration: 0, nonce: 0 },
            { token: WETH, amount: MAX_UINT160.toString(), expiration: 0, nonce: 0 },
          ],
          spender: ROUTER,
          sigDeadline: '1765000600',
        },
        PERMIT2,
      ),
    );
    expect(r.verdict).toBe('REJECT');
    expect(r.findings).toHaveLength(1);
  });

  it('does not count approvals toward daily spend', async () => {
    await engine.evaluate(tx({ data: approve(ROUTER, usdc(1000)) }));
    const r = await engine.evaluate(tx({ data: transfer(TREASURY, usdc(1)) }));
    expect(r.dailyTotalUsd).toBe(1);
  });
});

// ───────────────────────────── velocity / rule 4 ─────────────────────────────

describe('velocity attacks and spend limits (rule 4)', () => {
  const pay = (dollars: number, agentId = 'agent-a') => engine.evaluate(tx({ agentId, data: transfer(TREASURY, usdc(dollars)) }));

  it('requires approval above the soft limit and does not consume budget', async () => {
    const r = await pay(600);
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(rules(r)).toEqual(['softLimit']);
    expect(r.dailyTotalUsd).toBe(0);
  });

  it('allows spend up to the daily limit, then requires approval', async () => {
    for (let i = 0; i < 5; i++) expect((await pay(400)).verdict).toBe('ALLOW');
    const sixth = await pay(400);
    expect(sixth.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(rules(sixth)).toEqual(['dailyLimit']);
    expect(sixth.dailyTotalUsd).toBe(2000);
  });

  it('stops a drip of many tiny transfers at the daily limit', async () => {
    let allowed = 0;
    for (let i = 0; i < 150; i++) if ((await pay(20)).verdict === 'ALLOW') allowed++;
    expect(allowed).toBe(100); // 100 × $20 = $2,000
  });

  it('is race-free: a parallel burst cannot overshoot the daily limit', async () => {
    const results = await Promise.all(Array.from({ length: 10 }, () => pay(400)));
    expect(results.filter((r) => r.verdict === 'ALLOW')).toHaveLength(5);
    expect(results.filter((r) => r.verdict === 'REQUIRE_HUMAN_APPROVAL')).toHaveLength(5);
  });

  it('uses a rolling 24h window, not a calendar day', async () => {
    for (let i = 0; i < 5; i++) await pay(400);
    clock += SPEND_WINDOW_MS - 1;
    expect((await pay(1)).verdict).toBe('REQUIRE_HUMAN_APPROVAL');
    clock += 2;
    expect((await pay(400)).verdict).toBe('ALLOW');
  });

  it('counts native value: 0.1 ETH ($300) passes, 0.2 ETH ($600) needs approval', async () => {
    expect((await engine.evaluate(tx({ to: TREASURY, value: eth(0.1) }))).txUsd).toBe(300);
    expect((await engine.evaluate(tx({ to: TREASURY, value: eth(0.2) }))).verdict).toBe('REQUIRE_HUMAN_APPROVAL');
  });

  it('values swaps by tokenIn amount', async () => {
    const r = await engine.evaluate(tx({ to: ROUTER, data: swapIn(WETH, eth(0.1)) }));
    expect(r.verdict).toBe('ALLOW');
    expect(r.txUsd).toBe(300);
  });

  it('does not double-count an ETH-paid swap whose tokenIn is WETH', async () => {
    const r = await engine.evaluate(tx({ to: ROUTER, value: eth(0.1), data: swapIn(WETH, eth(0.1)) }));
    expect(r.txUsd).toBe(300);
  });

  it('values exact-output swaps at amountInMaximum', async () => {
    const path = `0x${USDC.slice(2)}000bb8${WETH.slice(2)}` as Hex; // tokenOut ← fee ← tokenIn (reversed)
    const data = encodeFunctionData({
      abi: UNISWAP_V3_SWAP_ROUTER02_ABI,
      functionName: 'exactOutput',
      args: [{ path, recipient: AGENT, amountOut: usdc(100), amountInMaximum: eth(0.25) }],
    });
    const r = await engine.evaluate(tx({ to: ROUTER, data }));
    expect(r.txUsd).toBe(750);
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
  });

  it('cannot hide value by splitting it across multicall legs', async () => {
    const r = await engine.evaluate(tx({ to: ROUTER, data: multicall([swapIn(USDC, usdc(300)), swapIn(USDC, usdc(300))]) }));
    expect(r.txUsd).toBe(600);
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
  });

  it('sends unpriceable outflows to a human instead of valuing them at $0', async () => {
    const r = await engine.evaluate(tx({ to: UNPRICED, data: transfer(TREASURY, 10n ** 24n) }));
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(rules(r)).toContain('valuation');
  });

  it('rejected requests do not consume budget', async () => {
    await engine.evaluate(tx({ data: transfer(ATTACKER, usdc(400)) }));
    expect((await pay(1)).dailyTotalUsd).toBe(1);
  });

  it('tracks each agent separately', async () => {
    for (let i = 0; i < 5; i++) await pay(400, 'agent-a');
    expect((await pay(400, 'agent-b')).verdict).toBe('ALLOW');
  });

  it('does not double-count a re-broadcast of the same signed transaction', async () => {
    const same = tx({ data: transfer(TREASURY, usdc(400)), hash: `0x${'ab'.repeat(32)}` });
    await engine.evaluate(same);
    const again = await engine.evaluate(same);
    expect(again.verdict).toBe('ALLOW');
    expect(again.dailyTotalUsd).toBe(400);
  });

  it('counts human-approved spend toward the window', async () => {
    await engine.recordApprovedSpend('agent-a', 1900);
    expect((await pay(200)).verdict).toBe('REQUIRE_HUMAN_APPROVAL');
  });
});

// ───────────────────────────── building blocks ─────────────────────────────

describe('InMemorySpendStore', () => {
  it('drops entries older than the window', async () => {
    const store = new InMemorySpendStore();
    await store.record('a', { id: '1', usd: 5n, at: 1_000 });
    await store.record('a', { id: '2', usd: 7n, at: 2_000 });
    expect(await store.getWindowTotal('a', 2_500, 1_000)).toBe(7n);
  });

  it('reserve refuses amounts that would exceed the limit and leaves the ledger unchanged', async () => {
    const store = new InMemorySpendStore();
    expect((await store.reserve('a', { id: '1', usd: 60n, at: 0 }, 100n, 1_000)).accepted).toBe(true);
    expect((await store.reserve('a', { id: '2', usd: 41n, at: 1 }, 100n, 1_000)).accepted).toBe(false);
    expect(await store.getWindowTotal('a', 2, 1_000)).toBe(60n);
  });
});

describe('USD valuation', () => {
  it('rounds up so dust never values at $0', () => {
    expect(valueInMicroUsd(1n, 18, 3000n * 10n ** 18n)).toBe(1n);
  });
});

describe('policy config validation', () => {
  const load = (overrides: Record<string, unknown>) => () =>
    parsePolicyConfig({ agents: { x: { ...agentPolicy(), ...overrides } } });

  it('rejects a zero token price (would value infinite approvals at $0)', () => {
    expect(load({ tokens: { [USDC]: { standard: 'erc20', symbol: 'USDC', decimals: 6, priceUsd: '0' } } })).toThrow(PolicyConfigError);
  });

  it('rejects softLimitUsd above dailyLimitUsd', () => {
    expect(load({ softLimitUsd: 5000 })).toThrow(/softLimitUsd/);
  });

  it('rejects malformed addresses', () => {
    expect(load({ allowedContracts: ['0x1234'] })).toThrow(/allowedContracts\[0\]/);
  });
});
