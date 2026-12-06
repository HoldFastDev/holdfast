/**
 * Recipient constants differ between Uniswap routers. SwapRouter02 and the Universal Router read
 * address(1) as "the caller" and address(2) as "this router"; the original SwapRouter and V2
 * Router02 send to those addresses literally, so output sent there is lost. Also: V2 Router02's
 * native-currency and fee-on-transfer swaps.
 */
import { encodeFunctionData, type Address } from 'viem';
import { describe, expect, it } from 'vitest';
import { UNISWAP_V2_ROUTER_ABI, UNISWAP_V3_SWAP_ROUTER02_ABI, UNISWAP_V3_SWAP_ROUTER_ABI } from '../src/engine/abis.js';
import { parsePolicyConfig } from '../src/engine/config.js';
import { PolicyEngine, type EngineTransaction, type PolicyResult } from '../src/engine/policyEngine.js';
import { InMemorySpendStore } from '../src/engine/spendStore.js';

const AGENT: Address = '0x1111111111111111111111111111111111111111';
const TREASURY: Address = '0x2222222222222222222222222222222222222222';
const ATTACKER: Address = '0xbadbadbadbadbadbadbadbadbadbadbadbadbad0';
const USDC: Address = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const WETH: Address = '0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2';
const PEPE: Address = '0x6982508145454ce325ddbe47a25d4ec3d2311933';
const SWAP_ROUTER: Address = '0xe592427a0aece92de3edee1f18e0157c05861564'; // original V3 SwapRouter
const ROUTER02: Address = '0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45';
const V2: Address = '0x7a250d5630b4cf539739df2c5dacb4c659f2488d';
const MSG_SENDER: Address = '0x0000000000000000000000000000000000000001';
const ADDRESS_THIS: Address = '0x0000000000000000000000000000000000000002';
const ZERO: Address = '0x0000000000000000000000000000000000000000';

const usdc = (n: number): bigint => BigInt(Math.round(n * 1e6));
const eth = (n: number): bigint => BigInt(Math.round(n * 1e6)) * 10n ** 12n;
const NOW = 1_765_000_000_000;
const DEADLINE = BigInt(NOW / 1000 + 600);

const CONFIG = parsePolicyConfig({
  agents: {
    a: {
      chainId: 1,
      agentAddress: AGENT,
      allowedContracts: [USDC, WETH, SWAP_ROUTER, ROUTER02, V2],
      whitelistedSpenders: [SWAP_ROUTER, ROUTER02, V2],
      allowedRecipients: [TREASURY],
      uniswapV3Routers: [SWAP_ROUTER, ROUTER02],
      uniswapV2Routers: [V2],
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
    },
  },
});
const run = (to: Address, data: `0x${string}`, value = 0n): Promise<PolicyResult> =>
  new PolicyEngine({ config: CONFIG, spendStore: new InMemorySpendStore(), now: () => NOW }).evaluate({
    kind: 'transaction',
    agentId: 'a',
    from: AGENT,
    to,
    value,
    data,
    chainId: 1,
  } satisfies EngineTransaction);
const msgs = (r: PolicyResult) => r.findings.map((f) => f.message).join('\n');

const v1Single = (recipient: Address, amountIn = usdc(100), minOut = eth(0.033)) =>
  encodeFunctionData({
    abi: UNISWAP_V3_SWAP_ROUTER_ABI,
    functionName: 'exactInputSingle',
    args: [{ tokenIn: USDC, tokenOut: WETH, fee: 500, recipient, deadline: DEADLINE, amountIn, amountOutMinimum: minOut, sqrtPriceLimitX96: 0n }],
  });
const v1Multicall = (calls: `0x${string}`[]) => encodeFunctionData({ abi: UNISWAP_V3_SWAP_ROUTER_ABI, functionName: 'multicall', args: [calls] });
const v1Unwrap = (recipient: Address, min = eth(0.033)) => encodeFunctionData({ abi: UNISWAP_V3_SWAP_ROUTER_ABI, functionName: 'unwrapWETH9', args: [min, recipient] });
const r02Single = (recipient: Address) =>
  encodeFunctionData({
    abi: UNISWAP_V3_SWAP_ROUTER02_ABI,
    functionName: 'exactInputSingle',
    args: [{ tokenIn: USDC, tokenOut: WETH, fee: 500, recipient, amountIn: usdc(100), amountOutMinimum: eth(0.033), sqrtPriceLimitX96: 0n }],
  });

const V2ABI = UNISWAP_V2_ROUTER_ABI;
const v2 = <F extends string>(functionName: F, args: readonly unknown[]) => encodeFunctionData({ abi: V2ABI, functionName: functionName as never, args: args as never });

describe('the original SwapRouter takes address(1) and address(2) literally', () => {
  it('a swap to address(1) is refused there (but is "the caller" on SwapRouter02)', async () => {
    const lost = await run(SWAP_ROUTER, v1Single(MSG_SENDER));
    expect(lost.verdict).toBe('REJECT');
    expect(msgs(lost)).toMatch(/no recipient constants/);
    expect((await run(ROUTER02, r02Single(MSG_SENDER))).verdict).toBe('ALLOW');
  });
  it('a swap to address(2) is refused there', async () => {
    expect((await run(SWAP_ROUTER, v1Single(ADDRESS_THIS))).verdict).toBe('REJECT');
  });
  it('swap into the router, then unwrap to address(1), is refused in an original-router batch', async () => {
    const r = await run(SWAP_ROUTER, v1Multicall([v1Single(ZERO), v1Unwrap(MSG_SENDER)]));
    expect(r.verdict).toBe('REJECT');
    expect(msgs(r)).toMatch(/unwrapWETH9: this router has no recipient constants/);
  });
  it('the same batch paying the agent by address is allowed', async () => {
    const r = await run(SWAP_ROUTER, v1Multicall([v1Single(ZERO), v1Unwrap(AGENT)]));
    expect(r.verdict, msgs(r)).toBe('ALLOW');
  });
});

describe('V2 Router02', () => {
  it('takes address(1) literally', async () => {
    const r = await run(V2, v2('swapExactTokensForTokens', [usdc(100), eth(0.033), [USDC, WETH], MSG_SENDER, DEADLINE]));
    expect(r.verdict).toBe('REJECT');
    expect(msgs(r)).toMatch(/no recipient constants/);
  });
  it('ETH → tokens: allowed to the agent, refused to a stranger, floor checked', async () => {
    const ok = await run(V2, v2('swapExactETHForTokens', [usdc(297), [WETH, USDC], AGENT, DEADLINE]), eth(0.1));
    expect(ok.verdict, msgs(ok)).toBe('ALLOW');
    expect(ok.txUsd).toBe(300);
    expect((await run(V2, v2('swapExactETHForTokens', [usdc(297), [WETH, USDC], ATTACKER, DEADLINE]), eth(0.1))).verdict).toBe('REJECT');
    expect(msgs(await run(V2, v2('swapExactETHForTokens', [1n, [WETH, USDC], AGENT, DEADLINE]), eth(0.1)))).toMatch(/sandwichable/);
  });
  it('exact-output from ETH, with the refund going back to the caller', async () => {
    const r = await run(V2, v2('swapETHForExactTokens', [usdc(300), [WETH, USDC], AGENT, DEADLINE]), eth(0.1005));
    expect(r.verdict, msgs(r)).toBe('ALLOW');
  });
  it('tokens → ETH: the ETH must go to the agent', async () => {
    expect((await run(V2, v2('swapExactTokensForETH', [usdc(100), eth(0.033), [USDC, WETH], AGENT, DEADLINE]))).verdict).toBe('ALLOW');
    expect((await run(V2, v2('swapExactTokensForETH', [usdc(100), eth(0.033), [USDC, WETH], ATTACKER, DEADLINE]))).verdict).toBe('REJECT');
    expect((await run(V2, v2('swapTokensForExactETH', [eth(0.01), usdc(300), [USDC, WETH], AGENT, DEADLINE]))).verdict).toBe('REJECT'); // overpays
  });
  it('fee-on-transfer variants are decoded like the rest', async () => {
    expect((await run(V2, v2('swapExactTokensForTokensSupportingFeeOnTransferTokens', [usdc(100), eth(0.033), [USDC, WETH], ATTACKER, DEADLINE]))).verdict).toBe('REJECT');
    expect((await run(V2, v2('swapExactETHForTokensSupportingFeeOnTransferTokens', [1n, [WETH, PEPE], AGENT, DEADLINE]), eth(0.1))).verdict).toBe('REJECT');
    const ok = await run(V2, v2('swapExactTokensForETHSupportingFeeOnTransferTokens', [usdc(100), eth(0.033), [USDC, WETH], AGENT, DEADLINE]));
    expect(ok.verdict, msgs(ok)).toBe('ALLOW');
  });
  it('an ETH swap whose path does not start with WETH is refused', async () => {
    const r = await run(V2, v2('swapExactETHForTokens', [1n, [USDC, WETH], AGENT, DEADLINE]), eth(0.1));
    expect(r.verdict).toBe('REJECT');
    expect(msgs(r)).toMatch(/wrapped native/);
  });
});
