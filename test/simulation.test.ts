import { encodeAbiParameters, encodeFunctionData, getAddress, toEventSelector, type Address, type Hex } from 'viem';
import { beforeEach, describe, expect, it } from 'vitest';
import { ERC20_ABI, UNISWAP_V3_SWAP_ROUTER02_ABI } from '../src/engine/abis.js';
import { parsePolicyConfig, UNISWAP_V3_FACTORY, UNISWAP_V3_POOL_INIT_CODE_HASH } from '../src/engine/config.js';
import { PolicyEngine, type EngineTransaction, type PolicyResult } from '../src/engine/policyEngine.js';
import { assessSimulation } from '../src/engine/simulationPolicy.js';
import {
  createSimulationProvider,
  resolveSimulationSettings,
  RpcSimulationProvider,
  SimulationConfigError,
  SimulationUnavailableError,
  TenderlySimulationProvider,
  type AssetTransfer,
  type SimulationProvider,
  type SimulationRequest,
  type SimulationResult,
} from '../src/engine/simulator.js';
import { InMemorySpendStore } from '../src/engine/spendStore.js';
import { parseV3Path, uniswapV3PoolAddress } from '../src/engine/uniswap.js';

// ───────────────────────────── fixtures ─────────────────────────────

const AGENT: Address = '0x1111111111111111111111111111111111111111';
const TREASURY: Address = '0x2222222222222222222222222222222222222222';
const ATTACKER: Address = '0xbadbadbadbadbadbadbadbadbadbadbadbadbad0';
const VAULT_PROXY: Address = '0x7777777777777777777777777777777777777777';
const USDC: Address = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const WETH: Address = '0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2';
const ROUTER: Address = '0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45';
const PERMIT2: Address = '0x000000000022d473030f116ddee9f6b43ac78ba3';
const SHITCOIN: Address = '0x9999999999999999999999999999999999999999';
const ZERO: Address = '0x0000000000000000000000000000000000000000';
const ROUTER_SELF: Address = '0x0000000000000000000000000000000000000002';

/** The real USDC/WETH 0.3% pool, derived the same way the engine does. */
const POOL_3000 = uniswapV3PoolAddress(UNISWAP_V3_FACTORY, UNISWAP_V3_POOL_INIT_CODE_HASH, USDC, WETH, 3000) as Address;
const POOL_500 = uniswapV3PoolAddress(UNISWAP_V3_FACTORY, UNISWAP_V3_POOL_INIT_CODE_HASH, USDC, WETH, 500) as Address;

const usdc = (n: number): bigint => BigInt(Math.round(n * 1e6));
const eth = (n: number): bigint => BigInt(Math.round(n * 1e6)) * 10n ** 12n;

function agentPolicy(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    chainId: 1,
    agentAddress: AGENT,
    allowedContracts: [USDC, WETH, ROUTER, PERMIT2, VAULT_PROXY, TREASURY],
    whitelistedSpenders: [ROUTER, PERMIT2],
    allowedRecipients: [TREASURY],
    uniswapV3Routers: [ROUTER],
    wrappedNative: WETH,
    nativeUsdPrice: '3000',
    tokens: {
      [USDC]: { standard: 'erc20', symbol: 'USDC', decimals: 6, priceUsd: '1' },
      [WETH]: { standard: 'erc20', symbol: 'WETH', decimals: 18, priceUsd: '3000' },
    },
    maxSingleApprovalUsd: 1000,
    softLimitUsd: 500,
    dailyLimitUsd: 2000,
    maxSlippageBps: 150,
    maxSingleTxUsd: 250,
    // These suites test other rules with swaps that set no floor; the floor check has its own tests.
    enforceMinOutput: false,
    ...overrides,
  };
}

const CONFIG = parsePolicyConfig({
  agents: { 'agent-a': agentPolicy(), 'agent-tight': agentPolicy({ maxSingleTxUsd: 5 }) },
});

class MockSimulator implements SimulationProvider {
  readonly name = 'mock';
  readonly requests: SimulationRequest[] = [];
  constructor(private readonly respond: (req: SimulationRequest) => SimulationResult | Promise<SimulationResult>) {}
  async simulate(req: SimulationRequest): Promise<SimulationResult> {
    this.requests.push(req);
    return this.respond(req);
  }
}

function t(standard: AssetTransfer['standard'], token: Address | null, from: Address, to: Address, amount: bigint): AssetTransfer {
  return { standard, token, from, to, amount, tokenId: null, symbol: null, decimals: null };
}
const ok = (...transfers: AssetTransfer[]): SimulationResult => ({ status: 'success', provider: 'mock', transfers });

let clock: number;
beforeEach(() => {
  clock = 1_765_000_000_000;
});

function engineWith(sim: SimulationProvider | null): PolicyEngine {
  return new PolicyEngine({ config: CONFIG, spendStore: new InMemorySpendStore(), simulator: sim, now: () => clock });
}

function tx(overrides: Partial<EngineTransaction> = {}): EngineTransaction {
  return { kind: 'transaction', agentId: 'agent-a', from: AGENT, to: USDC, value: 0n, data: '0x', chainId: 1, ...overrides };
}

/** exactInputSingle USDC → WETH on the 0.3% pool, output to the agent. */
function swapUsdcForWeth(amountIn: bigint, recipient: Address = AGENT): EngineTransaction {
  const data = encodeFunctionData({
    abi: UNISWAP_V3_SWAP_ROUTER02_ABI,
    functionName: 'exactInputSingle',
    args: [{ tokenIn: USDC, tokenOut: WETH, fee: 3000, recipient, amountIn, amountOutMinimum: 1n, sqrtPriceLimitX96: 0n }],
  });
  return tx({ to: ROUTER, data });
}

/** Simulated legs of that swap: USDC agent → pool, WETH pool → agent. */
const swapLegs = (usdcIn: number, wethOut: number): AssetTransfer[] => [
  t('erc20', USDC, AGENT, POOL_3000, usdc(usdcIn)),
  t('erc20', WETH, POOL_3000, AGENT, eth(wethOut)),
];

const rules = (r: PolicyResult) => r.findings.map((f) => f.rule);

// ───────────────────────────── (a) clean swap ─────────────────────────────

describe('(a) clean Uniswap swap within slippage', () => {
  it('allows a $400 USDC→WETH swap losing 0.85% (pool fee + impact)', async () => {
    const sim = new MockSimulator(() => ok(...swapLegs(400, 0.1322))); // $396.60 back
    const r = await engineWith(sim).evaluate(swapUsdcForWeth(usdc(400)));

    expect(r.verdict).toBe('ALLOW');
    expect(r.simulation).toMatchObject({ provider: 'mock', status: 'success', isTrade: true, usdOut: 400, usdIn: 396.6, lossBps: 85 });
    expect(r.simulationSummary).toEqual([
      { asset: 'USDC', token: getAddress(USDC), standard: 'erc20', delta: '-400', rawDelta: '-400000000', usdValue: -400, counterparty: getAddress(POOL_3000) },
      { asset: 'WETH', token: getAddress(WETH), standard: 'erc20', delta: '+0.1322', rawDelta: '+132200000000000000', usdValue: 396.6, counterparty: getAddress(POOL_3000) },
    ]);
    expect(r.dailyTotalUsd).toBe(400);
  });

  it('accepts payment to the exact pool the calldata routes through (derived offline via CREATE2)', () => {
    expect(POOL_500).toBe('0x88e6a0c2ddd26feeb64f039a2c41296fcb3f5640'); // canonical USDC/WETH 0.05% pool
    expect(POOL_3000).toBe('0x8ad599c3a0ff1de082011efddc58f1908eb6e6d8'); // canonical USDC/WETH 0.3% pool
  });

  it('allows swap → router → unwrapWETH9 → ETH back to the agent (WETH burned at 0x0)', async () => {
    const unwrap = encodeFunctionData({ abi: UNISWAP_V3_SWAP_ROUTER02_ABI, functionName: 'unwrapWETH9', args: [1n, AGENT] });
    const swap = encodeFunctionData({
      abi: UNISWAP_V3_SWAP_ROUTER02_ABI,
      functionName: 'exactInputSingle',
      args: [{ tokenIn: USDC, tokenOut: WETH, fee: 3000, recipient: ROUTER_SELF, amountIn: usdc(400), amountOutMinimum: 1n, sqrtPriceLimitX96: 0n }],
    });
    const data = encodeFunctionData({ abi: UNISWAP_V3_SWAP_ROUTER02_ABI, functionName: 'multicall', args: [[swap, unwrap]] });
    const sim = new MockSimulator(() =>
      ok(
        t('erc20', USDC, AGENT, POOL_3000, usdc(400)),
        t('erc20', WETH, POOL_3000, ROUTER, eth(0.1325)),
        t('erc20', WETH, ROUTER, ZERO, eth(0.1325)),
        t('native', null, ROUTER, AGENT, eth(0.1325)),
      ),
    );
    const r = await engineWith(sim).evaluate(tx({ to: ROUTER, data }));
    expect(r.verdict).toBe('ALLOW');
    expect(r.simulationSummary.map((e) => `${e.delta} ${e.asset}`)).toEqual(['-400 USDC', '+0.1325 ETH']);
  });
});

// ───────────────────────────── (b) sandwich / slippage ─────────────────────────────

describe('(b) sandwiched / high-slippage swap', () => {
  it('blocks a 2.05% loss with the exact breakdown', async () => {
    const sim = new MockSimulator(() => ok(...swapLegs(400, 0.1306))); // $391.80 back
    const r = await engineWith(sim).evaluate(swapUsdcForWeth(usdc(400)));

    expect(r.verdict).toBe('BLOCK_CRITICAL');
    expect(rules(r)).toEqual(['slippage']);
    expect(r.findings[0]?.message).toBe(
      'Simulated net loss $8.20 (205 bps) exceeds maxSlippageBps 150: sent 400 USDC ($400.00); received 0.1306 WETH ($391.80)',
    );
    expect(r.simulation).toMatchObject({ netLossUsd: 8.2, lossBps: 205 });
    expect(r.dailyTotalUsd).toBe(0); // blocked requests never consume budget
  });

  it('draws the line at maxSlippageBps: 1.6% blocked, 1.4% allowed', async () => {
    const at = async (wethOut: number) =>
      (await engineWith(new MockSimulator(() => ok(...swapLegs(400, wethOut)))).evaluate(swapUsdcForWeth(usdc(400)))).verdict;
    expect(await at(0.1312)).toBe('BLOCK_CRITICAL'); // $393.60 → 1.60%
    expect(await at(0.13147)).toBe('ALLOW'); //        $394.41 → 1.40%
  });

  it('blocks on absolute loss over maxSingleTxUsd even when within bps', async () => {
    const sim = new MockSimulator(() => ok(...swapLegs(400, 0.13147))); // $5.59 loss, 1.40%
    const r = await engineWith(sim).evaluate({ ...swapUsdcForWeth(usdc(400)), agentId: 'agent-tight' });
    expect(r.verdict).toBe('BLOCK_CRITICAL');
    expect(r.findings[0]?.message).toMatch(/maxSingleTxUsd \$5\.00/);
  });

  it('blocks a swap that pays the pool but returns nothing (honeypot / output stolen)', async () => {
    const sim = new MockSimulator(() => ok(t('erc20', USDC, AGENT, POOL_3000, usdc(400))));
    const r = await engineWith(sim).evaluate(swapUsdcForWeth(usdc(400)));
    expect(r.verdict).toBe('BLOCK_CRITICAL');
    expect(r.simulation?.lossBps).toBe(10000);
  });

  it('sends a trade into an unpriced token to a human instead of guessing slippage', async () => {
    const sim = new MockSimulator(() => ok(t('erc20', USDC, AGENT, POOL_3000, usdc(100)), t('erc20', SHITCOIN, POOL_3000, AGENT, 10n ** 24n)));
    const r = await engineWith(sim).evaluate(swapUsdcForWeth(usdc(100)));
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(r.findings[0]?.message).toMatch(/no configured price/);
  });
});

// ───────────────────────────── (c) hidden drain ─────────────────────────────

describe('(c) drain via internal call from a whitelisted contract', () => {
  it('blocks a whitelisted proxy that pulls USDC to an attacker inside deposit()', async () => {
    const deposit = `0xb6b55f25${usdc(100).toString(16).padStart(64, '0')}` as Hex; // deposit(uint256)
    const sim = new MockSimulator(() =>
      ok(
        t('erc20', USDC, AGENT, VAULT_PROXY, usdc(100)), // the advertised deposit
        t('erc20', USDC, AGENT, ATTACKER, usdc(50_000)), // transferFrom via an old unlimited approval
      ),
    );
    const r = await engineWith(sim).evaluate(tx({ to: VAULT_PROXY, data: deposit }));

    expect(r.verdict).toBe('BLOCK_CRITICAL'); // static said "human review"; simulation escalates
    expect(rules(r)).toContain('unauthorizedRecipient');
    expect(r.findings.find((f) => f.rule === 'unauthorizedRecipient')?.message).toBe(
      `50000 USDC ($50000.00) leaves the agent wallet to unauthorized address ${getAddress(ATTACKER)}`,
    );
    expect(r.simulationSummary.map((e) => e.counterparty)).toEqual([getAddress(VAULT_PROXY), getAddress(ATTACKER)]);
  });

  it('blocks even when the calldata decodes as a perfectly clean swap (compromised router)', async () => {
    const sim = new MockSimulator(() => ok(...swapLegs(400, 0.1322), t('erc20', WETH, AGENT, ATTACKER, eth(5))));
    const r = await engineWith(sim).evaluate(swapUsdcForWeth(usdc(400)));
    expect(r.verdict).toBe('BLOCK_CRITICAL');
    expect(rules(r)).toEqual(['unauthorizedRecipient']);
  });

  it('only the pool the calldata names is authorised: paying a different pool is blocked', async () => {
    const sim = new MockSimulator(() => ok(t('erc20', USDC, AGENT, POOL_500, usdc(400)), t('erc20', WETH, POOL_500, AGENT, eth(0.1322))));
    const r = await engineWith(sim).evaluate(swapUsdcForWeth(usdc(400))); // calldata says fee 3000
    expect(r.verdict).toBe('BLOCK_CRITICAL');
  });

  it('allows burns to the zero address (WETH unwrap) and counts them as value out', () => {
    const a = assessSimulation(ok(t('erc20', WETH, AGENT, ZERO, eth(1)), t('native', null, WETH, AGENT, eth(1))), {
      policy: CONFIG.get('agent-a')!,
      agent: AGENT,
      swapPools: new Set(),
      decodedSwap: false,
    });
    expect(a.findings).toEqual([]);
    expect(a.report).toMatchObject({ isTrade: true, usdOut: 3000, usdIn: 3000, netLossUsd: 0 });
  });
});

// ───────────────────────────── (d) revert ─────────────────────────────

describe('(d) reverting transaction', () => {
  it('blocks with the revert reason and consumes no budget', async () => {
    const sim = new MockSimulator(() => ({ status: 'reverted', provider: 'mock', revertReason: 'STF' }));
    const r = await engineWith(sim).evaluate(swapUsdcForWeth(usdc(400)));
    expect(r.verdict).toBe('BLOCK_CRITICAL');
    expect(r.findings).toEqual([{ rule: 'revert', verdict: 'BLOCK_CRITICAL', message: 'Simulated transaction reverts: STF' }]);
    expect(r.simulation?.revertReason).toBe('STF');
    expect(r.dailyTotalUsd).toBe(0);
  });

  it('a revert outranks a pending human review (never ask the owner to approve a dead tx)', async () => {
    const sim = new MockSimulator(() => ({ status: 'reverted', provider: 'mock', revertReason: 'ERC20: transfer amount exceeds balance' }));
    const r = await engineWith(sim).evaluate(tx({ data: encodeFunctionData({ abi: ERC20_ABI, functionName: 'transfer', args: [TREASURY, usdc(600)] }) }));
    expect(r.verdict).toBe('BLOCK_CRITICAL');
  });
});

// ───────────────────────────── pipeline ─────────────────────────────

describe('simulation in the pipeline', () => {
  const pay = (amount: bigint) => tx({ data: encodeFunctionData({ abi: ERC20_ABI, functionName: 'transfer', args: [TREASURY, amount] }) });

  it('runs before human escalation so the owner sees exact balance changes', async () => {
    const sim = new MockSimulator(() => ok(t('erc20', USDC, AGENT, TREASURY, usdc(600))));
    const r = await engineWith(sim).evaluate(pay(usdc(600)));
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(rules(r)).toEqual(['softLimit']);
    expect(r.simulationSummary).toEqual([
      { asset: 'USDC', token: getAddress(USDC), standard: 'erc20', delta: '-600', rawDelta: '-600000000', usdValue: -600, counterparty: getAddress(TREASURY) },
    ]);
  });

  it('does not simulate requests static rules already rejected', async () => {
    const sim = new MockSimulator(() => ok());
    await engineWith(sim).evaluate(tx({ data: encodeFunctionData({ abi: ERC20_ABI, functionName: 'transfer', args: [ATTACKER, 1n] }) }));
    expect(sim.requests).toHaveLength(0);
  });

  it('does not simulate typed-data signatures', async () => {
    const sim = new MockSimulator(() => ok());
    await engineWith(sim).evaluate({
      kind: 'typedData',
      agentId: 'agent-a',
      from: AGENT,
      to: USDC,
      chainId: 1,
      data: { types: {}, primaryType: 'Permit', domain: { chainId: 1 }, message: { spender: ROUTER, value: '1' } },
    });
    expect(sim.requests).toHaveLength(0);
  });

  it('passes chainId and the wrapped-native token to the simulator', async () => {
    const sim = new MockSimulator(() => ok(t('erc20', USDC, AGENT, TREASURY, usdc(1))));
    await engineWith(sim).evaluate(pay(usdc(1)));
    expect(sim.requests[0]).toMatchObject({ chainId: 1, from: AGENT, to: USDC, wrappedNative: getAddress(WETH) });
  });

  it('counts the larger of decoded and simulated outflow toward spend limits', async () => {
    const sim = new MockSimulator(() => ok(t('erc20', USDC, AGENT, TREASURY, usdc(600)))); // token takes more than calldata says
    const r = await engineWith(sim).evaluate(pay(usdc(100)));
    expect(r.txUsd).toBe(600);
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
  });

  it('fails closed to a human when the simulator is down', async () => {
    const sim = new MockSimulator(() => Promise.reject(new SimulationUnavailableError('Tenderly timed out')));
    const r = await engineWith(sim).evaluate(pay(usdc(10)));
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(r.simulation?.status).toBe('unavailable');
    expect(r.dailyTotalUsd).toBe(0);
  });

  it('sends revert-only (eth_call) simulations to a human', async () => {
    const sim = new MockSimulator(() => ({ status: 'incomplete', provider: 'rpc:eth_call', reason: 'no diffs' }));
    expect((await engineWith(sim).evaluate(pay(usdc(10)))).verdict).toBe('REQUIRE_HUMAN_APPROVAL');
  });

  it('SIMULATION_MODE=off: no simulator, no network, empty summary', async () => {
    const r = await engineWith(null).evaluate(pay(usdc(10)));
    expect(r.verdict).toBe('ALLOW');
    expect(r.simulation).toBeNull();
    expect(r.simulationSummary).toEqual([]);
  });
});

// ───────────────────────────── providers (fake transport, no network) ─────────────────────────────

const TRANSFER = toEventSelector('Transfer(address,address,uint256)');
const DEPOSIT = toEventSelector('Deposit(address,uint256)');
const topic = (a: Address) => `0x${a.slice(2).toLowerCase().padStart(64, '0')}`;
const word = (n: bigint) => `0x${n.toString(16).padStart(64, '0')}`;
const errorString = (reason: string) =>
  `0x08c379a0${encodeAbiParameters([{ type: 'string' }], [reason]).slice(2)}` as Hex;

const REQ: SimulationRequest = { chainId: 1, from: AGENT, to: ROUTER, value: eth(0.1), data: '0x1234', wrappedNative: WETH };

function jsonRpcServer(handlers: Record<string, (params: any[]) => object>) {
  const calls: string[] = [];
  const bodies: any[] = [];
  const fetchImpl = async (_url: string, init: RequestInit): Promise<Response> => {
    const req = JSON.parse(String(init.body));
    calls.push(req.method);
    bodies.push(req);
    const handler = handlers[req.method];
    const payload = handler ? handler(req.params) : { error: { code: -32601, message: `the method ${req.method} does not exist/is not available` } };
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: req.id, ...payload }), { status: 200 });
  };
  return { fetchImpl, calls, bodies };
}

const norm = (ts: AssetTransfer[]) => ts.map((x) => `${x.standard}:${x.token ?? '-'}:${x.from}>${x.to}:${x.amount}${x.tokenId === null ? '' : `#${x.tokenId}`}`.toLowerCase());

describe('RpcSimulationProvider', () => {
  it('eth_simulateV1: parses native pseudo-logs, ERC-20/721 transfers and WETH deposits', async () => {
    const server = jsonRpcServer({
      eth_simulateV1: () => ({
        result: [
          {
            calls: [
              {
                status: '0x1',
                returnData: '0x',
                logs: [
                  { address: '0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee', topics: [TRANSFER, topic(AGENT), topic(ROUTER)], data: word(eth(0.1)) },
                  { address: WETH, topics: [DEPOSIT, topic(ROUTER)], data: word(eth(0.1)) },
                  { address: USDC, topics: [TRANSFER, topic(POOL_3000), topic(AGENT)], data: word(usdc(300)) },
                  { address: SHITCOIN, topics: [TRANSFER, topic(AGENT), topic(ATTACKER), word(7n)], data: '0x' },
                  { address: SHITCOIN, topics: [DEPOSIT, topic(AGENT)], data: word(1n) }, // not WETH: ignored
                ],
              },
            ],
          },
        ],
      }),
    });
    const provider = new RpcSimulationProvider({ url: 'http://node', timeoutMs: 1000, fetch: server.fetchImpl });
    const r = await provider.simulate(REQ);

    expect(r.status).toBe('success');
    expect(norm((r as Extract<SimulationResult, { status: 'success' }>).transfers)).toEqual(
      norm([
        t('native', null, AGENT, ROUTER, eth(0.1)),
        t('erc20', WETH, ZERO, ROUTER, eth(0.1)),
        t('erc20', USDC, POOL_3000, AGENT, usdc(300)),
        { ...t('erc721', SHITCOIN, AGENT, ATTACKER, 1n), tokenId: 7n },
      ]),
    );
    expect(server.bodies[0].params[0]).toMatchObject({ traceTransfers: true, validation: false });
    expect(server.bodies[0].params[0].blockStateCalls[0].calls[0].value).toBe('0x16345785d8a0000');
  });

  it('eth_simulateV1: decodes Error(string) revert data', async () => {
    const server = jsonRpcServer({
      eth_simulateV1: () => ({ result: [{ calls: [{ status: '0x0', returnData: '0x', logs: [], error: { code: 3, message: 'execution reverted', data: errorString('STF') } }] }] }),
    });
    const r = await new RpcSimulationProvider({ url: 'http://node', timeoutMs: 1000, fetch: server.fetchImpl }).simulate(REQ);
    expect(r).toEqual({ status: 'reverted', provider: 'rpc:eth_simulateV1', revertReason: 'STF' });
  });

  it('falls back to debug_traceCall, ignores reverted sub-calls, and remembers the method', async () => {
    const frame = {
      type: 'CALL',
      from: AGENT,
      to: ROUTER,
      value: '0x0',
      logs: [{ address: USDC, topics: [TRANSFER, topic(AGENT), topic(POOL_3000)], data: word(usdc(400)) }],
      calls: [
        { type: 'CALL', from: ROUTER, to: AGENT, value: `0x${eth(0.13).toString(16)}` },
        { type: 'DELEGATECALL', from: ROUTER, to: SHITCOIN, value: `0x${eth(9).toString(16)}` }, // not a transfer
        {
          type: 'CALL',
          from: ROUTER,
          to: ATTACKER,
          value: `0x${eth(1).toString(16)}`,
          error: 'execution reverted',
          logs: [{ address: USDC, topics: [TRANSFER, topic(AGENT), topic(ATTACKER)], data: word(usdc(1)) }],
        },
      ],
    };
    const server = jsonRpcServer({ debug_traceCall: () => ({ result: frame }) });
    const provider = new RpcSimulationProvider({ url: 'http://node', timeoutMs: 1000, fetch: server.fetchImpl });

    const r = await provider.simulate(REQ);
    expect(norm((r as Extract<SimulationResult, { status: 'success' }>).transfers)).toEqual(
      norm([t('native', null, ROUTER, AGENT, eth(0.13)), t('erc20', USDC, AGENT, POOL_3000, usdc(400))]),
    );
    expect(server.calls).toEqual(['eth_simulateV1', 'debug_traceCall']);
    await provider.simulate(REQ);
    expect(server.calls).toEqual(['eth_simulateV1', 'debug_traceCall', 'debug_traceCall']);
  });

  it('falls back to alchemy_simulateAssetChanges and keeps only TRANSFER changes', async () => {
    const server = jsonRpcServer({
      alchemy_simulateAssetChanges: () => ({
        result: {
          changes: [
            { assetType: 'NATIVE', changeType: 'TRANSFER', from: AGENT, to: ROUTER, rawAmount: '100000000000000000', contractAddress: null, tokenId: null },
            { assetType: 'ERC20', changeType: 'TRANSFER', from: POOL_3000, to: AGENT, rawAmount: '300000000', contractAddress: USDC, symbol: 'USDC', decimals: 6 },
            { assetType: 'ERC20', changeType: 'APPROVE', from: AGENT, to: ROUTER, rawAmount: '1', contractAddress: USDC },
            { assetType: 'ERC721', changeType: 'TRANSFER', from: AGENT, to: ATTACKER, contractAddress: SHITCOIN, tokenId: '0x2a' },
          ],
          gasUsed: '0x1',
          error: null,
        },
      }),
    });
    const r = await new RpcSimulationProvider({ url: 'http://node', timeoutMs: 1000, fetch: server.fetchImpl }).simulate(REQ);
    expect(norm((r as Extract<SimulationResult, { status: 'success' }>).transfers)).toEqual(
      norm([
        t('native', null, AGENT, ROUTER, eth(0.1)),
        t('erc20', USDC, POOL_3000, AGENT, usdc(300)),
        { ...t('erc721', SHITCOIN, AGENT, ATTACKER, 1n), tokenId: 42n },
      ]),
    );
    expect(server.calls).toEqual(['eth_simulateV1', 'debug_traceCall', 'alchemy_simulateAssetChanges']);
  });

  it('falls back to eth_call: detects reverts, but reports balance diffs as incomplete', async () => {
    const reverting = jsonRpcServer({ eth_call: () => ({ error: { code: 3, message: 'execution reverted', data: errorString('Too little received') } }) });
    expect(await new RpcSimulationProvider({ url: 'http://n', timeoutMs: 1000, fetch: reverting.fetchImpl }).simulate(REQ)).toEqual({
      status: 'reverted',
      provider: 'rpc:eth_call',
      revertReason: 'Too little received',
    });
    const fine = jsonRpcServer({ eth_call: () => ({ result: '0x' }) });
    expect((await new RpcSimulationProvider({ url: 'http://n', timeoutMs: 1000, fetch: fine.fetchImpl }).simulate(REQ)).status).toBe('incomplete');
  });

  it('treats other RPC errors as "unavailable", not as a pass', async () => {
    const server = jsonRpcServer({ eth_simulateV1: () => ({ error: { code: -32005, message: 'rate limit exceeded' } }) });
    const provider = new RpcSimulationProvider({ url: 'http://n', timeoutMs: 1000, fetch: server.fetchImpl });
    await expect(provider.simulate(REQ)).rejects.toThrow(SimulationUnavailableError);
  });
});

describe('TenderlySimulationProvider', () => {
  const KEY = 'tenderly-secret-key';
  function tenderly(status: number, body: object) {
    const seen: { url: string; headers: Record<string, string>; body: any }[] = [];
    const fetchImpl = async (url: string, init: RequestInit): Promise<Response> => {
      seen.push({ url, headers: init.headers as Record<string, string>, body: JSON.parse(String(init.body)) });
      return new Response(JSON.stringify(body), { status });
    };
    const provider = new TenderlySimulationProvider({ account: 'acme', project: 'agents', accessKey: KEY, timeoutMs: 1000, fetch: fetchImpl });
    return { provider, seen };
  }

  it('maps asset_changes (native, ERC-20, ERC-721, mint) and sends a non-persisted simulation', async () => {
    const { provider, seen } = tenderly(200, {
      transaction: {
        status: true,
        transaction_info: {
          asset_changes: [
            { token_info: { standard: 'NativeCurrency', type: 'Native', symbol: 'ETH', decimals: 18 }, type: 'Transfer', from: AGENT, to: ROUTER, raw_amount: '100000000000000000' },
            { token_info: { standard: 'ERC20', type: 'Fungible', contract_address: USDC, symbol: 'usdc', decimals: 6 }, type: 'Transfer', from: POOL_3000, to: AGENT, raw_amount: '300000000' },
            { token_info: { standard: 'ERC721', type: 'NonFungible', contract_address: SHITCOIN }, type: 'Transfer', from: AGENT, to: ATTACKER, token_id: '7' },
            { token_info: { standard: 'ERC20', type: 'Fungible', contract_address: WETH }, type: 'Mint', to: ROUTER, raw_amount: '5' },
          ],
        },
      },
    });
    const r = await provider.simulate(REQ);
    expect(norm((r as Extract<SimulationResult, { status: 'success' }>).transfers)).toEqual(
      norm([
        t('native', null, AGENT, ROUTER, eth(0.1)),
        t('erc20', USDC, POOL_3000, AGENT, usdc(300)),
        { ...t('erc721', SHITCOIN, AGENT, ATTACKER, 1n), tokenId: 7n },
        t('erc20', WETH, ZERO, ROUTER, 5n),
      ]),
    );
    expect(seen[0]?.url).toBe('https://api.tenderly.co/api/v1/account/acme/project/agents/simulate');
    expect(seen[0]?.headers['X-Access-Key']).toBe(KEY);
    expect(seen[0]?.body).toMatchObject({ network_id: '1', from: AGENT, to: ROUTER, input: '0x1234', value: '100000000000000000', save: false });
  });

  it('reports reverts with the decoded reason, falling back to the generic message', async () => {
    const decoded = tenderly(200, { transaction: { status: false, error_message: 'execution reverted', transaction_info: { call_trace: { error_reason: 'STF' } } } });
    expect(await decoded.provider.simulate(REQ)).toEqual({ status: 'reverted', provider: 'tenderly', revertReason: 'STF' });
    const generic = tenderly(200, { transaction: { status: false, error_message: 'out of gas', transaction_info: {} } });
    expect(await generic.provider.simulate(REQ)).toEqual({ status: 'reverted', provider: 'tenderly', revertReason: 'out of gas' });
  });

  it('turns HTTP errors into "unavailable" without leaking the access key', async () => {
    const { provider } = tenderly(401, { error: { message: 'invalid access key' } });
    let caught: unknown;
    try {
      await provider.simulate(REQ);
    } catch (err) {
      caught = err;
    }
    expect(caught instanceof SimulationUnavailableError).toBe(true);
    expect(String((caught as Error).message).includes(KEY)).toBe(false);
  });
});

describe('simulation settings', () => {
  const UP = 'https://eth.example/v2/key';
  const TENDERLY = { TENDERLY_ACCOUNT: 'a', TENDERLY_PROJECT: 'p', TENDERLY_ACCESS_KEY: 'k' };

  it('defaults to tenderly when all Tenderly credentials are present', () => {
    expect(resolveSimulationSettings(TENDERLY, UP).mode).toBe('tenderly');
  });

  it('defaults to rpc against the upstream otherwise', () => {
    expect(resolveSimulationSettings({}, UP)).toEqual({ mode: 'rpc', rpcUrl: UP, method: null, timeoutMs: 10_000 });
  });

  it('honours an explicit mode over credentials, including off', () => {
    expect(resolveSimulationSettings({ ...TENDERLY, SIMULATION_MODE: 'rpc' }, UP).mode).toBe('rpc');
    const off = resolveSimulationSettings({ SIMULATION_MODE: 'off' }, UP);
    expect(off).toEqual({ mode: 'off' });
    expect(createSimulationProvider(off)).toBeNull();
  });

  it('rejects tenderly mode without credentials, unknown modes and unknown RPC methods', () => {
    expect(() => resolveSimulationSettings({ SIMULATION_MODE: 'tenderly', TENDERLY_ACCOUNT: 'a' }, UP)).toThrow(SimulationConfigError);
    expect(() => resolveSimulationSettings({ SIMULATION_MODE: 'yolo' }, UP)).toThrow(SimulationConfigError);
    expect(() => resolveSimulationSettings({ SIMULATION_RPC_METHOD: 'eth_magic' }, UP)).toThrow(SimulationConfigError);
  });
});

describe('uniswap helpers', () => {
  it('parses multi-hop V3 paths', () => {
    const path = `0x${USDC.slice(2)}0001f4${WETH.slice(2)}000bb8${SHITCOIN.slice(2)}`;
    expect(parseV3Path(path)).toEqual([
      { tokenA: USDC, fee: 500, tokenB: WETH },
      { tokenA: WETH, fee: 3000, tokenB: SHITCOIN },
    ]);
    expect(parseV3Path('0x1234')).toBeNull();
  });
});

describe('agent wallet with code (EIP-7702 delegation)', () => {
  const SWEEPER: Address = '0x8a67b5020ee254ef48e3b6a04927f39baf7e408a';
  const pay = () => tx({ data: encodeFunctionData({ abi: ERC20_ABI, functionName: 'transfer', args: [TREASURY, usdc(10)] }) });
  class CodeSimulator extends MockSimulator {
    constructor(private readonly code: () => Promise<Hex>) {
      super(() => ok(t('erc20', USDC, AGENT, TREASURY, usdc(10))));
    }
    getCode(): Promise<Hex> {
      return this.code();
    }
  }

  it('a delegated agent wallet is blocked with the delegate named, before anything is simulated', async () => {
    const sim = new CodeSimulator(async () => `0xef0100${SWEEPER.slice(2)}`);
    const r = await engineWith(sim).evaluate(pay());
    expect(r.verdict).toBe('BLOCK_CRITICAL');
    expect(rules(r)).toEqual(['agentCode']);
    expect(r.findings[0]!.message).toContain(getAddress(SWEEPER));
    expect(sim.requests).toHaveLength(0);
  });

  it('any other code on the agent address is blocked too', async () => {
    expect((await engineWith(new CodeSimulator(async () => '0x6080604052')).evaluate(pay())).verdict).toBe('BLOCK_CRITICAL');
  });

  it('a plain account goes on to simulation as usual', async () => {
    const sim = new CodeSimulator(async () => '0x');
    expect((await engineWith(sim).evaluate(pay())).verdict).toBe('ALLOW');
    expect(sim.requests).toHaveLength(1);
  });

  it('if the code cannot be read, a human decides', async () => {
    const r = await engineWith(new CodeSimulator(async () => Promise.reject(new SimulationUnavailableError('down')))).evaluate(pay());
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(rules(r)).toEqual(['simulation']);
  });

  it('RpcSimulationProvider reads the code with eth_getCode', async () => {
    const server = jsonRpcServer({ eth_getCode: () => ({ result: `0xEF0100${SWEEPER.slice(2)}` }) });
    const p = new RpcSimulationProvider({ url: 'http://node', timeoutMs: 1000, fetch: server.fetchImpl });
    expect(await p.getCode(AGENT)).toBe(`0xef0100${SWEEPER.slice(2)}`);
    expect(server.calls).toEqual(['eth_getCode']);
  });
});
