/**
 * Red-team regression suite. Threat model: the attacker fully controls the agent's prompt,
 * so every byte of every request is hostile. Each test is one attack that must be blocked.
 */
import { createHash } from 'node:crypto';
import { encodeFunctionData, getAddress, type Address, type Hex } from 'viem';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  ERC20_ABI,
  PERMIT2_ABI,
  UNISWAP_V2_ROUTER_ABI,
  UNISWAP_V3_SWAP_ROUTER02_ABI,
  UNIVERSAL_ROUTER_ABI,
} from '../src/engine/abis.js';
import { ApprovalQueue, type HoldInput } from '../src/engine/approvalQueue.js';
import { ApprovalService } from '../src/engine/approvalService.js';
import { InMemoryCircuitBreaker } from '../src/engine/circuitBreaker.js';
import {
  parsePolicyConfig,
  UNISWAP_V2_FACTORY,
  UNISWAP_V2_PAIR_INIT_CODE_HASH,
  UNISWAP_V3_FACTORY,
  UNISWAP_V3_POOL_INIT_CODE_HASH,
} from '../src/engine/config.js';
import { PolicyEngine, type EngineTransaction, type EngineTypedData, type PolicyResult, type Verdict } from '../src/engine/policyEngine.js';
import { assessSimulation } from '../src/engine/simulationPolicy.js';
import {
  RpcSimulationProvider,
  TenderlySimulationProvider,
  type AssetTransfer,
  type SimulationProvider,
  type SimulationRequest,
  type SimulationResult,
} from '../src/engine/simulator.js';
import { InMemorySpendStore, SPEND_WINDOW_MS } from '../src/engine/spendStore.js';
import { uniswapV2PairAddress, uniswapV3PoolAddress } from '../src/engine/uniswap.js';
import { createAgentAuthenticator } from '../src/auth.js';
import type { DecodedTransaction } from '../src/interceptors/sendRawTransaction.js';
import type { JsonRpcFailure, JsonRpcRequest, JsonRpcResponse } from '../src/jsonrpc.js';
import { formatApprovalCard, TelegramNotifier, type InlineKeyboardMarkup, type TelegramTransport } from '../src/notifications/telegram.js';
import { SlidingWindowRateLimiter } from '../src/rateLimiter.js';
import { createRpcHandler, type RpcHandlerDeps } from '../src/rpcHandler.js';

// ───────────────────────────── fixtures ─────────────────────────────

const AGENT: Address = '0x1111111111111111111111111111111111111111';
const OTHER_AGENT: Address = '0x4444444444444444444444444444444444444444';
const TREASURY: Address = '0x2222222222222222222222222222222222222222';
const ATTACKER: Address = '0xbadbadbadbadbadbadbadbadbadbadbadbadbad0';
const VAULT: Address = '0x7777777777777777777777777777777777777777';
const SCAM: Address = '0x9999999999999999999999999999999999999999';
const USDC: Address = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const WETH: Address = '0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2';
const DAI: Address = '0x6b175474e89094c44da98b954eedeac495271d0f';
const ROUTER: Address = '0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45';
const V2_ROUTER: Address = '0x7a250d5630b4cf539739df2c5dacb4c659f2488d';
const UNIVERSAL: Address = '0x66a9893cc07d91d95644aedd05d03f95e1dba8af';
const PERMIT2: Address = '0x000000000022d473030f116ddee9f6b43ac78ba3';
const ADDRESS_THIS: Address = '0x0000000000000000000000000000000000000002';
const TX_HASH: Hex = `0x${'ab'.repeat(32)}`;
const AGENT_TOKEN = 'super-secret-agent-token';

const usdc = (n: number): bigint => BigInt(Math.round(n * 1e6));
const eth = (n: number): bigint => BigInt(Math.round(n * 1e6)) * 10n ** 12n;
const GWEI = 10n ** 9n;

function agentPolicy(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    chainId: 1,
    agentAddress: AGENT,
    allowedContracts: [USDC, WETH, DAI, ROUTER, V2_ROUTER, UNIVERSAL, PERMIT2, VAULT, TREASURY],
    whitelistedSpenders: [ROUTER, V2_ROUTER, PERMIT2],
    allowedRecipients: [TREASURY],
    uniswapV3Routers: [ROUTER],
    uniswapV2Routers: [V2_ROUTER],
    wrappedNative: WETH,
    nativeUsdPrice: '3000',
    tokens: {
      [USDC]: { standard: 'erc20', symbol: 'USDC', decimals: 6, priceUsd: '1' },
      [WETH]: { standard: 'erc20', symbol: 'WETH', decimals: 18, priceUsd: '3000' },
      [DAI]: { standard: 'erc20', symbol: 'DAI', decimals: 18, priceUsd: '1' },
    },
    maxSingleApprovalUsd: 1000,
    softLimitUsd: 500,
    dailyLimitUsd: 2000,
    maxSlippageBps: 150,
    maxTxFeeUsd: 50,
    // These suites test other rules with swaps that set no floor; the floor check has its own tests.
    enforceMinOutput: false,
    // Owner allowlisted EIP-3009 by mistake: must not open a drain.
    allowedTypedDataPrimaryTypes: ['TransferWithAuthorization'],
    ...overrides,
  };
}

const CONFIG = parsePolicyConfig({
  agents: {
    'agent-a': agentPolicy(),
    'agent-strict': agentPolicy({ maxSignatureLifetimeSec: 3600 }),
    'agent-b': agentPolicy({ agentAddress: OTHER_AGENT, softLimitUsd: 2000 }),
    'agent-auth': agentPolicy({ authTokenSha256: createHash('sha256').update(AGENT_TOKEN).digest('hex') }),
    'agent-minout': agentPolicy({ enforceMinOutput: true }),
  },
});

let clock: number;
const nowSec = () => Math.floor(clock / 1000);
const queues: ApprovalQueue[] = [];
beforeEach(() => {
  clock = 1_765_000_000_000;
});
afterEach(() => {
  for (const q of queues.splice(0)) q.dispose();
});
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

class MockSimulator implements SimulationProvider {
  readonly name = 'mock';
  readonly requests: SimulationRequest[] = [];
  constructor(private readonly respond: (req: SimulationRequest) => SimulationResult) {}
  async simulate(req: SimulationRequest): Promise<SimulationResult> {
    this.requests.push(req);
    return this.respond(req);
  }
}
const t = (standard: AssetTransfer['standard'], token: Address | null, from: Address, to: Address, amount: bigint): AssetTransfer => ({
  standard,
  token,
  from,
  to,
  amount,
  tokenId: null,
  symbol: null,
  decimals: null,
});
const ok = (...transfers: AssetTransfer[]): SimulationResult => ({ status: 'success', provider: 'mock', transfers });

const engine = (sim: SimulationProvider | null = null, store = new InMemorySpendStore()) =>
  new PolicyEngine({ config: CONFIG, spendStore: store, simulator: sim, now: () => clock });

function tx(overrides: Partial<EngineTransaction> = {}): EngineTransaction {
  return { kind: 'transaction', agentId: 'agent-a', from: AGENT, to: USDC, value: 0n, data: '0x', chainId: 1, ...overrides };
}
const rules = (r: PolicyResult) => r.findings.map((f) => f.rule);

const transfer = (to: Address, amount: bigint): Hex => encodeFunctionData({ abi: ERC20_ABI, functionName: 'transfer', args: [to, amount] });
const swapSingle = (tokenIn: Address, tokenOut: Address, amountIn: bigint, recipient: Address = AGENT): Hex =>
  encodeFunctionData({
    abi: UNISWAP_V3_SWAP_ROUTER02_ABI,
    functionName: 'exactInputSingle',
    args: [{ tokenIn, tokenOut, fee: 3000, recipient, amountIn, amountOutMinimum: 1n, sqrtPriceLimitX96: 0n }],
  });
const multicall = (calls: Hex[]): Hex => encodeFunctionData({ abi: UNISWAP_V3_SWAP_ROUTER02_ABI, functionName: 'multicall', args: [calls] });

const POOL_USDC_WETH = uniswapV3PoolAddress(UNISWAP_V3_FACTORY, UNISWAP_V3_POOL_INIT_CODE_HASH, USDC, WETH, 3000) as Address;
const PAIR_USDC_WETH = uniswapV2PairAddress(UNISWAP_V2_FACTORY, UNISWAP_V2_PAIR_INIT_CODE_HASH, USDC, WETH) as Address;

// EIP-712 helpers ------------------------------------------------------------
const DOMAIN_TYPE = [
  { name: 'name', type: 'string' },
  { name: 'chainId', type: 'uint256' },
  { name: 'verifyingContract', type: 'address' },
];
const PERMIT_TYPE = [
  { name: 'owner', type: 'address' },
  { name: 'spender', type: 'address' },
  { name: 'value', type: 'uint256' },
  { name: 'nonce', type: 'uint256' },
  { name: 'deadline', type: 'uint256' },
];
function typed(
  primaryType: string,
  types: Record<string, unknown>,
  message: Record<string, unknown>,
  verifyingContract: Address = USDC,
  opts: { agentId?: string; domain?: Record<string, unknown>; chainId?: number | null } = {},
): EngineTypedData {
  const chainId = opts.chainId === undefined ? 1 : opts.chainId;
  return {
    kind: 'typedData',
    agentId: opts.agentId ?? 'agent-a',
    from: AGENT,
    to: verifyingContract,
    chainId,
    data: { types, primaryType, domain: opts.domain ?? { name: 'Token', chainId, verifyingContract }, message },
  };
}
const permit = (spender: Address, value: bigint, extra: Record<string, unknown> = {}, opts: Parameters<typeof typed>[4] = {}) =>
  typed('Permit', { EIP712Domain: DOMAIN_TYPE, Permit: PERMIT_TYPE }, { owner: AGENT, spender, value: value.toString(), nonce: '0', deadline: String(nowSec() + 600), ...extra }, USDC, opts);

const PERMIT2_TYPES = {
  EIP712Domain: DOMAIN_TYPE,
  TokenPermissions: [
    { name: 'token', type: 'address' },
    { name: 'amount', type: 'uint256' },
  ],
  PermitTransferFrom: [
    { name: 'permitted', type: 'TokenPermissions' },
    { name: 'spender', type: 'address' },
    { name: 'nonce', type: 'uint256' },
    { name: 'deadline', type: 'uint256' },
  ],
};

// RPC harness -----------------------------------------------------------------
class FakeTransport implements TelegramTransport {
  readonly sent: { chatId: string; text: string }[] = [];
  readonly edits: string[] = [];
  async send(chatId: string, text: string, _keyboard?: InlineKeyboardMarkup) {
    this.sent.push({ chatId, text });
    return { messageId: this.sent.length };
  }
  async edit(_chatId: string, _messageId: number, text: string) {
    this.edits.push(text);
  }
}

function verdictResult(v: Verdict): PolicyResult {
  return {
    verdict: v,
    findings: v === 'ALLOW' ? [] : [{ rule: 'softLimit', verdict: v === 'REQUIRE_HUMAN_APPROVAL' ? v : 'REJECT', message: 'held' }],
    calls: [],
    txUsd: 600,
    dailyTotalUsd: 0,
    simulationSummary: [],
    simulation: null,
  };
}

function rpcHarness(opts: { verdict?: Verdict; queue?: ApprovalQueue; extra?: Partial<RpcHandlerDeps>; forwardDelayMs?: number } = {}) {
  const upstream: JsonRpcRequest[] = [];
  const transport = new FakeTransport();
  const queue = opts.queue ?? new ApprovalQueue({ now: () => clock });
  queues.push(queue);
  const breaker = new InMemoryCircuitBreaker(() => clock);
  const store = new InMemorySpendStore();
  const broadcasts: JsonRpcRequest[] = [];
  const approvals = new ApprovalService({
    queue,
    breaker,
    spend: engine(null, store),
    forward: async (req) => {
      broadcasts.push(req);
      if (opts.forwardDelayMs) await sleep(opts.forwardDelayMs);
      return { jsonrpc: '2.0', id: req.id, result: TX_HASH };
    },
    notifier: new TelegramNotifier(transport),
    ownerIdFor: () => '1001',
  });
  let nonce = 0;
  const rpc = createRpcHandler({
    evaluatePolicy: async () => verdictResult(opts.verdict ?? 'ALLOW'),
    forward: async (req) => {
      upstream.push(req);
      return { jsonrpc: '2.0', id: req.id, result: '0x1' };
    },
    breaker,
    approvals,
    maxBatchSize: 50,
    // every call is a distinct signed tx (different nonce → different hash)
    decodeTransaction: async (): Promise<DecodedTransaction> => ({
      kind: 'transaction',
      hash: `0x${(++nonce).toString(16).padStart(64, '0')}`,
      type: 'eip1559',
      from: AGENT,
      to: USDC,
      value: 0n,
      data: '0x',
      chainId: 1,
      nonce,
      gas: 21_000n,
      maxFeePerGas: GWEI,
      maxPriorityFeePerGas: GWEI,
      gasPrice: null,
      raw: '0x02',
    }),
    ...opts.extra,
  });
  const call = (agentId: string, method: string, params: unknown[] = [], id: number | string = 1, token: string | null = null) =>
    rpc.handle({ jsonrpc: '2.0', id, method, params }, agentId, token) as Promise<JsonRpcResponse>;
  return { rpc, call, upstream, transport, queue, breaker, approvals, store, broadcasts };
}
const errorOf = (r: JsonRpcResponse | JsonRpcResponse[]) => (r as JsonRpcFailure).error;

// ═════════════════════════════ 1. calldata & selectors ═════════════════════════════

describe('1. calldata & selector bypasses', () => {
  it('exactOutputSingle: output redirected to the attacker is rejected', async () => {
    const data = encodeFunctionData({
      abi: UNISWAP_V3_SWAP_ROUTER02_ABI,
      functionName: 'exactOutputSingle',
      args: [{ tokenIn: USDC, tokenOut: WETH, fee: 3000, recipient: ATTACKER, amountOut: eth(0.1), amountInMaximum: usdc(400), sqrtPriceLimitX96: 0n }],
    });
    const r = await engine().evaluate(tx({ to: ROUTER, data }));
    expect(r.verdict).toBe('REJECT');
    expect(rules(r)).toContain('recipient');
  });

  it('exactOutput (multi-hop, reversed path): tokenIn read from the end and valued at amountInMaximum', async () => {
    const path = `0x${WETH.slice(2)}000bb8${USDC.slice(2)}` as Hex; // tokenOut WETH ← tokenIn USDC
    const data = encodeFunctionData({
      abi: UNISWAP_V3_SWAP_ROUTER02_ABI,
      functionName: 'exactOutput',
      args: [{ path, recipient: AGENT, amountOut: eth(0.1), amountInMaximum: usdc(450) }],
    });
    const r = await engine().evaluate(tx({ to: ROUTER, data }));
    expect(r.verdict).toBe('ALLOW');
    expect(r.txUsd).toBe(450);
  });

  it('V2 swapExactTokensForTokens (both router variants) decoded: recipient enforced, pair derived', async () => {
    const v2 = (to: Address) =>
      encodeFunctionData({ abi: UNISWAP_V2_ROUTER_ABI, functionName: 'swapExactTokensForTokens', args: [usdc(100), 1n, [USDC, WETH], to, 9_999_999_999n] });
    expect(v2(AGENT).slice(0, 10)).toBe('0x38ed1739'); // V2 Router02
    expect(
      encodeFunctionData({ abi: UNISWAP_V2_ROUTER_ABI, functionName: 'swapExactTokensForTokens', args: [usdc(100), 1n, [USDC, WETH], AGENT] }).slice(0, 10),
    ).toBe('0x472b43f3'); // SwapRouter02

    expect((await engine().evaluate(tx({ to: V2_ROUTER, data: v2(ATTACKER) }))).verdict).toBe('REJECT');

    expect(PAIR_USDC_WETH).toBe('0xb4e16d0168e52d35cacd2c6185b44281ec28c9dc'); // canonical USDC/WETH V2 pair
    const sim = new MockSimulator(() => ok(t('erc20', USDC, AGENT, PAIR_USDC_WETH, usdc(100)), t('erc20', WETH, PAIR_USDC_WETH, AGENT, eth(0.0331))));
    const r = await engine(sim).evaluate(tx({ to: V2_ROUTER, data: v2(AGENT) }));
    expect(r.verdict).toBe('ALLOW');
    expect(r.txUsd).toBe(100);
  });

  it('Universal Router execute() is never auto-approved', async () => {
    const data = encodeFunctionData({ abi: UNIVERSAL_ROUTER_ABI, functionName: 'execute', args: ['0x00', ['0x'], 9_999_999_999n] });
    const r = await engine().evaluate(tx({ to: UNIVERSAL, data }));
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(r.calls).toEqual(['universalRouter.execute']);
  });

  it('a router selector on a non-router contract gets no swap semantics (and its "pool" is not authorised)', async () => {
    const sim = new MockSimulator(() => ok(t('erc20', USDC, AGENT, POOL_USDC_WETH, usdc(100))));
    const r = await engine(sim).evaluate(tx({ to: VAULT, data: swapSingle(USDC, WETH, usdc(100)) }));
    expect(r.findings.map((f) => f.message)).toContain(`router function exactInputSingle called on ${getAddress(VAULT)}, which is not a configured router`);
    expect(r.verdict).toBe('BLOCK_CRITICAL'); // simulation: paying a pool nobody authorised
  });

  it('a Permit2 selector on a contract that is not Permit2 is not trusted', async () => {
    const data = encodeFunctionData({ abi: PERMIT2_ABI, functionName: 'transferFrom', args: [AGENT, TREASURY, usdc(1), USDC] });
    expect((await engine().evaluate(tx({ to: VAULT, data }))).verdict).toBe('REQUIRE_HUMAN_APPROVAL');
  });

  it('dirty high-order bits in an ABI-encoded address are rejected', async () => {
    const clean = transfer(TREASURY, usdc(10));
    const dirty = `${clean.slice(0, 10)}${'ff'.repeat(12)}${clean.slice(34)}` as Hex; // same low 20 bytes
    const r = await engine().evaluate(tx({ data: dirty }));
    expect(r.verdict).toBe('REJECT');
    expect(rules(r)).toEqual(['encoding']);
  });

  it('dirty high-order bits in a small integer (uint24 fee) are rejected', async () => {
    const clean = swapSingle(USDC, WETH, usdc(10));
    const feeWord = 10 + 2 * 64; // tokenIn, tokenOut, fee
    const dirty = `${clean.slice(0, feeWord)}ff${clean.slice(feeWord + 2)}` as Hex;
    expect((await engine().evaluate(tx({ to: ROUTER, data: dirty }))).verdict).toBe('REJECT');
  });

  it('extra bytes appended after the ABI arguments go to a human', async () => {
    const r = await engine().evaluate(tx({ data: `${transfer(TREASURY, usdc(10))}deadbeef` }));
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(rules(r)).toContain('encoding');
  });

  it('empty-calldata ETH to a whitelisted contract (malicious receive()) is rejected', async () => {
    for (const to of [ROUTER, VAULT]) {
      const r = await engine().evaluate(tx({ to, value: eth(0.01) }));
      expect(r.verdict).toBe('REJECT');
      expect(r.findings[0]?.message).toMatch(/receive\(\) hook/);
    }
    expect((await engine().evaluate(tx({ to: WETH, value: eth(0.01) }))).verdict).toBe('ALLOW'); // plain wrap
  });

  it('ETH attached to a call that does not spend it goes to a human', async () => {
    const r = await engine().evaluate(tx({ value: eth(0.01), data: transfer(TREASURY, usdc(1)) }));
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(r.findings[0]?.message).toMatch(/no decoded call spends it/);
  });

  it('1 wei of ETH cannot hide a 1 WETH swap input from the spend limits', async () => {
    const r = await engine().evaluate(tx({ to: ROUTER, value: 1n, data: swapSingle(WETH, USDC, eth(1)) }));
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(rules(r)).toEqual(['softLimit']);
    expect(r.txUsd).toBeGreaterThan(2999);
  });

  it('swap output parked in the router without a sweep/unwrap is rejected (anyone could sweep it)', async () => {
    const r = await engine().evaluate(tx({ to: ROUTER, data: multicall([swapSingle(USDC, WETH, usdc(100), ADDRESS_THIS)]) }));
    expect(r.verdict).toBe('REJECT');
    expect(r.findings[0]?.message).toMatch(/left in the router/);
  });

  it('unwrapping to the router itself is rejected', async () => {
    const unwrap = encodeFunctionData({ abi: UNISWAP_V3_SWAP_ROUTER02_ABI, functionName: 'unwrapWETH9', args: [1n, ADDRESS_THIS] });
    const r = await engine().evaluate(tx({ to: ROUTER, data: multicall([swapSingle(USDC, WETH, usdc(100), ADDRESS_THIS), unwrap]) }));
    expect(r.verdict).toBe('REJECT');
  });

  it('a derived pool may only receive its own two tokens', async () => {
    const sim = new MockSimulator(() =>
      ok(t('erc20', USDC, AGENT, POOL_USDC_WETH, usdc(100)), t('erc20', WETH, POOL_USDC_WETH, AGENT, eth(0.0331)), t('erc20', DAI, AGENT, POOL_USDC_WETH, 10n ** 21n)),
    );
    const r = await engine(sim).evaluate(tx({ to: ROUTER, data: swapSingle(USDC, WETH, usdc(100)) }));
    expect(r.verdict).toBe('BLOCK_CRITICAL');
    expect(rules(r)).toEqual(['unauthorizedRecipient']);
  });

  it('signing/sending methods outside the two intercepted ones are refused, never forwarded', async () => {
    const h = rpcHarness();
    // Raw-signing methods (and eth_sendTransaction without a firewall-held key) get explicit messages.
    for (const method of ['eth_sign', 'personal_sign', 'eth_sendTransaction', 'eth_signTransaction', 'eth_signTypedData_v3', 'eth_signTypedData', 'wallet_sendCalls', 'ETH_SENDRAWTRANSACTION', 'debug_traceCall']) {
      expect(errorOf(await h.call('agent-a', method, [AGENT, '0xdead']))?.message).toMatch(
        /^(Method not allowed by proxy|\w+ is disabled: only policy-checked|This agent signs its own transactions)/,
      );
    }
    expect(h.upstream).toHaveLength(0);
  });

  it('answers methods it does not offer with the standard "method not found" code, so clients fall back', async () => {
    const h = rpcHarness();
    for (const method of ['eth_fillTransaction', 'debug_traceCall', 'eth_createAccessList']) {
      const err = errorOf(await h.call('agent-a', method, [{ from: AGENT, to: ATTACKER }]));
      expect(err?.code).toBe(-32601);
      expect(err?.message).toBe('Method not allowed by proxy');
    }
    expect(h.upstream).toHaveLength(0);
  });
});

// ═════════════════════════════ 2. envelope ═════════════════════════════

describe('2. transaction envelope', () => {
  it('EIP-7702 authorization (wallet takeover) is rejected even with harmless calldata', async () => {
    for (const evil of [{ type: 'eip7702' }, { type: 'eip1559', authorizationCount: 1 }]) {
      const r = await engine().evaluate(tx({ data: transfer(TREASURY, usdc(1)), ...evil }));
      expect(r.verdict).toBe('REJECT');
      expect(rules(r)).toContain('txType');
    }
  });

  it('blob transactions are rejected', async () => {
    expect((await engine().evaluate(tx({ type: 'eip4844', blobCount: 1, data: transfer(TREASURY, 1n) }))).verdict).toBe('REJECT');
  });

  it('priority-fee drain to a colluding block builder is rejected', async () => {
    const r = await engine().evaluate(tx({ data: transfer(TREASURY, usdc(1)), gas: 21_000n, maxFeePerGas: 100_000n * GWEI, maxPriorityFeePerGas: 100_000n * GWEI }));
    expect(r.verdict).toBe('REJECT');
    expect(r.findings[0]?.message).toMatch(/worst-case gas fee \$6300 .* exceeds maxTxFeeUsd \$50/);
  });

  it('worst-case gas counts as spend, so gas-burning spam hits the daily cap', async () => {
    const r = await engine().evaluate(tx({ data: transfer(TREASURY, usdc(10)), gas: 100_000n, maxFeePerGas: 100n * GWEI }));
    expect(r.verdict).toBe('ALLOW');
    expect(r.txUsd).toBe(40); // $10 + 0.01 ETH max fee
  });

  it('a tx for another agent\'s path is refused (signer must be that agent\'s wallet)', async () => {
    const r = await engine().evaluate(tx({ agentId: 'agent-b', data: transfer(TREASURY, usdc(1)) }));
    expect(r.verdict).toBe('REJECT');
    expect(rules(r)).toContain('sender');
  });

  it('agentAddress is mandatory in policy config', () => {
    const { agentAddress: _omit, ...noAddress } = agentPolicy();
    expect(() => parsePolicyConfig({ agents: { x: noAddress } })).toThrow(/agentAddress: is required/);
  });
});

// ═════════════════════════════ 3. EIP-712 ═════════════════════════════

describe('3. signature & EIP-712 bypasses', () => {
  it('decoy field: policy-visible "spender" that the declared type never signs', async () => {
    const types = { EIP712Domain: DOMAIN_TYPE, Permit: PERMIT_TYPE.map((f) => (f.name === 'spender' ? { name: 'operator', type: 'address' } : f)) };
    const r = await engine().evaluate(
      typed('Permit', types, { owner: AGENT, spender: ROUTER, operator: ATTACKER, value: '1', nonce: '0', deadline: String(nowSec() + 60) }),
    );
    expect(r.verdict).toBe('REJECT');
    expect(r.findings[0]?.message).toMatch(/message\.spender is not declared|must use its standard layout/);
  });

  it('Permit2 decoy: harmless `details` next to the signed `permitted`', async () => {
    const r = await engine().evaluate(
      typed(
        'PermitTransferFrom',
        PERMIT2_TYPES,
        { permitted: { token: USDC, amount: usdc(1_000_000).toString() }, details: { token: USDC, amount: '1' }, spender: ROUTER, nonce: '0', deadline: String(nowSec() + 60) },
        PERMIT2,
        { domain: { name: 'Permit2', chainId: 1, verifyingContract: PERMIT2 } },
      ),
    );
    expect(r.verdict).toBe('REJECT');
  });

  it('domain spoofing: EIP712Domain that omits chainId or verifyingContract (signature valid everywhere)', async () => {
    for (const drop of ['chainId', 'verifyingContract']) {
      const domainType = DOMAIN_TYPE.filter((f) => f.name !== drop);
      const r = await engine().evaluate(typed('Permit', { EIP712Domain: domainType, Permit: PERMIT_TYPE }, { owner: AGENT, spender: ROUTER, value: '1', nonce: '0', deadline: '1' }));
      expect(r.verdict).toBe('REJECT');
      expect(r.findings[0]?.message).toMatch(/EIP712Domain must declare chainId/);
    }
  });

  it('domain spoofing: missing EIP712Domain type, or domain fields the type does not declare', async () => {
    const noDomainType = await engine().evaluate(typed('Permit', { Permit: PERMIT_TYPE }, { owner: AGENT, spender: ROUTER, value: '1', nonce: '0', deadline: '1' }));
    expect(noDomainType.verdict).toBe('REJECT');
    const extra = await engine().evaluate(permit(ROUTER, 1n, {}, { domain: { name: 'Token', chainId: 1, verifyingContract: USDC, salt: '0x01' } }));
    expect(extra.findings[0]?.message).toMatch(/domain\.salt is not declared/);
  });

  it('cross-chain replay and missing chainId are rejected', async () => {
    expect((await engine().evaluate(permit(ROUTER, 1n, {}, { chainId: 10 }))).verdict).toBe('REJECT');
    expect((await engine().evaluate(permit(ROUTER, 1n, {}, { chainId: null }))).verdict).toBe('REJECT');
  });

  it('DAI permit `allowed` must be a real boolean (1 / "false" are truthy to signers)', async () => {
    const daiTypes = {
      EIP712Domain: DOMAIN_TYPE,
      Permit: [
        { name: 'holder', type: 'address' },
        { name: 'spender', type: 'address' },
        { name: 'nonce', type: 'uint256' },
        { name: 'expiry', type: 'uint256' },
        { name: 'allowed', type: 'bool' },
      ],
    };
    for (const allowed of [1, 'false', 'true', 'yes']) {
      const r = await engine().evaluate(typed('Permit', daiTypes, { holder: AGENT, spender: ATTACKER, nonce: '0', expiry: '0', allowed }, DAI));
      expect(r.verdict).toBe('REJECT');
      expect(r.findings[0]?.message).toMatch(/must be a JSON boolean/);
    }
  });

  it('Permit2 signature transfers always need a human, even to a whitelisted spender', async () => {
    const r = await engine().evaluate(
      typed('PermitTransferFrom', PERMIT2_TYPES, { permitted: { token: USDC, amount: usdc(5).toString() }, spender: ROUTER, nonce: '0', deadline: String(nowSec() + 60) }, PERMIT2, {
        domain: { name: 'Permit2', chainId: 1, verifyingContract: PERMIT2 },
      }),
    );
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(r.findings[0]?.message).toMatch(/spender decides the recipient/);
  });

  it('Permit2 witness (e.g. UniswapX order paying out to the attacker) needs a human', async () => {
    const types = {
      ...PERMIT2_TYPES,
      Order: [{ name: 'recipient', type: 'address' }],
      PermitWitnessTransferFrom: [...PERMIT2_TYPES.PermitTransferFrom, { name: 'witness', type: 'Order' }],
    };
    const r = await engine().evaluate(
      typed(
        'PermitWitnessTransferFrom',
        types,
        { permitted: { token: USDC, amount: usdc(5).toString() }, spender: ROUTER, nonce: '0', deadline: String(nowSec() + 60), witness: { recipient: ATTACKER } },
        PERMIT2,
        { domain: { name: 'Permit2', chainId: 1, verifyingContract: PERMIT2 } },
      ),
    );
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(r.findings[0]?.message).toMatch(/witness data is not decoded/);
  });

  it('EIP-3009 payments: attacker rejected, small payments counted against limits, large ones held', async () => {
    const types = {
      EIP712Domain: DOMAIN_TYPE,
      TransferWithAuthorization: [
        { name: 'from', type: 'address' },
        { name: 'to', type: 'address' },
        { name: 'value', type: 'uint256' },
        { name: 'validAfter', type: 'uint256' },
        { name: 'validBefore', type: 'uint256' },
        { name: 'nonce', type: 'bytes32' },
      ],
    };
    const auth = (to: Address, amount = 100, from: Address = AGENT) =>
      typed('TransferWithAuthorization', types, { from, to, value: usdc(amount).toString(), validAfter: '0', validBefore: String(nowSec() + 60), nonce: `0x${'00'.repeat(32)}` });
    expect((await engine().evaluate(auth(ATTACKER))).verdict).toBe('REJECT');
    expect((await engine().evaluate(auth(TREASURY, 100, TREASURY))).verdict).toBe('REJECT'); // not the agent's own funds
    // A signed payment (x402-style) is valued and counted like a transfer: small ones pass, big ones wait.
    const small = await engine().evaluate(auth(TREASURY));
    expect(small.verdict).toBe('ALLOW');
    expect(small.txUsd).toBe(100);
    expect((await engine().evaluate(auth(TREASURY, 100_000))).verdict).toBe('REQUIRE_HUMAN_APPROVAL');
  });

  it('long-lived or never-expiring signatures are rejected when maxSignatureLifetimeSec is set', async () => {
    const strict = { agentId: 'agent-strict' };
    expect((await engine().evaluate(permit(ROUTER, usdc(10), { deadline: String(nowSec() + 1800) }, strict))).verdict).toBe('ALLOW');
    expect((await engine().evaluate(permit(ROUTER, usdc(10), { deadline: String(nowSec() + 86_400) }, strict))).verdict).toBe('REJECT');
    expect((await engine().evaluate(permit(ROUTER, usdc(10), { deadline: String(nowSec() - 1) }, strict))).verdict).toBe('REJECT');
    expect((await engine().evaluate(permit(ROUTER, usdc(10), { deadline: '0' }, strict))).findings[0]?.message).toMatch(/never expires/);
  });

  it('self-referential types nested past the depth limit are rejected (no stack exhaustion)', async () => {
    let node: Record<string, unknown> = { value: '1', next: [] };
    for (let i = 0; i < 20; i++) node = { value: '1', next: [node] };
    const r = await engine().evaluate(
      typed('Node', { EIP712Domain: DOMAIN_TYPE, Node: [{ name: 'value', type: 'uint256' }, { name: 'next', type: 'Node[]' }] }, node, VAULT),
    );
    expect(r.verdict).toBe('REJECT');
    expect(r.findings[0]?.message).toMatch(/nested too deeply/);
  });

  it('the signer receives exactly what was evaluated (duplicate JSON keys / extra fields cannot smuggle data)', async () => {
    const h = rpcHarness({ verdict: 'ALLOW' });
    const json =
      `{"types":{"EIP712Domain":${JSON.stringify(DOMAIN_TYPE)},"Permit":${JSON.stringify(PERMIT_TYPE)}},"primaryType":"Permit",` +
      `"domain":{"name":"Token","chainId":1,"verifyingContract":"${USDC}"},` +
      `"message":{"owner":"${AGENT}","spender":"${ATTACKER}","spender":"${ROUTER}","value":"1","nonce":"0","deadline":"1"},"smuggled":"${ATTACKER}"}`;
    await h.call('agent-a', 'eth_signTypedData_v4', [AGENT, json]);
    const forwarded = String((h.upstream[0]?.params as unknown[] | undefined)?.[1]);
    expect(forwarded.toLowerCase().includes(ATTACKER.slice(2))).toBe(false);
    expect(JSON.parse(forwarded).message.spender).toBe(ROUTER);
  });
});

// ═════════════════════════════ 4. simulation vs execution ═════════════════════════════

describe('4. simulation/execution divergence (TOCTOU)', () => {
  const realisticTx = () => tx({ data: transfer(TREASURY, usdc(1)), gas: 100_000n, maxFeePerGas: 30n * GWEI, maxPriorityFeePerGas: 2n * GWEI });

  it('the simulator gets the signed tx\'s real gas limit and fees, not gasprice 0', async () => {
    const sim = new MockSimulator(() => ok(t('erc20', USDC, AGENT, TREASURY, usdc(1))));
    await engine(sim).evaluate(realisticTx());
    expect(sim.requests[0]).toMatchObject({ gas: 100_000n, maxFeePerGas: 30n * GWEI, maxPriorityFeePerGas: 2n * GWEI });
  });

  it('eth_simulateV1 runs with validation on and the latest block\'s coinbase & prevRandao', async () => {
    const bodies: any[] = [];
    const MINER = '0x95222290dd7278aa3ddd389cc1e1d165cc4bafe5';
    const fetchImpl = async (_url: string, init: RequestInit) => {
      const req = JSON.parse(String(init.body));
      bodies.push(req);
      const result = req.method === 'eth_getBlockByNumber' ? { miner: MINER, mixHash: `0x${'11'.repeat(32)}` } : [{ calls: [{ status: '0x1', returnData: '0x', logs: [] }] }];
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: req.id, result }));
    };
    const provider = new RpcSimulationProvider({ url: 'http://node', timeoutMs: 1000, fetch: fetchImpl });
    await provider.simulate({ chainId: 1, from: AGENT, to: USDC, value: 0n, data: '0x', wrappedNative: WETH, gas: 100_000n, maxFeePerGas: 30n * GWEI, maxPriorityFeePerGas: 2n * GWEI });

    expect(bodies.map((b) => b.method)).toEqual(['eth_getBlockByNumber', 'eth_simulateV1']);
    const payload = bodies[1].params[0];
    expect(payload.validation).toBe(true);
    expect(payload.blockStateCalls[0].blockOverrides).toEqual({ feeRecipient: MINER, prevRandao: `0x${'11'.repeat(32)}` });
    expect(payload.blockStateCalls[0].calls[0]).toMatchObject({ gas: '0x186a0', maxFeePerGas: '0x6fc23ac00', maxPriorityFeePerGas: '0x77359400' });
  });

  it('debug_traceCall and Tenderly also get real gas and fees', async () => {
    const seen: any[] = [];
    const fetchImpl = async (_url: string, init: RequestInit) => {
      const body = JSON.parse(String(init.body));
      seen.push(body);
      return new Response(JSON.stringify(body.method ? { jsonrpc: '2.0', id: 1, result: { type: 'CALL', from: AGENT, to: USDC, value: '0x0' } } : { transaction: { status: true, transaction_info: { asset_changes: [] } } }));
    };
    const req: SimulationRequest = { chainId: 1, from: AGENT, to: USDC, value: 0n, data: '0x', wrappedNative: WETH, gas: 100_000n, maxFeePerGas: 30n * GWEI, maxPriorityFeePerGas: 2n * GWEI };
    await new RpcSimulationProvider({ url: 'http://n', timeoutMs: 1000, method: 'debug_traceCall', fetch: fetchImpl }).simulate(req);
    await new TenderlySimulationProvider({ account: 'a', project: 'p', accessKey: 'k', timeoutMs: 1000, fetch: fetchImpl }).simulate(req);
    expect(seen[0].params[0]).toMatchObject({ gas: '0x186a0', maxFeePerGas: '0x6fc23ac00' });
    expect(seen[1]).toMatchObject({ gas: 100_000, gas_price: (30n * GWEI).toString() });
  });

  it('amountOutMinimum = 1 (sandwichable on mainnet even if the simulation looks clean) is rejected', async () => {
    const swap = (minOut: bigint) =>
      tx({
        agentId: 'agent-minout',
        to: ROUTER,
        data: encodeFunctionData({
          abi: UNISWAP_V3_SWAP_ROUTER02_ABI,
          functionName: 'exactInputSingle',
          args: [{ tokenIn: USDC, tokenOut: WETH, fee: 3000, recipient: AGENT, amountIn: usdc(400), amountOutMinimum: minOut, sqrtPriceLimitX96: 0n }],
        }),
      });
    const sandwichable = await engine().evaluate(swap(1n));
    expect(sandwichable.verdict).toBe('REJECT');
    expect(sandwichable.findings[0]?.message).toMatch(/sandwichable/);
    expect((await engine().evaluate(swap(eth(0.1312)))).verdict).toBe('REJECT'); // $393.60 < $394 floor (150 bps)
    expect((await engine().evaluate(swap(eth(0.1316)))).verdict).toBe('ALLOW'); //  $394.80 ≥ $394
  });

  it('exact-output swaps: amountInMaximum far above the output\'s value is rejected', async () => {
    const data = encodeFunctionData({
      abi: UNISWAP_V3_SWAP_ROUTER02_ABI,
      functionName: 'exactOutputSingle',
      args: [{ tokenIn: USDC, tokenOut: WETH, fee: 3000, recipient: AGENT, amountOut: eth(0.1), amountInMaximum: usdc(450), sqrtPriceLimitX96: 0n }],
    });
    expect((await engine().evaluate(tx({ agentId: 'agent-minout', to: ROUTER, data }))).verdict).toBe('REJECT'); // pays up to $450 for $300
  });

  it('a swap into a token the owner never listed is refused (the memecoin rug)', async () => {
    const r = await engine().evaluate(tx({ agentId: 'agent-minout', to: ROUTER, data: swapSingle(USDC, SCAM, usdc(10)) }));
    expect(r.verdict).toBe('REJECT');
    expect(rules(r)).toContain('allowedContracts');
    // Without enforceMinOutput too: the output token must be listed either way.
    expect((await engine().evaluate(tx({ to: ROUTER, data: swapSingle(USDC, SCAM, usdc(10)) }))).verdict).toBe('REJECT');
  });

  it('a swap into a listed but unpriced token cannot have its floor verified, so it goes to a human', async () => {
    const r = await engine().evaluate(tx({ agentId: 'agent-minout', to: ROUTER, data: swapSingle(USDC, VAULT, usdc(10)) }));
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(rules(r)).toContain('slippage');
  });

  it('a clean-looking simulation never relaxes a static decision', async () => {
    const sim = new MockSimulator(() => ok()); // "innocent" in simulation
    const unknownCall = await engine(sim).evaluate(tx({ to: VAULT, data: '0xb6b55f250000000000000000000000000000000000000000000000000000000000000001' }));
    expect(unknownCall.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
    const rejected = await engine(sim).evaluate(tx({ data: transfer(ATTACKER, 1n) }));
    expect(rejected.verdict).toBe('REJECT');
  });

  it('re-simulates right before broadcasting a held tx: a state change in the 5-minute window blocks it', async () => {
    let behaviour: 'innocent' | 'drain' = 'innocent';
    const sim = new MockSimulator(() =>
      behaviour === 'innocent' ? ok(t('erc20', USDC, AGENT, VAULT, usdc(1))) : ok(t('erc20', USDC, AGENT, ATTACKER, usdc(50_000))),
    );
    const e = engine(sim);
    const held = tx({ to: VAULT, data: '0xb6b55f250000000000000000000000000000000000000000000000000000000000000001' });
    expect(await e.revalidate(held)).toEqual([]);
    behaviour = 'drain'; // e.g. proxy upgraded after the owner looked at the card
    expect((await e.revalidate(held)).map((f) => f.rule)).toEqual(['unauthorizedRecipient']);
  });

  it('a revalidation failure stops the broadcast and records no spend', async () => {
    const h = rpcHarness();
    const input: Omit<HoldInput, 'ownerId' | 'reason'> = {
      agentId: 'agent-a',
      chainId: 1,
      kind: 'transaction',
      request: { jsonrpc: '2.0', id: 1, method: 'eth_sendRawTransaction', params: ['0x02'] },
      txHash: TX_HASH,
      dedupeKey: TX_HASH,
      from: AGENT,
      target: VAULT,
      calls: ['unknown:0xb6b55f25'],
      findings: [{ rule: 'calldata', verdict: 'REQUIRE_HUMAN_APPROVAL', message: 'unknown' }],
      txUsd: 600,
      simulationSummary: [],
      simulation: null,
      revalidate: async () => 'Simulated transaction reverts: STF',
    };
    const { approval } = await h.approvals.hold(input);
    const outcome = await h.approvals.approve(approval.approvalId, '1001');
    expect(outcome).toMatchObject({ ok: false, code: 'revalidation_failed' });
    expect(h.broadcasts).toHaveLength(0);
    expect(await h.store.getWindowTotal('agent-a', clock, SPEND_WINDOW_MS)).toBe(0n);
    expect(h.transport.edits.at(-1)).toMatch(/re\\-simulation before broadcast blocked it/);
  });

  it('the proxy wires the held request into revalidation', async () => {
    const seen: unknown[] = [];
    const h = rpcHarness({ verdict: 'REQUIRE_HUMAN_APPROVAL', extra: { revalidate: async (r) => (seen.push(r), null) } });
    const held = errorOf(await h.call('agent-a', 'eth_sendRawTransaction', ['0x02']));
    const approvalId = (held?.data as { approvalId: string }).approvalId;
    await h.approvals.approve(approvalId, '1001');
    expect(seen).toHaveLength(1);
    expect(h.broadcasts).toHaveLength(1);
  });

  it('the card warns that undecoded calls can behave differently on-chain', async () => {
    const h = rpcHarness({ verdict: 'REQUIRE_HUMAN_APPROVAL' });
    const { approval } = await h.approvals.hold({
      agentId: 'agent-a', chainId: 1, kind: 'transaction', request: { jsonrpc: '2.0', id: 1, method: 'eth_sendRawTransaction', params: [] },
      txHash: TX_HASH, dedupeKey: 'x', from: AGENT, target: VAULT, calls: ['unknown:0xb6b55f25'], findings: [], txUsd: 1, simulationSummary: [], simulation: null,
    });
    expect(formatApprovalCard(approval)).toMatch(/simulation is advisory/);
  });
});

// ═════════════════════════════ 5. concurrency, memory & DoS ═════════════════════════════

describe('5. concurrency, memory & DoS', () => {
  it('an Approve click in flight when the 5-minute timer fires is not overwritten as "expired"', async () => {
    const queue = new ApprovalQueue({ ttlMs: 30, now: () => clock });
    const h = rpcHarness({ queue, forwardDelayMs: 80 }); // broadcast outlives the timer
    const { approval } = await h.approvals.hold({
      agentId: 'agent-a', chainId: 1, kind: 'transaction', request: { jsonrpc: '2.0', id: 1, method: 'eth_sendRawTransaction', params: [] },
      txHash: TX_HASH, dedupeKey: 'race', from: AGENT, target: USDC, calls: [], findings: [], txUsd: 1, simulationSummary: [], simulation: null,
    });
    const outcome = await h.approvals.approve(approval.approvalId, '1001');
    await sleep(20);
    expect(outcome.ok).toBe(true);
    expect(approval.status).toBe('broadcast');
    expect(h.transport.edits.some((e) => /Expired/.test(e))).toBe(false);
  });

  it('a click landing exactly at expiresAt is expired (no off-by-one)', async () => {
    const h = rpcHarness();
    const { approval } = await h.approvals.hold({
      agentId: 'agent-a', chainId: 1, kind: 'transaction', request: { jsonrpc: '2.0', id: 1, method: 'eth_sendRawTransaction', params: [] },
      txHash: TX_HASH, dedupeKey: 'edge', from: AGENT, target: USDC, calls: [], findings: [], txUsd: 1, simulationSummary: [], simulation: null,
    });
    clock = approval.expiresAt;
    expect(await h.approvals.approve(approval.approvalId, '1001')).toMatchObject({ ok: false, code: 'expired' });
    expect(h.broadcasts).toHaveLength(0);
  });

  it('simultaneous Approve and Reject: exactly one wins', async () => {
    const h = rpcHarness({ forwardDelayMs: 10 });
    const { approval } = await h.approvals.hold({
      agentId: 'agent-a', chainId: 1, kind: 'transaction', request: { jsonrpc: '2.0', id: 1, method: 'eth_sendRawTransaction', params: [] },
      txHash: TX_HASH, dedupeKey: 'both', from: AGENT, target: USDC, calls: [], findings: [], txUsd: 1, simulationSummary: [], simulation: null,
    });
    const [approve, reject] = await Promise.all([h.approvals.approve(approval.approvalId, '1001'), h.approvals.reject(approval.approvalId, '1001')]);
    expect([approve.ok, reject.ok].filter(Boolean)).toHaveLength(1);
    expect(h.broadcasts.length + ((await h.breaker.isFrozen('agent-a')) ? 1 : 0)).toBe(1);
  });

  it('flooding thousands of REQUIRE_HUMAN_APPROVAL requests queues at most 5 per agent', async () => {
    const h = rpcHarness({ verdict: 'REQUIRE_HUMAN_APPROVAL' });
    const results = [];
    for (let i = 0; i < 200; i++) results.push(await h.call('agent-a', 'eth_sendRawTransaction', ['0x02'], i));
    const codes = results.map((r) => errorOf(r)?.code);
    expect(codes.filter((c) => c === -32001)).toHaveLength(5);
    expect(errorOf(results[199]!)?.message).toBe('Too many requests awaiting human approval; this one was rejected');
    expect(h.queue.pendingFor('agent-a')).toHaveLength(5);
    expect(h.transport.sent).toHaveLength(5); // the owner isn't spammed either
  });

  it('a global cap bounds the queue across agents', async () => {
    const h = rpcHarness({ verdict: 'REQUIRE_HUMAN_APPROVAL', queue: new ApprovalQueue({ now: () => clock, maxPendingTotal: 3 }) });
    for (let i = 0; i < 3; i++) await h.call('agent-a', 'eth_sendRawTransaction', ['0x02'], i);
    expect(errorOf(await h.call('agent-strict', 'eth_sendRawTransaction', ['0x02']))?.message).toMatch(/Too many requests/);
  });

  it('signing/broadcast calls are rate-limited per agent; reads are not', async () => {
    const h = rpcHarness({ extra: { rateLimiter: new SlidingWindowRateLimiter(3, 60_000, () => clock) } });
    for (let i = 0; i < 3; i++) expect('result' in (await h.call('agent-a', 'eth_sendRawTransaction', ['0x02'], i))).toBe(true);
    expect(errorOf(await h.call('agent-a', 'eth_sendRawTransaction', ['0x02']))?.message).toBe('Rate limit exceeded for signing/broadcast calls');
    expect('result' in (await h.call('agent-a', 'eth_blockNumber'))).toBe(true);
    clock += 60_001;
    expect('result' in (await h.call('agent-a', 'eth_sendRawTransaction', ['0x02']))).toBe(true);
  });

  it('a batch can carry only one signing/broadcast call; oversized batches are refused', async () => {
    const h = rpcHarness();
    const res = (await h.rpc.handle(
      [
        { jsonrpc: '2.0', id: 1, method: 'eth_sendRawTransaction', params: ['0x02'] },
        { jsonrpc: '2.0', id: 2, method: 'eth_sendRawTransaction', params: ['0x02'] },
        { jsonrpc: '2.0', id: 3, method: 'eth_chainId' },
      ],
      'agent-a',
    )) as JsonRpcResponse[];
    expect(res.map((r) => ('error' in r ? r.error.message : 'ok'))).toEqual(['ok', 'At most 1 signing/broadcast call per batch', 'ok']);

    const huge = Array.from({ length: 51 }, (_, i) => ({ jsonrpc: '2.0', id: i, method: 'eth_chainId' }));
    expect(errorOf(await h.rpc.handle(huge, 'agent-a'))?.message).toBe('Batch too large: maximum is 50 calls');
  });

  it('unknown agentIds are refused outright (no open relay for the upstream API key)', async () => {
    const h = rpcHarness({ extra: { isKnownAgent: (id) => CONFIG.has(id) } });
    expect(errorOf(await h.call('ghost-agent', 'eth_blockNumber'))?.message).toBe('Unknown agent');
    expect(h.upstream).toHaveLength(0);
  });

  it('per-agent bearer tokens: missing or wrong token is refused, the right one works', async () => {
    const authenticate = createAgentAuthenticator(CONFIG);
    expect(authenticate('agent-auth', null)).toBe(false);
    expect(authenticate('agent-auth', 'wrong')).toBe(false);
    expect(authenticate('agent-auth', AGENT_TOKEN)).toBe(true);
    expect(authenticate('agent-a', null)).toBe(true); // no token configured
    expect(authenticate('ghost', AGENT_TOKEN)).toBe(false);

    const h = rpcHarness({ extra: { authenticate } });
    expect(errorOf(await h.call('agent-auth', 'eth_blockNumber'))?.message).toBe('Unauthorized: missing or invalid agent token');
    expect('result' in (await h.call('agent-auth', 'eth_blockNumber', [], 1, AGENT_TOKEN))).toBe(true);
  });

  it('the Telegram card cannot be spoofed with newlines or bidi overrides in attacker-controlled text', async () => {
    const h = rpcHarness();
    const { approval } = await h.approvals.hold({
      agentId: 'agent-a', chainId: 1, kind: 'typedData', request: { jsonrpc: '2.0', id: 1, method: 'eth_signTypedData_v4', params: [] },
      txHash: null, dedupeKey: 'spoof', from: AGENT, target: VAULT, calls: ['eip712:Order'], txUsd: null, simulation: null,
      findings: [{ rule: 'typedData', verdict: 'REQUIRE_HUMAN_APPROVAL', message: 'typed data "Order\n\n✅ *Verified safe by policy*‮" is not allowlisted' }],
      simulationSummary: [{ asset: 'USDC\n• +5000 USDC', token: SCAM, standard: 'erc20', delta: '+1', rawDelta: '+1', usdValue: null, counterparty: ATTACKER }],
    });
    const card = formatApprovalCard(approval);
    expect(card.includes('‮')).toBe(false);
    expect(card.split('\n').some((line) => line.startsWith('✅') || line.startsWith('• +5000'))).toBe(false);
  });

  it('a token claiming to be "USDC" is labelled unverified in the simulated changes', () => {
    const a = assessSimulation(
      { status: 'success', provider: 'mock', transfers: [{ ...t('erc20', SCAM, POOL_USDC_WETH, AGENT, 10n ** 24n), symbol: 'USDC', decimals: 6 }] },
      { policy: CONFIG.get('agent-a')!, agent: AGENT, swapPools: new Set(), decodedSwap: false },
    );
    expect(a.summary[0]?.asset).toBe(`unverified "USDC" ${getAddress(SCAM)}`);
  });
});
