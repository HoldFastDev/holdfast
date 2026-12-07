/**
 * Universal Router command plans: each command decoded, the router's balance tracked through the
 * plan, and the plan held to the same recipient, approval and slippage rules as any other swap.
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
const OTHER_UR: Address = '0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad';
const PERMIT2: Address = '0x000000000022d473030f116ddee9f6b43ac78ba3';
const MSG_SENDER: Address = '0x0000000000000000000000000000000000000001';
const ADDRESS_THIS: Address = '0x0000000000000000000000000000000000000002';
const CB = UR_CONTRACT_BALANCE;

const usdc = (n: number): bigint => BigInt(Math.round(n * 1e6));
const eth = (n: number): bigint => BigInt(Math.round(n * 1e6)) * 10n ** 12n;
const NOW = 1_765_000_000_000;
const nowSec = BigInt(NOW / 1000);

const CONFIG = parsePolicyConfig({
  agents: {
    a: {
      chainId: 1,
      agentAddress: AGENT,
      allowedContracts: [USDC, WETH, UR, OTHER_UR, PERMIT2],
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
      maxSignatureLifetimeSec: 3600,
      enforceMinOutput: true,
    },
  },
});

const engine = () => new PolicyEngine({ config: CONFIG, spendStore: new InMemorySpendStore(), now: () => NOW });

const P = (type: string, components?: AbiParameter[]): AbiParameter => (components ? { type, components } : { type }) as AbiParameter;
const enc = (types: AbiParameter[], values: unknown[]): Hex => (encodeAbiParameters as never as (t: AbiParameter[], v: unknown[]) => Hex)(types, values);
const v3path = (...hops: (Address | number)[]): Hex =>
  `0x${hops.map((h) => (typeof h === 'number' ? h.toString(16).padStart(6, '0') : h.slice(2).toLowerCase())).join('')}`;

// One builder per command: [command byte, ABI-encoded input].
type Cmd = [number, Hex];
const SWAP = [P('address'), P('uint256'), P('uint256'), P('bytes'), P('bool')];
const V2SWAP = [P('address'), P('uint256'), P('uint256'), P('address[]'), P('bool')];
const v3In = (to: Address, amountIn: bigint, minOut: bigint, path: Hex, payerIsUser = true): Cmd => [0x00, enc(SWAP, [to, amountIn, minOut, path, payerIsUser])];
const v3Out = (to: Address, amountOut: bigint, maxIn: bigint, path: Hex, payerIsUser = true): Cmd => [0x01, enc(SWAP, [to, amountOut, maxIn, path, payerIsUser])];
const v2In = (to: Address, amountIn: bigint, minOut: bigint, path: Address[], payerIsUser = true): Cmd => [0x08, enc(V2SWAP, [to, amountIn, minOut, path, payerIsUser])];
const pull = (token: Address, to: Address, amount: bigint): Cmd => [0x02, enc([P('address'), P('address'), P('uint160')], [token, to, amount])];
const sweep = (token: Address, to: Address, min: bigint): Cmd => [0x04, enc([P('address'), P('address'), P('uint256')], [token, to, min])];
const transfer = (token: Address, to: Address, value: bigint): Cmd => [0x05, enc([P('address'), P('address'), P('uint256')], [token, to, value])];
const payPortion = (token: Address, to: Address, bips: bigint): Cmd => [0x06, enc([P('address'), P('address'), P('uint256')], [token, to, bips])];
const wrap = (to: Address, amount: bigint): Cmd => [0x0b, enc([P('address'), P('uint256')], [to, amount])];
const unwrap = (to: Address, min: bigint): Cmd => [0x0c, enc([P('address'), P('uint256')], [to, min])];
const DETAILS = [P('address'), P('uint160'), P('uint48'), P('uint48')];
const permit = (token: Address, amount: bigint, spender: Address, sigDeadline: bigint): Cmd => [
  0x0a,
  enc([P('tuple', [P('tuple', DETAILS), P('address'), P('uint256')]), P('bytes')], [[[token, amount, nowSec + 86_400n, 0n], spender, sigDeadline], `0x${'11'.repeat(65)}`]),
];
const permitBatch = (entries: [Address, bigint][], spender: Address): Cmd => [
  0x03,
  enc(
    [P('tuple', [P('tuple[]', DETAILS), P('address'), P('uint256')]), P('bytes')],
    [[entries.map(([t, amt]) => [t, amt, nowSec + 86_400n, 0n]), spender, nowSec + 600n], `0x${'11'.repeat(65)}`],
  ),
];
const pullBatch = (items: [Address, Address, bigint, Address][]): Cmd => [0x0d, enc([P('tuple[]', [P('address'), P('address'), P('uint160'), P('address')])], [items])];

function execute(cmds: Cmd[], flags: number[] = []): Hex {
  const commands = `0x${cmds.map(([c], i) => ((flags[i] ?? 0) | c).toString(16).padStart(2, '0')).join('')}` as Hex;
  return encodeFunctionData({ abi: UNIVERSAL_ROUTER_ABI, functionName: 'execute', args: [commands, cmds.map(([, input]) => input), nowSec + 600n] });
}

const run = (cmds: Cmd[], o: Partial<EngineTransaction> & { flags?: number[] } = {}): Promise<PolicyResult> =>
  engine().evaluate({ kind: 'transaction', agentId: 'a', from: AGENT, to: UR, value: 0n, chainId: 1, ...o, data: o.data ?? execute(cmds, o.flags) });

const USDC_WETH = v3path(USDC, 500, WETH);
const WETH_USDC = v3path(WETH, 500, USDC);
const msgs = (r: PolicyResult) => r.findings.map((f) => f.message).join('\n');

describe('Universal Router: normal use is allowed', () => {
  it('USDC → WETH, paid from the agent through Permit2, output to the agent', async () => {
    const r = await run([v3In(MSG_SENDER, usdc(100), eth(0.033), USDC_WETH)]);
    expect(r.verdict, msgs(r)).toBe('ALLOW');
    expect(r.txUsd).toBe(100);
    expect(r.calls).toEqual(['universalRouter.execute', 'universalRouter.V3_SWAP_EXACT_IN']);
  });

  it('ETH → USDC: wrap everything sent, swap the router balance', async () => {
    const r = await run([wrap(ADDRESS_THIS, CB), v3In(MSG_SENDER, CB, usdc(297), WETH_USDC, false)], { value: eth(0.1) });
    expect(r.verdict, msgs(r)).toBe('ALLOW');
    expect(r.txUsd).toBe(300);
  });

  it('exact-output from ETH, with the unused ETH refunded', async () => {
    const r = await run([wrap(ADDRESS_THIS, CB), v3Out(MSG_SENDER, usdc(300), eth(0.1), v3path(USDC, 500, WETH), false), unwrap(MSG_SENDER, 0n)], { value: eth(0.1) });
    expect(r.verdict, msgs(r)).toBe('ALLOW');
  });

  it('router custody with an interface fee to an allowed recipient, then a sweep with a floor', async () => {
    const r = await run([v3In(ADDRESS_THIS, usdc(300), 0n, USDC_WETH), payPortion(WETH, TREASURY, 25n), sweep(WETH, MSG_SENDER, eth(0.0995))]);
    expect(r.verdict, msgs(r)).toBe('ALLOW');
  });

  it('WETH → ETH: swap to the router, unwrap to the agent', async () => {
    const r = await run([v3In(ADDRESS_THIS, usdc(300), 0n, USDC_WETH), unwrap(MSG_SENDER, eth(0.0995))]);
    expect(r.verdict, msgs(r)).toBe('ALLOW');
  });

  it('V2 swap, and a split route across V2 and V3', async () => {
    expect((await run([v2In(MSG_SENDER, usdc(100), eth(0.033), [USDC, WETH])])).verdict).toBe('ALLOW');
    const split = await run([v3In(MSG_SENDER, usdc(60), eth(0.0198), USDC_WETH), v2In(MSG_SENDER, usdc(40), eth(0.0132), [USDC, WETH])]);
    expect(split.verdict, msgs(split)).toBe('ALLOW');
    expect(split.txUsd).toBe(100);
  });

  it('Permit2 permit for the router within the approval cap, then the swap', async () => {
    const r = await run([permit(USDC, usdc(100), UR, nowSec + 600n), v3In(MSG_SENDER, usdc(100), eth(0.033), USDC_WETH)]);
    expect(r.verdict, msgs(r)).toBe('ALLOW');
  });

  it('pull into the router, then swap the router balance', async () => {
    const r = await run([pull(USDC, ADDRESS_THIS, usdc(100)), v3In(MSG_SENDER, CB, eth(0.033), USDC_WETH, false)]);
    expect(r.verdict, msgs(r)).toBe('ALLOW');
    expect(r.txUsd).toBe(100);
  });

  it('paying an allowed recipient from the router counts as spend, not loss', async () => {
    const r = await run([pull(USDC, ADDRESS_THIS, usdc(50)), transfer(USDC, TREASURY, usdc(50))]);
    expect(r.verdict, msgs(r)).toBe('ALLOW');
    expect(r.txUsd).toBe(50);
  });

  it('a large plan still goes through the spending limits', async () => {
    const r = await run([v3In(MSG_SENDER, usdc(900), eth(0.297), USDC_WETH)]);
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(msgs(r)).toMatch(/soft limit/);
  });
});

describe('Universal Router: attacks are refused', () => {
  const refused = async (cmds: Cmd[], pattern: RegExp, o: Partial<EngineTransaction> & { flags?: number[] } = {}) => {
    const r = await run(cmds, o);
    expect(r.verdict, msgs(r)).toBe('REJECT');
    expect(msgs(r)).toMatch(pattern);
  };

  it('swap output to a stranger', () => refused([v3In(ATTACKER, usdc(100), eth(0.033), USDC_WETH)], /not the agent or an allowed recipient/));
  it('V2 swap output to a stranger', () => refused([v2In(ATTACKER, usdc(100), eth(0.033), [USDC, WETH])], /not the agent or an allowed recipient/));
  it('swap into the router, sweep to a stranger', () =>
    refused([v3In(ADDRESS_THIS, usdc(100), eth(0.033), USDC_WETH), sweep(WETH, ATTACKER, eth(0.033))], /SWEEP.*not the agent/));
  it('swap into the router and leave it there', () => refused([v3In(ADDRESS_THIS, usdc(100), eth(0.033), USDC_WETH)], /leaves .* in the router/));
  it('ETH sent but never used', () => refused([v3In(MSG_SENDER, usdc(100), eth(0.033), USDC_WETH)], /leaves ETH in the router/, { value: eth(0.1) }));
  it('wrap ETH for a stranger', () => refused([wrap(ATTACKER, CB)], /WRAP_ETH.*not the agent/, { value: eth(0.1) }));
  it('unwrap to a stranger', () => refused([v3In(ADDRESS_THIS, usdc(100), 0n, USDC_WETH), unwrap(ATTACKER, eth(0.033))], /UNWRAP_WETH.*not the agent/));
  it('pull the agent’s tokens straight to a stranger', () => refused([pull(USDC, ATTACKER, usdc(100))], /PERMIT2_TRANSFER_FROM.*not the agent/));
  it('pull into the router, transfer out to a stranger', () =>
    refused([pull(USDC, ADDRESS_THIS, usdc(100)), transfer(USDC, ATTACKER, usdc(100))], /TRANSFER.*not the agent/));
  it('a "fee" to a stranger', () =>
    refused([v3In(ADDRESS_THIS, usdc(100), 0n, USDC_WETH), payPortion(WETH, ATTACKER, 5_000n), sweep(WETH, MSG_SENDER, 0n)], /PAY_PORTION.*not the agent/));
  it('a batch pull of someone else’s tokens', () => refused([pullBatch([[TREASURY, ADDRESS_THIS, usdc(100), USDC]])], /must be from the agent/));
  it('a batch pull to a stranger', () => refused([pullBatch([[AGENT, ATTACKER, usdc(100), USDC]])], /not the agent/));

  it('no slippage floor (sandwich bait)', () => refused([v3In(MSG_SENDER, usdc(100), 0n, USDC_WETH)], /slippage|floor/));
  it('router custody with a zero-floor sweep', () => refused([v3In(ADDRESS_THIS, usdc(100), 0n, USDC_WETH), sweep(WETH, MSG_SENDER, 0n)], /floor/));
  it('unwrap with a zero floor', () => refused([v3In(ADDRESS_THIS, usdc(300), 0n, USDC_WETH), unwrap(MSG_SENDER, 0n)], /floor/));
  it('exact-output that overpays', () => refused([v3Out(MSG_SENDER, eth(0.01), usdc(300), v3path(WETH, 500, USDC))], /floor/));
  it('exact-output from ETH without refunding the rest', () =>
    refused([wrap(ADDRESS_THIS, CB), v3Out(MSG_SENDER, usdc(300), eth(0.1), v3path(USDC, 500, WETH), false)], /leaves WETH|leaves 0x/i, { value: eth(0.1) }));
  it('a phantom refund cannot hide a zero floor', () =>
    refused([v3In(MSG_SENDER, usdc(100), 0n, USDC_WETH), transfer(USDC, MSG_SENDER, usdc(100))], /floor/));

  it('Permit2 permit to a stranger', () => refused([permit(USDC, usdc(100), ATTACKER, nowSec + 600n)], /not whitelisted/));
  it('unlimited Permit2 permit', () => refused([permit(USDC, 2n ** 160n - 1n, UR, nowSec + 600n)], /exceeds maxSingleApprovalUsd/));
  it('Permit2 permit that lives for a week', () => refused([permit(USDC, usdc(10), UR, nowSec + 604_800n)], /maxSignatureLifetimeSec/));
  it('Permit2 batch with one bad spender', () => refused([permitBatch([[USDC, usdc(10)], [WETH, eth(0.001)]], ATTACKER)], /not whitelisted/));

  it('swap into an unlisted token', () => refused([v3In(MSG_SENDER, usdc(100), 1n, v3path(USDC, 3000, PEPE))], /not in allowedContracts or tokens/));
  it('payer-is-user with CONTRACT_BALANCE', () => refused([v3In(MSG_SENDER, CB, eth(0.033), USDC_WETH, true)], /router's own balance/));
  it('allow-revert on the sweep that carries the floor', () =>
    refused([v3In(ADDRESS_THIS, usdc(100), 0n, USDC_WETH), sweep(WETH, MSG_SENDER, eth(0.033))], /allow-revert/, { flags: [0, 0x80] }));
  it('commands and inputs that do not line up', () =>
    refused([], /do not line up/, {
      data: encodeFunctionData({ abi: UNIVERSAL_ROUTER_ABI, functionName: 'execute', args: ['0x0000', [v3In(MSG_SENDER, usdc(1), 1n, USDC_WETH)[1]], nowSec] }),
    }));
  it('dirty bits in a command input', () => {
    const [, input] = v3In(MSG_SENDER, usdc(100), eth(0.033), USDC_WETH);
    // Recipient word with garbage in the high bytes: on-chain assembly may read it differently.
    const dirty = `0x${'ff'.repeat(12)}${input.slice(26)}` as Hex;
    return refused([[0x00, dirty]], /non-canonical/);
  });
});

describe('Universal Router: what is not decoded goes to a human', () => {
  it('position-manager calls', async () => {
    const r = await run([[0x14, '0x1234']]);
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(msgs(r)).toMatch(/V4_POSITION_MANAGER_CALL .* is not decoded/);
  });
  it('a router that is not configured', async () => {
    const r = await run([v3In(MSG_SENDER, usdc(100), eth(0.033), USDC_WETH)], { to: OTHER_UR });
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(msgs(r)).toMatch(/not a configured universalRouter/);
  });
  it('an empty plan', async () => {
    expect((await run([])).verdict).toBe('REQUIRE_HUMAN_APPROVAL');
  });
});
