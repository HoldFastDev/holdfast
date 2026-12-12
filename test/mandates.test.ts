/**
 * Mandates: a transaction must be what the owner asked for, not just something the policy allows.
 * These are the attacks a static policy cannot see: a prompt-injected agent paying the right
 * person too much, swapping the wrong way, approving more than the task needs, repeating a
 * payment, or acting when nobody asked it to.
 */
import { encodeFunctionData, getAddress, type Address, type Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { describe, expect, it } from 'vitest';
import { AAVE_POOL_ABI, ERC20_ABI, UNISWAP_V3_SWAP_ROUTER02_ABI } from '../src/engine/abis.js';
import { parsePolicyConfig } from '../src/engine/config.js';
import {
  InMemoryMandateStore,
  MandateError,
  mandateText,
  parseMandate,
  summarizeEffects,
  verifyMandateSignature,
} from '../src/engine/mandates.js';
import { PolicyEngine, type EngineRequest, type PolicyResult } from '../src/engine/policyEngine.js';
import { InMemorySpendStore } from '../src/engine/spendStore.js';

const AGENT: Address = '0x1111111111111111111111111111111111111111';
const TREASURY: Address = '0x2222222222222222222222222222222222222222';
const VENDOR: Address = '0x4444444444444444444444444444444444444444';
const ATTACKER: Address = '0xbadbadbadbadbadbadbadbadbadbadbadbadbad0';
const USDC: Address = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const WETH: Address = '0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2';
const ROUTER: Address = '0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45';
const POOL: Address = '0x87870bca3f3fd6335c3f4ce8392d69350b4fa4e2';
const START = Date.parse('2026-12-07T12:00:00Z');

const ISSUER = privateKeyToAccount('0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba');
const STRANGER = privateKeyToAccount('0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e');

const usdc = (n: number): bigint => BigInt(Math.round(n * 1e6));
const eth = (n: number): bigint => BigInt(Math.round(n * 1e6)) * 10n ** 12n;

function setup(mode: 'off' | 'optional' | 'required' = 'required') {
  let now = START;
  const config = parsePolicyConfig({
    agents: {
      a: {
        chainId: 1,
        agentAddress: AGENT,
        allowedContracts: [USDC, WETH, ROUTER, POOL, TREASURY],
        whitelistedSpenders: [ROUTER, POOL],
        allowedRecipients: [TREASURY, VENDOR],
        uniswapV3Routers: [ROUTER],
        aavePools: [POOL],
        wrappedNative: WETH,
        nativeUsdPrice: '3000',
        tokens: {
          [USDC]: { standard: 'erc20', symbol: 'USDC', decimals: 6, priceUsd: '1' },
          [WETH]: { standard: 'erc20', symbol: 'WETH', decimals: 18, priceUsd: '3000' },
        },
        maxSingleApprovalUsd: 1000,
        softLimitUsd: 500,
        dailyLimitUsd: 5000,
        maxSlippageBps: 100,
        mandates: { mode, issuers: [ISSUER.address] },
      },
    },
  });
  const mandates = new InMemoryMandateStore();
  const engine = new PolicyEngine({ config, spendStore: new InMemorySpendStore(), mandates, now: () => now });
  const policy = config.get('a')!;
  const add = (raw: Record<string, unknown>, issuedBy = 'admin') => {
    const m = parseMandate({ expiresIn: 3600, ...raw }, { agentId: 'a', policy, now, issuedBy, signed: false, newId: () => `m-${Math.random()}` });
    mandates.add(m);
    return m;
  };
  return { engine, mandates, policy, add, advance: (ms: number) => (now += ms), now: () => now };
}

const tx = (to: Address, data: Hex, value = 0n): EngineRequest => ({ kind: 'transaction', agentId: 'a', from: AGENT, to, value, data, chainId: 1 });
const transfer = (to: Address, amount: bigint) => tx(USDC, encodeFunctionData({ abi: ERC20_ABI, functionName: 'transfer', args: [to, amount] }));
const approve = (spender: Address, amount: bigint) => tx(USDC, encodeFunctionData({ abi: ERC20_ABI, functionName: 'approve', args: [spender, amount] }));
const swap = (tokenIn: Address, tokenOut: Address, amountIn: bigint, minOut: bigint) =>
  tx(
    ROUTER,
    encodeFunctionData({
      abi: UNISWAP_V3_SWAP_ROUTER02_ABI,
      functionName: 'exactInputSingle',
      args: [{ tokenIn, tokenOut, fee: 500, recipient: AGENT, amountIn, amountOutMinimum: minOut, sqrtPriceLimitX96: 0n }],
    } as never),
  );
const msgs = (r: PolicyResult) => r.findings.map((f) => f.message).join('\n');
const PAY_INVOICE = { task: 'Pay invoice 42 to Treasury', allow: [{ pay: { to: TREASURY, token: 'USDC', max: '50' } }] };

describe('required mode: only what the owner asked for', () => {
  it('refuses everything when the owner has given no task, even what the policy allows', async () => {
    const { engine } = setup();
    const r = await engine.evaluate(transfer(TREASURY, usdc(10)));
    expect(r.verdict).toBe('REJECT');
    expect(msgs(r)).toMatch(/no active mandate/);
  });

  it('allows the payment the task describes, once', async () => {
    const s = setup();
    s.add(PAY_INVOICE);
    const first = await s.engine.evaluate(transfer(TREASURY, usdc(50)));
    expect(first.verdict, msgs(first)).toBe('ALLOW');
    expect(first.mandate?.task).toBe('Pay invoice 42 to Treasury');
    const again = await s.engine.evaluate(transfer(TREASURY, usdc(50)));
    expect(again.verdict).toBe('REJECT');
  });

  it('refuses paying the right person more than the task says', async () => {
    const s = setup();
    s.add(PAY_INVOICE);
    const r = await s.engine.evaluate(transfer(TREASURY, usdc(400)));
    expect(r.verdict).toBe('REJECT');
    expect(msgs(r)).toMatch(/paying 400 USDC to .* is not part of "Pay invoice 42 to Treasury"/);
  });

  it('refuses paying someone else the policy allows', async () => {
    const s = setup();
    s.add(PAY_INVOICE);
    expect((await s.engine.evaluate(transfer(VENDOR, usdc(50)))).verdict).toBe('REJECT');
  });

  it('never overrides the policy: a mandate naming a stranger does not let a payment through', async () => {
    const s = setup();
    s.add({ task: 'pay a stranger', allow: [{ pay: { to: ATTACKER, token: 'USDC', max: '50' } }] });
    const r = await s.engine.evaluate(transfer(ATTACKER, usdc(10)));
    expect(r.verdict).toBe('REJECT');
    expect(msgs(r)).toMatch(/not in allowedRecipients/);
  });

  it('splits a budget across uses, and stops at the budget or the last use', async () => {
    const s = setup();
    s.add({ task: 'Pay the vendor in parts', allow: [{ pay: { to: VENDOR, token: 'USDC', max: '50' } }], uses: 3 });
    expect((await s.engine.evaluate(transfer(VENDOR, usdc(30)))).verdict).toBe('ALLOW');
    const over = await s.engine.evaluate(transfer(VENDOR, usdc(30)));
    expect(over.verdict).toBe('REJECT');
    expect((await s.engine.evaluate(transfer(VENDOR, usdc(20)))).verdict).toBe('ALLOW');
    expect((await s.engine.evaluate(transfer(VENDOR, usdc(0.5)))).verdict).toBe('REJECT'); // 50 spent
  });

  it('stops at the last use', async () => {
    const s = setup();
    s.add({ task: 'Two small payments', allow: [{ pay: { to: VENDOR, token: 'USDC', max: '100' } }], uses: 2 });
    expect((await s.engine.evaluate(transfer(VENDOR, usdc(1)))).verdict).toBe('ALLOW');
    expect((await s.engine.evaluate(transfer(VENDOR, usdc(1)))).verdict).toBe('ALLOW');
    expect((await s.engine.evaluate(transfer(VENDOR, usdc(1)))).verdict).toBe('REJECT');
  });

  it('expires', async () => {
    const s = setup();
    s.add({ ...PAY_INVOICE, expiresIn: 60 });
    s.advance(61_000);
    expect((await s.engine.evaluate(transfer(TREASURY, usdc(50)))).verdict).toBe('REJECT');
  });

  it('can be revoked', async () => {
    const s = setup();
    const m = s.add(PAY_INVOICE);
    expect(s.mandates.revoke('a', m.id)).toBe(true);
    expect((await s.engine.evaluate(transfer(TREASURY, usdc(50)))).verdict).toBe('REJECT');
  });

  it('holds a total dollar budget across actions', async () => {
    const s = setup();
    s.add({ task: 'Pay up to $60 in total', allow: [{ pay: { to: VENDOR, token: 'USDC', max: '100' } }], maxUsd: 60, uses: 5 });
    expect((await s.engine.evaluate(transfer(VENDOR, usdc(50)))).verdict).toBe('ALLOW');
    const r = await s.engine.evaluate(transfer(VENDOR, usdc(20)));
    expect(r.verdict).toBe('REJECT');
    expect(msgs(r)).toMatch(/budget/);
  });

  it('only one of two simultaneous requests gets a single-use task', async () => {
    const s = setup();
    s.add(PAY_INVOICE);
    const [x, y] = await Promise.all([s.engine.evaluate(transfer(TREASURY, usdc(50))), s.engine.evaluate(transfer(TREASURY, usdc(50)))]);
    expect([x.verdict, y.verdict].sort()).toEqual(['ALLOW', 'REJECT']);
  });

  it('lets revocations through without a task', async () => {
    const s = setup();
    expect((await s.engine.evaluate(approve(ROUTER, 0n))).verdict).toBe('ALLOW');
  });
});

describe('required mode: swaps and approvals', () => {
  const SWAP = { task: 'Swap 30 USDC for WETH', allow: [{ swap: { sell: 'USDC', buy: 'WETH', maxSell: '30' } }] };

  it('allows the swap the task describes', async () => {
    const s = setup();
    s.add(SWAP);
    const r = await s.engine.evaluate(swap(USDC, WETH, usdc(30), eth(0.0099)));
    expect(r.verdict, msgs(r)).toBe('ALLOW');
  });

  it('refuses swapping ten times as much', async () => {
    const s = setup();
    s.add(SWAP);
    const r = await s.engine.evaluate(swap(USDC, WETH, usdc(300), eth(0.099)));
    expect(r.verdict).toBe('REJECT');
    expect(msgs(r)).toMatch(/spending 270 USDC is more than the task allows/);
  });

  it('refuses swapping the other way', async () => {
    const s = setup();
    s.add(SWAP);
    const r = await s.engine.evaluate(swap(WETH, USDC, eth(0.01), usdc(29.7)));
    expect(r.verdict).toBe('REJECT');
    expect(msgs(r)).toMatch(/a swap into USDC is not part of/);
  });

  it('treats ETH and WETH as the same side of a swap', async () => {
    const s = setup();
    s.add({ task: 'Swap 30 USDC for ETH', allow: [{ swap: { sell: 'USDC', buy: 'ETH', maxSell: '30' } }] });
    expect((await s.engine.evaluate(swap(USDC, WETH, usdc(30), eth(0.0099)))).verdict).toBe('ALLOW');
  });

  it('lets a swap task approve what it sells, to a trusted spender, up to what is left', async () => {
    const s = setup();
    s.add({ task: 'Buy WETH with 100 USDC', allow: [{ swap: { sell: 'USDC', buy: 'WETH', maxSell: '100' } }], uses: 2 });
    expect((await s.engine.evaluate(approve(ROUTER, usdc(1000)))).verdict).toBe('REJECT');
    expect((await s.engine.evaluate(approve(ATTACKER, usdc(100)))).verdict).not.toBe('ALLOW');
    expect((await s.engine.evaluate(approve(ROUTER, usdc(100)))).verdict).toBe('ALLOW');
  });

  it('allows the approval a task needs, and refuses a bigger one', async () => {
    const s = setup();
    s.add({ task: 'Approve the router for this swap', allow: [{ approve: { token: 'USDC', spender: ROUTER, max: '30' } }] });
    expect((await s.engine.evaluate(approve(ROUTER, usdc(1000)))).verdict).toBe('REJECT');
    expect((await s.engine.evaluate(approve(ROUTER, usdc(30)))).verdict).toBe('ALLOW');
  });

  it('refuses a payment hidden next to an allowed swap in the same task', async () => {
    const s = setup();
    s.add(SWAP);
    expect((await s.engine.evaluate(transfer(TREASURY, usdc(30)))).verdict).toBe('REJECT');
  });
});

describe('required mode: lending and anything else', () => {
  const pool = (functionName: string, args: unknown[]) => tx(POOL, encodeFunctionData({ abi: AAVE_POOL_ABI, functionName, args } as never));

  it('deposits and withdraws only as the task says', async () => {
    const s = setup();
    s.add({ task: 'Put 50 USDC to work on Aave', allow: [{ deposit: { into: POOL, token: 'USDC', max: '50' } }] });
    expect((await s.engine.evaluate(pool('supply', [USDC, usdc(500), AGENT, 0]))).verdict).toBe('REJECT');
    expect((await s.engine.evaluate(pool('withdraw', [USDC, usdc(10), AGENT]))).verdict).toBe('REJECT');
    expect((await s.engine.evaluate(pool('supply', [USDC, usdc(50), AGENT, 0]))).verdict).toBe('ALLOW');
  });

  it('covers position changes at the same pool', async () => {
    const s = setup();
    s.add({ task: 'Withdraw from Aave', allow: [{ withdraw: { from: POOL } }] });
    expect((await s.engine.evaluate(pool('setUserUseReserveAsCollateral', [USDC, false]))).verdict).toBe('ALLOW');
  });

  it('names an otherwise unnamed call with a call action', async () => {
    const s = setup();
    const weird = tx(ROUTER, '0x12345678' as Hex);
    // The policy itself sends an unknown function to the owner; the mandate can't make it safe.
    s.add({ task: 'Poke the router', allow: [{ call: { to: ROUTER, function: '0x12345678' } }] });
    expect((await s.engine.evaluate(weird)).verdict).toBe('REQUIRE_HUMAN_APPROVAL');
  });
});

describe('optional mode: a mandate is the owner saying yes in advance', () => {
  it('lets a task-covered payment over the soft limit through without a hold', async () => {
    const s = setup('optional');
    s.add({ task: 'Pay the $800 vendor invoice', allow: [{ pay: { to: VENDOR, token: 'USDC', max: '800' } }] });
    const r = await s.engine.evaluate(transfer(VENDOR, usdc(800)));
    expect(r.verdict, msgs(r)).toBe('ALLOW');
    expect(r.mandate?.task).toBe('Pay the $800 vendor invoice');
  });

  it('holds the same payment without a mandate, and still allows small ones', async () => {
    const s = setup('optional');
    expect((await s.engine.evaluate(transfer(VENDOR, usdc(800)))).verdict).toBe('REQUIRE_HUMAN_APPROVAL');
    expect((await s.engine.evaluate(transfer(VENDOR, usdc(80)))).verdict).toBe('ALLOW');
  });

  it('does nothing when mandates are off', async () => {
    const s = setup('off');
    s.add({ task: 'Pay the $800 vendor invoice', allow: [{ pay: { to: VENDOR, token: 'USDC', max: '800' } }] });
    expect((await s.engine.evaluate(transfer(VENDOR, usdc(800)))).verdict).toBe('REQUIRE_HUMAN_APPROVAL');
  });
});

describe('typed data under mandates', () => {
  const sig = (primaryType: string, message: Record<string, unknown>, types: Record<string, unknown>): EngineRequest => ({
    kind: 'typedData',
    agentId: 'a',
    from: AGENT,
    to: USDC,
    chainId: 1,
    data: {
      domain: { name: 'USD Coin', version: '2', chainId: 1, verifyingContract: USDC },
      types: {
        EIP712Domain: [
          { name: 'name', type: 'string' },
          { name: 'version', type: 'string' },
          { name: 'chainId', type: 'uint256' },
          { name: 'verifyingContract', type: 'address' },
        ],
        ...types,
      },
      primaryType,
      message,
    },
  });
  const pay3009 = (to: Address, value: bigint) =>
    sig(
      'TransferWithAuthorization',
      { from: AGENT, to, value: value.toString(), validAfter: '0', validBefore: String(START / 1000 + 600), nonce: `0x${'11'.repeat(32)}` },
      {
        TransferWithAuthorization: [
          { name: 'from', type: 'address' },
          { name: 'to', type: 'address' },
          { name: 'value', type: 'uint256' },
          { name: 'validAfter', type: 'uint256' },
          { name: 'validBefore', type: 'uint256' },
          { name: 'nonce', type: 'bytes32' },
        ],
      },
    );

  it('matches an x402-style signed payment like any payment', async () => {
    const s = setup();
    s.add({ task: 'Pay for the API call', allow: [{ pay: { to: VENDOR, token: 'USDC', max: '0.05' } }] });
    expect((await s.engine.evaluate(pay3009(VENDOR, usdc(5)))).verdict).toBe('REJECT'); // the $450 overbilling
    expect((await s.engine.evaluate(pay3009(VENDOR, usdc(0.02)))).verdict).toBe('ALLOW');
  });
});

describe('parsing mandates', () => {
  const policyOf = () => setup().policy;
  const parse = (raw: Record<string, unknown>, signed = false) =>
    parseMandate(raw, { agentId: 'a', policy: policyOf(), now: START, issuedBy: 'admin', signed, newId: () => 'generated' });

  it('reads symbols, addresses and human amounts', () => {
    const m = parse({ task: 't', allow: [{ pay: { to: TREASURY, token: 'usdc', max: '12.5' } }, { swap: { sell: 'ETH', buy: USDC, maxSell: 0.5 } }], expiresIn: 60 });
    expect(m.actions[0]).toMatchObject({ type: 'pay', token: USDC, max: 12_500_000n });
    expect(m.id).toBe('generated');
    expect(m.maxUses).toBe(1);
  });

  it('reads expiry as seconds or a short duration', () => {
    const at = (expiresIn: unknown) => parse({ task: 't', allow: [{ withdraw: { from: POOL } }], expiresIn }).expiresAt - START;
    expect([at(90), at('90'), at('45m'), at('2h'), at('1d')]).toEqual([90_000, 90_000, 2_700_000, 7_200_000, 86_400_000]);
  });

  it('explains what is wrong, with a path', () => {
    const bad: [Record<string, unknown>, RegExp][] = [
      [{ task: 't', allow: [{ pay: { to: TREASURY, token: 'DOGE', max: '1' } }], expiresIn: 60 }, /allow\[0\]\.pay\.token: unknown token "DOGE"/],
      [{ task: 't', allow: [{ pay: { to: TREASURY, token: 'USDC', max: '1.0000001' } }], expiresIn: 60 }, /more than 6 decimals/],
      [{ task: 't', allow: [{ pay: { to: TREASURY, token: 'USDC', max: '-1' } }], expiresIn: 60 }, /positive decimal/],
      [{ task: 't', allow: [{ steal: {} }], expiresIn: 60 }, /exactly one of/],
      [{ task: 't', allow: [], expiresIn: 60 }, /1-16 actions/],
      [{ task: '', allow: [{ withdraw: { from: POOL } }], expiresIn: 60 }, /task/],
      [{ task: 't', allow: [{ withdraw: { from: POOL } }], expiresIn: 999_999 }, /maxLifetimeSec/],
      [{ task: 't', allow: [{ withdraw: { from: POOL } }] }, /every task needs an end/],
      [{ task: 't', allow: [{ withdraw: { from: POOL } }], expiresIn: 'soon' }, /duration like "30m"/],
      [{ task: 't', allow: [{ withdraw: { from: POOL } }], expiresIn: '0h' }, /duration like "30m"/],
      [{ task: 't', allow: [{ withdraw: { from: POOL } }], expiresIn: '2d' }, /maxLifetimeSec/],
      [{ task: 't', allow: [{ swap: { sell: 'ETH', buy: 'WETH', maxSell: '1' } }], expiresIn: 60 }, /same asset/],
      [{ task: 't', allow: [{ withdraw: { from: POOL } }], expiresIn: 60, sneaky: 1 }, /sneaky: is not a mandate field/],
    ];
    for (const [raw, pattern] of bad) expect(() => parse(raw)).toThrow(pattern);
  });

  it('requires a signed mandate to carry its own id, agent and absolute expiry', () => {
    expect(() => parse({ agentId: 'a', task: 't', allow: [{ withdraw: { from: POOL } }], expiresIn: 60 }, true)).toThrow(MandateError);
    expect(() => parse({ task: 't', id: 'x', allow: [{ withdraw: { from: POOL } }], expiresAt: START / 1000 + 60 }, true)).toThrow(/must name its agent/);
  });
});

describe('signed mandates', () => {
  const raw = {
    id: 'invoice-42',
    agentId: 'a',
    task: 'Pay invoice 42 to Treasury',
    allow: [{ pay: { to: TREASURY, token: 'USDC', max: '50' } }],
    expiresAt: START / 1000 + 3600,
  };
  const issuers = new Set([ISSUER.address.toLowerCase() as never]);

  it('renders a readable text for the owner to sign', () => {
    expect(mandateText(raw)).toBe(
      [
        'Holdfast mandate',
        'Agent: a',
        'Task: Pay invoice 42 to Treasury',
        'Id: invoice-42',
        'Expires: 2026-12-07T13:00:00.000Z',
        'Uses: 1',
        'Allow: pay up to 50 USDC to 0x2222222222222222222222222222222222222222',
      ].join('\n'),
    );
  });

  it("accepts the issuer's signature and rejects a stranger's or a changed mandate", async () => {
    const good = await ISSUER.signMessage({ message: mandateText(raw) });
    expect(await verifyMandateSignature(raw, good, issuers)).toBe(ISSUER.address.toLowerCase());
    const failure = async (r: Record<string, unknown>, signature: string): Promise<string> => {
      try {
        await verifyMandateSignature(r, signature, issuers);
        return 'verified';
      } catch (e) {
        return (e as Error).message;
      }
    };
    const changed = { ...raw, allow: [{ pay: { to: TREASURY, token: 'USDC', max: '5000' } }] };
    expect(await failure(changed, good)).toMatch(/not in mandates.issuers/);
    const other = await STRANGER.signMessage({ message: mandateText(raw) });
    expect(await failure(raw, other)).toMatch(/not in mandates.issuers/);
    expect(await failure(raw, '0x1234')).toMatch(/65-byte/);
  });
});

describe('what a request does, in plain words', () => {
  const policy = () => setup().policy;
  const C = (a: Address) => getAddress(a);
  const key = (a: string) => a.toLowerCase() as `0x${string}`;

  it('reads every kind of effect as a sentence', () => {
    expect(
      summarizeEffects(
        [
          { kind: 'pay', asset: key(USDC), to: key(TREASURY), amount: 400_000_000n },
          { kind: 'pay', asset: 'native', to: key(TREASURY), amount: 10n ** 17n },
          { kind: 'approve', token: key(USDC), spender: key(ROUTER), amount: 50_000_000n },
          { kind: 'approve', token: key(USDC), spender: key(ROUTER), amount: 2n ** 256n - 1n },
          { kind: 'approve', token: key(USDC), spender: key(ROUTER), amount: 0n },
          { kind: 'swap', buy: key(WETH) },
          { kind: 'call', to: key(POOL), selector: 'eip712:Permit' },
          { kind: 'call', to: key(POOL), selector: '0xdeadbeef' },
        ],
        policy(),
      ),
    ).toEqual([
      `Pays 400 USDC to ${TREASURY}`,
      `Pays 0.1 ETH to ${TREASURY}`,
      `Lets ${C(ROUTER)} spend up to 50 USDC`,
      `Lets ${C(ROUTER)} spend all of the agent's USDC`,
      `Revokes ${C(ROUTER)}'s permission to spend USDC`,
      'Swaps into WETH',
      `Signs a Permit message for ${C(POOL)}`,
      `Calls 0xdeadbeef on ${C(POOL)}, which Holdfast can't decode`,
    ]);
  });

  it('says each thing once', () => {
    const pay = { kind: 'swap', buy: key(WETH) } as const;
    expect(summarizeEffects([pay, pay], policy())).toEqual(['Swaps into WETH']);
  });
});
