/**
 * Seaport (OpenSea) orders: a signed listing can be filled by anyone until it ends, so its price,
 * who it pays, what it offers and how long it lasts are all checked, for one order, every order in
 * a BulkOrder tree, and orders made live on-chain with validate().
 */
import { encodeFunctionData, type Address, type Hex } from 'viem';
import { describe, expect, it } from 'vitest';
import { SEAPORT_ABI } from '../src/engine/abis.js';
import { parsePolicyConfig } from '../src/engine/config.js';
import { PolicyEngine, type EngineTypedData, type PolicyResult } from '../src/engine/policyEngine.js';
import { InMemorySpendStore } from '../src/engine/spendStore.js';

const AGENT: Address = '0x1111111111111111111111111111111111111111';
const TREASURY: Address = '0x2222222222222222222222222222222222222222';
const ATTACKER: Address = '0xbadbadbadbadbadbadbadbadbadbadbadbadbad0';
const USDC: Address = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const WETH: Address = '0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2';
const PEPE: Address = '0x6982508145454ce325ddbe47a25d4ec3d2311933';
const BAYC: Address = '0xbc4ca0eda7647a8ab7c2061c2e118a18a936f13d';
const OTHER_NFT: Address = '0x60e4d786628fea6478f785a6d7e704777c86a7c6';
const SEAPORT: Address = '0x0000000000000068f116a894984e2db1123eb395';
const CONDUIT: Address = '0x1e0049783f008a0085193e00003d00cd54003c71';
const OPENSEA_FEE: Address = '0x0000a26b00c1f0df003000390027140000faa719';
const ETH: Address = '0x0000000000000000000000000000000000000000';
const ZERO32: Hex = `0x${'00'.repeat(32)}`;

const NOW = 1_765_000_000_000;
const nowSec = Math.floor(NOW / 1000);
const eth = (n: number): bigint => BigInt(Math.round(n * 1e6)) * 10n ** 12n;
const usdc = (n: number): bigint => BigInt(Math.round(n * 1e6));

const config = (extra: Record<string, unknown> = {}) =>
  parsePolicyConfig({
    agents: {
      a: {
        chainId: 1,
        agentAddress: AGENT,
        allowedContracts: [USDC, WETH, BAYC, SEAPORT, CONDUIT],
        whitelistedSpenders: [CONDUIT],
        allowedRecipients: [TREASURY],
        orderFeeRecipients: [OPENSEA_FEE],
        wrappedNative: WETH,
        nativeUsdPrice: '3000',
        tokens: {
          [USDC]: { standard: 'erc20', symbol: 'USDC', decimals: 6, priceUsd: '1' },
          [WETH]: { standard: 'erc20', symbol: 'WETH', decimals: 18, priceUsd: '3000' },
          [BAYC]: { standard: 'erc721', symbol: 'BAYC', decimals: 0, priceUsd: '300' },
        },
        maxOrderLifetimeSec: 2_592_000,
    maxSingleApprovalUsd: 1000,
        softLimitUsd: 500,
        dailyLimitUsd: 2000,
        maxSlippageBps: 100,
        ...extra,
      },
    },
  });
const engine = (extra: Record<string, unknown> = {}) => new PolicyEngine({ config: config(extra), spendStore: new InMemorySpendStore(), now: () => NOW });
const msgs = (r: PolicyResult) => r.findings.map((f) => f.message).join('\n');

type Item = { itemType: number; token: Address; identifierOrCriteria: bigint; startAmount: bigint; endAmount: bigint };
type Pay = Item & { recipient: Address };
const nft = (id: number, collection: Address = BAYC): Item => ({ itemType: 2, token: collection, identifierOrCriteria: BigInt(id), startAmount: 1n, endAmount: 1n });
const ethTo = (recipient: Address, amount: bigint, endAmount = amount): Pay => ({ itemType: 0, token: ETH, identifierOrCriteria: 0n, startAmount: amount, endAmount, recipient });
const tokenTo = (token: Address, recipient: Address, amount: bigint): Pay => ({ itemType: 1, token, identifierOrCriteria: 0n, startAmount: amount, endAmount: amount, recipient });

/** A listing of BAYC #1 for 0.11 ETH ($330) with OpenSea's 1% fee taken from it. */
const order = (o: Partial<{ offerer: Address; offer: Item[]; consideration: Pay[]; orderType: number; endTime: number }> = {}) => ({
  offerer: o.offerer ?? AGENT,
  zone: ETH,
  offer: o.offer ?? [nft(1)],
  consideration: o.consideration ?? [ethTo(AGENT, eth(0.1089)), ethTo(OPENSEA_FEE, eth(0.0011))],
  orderType: o.orderType ?? 0,
  startTime: nowSec,
  endTime: o.endTime ?? nowSec + 7 * 86_400,
  zoneHash: ZERO32,
  salt: 1n,
  conduitKey: '0x0000007b02230091a7ed01230072f7006a004d60a8d4e71d599b8104250f0000' as Hex,
});

const ITEM_TYPES = [
  { name: 'itemType', type: 'uint8' },
  { name: 'token', type: 'address' },
  { name: 'identifierOrCriteria', type: 'uint256' },
  { name: 'startAmount', type: 'uint256' },
  { name: 'endAmount', type: 'uint256' },
];
const TYPES = {
  EIP712Domain: [
    { name: 'name', type: 'string' },
    { name: 'version', type: 'string' },
    { name: 'chainId', type: 'uint256' },
    { name: 'verifyingContract', type: 'address' },
  ],
  OrderComponents: [
    { name: 'offerer', type: 'address' },
    { name: 'zone', type: 'address' },
    { name: 'offer', type: 'OfferItem[]' },
    { name: 'consideration', type: 'ConsiderationItem[]' },
    { name: 'orderType', type: 'uint8' },
    { name: 'startTime', type: 'uint256' },
    { name: 'endTime', type: 'uint256' },
    { name: 'zoneHash', type: 'bytes32' },
    { name: 'salt', type: 'uint256' },
    { name: 'conduitKey', type: 'bytes32' },
    { name: 'counter', type: 'uint256' },
  ],
  OfferItem: ITEM_TYPES,
  ConsiderationItem: [...ITEM_TYPES, { name: 'recipient', type: 'address' }],
};

/** JSON as a wallet would receive it: numbers as decimal strings. */
const json = (v: unknown): unknown =>
  typeof v === 'bigint' ? v.toString() : typeof v === 'number' ? String(v) : Array.isArray(v) ? v.map(json) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, json(x)])) : v;

const signed = (message: Record<string, unknown>, primaryType = 'OrderComponents', types: Record<string, unknown> = TYPES): EngineTypedData => ({
  kind: 'typedData',
  agentId: 'a',
  from: AGENT,
  to: SEAPORT,
  chainId: 1,
  data: { types, primaryType, domain: { name: 'Seaport', version: '1.6', chainId: 1, verifyingContract: SEAPORT }, message: json(message) as Record<string, unknown> },
});
const sign = (o = order(), extra: Record<string, unknown> = {}) => engine(extra).evaluate(signed({ ...o, counter: '0' }));

describe('Seaport: a fair listing is signed', () => {
  it('sells an NFT for more than its value, paying OpenSea its fee', async () => {
    const r = await sign();
    expect(r.verdict, msgs(r)).toBe('ALLOW');
    expect(r.calls).toContain('eip712:OrderComponents');
    expect(r.txUsd).toBe(300);
  });

  it('accepts payment in a priced token (WETH, USDC)', async () => {
    for (const pay of [tokenTo(WETH, AGENT, eth(0.11)), tokenTo(USDC, AGENT, usdc(330))]) {
      const r = await sign(order({ consideration: [pay] }));
      expect(r.verdict, msgs(r)).toBe('ALLOW');
    }
  });

  it('accepts a bid: USDC offered for an NFT of a valued collection', async () => {
    const r = await sign(order({ offer: [{ itemType: 1, token: USDC, identifierOrCriteria: 0n, startAmount: usdc(250), endAmount: usdc(250) }], consideration: [{ ...nft(7), recipient: AGENT }] }));
    expect(r.verdict, msgs(r)).toBe('ALLOW');
  });

  it('sends a listing worth more than the soft limit to the owner', async () => {
    const r = await sign(order({ offer: [nft(1), nft(2)], consideration: [ethTo(AGENT, eth(0.21))] }));
    expect(r.verdict, msgs(r)).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(msgs(r)).toMatch(/soft limit/i);
  });
});

describe('Seaport: listings that give the NFT away are refused', () => {
  const refused = async (o: ReturnType<typeof order>, pattern: RegExp, extra?: Record<string, unknown>) => {
    const r = await sign(o, extra);
    expect(r.verdict, msgs(r)).toBe('REJECT');
    expect(msgs(r)).toMatch(pattern);
  };

  it('for 1 wei', () => refused(order({ consideration: [ethTo(AGENT, 1n)] }), /sells \$300 of assets for at least \$0/));
  it('for nothing at all', () => refused(order({ consideration: [] }), /below the maxSlippageBps/));
  it('paid to a stranger', () => refused(order({ consideration: [ethTo(ATTACKER, eth(0.11))] }), /pays 0xBAdBad.*not the agent/i));
  it('with half the price as a "fee" to a stranger', () => refused(order({ consideration: [ethTo(AGENT, eth(0.055)), ethTo(ATTACKER, eth(0.055))] }), /pays 0xBAdBad/i));
  it('as a Dutch auction that falls to 1 wei', () => refused(order({ consideration: [ethTo(AGENT, eth(0.11), 1n)] }), /below the maxSlippageBps/));
  it('offering any NFT of the collection (criteria)', () => refused(order({ offer: [{ ...nft(0), itemType: 4 }] }), /matching a criteria/));
  it('open for ten years', () => refused(order({ endTime: nowSec + 10 * 365 * 86_400 }), /maxOrderLifetimeSec/));
  it('paid in a token with no price', () => refused(order({ consideration: [tokenTo(PEPE, AGENT, 10n ** 30n)] }), /no configured price/));
  it('from a collection the owner never valued', () => refused(order({ offer: [nft(1, OTHER_NFT)] }), /no configured value/));
  it('offered by someone else', () => refused(order({ offerer: ATTACKER }), /offerer .* is not the agent/));
  it('as a contract order', () => refused(order({ orderType: 4 }), /not a plain listing/));
  it('that has already ended', () => refused(order({ endTime: nowSec - 1 }), /already ended|start or end/));

  it('on a Seaport the owner did not allow', async () => {
    const r = await engine({ allowedContracts: [USDC, WETH, BAYC, CONDUIT] }).evaluate(signed({ ...order(), counter: '0' }));
    expect(r.verdict).toBe('REJECT');
    expect(msgs(r)).toMatch(/allowedContracts/);
  });

  it('with a primary type that is not an order', async () => {
    const r = await engine().evaluate(signed({ ...order(), counter: '0' }, 'Something', { ...TYPES, Something: TYPES.OrderComponents }));
    expect(r.verdict).toBe('REJECT');
  });
});

describe('Seaport: BulkOrder checks every order in the tree', () => {
  const bulkTypes = { ...TYPES, BulkOrder: [{ name: 'tree', type: 'OrderComponents[2]' }] };
  const empty = { ...order(), offer: [], consideration: [], counter: '0' };
  const bulk = (leaves: unknown[]) => engine().evaluate(signed({ tree: leaves }, 'BulkOrder', bulkTypes));

  it('signs a tree of a fair listing and padding', async () => {
    const r = await bulk([{ ...order(), counter: '0' }, empty]);
    expect(r.verdict, msgs(r)).toBe('ALLOW');
  });
  it('refuses a tree hiding a free listing next to a fair one', async () => {
    const r = await bulk([{ ...order(), counter: '0' }, { ...order({ offer: [nft(2)], consideration: [ethTo(AGENT, 1n)] }), counter: '0' }]);
    expect(r.verdict).toBe('REJECT');
    expect(msgs(r)).toMatch(/leaf 2 of 2/);
  });
  it('refuses a tree with only padding', async () => {
    expect((await bulk([empty, empty])).verdict).toBe('REJECT');
  });
});

describe('Seaport: on-chain calls', () => {
  const tx = (data: Hex) => engine().evaluate({ kind: 'transaction', agentId: 'a', from: AGENT, to: SEAPORT, value: 0n, chainId: 1, data });
  const validate = (o: ReturnType<typeof order>) =>
    encodeFunctionData({
      abi: SEAPORT_ABI,
      functionName: 'validate',
      args: [[{ parameters: { ...o, totalOriginalConsiderationItems: BigInt(o.consideration.length) }, signature: '0x' }]],
    } as never);

  it('validate() of a fair listing is allowed', async () => {
    const r = await tx(validate(order()));
    expect(r.verdict, msgs(r)).toBe('ALLOW');
  });
  it('validate() of a free listing is refused: it makes the order live with no signature', async () => {
    const r = await tx(validate(order({ consideration: [ethTo(AGENT, 1n)] })));
    expect(r.verdict).toBe('REJECT');
    expect(msgs(r)).toMatch(/Seaport validate \(order 1\)/);
  });
  it('cancel() and incrementCounter() only withdraw orders', async () => {
    const cancel = encodeFunctionData({ abi: SEAPORT_ABI, functionName: 'cancel', args: [[{ ...order(), counter: 0n }]] } as never);
    expect((await tx(cancel)).verdict).toBe('ALLOW');
    expect((await tx(encodeFunctionData({ abi: SEAPORT_ABI, functionName: 'incrementCounter' } as never))).verdict).toBe('ALLOW');
  });
  it('anything else on Seaport (buying) goes to the owner', async () => {
    const r = await tx('0xfb0f3ee1' as Hex); // fulfillBasicOrder: not decoded
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
  });
});
