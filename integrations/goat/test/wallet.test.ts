/**
 * The wallet client against a stand-in Holdfast endpoint: what GOAT tools get back when Holdfast
 * sends, refuses, or holds a request for the owner.
 */
import { HoldfastClient } from '@holdfastdev/holdfast/sdk';
import { parseAbi, type Chain, type PublicClient } from 'viem';
import { describe, expect, it } from 'vitest';
import { HoldfastRefusal, holdfast } from '../src/index.js';

const AGENT = '0x70997970C51812dc3A010C7d01b50e0d17dc79C8';
const TREASURY = '0x2222222222222222222222222222222222222222';
const USDC = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
const HASH = `0x${'ab'.repeat(32)}`;
const base = { id: 8453, name: 'Base', nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 } } as Chain;
type Reply = { result?: unknown; error?: { code: number; message: string; data?: unknown } };

function wallet(answers: Record<string, Reply>, publicClient: Partial<PublicClient> = {}) {
  const sent: { method: string; params: unknown[] }[] = [];
  const fetch = (async (_url: string | URL, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body)) as { id: number; method: string; params: unknown[] };
    sent.push({ method: body.method, params: body.params });
    const a = answers[body.method] ?? (body.method === 'eth_accounts' ? { result: [AGENT] } : { error: { code: -32601, message: 'not here' } });
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: body.id, ...a }), { status: 200 });
  }) as typeof globalThis.fetch;
  const client = new HoldfastClient({ url: 'http://holdfast.test/v1/rpc/agent', fetch });
  return holdfast({ url: 'http://holdfast.test/v1/rpc/agent', chain: base, client, publicClient: publicClient as PublicClient }).then((w) => ({ w, sent }));
}

const refusal = async (promise: Promise<unknown>) => {
  try {
    await promise;
  } catch (err) {
    return err as Error;
  }
  throw new Error('expected a refusal');
};

const rejected = (rule: string, message: string): Reply => ({
  error: { code: -32000, message: 'Request rejected by policy', data: { verdict: 'REJECT', findings: [{ rule, verdict: 'REJECT', message }] } },
});

describe('HoldfastWalletClient', () => {
  it('reads the agent address from Holdfast and names the chain', async () => {
    const { w } = await wallet({});
    expect(w.getAddress()).toBe(AGENT);
    expect(w.getChain()).toEqual({ type: 'evm', id: 8453, nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 } });
  });

  it('sends what Holdfast allows, encoding GOAT-style calls', async () => {
    const { w, sent } = await wallet({ eth_sendTransaction: { result: HASH } });
    const abi = parseAbi(['function transfer(address to, uint256 amount)']);
    expect(await w.sendTransaction({ to: USDC, abi, functionName: 'transfer', args: [TREASURY, 5_000_000n] })).toEqual({ hash: HASH });
    const tx = sent.at(-1)!.params[0] as Record<string, string>;
    expect(tx.to).toBe(USDC);
    expect(tx.data).toBe(`0xa9059cbb${'0'.repeat(24)}${TREASURY.slice(2)}${(5_000_000).toString(16).padStart(64, '0')}`);
  });

  it('turns a refusal into an error in the words Holdfast gives a model', async () => {
    const { w } = await wallet({ eth_sendTransaction: rejected('recipient', 'recipient is not allowed') });
    const err = await refusal(w.sendTransaction({ to: TREASURY, value: 1n }));
    expect(err).toBeInstanceOf(HoldfastRefusal);
    expect(err.message).toMatch(/^Blocked by Holdfast \(policy\): recipient is not allowed\. Nothing was signed or sent\./);
  });

  it('says a held request is waiting for the owner', async () => {
    const { w } = await wallet({ eth_sendTransaction: { error: { code: -32001, message: 'held', data: { approvalId: '11111111-1111-1111-1111-111111111111', reason: 'over the $500 soft limit' } } } });
    const err = await refusal(w.sendTransaction({ to: TREASURY, value: 1n }));
    expect(err.message).toMatch(/over the \$500 soft limit/);
    expect(err.message).toMatch(/11111111-1111-1111-1111-111111111111/);
  });

  it('refuses paymasters: Holdfast sends from the agent wallet itself', async () => {
    const { w, sent } = await wallet({});
    const err = await refusal(w.sendTransaction({ to: TREASURY, options: { paymaster: { address: TREASURY, input: '0x' } } }));
    expect(err.message).toMatch(/paymasters are not supported/);
    expect(sent.some((s) => s.method === 'eth_sendTransaction')).toBe(false);
  });

  it('signs typed data Holdfast allows, and explains a refusal', async () => {
    const typed = { domain: { name: 'USD Coin', chainId: 1 }, types: {}, primaryType: 'Permit', message: { value: 1n } };
    const ok = await wallet({ eth_signTypedData_v4: { result: `0x${'11'.repeat(65)}` } });
    expect(await ok.w.signTypedData(typed as never)).toEqual({ signature: `0x${'11'.repeat(65)}` });
    expect(ok.sent.at(-1)!.params[1]).toContain('"value":"1"');
    const no = await wallet({ eth_signTypedData_v4: rejected('permit', 'spender is not whitelisted') });
    expect((await refusal(no.w.signTypedData(typed as never))).message).toMatch(/spender is not whitelisted/);
  });

  it('reads through the public client', async () => {
    const { w } = await wallet({}, {
      readContract: (async (p: { functionName: string }) => (p.functionName === 'decimals' ? 6 : 0)) as never,
      getBalance: (async () => 42n) as never,
    });
    expect(await w.read({ address: USDC, abi: parseAbi(['function decimals() view returns (uint8)']), functionName: 'decimals' })).toEqual({ value: 6 });
    expect(await w.getNativeBalance()).toBe(42n);
  });
});
