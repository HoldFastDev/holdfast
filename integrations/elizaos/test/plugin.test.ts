/**
 * The plugin against a stand-in Holdfast endpoint: the actions it registers, what they answer when
 * Holdfast sends, refuses or holds, and the wallet provider.
 */
import type { IAgentRuntime } from '@elizaos/core';
import { afterEach, describe, expect, it } from 'vitest';
import { holdfastPlugin, holdfastWalletProvider } from '../src/index.js';

const AGENT = '0x70997970C51812dc3A010C7d01b50e0d17dc79C8';
const TREASURY = '0x2222222222222222222222222222222222222222';
const HASH = `0x${'ab'.repeat(32)}`;
type Reply = { result?: unknown; error?: { code: number; message: string; data?: unknown } };

const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
});

/** Holdfast answers each JSON-RPC method from `answers`; returns what it was sent. */
function holdfast(answers: Record<string, Reply>) {
  const sent: { method: string; params: unknown[]; auth: string | null }[] = [];
  globalThis.fetch = (async (_url: string | URL, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body)) as { id: number; method: string; params: unknown[] };
    sent.push({ method: body.method, params: body.params, auth: new Headers(init?.headers).get('authorization') });
    const a = answers[body.method] ?? (body.method === 'eth_accounts' ? { result: [AGENT] } : { error: { code: -32601, message: 'not here' } });
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: body.id, ...a }), { status: 200 });
  }) as typeof fetch;
  return sent;
}

const runtime = (settings: Record<string, string> = { HOLDFAST_URL: 'http://holdfast.test/v1/rpc/agent', HOLDFAST_TOKEN: 'secret' }) =>
  ({ getSetting: (key: string) => settings[key] ?? null }) as unknown as IAgentRuntime;
const action = (name: string) => holdfastPlugin.actions!.find((a) => a.name === name)!;
const run = async (name: string, parameters: Record<string, unknown>, rt = runtime()) => {
  const replies: string[] = [];
  const result = await action(name).handler(rt, {} as never, undefined, { parameters } as never, async (c) => {
    replies.push(String(c.text));
    return [];
  });
  return { result, replies };
};

describe('holdfastPlugin', () => {
  it("registers one action per Holdfast tool, with the tool's parameters", () => {
    expect(holdfastPlugin.actions!.map((a) => a.name)).toEqual([
      'HOLDFAST_WALLET_ADDRESS',
      'HOLDFAST_GET_BALANCE',
      'HOLDFAST_TRANSFER_TOKEN',
      'HOLDFAST_SEND_NATIVE',
      'HOLDFAST_SEND_TRANSACTION',
      'HOLDFAST_SIGN_TYPED_DATA',
      'HOLDFAST_LIST_TASKS',
      'HOLDFAST_SUBMIT_SIGNED_TASK',
      'HOLDFAST_CHECK_APPROVAL',
    ]);
    expect(action('HOLDFAST_SEND_NATIVE').parameters).toEqual([
      { name: 'to', description: 'Recipient address', required: true, schema: { type: 'string' } },
      { name: 'amount', description: 'Amount in ETH, e.g. "0.05"', required: true, schema: { type: 'string' } },
    ]);
  });

  it('is only offered when HOLDFAST_URL is set', async () => {
    expect(await action('HOLDFAST_SEND_NATIVE').validate(runtime(), {} as never)).toBe(true);
    expect(await action('HOLDFAST_SEND_NATIVE').validate(runtime({}), {} as never)).toBe(false);
  });

  it('sends what Holdfast allows, with the agent token', async () => {
    const sent = holdfast({ eth_sendTransaction: { result: HASH } });
    const { result, replies } = await run('HOLDFAST_SEND_NATIVE', { to: TREASURY, amount: '0.01' });
    expect(result).toMatchObject({ success: true, text: `Sent. Transaction hash: ${HASH}` });
    expect(replies).toEqual([`Sent. Transaction hash: ${HASH}`]);
    expect(sent.at(-1)).toMatchObject({ method: 'eth_sendTransaction', auth: 'Bearer secret' });
    expect((sent.at(-1)!.params[0] as Record<string, unknown>).value).toBe('0x2386f26fc10000');
  });

  it('reports a refusal as a failed action, with the reason', async () => {
    holdfast({
      eth_sendTransaction: {
        error: { code: -32000, message: 'Request rejected by policy', data: { verdict: 'REJECT', findings: [{ rule: 'recipient', verdict: 'REJECT', message: 'recipient is not allowed' }] } },
      },
    });
    const { result } = await run('HOLDFAST_SEND_NATIVE', { to: TREASURY, amount: '0.01' });
    expect(result.success).toBe(false);
    expect(result.text).toMatch(/Blocked by Holdfast \(policy\): recipient is not allowed\. Nothing was signed or sent\./);
  });

  it('says a held request is waiting for the owner', async () => {
    holdfast({ eth_sendTransaction: { error: { code: -32001, message: 'held', data: { approvalId: '11111111-1111-1111-1111-111111111111', reason: 'over the $500 soft limit' } } } });
    const { result } = await run('HOLDFAST_SEND_NATIVE', { to: TREASURY, amount: '1' });
    expect(result.text).toMatch(/11111111-1111-1111-1111-111111111111/);
    expect(result.text).toMatch(/over the \$500 soft limit/);
  });

  it('explains bad parameters instead of throwing', async () => {
    holdfast({});
    const { result } = await run('HOLDFAST_SEND_NATIVE', { to: 'treasury', amount: '1' });
    expect(result).toMatchObject({ success: false, text: 'Holdfast: to must be a 0x address' });
  });

  it('tells the agent when Holdfast is not configured', async () => {
    const { result } = await run('HOLDFAST_SEND_NATIVE', { to: TREASURY, amount: '1' }, runtime({}));
    expect(result).toMatchObject({ success: false, text: 'Holdfast is not configured: set HOLDFAST_URL.' });
  });
});

describe('holdfastWalletProvider', () => {
  it('gives the address and the owner\'s tasks', async () => {
    holdfast({ holdfast_mandates: { result: { mode: 'required', mandates: [{ id: 'invoice-42', task: 'Pay invoice 42', uses: 2, used: 1 }] } } });
    const r = await holdfastWalletProvider.get(runtime(), {} as never, {} as never);
    expect(r.text).toBe(`Wallet ${AGENT}. Its key is held by Holdfast, which checks every transaction against the owner's policy before signing it. Tasks from the owner: "Pay invoice 42" (1 use(s) left).`);
    expect(r.values).toEqual({ holdfastAddress: AGENT, holdfastTaskMode: 'required' });
  });

  it('says plainly when Holdfast is unreachable', async () => {
    globalThis.fetch = (async () => {
      throw new Error('connect ECONNREFUSED');
    }) as typeof fetch;
    const r = await holdfastWalletProvider.get(runtime(), {} as never, {} as never);
    expect(r.text).toMatch(/^Holdfast is unreachable/);
  });
});
