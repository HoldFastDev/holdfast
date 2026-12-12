/**
 * The wallet provider against a stand-in Holdfast endpoint: what AgentKit actions get back when
 * Holdfast sends, refuses, or holds a request for the owner.
 */
import { HoldfastClient } from '@holdfastdev/holdfast/sdk';
import type { Chain, PublicClient } from 'viem';
import { describe, expect, it } from 'vitest';
import { HoldfastRefusal, HoldfastWalletProvider, holdfastActionProvider } from '../src/index.js';

const AGENT = '0x70997970C51812dc3A010C7d01b50e0d17dc79C8';
const TREASURY = '0x2222222222222222222222222222222222222222';
const HASH = `0x${'ab'.repeat(32)}`;
const base = { id: 8453, name: 'Base' } as Chain;

type Reply = { result?: unknown; error?: { code: number; message: string; data?: unknown } };

/** A Holdfast endpoint that answers each method from `answers`, and records what it was sent. */
function holdfast(answers: Record<string, Reply | ((params: unknown[]) => Reply)>) {
  const sent: { method: string; params: unknown[] }[] = [];
  const fetch = (async (url: string | URL, init?: RequestInit) => {
    const href = String(url);
    if (href.includes('/approvals/')) {
      return new Response(JSON.stringify({ status: 'rejected', expiresAt: '' }), { status: 200 });
    }
    const body = JSON.parse(String(init?.body)) as { id: number; method: string; params: unknown[] };
    sent.push({ method: body.method, params: body.params });
    const a = answers[body.method] ?? (body.method === 'eth_accounts' ? { result: [AGENT] } : { error: { code: -32601, message: 'not here' } });
    const reply = typeof a === 'function' ? a(body.params) : a;
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: body.id, ...reply }), { status: 200 });
  }) as typeof globalThis.fetch;
  return { client: new HoldfastClient({ url: 'http://holdfast.test/v1/rpc/agent', fetch }), sent };
}

const provider = (answers: Parameters<typeof holdfast>[0], extra: { approvalWaitMs?: number } = {}) => {
  const h = holdfast(answers);
  return HoldfastWalletProvider.configure({ url: 'http://holdfast.test/v1/rpc/agent', chain: base, client: h.client, publicClient: {} as PublicClient, ...extra }).then((p) => ({ p, sent: h.sent }));
};

const refused = async (promise: Promise<unknown>): Promise<string> => {
  try {
    await promise;
  } catch (err) {
    return (err as Error).message;
  }
  throw new Error('expected a refusal');
};

describe('HoldfastWalletProvider', () => {
  it('reads the agent address from Holdfast and names the network', async () => {
    const { p } = await provider({});
    expect(p.getAddress()).toBe(AGENT);
    expect(p.getNetwork()).toEqual({ protocolFamily: 'evm', chainId: '8453', networkId: 'base-mainnet' });
    expect(p.getName()).toBe('holdfast_wallet_provider');
  });

  it('sends what Holdfast allows and returns the hash', async () => {
    const { p, sent } = await provider({ eth_sendTransaction: { result: HASH } });
    expect(await p.nativeTransfer(TREASURY, '1000')).toBe(HASH);
    expect(sent.at(-1)).toMatchObject({ method: 'eth_sendTransaction' });
    expect((sent.at(-1)!.params[0] as Record<string, unknown>).to).toBe(TREASURY);
  });

  it('turns a refusal into an error the model can act on', async () => {
    const { p } = await provider({
      eth_sendTransaction: {
        error: { code: -32000, message: 'Request rejected by policy', data: { verdict: 'REJECT', findings: [{ rule: 'recipient', verdict: 'REJECT', message: 'recipient is not allowed' }] } },
      },
    });
    const message = await refused(p.sendTransaction({ to: TREASURY, data: '0x' }));
    expect(message).toMatch(/^Refused by Holdfast: recipient is not allowed\. Nothing was signed or sent\. Do not try to work around this/);
  });

  it('points the model at its tasks when no task covers the request', async () => {
    const { p } = await provider({
      eth_sendTransaction: {
        error: { code: -32000, message: 'Request rejected by policy', data: { verdict: 'REJECT', findings: [{ rule: 'mandate', verdict: 'REJECT', message: 'not part of any task the owner gave' }] } },
      },
    });
    expect(await refused(p.sendTransaction({ to: TREASURY }))).toMatch(/check holdfast_list_tasks/);
  });

  it('says a held request is waiting for the owner, and can wait for the answer', async () => {
    const held = { error: { code: -32001, message: 'held', data: { approvalId: '11111111-1111-1111-1111-111111111111', reason: 'over the $500 soft limit' } } };
    const { p } = await provider({ eth_sendTransaction: held });
    const message = await refused(p.sendTransaction({ to: TREASURY }));
    expect(message).toMatch(/waiting for the owner's approval \(over the \$500 soft limit\)\. Approval id 11111111-/);

    const waiting = await provider({ eth_sendTransaction: held }, { approvalWaitMs: 50 });
    expect(await refused(waiting.p.sendTransaction({ to: TREASURY }))).toMatch(/the owner's answer: rejected/);
  });

  it('never signs a raw hash or a transaction it does not send', async () => {
    const { p, sent } = await provider({});
    expect(await refused(p.sign(HASH as `0x${string}`))).toMatch(/never signs a raw hash/);
    expect(await refused(p.signTransaction({ to: TREASURY }))).toMatch(/does not sign transactions without sending/);
    expect(sent.every((s) => s.method === 'eth_accounts')).toBe(true);
  });

  it('refuses contract deployments', async () => {
    const { p } = await provider({});
    expect(await refused(p.sendTransaction({ data: '0x6000' }))).toMatch(/does not deploy contracts/);
  });

  it('signs typed data Holdfast allows, and explains a refusal', async () => {
    const { p } = await provider({ eth_signTypedData_v4: { result: `0x${'11'.repeat(65)}` } });
    expect(await p.signTypedData({ primaryType: 'Permit' })).toBe(`0x${'11'.repeat(65)}`);
    const no = await provider({ eth_signTypedData_v4: { error: { code: -32000, message: 'rejected', data: { verdict: 'REJECT', findings: [{ rule: 'permit', verdict: 'REJECT', message: 'spender is not whitelisted' }] } } } });
    const err = await no.p.signTypedData({ primaryType: 'Permit' }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(HoldfastRefusal);
    expect((err as HoldfastRefusal).outcome.status).toBe('blocked');
  });
});

describe('holdfastActionProvider', () => {
  it('lists the tasks the owner gave', async () => {
    const { p } = await provider({
      holdfast_mandates: {
        result: { mode: 'required', mandates: [{ id: 'invoice-42', task: 'Pay invoice 42', uses: 1, used: 0, remaining: ['50 USDC left to pay'], expiresAt: '2026-12-12T20:00:00.000Z' }] },
      },
    });
    const actions = holdfastActionProvider().getActions(p);
    expect(actions.map((a) => a.name)).toEqual(['holdfast_list_tasks', 'holdfast_check_approval']);
    expect(await actions[0]!.invoke({})).toBe('Mode: required. Active tasks:\n- "Pay invoice 42" (id invoice-42): 1 of 1 use(s) left, 50 USDC left to pay; expires 2026-12-12T20:00:00.000Z.');
  });

  it('reports what the owner decided', async () => {
    const { p } = await provider({});
    const check = holdfastActionProvider().getActions(p)[1]!;
    expect(await check.invoke({ approvalId: '11111111-1111-1111-1111-111111111111' })).toMatch(/The owner rejected it/);
  });
});
