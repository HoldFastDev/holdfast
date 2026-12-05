/** The Holdfast SDK end to end against the in-memory stack: every outcome an agent has to handle. */
import { afterEach, describe, expect, it } from 'vitest';
import type { ApprovalQueue } from '../src/engine/approvalQueue.js';
import { formatAmount, holdfastAccount, HoldfastClient, HoldfastError, HoldfastSignatureRefused, parseAmount } from '../src/sdk/client.js';
import { client, mockUsdc, wire } from './helpers/client.js';
import { AGENT, ATTACKER, buildStack, transfer, TREASURY, USDC, usdc } from './helpers/stack.js';

const queues: ApprovalQueue[] = [];
afterEach(() => {
  for (const q of queues.splice(0)) q.dispose();
});
const stack = (opts: Parameters<typeof buildStack>[0] = {}) => {
  const s = buildStack(opts);
  queues.push(s.queue);
  mockUsdc(s, usdc(1234) + 500_000n);
  return s;
};

const ORDERBOOK = '0x3333333333333333333333333333333333333333';
const order = {
  types: {
    EIP712Domain: [
      { name: 'name', type: 'string' },
      { name: 'chainId', type: 'uint256' },
      { name: 'verifyingContract', type: 'address' },
    ],
    Order: [
      { name: 'maker', type: 'address' },
      { name: 'amount', type: 'uint256' },
    ],
  },
  primaryType: 'Order',
  domain: { name: 'Book', chainId: 1, verifyingContract: ORDERBOOK },
  message: { maker: AGENT, amount: 5 },
};
const drainPermit = {
  types: {
    EIP712Domain: [
      { name: 'name', type: 'string' },
      { name: 'version', type: 'string' },
      { name: 'chainId', type: 'uint256' },
      { name: 'verifyingContract', type: 'address' },
    ],
    Permit: [
      { name: 'owner', type: 'address' },
      { name: 'spender', type: 'address' },
      { name: 'value', type: 'uint256' },
      { name: 'nonce', type: 'uint256' },
      { name: 'deadline', type: 'uint256' },
    ],
  },
  primaryType: 'Permit',
  domain: { name: 'USD Coin', version: '2', chainId: 1, verifyingContract: USDC },
  message: { owner: AGENT, spender: ATTACKER, value: '1000000000', nonce: '0', deadline: '9999999999' },
};

describe('amounts', () => {
  it('parses decimal strings exactly, with no floating point', () => {
    expect(parseAmount('25.5', 6)).toBe(25_500_000n);
    expect(parseAmount('0.000001', 6)).toBe(1n);
    expect(parseAmount('1', 18)).toBe(10n ** 18n);
    expect(parseAmount(' 7 ', 0)).toBe(7n);
    expect(parseAmount('123456789.123456789123456789', 18)).toBe(123456789123456789123456789n);
  });

  it('refuses anything ambiguous instead of rounding', () => {
    for (const bad of ['', '-1', '1e6', '1,000', '0x10', '.5', '5.', 'NaN', '1.2.3']) {
      expect(() => parseAmount(bad, 6), bad).toThrow(HoldfastError);
    }
    expect(() => parseAmount('0.0000001', 6)).toThrow(/more than 6 decimal places/);
  });

  it('formats base units back to a readable amount', () => {
    expect(formatAmount(25_500_000n, 6)).toBe('25.5');
    expect(formatAmount(1n, 6)).toBe('0.000001');
    expect(formatAmount(10n ** 18n, 18)).toBe('1');
    expect(formatAmount(-1_500_000n, 6)).toBe('-1.5');
    expect(formatAmount(0n, 6)).toBe('0');
  });
});

describe('HoldfastClient', () => {
  it('only accepts an agent endpoint URL', () => {
    expect(() => new HoldfastClient({ url: 'not a url' })).toThrow(/Invalid Holdfast URL/);
    expect(() => new HoldfastClient({ url: 'http://h/v1/rpc' })).toThrow(/\/v1\/rpc\/<agentId>/);
    expect(() => new HoldfastClient({ url: 'http://h/v1/rpc/bad agent' })).toThrow(/\/v1\/rpc\/<agentId>/);
    expect(() => new HoldfastClient({ url: 'http://h/v1/rpc/treasury-bot' })).not.toThrow();
  });

  it('reports the managed wallet address; an agent without a firewall-held key gets a clear error', async () => {
    const s = stack();
    expect(await client(s).address()).toBe(AGENT);
    await expect(client(s, 'agent-b').address()).rejects.toThrow(/holds no key for this agent/);
  });

  it('sent: an in-policy transfer is signed by Holdfast and broadcast', async () => {
    const s = stack();
    const outcome = await client(s).transferToken(USDC, TREASURY, '10');
    expect(outcome.status).toBe('sent');
    expect(outcome).toHaveProperty('hash');
    expect(s.chain.sent).toHaveLength(1);
  });

  it('blocked: a transfer to an unknown address is refused with the reason, and nothing is signed', async () => {
    const s = stack();
    const outcome = await client(s).transferToken(USDC, ATTACKER, '10');
    expect(outcome.status).toBe('blocked');
    if (outcome.status !== 'blocked') return;
    expect(outcome.verdict).toBe('REJECT');
    expect(outcome.reason.length).toBeGreaterThan(10);
    expect(outcome.findings.length).toBeGreaterThan(0);
    expect(s.chain.sent).toHaveLength(0);
  });

  it('held → approved: the agent gets an approval id, polls it, and receives the hash once the owner approves', async () => {
    const s = stack();
    const c = client(s);
    const outcome = await c.transferToken(USDC, TREASURY, '1000');
    expect(outcome.status).toBe('held');
    if (outcome.status !== 'held') return;
    expect(outcome.approvalId).toMatch(/^[0-9a-f-]{36}$/);
    expect(Date.parse(outcome.expiresAt)).toBeGreaterThan(Date.now());
    expect(outcome.reason).toMatch(/\$/);
    expect(s.chain.sent).toHaveLength(0);

    expect((await c.approvalStatus(outcome.approvalId)).status).toBe('pending');
    const approved = await s.approvals.approve(outcome.approvalId, '1001');
    expect(approved.ok).toBe(true);
    const final = await c.waitForApproval(outcome.approvalId, { pollMs: 5, timeoutMs: 1000 });
    expect(final.status).toBe('broadcast');
    expect(final.result).toMatch(/^0x[0-9a-f]{64}$/);
    expect(s.chain.sent).toHaveLength(1);
  });

  it('held → rejected: polling reports the rejection and nothing is sent', async () => {
    const s = stack();
    const c = client(s);
    const outcome = await c.sendTransaction({ to: USDC, data: transfer(TREASURY, usdc(1000)) });
    if (outcome.status !== 'held') throw new Error(`expected held, got ${outcome.status}`);
    await s.approvals.reject(outcome.approvalId, '1001');
    expect((await c.approvalStatus(outcome.approvalId)).status).toBe('rejected');
    expect(s.chain.sent).toHaveLength(0);
  });

  it('blocked: a frozen agent gets BLOCK_CRITICAL for every send, even before it knows its address', async () => {
    const s = stack();
    await s.breaker.freeze('agent-a', 'owner', 'kill switch test');
    const fresh = client(s);
    const tx = await fresh.sendTransaction({ to: TREASURY, value: 1n });
    expect(tx).toMatchObject({ status: 'blocked', verdict: 'BLOCK_CRITICAL' });
    expect(tx.status === 'blocked' && tx.reason).toMatch(/frozen/);
    expect(await client(s).transferToken(USDC, TREASURY, '1')).toMatchObject({ status: 'blocked', verdict: 'BLOCK_CRITICAL' });
    expect(await client(s).signTypedData(order)).toMatchObject({ status: 'blocked', verdict: 'BLOCK_CRITICAL' });

    // A client that already knew its address before the freeze gets the same answer.
    await s.breaker.unfreeze('agent-a');
    const warm = client(s);
    await warm.address();
    await s.breaker.freeze('agent-a', 'owner', 'again');
    expect(await warm.transferToken(USDC, TREASURY, '1')).toMatchObject({ status: 'blocked', verdict: 'BLOCK_CRITICAL' });
    expect(s.chain.sent).toHaveLength(0);
  });

  it('typed data: allowed orders come back signed; a drain permit is blocked', async () => {
    const s = stack({ policy: { allowedContracts: [USDC, TREASURY, ORDERBOOK], allowedTypedDataPrimaryTypes: ['Order'] } });
    const c = client(s);
    const signed = await c.signTypedData(order);
    expect(signed.status).toBe('signed');
    expect(signed.status === 'signed' && signed.signature).toMatch(/^0x[0-9a-f]{130}$/);
    expect(await c.signTypedData(drainPermit)).toMatchObject({ status: 'blocked', verdict: 'REJECT' });
  });

  it('failed: a request Holdfast cannot sign for a non-policy reason is a failure with the reason, not an exception', async () => {
    const s = stack();
    const outcome = await client(s).sendTransaction({ to: USDC, data: '0x', value: 0n, gas: 10n });
    expect(outcome).toEqual({ status: 'failed', reason: 'eth_sendTransaction: gas must be between 21000 and 30000000' });
    expect(s.chain.sent).toHaveLength(0);
  });

  it('reads balances in human units', async () => {
    const s = stack();
    s.chain.balanceWei = 15n * 10n ** 17n;
    const c = client(s);
    expect(formatAmount(await c.nativeBalance(), 18)).toBe('1.5');
    const usdcBalance = await c.tokenBalance(USDC);
    expect(usdcBalance).toEqual({ raw: usdc(1234) + 500_000n, decimals: 6, symbol: 'USDC' });
  });

  it('an unknown approval id reads as expired; a malformed one is refused before any request', async () => {
    const s = stack();
    const w = wire(s);
    const c = client(s, 'agent-a', w);
    expect((await c.approvalStatus('00000000-0000-4000-8000-000000000000')).status).toBe('expired');
    const before = w.requests.length;
    await expect(c.approvalStatus('../../admin/api/overview')).rejects.toThrow(/invalid approval id/);
    expect(w.requests.length).toBe(before);
  });

  it('another agent cannot read this agent’s approvals', async () => {
    const s = stack();
    const outcome = await client(s).transferToken(USDC, TREASURY, '1000');
    if (outcome.status !== 'held') throw new Error('expected held');
    expect((await client(s, 'agent-b').approvalStatus(outcome.approvalId)).status).toBe('expired');
  });

  it('sends the bearer token on every request', async () => {
    const s = stack();
    const w = wire(s);
    const c = new HoldfastClient({ url: 'http://holdfast.test/v1/rpc/agent-a', token: 'agent-secret', fetch: w.fetch });
    await c.address();
    const held = await c.transferToken(USDC, TREASURY, '1000');
    if (held.status === 'held') await c.approvalStatus(held.approvalId);
    expect(w.requests.length).toBeGreaterThanOrEqual(3);
    for (const r of w.requests) expect(r.authorization).toBe('Bearer agent-secret');
  });

  it('only transport problems throw', async () => {
    const down = new HoldfastClient({
      url: 'http://holdfast.test/v1/rpc/agent-a',
      fetch: (async () => {
        throw new TypeError('fetch failed');
      }) as typeof fetch,
    });
    await expect(down.sendTransaction({ to: TREASURY })).rejects.toThrow(/unreachable at http:\/\/holdfast.test/);

    const unauthorized = new HoldfastClient({
      url: 'http://holdfast.test/v1/rpc/agent-a',
      fetch: (async () => Response.json({ error: 'unauthorized' }, { status: 401 })) as typeof fetch,
    });
    const err = await unauthorized.address().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(HoldfastError);
    expect((err as HoldfastError).status).toBe(401);
  });
});

describe('holdfastAccount (x402 and other viem-account libraries)', () => {
  const EIP3009 = (to: string, value: bigint) => ({
    types: {
      EIP712Domain: [
        { name: 'name', type: 'string' },
        { name: 'version', type: 'string' },
        { name: 'chainId', type: 'uint256' },
        { name: 'verifyingContract', type: 'address' },
      ],
      TransferWithAuthorization: [
        { name: 'from', type: 'address' },
        { name: 'to', type: 'address' },
        { name: 'value', type: 'uint256' },
        { name: 'validAfter', type: 'uint256' },
        { name: 'validBefore', type: 'uint256' },
        { name: 'nonce', type: 'bytes32' },
      ],
    },
    primaryType: 'TransferWithAuthorization',
    domain: { name: 'USD Coin', version: '2', chainId: 1n, verifyingContract: USDC },
    // bigint values, as payment libraries build them
    message: { from: AGENT, to, value, validAfter: 0n, validBefore: BigInt(Math.floor(Date.now() / 1000) + 300), nonce: `0x${'11'.repeat(32)}` },
  });

  it('signs a small payment, counted against limits; refuses an attacker and holds a large one', async () => {
    const s = stack({ policy: { allowedTypedDataPrimaryTypes: ['TransferWithAuthorization'] } });
    const account = holdfastAccount(client(s), AGENT);
    expect(await account.signTypedData(EIP3009(TREASURY, 50_000n))).toMatch(/^0x[0-9a-f]{130}$/);
    await expect(account.signTypedData(EIP3009(ATTACKER, 50_000n))).rejects.toThrow(/Holdfast refused to sign/);
    const big = await account.signTypedData(EIP3009(TREASURY, usdc(5000))).catch((e: unknown) => e);
    expect(big).toBeInstanceOf(HoldfastSignatureRefused);
    expect((big as HoldfastSignatureRefused).outcome.status).toBe('held');
    await expect(account.signMessage()).rejects.toThrow(/only signs typed data/);
  });
});
