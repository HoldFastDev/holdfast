/**
 * x402: an agent paying services it has never seen, by signing EIP-3009 transfers. With x402 limits
 * set, unlisted payees are allowed, but only in small amounts and within their own daily budget;
 * listed payees keep the agent's normal limits. Without them, only listed payees can be paid.
 */
import { afterEach, describe, expect, it } from 'vitest';
import type { ApprovalQueue } from '../src/engine/approvalQueue.js';
import { parsePolicyConfig } from '../src/engine/config.js';
import { holdfastAccount, HoldfastSignatureRefused } from '../src/sdk/client.js';
import { client, mockUsdc } from './helpers/client.js';
import { AGENT, buildStack, policy, TREASURY, USDC, usdc } from './helpers/stack.js';

const SERVICE = '0x4444444444444444444444444444444444444444';
const OTHER_SERVICE = '0x5555555555555555555555555555555555555555';
const cents = (n: number) => BigInt(n) * 10_000n;

let nonce = 0;
const payment = (to: string, value: bigint, primaryType: 'TransferWithAuthorization' | 'ReceiveWithAuthorization' = 'TransferWithAuthorization') => ({
  types: {
    EIP712Domain: [
      { name: 'name', type: 'string' },
      { name: 'version', type: 'string' },
      { name: 'chainId', type: 'uint256' },
      { name: 'verifyingContract', type: 'address' },
    ],
    [primaryType]: [
      { name: 'from', type: 'address' },
      { name: 'to', type: 'address' },
      { name: 'value', type: 'uint256' },
      { name: 'validAfter', type: 'uint256' },
      { name: 'validBefore', type: 'uint256' },
      { name: 'nonce', type: 'bytes32' },
    ],
  },
  primaryType,
  domain: { name: 'USD Coin', version: '2', chainId: 1n, verifyingContract: USDC },
  message: {
    from: AGENT,
    to,
    value,
    validAfter: 0n,
    validBefore: BigInt(Math.floor(Date.now() / 1000) + 120),
    nonce: `0x${(++nonce).toString(16).padStart(64, '0')}`,
  },
});

const queues: ApprovalQueue[] = [];
afterEach(() => {
  for (const q of queues.splice(0)) q.dispose();
});
const setup = (x402: unknown = { maxPaymentUsd: '0.50', dailyLimitUsd: '2' }) => {
  const s = buildStack({ policy: { x402 } });
  queues.push(s.queue);
  mockUsdc(s, usdc(1000));
  return { s, account: holdfastAccount(client(s), AGENT) };
};
const outcome = (p: Promise<unknown>) =>
  p.then(
    () => 'signed',
    (e: unknown) => (e instanceof HoldfastSignatureRefused ? e.outcome.status : `error: ${String(e)}`),
  );

describe('x402 payments', () => {
  it('pays services it has never seen, a little at a time', async () => {
    const { account } = setup();
    expect(await outcome(account.signTypedData(payment(SERVICE, cents(10))))).toBe('signed');
    expect(await outcome(account.signTypedData(payment(OTHER_SERVICE, cents(50))))).toBe('signed');
  });

  it('holds a payment over the per-payment limit for the owner', async () => {
    const { account, s } = setup();
    const err = await account.signTypedData(payment(SERVICE, cents(51))).catch((e: unknown) => e);
    expect((err as HoldfastSignatureRefused).outcome.status).toBe('held');
    const [pending] = s.queue.pending();
    expect(pending?.findings.map((f) => f.message).join(' ')).toMatch(/over the x402 limit of \$0\.50 per payment/);
  });

  it('holds payments once the x402 daily budget is spent, and keeps the budget per agent', async () => {
    const { account } = setup();
    for (let i = 0; i < 4; i++) expect(await outcome(account.signTypedData(payment(SERVICE, cents(50))))).toBe('signed');
    expect(await outcome(account.signTypedData(payment(SERVICE, cents(1))))).toBe('held');
  });

  it('keeps listed payees on the normal limits, outside the x402 budget', async () => {
    const { account } = setup();
    expect(await outcome(account.signTypedData(payment(TREASURY, usdc(100))))).toBe('signed');
    for (let i = 0; i < 4; i++) expect(await outcome(account.signTypedData(payment(SERVICE, cents(50))))).toBe('signed');
  });

  it('counts x402 payments toward the agent\'s own daily limit too', async () => {
    const { s, account } = setup({ maxPaymentUsd: '0.50', dailyLimitUsd: '2' });
    await account.signTypedData(payment(SERVICE, cents(50)));
    expect(await s.engine['store'].getWindowTotal('agent-a', Date.now(), 86_400_000)).toBe(500_000n);
  });

  it('without x402 limits, only listed payees can be paid', async () => {
    const { account } = setup(null);
    expect(await outcome(account.signTypedData(payment(SERVICE, cents(10))))).toBe('blocked');
    expect(await outcome(account.signTypedData(payment(TREASURY, cents(10))))).toBe('signed');
  });

  it('never extends to ReceiveWithAuthorization, which only the payee contract can redeem', async () => {
    const { account } = setup();
    expect(await outcome(account.signTypedData(payment(SERVICE, cents(10), 'ReceiveWithAuthorization')))).toBe('blocked');
  });

  it('refuses a payment to an unlisted payee that stays valid for more than an hour, even with no lifetime set', async () => {
    const { account } = setup();
    const long = payment(SERVICE, cents(10));
    long.message.validBefore = BigInt(Math.floor(Date.now() / 1000) + 30 * 86_400);
    const err = await account.signTypedData(long).catch((e: unknown) => e);
    expect((err as HoldfastSignatureRefused).outcome.status).toBe('blocked');
    const listed = payment(TREASURY, cents(10));
    listed.message.validBefore = BigInt(Math.floor(Date.now() / 1000) + 30 * 86_400);
    expect(await outcome(account.signTypedData(listed))).toBe('signed');
  });

  it('refuses limits that make no sense', () => {
    const doc = (x402: unknown) => ({ agents: { a: policy({ x402 }) } });
    expect(() => parsePolicyConfig(doc({ maxPaymentUsd: '5', dailyLimitUsd: '1' }))).toThrow(/must not exceed x402.dailyLimitUsd/);
    expect(() => parsePolicyConfig(doc({ maxPaymentUsd: '1', dailyLimitUsd: '999999' }))).toThrow(/must not exceed the agent's dailyLimitUsd/);
    expect(() => parsePolicyConfig(doc({ maxPaymentUsd: '0', dailyLimitUsd: '1' }))).toThrow();
    expect(() => parsePolicyConfig(doc('yes'))).toThrow(/x402/);
    expect(parsePolicyConfig(doc({ maxPaymentUsd: '0.10', dailyLimitUsd: '5' })).get('a')!.x402).toEqual({ maxPaymentUsd: 100_000n, dailyLimitUsd: 5_000_000n });
  });
});
