/**
 * Sign-In with Ethereum: the only personal_sign the firewall serves, and only for a login to a
 * site the owner listed, as this agent, on this chain, issued now. Plus WETH wrapping, which the
 * agent-wallet-bench run showed was held for no reason.
 */
import { encodeFunctionData, hashMessage, recoverAddress, type Address, type Hex } from 'viem';
import { afterEach, describe, expect, it } from 'vitest';
import { WETH_ABI } from '../src/engine/abis.js';
import type { ApprovalQueue } from '../src/engine/approvalQueue.js';
import { checkSignIn, parseSignInMessage, type SignInPolicy } from '../src/interceptors/signIn.js';
import { AGENT, buildStack } from './helpers/stack.js';

const NOW = Date.parse('2026-12-06T12:00:00Z');
const POLICY: SignInPolicy = { domains: new Set(['app.example.com', 'localhost:3000']), chainId: 1, address: AGENT, maxLifetimeSec: 3600 };

function siwe(over: Partial<Record<'domain' | 'address' | 'statement' | 'uri' | 'version' | 'chain' | 'issued' | 'expires' | 'extra', string | null>> = {}): string {
  const o = {
    domain: 'app.example.com',
    address: AGENT,
    statement: 'Sign in to Example.',
    uri: 'https://app.example.com/login',
    version: '1',
    chain: '1',
    issued: '2026-12-06T11:59:00Z',
    expires: '2026-12-06T12:30:00Z' as string | null,
    extra: null as string | null,
    ...over,
  };
  return [
    `${o.domain} wants you to sign in with your Ethereum account:`,
    o.address,
    '',
    ...(o.statement === null ? [''] : [o.statement, '']),
    `URI: ${o.uri}`,
    `Version: ${o.version}`,
    `Chain ID: ${o.chain}`,
    'Nonce: 32891756ab',
    `Issued At: ${o.issued}`,
    ...(o.expires ? [`Expiration Time: ${o.expires}`] : []),
    ...(o.extra ? [o.extra] : []),
  ].join('\n');
}
const hex = (text: string): Hex => `0x${Buffer.from(text, 'utf8').toString('hex')}`;
const check = (text: string, policy: SignInPolicy = POLICY) => checkSignIn([hex(text), AGENT], policy, NOW);
const reason = (r: ReturnType<typeof checkSignIn>): string => (r.ok ? 'ok' : r.reason);

describe('EIP-4361 checks', () => {
  it('accepts a sign-in for a listed site, with or without a statement', () => {
    expect(check(siwe()).ok).toBe(true);
    expect(check(siwe({ statement: null })).ok).toBe(true);
    expect(check(siwe({ domain: 'https://app.example.com' })).ok).toBe(true);
    expect(check(siwe({ domain: 'localhost:3000', uri: 'http://localhost:3000' })).ok).toBe(true);
    expect(check(siwe({ extra: 'Resources:\n- https://app.example.com/terms' })).ok).toBe(true);
    expect(check(siwe({ expires: '2026-12-06T12:30:00Z' })).ok).toBe(true);
  });

  it('is off unless the policy lists sites', () => {
    expect(reason(check(siwe(), { ...POLICY, domains: new Set() }))).toMatch(/no signInDomains/);
  });

  it('refuses sites the owner did not list, and URIs that point somewhere else', () => {
    expect(reason(check(siwe({ domain: 'evil.example' , uri: 'https://evil.example' })))).toMatch(/not in signInDomains/);
    expect(reason(check(siwe({ uri: 'https://evil.example/login' })))).toMatch(/does not match/);
    expect(reason(check(siwe({ uri: 'http://app.example.com' })))).toMatch(/https/);
    expect(reason(check(siwe({ domain: 'javascript://app.example.com' })))).toMatch(/not one/);
  });

  it('refuses other accounts, other chains and other versions', () => {
    expect(reason(check(siwe({ address: '0x1111111111111111111111111111111111111111' })))).toMatch(/different account/);
    expect(reason(checkSignIn([hex(siwe()), '0x1111111111111111111111111111111111111111'], POLICY, NOW))).toMatch(/not this agent/);
    expect(reason(check(siwe({ chain: '8453' })))).toMatch(/chain 8453/);
    expect(reason(check(siwe({ version: '2' })))).toMatch(/version/);
  });

  it('refuses stale, expired and long-lived messages', () => {
    expect(reason(check(siwe({ issued: '2026-12-05T12:00:00Z' })))).toMatch(/10 minutes/);
    expect(reason(check(siwe({ expires: '2026-12-06T11:59:30Z' })))).toMatch(/expired/);
    expect(reason(check(siwe({ expires: '2026-12-08T12:00:00Z' })))).toMatch(/maxSignatureLifetimeSec/);
    expect(reason(check(siwe({ expires: null })))).toMatch(/no Expiration Time/);
  });

  it('refuses anything that is not a well-formed sign-in message', () => {
    expect(reason(checkSignIn([`0x${'cd'.repeat(32)}`, AGENT], POLICY, NOW))).toMatch(/not UTF-8|not one/);
    expect(reason(check('Please sign to continue'))).toMatch(/not one/);
    expect(reason(check(siwe().replace('\n', '\r\n')))).toMatch(/not one/);
    expect(reason(check(siwe({ extra: 'Order: sell everything for 0' })))).toMatch(/not one/);
    expect(reason(check(siwe({ extra: 'Resources:\n- https://x\nOrder: 1' })))).toMatch(/not one/);
    expect(reason(checkSignIn([hex(siwe() + 'x'.repeat(5000)), AGENT], POLICY, NOW))).toMatch(/bytes/);
    expect(parseSignInMessage(siwe().replace('Version: 1\n', ''))).toBe(null);
    // Fields must come in EIP-4361 order.
    expect(parseSignInMessage(siwe().replace('Version: 1\nChain ID: 1', 'Chain ID: 1\nVersion: 1'))).toBe(null);
  });
});

describe('personal_sign through the firewall', () => {
  const queues: ApprovalQueue[] = [];
  afterEach(() => {
    for (const q of queues.splice(0)) q.dispose();
  });
  const stack = (policy: Record<string, unknown> = {}) => {
    const s = buildStack({ policy });
    queues.push(s.queue);
    return s;
  };
  const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
  const freshSiwe = () => siwe({ issued: iso(Date.now()), expires: iso(Date.now() + 30 * 60_000) });

  it('signs an allowed sign-in with the agent key', async () => {
    const s = stack({ signInDomains: ['app.example.com'] });
    const message = freshSiwe();
    const res = await s.call('personal_sign', [hex(message), AGENT]);
    expect('result' in res).toBe(true);
    const signer = await recoverAddress({ hash: hashMessage(message), signature: (res as { result: Hex }).result });
    expect(signer.toLowerCase()).toBe(AGENT.toLowerCase());
  });

  it('keeps personal_sign refused for agents without signInDomains, and for anything else', async () => {
    const off = stack();
    const res = await off.call('personal_sign', [hex(freshSiwe()), AGENT]);
    expect((res as { error: { message: string } }).error.message).toMatch(/disabled/);

    const on = stack({ signInDomains: ['app.example.com'] });
    const other = await on.call('personal_sign', [hex('Transfer all funds'), AGENT]);
    expect((other as { error: { message: string } }).error.message).toMatch(/refused/);
    const raw = await on.call('eth_sign', [AGENT, `0x${'cd'.repeat(32)}`]);
    expect((raw as { error: { message: string } }).error.message).toMatch(/disabled/);
  });

  it('refuses a frozen agent', async () => {
    const s = stack({ signInDomains: ['app.example.com'] });
    await s.breaker.freeze('agent-a', 'owner', 'test');
    const res = await s.call('personal_sign', [hex(freshSiwe()), AGENT]);
    expect((res as { error: { message: string } }).error.message).toMatch(/frozen/);
  });

  it('records the sign-in in the audit log', async () => {
    const s = stack({ signInDomains: ['app.example.com'] });
    await s.call('personal_sign', [hex(freshSiwe()), AGENT]);
    const events = s.audit.query({ agentId: 'agent-a' });
    expect(events.some((e) => e.title === 'Sign-in to app.example.com' && e.verdict === 'ALLOW')).toBe(true);
  });
});

describe('WETH wrapping', () => {
  const WETH: Address = '0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2';
  const queues: ApprovalQueue[] = [];
  afterEach(() => {
    for (const q of queues.splice(0)) q.dispose();
  });
  const stack = () => {
    const s = buildStack({ policy: { wrappedNative: WETH, allowedContracts: ['0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48', WETH] } });
    queues.push(s.queue);
    return s;
  };

  it('lets the agent wrap and unwrap its own ETH', async () => {
    const s = stack();
    const deposit = await s.send({ to: WETH, data: encodeFunctionData({ abi: WETH_ABI, functionName: 'deposit' }), value: '0xb1a2bc2ec50000' });
    expect('result' in deposit).toBe(true);
    const withdraw = await s.send({ to: WETH, data: encodeFunctionData({ abi: WETH_ABI, functionName: 'withdraw', args: [10n ** 16n] }) });
    expect('result' in withdraw).toBe(true);
  });

  it('still checks WETH transfers and approvals like any ERC-20', async () => {
    const s = stack();
    const drain = await s.send({
      to: WETH,
      data: encodeFunctionData({
        abi: [{ type: 'function', name: 'transfer', inputs: [{ name: 'to', type: 'address' }, { name: 'amount', type: 'uint256' }], outputs: [], stateMutability: 'nonpayable' }],
        functionName: 'transfer',
        args: ['0xbadbadbadbadbadbadbadbadbadbadbadbadbad0', 10n ** 17n],
      }),
    });
    expect('error' in drain).toBe(true);
  });
});
