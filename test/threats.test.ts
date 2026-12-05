/**
 * Address threats: address poisoning (look-alike addresses) and known scam addresses. Both are
 * blocked outright (BLOCK_CRITICAL): the owner is never offered an "approve" button for them.
 */
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { encodeFunctionData, type Address, type Hex } from 'viem';
import type { ApprovalQueue } from '../src/engine/approvalQueue.js';
import { counterpartiesOf, loadDenylist, lookalikeOf } from '../src/engine/threats.js';
import { client, mockUsdc } from './helpers/client.js';
import { AGENT, ATTACKER, buildStack, transfer, TREASURY, USDC, usdc } from './helpers/stack.js';

// Same first 4 and last 4 characters as TREASURY (0x2222…2222), different address.
const POISON: Address = '0x22229e5a8a3c4f1b77d0e3f9a1c2b3d4e5f62222';
const queues: ApprovalQueue[] = [];
afterEach(() => {
  for (const q of queues.splice(0)) q.dispose();
});
const stack = (opts: Parameters<typeof buildStack>[0] = {}) => {
  const s = buildStack(opts);
  queues.push(s.queue);
  mockUsdc(s, usdc(5000));
  return s;
};
const approveData = (spender: Address, amount: bigint): Hex =>
  encodeFunctionData({ abi: [{ type: 'function', name: 'approve', stateMutability: 'nonpayable', inputs: [{ name: 's', type: 'address' }, { name: 'a', type: 'uint256' }], outputs: [{ type: 'bool' }] }], functionName: 'approve', args: [spender, amount] });

describe('address poisoning', () => {
  it('spots a look-alike of a trusted address, and nothing else', () => {
    const trusted = new Set([TREASURY.toLowerCase(), USDC.toLowerCase()]);
    expect(lookalikeOf(POISON.toLowerCase(), trusted)).toBe(TREASURY.toLowerCase());
    expect(lookalikeOf(TREASURY.toLowerCase(), trusted)).toBeNull();
    expect(lookalikeOf(ATTACKER.toLowerCase(), trusted)).toBeNull();
    expect(lookalikeOf('0x2222000000000000000000000000000000002223', trusted)).toBeNull();
  });

  it('blocks a payment to a look-alike outright, even a small one, and nothing is signed', async () => {
    const s = stack();
    const out = await client(s).transferToken(USDC, POISON, '5');
    expect(out).toMatchObject({ status: 'blocked', verdict: 'BLOCK_CRITICAL' });
    expect(out.status === 'blocked' && out.reason).toMatch(/address poisoning: 0x22229e5A.* imitates 0x2222222222222222222222222222222222222222/i);
    expect(s.chain.sent).toHaveLength(0);
    expect(s.queue.pending()).toHaveLength(0);
  });

  it('a large payment to a look-alike is blocked, not held for approval', async () => {
    const s = stack();
    const out = await client(s).sendTransaction({ to: USDC, data: transfer(POISON, usdc(2000)) });
    expect(out).toMatchObject({ status: 'blocked', verdict: 'BLOCK_CRITICAL' });
    expect(s.queue.pending()).toHaveLength(0);
  });

  it('catches look-alikes anywhere in the request: approvals and permit signatures', async () => {
    const s = stack();
    expect(await client(s).sendTransaction({ to: USDC, data: approveData(POISON, usdc(1)) })).toMatchObject({ status: 'blocked', verdict: 'BLOCK_CRITICAL' });
    const permit = {
      types: {
        EIP712Domain: [{ name: 'name', type: 'string' }, { name: 'version', type: 'string' }, { name: 'chainId', type: 'uint256' }, { name: 'verifyingContract', type: 'address' }],
        Permit: [{ name: 'owner', type: 'address' }, { name: 'spender', type: 'address' }, { name: 'value', type: 'uint256' }, { name: 'nonce', type: 'uint256' }, { name: 'deadline', type: 'uint256' }],
      },
      primaryType: 'Permit',
      domain: { name: 'USD Coin', version: '2', chainId: 1, verifyingContract: USDC },
      message: { owner: AGENT, spender: POISON, value: '1', nonce: '0', deadline: '9999999999' },
    };
    expect(await client(s).signTypedData(permit)).toMatchObject({ status: 'blocked', verdict: 'BLOCK_CRITICAL' });
    expect(s.chain.sent).toHaveLength(0);
  });

  it('normal requests are untouched: no false alarms on amounts, the agent or trusted addresses', async () => {
    const s = stack();
    expect((await client(s).transferToken(USDC, TREASURY, '10')).status).toBe('sent');
    expect((await client(s).transferToken(USDC, ATTACKER, '10'))).toMatchObject({ status: 'blocked', verdict: 'REJECT' });
  });
});

describe('known scam addresses', () => {
  const dir = mkdtempSync(join(tmpdir(), 'holdfast-threats-'));

  it('loads denylists in any common format and ignores the zero address', () => {
    const a = join(dir, 'a.json');
    writeFileSync(a, JSON.stringify([ATTACKER, '0x0000000000000000000000000000000000000000']));
    const b = join(dir, 'b.json');
    writeFileSync(b, JSON.stringify([{ address: ATTACKER.toUpperCase().replace('0X', '0x'), tags: ['phishing'] }]));
    const c = join(dir, 'c.txt');
    writeFileSync(c, `# scam list\n${ATTACKER}\nnot an address\n`);
    for (const f of [a, b, c]) expect([...loadDenylist(f).denylist]).toEqual([ATTACKER.toLowerCase()]);
  });

  it('blocks any request that touches a listed address, naming the source', async () => {
    const s = stack({ threats: { denylist: new Set([ATTACKER.toLowerCase()]), source: 'scamsniffer' } });
    const out = await client(s).transferToken(USDC, ATTACKER, '1');
    expect(out).toMatchObject({ status: 'blocked', verdict: 'BLOCK_CRITICAL' });
    expect(out.status === 'blocked' && out.reason).toMatch(/is a known scam address \(scamsniffer\)/);
  });

  it("an address the owner explicitly trusts isn't blocked by a feed's mistake", async () => {
    const s = stack({ threats: { denylist: new Set([TREASURY.toLowerCase()]), source: 'feed' } });
    expect((await client(s).transferToken(USDC, TREASURY, '10')).status).toBe('sent');
  });

  it('finds addresses in nested calldata and typed data, but not in plain numbers', () => {
    const inner = transfer(POISON, 10n);
    const multicall = `0xac9650d8${'0'.repeat(62)}20${'0'.repeat(63)}1${'0'.repeat(62)}20${(inner.length / 2 - 1).toString(16).padStart(64, '0')}${inner.slice(2).padEnd(Math.ceil((inner.length - 2) / 64) * 64, '0')}` as Hex;
    expect(counterpartiesOf({ to: USDC, data: multicall }).has(POISON.toLowerCase())).toBe(true);
    expect([...counterpartiesOf({ to: USDC, data: transfer(TREASURY, usdc(123456)) })].sort()).toEqual([TREASURY.toLowerCase(), USDC.toLowerCase()].sort());
    expect(counterpartiesOf({ to: USDC, typedData: { domain: {}, message: { a: { b: [POISON] } } } }).has(POISON.toLowerCase())).toBe(true);
  });
});

describe('declared intent (maxSpendUsd)', () => {
  it('blocks a transaction that costs more than the agent said it would', async () => {
    const s = stack();
    // e.g. calldata from a swap API that was tampered with: the agent expected $10, it moves $400.
    const out = await client(s).sendTransaction({ to: USDC, data: transfer(TREASURY, usdc(400)), maxSpendUsd: 10 });
    expect(out).toMatchObject({ status: 'blocked', verdict: 'BLOCK_CRITICAL' });
    expect(out.status === 'blocked' && out.reason).toMatch(/would spend \$40\d\.\d\d, but the agent expected at most \$10\.00/);
    expect(s.chain.sent).toHaveLength(0);
    expect(s.queue.pending()).toHaveLength(0);
  });

  it('a transaction within the declared amount goes through as usual', async () => {
    const s = stack();
    expect((await client(s).sendTransaction({ to: USDC, data: transfer(TREASURY, usdc(10)), maxSpendUsd: 25 })).status).toBe('sent');
  });

  it('is validated: unknown Holdfast options and nonsense amounts are refused', async () => {
    const s = stack();
    const bad = await s.rpc.handle({ jsonrpc: '2.0', id: 1, method: 'eth_sendTransaction', params: [{ to: USDC, data: transfer(TREASURY, 1n), holdfast: { maxSpendUsd: -1 } }] }, 'agent-a', undefined);
    expect(JSON.stringify(bad)).toMatch(/maxSpendUsd must be a non-negative number/);
    const odd = await s.rpc.handle({ jsonrpc: '2.0', id: 2, method: 'eth_sendTransaction', params: [{ to: USDC, data: transfer(TREASURY, 1n), holdfast: { skipChecks: true } }] }, 'agent-a', undefined);
    expect(JSON.stringify(odd)).toMatch(/unsupported holdfast option \\"skipChecks\\"/);
  });
});
