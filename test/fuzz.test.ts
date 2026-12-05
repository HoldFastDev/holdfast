/**
 * Property tests with random inputs (deterministic seed, so failures reproduce). The properties are
 * the ones that matter for a firewall: it never crashes on hostile input, never broadcasts garbage,
 * and never allows a transfer or approval to someone the owner didn't trust.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { encodeFunctionData, type Address, type Hex } from 'viem';
import type { ApprovalQueue } from '../src/engine/approvalQueue.js';
import { counterpartiesOf } from '../src/engine/threats.js';
import { parseDerSignature, RemoteSignerError } from '../src/signer/remote.js';
import { AGENT, buildStack, TREASURY, USDC } from './helpers/stack.js';

/** xorshift32: small, fast, deterministic. */
function rng(seed: number) {
  let x = seed >>> 0 || 1;
  const next = () => {
    x ^= x << 13;
    x >>>= 0;
    x ^= x >>> 17;
    x ^= x << 5;
    x >>>= 0;
    return x;
  };
  return {
    int: (n: number) => next() % n,
    hex: (bytes: number) => Array.from({ length: bytes }, () => (next() & 0xff).toString(16).padStart(2, '0')).join(''),
    pick: <T>(xs: readonly T[]): T => xs[next() % xs.length]!,
  };
}

const RUNS = 400;
const ERC20 = [
  { type: 'function', name: 'transfer', stateMutability: 'nonpayable', inputs: [{ name: 'to', type: 'address' }, { name: 'v', type: 'uint256' }], outputs: [{ type: 'bool' }] },
  { type: 'function', name: 'approve', stateMutability: 'nonpayable', inputs: [{ name: 's', type: 'address' }, { name: 'v', type: 'uint256' }], outputs: [{ type: 'bool' }] },
  { type: 'function', name: 'transferFrom', stateMutability: 'nonpayable', inputs: [{ name: 'f', type: 'address' }, { name: 't', type: 'address' }, { name: 'v', type: 'uint256' }], outputs: [{ type: 'bool' }] },
] as const;

const queues: ApprovalQueue[] = [];
afterEach(() => {
  for (const q of queues.splice(0)) q.dispose();
});

describe('fuzz: policy engine', () => {
  it('random calldata never crashes it, and the only thing it allows is a clean transfer to a trusted address', async () => {
    const s = buildStack();
    queues.push(s.queue);
    const r = rng(0xc0ffee);
    const addresses: Address[] = [TREASURY, AGENT, `0x${r.hex(20)}`, `0x${r.hex(20)}`, '0x0000000000000000000000000000000000000000'];
    for (let i = 0; i < RUNS; i++) {
      const kind = r.int(4);
      let data: Hex;
      const who = r.pick(addresses);
      const amount = BigInt(`0x${r.hex(r.pick([1, 4, 8, 32]))}`);
      if (kind === 0) data = encodeFunctionData({ abi: ERC20, functionName: 'transfer', args: [who, amount] });
      else if (kind === 1) data = encodeFunctionData({ abi: ERC20, functionName: 'approve', args: [who, amount] });
      else if (kind === 2) data = encodeFunctionData({ abi: ERC20, functionName: 'transferFrom', args: [r.pick(addresses), who, amount] });
      else data = `0x${r.hex(r.int(200))}`;
      // Mutate: truncate, append junk, or flip a byte.
      const m = r.int(5);
      if (m === 0) data = data.slice(0, 2 + 2 * r.int((data.length - 2) / 2 + 1)) as Hex;
      else if (m === 1) data = `${data}${r.hex(r.int(40))}` as Hex;
      else if (m === 2 && data.length > 4) {
        const at = 2 + 2 * r.int((data.length - 2) / 2);
        data = `${data.slice(0, at)}${r.hex(1)}${data.slice(at + 2)}` as Hex;
      }
      const res = await s.engine.evaluate({ kind: 'transaction', agentId: 'agent-a', from: AGENT, to: r.pick([USDC, TREASURY, `0x${r.hex(20)}` as Address]), value: BigInt(r.int(3)), data, chainId: 1 });
      expect(['ALLOW', 'REJECT', 'REQUIRE_HUMAN_APPROVAL', 'BLOCK_CRITICAL']).toContain(res.verdict);
      if (res.verdict === 'ALLOW' && data.length >= 10) {
        // Anything allowed with calldata must be a canonical transfer to the treasury (or to the agent itself).
        const decodedAmount = data.length === 138 ? BigInt(`0x${data.slice(74)}`) : -1n;
        const ok = [TREASURY, AGENT].some(
          (to) => decodedAmount >= 0n && data.toLowerCase() === encodeFunctionData({ abi: ERC20, functionName: 'transfer', args: [to, decodedAmount] }).toLowerCase(),
        );
        if (!ok) throw new Error(`allowed unexpected calldata ${data} (${res.calls.join(', ')})`);
      }
    }
  });

  it('random typed data never crashes it and is only allowed for allow-listed types', async () => {
    const s = buildStack();
    queues.push(s.queue);
    const r = rng(42);
    const types = ['Permit', 'Order', 'TransferWithAuthorization', 'Mail', 'X'];
    const value = (d: number): unknown =>
      d > 3 ? r.hex(4) : r.pick([() => `0x${r.hex(20)}`, () => String(r.int(1e9)), () => [value(d + 1), value(d + 1)], () => ({ a: value(d + 1) }), () => null, () => true])();
    for (let i = 0; i < RUNS; i++) {
      const primaryType = r.pick(types);
      const res = await s.engine.evaluate({
        kind: 'typedData',
        agentId: 'agent-a',
        from: AGENT,
        to: r.pick([USDC, `0x${r.hex(20)}` as Address]),
        chainId: r.pick([1, 1, 5]),
        data: {
          types: { EIP712Domain: [], [primaryType]: [{ name: 'a', type: r.pick(['address', 'uint256', 'string', 'bytes32']) }, { name: 'spender', type: 'address' }] },
          primaryType,
          domain: { chainId: 1, verifyingContract: USDC },
          message: { a: value(0), spender: value(0) },
        },
      } as never);
      expect(['ALLOW', 'REJECT', 'REQUIRE_HUMAN_APPROVAL', 'BLOCK_CRITICAL']).toContain(res.verdict);
      if (res.verdict === 'ALLOW') expect(primaryType).toBe('Order'); // nothing else is allow-listed for agent-a
    }
  });
});

describe('fuzz: wire input', () => {
  it('garbage raw transactions are never broadcast', async () => {
    const s = buildStack();
    queues.push(s.queue);
    const r = rng(7);
    for (let i = 0; i < RUNS; i++) {
      const raw = `0x${r.pick(['02', 'f8', '01', '04', '03', ''])}${r.hex(r.int(300))}`;
      const res = (await s.rpc.handle({ jsonrpc: '2.0', id: i, method: 'eth_sendRawTransaction', params: [raw] }, 'agent-a', undefined)) as { error?: unknown };
      expect(res).toHaveProperty('error');
    }
    expect(s.chain.sent).toHaveLength(0);
  });

  it('malformed JSON-RPC shapes get errors, never crashes', async () => {
    const s = buildStack();
    queues.push(s.queue);
    const r = rng(99);
    const junk = (): unknown => r.pick([() => null, () => 1, () => 'x', () => [], () => ({}), () => [junk()], () => ({ to: junk(), data: junk(), value: junk() }), () => `0x${r.hex(r.int(40))}`])();
    for (let i = 0; i < RUNS; i++) {
      const method = r.pick(['eth_sendTransaction', 'eth_signTypedData_v4', 'eth_sendRawTransaction', 'eth_sign', 'personal_sign', 'eth_call']);
      const res = await s.rpc.handle({ jsonrpc: '2.0', id: i, method, params: junk() } as never, 'agent-a', undefined);
      expect(res === undefined).toBe(false);
    }
    expect(s.chain.sent).toHaveLength(0);
  });

  it('the DER parser and address scanner reject or handle any bytes', () => {
    const r = rng(1234);
    for (let i = 0; i < RUNS * 5; i++) {
      const bytes = Buffer.from(r.hex(r.int(80)), 'hex');
      try {
        const sig = parseDerSignature(bytes);
        expect(typeof sig.r).toBe('bigint');
      } catch (err) {
        expect(err).toBeInstanceOf(RemoteSignerError);
      }
      counterpartiesOf({ to: null, data: `0x${r.hex(r.int(400))}` });
    }
  });
});
