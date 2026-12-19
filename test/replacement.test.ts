import { keccak256, parseTransaction, type Hex } from 'viem';
import { afterEach, expect, it, vi } from 'vitest';
import { settlementReconciler } from '../src/store/ethereumSettlement.js';
import { replaceStuckOperation } from '../src/signer/replacement.js';
import { SPEND_WINDOW_MS as day } from '../src/engine/spendStore.js';
import type { JsonRpcRequest } from '../src/jsonrpc.js';
import { FakeChain, SMALL, VIEWER_TOKEN, buildStack } from './helpers/stack.js';

const agent = 'agent-a';
const block = '0x' + 'bb'.repeat(32);
const head = '0x' + 'cc'.repeat(32);
const stacks: ReturnType<typeof buildStack>[] = [];
afterEach(() => { for (const s of stacks.splice(0)) { s.queue.dispose(); s.db.close(); } });

/** A payment whose broadcast failed: signed, journaled, and holding nonce 0 with nothing on chain. */
async function stuck(policy: Record<string, unknown> = {}) {
  const chain = new FakeChain();
  let refuse = true;
  const dropped: Hex[] = [];
  const forward = chain.forward;
  chain.forward = async req => {
    if (!refuse || req.method !== 'eth_sendRawTransaction') return forward(req);
    dropped.push((req.params as Hex[])[0]!);
    return { jsonrpc: '2.0', id: req.id, error: { code: -32000, message: 'dropped' } };
  };
  const s = buildStack({ chain, now: () => day, policy });
  stacks.push(s);
  expect(await s.send(SMALL)).toHaveProperty('error');
  const row = s.db.prepare('SELECT id,expected_hash,wallet FROM executions').get()!;
  refuse = false;
  const deps = { ledger: s.spendStore, managed: s.managed, forward: chain.forward, policyFor: (id: string) => s.config.get(id) };
  return { s, chain, deps, dropped, id: String(row.id), original: String(row.expected_hash), wallet: String(row.wallet) };
}

/** A node that has finalized `raw` at block 0x80 and nothing else. */
function node(raw: Hex, wallet: string, overrides: Record<string, unknown> = {}) {
  const tx = parseTransaction(raw);
  const hash = keccak256(raw);
  const common = { from: wallet, to: tx.to?.toLowerCase() ?? null, blockNumber: '0x80', blockHash: block, transactionIndex: '0x0' };
  const state = { finalized: '0x81', ...overrides };
  return async (req: JsonRpcRequest) => {
    const ok = (result: unknown) => ({ jsonrpc: '2.0' as const, id: req.id, result });
    const [first] = req.params as unknown[];
    switch (req.method) {
      case 'eth_chainId': return ok('0x1');
      case 'eth_getTransactionReceipt':
        return ok(first === hash ? { ...common, transactionHash: hash, type: '0x2', status: '0x1', gasUsed: '0x5208', effectiveGasPrice: '0x' + (1n + tx.maxPriorityFeePerGas! < tx.maxFeePerGas! ? 1n + tx.maxPriorityFeePerGas! : tx.maxFeePerGas!).toString(16) } : null);
      case 'eth_getTransactionByHash':
        return ok(first === hash ? {
          ...common, hash, nonce: '0x' + (tx.nonce ?? 0).toString(16), chainId: '0x1', type: '0x2', input: tx.data ?? '0x',
          value: '0x' + (tx.value ?? 0n).toString(16), gas: '0x' + tx.gas!.toString(16), accessList: [],
          maxFeePerGas: '0x' + tx.maxFeePerGas!.toString(16), maxPriorityFeePerGas: '0x' + tx.maxPriorityFeePerGas!.toString(16),
          ...(state as Record<string, unknown>).tx as object,
        } : null);
      case 'eth_getBlockByNumber':
        if (first === 'finalized') return ok({ number: state.finalized, hash: head });
        if (first === state.finalized) return ok({ number: state.finalized, hash: head });
        return ok({ number: '0x80', hash: block, transactions: [hash], baseFeePerGas: '0x1', timestamp: '0x1' });
      default: throw new Error('Unexpected method ' + req.method);
    }
  };
}

it('unblocks a dropped payment only after its replacement is finalized at the same nonce', async () => {
  const { s, chain, deps, id, wallet } = await stuck();
  expect(await s.send(SMALL)).toHaveProperty('error');
  expect(await s.spendStore.getWindowTotal(agent, 3 * day, day)).toBe(13780000n);

  const result = await replaceStuckOperation(deps, id, {});
  expect(result).toMatchObject({ ok: true, status: 'submitted' });
  const raw = chain.sent.at(-1)!;
  const replacement = parseTransaction(raw);
  expect(replacement.nonce ?? 0).toBe(0);
  expect(replacement.value ?? 0n).toBe(0n);
  expect(replacement.to?.toLowerCase()).toBe(wallet);
  expect(replacement.gas).toBe(60000n); // the node estimate plus 20%

  const pending = settlementReconciler(s.db, s.spendStore, node(raw, wallet, { finalized: '0x7f' }), 1);
  expect(await pending()).toBe('pending');
  expect(await s.spendStore.getWindowTotal(agent, 3 * day, day)).toBe(13780000n);

  const reconcile = settlementReconciler(s.db, s.spendStore, node(raw, wallet), 1);
  expect(await reconcile()).toBe('replaced');
  expect(s.db.prepare('SELECT status,replaced_by FROM executions WHERE id=?').get(id))
    .toEqual({ status: 'replaced', replaced_by: keccak256(raw) });
  expect(await s.spendStore.getWindowTotal(agent, day, day)).toBe(0n);
  expect(await reconcile()).toBe('idle');
  expect(await s.send(SMALL)).toHaveProperty('result');
});

it('never releases the payment when the evidence is the payment itself', async () => {
  const { s, dropped, id, wallet, original } = await stuck();
  const raw = dropped[0]!;
  expect(keccak256(raw)).toBe(original);
  s.spendStore.addNonceEvidence(id, original, 'owner');
  expect(await settlementReconciler(s.db, s.spendStore, node(raw, wallet), 1)()).toBe('recorded');
  expect(s.db.prepare('SELECT status FROM executions WHERE id=?').get(id)?.status).toBe('success');
});

it.each(['nonce', 'sender', 'unfinalized'])('retains the reservation for unproven replacement evidence (%s)', async reason => {
  const { s, deps, chain, id, wallet } = await stuck();
  await replaceStuckOperation(deps, id, {});
  const raw = chain.sent.at(-1)!;
  const forward = reason === 'nonce' ? node(raw, wallet, { tx: { nonce: '0x1' } })
    : reason === 'sender' ? node(raw, '0x' + '11'.repeat(20))
    : node(raw, wallet, { finalized: '0x7f' });
  const run = settlementReconciler(s.db, s.spendStore, forward, 1);
  expect(await run()).toBe('pending');
  expect(s.db.prepare('SELECT status FROM executions WHERE id=?').get(id)?.status).toBe('submitting');
  expect(await s.spendStore.getWindowTotal(agent, 3 * day, day)).toBe(13780000n);
});

it('records an owner-supplied hash and refuses to replace a nonce the chain already used', async () => {
  const { chain, deps, id, original } = await stuck();
  expect(await replaceStuckOperation(deps, id, { hash: original })).toMatchObject({ ok: false, code: 409 });
  expect(await replaceStuckOperation(deps, id, { hash: 'nope' })).toMatchObject({ ok: false, code: 409 });
  expect(await replaceStuckOperation(deps, id, { hash: '0x' + 'AB'.repeat(32) })).toMatchObject({ ok: true, status: 'recorded', hash: '0x' + 'ab'.repeat(32) });
  chain.pending = 1;
  expect(await replaceStuckOperation(deps, id, {})).toMatchObject({ ok: false, code: 409 });
  expect(await replaceStuckOperation(deps, '00000000-0000-0000-0000-000000000000', {})).toMatchObject({ ok: false, code: 404 });
});

it('refuses a replacement whose fee would exceed maxTxFeeUsd', async () => {
  const { s, chain, deps, id } = await stuck();
  const sent = chain.sent.length;
  const strict = { ...deps, policyFor: (agentId: string) => ({ ...s.config.get(agentId)!, maxTxFeeUsd: 1n }) };
  expect(await replaceStuckOperation(strict, id, {})).toMatchObject({ ok: false, code: 409 });
  expect(chain.sent).toHaveLength(sent);
});

it('unblocks an operation that was signed but never handed to the node', async () => {
  const { s, chain, deps, id, wallet } = await stuck();
  s.db.prepare("UPDATE executions SET status='authorized', expected_hash=NULL WHERE id=?").run(id);
  expect(await replaceStuckOperation(deps, id, {})).toMatchObject({ ok: true, status: 'submitted' });
  expect(await settlementReconciler(s.db, s.spendStore, node(chain.sent.at(-1)!, wallet), 1)()).toBe('replaced');
  expect(await s.spendStore.getWindowTotal(agent, day, day)).toBe(0n);
});

it('refuses to treat the operation itself as its own replacement when its hash was never recorded', async () => {
  const { s, dropped, id, wallet } = await stuck();
  s.db.prepare("UPDATE executions SET status='authorized', expected_hash=NULL WHERE id=?").run(id);
  s.spendStore.addNonceEvidence(id, keccak256(dropped[0]!), 'owner');
  await expect(settlementReconciler(s.db, s.spendStore, node(dropped[0]!, wallet), 1)()).rejects.toThrow('unrecorded hash');
  expect(s.db.prepare('SELECT status FROM executions WHERE id=?').get(id)?.status).toBe('authorized');
  expect(await s.spendStore.getWindowTotal(agent, 3 * day, day)).toBe(13780000n);
});

it('exposes the unblock action to the owner only', async () => {
  const { s, id } = await stuck();
  const path = `/admin/api/executions/${id}/replace`;
  expect((await s.adminJson('POST', path, { token: VIEWER_TOKEN, body: '{}' })).status).toBe(403);
  expect((await s.adminJson('POST', path, { body: 'not json' })).status).toBe(400);
  const done = await s.adminJson('POST', path, { body: '' });
  expect(done).toMatchObject({ status: 200, body: { status: 'submitted' } });
  expect(s.db.prepare('SELECT COUNT(*) AS n FROM nonce_evidence').get()?.n).toBe(1);
});

it('keeps checking after a wrong hash and releases on the real replacement', async () => {
  const { s, chain, deps, id, wallet } = await stuck();
  s.spendStore.addNonceEvidence(id, '0x' + 'ee'.repeat(32), 'owner');
  await replaceStuckOperation(deps, id, {});
  const raw = chain.sent.at(-1)!;
  expect(await settlementReconciler(s.db, s.spendStore, node(raw, wallet), 1)()).toBe('replaced');
});

it('refuses to decide when the node leaves out fields needed to rule out the payment itself', async () => {
  const { s, chain, deps, id, wallet } = await stuck();
  await replaceStuckOperation(deps, id, {});
  const run = settlementReconciler(s.db, s.spendStore, node(chain.sent.at(-1)!, wallet, { tx: { accessList: undefined } }), 1);
  await expect(run()).rejects.toThrow('Incomplete transaction evidence');
  expect(s.db.prepare('SELECT status FROM executions WHERE id=?').get(id)?.status).toBe('submitting');
});

it('rejects an owner hash from another wallet or nonce, and recovery after continuity is lost', async () => {
  const { s, chain, deps, id, wallet } = await stuck();
  const forward = chain.forward;
  const foreign = '0x' + 'ab'.repeat(32);
  const lookup = { ...deps, forward: async (req: JsonRpcRequest) => req.method === 'eth_getTransactionByHash'
    ? { jsonrpc: '2.0' as const, id: req.id, result: { from: wallet, nonce: '0x5' } } : forward(req) };
  expect(await replaceStuckOperation(lookup, id, { hash: foreign })).toMatchObject({ ok: false, code: 409 });
  expect(await replaceStuckOperation({ ...deps, halted: () => true }, id, {})).toMatchObject({ ok: false, code: 409 });
  expect(s.db.prepare('SELECT COUNT(*) AS n FROM nonce_evidence').get()?.n).toBe(0);
});

it('refuses settlement on a chain without Ethereum-backed finality', () => {
  const s = buildStack();
  stacks.push(s);
  expect(() => settlementReconciler(s.db, s.spendStore, async req => ({ jsonrpc: '2.0', id: req.id, result: null }), 56)).toThrow('finality');
});

it('turns settlement on by default and honours both switches', async () => {
  const load = async (env: Record<string, string>) => {
    const keep = { ...process.env };
    try {
      Object.assign(process.env, { UPSTREAM_RPC_URL: 'http://127.0.0.1:8545', ...env });
      for (const name of ['HOLDFAST_RECONCILE_SETTLEMENT', 'HOLDFAST_RECONCILE_ETHEREUM']) if (!(name in env)) delete process.env[name];
      vi.resetModules();
      return (await import('../src/config.js')).config.reconcileSettlement;
    } finally { process.env = keep; }
  };
  expect(await load({})).toBe(true);
  expect(await load({ HOLDFAST_RECONCILE_SETTLEMENT: 'false' })).toBe(false);
  expect(await load({ HOLDFAST_RECONCILE_ETHEREUM: 'false' })).toBe(false);
  expect(await load({ HOLDFAST_RECONCILE_ETHEREUM: 'true' })).toBe(true);
  expect(await load({ HOLDFAST_RECONCILE_SETTLEMENT: 'true', HOLDFAST_RECONCILE_ETHEREUM: 'false' })).toBe(true);
});

it('reads checksummed senders and short type codes the same way', async () => {
  const { s, chain, deps, id, wallet } = await stuck();
  await s.breaker.freeze(agent, 'owner', 'stuck payment');
  expect(await replaceStuckOperation(deps, id, {})).toMatchObject({ ok: true, status: 'submitted' });
  const raw = chain.sent.at(-1)!;
  const checksummed = s.managed.address(agent);
  expect(await settlementReconciler(s.db, s.spendStore, node(raw, wallet, { tx: { from: checksummed, type: '0x02' } }), 1)()).toBe('replaced');
});
