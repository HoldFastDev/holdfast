import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDatabase } from '../src/store/sqlite.js';
import { afterEach, expect, it } from 'vitest';
import { settlementReconciler } from '../src/store/ethereumSettlement.js';
import { SPEND_WINDOW_MS as day } from '../src/engine/spendStore.js';
import { BIG, SMALL, TREASURY, VIEWER_TOKEN, FakeChain, buildStack } from './helpers/stack.js';

const agent = 'agent-a';
const block = '0x' + 'bb'.repeat(32);
const other = '0x' + 'cc'.repeat(32);
const stacks: ReturnType<typeof buildStack>[] = [];
afterEach(() => {
  for (const s of stacks.splice(0)) {
    s.queue.dispose();
    s.db.close();
  }
});

function stack(policy: Record<string, unknown> = {}) {
  const s = buildStack({ now: () => day, policy });
  stacks.push(s);
  return s;
}

async function fixture() {
  const s = stack();
  expect(await s.send(SMALL)).toHaveProperty('result');
  return provider(s);
}

function provider(s: ReturnType<typeof stack>, chainId = 1) {
  const chainHex = '0x' + chainId.toString(16);
  const row = s.db.prepare('SELECT expected_hash,wallet FROM executions').get()!;
  const hash = String(row.expected_hash);
  const common = { from: row.wallet, to: SMALL.to, type: '0x2', blockNumber: '0x80', blockHash: block, transactionIndex: '0x0' };
  const receipt = { ...common, transactionHash: hash, status: '0x1', gasUsed: '0x5208', effectiveGasPrice: '0x28fa6ae00' };
  const tx = { ...common, hash, nonce: '0x0', chainId: chainHex, gas: '0xea60', maxFeePerGas: '0x4e3b29200', maxPriorityFeePerGas: '0x3b9aca00', input: SMALL.data, value: '0x0', accessList: [] };
  const canonical = { hash: block, number: '0x80', transactions: [hash], baseFeePerGas: '0x2540be400', timestamp: '0x5' };
  const head = { hash: other, number: '0x81' };
  const options = { pending: false, changed: false, chain: chainHex, offline: false, changedAnchor: false };
  let reads = 0;
  const reconcile = settlementReconciler(s.db, s.spendStore, async req => {
    if (options.offline) throw new Error('offline');
    const ok = (result: unknown) => ({ jsonrpc: '2.0' as const, id: req.id, result });
    switch (req.method) {
      case 'eth_chainId': return ok(options.chain);
      case 'eth_getTransactionReceipt':
        expect(req.params).toEqual([hash]);
        if (options.pending) return ok(null);
        return ok(options.changed && ++reads > 1 ? { ...receipt, blockHash: other } : receipt);
      case 'eth_getTransactionByHash': return ok(tx);
      case 'eth_getBlockByNumber': {
        const tag = Array.isArray(req.params) && req.params[0];
        if (tag === 'finalized') return ok(head);
        if (tag === head.number && tag !== canonical.number) return ok(options.changedAnchor ? canonical : head);
        return ok(canonical);
      }
      default: throw new Error('Unexpected method');
    }
  }, chainId);
  return { s, reconcile, options, tx, receipt, canonical, head };
}

it.each(['0x1','0x0'])('resolves only after mainnet finality and retains the in-window charge (%s)', async status => {
  const { s, reconcile, options, head, receipt } = await fixture();
  receipt.status = status;
  options.pending = true;
  expect(await reconcile()).toBe('pending');
  options.pending = false;
  head.number = '0x7f';
  expect(await reconcile()).toBe('pending');
  expect(await s.spendStore.getWindowTotal(agent, 2 * day, day)).toBe(13780000n);
  head.number = '0x81';
  expect(await Promise.all([reconcile(), reconcile()])).toEqual(['recorded', 'unchanged']);
  expect(await reconcile()).toBe('idle');
  expect(s.db.prepare('SELECT * FROM executions').get()).toMatchObject({
    status: status === '0x1' ? 'success' : 'reverted', fee_wei: '231000000000000', block_hash: block,
    inclusion_height: '128', finalized_height: '129', finalized_hash: other,
  });
  expect(await s.spendStore.getWindowTotal(agent, day, day)).toBe(13780000n);
  expect(await s.spendStore.getWindowTotal(agent, 2 * day, day)).toBe(0n);
});

it('settles on a rollup that charges only the base fee', async () => {
  const s = stack({ chainId: 8453 });
  expect(await s.send(SMALL)).toHaveProperty('result');
  const { reconcile, receipt, canonical } = provider(s, 8453);
  receipt.effectiveGasPrice = canonical.baseFeePerGas;
  expect(await reconcile()).toBe('recorded');
  expect(s.db.prepare('SELECT status,chain_id,fee_wei FROM executions').get())
    .toMatchObject({ status: 'success', chain_id: 8453, fee_wei: (21000n * 10_000_000_000n).toString() });
  expect(await s.spendStore.getWindowTotal(agent, 2 * day, day)).toBe(0n);
});

it('ignores other chains and refuses a node on the wrong chain', async () => {
  const { s, reconcile, options } = await fixture();
  const elsewhere = settlementReconciler(s.db, s.spendStore, async req => ({ jsonrpc: '2.0', id: req.id, result: '0x2105' }), 8453);
  expect(await elsewhere()).toBe('idle');
  options.chain = '0x2105';
  await expect(reconcile()).rejects.toThrow('Unexpected settlement chain');
  expect(s.db.prepare('SELECT status FROM executions').get()?.status).toBe('submitted');
});

it('keeps a late inclusion in the rolling window for a day after it executed', async () => {
  const { s, reconcile, canonical } = await fixture();
  const included = day + 23 * 3600_000;
  canonical.timestamp = '0x' + (included / 1000).toString(16);
  expect(await reconcile()).toBe('recorded');
  expect(await s.spendStore.getWindowTotal(agent, 2 * day, day)).toBe(13780000n);
  expect(await s.spendStore.getWindowTotal(agent, included + day, day)).toBe(0n);
});

it.each(['chain','provider','receipt','replacement','nonce','fee','cap','index','reorg','unstable','anchor','changedAnchor','status'])(
  'retains exposure when evidence is unavailable or inconsistent (%s)', async reason => {
    const { s, reconcile, options, tx, receipt, canonical, head } = await fixture();
    switch (reason) {
      case 'chain': options.chain = '0xa'; break;
      case 'provider': options.offline = true; break;
      case 'receipt': receipt.transactionHash = other; break;
      case 'replacement': tx.hash = other; break;
      case 'nonce': tx.nonce = '0x1'; break;
      case 'cap': tx.maxFeePerGas = '0x4e3b29201'; break;
      case 'fee': receipt.effectiveGasPrice = '0xf'; break;
      case 'index': canonical.transactions = [other]; break;
      case 'reorg': canonical.hash = other; break;
      case 'unstable': options.changed = true; break;
      case 'changedAnchor': options.changedAnchor = true; break;
      case 'anchor': head.number = canonical.number; break;
      case 'status': receipt.status = '0x2'; break;
    }
    await expect(reconcile()).rejects.toThrow();
    expect(await s.spendStore.getWindowTotal(agent, 2 * day, day)).toBe(13780000n);
    expect(s.db.prepare('SELECT status FROM executions').get()?.status).toBe('submitted');
  });

async function hold(s: ReturnType<typeof stack>) {
  const response = await s.send(BIG);
  if (!('error' in response)) throw new Error('Expected owner review');
  return (response.error.data as { approvalId: string }).approvalId;
}

it('binds an owner decision to the fresh nonce and records one exact charge', async () => {
  const s = stack();
  const id = await hold(s);
  expect(await s.send(SMALL)).toHaveProperty('result');
  const answers = await Promise.all([s.approvals.approve(id, '1001'), s.approvals.approve(id, '1001')]);
  expect(answers.filter(a => a.ok)).toHaveLength(1);
  expect(s.db.prepare('SELECT * FROM executions WHERE approval_id=?').get(id)).toMatchObject({
    nonce: 1, status: 'submitted', approved_by: 'telegram:1001', usd_micro: 1003780000,
  });
  expect(await s.spendStore.getWindowTotal(agent, 2 * day, day)).toBe(1017560000n);
});

it('rolls back an approved spend when journal insertion fails before signing', async () => {
  const s = stack();
  const id = await hold(s);
  s.db.exec("CREATE TEMP TRIGGER stop BEFORE INSERT ON executions BEGIN SELECT RAISE(ABORT,'fixture'); END");
  expect((await s.approvals.approve(id, '1001')).ok).toBe(false);
  expect(s.chain.sent).toHaveLength(0);
  expect(await s.spendStore.getWindowTotal(agent, day, day)).toBe(0n);
});

it('keeps the execution history owner-only and exposes no signed bytes', async () => {
  const s = stack();
  await s.send(SMALL);
  const path = '/admin/api/executions';
  expect((await s.adminJson('GET', path, { token: VIEWER_TOKEN })).status).toBe(403);
  const page = await s.adminJson('GET', path);
  expect(page.status).toBe(200);
  expect(page.body.executions).toMatchObject([{ cursor: 1, status: 'submitted', reserved_micro_usd: '13780000' }]);
  expect(JSON.stringify(page.body).includes(s.chain.sent[0]!)).toBe(false);
  expect((await s.adminJson('GET', path + '?before=1')).body.executions).toEqual([]);
});

it('requires fresh approval if the daily limit becomes relevant while held', async () => {
  const s = stack({ dailyLimitUsd: 1010 });
  const id = await hold(s);
  expect(await s.send(SMALL)).toHaveProperty('result');
  expect((await s.approvals.approve(id, '1001')).ok).toBe(false);
  expect(s.chain.sent).toHaveLength(1);
  expect((await s.approvals.approve(await hold(s), '1001')).ok).toBe(true);
  expect(s.chain.sent).toHaveLength(2);
});

it('voids a daily-limit override when more spending lands while it is held', async () => {
  const s = stack({ softLimitUsd: 100, dailyLimitUsd: 1010 });
  expect(await s.send(SMALL)).toHaveProperty('result');
  const id = await hold(s);
  expect(await s.send(SMALL)).toHaveProperty('result');
  expect((await s.approvals.approve(id, '1001')).ok).toBe(false);
  expect(s.chain.sent).toHaveLength(2);
  expect((await s.approvals.approve(await hold(s), '1001')).ok).toBe(true);
  expect(s.chain.sent).toHaveLength(3);
});

it.each([false, true])('rechecks a required task inside owner execution (revoked=%s)', async revoked => {
  const s = stack({ softLimitUsd: 10, dailyLimitUsd: 100, mandates: { mode: 'required' } });
  const task = { task: 'Pay vendor', allow: [{ pay: { to: TREASURY, token: 'USDC', max: '1000' } }], expiresIn: 600 };
  const created = await s.adminJson('POST', '/admin/api/agents/agent-a/mandates', { body: JSON.stringify(task) });
  expect(created.status).toBe(201);
  const id = await hold(s);
  if (revoked) s.mandateStore.revoke(agent, String(created.body.id));
  expect((await s.approvals.approve(id, '1001')).ok).toBe(!revoked);
  expect(s.mandateStore.all(agent)[0]?.usage.uses).toBe(revoked ? 0 : 1);
  expect(s.chain.sent).toHaveLength(revoked ? 0 : 1);
  expect(await s.spendStore.getWindowTotal(agent, day, day)).toBe(revoked ? 0n : 1003780000n);
});

it('recovers a lost response after restart and restores capacity only after finalized evidence', async () => {
  const path = join(mkdtempSync(join(tmpdir(), 'hf-ledger-return-')), 'fixture.db');
  const chain = new FakeChain();
  const forward = chain.forward;
  chain.forward = async req => {
    const result = await forward(req);
    if (req.method === 'eth_sendRawTransaction') throw new Error('reply lost after acceptance');
    return result;
  };
  const policy = { softLimitUsd: 20, dailyLimitUsd: 20 };
  const first = buildStack({ db: openDatabase(path), chain, now: () => day, policy });
  try {
    expect(await first.send(SMALL)).toHaveProperty('error');
    expect(chain.sent).toHaveLength(1);
    expect(first.db.prepare('SELECT status FROM executions').get()?.status).toBe('submitting');
  } finally {
    first.queue.dispose();
    first.db.close();
  }
  chain.forward = forward;
  const s = buildStack({ db: openDatabase(path), chain, now: () => 3 * day, policy });
  stacks.push(s);
  const { options, reconcile } = provider(s);
  options.pending = true;
  expect(await reconcile()).toBe('pending');
  expect(await s.spendStore.getWindowTotal(agent, 3 * day, day)).toBe(13780000n);
  expect(await s.send(SMALL)).toHaveProperty('error');
  expect(chain.sent).toHaveLength(1);
  options.pending = false;
  expect(await reconcile()).toBe('recorded');
  expect(await reconcile()).toBe('idle');
  expect(await s.spendStore.getWindowTotal(agent, 3 * day, day)).toBe(0n);
  expect(await s.send(SMALL)).toHaveProperty('result');
  expect(chain.sent).toHaveLength(2);
});

it('does not offer an unusable journal approval for unknown financial effects', async () => {
  const s = stack();
  const outcome = await s.send({ to: SMALL.to, data: '0x12345678' });
  expect(outcome).toMatchObject({ error: { data: { verdict: 'REJECT' } } });
  expect(s.approvals.listPending()).toHaveLength(0);
  expect(s.chain.sent).toHaveLength(0);
});
