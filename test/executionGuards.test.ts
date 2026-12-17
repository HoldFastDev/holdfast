import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, it, vi } from 'vitest';
import { ethereumReconciler } from '../src/store/ethereumSettlement.js';
import { FileCircuitBreaker } from '../src/engine/circuitBreaker.js';
import { openDatabase } from '../src/store/sqlite.js';
import { buildStack, FakeChain, SMALL } from './helpers/stack.js';

const agent = 'agent-a';
const temp = () => mkdtempSync(join(tmpdir(), 'holdfast-guard-'));

it.each(['file','sqlite'])('checks %s freeze at commit, signer invocation and dispatch', async mode => {
  for (const stage of ['commit', 'sign', 'dispatch']) {
    const s = buildStack(mode === 'file' ? { fileBreaker: new FileCircuitBreaker(join(temp(), 'state.json')) } : {});
    try {
      const freeze = () => s.breaker.freeze(agent, 'owner', 'fixture');
      const authorize = s.spendStore.authorizeManaged.bind(s.spendStore);
      vi.spyOn(s.spendStore, 'authorizeManaged').mockImplementationOnce((...args) => {
        if (stage === 'commit') void freeze();
        const result = authorize(...args);
        if (stage === 'sign') void freeze();
        return result;
      });
      const original = s.managed.signTransaction.bind(s.managed);
      const signer = vi.spyOn(s.managed, 'signTransaction').mockImplementationOnce(async (...args) => {
        const raw = await original(...args);
        await freeze();
        return raw;
      });
      expect(await s.send(SMALL)).toHaveProperty('error');
      expect(signer).toHaveBeenCalledTimes(stage === 'dispatch' ? 1 : 0);
      expect(s.chain.sent).toHaveLength(0);
      const row = s.db.prepare('SELECT signing_at FROM executions').get();
      if (stage === 'commit') expect(row).toBeUndefined();
      else if (stage === 'sign') expect(row?.signing_at).toBe(0);
      else expect(Number(row?.signing_at)).toBeGreaterThan(0);
    } finally {
      s.queue.dispose();
      s.db.close();
    }
  }
});

it('binds an authenticated instruction once across nonce changes and restarts', async () => {
  const path = join(temp(), 'journal.db');
  const chain = new FakeChain();
  const token = crypto.randomUUID();
  for (const restart of [false, true]) {
    const s = buildStack({ db: openDatabase(path), chain, authenticate: (id, t) => id === agent && t === token });
    try {
      const send = (key: string, max = 50) => s.rpc.handle({
        jsonrpc: '2.0', id: 1, method: 'eth_sendTransaction',
        params: [{ ...SMALL, holdfast: { idempotencyKey: key, maxSpendUsd: max } }],
      }, agent, token);
      if (!restart) {
        const results = await Promise.all([send('invoice-1'), send('invoice-1')]);
        expect(results.filter(r => 'result' in r)).toHaveLength(1);
      }
      expect(await send('invoice-1')).toMatchObject({ error: { message: expect.stringContaining('already authorized') } });
      expect(await send('invoice-1', 60)).toMatchObject({ error: { message: expect.stringContaining('conflicts') } });
      expect(chain.sent).toHaveLength(1);
      if (restart) {
        expect(await send('invoice-2')).toHaveProperty('result');
        expect(chain.sent).toHaveLength(2);
      }
    } finally {
      s.queue.dispose();
      s.db.close();
    }
  }
});

it('retains and reports uncertain delivery on a provider error', async () => {
  const chain = new FakeChain();
  const forward = chain.forward;
  chain.forward = async req => req.method === 'eth_sendRawTransaction'
    ? { jsonrpc: '2.0', id: req.id, error: { code: -32000, message: 'fixture' } } : forward(req);
  const s = buildStack({ chain });
  try {
    expect(await s.send(SMALL)).toHaveProperty('error');
    expect(s.audit.query()[0]?.detail).toMatchObject({ outcome: { delivered: null } });
    expect(s.spendStore.backlog(false)).toMatchObject([{ mode: 'disabled', status: 'submitting' }]);
    expect(s.spendStore.backlog(true)).toMatchObject([{ mode: 'ethereum_rpc' }]);
    s.db.exec('UPDATE executions SET chain_id=10');
    expect(s.spendStore.backlog(true)).toMatchObject([{ mode: 'unsupported_chain' }]);
  } finally {
    s.queue.dispose();
    s.db.close();
  }
});

it('bounds a reconciliation pass and stops after an outstanding read on shutdown', async () => {
  const s = buildStack();
  try {
    await s.send(SMALL);
    await s.send(SMALL);
    const stop = new AbortController();
    const seen: unknown[] = [];
    let calls = 0;
    const next = ethereumReconciler(s.db, s.spendStore, async req => {
      calls++;
      if (req.method === 'eth_getTransactionReceipt') seen.push(req.params);
      if (calls === 7) stop.abort();
      return { jsonrpc: '2.0', id: req.id, result: req.method === 'eth_chainId' ? '0x1' : null };
    }, stop.signal);
    expect(await next()).toBe('pending');
    await s.send(SMALL);
    expect(await next()).toBe('pending');
    expect(await next()).toBe('pending');
    expect(seen[0]).not.toEqual(seen[1]);
    expect(seen[2]).toEqual(seen[0]);
    await expect(next()).rejects.toThrow();
    expect(calls).toBe(7);
    expect(s.spendStore.backlog(true)).toMatchObject([{ count: 3 }]);
  } finally {
    s.queue.dispose();
    s.db.close();
  }
});
