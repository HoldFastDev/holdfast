import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, it, vi } from 'vitest';
import { SPEND_WINDOW_MS as day } from '../src/engine/spendStore.js';
import { openDatabase } from '../src/store/sqlite.js';
import { SqliteSpendStore } from '../src/store/stores.js';
import { buildStack, FakeChain, SMALL, TREASURY } from './helpers/stack.js';

const file = () => join(mkdtempSync(join(tmpdir(), 'hf-ledger-')), 'fixture.db');
const agent = 'agent-a';
const charge = 13_780_000n;
const blockHash = '0x' + 'ab'.repeat(32);

it('rolls back task and spend together when the journal cannot commit', async () => {
  const s = buildStack({ policy: { mandates: { mode: 'required' } } });
  try {
    const task = { task: 'Invoice', allow: [{ pay: { to: TREASURY, token: 'USDC', max: '10' } }], expiresIn: 600 };
    const created = await s.adminJson('POST', '/admin/api/agents/agent-a/mandates', { body: JSON.stringify(task) });
    expect(created.status).toBe(201);
    const sign = vi.spyOn(s.managed, 'signTransaction');
    s.db.exec("CREATE TEMP TRIGGER stop BEFORE INSERT ON executions BEGIN SELECT RAISE(ABORT,'fixture'); END");
    expect(await s.send(SMALL)).toHaveProperty('error');
    expect(sign).not.toHaveBeenCalled();
    expect(s.mandateStore.all(agent)[0]?.usage.uses).toBe(0);
    expect(await s.spendStore.getWindowTotal(agent, Date.now(), day)).toBe(0n);
    s.db.exec('DROP TRIGGER stop');
    const results = await Promise.all([s.send(SMALL), s.send(SMALL)]);
    expect(results.filter(r => 'result' in r)).toHaveLength(1);
    expect(sign).toHaveBeenCalledTimes(1);
    expect(s.mandateStore.all(agent)[0]?.usage.uses).toBe(1);
    expect(s.db.prepare('SELECT mandate_id,status FROM executions').get()).toMatchObject({
      mandate_id: created.body.id, status: 'submitted',
    });
    expect(await s.spendStore.getWindowTotal(agent, Date.now(), day)).toBe(charge);
  } finally {
    s.queue.dispose();
    s.db.close();
  }
});

it.each(['success', 'reverted'] as const)('keeps unresolved exposure across pruning until trusted %s evidence', async outcome => {
  const path = file();
  const s = buildStack({ db: openDatabase(path), now: () => day });
  try {
    expect(await s.send(SMALL)).toHaveProperty('result');
    expect(await s.send(SMALL)).toHaveProperty('result');
    expect(await s.spendStore.getWindowTotal(agent, day, day)).toBe(2n * charge);
  } finally {
    s.queue.dispose();
    s.db.close();
  }
  const db = openDatabase(path);
  try {
    const ledger = new SqliteSpendStore(db);
    const row = db.prepare('SELECT id,expected_hash FROM executions WHERE nonce=0').get()!;
    const id = String(row.id);
    const proof = { chainId: 1, hash: String(row.expected_hash), outcome, blockHash, feeWei: 12345678901234567890n };
    await ledger.reserve('agent-b', { id: 'other', at: 10 * day, usd: 1n }, 10n, day);
    expect(await ledger.getWindowTotal(agent, 10 * day, day)).toBe(2n * charge);
    expect(await ledger.getWindowTotal('agent-b', 10 * day, day)).toBe(1n);
    expect(() => ledger.recordFinalized(id, { ...proof, chainId: 2 })).toThrow('identity');
    expect(() => ledger.recordFinalized(id, { ...proof, hash: blockHash })).toThrow('identity');
    expect(ledger.recordFinalized(id, proof)).toBe(true);
    expect(ledger.recordFinalized(id, proof)).toBe(false);
    expect(() => ledger.recordFinalized(id, { ...proof, feeWei: 1n })).toThrow('Conflicting');
    expect(await ledger.getWindowTotal(agent, 10 * day, day)).toBe(charge);
    expect(await ledger.getWindowTotal(agent, day, day)).toBe(2n * charge);
  } finally {
    db.close();
  }
});

it('persists hash before dispatch and refuses duplicate authorization after a lost response', async () => {
  const s = buildStack({ now: () => day });
  try {
    const sign = vi.spyOn(s.managed, 'signTransaction');
    const dispatch = vi.spyOn(s.managed, 'broadcast').mockRejectedValueOnce(new Error('response lost'));
    expect(await s.send(SMALL)).toHaveProperty('error');
    expect(s.db.prepare('SELECT status,expected_hash FROM executions').get()).toMatchObject({
      status: 'submitting', expected_hash: expect.stringMatching(/^0x[0-9a-f]{64}$/),
    });
    expect(await s.send(SMALL)).toHaveProperty('error');
    expect(dispatch).toHaveBeenCalledTimes(1);
    expect(sign).toHaveBeenCalledTimes(1);
    expect(await s.spendStore.getWindowTotal(agent, day * 2, day)).toBe(charge);
  } finally {
    s.queue.dispose();
    s.db.close();
  }
});

it('retains the authorization on signer outage without reporting submission', async () => {
  const s = buildStack({ now: () => day });
  try {
    vi.spyOn(s.managed, 'signTransaction').mockRejectedValueOnce(new Error('fixture unavailable'));
    expect(await s.send(SMALL)).toHaveProperty('error');
    expect(s.chain.sent).toHaveLength(0);
    expect(s.db.prepare('SELECT status,expected_hash FROM executions').get()).toMatchObject({
      status: 'authorized', expected_hash: null,
    });
    expect(await s.spendStore.getWindowTotal(agent, day * 2, day)).toBe(charge);
  } finally {
    s.queue.dispose();
    s.db.close();
  }
});

it('keeps the expected local hash after a contradictory provider acknowledgement', async () => {
  const chain = new FakeChain();
  const forward = chain.forward;
  chain.forward = async req => req.method === 'eth_sendRawTransaction'
    ? { id: req.id, jsonrpc: '2.0', result: blockHash }
    : forward(req);
  const s = buildStack({ chain });
  try {
    expect(await s.send(SMALL)).toHaveProperty('error');
    const row = s.db.prepare('SELECT status,expected_hash FROM executions').get();
    expect(row?.status).toBe('submitting');
    expect(row?.expected_hash).not.toBe(blockHash);
  } finally {
    s.queue.dispose();
    s.db.close();
  }
});

it('retains pre-journal managed reservations on upgrade without reclassifying ordinary spend', async () => {
  const path = file();
  const db = openDatabase(path);
  db.exec('DROP INDEX spend_totals; DROP TABLE executions; DELETE FROM schema_version WHERE version>=3');
  db.exec("INSERT INTO spend VALUES ('a','managed:legacy',7,1), ('a','ordinary',3,1)");
  db.close();
  const next = openDatabase(path);
  try {
    const store = new SqliteSpendStore(next);
    expect(await store.getWindowTotal('a', day, day)).toBe(10n);
    expect(await store.getWindowTotal('a', day + 1, day)).toBe(7n);
    expect(next.prepare('PRAGMA synchronous').get()?.synchronous).toBe(2);
  } finally {
    next.close();
  }
});

it('retains mixed signing evidence across restart and gates dispatch on signing permission', async () => {
  const path = file();
  const db = openDatabase(path);
  try {
    const ledger = new SqliteSpendStore(db);
    for (const nonce of [0, 1, 2]) {
      const id = 'managed:' + nonce;
      const { executionId } = ledger.authorizeManaged(agent, { id, at: 1, usd: 1n }, 10n,
        { wallet: 'wallet', chainId: 1, nonce, match: null, now: () => 1 });
      if (!executionId) throw new Error('Unexpected rejection');
      if (nonce === 1) ledger.beforeSign(agent, executionId, id);
      if (nonce === 2) db.prepare('UPDATE executions SET signing_at=NULL WHERE id=?').run(executionId);
    }
  } finally { db.close(); }
  const reopened = openDatabase(path);
  try {
    const ledger = new SqliteSpendStore(reopened);
    const history = ledger.executionHistory(Number.MAX_SAFE_INTEGER);
    expect(history.map(row => row.signing_evidence)).toEqual(['unknown', 'issuance_uncertain', 'pre_sign']);
    const groups = ledger.backlog(true);
    expect(groups).toHaveLength(3);
    for (const row of history) {
      expect(groups).toContainEqual(expect.objectContaining({ signing_evidence: row.signing_evidence, count: 1 }));
      const dispatch = () => ledger.beforeSubmit(String(row.id), 'managed:' + row.nonce, blockHash);
      if (row.nonce === 1) dispatch();
      else expect(dispatch).toThrow('stale');
    }
    expect(await ledger.getWindowTotal(agent, day * 2, day)).toBe(3n);
  } finally { reopened.close(); }
});

it('matches a finite exposure model across windows, chains and settlement order', async () => {
  const db = openDatabase(':memory:');
  try {
    const ledger = new SqliteSpendStore(db);
    const model: { at: number; usd: bigint; open: boolean }[] = [];
    for (let i = 0; i < 32; i++) {
      const at = 1 + i;
      const usd = BigInt(i + 1);
      const id = 'managed:' + i;
      const chainId = i % 2 + 1;
      const op = { wallet: 'wallet', chainId, nonce: Math.floor(i / 2), match: null, now: () => at };
      const entry = { id, at, usd };
      const { executionId } = ledger.authorizeManaged(agent, entry, 1000n, op);
      if (!executionId) throw new Error('Unexpected rejection');
      expect(() => ledger.authorizeManaged(agent, entry, 1000n, op)).toThrow('commitment');
      const hash = '0x' + i.toString(16).padStart(64, '0');
      ledger.beforeSign(agent, executionId, id);
      ledger.beforeSubmit(executionId, id, hash);
      expect(() => ledger.beforeSubmit(executionId, id, hash)).toThrow('stale');
      if (i % 3) ledger.submitted(executionId, hash);
      const open = i % 4 === 0;
      if (!open) ledger.recordFinalized(executionId, { hash, blockHash, chainId, feeWei: 1n, outcome: i % 2 ? 'success' : 'reverted' });
      model.push({ at, usd, open });
    }
    for (let cutoff = 0; cutoff <= 33; cutoff++) {
      const total = model.reduce((sum, x) => sum + (x.open || x.at > cutoff ? x.usd : 0n), 0n);
      expect(await ledger.getWindowTotal(agent, cutoff + day, day)).toBe(total);
    }
  } finally {
    db.close();
  }
});
