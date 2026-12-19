import { mkdtempSync, copyFileSync, renameSync, existsSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseTransaction } from 'viem';
import { expect, it } from 'vitest';
import { openAuthority } from '../src/store/continuity.js';
import { openDatabase, transaction } from '../src/store/sqlite.js';
import type { Mandate } from '../src/engine/mandates.js';
import { SqliteMandateStore } from '../src/store/mandateStore.js';
import { SqliteCircuitBreaker, SqliteSpendStore } from '../src/store/stores.js';
import { buildStack, SMALL, BIG, DRAIN, USDC, TREASURY } from './helpers/stack.js';

function paths() {
  const dir = mkdtempSync(join(tmpdir(), 'authority-'));
  return [join(dir, 'ledger'), join(dir, 'witness'), join(dir, 'copy')] as const;
}
function reserve(store: SqliteSpendStore) {
  return store.authorizeManaged('agent', { at: 1, id: 'managed:one', usd: 7n }, 7n,
    { wallet: 'wallet', chainId: 1, nonce: 0, match: null, now: () => 1 }).executionId!;
}
const task: Mandate = {
  id: 'invoice', task: 'fixture', agentId: 'agent', maxUses: 1, createdAt: 1, expiresAt: 999,
  issuedBy: 'admin', source: {}, maxUsd: null,
  actions: [{ type: 'pay', to: TREASURY, token: USDC, max: 7n }],
};

it.each(['freeze', 'unfreeze', 'create', 'revoke', 'consume', 'reserve', 'record', 'settle'])(
  'rejects a snapshot immediately preceding %s', async step => {
    const [file, witness, copy] = paths();
    const initial = openAuthority(file, witness);
    let id = '';
    const hash = '0x' + 'ab'.repeat(32);
    try {
      if (step === 'unfreeze') await new SqliteCircuitBreaker(initial.db).freeze('agent', 'owner', 'stop');
      if (step === 'consume' || step === 'revoke') new SqliteMandateStore(initial.db).add(task);
      if (step === 'settle') {
        const ledger = new SqliteSpendStore(initial.db);
        id = reserve(ledger);
        ledger.beforeSign('agent', id, 'managed:one');
        ledger.beforeSubmit(id, 'managed:one', hash);
      }
    } finally { initial.closeWitness(); initial.db.close(); }
    copyFileSync(file, copy);
    const live = openAuthority(file, witness);
    try {
      const breaker = new SqliteCircuitBreaker(live.db);
      const tasks = new SqliteMandateStore(live.db);
      const ledger = new SqliteSpendStore(live.db);
      const entry = { id: 'ordinary', at: 1, usd: 1n };
      switch (step) {
        case 'freeze': await breaker.freeze('agent', 'owner', 'stop'); break;
        case 'unfreeze': expect(await breaker.unfreeze('agent')).toBe(true); break;
        case 'create': tasks.add(task); break;
        case 'revoke': expect(tasks.revoke('agent', task.id)).toBe(true); break;
        case 'consume': expect(tasks.consume(task.id, [7n], 7n, 2)).toBe(true); break;
        case 'reserve': expect((await ledger.reserve('agent', entry, 7n, 500)).accepted).toBe(true); break;
        case 'record': await ledger.record('agent', entry); break;
        case 'settle': expect(ledger.recordFinalized(id, {
          chainId: 1, hash, blockHash: hash, outcome: 'success', feeWei: 1n,
        })).toBe(true); break;
      }
    } finally { live.closeWitness(); live.db.close(); }
    expect(() => openAuthority(copy, witness)).toThrow('quarantined');
    const current = openAuthority(file, witness);
    try {
      if (step === 'freeze') expect(await new SqliteCircuitBreaker(current.db).isFrozen('agent')).toBeTruthy();
      if (step === 'consume') expect(new SqliteMandateStore(current.db).get(task.id)?.usage.uses).toBe(1);
    } finally { current.closeWitness(); current.db.close(); }
  },
);

it('blocks untracked SQL and advances once for a compound authorization, never for retries', async () => {
  const [file, witness] = paths();
  const { db, closeWitness } = openAuthority(file, witness);
  try {
    const breaker = new SqliteCircuitBreaker(db);
    const ledger = new SqliteSpendStore(db);
    const tasks = new SqliteMandateStore(db);
    const sql = "INSERT INTO freezes VALUES('agent','1','owner','fixture')";
    expect(() => db.exec(sql)).toThrow('witnessed transaction');
    expect(await breaker.isFrozen('agent')).toBeNull();
    db.exec(`CREATE TEMP TABLE rotations(n INTEGER);
      CREATE TEMP TRIGGER count_changes AFTER UPDATE ON continuity BEGIN INSERT INTO rotations VALUES(1); END;`);
    const count = () => db.prepare('SELECT count(*) AS n FROM rotations').get()?.n;
    transaction(db, () => db.exec(sql));
    await breaker.freeze('agent', 'owner', 'duplicate');
    expect(count()).toBe(1);
    await breaker.unfreeze('agent');
    await breaker.unfreeze('agent');
    tasks.add(task);
    expect(count()).toBe(3);
    const match = { state: tasks.get(task.id)!, spent: [7n], usd: 7n };
    const op = { wallet: 'wallet', chainId: 1, nonce: 0, now: () => 2, match };
    const entry = { id: 'managed:one', at: 2, usd: 7n };
    const { executionId } = ledger.authorizeManaged('agent', entry, 7n, op);
    expect(count()).toBe(4);
    expect(tasks.consume(task.id, [7n], 7n, 2)).toBe(false);
    expect(count()).toBe(4);
    expect(ledger.cancelBeforeSign(executionId!)).toBe(true);
    expect(ledger.cancelBeforeSign(executionId!)).toBe(true);
    expect(count()).toBe(5);
  } finally { closeWitness(); db.close(); }
});

it.each(['sign', 'cancel'])('quarantines a pre-%s snapshot and preserves the current ledger', action => {
  const [file, witness, copy] = paths();
  const first = openAuthority(file, witness);
  const id = reserve(new SqliteSpendStore(first.db));
  first.closeWitness(); first.db.close();
  copyFileSync(file, copy);
  const live = openAuthority(file, witness);
  try {
    const store = new SqliteSpendStore(live.db);
    if (action === 'sign') store.beforeSign('agent', id, 'managed:one');
    else expect(store.cancelBeforeSign(id)).toBe(true);
    expect(() => openAuthority(copy, witness)).toThrow('quarantined');
  } finally { live.closeWitness(); live.db.close(); }
  const current = openAuthority(file, witness);
  expect(current.db.prepare('SELECT count(*) AS n FROM spend').get()?.n).toBe(action === 'sign' ? 1 : 0);
  current.closeWitness(); current.db.close();
});

it('serializes divergent copies by conditional witness update', () => {
  const [file, witness, copy] = paths();
  const first = openAuthority(file, witness);
  const id = reserve(new SqliteSpendStore(first.db));
  first.closeWitness(); first.db.close();
  copyFileSync(file, copy);
  const a = openAuthority(file, witness);
  const b = openAuthority(copy, witness);
  try {
    new SqliteSpendStore(a.db).beforeSign('agent', id, 'managed:one');
    const loser = new SqliteSpendStore(b.db);
    expect(() => loser.beforeSign('agent', id, 'managed:one')).toThrow('quarantined');
    expect(() => loser.cancelBeforeSign(id)).toThrow('quarantined');
    expect(b.db.prepare('SELECT signing_at FROM executions').get()?.signing_at).toBe(0);
  } finally { a.closeWitness(); a.db.close(); b.closeWitness(); b.db.close(); }
});

it('advances on dispatch identity and finality but skips acknowledgement and settlement retries', () => {
  const [file, witness] = paths();
  const a = openAuthority(file, witness);
  const ledger = new SqliteSpendStore(a.db);
  const token = () => a.db.prepare('SELECT token FROM continuity').get()?.token;
  try {
    const id = reserve(ledger);
    ledger.beforeSign('agent', id, 'managed:one');
    const signed = token();
    const hash = '0x' + 'aa'.repeat(32);
    ledger.beforeSubmit(id, 'managed:one', hash);
    const submitting = token();
    expect(submitting).not.toBe(signed);
    ledger.submitted(id, hash);
    expect(token()).toBe(submitting);
    const proof = { chainId: 1, hash, blockHash: hash, outcome: 'success' as const, feeWei: 1n };
    expect(ledger.recordFinalized(id, proof)).toBe(true);
    const settled = token();
    expect(settled).not.toBe(submitting);
    expect(ledger.recordFinalized(id, proof)).toBe(false);
    expect(token()).toBe(settled);
  } finally { a.closeWitness(); a.db.close(); }
});

it('rolls back a restriction change when witness persistence fails', async () => {
  const [file, witness] = paths();
  const a = openAuthority(file, witness);
  const breaker = new SqliteCircuitBreaker(a.db);
  await breaker.freeze('agent', 'owner', 'stop');
  a.closeWitness();
  try {
    await expect(async () => breaker.unfreeze('agent')).rejects.toThrow();
    expect(await breaker.isFrozen('agent')).toBeTruthy();
  } finally { a.db.close(); }
  const current = openAuthority(file, witness);
  try {
    expect(await new SqliteCircuitBreaker(current.db).isFrozen('agent')).toBeTruthy();
  } finally { current.closeWitness(); current.db.close(); }
});

it('keeps the pre-sign reservation when the witness connection becomes unavailable', async () => {
  const [file, witness] = paths();
  const a = openAuthority(file, witness);
  const store = new SqliteSpendStore(a.db);
  const id = reserve(store);
  a.closeWitness();
  try {
    expect(() => store.beforeSign('agent', id, 'managed:one')).toThrow();
    expect(() => store.cancelBeforeSign(id)).toThrow();
    expect(await store.getWindowTotal('agent', 999, 2)).toBe(7n);
  } finally { a.db.close(); }
  const current = openAuthority(file, witness);
  try {
    expect(current.db.prepare('SELECT signing_at FROM executions').get()?.signing_at).toBe(0);
    expect(new SqliteSpendStore(current.db).cancelBeforeSign(id)).toBe(true);
  } finally { current.closeWitness(); current.db.close(); }
});

it('quarantines a crash between commits and refuses missing evidence', () => {
  const [file, witness, copy] = paths();
  const a = openAuthority(file, witness);
  expect(() => transaction(a.db, () => { a.advance(); throw new Error('interrupt'); })).toThrow('interrupt');
  expect(() => reserve(new SqliteSpendStore(a.db))).toThrow('quarantined');
  a.closeWitness(); a.db.close();
  expect(() => openAuthority(file, witness)).toThrow('quarantined');
  renameSync(witness, copy);
  expect(() => openAuthority(file, witness)).toThrow('quarantined');
  expect(() => openAuthority(file, witness, true)).toThrow('quarantined');
});

it('requires explicit enrollment of a copied legacy ledger with unresolved exposure', async () => {
  const [file, witness, copy] = paths();
  const db = openDatabase(file);
  reserve(new SqliteSpendStore(db));
  db.exec('DROP TABLE continuity; DELETE FROM schema_version WHERE version>=7');
  db.close();
  copyFileSync(file, copy);
  expect(() => openAuthority(copy, witness)).toThrow('quarantined');
  const enrolled = openAuthority(copy, witness, true);
  enrolled.closeWitness(); enrolled.db.close();
  const a = openAuthority(copy, witness);
  try {
    expect(await new SqliteSpendStore(a.db).getWindowTotal('agent', 999, 2)).toBe(7n);
  } finally { a.closeWitness(); a.db.close(); }
});

it.each(['expired', 'policy', 'concurrent'])('rechecks the held operation at commit (%s)', async mode => {
  let now = Date.now();
  const s = buildStack({ now: () => now });
  try {
    const result = await s.send({ ...BIG });
    if (!('error' in result)) throw Error('expected priced hold');
    const id = (result.error.data as { approvalId: string }).approvalId;
    const held = s.queue.get(id)!;
    expect(held.journaled).toBe(true);
    if (mode === 'expired') now = held.expiresAt;
    if (mode === 'policy') {
      const policy = s.config.get('agent-a')!;
      (s.config as Map<string, typeof policy>).set('agent-a', { ...policy, softLimitUsd: 1n });
    }
    s.chain.pending = 4;
    const decisions = await Promise.all([s.approvals.approve(id, '1001'), s.approvals.approve(id, '1001')]);
    expect(decisions.filter(d => d.ok)).toHaveLength(mode === 'concurrent' ? 1 : 0);
    if (mode === 'concurrent') {
      expect(s.chain.sent).toHaveLength(1);
      expect(parseTransaction(s.chain.sent[0]!)).toMatchObject({ data: BIG.data, nonce: 4, gas: 60000n,
        maxFeePerGas: 21000000000n, maxPriorityFeePerGas: 1000000000n });
      expect(s.db.prepare('SELECT approval_id,nonce FROM executions').get()).toMatchObject({ approval_id: id, nonce: 4 });
    } else {
      expect(s.chain.sent).toHaveLength(0);
      expect(s.spendStore.backlog(false)).toHaveLength(0);
    }
  } finally { s.queue.dispose(); s.db.close(); }
});

it('distinguishes inspection, hard refusal, priced hold and legitimate send', async () => {
  const s = buildStack();
  try {
    expect(await s.send({ to: USDC, data: '0x12345678' })).toHaveProperty('error.data.verdict', 'REJECT');
    expect(s.audit.query()[0]?.detail).toMatchObject({ inspectionOnly: true, exposure: 'unverified',
      operation: expect.stringMatching(/^managed:/) });
    expect(await s.send(DRAIN)).toHaveProperty('error.data.verdict', 'REJECT');
    expect(s.audit.query()[0]?.detail).not.toHaveProperty('inspectionOnly');
    expect(await s.send(BIG)).toHaveProperty('error.data.approvalId');
    expect(s.chain.sent).toHaveLength(0);
    expect(s.spendStore.backlog(false)).toHaveLength(0);
    expect(await s.send(SMALL)).toHaveProperty('result');
    expect(s.chain.sent).toHaveLength(1);
  } finally { s.queue.dispose(); s.db.close(); }
});

it('rejects a current schema with a missing authority trigger', () => {
  const [file, witness] = paths();
  const a = openAuthority(file, witness);
  a.db.exec('DROP TRIGGER hf_freezes_INSERT');
  a.closeWitness();
  a.db.close();
  expect(() => openAuthority(file, witness)).toThrow('Invalid continuity triggers');
});

it('tells an operator upgrading an unenrolled ledger what to run, without creating a witness', () => {
  const dir = mkdtempSync(join(tmpdir(), 'hf-upgrade-'));
  const file = join(dir, 'legacy.db');
  const witness = join(dir, 'legacy.db.witness');
  openDatabase(file).close();
  expect(() => openAuthority(file, witness)).toThrow(/quarantined.*enroll-ledger.*do not re-enroll/s);
  expect(existsSync(witness)).toBe(false);
});

it('reports lost continuity while running and refuses further authority writes', () => {
  const dir = mkdtempSync(join(tmpdir(), 'hf-live-'));
  const file = join(dir, 'live.db');
  const witness = join(dir, 'live.db.witness');
  const live = openAuthority(file, witness);
  try {
    const breaker = new SqliteCircuitBreaker(live.db);
    void breaker.freeze('agent', 'owner', 'test');
    expect(live.healthy()).toBe(true);
    const other = new DatabaseSync(witness);
    other.exec("UPDATE witness SET token='v2:stale' WHERE id=1");
    other.close();
    expect(live.healthy()).toBe(false);
    expect(() => transaction(live.db, () => live.db.prepare("DELETE FROM freezes").run())).toThrow('quarantined');
    expect(live.healthy()).toBe(false);
  } finally { live.closeWitness(); live.db.close(); }
});
