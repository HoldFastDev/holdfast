/**
 * Durable state. Spend limits, the kill switch, the audit trail and approval history
 * survive restarts; auditing never changes a decision.
 */
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { keccak256 } from 'viem';
import { afterEach, describe, expect, it } from 'vitest';
import { ApprovalQueue } from '../src/engine/approvalQueue.js';
import { AuditLog } from '../src/store/auditLog.js';
import { openDatabase, SCHEMA_VERSION } from '../src/store/sqlite.js';
import { ApprovalHistory, SqliteCircuitBreaker, SqliteSpendStore } from '../src/store/stores.js';
import { AGENT, BIG, buildStack, DRAIN, SMALL } from './helpers/stack.js';

const dir = mkdtempSync(join(tmpdir(), 'afw-store-'));
let fileN = 0;
const freshFile = () => join(dir, `db-${++fileN}`, 'firewall.db');
const queues: ApprovalQueue[] = [];
afterEach(() => {
  for (const q of queues.splice(0)) q.dispose();
});

const HOUR = 60 * 60 * 1000;
const DAY = 24 * HOUR;

describe('database', () => {
  it('creates the schema once and re-opens without re-running migrations', () => {
    const path = freshFile();
    openDatabase(path).close();
    const db = openDatabase(path);
    const versions = db.prepare('SELECT version FROM schema_version').all() as { version: number }[];
    expect(versions.map((v) => v.version)).toEqual(Array.from({ length: SCHEMA_VERSION }, (_, i) => i + 1));
    const tables = (db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").all() as { name: string }[]).map((t) => t.name);
    for (const t of ['approvals', 'events', 'freezes', 'mandates', 'spend']) expect(tables).toContain(t);
    db.close();
  });

  it('upgrades a database from an earlier version and keeps its data', () => {
    const path = freshFile();
    const db = openDatabase(path);
    db.exec('DROP INDEX spend_totals');
    db.exec('DROP TABLE executions');
    db.exec('DROP TABLE mandates');
    db.exec('DELETE FROM schema_version WHERE version > 1');
    new AuditLog(db).record({ agentId: AGENT, type: 'policy', title: 'written by 0.13' });
    db.close();
    const upgraded = openDatabase(path);
    const versions = (upgraded.prepare('SELECT version FROM schema_version').all() as { version: number }[]).map((v) => v.version);
    expect(versions).toEqual(Array.from({ length: SCHEMA_VERSION }, (_, i) => i + 1));
    expect(upgraded.prepare("SELECT name FROM sqlite_master WHERE name = 'mandates'").get() !== undefined).toBe(true);
    expect(new AuditLog(upgraded).query({ agentId: AGENT }).some((e) => e.title === 'written by 0.13')).toBe(true);
    upgraded.close();
  });
});

describe('spend ledger', () => {
  it('enforces the rolling window atomically, idempotently, and across restarts', async () => {
    const path = freshFile();
    let db = openDatabase(path);
    let store = new SqliteSpendStore(db);
    const t0 = 1_000_000_000_000;
    expect(await store.reserve('a', { id: 'tx1', usd: 400n, at: t0 }, 1000n, DAY)).toEqual({ accepted: true, totalUsd: 400n });
    expect(await store.reserve('a', { id: 'tx1', usd: 400n, at: t0 + 1 }, 1000n, DAY)).toEqual({ accepted: true, totalUsd: 400n }); // retry: not double-counted
    expect(await store.reserve('a', { id: 'tx2', usd: 700n, at: t0 + 2 }, 1000n, DAY)).toEqual({ accepted: false, totalUsd: 400n });
    expect(await store.reserve('b', { id: 'tx2', usd: 700n, at: t0 + 2 }, 1000n, DAY)).toEqual({ accepted: true, totalUsd: 700n }); // per agent
    db.close();

    // A restart must not reset the daily limit.
    db = openDatabase(path);
    store = new SqliteSpendStore(db);
    expect(await store.getWindowTotal('a', t0 + HOUR, DAY)).toBe(400n);
    expect(await store.reserve('a', { id: 'tx3', usd: 700n, at: t0 + HOUR }, 1000n, DAY)).toMatchObject({ accepted: false });
    // ...but the window still rolls.
    expect(await store.reserve('a', { id: 'tx4', usd: 700n, at: t0 + DAY + 1 }, 1000n, DAY)).toEqual({ accepted: true, totalUsd: 700n });
    await store.record('a', { id: 'approved', usd: 5000n, at: t0 + DAY + 2 }); // human-approved: unconditional
    expect(await store.getWindowTotal('a', t0 + DAY + 3, DAY)).toBe(5700n);
    db.close();
  });

  it('parallel reservations can never exceed the limit', async () => {
    const store = new SqliteSpendStore(openDatabase(':memory:'));
    const results = await Promise.all(Array.from({ length: 20 }, (_, i) => store.reserve('a', { id: `t${i}`, usd: 100n, at: 1000 + i }, 500n, DAY)));
    expect(results.filter((r) => r.accepted)).toHaveLength(5);
  });

  it('keeps micro-dollar precision for large values', async () => {
    const store = new SqliteSpendStore(openDatabase(':memory:'));
    const big = 9_000_000_000_000_000n; // $9 billion in micro-USD
    await store.record('a', { id: 'x', usd: big, at: 10 });
    await store.record('a', { id: 'y', usd: 1n, at: 11 });
    expect(await store.getWindowTotal('a', 12, DAY)).toBe(big + 1n);
  });
});

describe('kill switch', () => {
  it('a frozen agent stays frozen after a restart, with the original reason', async () => {
    const path = freshFile();
    let db = openDatabase(path);
    let breaker = new SqliteCircuitBreaker(db, () => Date.parse('2026-12-05T10:00:00Z'));
    await breaker.freeze('a', 'telegram:1', 'owner rejected approval X');
    await breaker.freeze('a', 'dashboard:owner', 'second reason'); // first freeze wins
    db.close();

    db = openDatabase(path);
    breaker = new SqliteCircuitBreaker(db);
    expect(await breaker.isFrozen('a')).toEqual({ agentId: 'a', frozenAt: '2026-12-05T10:00:00.000Z', frozenBy: 'telegram:1', reason: 'owner rejected approval X' });
    expect(await breaker.list()).toHaveLength(1);
    expect(await breaker.unfreeze('a')).toBe(true);
    expect(await breaker.unfreeze('a')).toBe(false);
    expect(await breaker.isFrozen('a')).toBeNull();
    db.close();
  });
});

describe('audit log', () => {
  it('records, filters, pages and summarises events', () => {
    let t = 1_000;
    const log = new AuditLog(openDatabase(':memory:'), () => t++);
    log.record({ agentId: 'a', type: 'decision', verdict: 'ALLOW', title: 'erc20.transfer · $10.00', txUsd: 10 });
    log.record({ agentId: 'a', type: 'decision', verdict: 'REJECT', title: 'erc20.approve', reason: 'spender not whitelisted', txUsd: 250 });
    log.record({ agentId: 'b', type: 'decision', verdict: 'REQUIRE_HUMAN_APPROVAL', title: 'erc20.transfer · $1,000.00', txUsd: 1000 });
    log.record({ agentId: 'a', type: 'refused', verdict: 'REJECT', method: 'eth_sign', title: 'eth_sign refused' });
    log.record({ agentId: 'a', type: 'freeze', verdict: 'BLOCK_CRITICAL', title: 'Agent frozen' });

    const all = log.query();
    expect(all.map((e) => e.type)).toEqual(['freeze', 'refused', 'decision', 'decision', 'decision']); // newest first
    expect(log.query({ filter: 'blocked' }).map((e) => e.title)).toEqual(['Agent frozen', 'eth_sign refused', 'erc20.approve']);
    expect(log.query({ filter: 'held' })).toHaveLength(1);
    expect(log.query({ filter: 'allowed' })).toHaveLength(1);
    expect(log.query({ filter: 'owner' })).toHaveLength(1);
    expect(log.query({ agentId: 'b' })).toHaveLength(1);
    expect(log.query({ limit: 2 }).map((e) => e.id)).toEqual([5, 4]);
    expect(log.query({ beforeId: 4, limit: 2 }).map((e) => e.id)).toEqual([3, 2]);

    expect(log.stats(0)).toEqual({ allowed: 1, blocked: 1, held: 1, refused: 1, approved: 0, blockedUsd: 250, allowedUsd: 10 });
    log.record({ agentId: 'b', type: 'approval', verdict: 'ALLOW', title: 'Owner approved: transaction sent', txUsd: 1000 });
    expect(log.stats(0)).toMatchObject({ approved: 1, allowedUsd: 1010 }); // money the owner approved counts as moved
    expect(log.stats(0, 'b')).toMatchObject({ held: 1, allowed: 0 });
    expect(log.stats(1_003)).toMatchObject({ allowed: 0, blocked: 0, refused: 1 });
  });

  it('notifies live subscribers and stops after unsubscribe', () => {
    const log = new AuditLog(openDatabase(':memory:'));
    const seen: number[] = [];
    const off = log.subscribe((e) => seen.push(e.id));
    log.record({ agentId: 'a', type: 'decision', verdict: 'ALLOW', title: 'x' });
    off();
    log.record({ agentId: 'a', type: 'decision', verdict: 'ALLOW', title: 'y' });
    expect(seen).toEqual([1]);
    expect(log.subscriberCount).toBe(0);
  });

  it('bounds what an agent can write into the log', () => {
    const log = new AuditLog(openDatabase(':memory:'));
    log.record({ agentId: 'a', type: 'decision', verdict: 'REJECT', title: 'x'.repeat(10_000), detail: { blob: 'y'.repeat(100_000) } });
    const [e] = log.query();
    expect(e!.title.length).toBe(500);
    expect(e!.detail).toMatchObject({ truncated: true });
  });

  it('never throws into the request path, even if the database is gone', () => {
    const db = openDatabase(':memory:');
    const log = new AuditLog(db);
    db.close();
    expect(() => log.record({ agentId: 'a', type: 'decision', verdict: 'ALLOW', title: 'x' })).not.toThrow();
  });

  it('prunes events past the retention period', () => {
    let t = 0;
    const log = new AuditLog(openDatabase(':memory:'), () => t);
    log.record({ agentId: 'a', type: 'decision', verdict: 'ALLOW', title: 'old' });
    t = 100 * DAY;
    log.record({ agentId: 'a', type: 'decision', verdict: 'ALLOW', title: 'new' });
    expect(log.prune(90)).toBe(1);
    expect(log.query().map((e) => e.title)).toEqual(['new']);
  });
});

describe('approval history', () => {
  it('persists every state change, and closes approvals interrupted by a restart', () => {
    const path = freshFile();
    let db = openDatabase(path);
    const history = new ApprovalHistory(db);
    const queue = new ApprovalQueue();
    queues.push(queue);
    history.attach(queue);
    const base = {
      agentId: 'a',
      chainId: 1,
      ownerId: '1',
      kind: 'transaction' as const,
      request: { jsonrpc: '2.0' as const, id: 1, method: 'eth_sendTransaction', params: [] },
      txHash: null,
      from: AGENT,
      target: null,
      calls: ['erc20.transfer'],
      findings: [],
      reason: 'Soft limit exceeded',
      txUsd: 1000,
      simulationSummary: [],
      simulation: null,
    };
    const { approval: done } = queue.hold({ ...base, dedupeKey: 'one' });
    const { approval: open } = queue.hold({ ...base, dedupeKey: 'two' });
    const { approval: processing } = queue.hold({ ...base, dedupeKey: 'three' });
    queue.claim(processing.approvalId);
    queue.claim(done.approvalId);
    queue.resolve(done.approvalId, 'broadcast', { resolvedBy: 'dashboard:owner', result: '0xabc' });
    expect(history.recent().find((r) => r.approvalId === done.approvalId)).toMatchObject({ status: 'broadcast', resolvedBy: 'dashboard:owner', result: '0xabc' });
    expect(history.recent().find((r) => r.approvalId === open.approvalId)).toMatchObject({ status: 'pending' });
    db.close();

    // The process dies with `open` still pending: it must never come back as approvable.
    db = openDatabase(path);
    const after = new ApprovalHistory(db);
    expect(after.closeInterrupted()).toBe(2);
    expect(after.closeInterrupted()).toBe(0);
    expect(after.recent().find((r) => r.approvalId === processing.approvalId)).toMatchObject({
      status: 'expired', error: expect.stringContaining('outcome unknown'),
    });
    expect(after.recent().find((r) => r.approvalId === open.approvalId)).toMatchObject({ status: 'expired', resolvedBy: 'system' });
    expect(after.recent().find((r) => r.approvalId === done.approvalId)).toMatchObject({ status: 'broadcast' });
    db.close();
  });
});

describe('the pipeline writes an audit trail', () => {
  it('allowed, blocked, held, approved and refused requests are all recorded with their reasons', async () => {
    const s = buildStack();
    queues.push(s.queue);
    await s.send(SMALL);
    await s.send(DRAIN);
    const held = await s.send(BIG);
    await s.call('eth_sign', [AGENT, '0x00']);
    await s.call('eth_sendRawTransaction', ['0x02']);
    const approvalId = ('error' in held ? (held.error.data as { approvalId: string }) : { approvalId: '' }).approvalId;
    await s.approvals.approve(approvalId, { channel: 'dashboard', id: 'owner' });

    const events = s.audit.query({ limit: 20 }).reverse();
    expect(events.map((e) => [e.type, e.verdict])).toEqual([
      ['decision', 'ALLOW'],
      ['decision', 'REJECT'],
      ['decision', 'REQUIRE_HUMAN_APPROVAL'],
      ['refused', 'REJECT'],
      ['refused', 'REJECT'],
      ['approval', 'ALLOW'],
    ]);
    const [allowed, rejected, heldEvent, , rawRefused, approved] = events;
    expect(allowed!.txHash).toMatch(/^0x[0-9a-f]{64}$/);
    expect(allowed!.title).toMatch(/^erc20\.transfer · \$1\d\.\d\d$/); // value + worst-case gas
    expect(rejected!.reason).toMatch(/recipient/i);
    expect(heldEvent!.approvalId).toBe(approvalId);
    expect(rawRefused!.reason).toMatch(/possible bypass attempt/);
    expect(approved!.detail).toMatchObject({ outcome: 'broadcast', by: 'dashboard:owner', signing: 'firewall' });
    expect(approved!.txHash).toBe(keccak256(s.chain.sent[1]!));
  });

  it('owner rejection freezes the agent; later attempts are recorded as frozen', async () => {
    const s = buildStack();
    queues.push(s.queue);
    const held = await s.send(BIG);
    const { approvalId } = ('error' in held ? held.error.data : {}) as { approvalId: string };
    await s.approvals.reject(approvalId, '1001');
    await s.send(SMALL);
    const types = s.audit.query().map((e) => `${e.type}:${e.verdict}`);
    expect(types.slice(0, 3)).toEqual(['refused:BLOCK_CRITICAL', 'freeze:BLOCK_CRITICAL', 'approval:REJECT']);
    expect(await s.breaker.isFrozen('agent-a')).toMatchObject({ frozenBy: 'telegram:1001' });
  });
});
