import type { ApprovalQueue, PendingApproval } from '../engine/approvalQueue.js';
import type { CircuitBreaker, FreezeRecord } from '../engine/circuitBreaker.js';
import type { ReserveResult, SpendEntry, SpendStore } from '../engine/spendStore.js';
import { transaction, type Database } from './sqlite.js';

/** Rolling-window spend ledger. `reserve` is check-and-insert in one write transaction. */
export class SqliteSpendStore implements SpendStore {
  private readonly sumStmt;
  private readonly existsStmt;
  private readonly insertStmt;
  private readonly pruneStmt;
  private lastPrune = 0;

  constructor(private readonly db: Database) {
    this.sumStmt = db.prepare('SELECT COALESCE(SUM(usd_micro), 0) AS total FROM spend WHERE agent_id = ? AND at > ?');
    this.sumStmt.setReadBigInts(true);
    this.existsStmt = db.prepare('SELECT 1 AS hit FROM spend WHERE agent_id = ? AND id = ? AND at > ?');
    this.insertStmt = db.prepare('INSERT OR IGNORE INTO spend (agent_id, id, usd_micro, at) VALUES (?, ?, ?, ?)');
    this.pruneStmt = db.prepare('DELETE FROM spend WHERE at < ?');
  }

  private total(agentId: string, cutoff: number): bigint {
    return (this.sumStmt.get(agentId, cutoff) as { total: bigint }).total;
  }

  /** Entries older than a week are useless for any window we use; keep the table small. */
  private maybePrune(now: number): void {
    if (now - this.lastPrune < 60 * 60 * 1000) return;
    this.lastPrune = now;
    this.pruneStmt.run(now - 7 * 24 * 60 * 60 * 1000);
  }

  getWindowTotal(agentId: string, nowMs: number, windowMs: number): Promise<bigint> {
    return Promise.resolve(this.total(agentId, nowMs - windowMs));
  }

  reserve(agentId: string, entry: SpendEntry, limitUsd: bigint, windowMs: number): Promise<ReserveResult> {
    const cutoff = entry.at - windowMs;
    const result = transaction(this.db, (): ReserveResult => {
      const total = this.total(agentId, cutoff);
      if (this.existsStmt.get(agentId, entry.id, cutoff)) return { accepted: true, totalUsd: total };
      if (total + entry.usd > limitUsd) return { accepted: false, totalUsd: total };
      this.insertStmt.run(agentId, entry.id, entry.usd, entry.at);
      return { accepted: true, totalUsd: total + entry.usd };
    });
    this.maybePrune(entry.at);
    return Promise.resolve(result);
  }

  record(agentId: string, entry: SpendEntry): Promise<void> {
    this.insertStmt.run(agentId, entry.id, entry.usd, entry.at);
    return Promise.resolve();
  }
}

/** Kill switch that survives restarts: a frozen agent stays frozen until the owner unfreezes it. */
export class SqliteCircuitBreaker implements CircuitBreaker {
  constructor(
    private readonly db: Database,
    private readonly now: () => number = Date.now,
  ) {}

  isFrozen(agentId: string): Promise<FreezeRecord | null> {
    const row = this.db.prepare('SELECT agent_id, frozen_at, frozen_by, reason FROM freezes WHERE agent_id = ?').get(agentId) as
      | { agent_id: string; frozen_at: string; frozen_by: string; reason: string }
      | undefined;
    return Promise.resolve(row ? { agentId: row.agent_id, frozenAt: row.frozen_at, frozenBy: row.frozen_by, reason: row.reason } : null);
  }

  freeze(agentId: string, frozenBy: string, reason: string): Promise<FreezeRecord> {
    const record: FreezeRecord = { agentId, frozenAt: new Date(this.now()).toISOString(), frozenBy, reason };
    // Keep the first freeze: the original reason is the one the owner needs to see.
    this.db
      .prepare('INSERT OR IGNORE INTO freezes (agent_id, frozen_at, frozen_by, reason) VALUES (?, ?, ?, ?)')
      .run(agentId, record.frozenAt, frozenBy, reason);
    return this.isFrozen(agentId).then((r) => r ?? record);
  }

  unfreeze(agentId: string): Promise<boolean> {
    const res = this.db.prepare('DELETE FROM freezes WHERE agent_id = ?').run(agentId);
    return Promise.resolve(Number(res.changes) > 0);
  }

  list(): Promise<FreezeRecord[]> {
    const rows = this.db.prepare('SELECT agent_id, frozen_at, frozen_by, reason FROM freezes ORDER BY frozen_at').all() as {
      agent_id: string;
      frozen_at: string;
      frozen_by: string;
      reason: string;
    }[];
    return Promise.resolve(rows.map((r) => ({ agentId: r.agent_id, frozenAt: r.frozen_at, frozenBy: r.frozen_by, reason: r.reason })));
  }
}

/** A resolved or pending approval as kept in history (no request payloads, no closures). */
export interface ApprovalRecord {
  approvalId: string;
  agentId: string;
  kind: string;
  status: string;
  reason: string;
  txUsd: number | null;
  target: string | null;
  calls: string[];
  signing: string;
  createdAt: number;
  expiresAt: number;
  resolvedAt: number | null;
  resolvedBy: string | null;
  result: string | null;
  error: string | null;
  simulationSummary: unknown[];
}

const FINAL = new Set(['broadcast', 'failed', 'rejected', 'expired', 'cancelled']);

/**
 * Durable approval history. Held requests themselves stay in memory (their signing closures can't
 * be persisted); after a restart any that were still open are recorded as expired: fail closed,
 * nothing is ever broadcast from history.
 */
export class ApprovalHistory {
  constructor(private readonly db: Database) {}

  /** Marks approvals left open by a previous process. Returns how many. */
  closeInterrupted(now: number = Date.now()): number {
    const res = this.db
      .prepare(
        `UPDATE approvals SET status = 'expired', resolved_at = ?, resolved_by = 'system', error = 'firewall restarted before a decision; nothing was broadcast'
         WHERE status IN ('pending', 'processing')`,
      )
      .run(now);
    return Number(res.changes);
  }

  save(a: PendingApproval): void {
    this.db
      .prepare(
        `INSERT INTO approvals (approval_id, agent_id, kind, status, reason, tx_usd, target, calls, signing, created_at, expires_at,
                                resolved_at, resolved_by, result, error, simulation_summary)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (approval_id) DO UPDATE SET status = excluded.status, resolved_at = excluded.resolved_at,
           resolved_by = excluded.resolved_by, result = excluded.result, error = excluded.error`,
      )
      .run(
        a.approvalId,
        a.agentId,
        a.kind,
        a.status,
        a.reason,
        a.txUsd,
        a.target,
        JSON.stringify(a.calls),
        a.signing ?? 'agent',
        a.createdAt,
        a.expiresAt,
        a.resolvedAt,
        a.resolvedBy,
        a.result === null || a.result === undefined ? null : String(a.result),
        a.error,
        JSON.stringify(a.simulationSummary),
      );
  }

  /** Persists every state change of the in-memory queue. */
  attach(queue: ApprovalQueue): void {
    queue.onChange = (a) => this.save(a);
  }

  recent(limit = 50): ApprovalRecord[] {
    const rows = this.db.prepare('SELECT * FROM approvals ORDER BY created_at DESC LIMIT ?').all(Math.min(Math.max(limit, 1), 500)) as Record<
      string,
      unknown
    >[];
    return rows.map((r) => ({
      approvalId: String(r.approval_id),
      agentId: String(r.agent_id),
      kind: String(r.kind),
      status: String(r.status),
      reason: String(r.reason),
      txUsd: r.tx_usd === null ? null : Number(r.tx_usd),
      target: r.target === null ? null : String(r.target),
      calls: JSON.parse(String(r.calls)) as string[],
      signing: String(r.signing),
      createdAt: Number(r.created_at),
      expiresAt: Number(r.expires_at),
      resolvedAt: r.resolved_at === null ? null : Number(r.resolved_at),
      resolvedBy: r.resolved_by === null ? null : String(r.resolved_by),
      result: r.result === null ? null : String(r.result),
      error: r.error === null ? null : String(r.error),
      simulationSummary: JSON.parse(String(r.simulation_summary)) as unknown[],
    }));
  }

  isFinal(status: string): boolean {
    return FINAL.has(status);
  }
}
