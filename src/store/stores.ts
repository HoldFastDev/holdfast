import type { ApprovalQueue, PendingApproval } from '../engine/approvalQueue.js';
import type { CircuitBreaker, FreezeRecord } from '../engine/circuitBreaker.js';
import { randomUUID } from 'node:crypto';
import { SqliteMandateStore } from './mandateStore.js';
import { SPEND_WINDOW_MS, type ManagedReservation } from '../engine/spendStore.js';
import type { ReserveResult, SpendEntry, SpendStore } from '../engine/spendStore.js';
import { transaction, type Database } from './sqlite.js';

// A snapshot cannot revoke a live worker's permission to begin signing.
const signingEvidence = `CASE WHEN status!='authorized' THEN NULL
  WHEN signing_at=0 THEN 'pre_sign'
  WHEN typeof(signing_at)='integer' AND signing_at>0 THEN 'issuance_uncertain'
  ELSE 'unknown' END`;

// Legacy managed IDs have no execution row. Conservatively retain these too.
const outstanding = `(spend.id GLOB 'managed:*' AND NOT EXISTS (
  SELECT 1 FROM executions e WHERE e.agent_id=spend.agent_id AND e.reservation=spend.id
    AND e.status IN ('success','reverted','replaced')))`;

/** Rolling-window spend ledger. `reserve` is check-and-insert in one write transaction. */
export class SqliteSpendStore implements SpendStore {
  private readonly freezeStmt;
  private readonly signingStmt;
  private readonly priorStmt;
  private readonly nonceStmt;
  private readonly authorizeStmt;
  private readonly dispatchStmt;
  private readonly ackStmt;
  private readonly sumStmt;
  private readonly existsStmt;
  private readonly insertStmt;
  private readonly pruneStmt;
  private lastPrune = 0;
  private readonly tasks: SqliteMandateStore;

  constructor(private readonly db: Database, private readonly fileFreeze?: (agentId: string) => boolean) {
    this.signingStmt = db.prepare("UPDATE executions SET signing_at=? WHERE id=? AND agent_id=? AND reservation=? AND status='authorized' AND signing_at=0");
    this.tasks = new SqliteMandateStore(db);
    this.freezeStmt = db.prepare('SELECT 1 FROM freezes WHERE agent_id=?');
    this.priorStmt = db.prepare('SELECT 1 FROM spend WHERE agent_id=? AND id=?');
    this.nonceStmt = db.prepare("SELECT 1 FROM executions WHERE wallet=? AND chain_id=? AND nonce=? AND status!='cancelled'");
    this.authorizeStmt = db.prepare(`INSERT INTO executions
        (id,agent_id,reservation,wallet,chain_id,nonce,mandate_id,usd_micro,created_at,status,approval_id,approved_by,signing_at,instruction_key,instruction_digest,cancellation_enabled)
        VALUES (?,?,?,?,?,?,?,?,?,'authorized',?,?,0,?,?,1)`);
    this.dispatchStmt = db.prepare(`UPDATE executions SET expected_hash=?, status='submitting'
      WHERE id=? AND reservation=? AND status='authorized' AND typeof(signing_at)='integer' AND signing_at>0`);
    this.ackStmt = db.prepare("UPDATE executions SET status='submitted' WHERE id=? AND expected_hash=? AND status='submitting'");
    // Keep the hot rolling range indexable. Only older rows need an execution lookup.
    this.sumStmt = db.prepare(`SELECT COALESCE(SUM(usd_micro), 0) AS total FROM (
      SELECT usd_micro FROM spend WHERE agent_id = ? AND at > ?
      UNION ALL
      SELECT usd_micro FROM spend WHERE agent_id = ? AND at <= ? AND ${outstanding}
    )`);
    this.sumStmt.setReadBigInts(true);
    this.existsStmt = db.prepare(`SELECT 1 AS hit FROM spend WHERE agent_id = ? AND id = ? AND (at > ? OR ${outstanding})`);
    this.insertStmt = db.prepare(`
      INSERT INTO spend (agent_id, id, usd_micro, at) VALUES (?, ?, ?, ?)
      ON CONFLICT(agent_id, id) DO UPDATE SET usd_micro = excluded.usd_micro, at = excluded.at
      WHERE spend.at <= ?
    `);
    this.pruneStmt = db.prepare(`DELETE FROM spend WHERE at < ? AND NOT ${outstanding}`);
  }

  authorizeManaged(agentId: string, entry: SpendEntry, limit: bigint, op: ManagedReservation) {
    if (!entry.id.startsWith('managed:') || entry.usd < 0n) throw new Error('Expected a managed reservation');
    return transaction(this.db, () => {
      this.assertActive(agentId);
      const now = op.now();
      this.maybePrune(now);
      const totalUsd = this.total(agentId, now - SPEND_WINDOW_MS);
      this.assertNonceAvailable(op.wallet, op.chainId, op.nonce);
      if (this.priorStmt.get(agentId, entry.id)) {
        throw new Error('Existing managed commitment requires reconciliation');
      }
      if (op.approval && now >= op.approval.expiresAt) throw new Error('Owner decision expired');
      if (!op.approval?.dailyOverride && totalUsd + entry.usd > limit) return { totalUsd, executionId: null };
      // An override covers the spending the owner saw, not payments that settled into the window since.
      if (op.approval?.dailyOverride && (op.approval.heldTotal === undefined || totalUsd > op.approval.heldTotal)) {
        throw new Error('Spending increased since the owner reviewed this payment. Fresh approval required');
      }
      const task = op.match?.state.mandate.id ?? null;
      if (op.match && !this.tasks.consumeLocked(op.match.state.mandate.id, op.match.spent, op.match.usd, now, agentId)) {
        throw new Error('Task no longer available');
      }
      this.insertStmt.run(agentId, entry.id, entry.usd, now, null);
      const executionId = randomUUID();
      this.authorizeStmt
        .run(executionId, agentId, entry.id, op.wallet, op.chainId, op.nonce, task, entry.usd, now,
          op.approval?.id ?? null, op.approval?.by ?? null, op.instruction?.key ?? null, op.instruction?.digest ?? null);
      return { totalUsd: totalUsd + entry.usd, executionId };
    });
  }

  assertActive(agentId: string): void {
    if (this.freezeStmt.get(agentId) || this.fileFreeze?.(agentId)) throw new Error('Agent frozen');
  }

  beforeSign(agentId: string, id: string, reservation: string): void {
    transaction(this.db, () => {
      this.assertActive(agentId);
      const now = Date.now();
      if (!Number.isSafeInteger(now) || now <= 0) throw new Error('Invalid signing time');
      if (this.signingStmt.run(now, id, agentId, reservation).changes !== 1) throw new Error('Stale signing permission');
    });
  }

  /** Owner only, on the authoritative live database. Mandates count authorizations. */
  cancelBeforeSign(id: string): boolean {
    return transaction(this.db, () => {
      const row = this.db.prepare('SELECT status FROM executions WHERE id=?').get(id);
      if (row?.status === 'cancelled') return true;
      const changed = this.db.prepare(`UPDATE executions SET status='cancelled',cancelled_at=?
        WHERE id=? AND status='authorized' AND signing_at=0 AND cancellation_enabled=1
          AND expected_hash IS NULL AND block_hash IS NULL AND reservation GLOB 'managed:*'`).run(Date.now(), id);
      if (changed.changes !== 1) return false;
      // A retry must never delete the spend of a newly authorized replacement.
      const released = this.db.prepare(`DELETE FROM spend WHERE (agent_id,id,usd_micro,at) =
        (SELECT agent_id,reservation,usd_micro,created_at FROM executions WHERE id=?)`).run(id);
      if (released.changes !== 1) throw new Error('Execution reservation mismatch');
      return true;
    });
  }

  instruction(agent: string, wallet: string, chain: number, key: string) {
    return this.db.prepare(`SELECT id,status,instruction_digest FROM executions
      WHERE agent_id=? AND wallet=? AND chain_id=? AND instruction_key=?`).get(agent, wallet, chain, key);
  }

  private assertNonceAvailable(wallet: string, chainId: number, nonce: number): void {
    if (this.nonceStmt.get(wallet.toLowerCase(), chainId, nonce)) {
      throw new Error('Existing managed commitment requires reconciliation');
    }
  }

  beforeSubmit(id: string, reservation: string, hash: string): void {
    transaction(this.db, () => {
      if (this.dispatchStmt.run(hash, id, reservation).changes !== 1) throw new Error('Missing or stale authorization');
    });
  }

  submitted(id: string, hash: string): void {
    const update = this.ackStmt;
    if (update.run(id, hash).changes !== 1) throw new Error('Submission state changed');
  }

  /** Internal only. Caller must independently verify canonical finality and fees. Never accept RPC receipts directly. */
  recordFinalized(id: string, evidence: {
    chainId: number; hash: string; blockHash: string; outcome: 'success' | 'reverted'; feeWei: bigint;
    anchor?: string; height?: string; finalized?: string; includedAt?: number;
  }): boolean {
    if (!/^0x[0-9a-f]{64}$/.test(evidence.blockHash) || evidence.feeWei < 0n ||
        !['success', 'reverted'].includes(evidence.outcome) ||
        (evidence.includedAt !== undefined && (!Number.isSafeInteger(evidence.includedAt) || evidence.includedAt < 0))) {
      throw new Error('Invalid settlement evidence');
    }
    return transaction(this.db, () => {
      const row = this.db.prepare('SELECT status,block_hash,fee_wei FROM executions WHERE id=? AND chain_id=? AND expected_hash=?')
        .get(id, evidence.chainId, evidence.hash);
      if (!row) throw new Error('Settlement identity mismatch');
      const fee = evidence.feeWei.toString();
      if (row.status === evidence.outcome && row.block_hash === evidence.blockHash && row.fee_wei === fee) return false;
      if (row.status !== 'submitting' && row.status !== 'submitted') throw new Error('Conflicting settlement evidence');
      this.db.prepare(`UPDATE executions SET status=?, block_hash=?, fee_wei=?, inclusion_height=?,
        finalized_height=?, finalized_hash=?, observed_at=? WHERE id=?`)
        .run(evidence.outcome, evidence.blockHash, fee, evidence.height ?? null, evidence.finalized ?? null,
          evidence.anchor ?? null, Date.now(), id);
      // A late inclusion keeps its charge in the rolling window for a full day after it executed.
      if (evidence.includedAt !== undefined) {
        this.db.prepare(`UPDATE spend SET at=? WHERE at<? AND (agent_id,id)=(SELECT agent_id,reservation FROM executions WHERE id=?)`)
          .run(evidence.includedAt, evidence.includedAt, id);
      }
      return true;
    });
  }

  /**
   * Another finalized transaction consumed the operation's nonce, so it can never execute. Releases its reservation.
   * Called only by the reconciler after it verified that transaction on chain. Task use stays consumed.
   */
  recordReplaced(id: string, evidence: {
    chainId: number; hash: string; blockHash: string; feeWei: bigint; anchor: string; height: string; finalized: string;
  }): boolean {
    if (!/^0x[0-9a-f]{64}$/.test(evidence.blockHash) || !/^0x[0-9a-f]{64}$/.test(evidence.hash) || evidence.feeWei < 0n) {
      throw new Error('Invalid replacement evidence');
    }
    return transaction(this.db, () => {
      const row = this.db.prepare(`SELECT e.status,e.replaced_by,e.expected_hash,e.signing_at FROM executions e
        JOIN nonce_evidence n ON n.execution_id=e.id AND n.hash=? WHERE e.id=? AND e.chain_id=?`).get(evidence.hash, id, evidence.chainId);
      if (!row) throw new Error('Replacement identity mismatch');
      if (row.status === 'replaced' && row.replaced_by === evidence.hash) return false;
      const signed = row.status === 'submitting' || row.status === 'submitted' ||
        (row.status === 'authorized' && typeof row.signing_at === 'number' && row.signing_at > 0);
      if (!signed || row.expected_hash === evidence.hash) throw new Error('Conflicting settlement evidence');
      this.db.prepare(`UPDATE executions SET status='replaced', replaced_by=?, block_hash=?, fee_wei=?, inclusion_height=?,
        finalized_height=?, finalized_hash=?, observed_at=? WHERE id=?`)
        .run(evidence.hash, evidence.blockHash, evidence.feeWei.toString(), evidence.height, evidence.finalized,
          evidence.anchor, Date.now(), id);
      const released = this.db.prepare(`DELETE FROM spend WHERE (agent_id,id,usd_micro) =
        (SELECT agent_id,reservation,usd_micro FROM executions WHERE id=?)`).run(id);
      if (released.changes !== 1) throw new Error('Execution reservation mismatch');
      return true;
    });
  }

  /** The signed operation an owner may unblock: its nonce is the wallet's next on chain. */
  replaceable(id: string) {
    return this.db.prepare(`SELECT id,agent_id,wallet,chain_id,nonce,expected_hash FROM executions
      WHERE id=? AND (status IN ('submitting','submitted') OR (status='authorized' AND signing_at>0))`).get(id);
  }

  /** A hash that may hold the operation's nonce. The reconciler verifies it on chain before releasing anything. */
  addNonceEvidence(id: string, hash: string, source: string): void {
    if (!/^0x[0-9a-f]{64}$/.test(hash)) throw new Error('Invalid transaction hash');
    this.db.prepare('INSERT OR IGNORE INTO nonce_evidence (execution_id,hash,source,created_at) VALUES (?,?,?,?)')
      .run(id, hash, source, Date.now());
  }

  backlog(settlementEnabled: boolean) {
    return this.db.prepare(`SELECT chain_id,status,${signingEvidence} AS signing_evidence,COUNT(*) AS count,MIN(created_at) AS oldest_at,
      CASE WHEN status='authorized' THEN 'no_hash' WHEN ?=0 THEN 'disabled' ELSE 'finalized_rpc' END AS mode
      FROM executions WHERE status IN ('authorized','submitting','submitted') GROUP BY chain_id,status,signing_evidence`)
      .all(Number(settlementEnabled));
  }

  executionHistory(before: number) {
    return this.db.prepare(`SELECT rowid AS cursor,id,agent_id,wallet,chain_id,nonce,mandate_id,approval_id,
      approved_by,created_at,status,cancelled_at,cancellation_enabled,signing_at,${signingEvidence} AS signing_evidence,CAST(usd_micro AS TEXT) AS reserved_micro_usd,expected_hash,
      block_hash,fee_wei,inclusion_height,finalized_height,finalized_hash,observed_at,replaced_by
      FROM executions WHERE rowid < ? ORDER BY rowid DESC LIMIT 50`).all(before);
  }

  private total(agentId: string, cutoff: number): bigint {
    return (this.sumStmt.get(agentId, cutoff, agentId, cutoff) as { total: bigint }).total;
  }

  /** Prune old spend only when it is no longer outstanding. */
  private maybePrune(now: number): void {
    if (now - this.lastPrune < 60 * 60 * 1000) return;
    this.pruneStmt.run(now - 7 * SPEND_WINDOW_MS);
    this.lastPrune = now;
  }

  getWindowTotal(agentId: string, nowMs: number, windowMs: number): Promise<bigint> {
    return Promise.resolve(this.total(agentId, nowMs - windowMs));
  }

  reserve(agentId: string, entry: SpendEntry, limitUsd: bigint, windowMs: number): Promise<ReserveResult> {
    const cutoff = entry.at - windowMs;
    return Promise.resolve(transaction(this.db, (): ReserveResult => {
      const total = this.total(agentId, cutoff);
      const duplicate = this.existsStmt.get(agentId, entry.id, cutoff);
      this.maybePrune(entry.at);
      if (duplicate) return { accepted: true, totalUsd: total };
      if (total + entry.usd > limitUsd) return { accepted: false, totalUsd: total };
      this.insertStmt.run(agentId, entry.id, entry.usd, entry.at, cutoff);
      return { accepted: true, totalUsd: total + entry.usd };
    }));
  }

  record(agentId: string, entry: SpendEntry): Promise<void> {
    // No rolling cutoff for unconditional records. A null cutoff preserves the original on conflict.
    transaction(this.db, () => this.insertStmt.run(agentId, entry.id, entry.usd, entry.at, null));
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
    transaction(this.db, () => this.db
      .prepare('INSERT OR IGNORE INTO freezes (agent_id, frozen_at, frozen_by, reason) VALUES (?, ?, ?, ?)')
      .run(agentId, record.frozenAt, frozenBy, reason));
    return this.isFrozen(agentId).then((r) => r ?? record);
  }

  unfreeze(agentId: string): Promise<boolean> {
    const res = transaction(this.db, () => this.db.prepare('DELETE FROM freezes WHERE agent_id = ?').run(agentId));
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
        `UPDATE approvals SET status = 'expired', resolved_at = ?, resolved_by = 'system', error = 'firewall restarted with approval open. Execution outcome unknown. Verify before retrying.'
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
