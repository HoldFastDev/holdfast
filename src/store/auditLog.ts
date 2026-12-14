import type { Database } from './sqlite.js';

export type AuditVerdict = 'ALLOW' | 'REJECT' | 'BLOCK_CRITICAL' | 'REQUIRE_HUMAN_APPROVAL';
export type AuditType =
  /** The policy engine's verdict on a signing / broadcast request. */
  | 'decision'
  /** Refused before policy: disabled method, frozen agent, rate limit, malformed request. */
  | 'refused'
  /** Owner (or expiry) resolved a held request. */
  | 'approval'
  | 'freeze'
  | 'unfreeze'
  /** The owner changed an agent's rules from the dashboard. */
  | 'policy';

export interface AuditEventInput {
  agentId: string;
  type: AuditType;
  verdict?: AuditVerdict | null;
  method?: string | null;
  /** One line for humans, e.g. "erc20.transfer · $1,000.82". May contain agent-controlled text. */
  title: string;
  reason?: string | null;
  txUsd?: number | null;
  txHash?: string | null;
  approvalId?: string | null;
  target?: string | null;
  /** Findings, calls, simulated changes, outcome. JSON-serialisable. */
  detail?: unknown;
}

export interface AuditEvent extends Required<Omit<AuditEventInput, 'detail'>> {
  id: number;
  /** Epoch ms. */
  at: number;
  detail: unknown;
}

/** Where the pipeline reports what it did. Never throws: auditing must not change a decision. */
export interface AuditSink {
  record(event: AuditEventInput): void;
}

export type AuditFilter = 'all' | 'allowed' | 'blocked' | 'held' | 'owner';

const FILTERS: Record<AuditFilter, string> = {
  all: '1 = 1',
  allowed: "verdict = 'ALLOW'",
  blocked: "verdict IN ('REJECT', 'BLOCK_CRITICAL')",
  held: "verdict = 'REQUIRE_HUMAN_APPROVAL'",
  owner: "type IN ('approval', 'freeze', 'unfreeze', 'policy')",
};

const MAX_TEXT = 500;
const MAX_DETAIL_BYTES = 16_384;
const clip = (s: string | null | undefined, max = MAX_TEXT): string | null => (s === null || s === undefined ? null : s.length > max ? `${s.slice(0, max - 1)}…` : s);

export interface AuditStats {
  allowed: number;
  blocked: number;
  held: number;
  refused: number;
  /** Held requests the owner approved and that were sent. */
  approved: number;
  /** Dollar value of priced requests that were rejected or blocked. */
  blockedUsd: number;
  /** Dollar value sent: allowed automatically plus approved by the owner. */
  allowedUsd: number;
}

/** Append-only, queryable audit trail with live subscribers (the dashboard's activity feed). */
export class AuditLog implements AuditSink {
  private readonly listeners = new Set<(e: AuditEvent) => void>();
  private readonly insert;

  constructor(
    private readonly db: Database,
    private readonly now: () => number = Date.now,
  ) {
    this.insert = db.prepare(
      `INSERT INTO events (at, agent_id, type, verdict, method, title, reason, tx_usd, tx_hash, approval_id, target, detail)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
  }

  record(input: AuditEventInput): void {
    try {
      let detail = input.detail === undefined ? null : JSON.stringify(input.detail, (_k, v: unknown) => (typeof v === 'bigint' ? v.toString() : v));
      if (detail !== null && detail.length > MAX_DETAIL_BYTES) detail = JSON.stringify({ truncated: true, preview: detail.slice(0, 2_000) });
      const event: AuditEvent = {
        id: 0,
        at: this.now(),
        agentId: input.agentId,
        type: input.type,
        verdict: input.verdict ?? null,
        method: clip(input.method, 64),
        title: clip(input.title) ?? '',
        reason: clip(input.reason, 2_000),
        txUsd: typeof input.txUsd === 'number' && Number.isFinite(input.txUsd) ? input.txUsd : null,
        txHash: clip(input.txHash, 132),
        approvalId: clip(input.approvalId, 64),
        target: clip(input.target, 64),
        detail: detail === null ? null : (JSON.parse(detail) as unknown),
      };
      const res = this.insert.run(
        event.at,
        event.agentId,
        event.type,
        event.verdict,
        event.method,
        event.title,
        event.reason,
        event.txUsd,
        event.txHash,
        event.approvalId,
        event.target,
        detail,
      );
      event.id = Number(res.lastInsertRowid);
      for (const fn of this.listeners) {
        try {
          fn(event);
        } catch {
          // a broken listener must not affect others
        }
      }
    } catch {
      // Never let auditing break the request path. (Disk full etc. shows up in readiness checks.)
    }
  }

  /** Newest first. `beforeId` pages backwards. */
  query(options: { beforeId?: number; agentId?: string; filter?: AuditFilter; limit?: number } = {}): AuditEvent[] {
    const where = [FILTERS[options.filter ?? 'all']];
    const args: (string | number)[] = [];
    if (options.beforeId !== undefined) {
      where.push('id < ?');
      args.push(options.beforeId);
    }
    if (options.agentId !== undefined) {
      where.push('agent_id = ?');
      args.push(options.agentId);
    }
    const limit = Math.min(Math.max(options.limit ?? 50, 1), 200);
    const rows = this.db.prepare(`SELECT * FROM events WHERE ${where.join(' AND ')} ORDER BY id DESC LIMIT ${limit}`).all(...args) as Record<
      string,
      unknown
    >[];
    return rows.map(toEvent);
  }

  /** Events since `sinceMs`, oldest first; past `max`, the most recent `max` (for exports). */
  since(sinceMs: number, options: { agentId?: string; max?: number } = {}): AuditEvent[] {
    const args: (string | number)[] = [sinceMs];
    const agentClause = options.agentId === undefined ? '' : 'AND agent_id = ?';
    if (options.agentId !== undefined) args.push(options.agentId);
    args.push(options.max ?? 100_000);
    const rows = this.db.prepare(`SELECT * FROM events WHERE at >= ? ${agentClause} ORDER BY id DESC LIMIT ?`).all(...args) as Record<string, unknown>[];
    return rows.reverse().map(toEvent);
  }

  stats(sinceMs: number, agentId?: string): AuditStats {
    const args: (string | number)[] = [sinceMs];
    const agentClause = agentId === undefined ? '' : 'AND agent_id = ?';
    if (agentId !== undefined) args.push(agentId);
    const row = this.db
      .prepare(
        `SELECT
           SUM(CASE WHEN type = 'decision' AND verdict = 'ALLOW' THEN 1 ELSE 0 END) AS allowed,
           SUM(CASE WHEN type = 'decision' AND verdict IN ('REJECT', 'BLOCK_CRITICAL') THEN 1 ELSE 0 END) AS blocked,
           SUM(CASE WHEN type = 'decision' AND verdict = 'REQUIRE_HUMAN_APPROVAL' THEN 1 ELSE 0 END) AS held,
           SUM(CASE WHEN type = 'refused' THEN 1 ELSE 0 END) AS refused,
           SUM(CASE WHEN type = 'approval' AND verdict = 'ALLOW' THEN 1 ELSE 0 END) AS approved,
           SUM(CASE WHEN type = 'decision' AND verdict IN ('REJECT', 'BLOCK_CRITICAL') THEN COALESCE(tx_usd, 0) ELSE 0 END) AS blocked_usd,
           SUM(CASE WHEN verdict = 'ALLOW' AND type IN ('decision', 'approval') THEN COALESCE(tx_usd, 0) ELSE 0 END) AS allowed_usd
         FROM events WHERE at >= ? ${agentClause}`,
      )
      .get(...args) as Record<string, number | null>;
    return {
      allowed: row.allowed ?? 0,
      blocked: row.blocked ?? 0,
      held: row.held ?? 0,
      refused: row.refused ?? 0,
      approved: row.approved ?? 0,
      blockedUsd: row.blocked_usd ?? 0,
      allowedUsd: row.allowed_usd ?? 0,
    };
  }

  subscribe(fn: (e: AuditEvent) => void): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  get subscriberCount(): number {
    return this.listeners.size;
  }

  /** Deletes events older than `retentionDays`. Returns how many. */
  prune(retentionDays: number): number {
    const res = this.db.prepare('DELETE FROM events WHERE at < ?').run(this.now() - retentionDays * 24 * 60 * 60 * 1000);
    return Number(res.changes);
  }
}

function toEvent(r: Record<string, unknown>): AuditEvent {
  const str = (v: unknown): string | null => (v === null || v === undefined ? null : String(v));
  return {
    id: Number(r.id),
    at: Number(r.at),
    agentId: String(r.agent_id),
    type: String(r.type) as AuditType,
    verdict: str(r.verdict) as AuditVerdict | null,
    method: str(r.method),
    title: String(r.title),
    reason: str(r.reason),
    txUsd: r.tx_usd === null ? null : Number(r.tx_usd),
    txHash: str(r.tx_hash),
    approvalId: str(r.approval_id),
    target: str(r.target),
    detail: r.detail === null ? null : (JSON.parse(String(r.detail)) as unknown),
  };
}
