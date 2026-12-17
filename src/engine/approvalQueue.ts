import { randomUUID } from 'node:crypto';
import type { Address, Hex } from 'viem';
import type { JsonRpcRequest, JsonRpcResponse } from '../jsonrpc.js';
import type { Finding, SimulationReport, SimulationSummaryEntry } from './types.js';

/** Strict: a held request can be approved for exactly this long. */
export const APPROVAL_TTL_MS = 5 * 60 * 1000;
/** Resolved approvals stay readable (for agent status polling) this long. */
export const RESOLVED_RETENTION_MS = 60 * 60 * 1000;
/** Flood control: a prompt-injected agent can't bury the owner in approval cards. */
export const DEFAULT_MAX_PENDING_PER_AGENT = 5;
export const DEFAULT_MAX_PENDING_TOTAL = 500;

export class ApprovalQueueFullError extends Error {
  override name = 'ApprovalQueueFullError';
}

export type ApprovalStatus =
  | 'pending'
  | 'processing' // an owner click is being executed (idempotency lock)
  | 'broadcast' // approved and accepted by the upstream node
  | 'failed' // approved but the upstream refused it
  | 'rejected'
  | 'expired'
  | 'cancelled'; // e.g. the agent was frozen while this was pending

export interface HoldInput {
  agentId: string;
  chainId: number | null;
  /** Telegram user id allowed to resolve this approval; null = nobody can (headless). */
  ownerId: string | null;
  kind: 'transaction' | 'typedData';
  /** The agent's original JSON-RPC call (signed raw tx or typed-data payload), replayed verbatim on approval. */
  request: JsonRpcRequest;
  txHash: Hex | null;
  /** Same agent + same key while pending → same approval (agent retries don't spam the owner). */
  dedupeKey: string;
  from: Address;
  target: Address | null;
  calls: string[];
  findings: Finding[];
  reason: string;
  txUsd: number | null;
  simulationSummary: SimulationSummaryEntry[];
  simulation: SimulationReport | null;
  /** What the request does, in plain sentences, from the decoded calls. */
  summary?: string[];
  /** How it relates to the owner's tasks, when tasks are on ("Part of the task ..."), else null. */
  taskNote?: string | null;
  /**
   * Re-checks the request right before broadcast (chain state may have changed while it was held).
   * Returns a blocking reason, or null if it is still safe.
   */
  revalidate?: () => Promise<string | null>;
  /**
   * Firewall-held key: signs and broadcasts on approval (nonce assigned then). When absent,
   * `request` (the agent's own signed call) is forwarded verbatim.
   */
  execute?: (decision: import('./spendStore.js').OwnerDecision) => Promise<JsonRpcResponse>;
  journaled?: boolean;
  /** Who signs: the agent's own key ('agent', default) or the firewall-held key ('firewall'). */
  signing?: 'agent' | 'firewall';
}

export interface PendingApproval extends HoldInput {
  approvalId: string;
  createdAt: number;
  expiresAt: number;
  status: ApprovalStatus;
  notified: boolean;
  resolvedAt: number | null;
  resolvedBy: string | null;
  /** Upstream result on approval (tx hash or signature). */
  result: unknown;
  error: string | null;
}

export type ClaimResult =
  | { ok: true; approval: PendingApproval }
  | { ok: false; reason: 'not_found' | 'expired' | 'already_resolved'; approval?: PendingApproval };

export interface ApprovalQueueOptions {
  ttlMs?: number;
  now?: () => number;
  maxPendingPerAgent?: number;
  maxPendingTotal?: number;
}

/**
 * In-memory store of held requests. Single-process: `claim` is synchronous, so two concurrent
 * owner clicks can never both execute the same approval.
 */
export class ApprovalQueue {
  private readonly items = new Map<string, PendingApproval>();
  private readonly timers = new Map<string, NodeJS.Timeout>();
  private readonly ttlMs: number;
  private readonly now: () => number;
  private readonly maxPendingPerAgent: number;
  private readonly maxPendingTotal: number;

  /** Called once when a pending approval times out (set by ApprovalService to update the card). */
  onExpire: ((approval: PendingApproval) => void) | null = null;
  /** Called on every state change (created, processing, resolved): approval history persistence. */
  onChange: ((approval: PendingApproval) => void) | null = null;

  private changed(approval: PendingApproval): void {
    try {
      this.onChange?.(approval);
    } catch {
      // History is best-effort: a disk problem must never block a decision.
    }
  }

  constructor(options: ApprovalQueueOptions = {}) {
    this.ttlMs = options.ttlMs ?? APPROVAL_TTL_MS;
    this.now = options.now ?? Date.now;
    this.maxPendingPerAgent = options.maxPendingPerAgent ?? DEFAULT_MAX_PENDING_PER_AGENT;
    this.maxPendingTotal = options.maxPendingTotal ?? DEFAULT_MAX_PENDING_TOTAL;
  }

  hold(input: HoldInput): { approval: PendingApproval; created: boolean } {
    for (const existing of this.items.values()) {
      if (
        existing.agentId === input.agentId &&
        existing.dedupeKey === input.dedupeKey &&
        existing.status === 'pending' &&
        this.now() < existing.expiresAt
      ) {
        return { approval: existing, created: false };
      }
    }

    const live = [...this.items.values()].filter((a) => a.status === 'pending' && this.now() < a.expiresAt);
    if (live.filter((a) => a.agentId === input.agentId).length >= this.maxPendingPerAgent) {
      throw new ApprovalQueueFullError(`agent ${input.agentId} already has ${this.maxPendingPerAgent} requests awaiting approval`);
    }
    if (live.length >= this.maxPendingTotal) {
      throw new ApprovalQueueFullError('the approval queue is full');
    }

    const createdAt = this.now();
    const approval: PendingApproval = {
      ...input,
      approvalId: randomUUID(),
      createdAt,
      expiresAt: createdAt + this.ttlMs,
      status: 'pending',
      notified: false,
      resolvedAt: null,
      resolvedBy: null,
      result: null,
      error: null,
    };
    this.items.set(approval.approvalId, approval);
    this.schedule(approval.approvalId, this.ttlMs, () => this.expire(approval.approvalId));
    this.changed(approval);
    return { approval, created: true };
  }

  get(approvalId: string): PendingApproval | undefined {
    return this.items.get(approvalId);
  }

  pendingFor(agentId: string): PendingApproval[] {
    return [...this.items.values()].filter((a) => a.agentId === agentId && a.status === 'pending');
  }

  /** Every pending, unexpired approval, oldest first. */
  pending(): PendingApproval[] {
    return [...this.items.values()].filter((a) => a.status === 'pending' && this.now() < a.expiresAt).sort((a, b) => a.createdAt - b.createdAt);
  }

  /** Atomically moves a pending, unexpired approval to `processing`. */
  claim(approvalId: string): ClaimResult {
    const approval = this.items.get(approvalId);
    if (!approval) return { ok: false, reason: 'not_found' };
    if (approval.status === 'pending' && this.now() >= approval.expiresAt) this.expire(approvalId);
    if (approval.status === 'expired') return { ok: false, reason: 'expired', approval };
    if (approval.status !== 'pending') return { ok: false, reason: 'already_resolved', approval };
    approval.status = 'processing';
    this.changed(approval);
    return { ok: true, approval };
  }

  resolve(
    approvalId: string,
    status: Exclude<ApprovalStatus, 'pending' | 'processing'>,
    fields: { resolvedBy?: string | null; result?: unknown; error?: string | null } = {},
  ): PendingApproval | undefined {
    const approval = this.items.get(approvalId);
    if (!approval) return undefined;
    approval.status = status;
    approval.resolvedAt = this.now();
    approval.resolvedBy = fields.resolvedBy ?? null;
    approval.result = fields.result ?? null;
    approval.error = fields.error ?? null;
    this.schedule(approvalId, RESOLVED_RETENTION_MS, () => this.items.delete(approvalId));
    this.changed(approval);
    return approval;
  }

  dispose(): void {
    for (const t of this.timers.values()) clearTimeout(t);
    this.timers.clear();
  }

  private expire(approvalId: string): void {
    const approval = this.items.get(approvalId);
    if (!approval || approval.status !== 'pending') return;
    this.resolve(approvalId, 'expired', { error: 'approval window elapsed' });
    this.onExpire?.(approval);
  }

  private schedule(approvalId: string, ms: number, fn: () => void): void {
    const previous = this.timers.get(approvalId);
    if (previous) clearTimeout(previous);
    const timer = setTimeout(() => {
      this.timers.delete(approvalId);
      fn();
    }, ms);
    timer.unref();
    this.timers.set(approvalId, timer);
  }
}
