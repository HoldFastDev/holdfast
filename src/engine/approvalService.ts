import type { JsonRpcRequest, JsonRpcResponse } from '../jsonrpc.js';
import type { AuditSink } from '../store/auditLog.js';
import { errorMessage, log } from '../logger.js';
import type { ApprovalQueue, HoldInput, PendingApproval } from './approvalQueue.js';
import type { CircuitBreaker } from './circuitBreaker.js';
import type { Finding, RuleId } from './types.js';

/** Delivers approval cards to the owner and updates them when resolved (Telegram in production). */
export interface ApprovalNotifier {
  /** Returns true if the owner was notified. */
  notifyPending(approval: PendingApproval): Promise<boolean>;
  notifyResolved(approval: PendingApproval): Promise<void>;
}

export interface SpendRecorder {
  recordApprovedSpend(agentId: string, usd: number, id?: string): Promise<void>;
}

export interface ApprovalServiceDeps {
  queue: ApprovalQueue;
  breaker: CircuitBreaker;
  spend: SpendRecorder;
  /** Sends the stored JSON-RPC call to the upstream node. */
  forward: (request: JsonRpcRequest) => Promise<JsonRpcResponse>;
  notifier?: ApprovalNotifier | null;
  /** Telegram user id allowed to act for an agent (per-agent override, else OWNER_TELEGRAM_ID). */
  ownerIdFor: (agentId: string) => string | null;
  /** Audit trail for owner decisions, expiries and freezes. */
  audit?: AuditSink | null;
}

/**
 * Who is deciding. Telegram users are checked against the agent's owner here; dashboard actors
 * were already authenticated with the admin token by the admin API.
 */
export type ApprovalActor = { channel: 'telegram'; id: string | undefined } | { channel: 'dashboard'; id: string };

const asActor = (a: string | undefined | ApprovalActor): ApprovalActor =>
  typeof a === 'object' && a !== null ? a : { channel: 'telegram', id: a };
const actorLabel = (a: ApprovalActor): string => `${a.channel}:${a.id ?? 'unknown'}`;

export type ApprovalFailure =
  | 'unauthorized'
  | 'not_found'
  | 'expired'
  | 'already_resolved'
  | 'agent_frozen'
  | 'broadcast_failed'
  | 'revalidation_failed'
  | 'unknown_agent';

export type ApprovalOutcome =
  | { ok: true; action: 'approved'; approval: PendingApproval; result: unknown }
  | { ok: true; action: 'rejected'; approval: PendingApproval }
  | { ok: true; action: 'unfrozen'; agentId: string; wasFrozen: boolean }
  | { ok: true; action: 'frozen'; agentId: string }
  | { ok: false; code: ApprovalFailure; message: string; approval?: PendingApproval };

const REASON_TITLES: Partial<Record<RuleId, string>> = {
  softLimit: 'Soft limit exceeded',
  dailyLimit: 'Daily spend limit reached',
  calldata: 'Call not fully decoded',
  valuation: 'Unpriced asset',
  typedData: 'Unrecognised signature request',
  simulation: 'Simulation unavailable',
  slippage: 'Slippage could not be verified',
};

/** "Soft limit exceeded: transaction value $600 exceeds soft limit $500; …" */
export function summarizeReason(findings: readonly Finding[]): string {
  const relevant = findings.filter((f) => f.verdict === 'REQUIRE_HUMAN_APPROVAL');
  if (relevant.length === 0) return 'Requires human approval';
  return relevant.map((f) => `${REASON_TITLES[f.rule] ?? f.rule}: ${f.message}`).join('; ');
}

/** What an agent may see about its own held request. */
export interface ApprovalStatusView {
  approvalId: string;
  agentId: string;
  status: PendingApproval['status'];
  expiresAt: string;
  txHash: string | null;
  result: unknown;
  error: string | null;
}

export class ApprovalService {
  constructor(private readonly deps: ApprovalServiceDeps) {
    deps.queue.onExpire = (approval) => {
      this.audit(approval, 'expired', 'Approval expired: nothing was sent', 'REJECT');
      void this.updateCard(approval);
    };
  }

  /** Every request currently waiting for the owner, oldest first. */
  listPending(): PendingApproval[] {
    return this.deps.queue.pending();
  }

  private audit(
    approval: PendingApproval,
    outcome: string,
    title: string,
    verdict: 'ALLOW' | 'REJECT' | 'BLOCK_CRITICAL' | null = null,
  ): void {
    this.deps.audit?.record({
      agentId: approval.agentId,
      type: 'approval',
      verdict,
      method: approval.request.method,
      title,
      reason: approval.error ?? approval.reason,
      txUsd: approval.txUsd,
      txHash: typeof approval.result === 'string' && approval.kind === 'transaction' ? approval.result : approval.txHash,
      approvalId: approval.approvalId,
      target: approval.target,
      detail: { outcome, by: approval.resolvedBy, calls: approval.calls, signing: approval.signing ?? 'agent' },
    });
  }

  /** Stores a REQUIRE_HUMAN_APPROVAL request and notifies the owner. Never call for REJECT / BLOCK_CRITICAL. */
  async hold(input: Omit<HoldInput, 'ownerId' | 'reason'>): Promise<{ approval: PendingApproval; notified: boolean }> {
    const ownerId = this.deps.ownerIdFor(input.agentId);
    const { approval, created } = this.deps.queue.hold({ ...input, ownerId, reason: summarizeReason(input.findings) });
    if (!created) return { approval, notified: approval.notified };

    if (!this.deps.notifier || !ownerId) {
      log.warn('approval.not_notified', { approvalId: approval.approvalId, agentId: approval.agentId, reason: 'no notifier or owner configured' });
      return { approval, notified: false };
    }
    try {
      approval.notified = await this.deps.notifier.notifyPending(approval);
    } catch (err) {
      log.error('approval.notify_failed', { approvalId: approval.approvalId, reason: errorMessage(err) });
    }
    return { approval, notified: approval.notified };
  }

  /** The Telegram user who may resolve this approval, or null if it doesn't exist. */
  expectedOwner(approvalId: string): string | null {
    return this.deps.queue.get(approvalId)?.ownerId ?? null;
  }

  exists(approvalId: string): boolean {
    return this.deps.queue.get(approvalId) !== undefined;
  }

  statusFor(agentId: string, approvalId: string): ApprovalStatusView | null {
    const a = this.deps.queue.get(approvalId);
    if (!a || a.agentId !== agentId) return null;
    return {
      approvalId: a.approvalId,
      agentId: a.agentId,
      status: a.status,
      expiresAt: new Date(a.expiresAt).toISOString(),
      txHash: a.txHash,
      result: a.result,
      error: a.error,
    };
  }

  async approve(approvalId: string, actorOrId: string | undefined | ApprovalActor): Promise<ApprovalOutcome> {
    const actor = asActor(actorOrId);
    const denied = this.authorize(approvalId, actor);
    if (denied) return denied;

    const claim = this.deps.queue.claim(approvalId);
    if (!claim.ok) return this.claimFailure(claim.reason, claim.approval);
    const approval = claim.approval;
    const by = actorLabel(actor);

    try {
      const frozen = await this.deps.breaker.isFrozen(approval.agentId);
      if (frozen) {
        this.deps.queue.resolve(approvalId, 'cancelled', { resolvedBy: by, error: 'agent is frozen' });
        this.audit(approval, 'cancelled', 'Approval cancelled: agent is frozen', 'BLOCK_CRITICAL');
        await this.updateCard(approval);
        return { ok: false, code: 'agent_frozen', message: `Agent ${approval.agentId} is frozen`, approval };
      }

      // State may have moved while this waited for a human: re-simulate before broadcasting.
      if (approval.revalidate && !approval.journaled) {
        let blocked: string | null;
        try {
          blocked = await approval.revalidate();
        } catch (err) {
          blocked = null; // simulator outage: the human already approved; log it and proceed
          log.warn('approval.revalidate_unavailable', { approvalId, reason: errorMessage(err) });
        }
        if (blocked) {
          this.deps.queue.resolve(approvalId, 'failed', { resolvedBy: by, error: `re-simulation before broadcast blocked it: ${blocked}` });
          log.error('approval.revalidation_blocked', { approvalId, agentId: approval.agentId, reason: blocked });
          this.audit(approval, 'failed', 'Approved, but re-simulation blocked it: nothing was sent', 'BLOCK_CRITICAL');
          await this.updateCard(approval);
          return { ok: false, code: 'revalidation_failed', message: `Not broadcast: ${blocked}`.slice(0, 190), approval };
        }
      }

      // Count it before broadcasting so a concurrent request can't slip under the daily cap. Signed
      // payments and listings move money too, so they count like transactions.
      if (!approval.journaled && (approval.txUsd ?? 0) > 0) {
        await this.deps.spend.recordApprovedSpend(approval.agentId, approval.txUsd ?? 0, approval.txHash ?? approval.approvalId);
      }

      // The owner may have frozen the agent while the checks above were awaiting.
      if (await this.deps.breaker.isFrozen(approval.agentId)) {
        this.deps.queue.resolve(approvalId, 'cancelled', { resolvedBy: by, error: 'agent is frozen' });
        this.audit(approval, 'cancelled', 'Approval cancelled: agent is frozen', 'BLOCK_CRITICAL');
        await this.updateCard(approval);
        return { ok: false, code: 'agent_frozen', message: `Agent ${approval.agentId} is frozen`, approval };
      }

      let response: JsonRpcResponse | null = null;
      let failure: string | null = null;
      try {
        response = await (approval.execute ? approval.execute({ id: approvalId, by, expiresAt: approval.expiresAt }) : this.deps.forward(approval.request));
        if ('error' in response) failure = response.error.message;
      } catch (err) {
        failure = errorMessage(err);
      }

      if (failure !== null || response === null || !('result' in response)) {
        this.deps.queue.resolve(approvalId, 'failed', { resolvedBy: by, error: failure ?? 'no result from upstream' });
        log.error('approval.broadcast_failed', { approvalId, agentId: approval.agentId, reason: approval.error });
        this.audit(approval, 'failed', approval.journaled ? 'Approved, execution unconfirmed' : 'Approved, but the node refused it', null);
        await this.updateCard(approval);
        const label = approval.journaled ? 'Execution unconfirmed. Check history before retrying' : 'Broadcast failed';
        return { ok: false, code: 'broadcast_failed', message: `${label}: ${approval.error}`, approval };
      }

      this.deps.queue.resolve(approvalId, 'broadcast', { resolvedBy: by, result: response.result });
      log.info('approval.approved', { approvalId, agentId: approval.agentId, by, kind: approval.kind });
      this.audit(approval, 'broadcast', approval.kind === 'transaction' ? 'Owner approved: transaction sent' : 'Owner approved: signature returned', 'ALLOW');
      await this.updateCard(approval);
      return { ok: true, action: 'approved', approval, result: response.result };
    } catch (err) {
      // Never leave an approval stuck in `processing`.
      if (approval.status === 'processing') {
        this.deps.queue.resolve(approvalId, 'failed', { resolvedBy: by, error: errorMessage(err) });
        await this.updateCard(approval);
      }
      throw err;
    }
  }

  async reject(approvalId: string, actorOrId: string | undefined | ApprovalActor): Promise<ApprovalOutcome> {
    const actor = asActor(actorOrId);
    const denied = this.authorize(approvalId, actor);
    if (denied) return denied;

    const claim = this.deps.queue.claim(approvalId);
    if (!claim.ok) return this.claimFailure(claim.reason, claim.approval);
    const approval = claim.approval;
    const by = actorLabel(actor);

    this.deps.queue.resolve(approvalId, 'rejected', { resolvedBy: by });
    this.audit(approval, 'rejected', 'Owner rejected: nothing was sent', 'REJECT');
    await this.freezeAndCancel(approval.agentId, by, `owner rejected approval ${approvalId}`);
    log.warn('approval.rejected_agent_frozen', { approvalId, agentId: approval.agentId, by });
    await this.updateCard(approval);
    return { ok: true, action: 'rejected', approval };
  }

  /** Kill switch from the dashboard (Telegram freezes through a reject). Cancels anything pending. */
  async freeze(agentId: string, actor: ApprovalActor, reason: string): Promise<ApprovalOutcome> {
    if (!this.deps.ownerIdFor(agentId) && actor.channel === 'telegram') {
      return { ok: false, code: 'unknown_agent', message: `Unknown agent ${agentId}` };
    }
    if (actor.channel === 'telegram' && actor.id !== this.deps.ownerIdFor(agentId)) {
      return { ok: false, code: 'unauthorized', message: 'Not authorized' };
    }
    await this.freezeAndCancel(agentId, actorLabel(actor), reason);
    return { ok: true, action: 'frozen', agentId };
  }

  private async freezeAndCancel(agentId: string, by: string, reason: string): Promise<void> {
    const record = await this.deps.breaker.freeze(agentId, by, reason);
    log.warn('agent.frozen', { agentId, by, reason });
    this.deps.audit?.record({ agentId, type: 'freeze', verdict: 'BLOCK_CRITICAL', title: 'Agent frozen', reason: record.reason, detail: { by: record.frozenBy, frozenAt: record.frozenAt } });
    // Anything else this agent has waiting is now moot.
    for (const other of this.deps.queue.pendingFor(agentId)) {
      const c = this.deps.queue.claim(other.approvalId);
      if (!c.ok) continue;
      this.deps.queue.resolve(other.approvalId, 'cancelled', { resolvedBy: by, error: 'agent frozen by owner' });
      this.audit(other, 'cancelled', 'Approval cancelled: agent frozen', 'BLOCK_CRITICAL');
      await this.updateCard(other);
    }
  }

  async unfreeze(agentId: string, actorOrId: string | undefined | ApprovalActor): Promise<ApprovalOutcome> {
    const actor = asActor(actorOrId);
    const owner = this.deps.ownerIdFor(agentId);
    if (actor.channel === 'telegram') {
      if (!owner) return { ok: false, code: 'unknown_agent', message: `Unknown agent ${agentId}` };
      if (!actor.id || actor.id !== owner) {
        log.warn('telegram.unauthorized_unfreeze', { agentId, actorId: actor.id ?? null });
        return { ok: false, code: 'unauthorized', message: 'Not authorized' };
      }
    }
    const wasFrozen = await this.deps.breaker.unfreeze(agentId);
    log.warn('agent.unfrozen', { agentId, by: actorLabel(actor), wasFrozen });
    if (wasFrozen) this.deps.audit?.record({ agentId, type: 'unfreeze', verdict: null, title: 'Agent unfrozen', reason: null, detail: { by: actorLabel(actor) } });
    return { ok: true, action: 'unfrozen', agentId, wasFrozen };
  }

  private authorize(approvalId: string, actor: ApprovalActor): ApprovalOutcome | null {
    const approval = this.deps.queue.get(approvalId);
    if (!approval) return { ok: false, code: 'not_found', message: 'This approval no longer exists' };
    if (actor.channel === 'dashboard') return null;
    if (!actor.id || !approval.ownerId || actor.id !== approval.ownerId) {
      log.warn('telegram.unauthorized_click', { approvalId, agentId: approval.agentId, actorId: actor.id ?? null });
      return { ok: false, code: 'unauthorized', message: 'Not authorized' };
    }
    return null;
  }

  // The card for an expired approval is updated by the queue's onExpire hook.
  private claimFailure(reason: 'not_found' | 'expired' | 'already_resolved', approval?: PendingApproval): ApprovalOutcome {
    const message =
      reason === 'expired'
        ? 'This approval has expired; nothing was broadcast'
        : reason === 'already_resolved'
          ? `Already handled (${approval?.status ?? 'resolved'})`
          : 'This approval no longer exists';
    return approval ? { ok: false, code: reason, message, approval } : { ok: false, code: reason, message };
  }

  private async updateCard(approval: PendingApproval): Promise<void> {
    if (!this.deps.notifier || !approval.notified) return;
    try {
      await this.deps.notifier.notifyResolved(approval);
    } catch (err) {
      log.error('approval.card_update_failed', { approvalId: approval.approvalId, reason: errorMessage(err) });
    }
  }
}
