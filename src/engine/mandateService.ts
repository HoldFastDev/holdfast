/**
 * Issuing and reading mandates, for the admin API, the dashboard and the agent's own RPC methods.
 * The owner creates mandates (admin API, owner token) or signs them (an issuer address in the
 * policy); the agent can read its own and hand in signed ones, never create one.
 */
import { randomUUID } from 'node:crypto';
import type { AuditSink } from '../store/auditLog.js';
import type { AgentPolicy } from './config.js';
import { MandateError, mandateView, parseMandate, verifyMandateSignature, type Mandate, type MandateStore } from './mandates.js';

export type MandateOutcome = { ok: true; mandate: Record<string, unknown> } | { ok: false; status: number; error: string };

export interface MandateServiceDeps {
  store: MandateStore;
  policyFor(agentId: string): AgentPolicy | undefined;
  now?: () => number;
  /** Every new or revoked task goes into the audit trail as an owner action. */
  audit?: AuditSink;
  /** Called after every change (logging). */
  onChange?: (event: 'created' | 'revoked', agentId: string, mandate: Mandate, by: string) => void;
}

export class MandateService {
  private readonly now: () => number;

  constructor(private readonly deps: MandateServiceDeps) {
    this.now = deps.now ?? Date.now;
  }

  /** Every mandate of the agent (active first), or null for an unknown agent. */
  /** off, optional or required; null for an unknown agent. */
  mode(agentId: string): 'off' | 'optional' | 'required' | null {
    return this.deps.policyFor(agentId)?.mandates.mode ?? null;
  }

  list(agentId: string, activeOnly = false): Record<string, unknown>[] | null {
    const policy = this.deps.policyFor(agentId);
    if (!policy) return null;
    const now = this.now();
    const states = activeOnly ? this.deps.store.active(agentId, now) : this.deps.store.all(agentId);
    return states.map((s) => mandateView(s, policy, now));
  }

  /** The owner creates a mandate (admin API or dashboard). */
  create(agentId: string, raw: unknown, by = 'admin'): MandateOutcome {
    return this.add(agentId, raw, by, false);
  }

  /** Anyone (usually the agent) hands in a mandate an issuer signed. */
  async submitSigned(agentId: string, raw: unknown, signature: unknown): Promise<MandateOutcome> {
    const policy = this.deps.policyFor(agentId);
    if (!policy) return { ok: false, status: 404, error: `unknown agent "${agentId}"` };
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return { ok: false, status: 400, error: 'mandate: must be a JSON object' };
    try {
      const signer = await verifyMandateSignature(raw as Record<string, unknown>, signature, policy.mandates.issuers);
      return this.add(agentId, raw, signer, true);
    } catch (err) {
      if (err instanceof MandateError) return { ok: false, status: 400, error: err.message };
      throw err;
    }
  }

  revoke(agentId: string, id: string, by = 'admin'): boolean | null {
    if (!this.deps.policyFor(agentId)) return null;
    const state = this.deps.store.get(id);
    const done = this.deps.store.revoke(agentId, id);
    if (done && state) this.changed('revoked', agentId, state.mandate, by);
    return done;
  }

  private add(agentId: string, raw: unknown, issuedBy: string, signed: boolean): MandateOutcome {
    const policy = this.deps.policyFor(agentId);
    if (!policy) return { ok: false, status: 404, error: `unknown agent "${agentId}"` };
    if (policy.mandates.mode === 'off') return { ok: false, status: 409, error: `mandates are off for "${agentId}" (set mandates.mode in its policy)` };
    try {
      const now = this.now();
      const mandate = parseMandate(raw, { agentId, policy, now, issuedBy, signed, newId: () => `m-${randomUUID()}` });
      this.deps.store.add(mandate);
      this.changed('created', agentId, mandate, issuedBy);
      const state = this.deps.store.get(mandate.id)!;
      return { ok: true, mandate: mandateView(state, policy, now) };
    } catch (err) {
      if (err instanceof MandateError) return { ok: false, status: /already exists/.test(err.message) ? 409 : 400, error: err.message };
      throw err;
    }
  }

  private changed(event: 'created' | 'revoked', agentId: string, m: Mandate, by: string): void {
    this.deps.audit?.record({
      agentId,
      type: 'policy',
      method: 'mandate',
      title: event === 'created' ? `New task: ${m.task}` : `Task revoked: ${m.task}`,
      reason: `mandate ${m.id}, by ${by}`,
    });
    this.deps.onChange?.(event, agentId, m, by);
  }
}
