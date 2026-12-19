/**
 * Owner dashboard + admin API. Framework-agnostic (plain request in, plain response out) so the
 * security-relevant logic is unit-tested without an HTTP server; app.ts mounts it on Hono.
 *
 * Security model:
 *  - disabled (404 everywhere) unless ADMIN_TOKEN_SHA256 is set: fail closed;
 *  - bearer token compared as a SHA-256 digest in constant time; the plaintext token is never stored;
 *  - repeated failures from one address are locked out for a window;
 *  - the dashboard is static files under a strict CSP (no inline script, no third-party origins),
 *    renders agent-controlled text only through textContent, and keeps the token in sessionStorage;
 *  - bearer auth (not cookies) means a malicious site cannot ride the owner's session (no CSRF).
 */
import type { PolicyEditor } from './policyEditor.js';
import { toCsv } from './activityExport.js';
import { createHash, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { ApprovalService } from '../engine/approvalService.js';
import type { MandateService } from '../engine/mandateService.js';
import type { PendingApproval } from '../engine/approvalQueue.js';
import type { CircuitBreaker } from '../engine/circuitBreaker.js';
import type { AuditFilter, AuditLog } from '../store/auditLog.js';
import type { ApprovalHistory } from '../store/stores.js';

export interface AdminRequest {
  method: string;
  path: string;
  query: URLSearchParams;
  header(name: string): string | undefined;
  body: string;
  clientIp: string;
  /** Aborts when the client disconnects (closes live streams). */
  signal?: AbortSignal;
}

export interface AdminResponse {
  status: number;
  headers: Record<string, string>;
  body: string | ReadableStream<Uint8Array>;
}

export interface AgentSummary {
  agentId: string;
  address: string;
  chainId: number;
  /** true when the firewall holds the agent's key. */
  managedKey: boolean;
  softLimitUsd: number;
  dailyLimitUsd: number;
}

export interface DashboardAssets {
  html: string;
  js: string;
  css: string;
}

export interface AdminDeps {
  /** Hex SHA-256 of the admin token. null disables the dashboard and admin API entirely. */
  tokenSha256: string | null;
  /** Hex SHA-256 of a read-only token (VIEWER_TOKEN_SHA256): sees everything, changes nothing. */
  viewerTokenSha256?: string | null;
  /** Policy file editing; omit to make the rules read-only. */
  policies?: PolicyEditor | null;
  /** Mandates (the owner's current tasks per agent); omit to hide the mandate routes. */
  mandates?: MandateService | null;
  agents(): AgentSummary[];
  /** USD spent in the current rolling 24h window. */
  spentTodayUsd(agentId: string): Promise<number>;
  breaker: CircuitBreaker;
  approvals: ApprovalService;
  history: ApprovalHistory;
  cancelExecution?: (id: string) => boolean;
  /** Owner only. Unblocks a signed operation stuck at its nonce (src/signer/replacement.ts). */
  replaceExecution?: (id: string, body: unknown) => Promise<{ ok: boolean; code?: number; status?: string; hash?: string; message?: string }>;
  executions?: (before: number) => unknown[];
  backlog?: () => unknown[];
  audit: AuditLog;
  assets: DashboardAssets | null;
  version: string;
  now?: () => number;
  /** Concurrent live streams (each holds a connection). */
  maxStreams?: number;
  heartbeatMs?: number;
  /** Failed logins per address before a lockout, and the window. */
  maxAuthFailures?: number;
  authFailureWindowMs?: number;
}

const BASE_HEADERS: Record<string, string> = {
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'x-frame-options': 'DENY',
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-resource-policy': 'same-origin',
};

export const DASHBOARD_CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "font-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join('; ');

const AGENT_ID = /^[A-Za-z0-9_-]{1,64}$/;
const APPROVAL_ID = /^[0-9a-f-]{36}$/;
const FILTERS = new Set<AuditFilter>(['all', 'allowed', 'blocked', 'held', 'owner']);
const HEX64 = /^[0-9a-f]{64}$/;
type Role = 'owner' | 'viewer';

const json = (status: number, body: unknown): AdminResponse => ({
  status,
  headers: { ...BASE_HEADERS, 'content-type': 'application/json; charset=utf-8' },
  body: JSON.stringify(body),
});

const sha256 = (s: string): Buffer => createHash('sha256').update(s, 'utf8').digest();

/** Loads dashboard/ (index.html, app.js, app.css) next to src/ or dist/. */
export function loadDashboardAssets(dir: URL = new URL('../../dashboard/', import.meta.url)): DashboardAssets | null {
  try {
    return {
      html: readFileSync(new URL('index.html', dir), 'utf8'),
      js: readFileSync(new URL('app.js', dir), 'utf8'),
      css: readFileSync(new URL('app.css', dir), 'utf8'),
    };
  } catch {
    return null;
  }
}

export interface AdminHandler {
  /** null: not an admin/dashboard path (let the app handle it). */
  handle(req: AdminRequest): Promise<AdminResponse | null>;
  readonly activeStreams: number;
}

export function createAdminHandler(deps: AdminDeps): AdminHandler {
  const now = deps.now ?? Date.now;
  const maxStreams = deps.maxStreams ?? 20;
  const heartbeatMs = deps.heartbeatMs ?? 15_000;
  const maxFailures = deps.maxAuthFailures ?? 10;
  const failureWindow = deps.authFailureWindowMs ?? 10 * 60 * 1000;
  const failures = new Map<string, number[]>();
  let activeStreams = 0;

  if (deps.tokenSha256 !== null && !HEX64.test(deps.tokenSha256)) {
    throw new Error('ADMIN_TOKEN_SHA256 must be 64 lowercase hex characters (run: npm run admin:token)');
  }
  const expected = deps.tokenSha256 === null ? null : Buffer.from(deps.tokenSha256, 'hex');
  if (deps.viewerTokenSha256 != null && (!HEX64.test(deps.viewerTokenSha256) || deps.viewerTokenSha256 === deps.tokenSha256)) {
    throw new Error('VIEWER_TOKEN_SHA256 must be 64 lowercase hex characters and differ from ADMIN_TOKEN_SHA256');
  }
  const viewer = deps.viewerTokenSha256 == null ? null : Buffer.from(deps.viewerTokenSha256, 'hex');

  function recentFailures(ip: string): number[] {
    const cutoff = now() - failureWindow;
    const list = (failures.get(ip) ?? []).filter((t) => t > cutoff);
    if (list.length === 0) failures.delete(ip);
    else failures.set(ip, list);
    return list;
  }

  /**
   * The right token always works (a guesser on a shared address can't lock the owner out); wrong
   * guesses from an address are throttled. The token is 256 random bits, so throttling is noise
   * control, not the security boundary.
   */
  function authenticate(req: AdminRequest): AdminResponse | Role {
    const header = req.header('authorization') ?? '';
    const token = /^Bearer\s+(.+)$/i.exec(header)?.[1]?.trim() ?? '';
    if (token.length > 0 && token.length <= 512) {
      const digest = sha256(token);
      if (expected && timingSafeEqual(digest, expected)) return 'owner';
      if (viewer && timingSafeEqual(digest, viewer)) return 'viewer';
    }
    const recent = recentFailures(req.clientIp);
    if (recent.length >= maxFailures) return json(429, { error: 'too many failed attempts; try again later' });
    failures.set(req.clientIp, [...recent, now()]);
    if (failures.size > 10_000) failures.clear(); // bounded memory under a spray
    return json(401, { error: 'unauthorized' });
  }

  function asset(type: 'html' | 'js' | 'css'): AdminResponse {
    const a = deps.assets;
    if (!a) return json(500, { error: 'dashboard files are missing (dashboard/ directory)' });
    const contentType = { html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8' }[type];
    return {
      status: 200,
      headers: { ...BASE_HEADERS, 'content-type': contentType, ...(type === 'html' ? { 'content-security-policy': DASHBOARD_CSP } : {}) },
      body: a[type],
    };
  }

  function approvalView(a: PendingApproval) {
    return {
      approvalId: a.approvalId,
      agentId: a.agentId,
      kind: a.kind,
      status: a.status,
      reason: a.reason,
      calls: a.calls,
      target: a.target,
      from: a.from,
      chainId: a.chainId,
      txUsd: a.txUsd,
      txHash: a.txHash,
      signing: a.signing ?? 'agent',
      createdAt: a.createdAt,
      expiresAt: a.expiresAt,
      notified: a.notified,
      findings: a.findings.map((f) => ({ rule: f.rule, verdict: f.verdict, message: f.message })),
      simulationSummary: a.simulationSummary,
      summary: a.summary ?? [],
      taskNote: a.taskNote ?? null,
    };
  }

  async function overview(): Promise<AdminResponse> {
    const since = now() - 24 * 60 * 60 * 1000;
    const pending = deps.approvals.listPending();
    const frozen = new Map((await deps.breaker.list()).map((r) => [r.agentId, r]));
    const agents = await Promise.all(
      deps.agents().map(async (a) => ({
        ...a,
        frozen: frozen.get(a.agentId) ?? null,
        spentTodayUsd: await deps.spentTodayUsd(a.agentId),
        pending: pending.filter((p) => p.agentId === a.agentId).length,
        stats24h: deps.audit.stats(since, a.agentId),
      })),
    );
    return json(200, {
      version: deps.version,
      now: now(),
      totals24h: deps.audit.stats(since),
      pendingCount: pending.length,
      agents,
    });
  }

  function events(req: AdminRequest): AdminResponse {
    const before = req.query.get('before');
    const agent = req.query.get('agent');
    const filter = (req.query.get('filter') ?? 'all') as AuditFilter;
    const limit = Number(req.query.get('limit') ?? 50);
    if (before !== null && !/^\d{1,15}$/.test(before)) return json(400, { error: 'before must be an event id' });
    if (agent !== null && !AGENT_ID.test(agent)) return json(400, { error: 'invalid agent id' });
    if (!FILTERS.has(filter)) return json(400, { error: 'filter must be all, allowed, blocked, held or owner' });
    if (!Number.isInteger(limit) || limit < 1 || limit > 200) return json(400, { error: 'limit must be 1-200' });
    return json(200, {
      events: deps.audit.query({
        ...(before !== null ? { beforeId: Number(before) } : {}),
        ...(agent !== null ? { agentId: agent } : {}),
        filter,
        limit,
      }),
    });
  }

  /** GET /admin/api/export?format=csv|json&days=1-3650[&agent=id]: the activity log for audits. */
  function exportActivity(req: AdminRequest): AdminResponse {
    const format = req.query.get('format') ?? 'csv';
    const days = Number(req.query.get('days') ?? 30);
    const agent = req.query.get('agent');
    if (format !== 'csv' && format !== 'json') return json(400, { error: 'format must be csv or json' });
    if (!Number.isInteger(days) || days < 1 || days > 3650) return json(400, { error: 'days must be 1-3650' });
    if (agent !== null && !AGENT_ID.test(agent)) return json(400, { error: 'invalid agent id' });
    const max = 100_000;
    const rows = deps.audit.since(now() - days * 86_400_000, { ...(agent !== null ? { agentId: agent } : {}), max: max + 1 });
    const truncated = rows.length > max;
    const events = truncated ? rows.slice(1) : rows; // drop the oldest
    const name = `holdfast-activity-${new Date(now()).toISOString().slice(0, 10)}${agent ? `-${agent}` : ''}.${format}`;
    const headers = {
      ...BASE_HEADERS,
      'content-type': format === 'csv' ? 'text/csv; charset=utf-8' : 'application/json; charset=utf-8',
      'content-disposition': `attachment; filename="${name}"`,
      ...(truncated ? { 'x-holdfast-truncated': String(max) } : {}),
    };
    return { status: 200, headers, body: format === 'csv' ? toCsv(events) : JSON.stringify({ exportedAt: new Date(now()).toISOString(), days, truncated, events }) };
  }

  function stream(req: AdminRequest): AdminResponse {
    if (activeStreams >= maxStreams) return json(503, { error: 'too many live connections' });
    const encoder = new TextEncoder();
    let cleanup = (): void => undefined;
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        activeStreams++;
        let closed = false;
        const send = (msg: unknown): void => {
          if (closed) return;
          try {
            controller.enqueue(encoder.encode(`${JSON.stringify(msg)}\n`));
          } catch {
            cleanup();
          }
        };
        const unsubscribe = deps.audit.subscribe((event) => send({ type: 'event', event }));
        const timer = setInterval(() => send({ type: 'ping', now: now() }), heartbeatMs);
        timer.unref?.();
        cleanup = () => {
          if (closed) return;
          closed = true;
          activeStreams--;
          unsubscribe();
          clearInterval(timer);
          try {
            controller.close();
          } catch {
            // already closed
          }
        };
        req.signal?.addEventListener('abort', () => cleanup(), { once: true });
        send({ type: 'hello', now: now(), version: deps.version });
      },
      cancel() {
        cleanup();
      },
    });
    return { status: 200, headers: { ...BASE_HEADERS, 'content-type': 'application/x-ndjson; charset=utf-8' }, body };
  }

  async function decide(id: string, action: 'approve' | 'reject'): Promise<AdminResponse> {
    if (!APPROVAL_ID.test(id)) return json(400, { error: 'invalid approval id' });
    const actor = { channel: 'dashboard' as const, id: 'owner' };
    const outcome = action === 'approve' ? await deps.approvals.approve(id, actor) : await deps.approvals.reject(id, actor);
    if (!outcome.ok) {
      const status = outcome.code === 'not_found' ? 404 : outcome.code === 'unauthorized' ? 403 : 409;
      return json(status, { ok: false, code: outcome.code, message: outcome.message });
    }
    return json(200, { ok: true, action: outcome.action, ...(outcome.action === 'approved' ? { result: outcome.result } : {}) });
  }

  async function agentAction(id: string, action: 'freeze' | 'unfreeze', body: string): Promise<AdminResponse> {
    if (!AGENT_ID.test(id) || !deps.agents().some((a) => a.agentId === id)) return json(404, { error: 'unknown agent' });
    const actor = { channel: 'dashboard' as const, id: 'owner' };
    if (action === 'unfreeze') {
      const outcome = await deps.approvals.unfreeze(id, actor);
      return json(200, { ok: outcome.ok, wasFrozen: outcome.ok && outcome.action === 'unfrozen' ? outcome.wasFrozen : false });
    }
    let reason = 'frozen from the dashboard';
    if (body.trim()) {
      try {
        const parsed = JSON.parse(body) as { reason?: unknown };
        if (typeof parsed.reason === 'string' && parsed.reason.trim()) reason = parsed.reason.trim().slice(0, 200);
      } catch {
        return json(400, { error: 'body must be JSON' });
      }
    }
    await deps.approvals.freeze(id, actor, reason);
    return json(200, { ok: true });
  }

  function savePolicies(body: string): AdminResponse {
    if (!deps.policies) return json(404, { error: 'policy editing is not available' });
    let parsed: { document?: unknown; version?: unknown };
    try {
      parsed = JSON.parse(body) as typeof parsed;
    } catch {
      return json(400, { error: 'body must be JSON: { document, version }' });
    }
    if (typeof parsed.document !== 'string' || typeof parsed.version !== 'string' || !HEX64.test(parsed.version)) {
      return json(400, { error: 'body must be { document: string, version: string }' });
    }
    const result = deps.policies.update(parsed.document, parsed.version, 'dashboard owner');
    return result.ok ? json(200, result) : json(result.status, { error: result.error });
  }

  return {
    get activeStreams() {
      return activeStreams;
    },

    async handle(req) {
      const { path, method } = req;
      const isDashboard = path === '/dashboard' || path.startsWith('/dashboard/');
      const isAdmin = path === '/admin' || path.startsWith('/admin/');
      if (!isDashboard && !isAdmin) return null;
      if (expected === null) return json(404, { error: 'dashboard disabled: set ADMIN_TOKEN_SHA256 (npm run admin:token)' });

      if (isDashboard) {
        if (method !== 'GET') return json(405, { error: 'method not allowed' });
        if (path === '/dashboard' || path === '/dashboard/') return asset('html');
        if (path === '/dashboard/app.js') return asset('js');
        if (path === '/dashboard/app.css') return asset('css');
        return json(404, { error: 'not found' });
      }

      const role = authenticate(req);
      if (typeof role !== 'string') return role;
      if (method !== 'GET' && role !== 'owner') return json(403, { error: 'this token is read-only' });

      const route = path.replace(/^\/admin\/api/, '');
      if (method === 'GET') {
        if (route === '/overview') return overview();
        if (route === '/events') return events(req);
        if (route === '/export') return exportActivity(req);
        if (route === '/stream') return stream(req);
        if (route === '/executions' && deps.executions) {
          if (role !== 'owner') return json(403, { error: 'owner access required' });
          const before = Number(req.query.get('before') ?? Number.MAX_SAFE_INTEGER);
          if (!Number.isSafeInteger(before) || before < 1) return json(400, { error: 'invalid execution cursor' });
          return json(200, { executions: deps.executions(before), backlog: deps.backlog?.() });
        }
        if (route === '/approvals') {
          return json(200, { pending: deps.approvals.listPending().map(approvalView), recent: deps.history.recent(30) });
        }
        if (route === '/me') return json(200, { role, canEditRules: role === 'owner' && Boolean(deps.policies) });
        if (route === '/policies') {
          if (!deps.policies) return json(404, { error: 'policy editing is not available' });
          return json(200, deps.policies.read());
        }
        const listMandates = /^\/agents\/([^/]+)\/mandates$/.exec(route);
        if (listMandates && deps.mandates) {
          const agentId = decodeURIComponent(listMandates[1]!);
          const list = deps.mandates.list(agentId);
          return list ? json(200, { mode: deps.mandates.mode(agentId), mandates: list }) : json(404, { error: 'unknown agent' });
        }
      }
      if (method === 'POST') {
        const cancel = /^\/executions\/([0-9a-f-]{36})\/cancel$/.exec(route);
        if (cancel && deps.cancelExecution) {
          return deps.cancelExecution(cancel[1]!)
            ? json(200, { id: cancel[1], status: 'cancelled' })
            : json(409, { error: 'Execution is not eligible for pre-sign cancellation' });
        }
        const replace = /^\/executions\/([0-9a-f-]{36})\/replace$/.exec(route);
        if (replace && deps.replaceExecution) {
          let body: unknown = {};
          if (req.body.trim()) {
            try { body = JSON.parse(req.body); } catch { return json(400, { error: 'body must be JSON' }); }
          }
          try {
            const result = await deps.replaceExecution(replace[1]!, body);
            return result.ok
              ? json(200, { id: replace[1], status: result.status, hash: result.hash, message: result.message })
              : json(result.code ?? 409, { error: result.message });
          } catch (error) {
            return json(502, { error: `Replacement not completed: ${(error as Error).message}` });
          }
        }
        const approval = /^\/approvals\/([^/]+)\/(approve|reject)$/.exec(route);
        if (approval) return decide(approval[1]!, approval[2] as 'approve' | 'reject');
        const agent = /^\/agents\/([^/]+)\/(freeze|unfreeze)$/.exec(route);
        if (agent) return agentAction(agent[1]!, agent[2] as 'freeze' | 'unfreeze', req.body);
        if (route === '/policies') return savePolicies(req.body);
        const recipient = /^\/agents\/([^/]+)\/recipients$/.exec(route);
        if (recipient) {
          if (!deps.policies) return json(404, { error: 'policy editing is not available' });
          let address: unknown;
          try {
            address = (JSON.parse(req.body) as { address?: unknown }).address;
          } catch {
            return json(400, { error: 'body must be { "address": "0x…" }' });
          }
          if (typeof address !== 'string') return json(400, { error: 'body must be { "address": "0x…" }' });
          const result = deps.policies.allowRecipient(decodeURIComponent(recipient[1]!), address, `dashboard owner, allowing payee ${address}`);
          return result.ok ? json(200, { added: result.changed.length > 0, version: result.version }) : json(result.status, { error: result.error });
        }
        const createMandate = /^\/agents\/([^/]+)\/mandates$/.exec(route);
        if (createMandate && deps.mandates) {
          let body: unknown;
          try {
            body = JSON.parse(req.body);
          } catch {
            return json(400, { error: 'body must be a mandate as JSON' });
          }
          const result = deps.mandates.create(decodeURIComponent(createMandate[1]!), body, 'dashboard owner');
          return result.ok ? json(201, result.mandate) : json(result.status, { error: result.error });
        }
        const revokeMandate = /^\/agents\/([^/]+)\/mandates\/([^/]+)\/revoke$/.exec(route);
        if (revokeMandate && deps.mandates) {
          const done = deps.mandates.revoke(decodeURIComponent(revokeMandate[1]!), decodeURIComponent(revokeMandate[2]!), 'dashboard owner');
          if (done === null) return json(404, { error: 'unknown agent' });
          return done ? json(200, { revoked: true }) : json(404, { error: 'no such active mandate' });
        }
      }
      return json(404, { error: 'not found' });
    },
  };
}
