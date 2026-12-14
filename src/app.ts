import { getConnInfo } from '@hono/node-server/conninfo';
import { Hono, type Context } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import type { AdminHandler } from './admin/adminApi.js';
import { MAX_POLICY_BYTES } from './admin/policyEditor.js';
import type { ApprovalService } from './engine/approvalService.js';
import { errorResponse } from './jsonrpc.js';
import { errorMessage, log } from './logger.js';
import type { RpcHandler } from './rpcHandler.js';
import { agentRequestProblem } from './requestGuard.js';

const AGENT_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
const ADMIN_BODY_LIMIT = 16 * 1024;

export interface Readiness {
  ok: boolean;
  checks: Record<string, string>;
}

export interface AppDeps {
  rpc: RpcHandler;
  approvals: ApprovalService;
  maxBodyBytes: number;
  authenticate?: (agentId: string, token: string | null) => boolean;
  /** Owner dashboard + admin API. */
  admin?: AdminHandler | null;
  /** For /readyz: database and upstream reachable. */
  readiness?: () => Promise<Readiness>;
  /** Behind a reverse proxy: client address from the last X-Forwarded-For entry. */
  trustProxy?: boolean;
  version?: string;
}

/** `Authorization: Bearer <token>` or `X-Agent-Token: <token>`. */
function agentToken(header: (name: string) => string | undefined): string | null {
  const auth = header('authorization');
  if (auth && /^Bearer\s+/i.test(auth)) return auth.replace(/^Bearer\s+/i, '').trim() || null;
  return header('x-agent-token')?.trim() || null;
}

/** HTTP layer only: body limits, agentId validation, JSON parsing. The pipeline lives in rpcHandler.ts. */
export function createApp(deps: AppDeps): Hono {
  const app = new Hono();

  const clientIp = (c: Context): string => {
    if (deps.trustProxy) {
      const forwarded = c.req.header('x-forwarded-for')?.split(',').map((s) => s.trim()).filter(Boolean);
      const last = forwarded?.[forwarded.length - 1];
      if (last) return last;
    }
    try {
      return getConnInfo(c).remote.address ?? 'unknown';
    } catch {
      return 'unknown';
    }
  };

  app.get('/health', (c) => c.json({ status: 'ok' }));
  // Liveness: the process is up.
  app.get('/healthz', (c) => c.json({ status: 'ok', version: deps.version ?? null }));
  // Readiness: the database answers and the upstream node is reachable.
  app.get('/readyz', async (c) => {
    if (!deps.readiness) return c.json({ status: 'ok' });
    const r = await deps.readiness();
    return c.json({ status: r.ok ? 'ok' : 'degraded', checks: r.checks, version: deps.version ?? null }, r.ok ? 200 : 503);
  });

  app.post(
    '/v1/rpc/:agentId',
    bodyLimit({
      maxSize: deps.maxBodyBytes,
      onError: (c) => c.json(errorResponse(null, 'Request body too large'), 413),
    }),
    async (c) => {
      const agentId = c.req.param('agentId');
      if (!AGENT_ID_PATTERN.test(agentId)) {
        return c.json(errorResponse(null, 'Invalid agentId: use 1-64 characters of [A-Za-z0-9_-]'), 400);
      }

      const problem = agentRequestProblem((name) => c.req.header(name));
      if (problem) return c.json(errorResponse(null, problem.message), problem.status);

      let body: unknown;
      try {
        body = JSON.parse(await c.req.text());
      } catch {
        return c.json(errorResponse(null, 'Parse error: request body is not valid JSON'));
      }
      return c.json(await deps.rpc.handle(body, agentId, agentToken((name) => c.req.header(name))));
    },
  );

  // A held agent polls this to learn whether its request was approved (and the tx hash / signature).
  app.get('/v1/rpc/:agentId/approvals/:approvalId', (c) => {
    const agentId = c.req.param('agentId');
    if (deps.authenticate && !deps.authenticate(agentId, agentToken((name) => c.req.header(name)))) {
      return c.json({ error: 'unauthorized' }, 401);
    }
    const view = deps.approvals.statusFor(agentId, c.req.param('approvalId'));
    return view ? c.json({ ...view }) : c.json({ error: 'approval not found' }, 404);
  });

  if (deps.admin) {
    const admin = deps.admin;
    const adminRoute = async (c: Context): Promise<Response> => {
      const url = new URL(c.req.url);
      const res = await admin.handle({
        method: c.req.method,
        path: url.pathname,
        query: url.searchParams,
        header: (name) => c.req.header(name),
        body: c.req.method === 'POST' ? await c.req.text() : '',
        clientIp: clientIp(c),
        signal: c.req.raw.signal,
      });
      if (!res) return c.json({ error: 'not found' }, 404);
      return new Response(res.body, { status: res.status, headers: res.headers });
    };
    const limit = bodyLimit({ maxSize: ADMIN_BODY_LIMIT, onError: (c) => c.json({ error: 'body too large' }, 413) });
    // The policy file is the one admin body that can be large.
    app.post('/admin/api/policies', bodyLimit({ maxSize: MAX_POLICY_BYTES + 4096, onError: (c) => c.json({ error: 'body too large' }, 413) }), adminRoute);
    for (const path of ['/dashboard', '/dashboard/*', '/admin/*']) {
      app.get(path, adminRoute);
      app.post(path, limit, adminRoute);
    }
  }

  app.notFound((c) => c.json(errorResponse(null, 'Not found: POST /v1/rpc/:agentId'), 404));

  app.onError((err, c) => {
    log.error('http.unhandled', { path: c.req.path, reason: errorMessage(err) });
    return c.json(errorResponse(null, 'Internal proxy error'), 500);
  });

  return app;
}
