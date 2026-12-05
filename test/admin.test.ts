/**
 * Owner dashboard and admin API. Fail-closed auth, no data in unauthenticated responses,
 * decisions from the browser go through the same approval path as Telegram, and the page itself
 * can't be turned against the owner (CSP, no HTML sinks).
 */
import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it } from 'vitest';
import { createAdminHandler, DASHBOARD_CSP, loadDashboardAssets } from '../src/admin/adminApi.js';
import type { ApprovalQueue } from '../src/engine/approvalQueue.js';
import { ADMIN_TOKEN, AGENT, BIG, buildStack, DRAIN, sha256Hex, SMALL } from './helpers/stack.js';

const queues: ApprovalQueue[] = [];
afterEach(() => {
  for (const q of queues.splice(0)) q.dispose();
});
const stack = (opts: Parameters<typeof buildStack>[0] = {}) => {
  const s = buildStack(opts);
  queues.push(s.queue);
  return s;
};
const heldId = (res: unknown): string => ((res as { error: { data: { approvalId: string } } }).error.data.approvalId);

describe('access control', () => {
  it('is disabled (404, no data) unless an admin token hash is configured', async () => {
    const s = stack({ tokenSha256: null });
    for (const path of ['/dashboard', '/dashboard/app.js', '/admin/api/overview', '/admin/api/events']) {
      const res = await s.admin.handle(s.request('GET', path));
      expect(res?.status).toBe(404);
      expect(String(res?.body)).toMatch(/dashboard disabled/);
    }
    expect(await s.admin.handle(s.request('GET', '/v1/rpc/agent-a'))).toBeNull(); // not ours
  });

  it('rejects a malformed configured hash at startup', () => {
    const s = stack();
    expect(() => createAdminHandler({ ...({} as Parameters<typeof createAdminHandler>[0]), tokenSha256: 'not-a-hash', audit: s.audit })).toThrow(/64/);
  });

  it('API calls need the right bearer token; nothing leaks in a 401', async () => {
    const s = stack();
    await s.send(SMALL);
    for (const token of [null, '', 'wrong', `${ADMIN_TOKEN} `.repeat(2), 'x'.repeat(5000)]) {
      const res = await s.adminJson('GET', '/admin/api/events', { token });
      expect(res.status).toBe(401);
      expect(res.body).toEqual({ error: 'unauthorized' });
    }
    const ok = await s.adminJson('GET', '/admin/api/events');
    expect(ok.status).toBe(200);
  });

  it('locks out an address after repeated wrong guesses, but never the real token', async () => {
    let now = 0;
    const s = stack({ now: () => now });
    for (let i = 0; i < 10; i++) expect((await s.adminJson('GET', '/admin/api/overview', { token: `guess${i}`, ip: '6.6.6.6' })).status).toBe(401);
    expect((await s.adminJson('GET', '/admin/api/overview', { token: 'guess', ip: '6.6.6.6' })).status).toBe(429);
    expect((await s.adminJson('GET', '/admin/api/overview', { token: 'guess', ip: '7.7.7.7' })).status).toBe(401); // per address
    expect((await s.adminJson('GET', '/admin/api/overview', { ip: '6.6.6.6' })).status).toBe(200); // the owner still gets in
    now += 11 * 60 * 1000;
    expect((await s.adminJson('GET', '/admin/api/overview', { token: 'guess', ip: '6.6.6.6' })).status).toBe(401); // window passed
  });

  it('every response is no-store and nosniff', async () => {
    const s = stack();
    for (const path of ['/dashboard', '/dashboard/app.js', '/admin/api/overview']) {
      const res = await s.admin.handle(s.request('GET', path));
      expect(res?.headers['cache-control']).toBe('no-store');
      expect(res?.headers['x-content-type-options']).toBe('nosniff');
    }
  });
});

describe('dashboard page', () => {
  it('is served under a strict Content-Security-Policy that forbids inline script', async () => {
    const s = stack();
    const res = await s.admin.handle(s.request('GET', '/dashboard', { token: null }));
    expect(res?.status).toBe(200);
    expect(res?.headers['content-type']).toMatch(/text\/html/);
    expect(res?.headers['content-security-policy']).toBe(DASHBOARD_CSP);
    expect(DASHBOARD_CSP).toMatch(/script-src 'self'(;|$)/);
    expect(DASHBOARD_CSP).not.toMatch(/unsafe-inline|unsafe-eval|https?:/);
    expect(DASHBOARD_CSP).toMatch(/frame-ancestors 'none'/);
    expect((await s.admin.handle(s.request('POST', '/dashboard')))?.status).toBe(405);
  });

  it('the shipped dashboard files exist, have no inline script, and never write HTML from data', () => {
    const assets = loadDashboardAssets();
    expect(assets).not.toBeNull();
    const { html, js } = assets!;
    expect(html).toMatch(/<script src="\/dashboard\/app\.js" defer><\/script>/);
    expect(html.replace(/<script src="[^"]+" defer><\/script>/g, '')).not.toMatch(/<script/i);
    expect(html).not.toMatch(/\son[a-z]+=/i); // no inline event handlers
    // Agent-controlled text (token symbols, EIP-712 names) must only ever reach textContent.
    for (const sink of ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(', 'new Function', "setAttribute('style'", 'localStorage']) {
      expect(js.includes(sink)).toBe(false);
    }
    expect(js).toMatch(/sessionStorage/);
  });

  it('the dashboard source is the one in the repo', () => {
    const fromDisk = readFileSync(new URL('../dashboard/app.js', import.meta.url), 'utf8');
    expect(loadDashboardAssets()!.js).toBe(fromDisk);
  });
});

describe('overview, events and approvals', () => {
  it('overview reflects agents, spend, pending approvals, freezes and 24h stats', async () => {
    const s = stack();
    await s.send(SMALL);
    await s.send(DRAIN);
    await s.send(BIG);
    await s.breaker.freeze('agent-b', 'dashboard:owner', 'testing');
    const { status, body } = await s.adminJson('GET', '/admin/api/overview');
    expect(status).toBe(200);
    expect(body.pendingCount).toBe(1);
    expect(body.totals24h).toMatchObject({ allowed: 1, blocked: 1, held: 1 });
    const agents = body.agents as Record<string, unknown>[];
    const a = agents.find((x) => x.agentId === 'agent-a')!;
    const b = agents.find((x) => x.agentId === 'agent-b')!;
    expect(a).toMatchObject({ address: AGENT, managedKey: true, frozen: null, pending: 1, dailyLimitUsd: 5000, softLimitUsd: 500 });
    expect(a.spentTodayUsd as number).toBeGreaterThan(10);
    expect(b).toMatchObject({ managedKey: false, frozen: { frozenBy: 'dashboard:owner', reason: 'testing' } });
  });

  it('events: filters, paging and strict parameter validation', async () => {
    const s = stack();
    await s.send(SMALL);
    await s.send(DRAIN);
    const blocked = await s.adminJson('GET', '/admin/api/events?filter=blocked');
    expect((blocked.body.events as { verdict: string }[]).map((e) => e.verdict)).toEqual(['REJECT']);
    const page = await s.adminJson('GET', '/admin/api/events?limit=1');
    const [newest] = page.body.events as { id: number }[];
    const older = await s.adminJson('GET', `/admin/api/events?limit=1&before=${newest!.id}`);
    expect((older.body.events as { id: number }[])[0]!.id).toBeLessThan(newest!.id);
    for (const q of ['filter=evil', 'before=1;DROP', 'limit=0', 'limit=1000', "agent=a'b"]) {
      expect((await s.adminJson('GET', `/admin/api/events?${q}`)).status).toBe(400);
    }
  });

  it('pending approvals are listed without the raw request payload', async () => {
    const s = stack();
    await s.send(BIG);
    const { body } = await s.adminJson('GET', '/admin/api/approvals');
    const [p] = body.pending as Record<string, unknown>[];
    expect(p).toMatchObject({ agentId: 'agent-a', kind: 'transaction', signing: 'firewall', calls: ['erc20.transfer'] });
    expect(p).not.toHaveProperty('request');
    expect(p).not.toHaveProperty('execute');
    expect((body.recent as { status: string }[])[0]).toMatchObject({ status: 'pending' });
  });
});

describe('owner actions from the dashboard', () => {
  it('approve: signs and broadcasts through the normal approval path', async () => {
    const s = stack();
    const id = heldId(await s.send(BIG));
    expect(s.chain.sent).toHaveLength(0);
    const res = await s.adminJson('POST', `/admin/api/approvals/${id}/approve`);
    expect(res).toMatchObject({ status: 200, body: { ok: true, action: 'approved' } });
    expect(s.chain.sent).toHaveLength(1);
    // Exactly once: a double click can't send twice.
    expect((await s.adminJson('POST', `/admin/api/approvals/${id}/approve`)).body).toMatchObject({ ok: false, code: 'already_resolved' });
    expect(s.chain.sent).toHaveLength(1);
    expect(s.history.recent()[0]).toMatchObject({ approvalId: id, status: 'broadcast', resolvedBy: 'dashboard:owner' });
  });

  it('reject: nothing is sent and the agent is frozen', async () => {
    const s = stack();
    const id = heldId(await s.send(BIG));
    expect((await s.adminJson('POST', `/admin/api/approvals/${id}/reject`)).body).toMatchObject({ ok: true, action: 'rejected' });
    expect(s.chain.sent).toHaveLength(0);
    expect(await s.breaker.isFrozen('agent-a')).toMatchObject({ frozenBy: 'dashboard:owner' });
    expect('error' in (await s.send(SMALL))).toBe(true);
  });

  it('freeze and unfreeze an agent; freezing cancels what was waiting', async () => {
    const s = stack();
    const id = heldId(await s.send(BIG));
    expect((await s.adminJson('POST', '/admin/api/agents/agent-a/freeze', { body: JSON.stringify({ reason: 'suspicious' }) })).status).toBe(200);
    expect(await s.breaker.isFrozen('agent-a')).toMatchObject({ reason: 'suspicious', frozenBy: 'dashboard:owner' });
    expect(s.queue.get(id)?.status).toBe('cancelled');
    expect((await s.adminJson('POST', `/admin/api/approvals/${id}/approve`)).body).toMatchObject({ ok: false });
    expect(s.chain.sent).toHaveLength(0);

    expect((await s.adminJson('POST', '/admin/api/agents/agent-a/unfreeze')).body).toEqual({ ok: true, wasFrozen: true });
    expect('result' in (await s.send(SMALL))).toBe(true);
    const owner = s.audit.query({ filter: 'owner' }).map((e) => e.type);
    expect(owner.slice(0, 3)).toEqual(['unfreeze', 'approval', 'freeze']);
  });

  it('refuses bad input and unknown targets', async () => {
    const s = stack();
    expect((await s.adminJson('POST', '/admin/api/approvals/not-a-uuid/approve')).status).toBe(400);
    expect((await s.adminJson('POST', '/admin/api/approvals/00000000-0000-0000-0000-000000000000/approve')).status).toBe(404);
    expect((await s.adminJson('POST', '/admin/api/agents/ghost/freeze')).status).toBe(404);
    expect((await s.adminJson('POST', '/admin/api/agents/agent-a/freeze', { body: '{not json' })).status).toBe(400);
    expect((await s.adminJson('GET', '/admin/api/agents/agent-a/freeze')).status).toBe(404); // mutations are POST only
    expect((await s.adminJson('POST', '/admin/api/overview')).status).toBe(404);
  });
});

describe('live stream', () => {
  async function readLines(stream: ReadableStream<Uint8Array>, n: number): Promise<Record<string, unknown>[]> {
    const reader = stream.getReader();
    const decoder = new TextDecoder();
    const out: Record<string, unknown>[] = [];
    let buf = '';
    while (out.length < n) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value);
      let i;
      while ((i = buf.indexOf('\n')) >= 0 && out.length < n) {
        out.push(JSON.parse(buf.slice(0, i)) as Record<string, unknown>);
        buf = buf.slice(i + 1);
      }
    }
    reader.releaseLock();
    return out;
  }

  it('pushes new events as they happen and cleans up when the client goes away', async () => {
    const s = stack();
    const ctrl = new AbortController();
    const res = await s.admin.handle(s.request('GET', '/admin/api/stream', { signal: ctrl.signal }));
    expect(res?.status).toBe(200);
    expect(res?.headers['content-type']).toMatch(/ndjson/);
    expect(s.admin.activeStreams).toBe(1);
    const body = res!.body as ReadableStream<Uint8Array>;
    const pending = readLines(body, 2);
    await s.send(DRAIN);
    const [hello, event] = await pending;
    expect(hello).toMatchObject({ type: 'hello' });
    expect(event).toMatchObject({ type: 'event', event: { verdict: 'REJECT', agentId: 'agent-a' } });
    ctrl.abort();
    expect(s.admin.activeStreams).toBe(0);
    expect(s.audit.subscriberCount).toBe(0);
  });

  it('caps concurrent streams and requires the token', async () => {
    const s = stack();
    expect((await s.adminJson('GET', '/admin/api/stream', { token: 'nope' })).status).toBe(401);
    const ctrls = Array.from({ length: 20 }, () => new AbortController());
    for (const c of ctrls) expect((await s.admin.handle(s.request('GET', '/admin/api/stream', { signal: c.signal })))?.status).toBe(200);
    expect((await s.adminJson('GET', '/admin/api/stream')).status).toBe(503);
    for (const c of ctrls) c.abort();
    expect(s.admin.activeStreams).toBe(0);
  });
});

describe('token hashing', () => {
  it('compares against the SHA-256 of the token, so the plaintext is never configured', async () => {
    const s = stack({ tokenSha256: sha256Hex('another-token-value-xyz') });
    expect((await s.adminJson('GET', '/admin/api/overview')).status).toBe(401);
    expect((await s.adminJson('GET', '/admin/api/overview', { token: 'another-token-value-xyz' })).status).toBe(200);
  });
});
