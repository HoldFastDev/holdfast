/**
 * Editing rules from the dashboard: validated like startup, applied to the very next request,
 * refused for anything tied to keys, protected against overwriting someone else's edit, audited,
 * and impossible with a read-only token.
 */
import { existsSync, mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { ApprovalQueue } from '../src/engine/approvalQueue.js';
import { ATTACKER, buildStack, SMALL, TREASURY, VIEWER_TOKEN } from './helpers/stack.js';

const queues: ApprovalQueue[] = [];
afterEach(() => {
  for (const q of queues.splice(0)) q.dispose();
});
function setup() {
  const path = join(mkdtempSync(join(tmpdir(), 'holdfast-policy-')), 'policies.json');
  const s = buildStack({ policyPath: path });
  queues.push(s.queue);
  const read = async () => (await s.adminJson('GET', '/admin/api/policies')).body as { document: string; version: string };
  const save = async (doc: unknown, version: string, token?: string) =>
    s.adminJson('POST', '/admin/api/policies', { body: JSON.stringify({ document: typeof doc === 'string' ? doc : JSON.stringify(doc, null, 2), version }), ...(token ? { token } : {}) });
  return { s, path, read, save };
}
const edited = (doc: string, fn: (agents: Record<string, Record<string, unknown>>) => void) => {
  const parsed = JSON.parse(doc) as { agents: Record<string, Record<string, unknown>> };
  fn(parsed.agents);
  return parsed;
};

describe('policy editor', () => {
  it('a saved change applies to the very next request, and is written to disk and the activity log', async () => {
    const { s, path, read, save } = setup();
    expect(((await s.send(SMALL)) as { result?: string }).result).toMatch(/^0x[0-9a-f]{64}$/);
    const { document, version } = await read();
    // The owner removes the treasury from agent-a's allowed recipients.
    const res = await save(edited(document, (a) => (a['agent-a']!.allowedRecipients = [ATTACKER.replace('bad0', 'bad1')])), version);
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ ok: true, changed: ['agent-a'] });
    expect(JSON.stringify(await s.send(SMALL))).toMatch(/not in allowedRecipients/);
    expect(readFileSync(path, 'utf8')).toMatch(/0xbadbadbadbadbadbadbadbadbadbadbadbadbad1/i);
    expect(existsSync(`${path}.previous`)).toBe(true);
    const events = (await s.adminJson('GET', '/admin/api/events?filter=owner')).body as { events: { type: string; agentId: string }[] };
    expect(events.events.some((e) => e.type === 'policy' && e.agentId === 'agent-a')).toBe(true);
  });

  it('invalid rules are refused with the same message startup would give, and nothing changes', async () => {
    const { s, read, save } = setup();
    const { document, version } = await read();
    const bad = await save(edited(document, (a) => (a['agent-a']!.softLimitUsd = '999999')), version);
    expect(bad.status).toBe(400);
    expect(String(bad.body.error)).toMatch(/softLimitUsd: must not exceed dailyLimitUsd/);
    expect((await save('{ not json', version)).body.error).toMatch(/not valid JSON/);
    expect(((await s.send(SMALL)) as { result?: string }).result).toMatch(/^0x[0-9a-f]{64}$/);
    expect((await read()).version).toBe(version);
  });

  it('anything tied to keys or identity needs a restart', async () => {
    const { read, save } = setup();
    const { document, version } = await read();
    expect((await save(edited(document, (a) => (a['agent-a']!.agentAddress = TREASURY)), version)).body.error).toMatch(/agentAddress, signer or chainId needs a restart/);
    expect((await save(edited(document, (a) => delete a['agent-a']!.signer), version)).body.error).toMatch(/needs a restart/);
    expect((await save(edited(document, (a) => (a['agent-c'] = a['agent-b']!)), version)).body.error).toMatch(/adding or removing agents needs a restart/);
  });

  it("refuses to overwrite an edit made since the owner loaded the file", async () => {
    const { read, save } = setup();
    const { document, version } = await read();
    expect((await save(edited(document, (a) => (a['agent-b']!.softLimitUsd = '10')), version)).status).toBe(200);
    const stale = await save(edited(document, (a) => (a['agent-b']!.softLimitUsd = '20')), version);
    expect(stale.status).toBe(409);
    expect(stale.body.error).toMatch(/changed since you opened it/);
  });

  it('a read-only token can see the rules but not change them, approve, or freeze', async () => {
    const { s, read, save } = setup();
    const { version, document } = await read();
    const me = await s.adminJson('GET', '/admin/api/me', { token: VIEWER_TOKEN });
    expect(me.body).toEqual({ role: 'viewer', canEditRules: false });
    expect((await s.adminJson('GET', '/admin/api/policies', { token: VIEWER_TOKEN })).status).toBe(200);
    expect((await save(document, version, VIEWER_TOKEN)).status).toBe(403);
    expect((await s.adminJson('POST', '/admin/api/agents/agent-a/freeze', { token: VIEWER_TOKEN })).status).toBe(403);
    expect((await s.adminJson('GET', '/admin/api/me')).body).toEqual({ role: 'owner', canEditRules: true });
  });
});
