/** Activity export: every decision for audits, safe to open in a spreadsheet. */
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { csvCell, toCsv } from '../src/admin/activityExport.js';
import { ADMIN_TOKEN, buildStack, DRAIN, SMALL, transfer, TREASURY, usdc, VIEWER_TOKEN } from './helpers/stack.js';
import { client, mockUsdc } from './helpers/client.js';

const get = (s: ReturnType<typeof buildStack>, url: string, token = ADMIN_TOKEN) => {
  const u = new URL(url, 'http://x');
  return s.admin.handle({ method: 'GET', path: u.pathname, query: u.searchParams, header: (n) => (n.toLowerCase() === 'authorization' ? `Bearer ${token}` : undefined), body: '', clientIp: '127.0.0.1' });
};

describe('activity export', () => {
  it('downloads every decision with its reason as CSV', async () => {
    const s = buildStack();
    mockUsdc(s, 10_000_000_000n);
    await client(s).sendTransaction(SMALL);
    await client(s).sendTransaction(DRAIN);
    const res = (await get(s, '/admin/api/export?format=csv&days=7'))!;
    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toMatch(/^text\/csv/);
    expect(res.headers['content-disposition']).toMatch(/^attachment; filename="holdfast-activity-\d{4}-\d{2}-\d{2}\.csv"$/);
    const lines = String(res.body).trim().split('\r\n');
    expect(lines[0]).toBe('time,agent,type,verdict,method,title,reason,usd,tx_hash,approval_id,target');
    expect(lines.some((l) => l.includes(',ALLOW,'))).toBe(true);
    expect(lines.some((l) => l.includes(',REJECT,') && l.includes('not in allowedRecipients'))).toBe(true);
    // Oldest first, as an audit reads.
    expect(lines.findIndex((l) => l.includes(',ALLOW,'))).toBeLessThan(lines.findIndex((l) => l.includes(',REJECT,')));
  });

  it('offers JSON, filters by agent, lets a read-only token export and refuses bad input', async () => {
    const s = buildStack();
    mockUsdc(s, 10_000_000_000n);
    await client(s).sendTransaction(SMALL);
    const all = JSON.parse(String((await get(s, '/admin/api/export?format=json'))!.body));
    expect(all.events.length).toBeGreaterThan(0);
    expect(all.truncated).toBe(false);
    const other = JSON.parse(String((await get(s, '/admin/api/export?format=json&agent=agent-b'))!.body));
    expect(other.events).toEqual([]);
    expect((await get(s, '/admin/api/export', VIEWER_TOKEN))!.status).toBe(200);
    expect((await get(s, '/admin/api/export?format=xml'))!.status).toBe(400);
    expect((await get(s, '/admin/api/export?days=0'))!.status).toBe(400);
    expect((await get(s, '/admin/api/export?agent=../x'))!.status).toBe(400);
    expect((await get(s, '/admin/api/export', 'wrong-token-0123456789abcdef'))!.status).toBe(401);
  });

  it('keeps the most recent events when there are more than it returns', () => {
    const s = buildStack();
    for (let i = 0; i < 5; i++) s.audit.record({ agentId: 'agent-a', type: 'policy', title: `change ${i}` });
    expect(s.audit.since(0, { max: 3 }).map((e) => e.title)).toEqual(['change 2', 'change 3', 'change 4']);
  });

  it('never lets agent-chosen text run as a spreadsheet formula', () => {
    expect(csvCell('=HYPERLINK("http://evil","x")')).toBe(`"'=HYPERLINK(""http://evil"",""x"")"`);
    for (const lead of ['+', '-', '@', '\t', '\r']) expect(csvCell(`${lead}1`).replace(/^"/, '').startsWith("'")).toBe(true);
    expect(csvCell('a,b')).toBe('"a,b"');
    expect(csvCell(null)).toBe('');
    expect(csvCell(12.5)).toBe('12.5');
    expect(toCsv([])).toBe('time,agent,type,verdict,method,title,reason,usd,tx_hash,approval_id,target\r\n');
  });
});

describe('allow this payee', () => {
  const post = (s: ReturnType<typeof buildStack>, agent: string, body: string) =>
    s.admin.handle({ method: 'POST', path: `/admin/api/agents/${agent}/recipients`, query: new URLSearchParams(), header: (n) => (n.toLowerCase() === 'authorization' ? `Bearer ${ADMIN_TOKEN}` : undefined), body, clientIp: '127.0.0.1' });

  it('adds a refused payee, so the same payment goes through next time', async () => {
    const s = buildStack({ policyPath: join(mkdtempSync(join(tmpdir(), 'hf-payee-')), 'policies.json') });
    mockUsdc(s, 10_000_000_000n);
    const payee = '0x3333333333333333333333333333333333333333';
    const pay = { to: SMALL.to, data: transfer(payee as `0x${string}`, usdc(10)) };
    expect((await client(s).sendTransaction(pay)).status).toBe('blocked');
    const res = (await post(s, 'agent-a', JSON.stringify({ address: payee })))!;
    expect(JSON.parse(String(res.body))).toMatchObject({ added: true });
    expect((await client(s).sendTransaction(pay)).status).toBe('sent');
    expect(JSON.parse(String((await post(s, 'agent-a', JSON.stringify({ address: payee })))!.body))).toMatchObject({ added: false });
    const logged = s.audit.query({ filter: 'owner' }).find((e) => e.type === 'policy');
    expect(logged?.reason).toBe(`by dashboard owner, allowing payee ${payee}`);
  });

  it('refuses look-alikes of trusted addresses, the zero address, viewers and nonsense', async () => {
    const s = buildStack({ policyPath: join(mkdtempSync(join(tmpdir(), 'hf-payee-')), 'policies.json') });
    const lookalike = '0x2222a1b2c3d4e5f60718293a4b5c6d7e8f902222'; // the treasury's first and last four
    const res = (await post(s, 'agent-a', JSON.stringify({ address: lookalike })))!;
    expect(res.status).toBe(400);
    expect(JSON.parse(String(res.body)).error).toMatch(/address poisoning/);
    expect((await post(s, 'agent-a', JSON.stringify({ address: `0x${'0'.repeat(40)}` })))!.status).toBe(400);
    expect((await post(s, 'agent-a', '{"address":"0x12"}'))!.status).toBe(400);
    expect((await post(s, 'nobody', JSON.stringify({ address: TREASURY })))!.status).toBe(404);
    const viewer = await s.admin.handle({ method: 'POST', path: '/admin/api/agents/agent-a/recipients', query: new URLSearchParams(), header: (n) => (n.toLowerCase() === 'authorization' ? `Bearer ${VIEWER_TOKEN}` : undefined), body: JSON.stringify({ address: TREASURY }), clientIp: '127.0.0.1' });
    expect(viewer!.status).toBe(403);
  });
});
