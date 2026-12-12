/**
 * Mandates end to end: the owner gives a task through the admin API (or signs one), the agent
 * reads it and acts within it, and nothing else gets signed. Uses the full stack: SQLite, the RPC
 * handler with a firewall-held key, the admin API.
 */
import type { Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { describe, expect, it } from 'vitest';
import { mandateText } from '../src/engine/mandates.js';
import { SqliteMandateStore } from '../src/store/mandateStore.js';
import { buildStack, TREASURY, USDC, VIEWER_TOKEN, transfer, usdc } from './helpers/stack.js';

const ISSUER = privateKeyToAccount('0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba');
const NOW = Date.parse('2026-12-07T12:00:00Z');

const stack = (mode = 'required') => buildStack({ now: () => NOW, policy: { mandates: { mode, issuers: [ISSUER.address] } } });
const task = { task: 'Pay invoice 42 to Treasury', allow: [{ pay: { to: TREASURY, token: 'USDC', max: '50' } }], expiresIn: 3600 };
const errorOf = (r: unknown): string => JSON.stringify((r as { error?: unknown }).error ?? null);

describe('the owner gives a task, the agent works inside it', () => {
  it('creates, lists and enforces a task from the admin API', async () => {
    const s = stack();
    const created = await s.adminJson('POST', '/admin/api/agents/agent-a/mandates', { body: JSON.stringify(task) });
    expect(created.status).toBe(201);
    expect(created.body).toMatchObject({ task: 'Pay invoice 42 to Treasury', status: 'active', uses: 1, used: 0 });

    const listed = await s.adminJson('GET', '/admin/api/agents/agent-a/mandates', { token: VIEWER_TOKEN });
    expect(listed.body.mode).toBe('required');
    expect((listed.body.mandates as unknown[]).length).toBe(1);

    const tooMuch = await s.send({ to: USDC, data: transfer(TREASURY, usdc(400)) });
    expect(errorOf(tooMuch)).toMatch(/paying 400 USDC .* is not part of .*Pay invoice 42 to Treasury/);
    const right = await s.send({ to: USDC, data: transfer(TREASURY, usdc(50)) });
    expect('result' in right).toBe(true);
    const again = await s.send({ to: USDC, data: transfer(TREASURY, usdc(50)) });
    expect(errorOf(again)).toMatch(/no active mandate/);

    const after = await s.adminJson('GET', '/admin/api/agents/agent-a/mandates');
    expect((after.body.mandates as Record<string, unknown>[])[0]).toMatchObject({ status: 'used', used: 1, spentUsd: 50 });
    const titles = s.audit.query({ agentId: 'agent-a', limit: 10 }).map((e) => e.title);
    expect(titles).toContain('New task: Pay invoice 42 to Treasury');
    expect(titles.some((t) => /· task: Pay invoice 42 to Treasury/.test(t))).toBe(true);
    const owner = s.audit.query({ agentId: 'agent-a', filter: 'owner', limit: 10 }).map((e) => e.title);
    expect(owner).toEqual(['New task: Pay invoice 42 to Treasury']);
  });

  it('only the owner token creates or revokes tasks, and bad tasks are explained', async () => {
    const s = stack();
    expect((await s.adminJson('POST', '/admin/api/agents/agent-a/mandates', { token: VIEWER_TOKEN, body: JSON.stringify(task) })).status).toBe(403);
    const bad = await s.adminJson('POST', '/admin/api/agents/agent-a/mandates', { body: JSON.stringify({ ...task, allow: [{ pay: { to: TREASURY, token: 'DOGE', max: '1' } }] }) });
    expect(bad.status).toBe(400);
    expect(String(bad.body.error)).toMatch(/unknown token "DOGE"/);
    expect((await s.adminJson('POST', '/admin/api/agents/nobody/mandates', { body: JSON.stringify(task) })).status).toBe(404);
  });

  it('revoking a task stops it at once', async () => {
    const s = stack();
    const created = await s.adminJson('POST', '/admin/api/agents/agent-a/mandates', { body: JSON.stringify(task) });
    const revoked = await s.adminJson('POST', `/admin/api/agents/agent-a/mandates/${String(created.body.id)}/revoke`);
    expect(revoked.body).toEqual({ revoked: true });
    expect(s.audit.query({ agentId: 'agent-a', filter: 'owner' })[0]!.title).toBe('Task revoked: Pay invoice 42 to Treasury');
    expect(errorOf(await s.send({ to: USDC, data: transfer(TREASURY, usdc(50)) }))).toMatch(/no active mandate/);
  });

  it('refuses to create tasks for an agent with mandates off', async () => {
    const s = stack('off');
    const r = await s.adminJson('POST', '/admin/api/agents/agent-a/mandates', { body: JSON.stringify(task) });
    expect(r.status).toBe(409);
  });
});

describe('the agent reads its tasks and hands in signed ones', () => {
  const signedTask = { id: 'invoice-42', agentId: 'agent-a', ...task, expiresIn: undefined, expiresAt: NOW / 1000 + 3600 };
  delete (signedTask as Record<string, unknown>).expiresIn;

  it('lists active tasks with holdfast_mandates', async () => {
    const s = stack();
    await s.adminJson('POST', '/admin/api/agents/agent-a/mandates', { body: JSON.stringify(task) });
    const r = (await s.call('holdfast_mandates', [])) as { result: { mode: string; mandates: Record<string, unknown>[] } };
    expect(r.result.mode).toBe('required');
    expect(r.result.mandates[0]).toMatchObject({ task: 'Pay invoice 42 to Treasury', remaining: ['50 USDC left to pay'] });
  });

  it('accepts a task the owner signed, once', async () => {
    const s = stack();
    const signature = await ISSUER.signMessage({ message: mandateText(signedTask) });
    const ok = (await s.call('holdfast_submitMandate', [{ mandate: signedTask, signature }])) as { result: Record<string, unknown> };
    expect(ok.result).toMatchObject({ id: 'invoice-42', issuedBy: ISSUER.address.toLowerCase() });
    expect(errorOf(await s.call('holdfast_submitMandate', [{ mandate: signedTask, signature }]))).toMatch(/already exists/);
    expect('result' in (await s.send({ to: USDC, data: transfer(TREASURY, usdc(50)) }))).toBe(true);
  });

  it('refuses a task the agent wrote itself or changed', async () => {
    const s = stack();
    const signature = await ISSUER.signMessage({ message: mandateText(signedTask) });
    const bigger = { ...signedTask, id: 'invoice-43', allow: [{ pay: { to: TREASURY, token: 'USDC', max: '450' } }] };
    expect(errorOf(await s.call('holdfast_submitMandate', [{ mandate: bigger, signature }]))).toMatch(/not in mandates.issuers/);
    const selfSigned = await privateKeyToAccount('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d').signMessage({ message: mandateText(bigger) });
    expect(errorOf(await s.call('holdfast_submitMandate', [{ mandate: bigger, signature: selfSigned as Hex }]))).toMatch(/not in mandates.issuers/);
    expect(errorOf(await s.call('holdfast_submitMandate', [{ mandate: bigger }]))).toMatch(/expects \[\{ mandate, signature \}\]/);
  });
});

describe('the owner sees what a held request does', () => {
  it('describes it in plain words and says whether a task covers it', async () => {
    const s = stack('optional');
    await s.send({ to: USDC, data: transfer(TREASURY, usdc(600)) });
    const [held] = s.queue.pending();
    expect(held!.summary).toEqual([`Pays 600 USDC to ${TREASURY}`]);
    expect(held!.taskNote).toBe("Not part of any task you've given this agent");
    const view = await s.adminJson('GET', '/admin/api/approvals');
    expect((view.body.pending as Record<string, unknown>[])[0]).toMatchObject({ summary: [`Pays 600 USDC to ${TREASURY}`], taskNote: "Not part of any task you've given this agent" });
  });
});

describe('tasks survive a restart', () => {
  it('keeps mandates and their use in the database', async () => {
    const s = stack();
    await s.adminJson('POST', '/admin/api/agents/agent-a/mandates', { body: JSON.stringify({ ...task, uses: 2, allow: [{ pay: { to: TREASURY, token: 'USDC', max: '50' } }] }) });
    expect('result' in (await s.send({ to: USDC, data: transfer(TREASURY, usdc(30)) }))).toBe(true);
    const reopened = new SqliteMandateStore(s.db);
    const [state] = reopened.all('agent-a');
    expect(state!.usage.uses).toBe(1);
    expect(state!.usage.spent[0]).toBe(30_000_000n);
    expect(state!.mandate.actions[0]).toMatchObject({ type: 'pay', max: 50_000_000n });
    expect(reopened.consume(state!.mandate.id, [30_000_000n], 0n, NOW)).toBe(false); // 30 + 30 > 50
    expect(reopened.consume(state!.mandate.id, [20_000_000n], 0n, NOW)).toBe(true);
    expect(reopened.consume(state!.mandate.id, [0n], 0n, NOW)).toBe(false); // both uses gone
  });
});
