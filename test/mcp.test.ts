/** The MCP server: protocol handshake, tool catalogue, and what the model is told for each outcome. */
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { VERSION } from '../src/version.js';
import { afterEach, describe, expect, it } from 'vitest';
import type { ApprovalQueue } from '../src/engine/approvalQueue.js';
import { privateKeyToAccount } from 'viem/accounts';
import { mandateText } from '../src/engine/mandates.js';
import { createMcpServer, describeOutcome, SUPPORTED_PROTOCOL_VERSIONS } from '../src/mcp/server.js';
import { client, mockUsdc } from './helpers/client.js';
import { ATTACKER, buildStack, TREASURY, USDC, usdc } from './helpers/stack.js';

const queues: ApprovalQueue[] = [];
afterEach(() => {
  for (const q of queues.splice(0)) q.dispose();
});
function setup(opts: Parameters<typeof buildStack>[0] = {}) {
  const s = buildStack(opts);
  queues.push(s.queue);
  mockUsdc(s, usdc(250));
  const server = createMcpServer(client(s));
  let id = 0;
  const rpc = async (method: string, params?: unknown) => server.handle({ jsonrpc: '2.0', id: ++id, method, ...(params === undefined ? {} : { params }) });
  const tool = async (name: string, args: Record<string, unknown> = {}) => {
    const reply = await rpc('tools/call', { name, arguments: args });
    return reply?.result as { content: { type: string; text: string }[]; structuredContent?: Record<string, unknown>; isError?: boolean };
  };
  return { s, server, rpc, tool };
}

describe('MCP protocol', () => {
  it('negotiates the protocol version and identifies itself', async () => {
    const { rpc } = setup();
    const init = await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
    expect(init?.result).toMatchObject({ protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'holdfast' } });
    expect(String((init?.result as { instructions: string }).instructions)).toMatch(/Never try to get around a block/);

    const future = await rpc('initialize', { protocolVersion: '2099-01-01' });
    expect(SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).toContain((future?.result as { protocolVersion: string }).protocolVersion);
  });

  it('answers ping, ignores notifications, and rejects unknown methods and malformed messages', async () => {
    const { server, rpc } = setup();
    expect(await rpc('ping')).toEqual({ jsonrpc: '2.0', id: 1, result: {} });
    expect(await server.handle({ jsonrpc: '2.0', method: 'notifications/initialized' })).toBeNull();
    expect((await rpc('resources/list'))?.error?.code).toBe(-32601);
    expect((await server.handle('nonsense'))?.error?.code).toBe(-32600);
    expect((await server.handle({ id: 9, method: 'ping' }))?.error?.code).toBe(-32600);
  });

  it('lists the wallet tools with schemas and honest annotations', async () => {
    const { rpc } = setup();
    const { tools } = (await rpc('tools/list'))?.result as { tools: { name: string; inputSchema: { type: string }; annotations: Record<string, boolean> }[] };
    expect(tools.map((t) => t.name)).toEqual(['wallet_address', 'get_balance', 'transfer_token', 'send_native', 'send_transaction', 'sign_typed_data', 'list_tasks', 'submit_signed_task', 'check_approval']);
    for (const t of tools) {
      expect(t.inputSchema.type).toBe('object');
      for (const hint of ['readOnlyHint', 'destructiveHint', 'idempotentHint', 'openWorldHint']) expect(typeof t.annotations[hint]).toBe('boolean');
    }
    const byName = Object.fromEntries(tools.map((t) => [t.name, t.annotations]));
    for (const read of ['wallet_address', 'get_balance', 'list_tasks', 'check_approval']) expect(byName[read]?.readOnlyHint).toBe(true);
    for (const write of ['transfer_token', 'send_native', 'send_transaction', 'sign_typed_data']) expect(byName[write]?.destructiveHint).toBe(true);
  });

  it('an unknown tool is a protocol error; bad arguments come back to the model as a tool error', async () => {
    const { rpc, tool } = setup();
    expect((await rpc('tools/call', { name: 'drain_wallet', arguments: {} }))?.error?.code).toBe(-32602);
    const bad = await tool('transfer_token', { token: USDC, to: 'alice', amount: '5' });
    expect(bad.isError).toBe(true);
    expect(bad.content[0]?.text).toMatch(/to must be a 0x address/);
    const extra = await tool('wallet_address', { privateKey: '0x1' });
    expect(extra.isError).toBe(true);
    expect(extra.content[0]?.text).toMatch(/Unexpected argument/);
  });
});

describe('MCP wallet tools', () => {
  it('wallet_address and get_balance read through Holdfast', async () => {
    const { s, tool } = setup();
    s.chain.balanceWei = 2n * 10n ** 17n;
    expect((await tool('wallet_address')).content[0]?.text).toBe('0x70997970C51812dc3A010C7d01b50e0d17dc79C8');
    expect((await tool('get_balance')).content[0]?.text).toBe('0.2 ETH');
    const token = await tool('get_balance', { token: USDC });
    expect(token.content[0]?.text).toBe('250 USDC');
    expect(token.structuredContent).toMatchObject({ asset: 'USDC', amount: '250' });
  });

  it('an allowed transfer is sent and the model gets the hash', async () => {
    const { s, tool } = setup();
    const res = await tool('transfer_token', { token: USDC, to: TREASURY, amount: '10' });
    expect(res.isError).toBeUndefined();
    expect(res.content[0]?.text).toMatch(/^Sent\. Transaction hash: 0x[0-9a-f]{64}$/);
    expect(s.chain.sent).toHaveLength(1);
  });

  it('a blocked transfer is an error result that tells the model not to work around it', async () => {
    const { s, tool } = setup();
    const res = await tool('transfer_token', { token: USDC, to: ATTACKER, amount: '10' });
    expect(res.isError).toBe(true);
    expect(res.content[0]?.text).toMatch(/^Blocked by Holdfast \(policy\): .+Nothing was signed or sent\. Do not try to work around this/);
    expect(res.structuredContent).toMatchObject({ status: 'blocked', verdict: 'REJECT' });
    expect(s.chain.sent).toHaveLength(0);
  });

  it('a held transfer says nothing was sent yet, and check_approval follows it through to the hash', async () => {
    const { s, tool } = setup();
    const held = await tool('transfer_token', { token: USDC, to: TREASURY, amount: '1000' });
    expect(held.isError).toBeUndefined();
    const text = held.content[0]?.text ?? '';
    expect(text).toMatch(/^Waiting for the owner's approval: Soft limit exceeded/);
    expect(text).toMatch(/Nothing has been sent yet\. Call check_approval later.+do not resubmit it/);
    const approvalId = String(held.structuredContent?.approvalId);

    expect((await tool('check_approval', { approvalId })).content[0]?.text).toMatch(/Still waiting for the owner/);
    await s.approvals.approve(approvalId, '1001');
    const done = await tool('check_approval', { approvalId });
    expect(done.content[0]?.text).toMatch(/^Approved by the owner and sent\. Result: 0x[0-9a-f]{64}$/);
    expect(s.chain.sent).toHaveLength(1);
  });

  it('send_native converts ETH amounts exactly; send_transaction validates calldata', async () => {
    const { s, tool } = setup();
    const res = await tool('send_native', { to: TREASURY, amount: '0.01' });
    expect(res.content[0]?.text).toMatch(/^Sent\./);
    expect(s.chain.sent).toHaveLength(1);
    const bad = await tool('send_transaction', { to: USDC, data: 'a9059cbb' });
    expect(bad.isError).toBe(true);
    expect(bad.content[0]?.text).toMatch(/data must be 0x-prefixed hex/);
  });

  it('a frozen agent is told it is blocked, for every write tool', async () => {
    const { s, tool } = setup();
    await s.breaker.freeze('agent-a', 'owner', 'incident');
    for (const [name, args] of [
      ['transfer_token', { token: USDC, to: TREASURY, amount: '1' }],
      ['send_native', { to: TREASURY, amount: '0.001' }],
      ['send_transaction', { to: USDC, data: '0x' }],
    ] as const) {
      const res = await tool(name, args);
      expect(res.isError).toBe(true);
      expect(res.content[0]?.text).toMatch(/^Blocked by Holdfast \(critical\): .*frozen/);
    }
    expect(s.chain.sent).toHaveLength(0);
  });

  it('describes held changes with amounts and counterparties', () => {
    const res = describeOutcome({
      status: 'held',
      approvalId: '00000000-0000-4000-8000-000000000000',
      expiresAt: '2026-12-05T10:00:00.000Z',
      reason: 'Soft limit exceeded',
      ownerNotified: true,
      simulatedChanges: [{ asset: 'USDC', delta: '-1000', usdValue: -1000, counterparty: TREASURY }],
    });
    expect(res.content[0]?.text).toMatch(/The owner has been notified\. Simulated changes: -1000 USDC \(\$1000\.00\) → 0x2222/);
  });
});

describe('MCP tasks', () => {
  const ISSUER = privateKeyToAccount('0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba');
  const required = () => setup({ policy: { mandates: { mode: 'required', issuers: [ISSUER.address] } } });

  it('tells the model it has no task, then lists the one the owner gave', async () => {
    const { s, tool } = required();
    expect((await tool('list_tasks')).content[0]?.text).toMatch(/no active tasks, so every transaction will be refused/);
    const blocked = await tool('transfer_token', { token: USDC, to: TREASURY, amount: '10' });
    expect(blocked.isError).toBe(true);
    expect(blocked.content[0]?.text).toMatch(/only does what the owner has asked for\. Call list_tasks/);

    const made = await s.adminJson('POST', '/admin/api/agents/agent-a/mandates', { body: JSON.stringify({ task: 'Refund order 1881', allow: [{ pay: { to: TREASURY, token: 'USDC', max: '25' } }], expiresIn: '1h' }) });
    expect(made.body).toMatchObject({ status: 'active' });
    const listed = await tool('list_tasks');
    expect(listed.content[0]?.text).toMatch(/^Mode: required\. Active tasks:\n- "Refund order 1881" \(id m-[0-9a-f-]+\): 1 of 1 use\(s\) left, 25 USDC left to pay; expires /);
    expect((await tool('transfer_token', { token: USDC, to: TREASURY, amount: '25' })).content[0]?.text).toMatch(/^Sent\./);
  });

  it('hands in a task the owner signed, and refuses one it was not', async () => {
    const { tool } = required();
    const mandate = { id: 'refund-1881', agentId: 'agent-a', task: 'Refund order 1881', allow: [{ pay: { to: TREASURY, token: 'USDC', max: '25' } }], expiresAt: Math.floor(Date.now() / 1000) + 3600 };
    const signature = await ISSUER.signMessage({ message: mandateText(mandate) });
    const forged = await tool('submit_signed_task', { mandate: { ...mandate, allow: [{ pay: { to: ATTACKER, token: 'USDC', max: '25' } }] }, signature });
    expect(forged.isError).toBe(true);
    expect(forged.content[0]?.text).toMatch(/not in mandates.issuers/);
    const ok = await tool('submit_signed_task', { mandate, signature });
    expect(ok.content[0]?.text).toMatch(/^Accepted: "Refund order 1881" \(id refund-1881\)/);
  });

  it('says when tasks are not used', async () => {
    const { tool } = setup();
    expect((await tool('list_tasks')).content[0]?.text).toMatch(/not used for this wallet/);
  });
});

describe('holdfast-mcp over stdio', () => {
  it('speaks newline-delimited JSON-RPC on stdout and logs only to stderr', async () => {
    const entry = fileURLToPath(new URL('../src/mcp/stdio.ts', import.meta.url));
    const child = spawn(process.execPath, ['--import', 'tsx', entry], {
      env: { ...process.env, HOLDFAST_URL: 'http://127.0.0.1:9/v1/rpc/agent-a' },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d: Buffer) => (stdout += d.toString()));
    child.stderr.on('data', (d: Buffer) => (stderr += d.toString()));
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } })}\n`);
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);
    child.stdin.write('not json\n');
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' })}\n`);
    // Port 9 refuses connections: the tool call must come back as a tool error, not crash the server.
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'wallet_address', arguments: {} } })}\n`);
    child.stdin.end();
    const code = await new Promise<number | null>((resolve) => child.on('close', resolve));

    expect(code).toBe(0);
    const lines = stdout.trim().split('\n').map((l) => JSON.parse(l) as { id: number | null; result?: Record<string, unknown>; error?: { code: number } });
    expect(lines).toHaveLength(4);
    const byId = new Map(lines.map((l) => [l.id, l]));
    expect(byId.get(1)?.result).toMatchObject({ serverInfo: { name: 'holdfast' } });
    expect(byId.get(null)?.error?.code).toBe(-32700);
    expect((byId.get(2)?.result as { tools: unknown[] }).tools).toHaveLength(9);
    expect(byId.get(3)?.result).toMatchObject({ isError: true });
    expect(JSON.stringify(byId.get(3))).toMatch(/unreachable/);
    expect(stderr).toContain(`[holdfast-mcp] v${VERSION} ready`);
  });

  it('refuses to start without HOLDFAST_URL', async () => {
    const entry = fileURLToPath(new URL('../src/mcp/stdio.ts', import.meta.url));
    const env = { ...process.env };
    delete env.HOLDFAST_URL;
    const child = spawn(process.execPath, ['--import', 'tsx', entry], { env, stdio: ['pipe', 'pipe', 'pipe'] });
    let stderr = '';
    child.stderr.on('data', (d: Buffer) => (stderr += d.toString()));
    const code = await new Promise<number | null>((resolve) => child.on('close', resolve));
    expect(code).toBe(2);
    expect(stderr).toMatch(/HOLDFAST_URL is not set/);
  });
});
