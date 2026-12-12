import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { encodeFunctionData, type Address, type Hex } from 'viem';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ERC20_ABI } from '../src/engine/abis.js';
import { APPROVAL_TTL_MS, ApprovalQueue, type HoldInput } from '../src/engine/approvalQueue.js';
import { ApprovalService } from '../src/engine/approvalService.js';
import { FileCircuitBreaker, InMemoryCircuitBreaker } from '../src/engine/circuitBreaker.js';
import { parsePolicyConfig } from '../src/engine/config.js';
import { PolicyEngine, type PolicyResult, type Verdict } from '../src/engine/policyEngine.js';
import { InMemorySpendStore, SPEND_WINDOW_MS } from '../src/engine/spendStore.js';
import type { SimulationReport, SimulationSummaryEntry } from '../src/engine/types.js';
import type { DecodedTransaction } from '../src/interceptors/sendRawTransaction.js';
import { HELD_FOR_APPROVAL_CODE, PROXY_ERROR_CODE, type JsonRpcFailure, type JsonRpcRequest, type JsonRpcResponse } from '../src/jsonrpc.js';
import {
  approvalKeyboard,
  createTelegramHandlers,
  escapeMarkdown,
  formatApprovalCard,
  TelegramNotifier,
  type InlineKeyboardMarkup,
  type TelegramTransport,
} from '../src/notifications/telegram.js';
import { createRpcHandler, FROZEN_MESSAGE } from '../src/rpcHandler.js';

// ───────────────────────────── fixtures ─────────────────────────────

const OWNER = '1001';
const DEFAULT_OWNER = '2002';
const INTRUDER = '666';

const AGENT: Address = '0x1111111111111111111111111111111111111111';
const TREASURY: Address = '0x2222222222222222222222222222222222222222';
const USDC: Address = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const TX_HASH: Hex = `0x${'ab'.repeat(32)}`;
const RAW: Hex = '0x02f86b0180843b9aca00850ba43b7400825208942222222222222222222222222222222222222222';

function policy(extra: Record<string, unknown>) {
  return {
    chainId: 1,
    agentAddress: AGENT,
    allowedContracts: [USDC, TREASURY],
    whitelistedSpenders: [],
    allowedRecipients: [TREASURY],
    nativeUsdPrice: '3000',
    tokens: { [USDC]: { standard: 'erc20', symbol: 'USDC', decimals: 6, priceUsd: '1' } },
    maxSingleApprovalUsd: 1000,
    softLimitUsd: 1500,
    dailyLimitUsd: 2000,
    ...extra,
  };
}

const CONFIG = parsePolicyConfig({
  agents: { 'agent-a': policy({ ownerTelegramId: OWNER }), 'agent-b': policy({}) },
});

const SOFT_LIMIT = {
  rule: 'softLimit',
  verdict: 'REQUIRE_HUMAN_APPROVAL',
  message: 'transaction value $600 exceeds soft limit $500',
} as const;

const USDC_OUT: SimulationSummaryEntry = {
  asset: 'USDC',
  token: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
  standard: 'erc20',
  delta: '-600',
  rawDelta: '-600000000',
  usdValue: -600,
  counterparty: '0x2222222222222222222222222222222222222222',
};

const SIM_REPORT: SimulationReport = {
  provider: 'rpc:eth_simulateV1',
  status: 'success',
  revertReason: null,
  usdOut: 600,
  usdIn: 0,
  netLossUsd: null,
  lossBps: null,
  isTrade: false,
};

class FakeTransport implements TelegramTransport {
  readonly sent: { chatId: string; text: string; keyboard: InlineKeyboardMarkup | undefined }[] = [];
  readonly edits: { chatId: string; messageId: number; text: string }[] = [];
  private nextId = 100;
  async send(chatId: string, text: string, keyboard?: InlineKeyboardMarkup) {
    this.sent.push({ chatId, text, keyboard });
    return { messageId: this.nextId++ };
  }
  async edit(chatId: string, messageId: number, text: string) {
    this.edits.push({ chatId, messageId, text });
  }
}

let clock: number;
const queues: ApprovalQueue[] = [];

beforeEach(() => {
  clock = 1_765_000_000_000;
});
afterEach(() => {
  for (const q of queues.splice(0)) q.dispose();
});

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function harness(opts: { forward?: (req: JsonRpcRequest) => JsonRpcResponse; ttlMs?: number; headless?: boolean } = {}) {
  const store = new InMemorySpendStore();
  const engine = new PolicyEngine({ config: CONFIG, spendStore: store, now: () => clock });
  const queue = new ApprovalQueue({ now: () => clock, ...(opts.ttlMs ? { ttlMs: opts.ttlMs } : {}) });
  queues.push(queue);
  const breaker = new InMemoryCircuitBreaker(() => clock);
  const broadcasts: JsonRpcRequest[] = [];
  const transport = new FakeTransport();
  const approvals = new ApprovalService({
    queue,
    breaker,
    spend: engine,
    forward: async (req) => {
      broadcasts.push(req);
      await sleep(5); // a real network hop, so concurrent clicks genuinely interleave
      return opts.forward ? opts.forward(req) : { jsonrpc: '2.0', id: req.id, result: TX_HASH };
    },
    notifier: opts.headless ? null : new TelegramNotifier(transport),
    ownerIdFor: (id) => (CONFIG.has(id) ? (CONFIG.get(id)!.ownerTelegramId ?? DEFAULT_OWNER) : null),
  });
  return { store, engine, queue, breaker, broadcasts, transport, approvals, telegram: createTelegramHandlers(approvals) };
}
type Harness = ReturnType<typeof harness>;

function holdTx(h: Harness, overrides: Partial<Omit<HoldInput, 'ownerId' | 'reason'>> = {}) {
  return h.approvals.hold({
    agentId: 'agent-a',
    chainId: 1,
    kind: 'transaction',
    request: { jsonrpc: '2.0', id: 42, method: 'eth_sendRawTransaction', params: [RAW] },
    txHash: TX_HASH,
    dedupeKey: TX_HASH,
    from: AGENT,
    target: USDC,
    calls: ['erc20.transfer'],
    findings: [SOFT_LIMIT],
    txUsd: 600,
    simulationSummary: [USDC_OUT],
    simulation: SIM_REPORT,
    ...overrides,
  });
}

async function click(h: Harness, actorId: string | undefined, data: string) {
  const answers: { text: string; alert: boolean }[] = [];
  await h.telegram.onCallback({ actorId, data, answer: async (text, alert) => void answers.push({ text, alert }) });
  return answers[0]!;
}

async function command(h: Harness, actorId: string | undefined, args: string) {
  const replies: string[] = [];
  await h.telegram.onUnfreeze({ actorId, args, reply: async (text) => void replies.push(text) });
  return replies[0]!;
}

const usdcTotal = (h: Harness, agentId = 'agent-a') => h.store.getWindowTotal(agentId, clock, SPEND_WINDOW_MS);

// ───────────────────────────── RPC pipeline ─────────────────────────────

const DECODED: DecodedTransaction = {
  kind: 'transaction',
  hash: TX_HASH,
  type: 'eip1559',
  from: AGENT,
  to: USDC,
  value: 0n,
  data: '0x',
  chainId: 1,
  nonce: 0,
  gas: 21_000n,
  maxFeePerGas: 1n,
  maxPriorityFeePerGas: 1n,
  gasPrice: null,
  raw: RAW,
};

function verdict(v: Verdict): PolicyResult {
  const finding =
    v === 'REQUIRE_HUMAN_APPROVAL'
      ? [SOFT_LIMIT]
      : v === 'ALLOW'
        ? []
        : [{ rule: v === 'REJECT' ? ('recipient' as const) : ('unauthorizedRecipient' as const), verdict: v, message: 'nope' }];
  return { verdict: v, findings: [...finding], calls: ['erc20.transfer'], txUsd: 600, dailyTotalUsd: 0, simulationSummary: [USDC_OUT], simulation: SIM_REPORT };
}

function rpcFor(h: Harness, v: Verdict = 'REQUIRE_HUMAN_APPROVAL') {
  const upstream: JsonRpcRequest[] = [];
  const evaluations: unknown[] = [];
  const rpc = createRpcHandler({
    evaluatePolicy: async (r) => {
      evaluations.push(r);
      return verdict(v);
    },
    forward: async (req) => {
      upstream.push(req);
      return { jsonrpc: '2.0', id: req.id, result: '0x10' };
    },
    breaker: h.breaker,
    approvals: h.approvals,
    maxBatchSize: 10,
    decodeTransaction: async () => DECODED,
  });
  const send = async (agentId: string, method = 'eth_sendRawTransaction', id: number | string = 9) =>
    (await rpc.handle({ jsonrpc: '2.0', id, method, params: method === 'eth_sendRawTransaction' ? [RAW] : [] }, agentId)) as JsonRpcResponse;
  return { rpc, send, upstream, evaluations };
}

describe('holding REQUIRE_HUMAN_APPROVAL requests', () => {
  it('returns -32001 "Held for human approval" with approvalId, expiry, reason and simulated changes', async () => {
    const h = harness();
    const res = (await rpcFor(h).send('agent-a')) as JsonRpcFailure;

    expect(res.error.code).toBe(HELD_FOR_APPROVAL_CODE);
    expect(res.error.message).toBe('Held for human approval');
    const data = res.error.data as Record<string, unknown>;
    expect(data).toMatchObject({
      expiresAt: new Date(clock + APPROVAL_TTL_MS).toISOString(),
      reason: 'Soft limit exceeded: transaction value $600 exceeds soft limit $500',
      simulationSummary: [USDC_OUT],
      notified: true,
    });
    const approvalId = data.approvalId as string;
    expect(h.approvals.statusFor('agent-a', approvalId)).toMatchObject({ status: 'pending', txHash: TX_HASH });
    expect(h.transport.sent).toHaveLength(1);
    expect(h.transport.sent[0]).toMatchObject({ chatId: OWNER, keyboard: approvalKeyboard(approvalId) });
  });

  it('a retried signed tx maps to the same approval and does not spam the owner', async () => {
    const h = harness();
    const { send } = rpcFor(h);
    const a = (await send('agent-a')) as JsonRpcFailure;
    const b = (await send('agent-a')) as JsonRpcFailure;
    expect((b.error.data as { approvalId: string }).approvalId).toBe((a.error.data as { approvalId: string }).approvalId);
    expect(h.transport.sent).toHaveLength(1);
  });

  for (const final of ['REJECT', 'BLOCK_CRITICAL'] as const) {
    it(`never queues ${final}`, async () => {
      const h = harness();
      const res = (await rpcFor(h, final).send('agent-a')) as JsonRpcFailure;
      expect(res.error.code).toBe(PROXY_ERROR_CODE);
      expect(h.queue.pendingFor('agent-a')).toHaveLength(0);
      expect(h.transport.sent).toHaveLength(0);
    });
  }

  it('still holds in headless mode (no bot token) and says nobody was notified', async () => {
    const h = harness({ headless: true });
    const res = (await rpcFor(h).send('agent-a')) as JsonRpcFailure;
    expect(res.error.code).toBe(HELD_FOR_APPROVAL_CODE);
    expect((res.error.data as { notified: boolean }).notified).toBe(false);
  });

  it('agents can only read the status of their own approvals', async () => {
    const h = harness();
    const { approval } = await holdTx(h);
    expect(h.approvals.statusFor('agent-a', approval.approvalId)).toMatchObject({ status: 'pending' });
    expect(h.approvals.statusFor('agent-b', approval.approvalId)).toBeNull();
  });
});

// ───────────────────────────── expiry ─────────────────────────────

describe('approval expiry', () => {
  it('refuses to broadcast after the 5-minute window', async () => {
    const h = harness();
    const { approval } = await holdTx(h);
    clock += APPROVAL_TTL_MS;

    const answer = await click(h, OWNER, `approve:${approval.approvalId}`);
    expect(answer).toEqual({ text: 'This approval has expired; nothing was broadcast', alert: true });
    expect(h.broadcasts).toHaveLength(0);
    expect(await usdcTotal(h)).toBe(0n);
    expect(h.approvals.statusFor('agent-a', approval.approvalId)?.status).toBe('expired');
    await sleep(0);
    expect(h.transport.edits.at(-1)?.text).toMatch(/Expired/);
  });

  it('still accepts a click 1 ms before expiry', async () => {
    const h = harness();
    const { approval } = await holdTx(h);
    clock += APPROVAL_TTL_MS - 1;
    expect((await click(h, OWNER, `approve:${approval.approvalId}`)).alert).toBe(false);
    expect(h.broadcasts).toHaveLength(1);
  });

  it('expires on its own timer and updates the Telegram card without any click', async () => {
    const h = harness({ ttlMs: 20 });
    const { approval } = await holdTx(h);
    await sleep(60);
    expect(approval.status).toBe('expired');
    expect(h.transport.edits).toHaveLength(1);
    expect(h.transport.edits[0]?.text).toMatch(/Expired.*Nothing was broadcast/s);
  });
});

// ───────────────────────────── authorization ─────────────────────────────

describe('unauthorized Telegram users', () => {
  it('ignores an Approve click from anyone but the owner', async () => {
    const h = harness();
    const { approval } = await holdTx(h);
    expect(await click(h, INTRUDER, `approve:${approval.approvalId}`)).toEqual({ text: '⛔ Not authorized', alert: true });
    expect(approval.status).toBe('pending');
    expect(h.broadcasts).toHaveLength(0);
    expect(h.transport.edits).toHaveLength(0);
  });

  it('ignores a Reject click from anyone but the owner (cannot freeze someone else\'s agent)', async () => {
    const h = harness();
    const { approval } = await holdTx(h);
    await click(h, INTRUDER, `reject:${approval.approvalId}`);
    expect(await h.breaker.isFrozen('agent-a')).toBeNull();
    expect(approval.status).toBe('pending');
  });

  it('rejects clicks with no sender', async () => {
    const h = harness();
    const { approval } = await holdTx(h);
    expect((await click(h, undefined, `approve:${approval.approvalId}`)).text).toBe('⛔ Not authorized');
  });

  it('re-checks the owner inside the service too (defense in depth)', async () => {
    const h = harness();
    const { approval } = await holdTx(h);
    expect(await h.approvals.approve(approval.approvalId, INTRUDER)).toMatchObject({ ok: false, code: 'unauthorized' });
    expect(h.broadcasts).toHaveLength(0);
  });

  it('uses the per-agent owner override, falling back to OWNER_TELEGRAM_ID', async () => {
    const h = harness();
    const { approval } = await holdTx(h, { agentId: 'agent-b' });
    expect(h.transport.sent[0]?.chatId).toBe(DEFAULT_OWNER);
    expect((await click(h, OWNER, `approve:${approval.approvalId}`)).text).toBe('⛔ Not authorized'); // agent-a's owner
    expect((await click(h, DEFAULT_OWNER, `approve:${approval.approvalId}`)).alert).toBe(false);
  });

  it('answers malformed callback data without doing anything', async () => {
    const h = harness();
    expect((await click(h, OWNER, 'approve:not-a-uuid')).text).toBe('Unknown action');
  });
});

// ───────────────────────────── idempotency ─────────────────────────────

describe('idempotent double-click', () => {
  it('two simultaneous Approve clicks broadcast exactly once', async () => {
    const h = harness();
    const { approval } = await holdTx(h);
    const [a, b] = await Promise.all([click(h, OWNER, `approve:${approval.approvalId}`), click(h, OWNER, `approve:${approval.approvalId}`)]);

    expect(h.broadcasts).toHaveLength(1);
    expect([a.text, b.text].sort()).toEqual([`✅ Broadcast: ${TX_HASH}`, 'Already handled (processing)'].sort());
    expect(await usdcTotal(h)).toBe(600_000_000n); // recorded once
  });

  it('a later click on a resolved card is a no-op', async () => {
    const h = harness();
    const { approval } = await holdTx(h);
    await click(h, OWNER, `approve:${approval.approvalId}`);
    expect((await click(h, OWNER, `approve:${approval.approvalId}`)).text).toBe('Already handled (broadcast)');
    expect(h.broadcasts).toHaveLength(1);
  });

  it('Reject after Approve cannot freeze the agent or undo the broadcast', async () => {
    const h = harness();
    const { approval } = await holdTx(h);
    await click(h, OWNER, `approve:${approval.approvalId}`);
    expect((await click(h, OWNER, `reject:${approval.approvalId}`)).text).toBe('Already handled (broadcast)');
    expect(await h.breaker.isFrozen('agent-a')).toBeNull();
  });
});

// ───────────────────────────── spend recording ─────────────────────────────

describe('spend budget on approval', () => {
  const pay = (dollars: number) =>
    ({
      kind: 'transaction',
      agentId: 'agent-a',
      from: AGENT,
      to: USDC,
      value: 0n,
      chainId: 1,
      data: encodeFunctionData({ abi: ERC20_ABI, functionName: 'transfer', args: [TREASURY, BigInt(dollars * 1e6)] }),
    }) as const;

  it('counts an approved $600 toward the rolling 24h cap', async () => {
    const control = harness();
    expect((await control.engine.evaluate(pay(1500))).verdict).toBe('ALLOW'); // $1500 alone fits a $2000 cap

    const h = harness();
    const { approval } = await holdTx(h);
    await click(h, OWNER, `approve:${approval.approvalId}`);
    expect(await usdcTotal(h)).toBe(600_000_000n);

    const next = await h.engine.evaluate(pay(1500)); // 600 + 1500 > 2000
    expect(next.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(next.findings.map((f) => f.rule)).toEqual(['dailyLimit']);
  });

  it('records nothing on Reject or expiry', async () => {
    const h = harness();
    const rejected = await holdTx(h);
    await click(h, OWNER, `reject:${rejected.approval.approvalId}`);
    const expired = await holdTx(h, { agentId: 'agent-b', txHash: `0x${'cd'.repeat(32)}`, dedupeKey: 'b' });
    clock += APPROVAL_TTL_MS;
    await click(h, DEFAULT_OWNER, `approve:${expired.approval.approvalId}`);
    expect(await usdcTotal(h, 'agent-a')).toBe(0n);
    expect(await usdcTotal(h, 'agent-b')).toBe(0n);
  });

  it('does not count signatures as spend, and returns the signature on the card', async () => {
    const h = harness({ forward: (req) => ({ jsonrpc: '2.0', id: req.id, result: '0x5167' }) });
    const { approval } = await holdTx(h, {
      kind: 'typedData',
      request: { jsonrpc: '2.0', id: 1, method: 'eth_signTypedData_v4', params: [AGENT, '{}'] },
      txHash: null,
      dedupeKey: 'typed:1',
      txUsd: null,
      simulation: null,
      simulationSummary: [],
      findings: [{ rule: 'typedData', verdict: 'REQUIRE_HUMAN_APPROVAL', message: 'typed data "Order" is not allowlisted' }],
    });
    await click(h, OWNER, `approve:${approval.approvalId}`);
    expect(h.broadcasts[0]?.method).toBe('eth_signTypedData_v4');
    expect(await usdcTotal(h)).toBe(0n);
    expect(h.transport.edits.at(-1)?.text).toMatch(/Approved and signed/);
  });

  it('reports an upstream refusal on the card and keeps the spend reserved (conservative)', async () => {
    const h = harness({ forward: (req) => ({ jsonrpc: '2.0', id: req.id, error: { code: -32000, message: 'nonce too low' } }) });
    const { approval } = await holdTx(h);
    const answer = await click(h, OWNER, `approve:${approval.approvalId}`);
    expect(answer).toEqual({ text: 'Broadcast failed: nonce too low', alert: true });
    expect(approval.status).toBe('failed');
    expect(h.transport.edits.at(-1)?.text).toMatch(/upstream refused it:\* nonce too low/);
    expect(await usdcTotal(h)).toBe(600_000_000n);
  });
});

// ───────────────────────────── circuit breaker ─────────────────────────────

describe('agent freeze / unfreeze', () => {
  it('Reject freezes the agent: every later call fails with BLOCK_CRITICAL, reads included', async () => {
    const h = harness();
    const { send, upstream, evaluations } = rpcFor(h, 'ALLOW');
    const { approval } = await holdTx(h);

    expect(await click(h, OWNER, `reject:${approval.approvalId}`)).toEqual({ text: '🛑 Rejected. Agent agent-a is frozen.', alert: false });
    expect(h.transport.edits.at(-1)?.text).toMatch(/is now \*FROZEN\*/);

    const read = (await send('agent-a', 'eth_blockNumber', 'r1')) as JsonRpcFailure;
    expect(read.error).toMatchObject({ code: PROXY_ERROR_CODE, message: FROZEN_MESSAGE, data: { verdict: 'BLOCK_CRITICAL', agentId: 'agent-a' } });
    expect(read.id).toBe('r1');
    const tx = (await send('agent-a')) as JsonRpcFailure;
    expect(tx.error.message).toBe(FROZEN_MESSAGE);
    expect(upstream).toHaveLength(0);
    expect(evaluations).toHaveLength(0); // blocked before policy evaluation

    expect('result' in (await send('agent-b', 'eth_blockNumber'))).toBe(true); // other agents unaffected
  });

  it('blocks every item of a batch from a frozen agent', async () => {
    const h = harness();
    await h.breaker.freeze('agent-a', 'test', 'test');
    const res = (await rpcFor(h).rpc.handle(
      [
        { jsonrpc: '2.0', id: 1, method: 'eth_chainId' },
        { jsonrpc: '2.0', id: 2, method: 'eth_getBalance', params: [AGENT, 'latest'] },
      ],
      'agent-a',
    )) as JsonRpcFailure[];
    expect(res.map((r) => [r.id, r.error.message])).toEqual([
      [1, FROZEN_MESSAGE],
      [2, FROZEN_MESSAGE],
    ]);
  });

  it('Reject cancels the agent\'s other pending approvals', async () => {
    const h = harness();
    const first = await holdTx(h);
    const second = await holdTx(h, { txHash: `0x${'ef'.repeat(32)}`, dedupeKey: 'second' });
    await click(h, OWNER, `reject:${first.approval.approvalId}`);
    expect(second.approval.status).toBe('cancelled');
    expect((await click(h, OWNER, `approve:${second.approval.approvalId}`)).text).toBe('Already handled (cancelled)');
    expect(h.broadcasts).toHaveLength(0);
  });

  it('an approval cannot be broadcast while its agent is frozen', async () => {
    const h = harness();
    const { approval } = await holdTx(h);
    await h.breaker.freeze('agent-a', 'ops', 'incident');
    expect(await click(h, OWNER, `approve:${approval.approvalId}`)).toEqual({ text: 'Agent agent-a is frozen', alert: true });
    expect(h.broadcasts).toHaveLength(0);
  });

  it('/unfreeze is owner-only and restores the agent', async () => {
    const h = harness();
    const { send } = rpcFor(h, 'ALLOW');
    await h.breaker.freeze('agent-a', 'telegram:1001', 'rejected');

    expect(await command(h, INTRUDER, 'agent-a')).toBe('⛔ Not authorized');
    expect(await h.breaker.isFrozen('agent-a')).not.toBeNull();
    expect(await command(h, DEFAULT_OWNER, 'agent-a')).toBe('⛔ Not authorized'); // owns agent-b, not agent-a

    expect(await command(h, OWNER, ' agent-a ')).toBe('✅ Agent agent-a unfrozen. Its RPC calls are allowed again.');
    expect('result' in (await send('agent-a', 'eth_blockNumber'))).toBe(true);
    expect(await command(h, OWNER, 'agent-a')).toBe('Agent agent-a was not frozen.');
  });

  it('/unfreeze explains usage and unknown agents', async () => {
    const h = harness();
    expect(await command(h, OWNER, '')).toBe('Usage: /unfreeze <agentId>');
    expect(await command(h, OWNER, 'ghost')).toBe('Unknown agent ghost');
  });

  it('persists frozen agents across restarts with CIRCUIT_BREAKER_FILE', async () => {
    const file = join(mkdtempSync(join(tmpdir(), 'breaker-')), 'state', 'frozen.json');
    await new FileCircuitBreaker(file).freeze('agent-a', 'telegram:1001', 'rejected approval');
    const restarted = new FileCircuitBreaker(file);
    expect(await restarted.isFrozen('agent-a')).toMatchObject({ agentId: 'agent-a', frozenBy: 'telegram:1001' });
    await restarted.unfreeze('agent-a');
    expect(await new FileCircuitBreaker(file).isFrozen('agent-a')).toBeNull();
  });

  it('refuses to start from a corrupt breaker file instead of silently unfreezing everyone', () => {
    const file = join(mkdtempSync(join(tmpdir(), 'breaker-')), 'frozen.json');
    writeFileSync(file, '{not json');
    expect(() => new FileCircuitBreaker(file)).toThrow(/refusing to start/);
  });
});

// ───────────────────────────── card ─────────────────────────────

describe('Telegram approval card', () => {
  it('shows agent, chain, reason, decoded action, target and exact simulated deltas', async () => {
    const h = harness();
    const { approval } = await holdTx(h);
    const text = h.transport.sent[0]!.text;
    expect(text).toBe(formatApprovalCard(approval));
    for (const line of [
      '*Agent:* `agent-a`',
      '*Chain ID:* 1',
      "*Why it's held:* Soft limit exceeded: transaction value $600 exceeds soft limit $500",
      '*Action:* Send transaction `erc20.transfer`',
      '*Target contract:* `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48`',
      '*Simulated asset changes* \\(rpc:eth\\_simulateV1\\)',
      '• \\-600 USDC \\(\\-$600\\.00\\) to `0x2222222222222222222222222222222222222222`',
    ]) {
      expect(text).toContain(line);
    }
  });

  it('leads with what the request does and how it relates to the tasks', async () => {
    const h = harness();
    const { approval } = await holdTx(h);
    const text = formatApprovalCard({
      ...approval,
      summary: ['Pays 600 USDC to 0x2222222222222222222222222222222222222222', 'Lets 0x3333333333333333333333333333333333333333 spend all of the agent\'s USDC'],
      taskNote: "Not part of any task you've given this agent",
    });
    expect(text.split('\n').slice(2, 7)).toEqual([
      '*Agent:* `agent-a`',
      '*What it does:*',
      '• Pays 600 USDC to `0x2222222222222222222222222222222222222222`',
      "• Lets `0x3333333333333333333333333333333333333333` spend all of the agent's USDC",
      "*Task:* Not part of any task you've given this agent",
    ]);
  });

  it('edits the card with the live tx hash after approval', async () => {
    const h = harness();
    const { approval } = await holdTx(h);
    await click(h, OWNER, `approve:${approval.approvalId}`);
    expect(h.transport.edits).toHaveLength(1);
    expect(h.transport.edits[0]).toMatchObject({ chatId: OWNER, messageId: 100 });
    expect(h.transport.edits[0]?.text).toContain(`*Live tx:* \`${TX_HASH}\``);
  });

  it('escapes every MarkdownV2 special character', () => {
    expect(escapeMarkdown('_*[]()~`>#+-=|{}.!\\')).toBe('\\_\\*\\[\\]\\(\\)\\~\\`\\>\\#\\+\\-\\=\\|\\{\\}\\.\\!\\\\');
  });
});
