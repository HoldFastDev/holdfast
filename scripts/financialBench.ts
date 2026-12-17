import assert from 'node:assert/strict';
import { cpus, platform, totalmem } from 'node:os';
import { buildStack, SMALL, TREASURY } from '../test/helpers/stack.js';
import { decodeRawTransaction } from '../src/interceptors/sendRawTransaction.js';
import { SPEND_WINDOW_MS } from '../src/engine/spendStore.js';

async function measure(label: string, run: (i: number) => Promise<unknown>) {
  const samples: number[] = [];
  for (let i = 0; i < 1000; i++) {
    const start = performance.now();
    await run(i);
    if (i >= 100) samples.push((performance.now() - start) * 1000);
  }
  samples.sort((a, b) => a - b);
  console.log(label, ...[0.5, 0.95, 0.99].map(p => samples[Math.ceil(p * samples.length) - 1]!.toFixed(2)));
}

console.log(platform(), process.version, cpus()[0]?.model, cpus().length, totalmem(), 'microseconds p50 p95 p99');
const s = buildStack({ policy: { dailyLimitUsd: 1000000 } });
const task = buildStack({ policy: { mandates: { mode: 'required' }, dailyLimitUsd: 1000000 } });
try {
  const agentId = 'agent-a';
  const created = await task.adminJson('POST', '/admin/api/agents/agent-a/mandates', {
    body: JSON.stringify({ task: 'Batch', allow: [{ pay: { to: TREASURY, token: 'USDC', max: '20000' } }], uses: 1000, expiresIn: 3600 }),
  });
  assert.equal(created.status, 201);
  async function send() {
    assert.ok('result' in await s.send(SMALL));
  }
  await send();
  const decode = () => decodeRawTransaction([s.chain.sent[0]]);
  await measure('decode', decode);
  const tx = await decode();
  const evaluate = async (stack: typeof s) => {
    const decision = await stack.engine.evaluate({ ...tx, agentId });
    assert.equal(decision.verdict, 'ALLOW');
    if (stack === task) assert.ok(decision.mandate);
  };
  await measure('policy with live retry', () => evaluate(s));
  await measure('policy with task consumption', () => evaluate(task));
  await measure('reserve', async i => {
    const result = await s.spendStore.reserve('bench', { id: String(i), usd: 1n, at: i }, 1000n, SPEND_WINDOW_MS);
    assert.equal(result.totalUsd, BigInt(i + 1));
  });
  await measure('sum 1000', () => s.spendStore.getWindowTotal('bench', 1000, SPEND_WINDOW_MS));
  await measure('managed RPC', send);
  await measure('batch of four managed RPCs', () => Promise.all([send(), send(), send(), send()]));
} finally {
  for (const stack of [s, task]) {
    stack.queue.dispose();
    stack.db.close();
  }
}
