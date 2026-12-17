import assert from 'node:assert/strict';
import { setImmediate } from 'node:timers/promises';
import { monitorEventLoopDelay } from 'node:perf_hooks';
import { buildStack, SMALL } from '../test/helpers/stack.js';

process.env.LOG_LEVEL = 'silent';
const samples = new Map<string, number[]>();
function note(label: string, start: number) {
  const values = samples.get(label) ?? [];
  values.push((performance.now() - start) * 1000);
  samples.set(label, values);
}

function fixture() {
  const s = buildStack({ policy: { dailyLimitUsd: 1000000 } });
  const lock = s.managed.exclusive.bind(s.managed);
  s.managed.exclusive = (id, run) => {
    const t = performance.now();
    return lock(id, () => {
      note('lock wait', t);
      return run();
    });
  };
  const authorize = s.spendStore.authorizeManaged.bind(s.spendStore);
  s.spendStore.authorizeManaged = (...args) => {
    const t = performance.now();
    const result = authorize(...args);
    note('atomic authorize', t);
    return result;
  };
  const mark = s.spendStore.beforeSubmit.bind(s.spendStore);
  s.spendStore.beforeSubmit = (...args) => {
    const t = performance.now();
    mark(...args);
    note('dispatch marker', t);
  };
  const sign = s.managed.signTransaction.bind(s.managed);
  s.managed.signTransaction = async (...args) => {
    const t = performance.now();
    const raw = await sign(...args);
    note('sign', t);
    return raw;
  };
  return s;
}

for (const count of [1, 4]) {
  const stacks = Array.from({ length: count }, fixture);
  const delay = monitorEventLoopDelay({ resolution: 10 });
  const rss = process.memoryUsage().rss;
  let start = 0;
  try {
    for (let i = 0; i < 300; i++) {
      if (i === 50) {
        samples.clear();
        delay.enable();
        start = performance.now();
      }
      const batch = performance.now();
      await Promise.all([0,1,2,3].map(async n => {
        const t = performance.now();
        assert.ok('result' in await stacks[n % count]!.send(SMALL));
        note('request', t);
      }));
      note('batch', batch);
      await setImmediate();
    }
    const seconds = (performance.now() - start) / 1000;
    delay.disable();
    console.log(count, 'isolated stacks, req/s', Math.round(1000 / seconds),
      'RSS delta bytes', process.memoryUsage().rss - rss, 'loop p95 ms', (delay.percentile(95) / 1e6).toFixed(2));
    for (const [label, values] of samples) {
      values.sort((a,b) => a - b);
      console.log(label, 'us', ...[0.5,0.95,0.99].map(p => values[Math.ceil(values.length * p) - 1]!.toFixed(1)));
    }
  } finally {
    for (const s of stacks) {
      s.queue.dispose();
      s.db.close();
    }
  }
}
