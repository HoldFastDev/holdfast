// Run after npm run build. Synthetic rolling-window traffic, no signer.
import assert from 'node:assert/strict';
import { mkdtempSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { openAuthority } from '../dist/store/continuity.js';
import { SqliteSpendStore } from '../dist/store/stores.js';

const dir = mkdtempSync(join(tmpdir(), 'hf-wal-'));
const path = join(dir, 'ledger.db'),
  witness = join(dir, 'proof.db');
const a = openAuthority(path, witness);
const store = new SqliteSpendStore(a.db);
const samples = [],
  sizes = [];
const check = new DatabaseSync(witness);
const start = performance.now();
try {
  for (let nonce = 0; nonce < 4096; nonce++) {
    const id = 'managed:' + nonce;
    const t = performance.now();
    const result = store.authorizeManaged('fixture', { id, at: 1, usd: 1n }, 4096n, {
      wallet: 'wallet',
      chainId: 1,
      nonce,
      match: null,
      now: () => 1,
    });
    assert.ok(result.executionId);
    store.beforeSign('fixture', result.executionId, id);
    samples.push(performance.now() - t);
    if ((nonce + 1) % 128 === 0) sizes.push([path, witness].map((p) => statSync(p + '-wal').size));
    if ((nonce + 1) % 1024 === 0) {
      for (const db of [a.db, check]) {
        const row = db.prepare('PRAGMA wal_checkpoint(PASSIVE)').get();
        assert.equal(row.busy, 0);
        assert.equal(row.log, row.checkpointed);
      }
    }
  }
  const elapsed = performance.now() - start;
  samples.sort((x, y) => x - y);
  console.log(
    JSON.stringify({
      count: samples.length,
      p50p95p99ms: [0.5, 0.95, 0.99].map((q) => samples[Math.ceil(q * samples.length) - 1]),
      pairsPerSec: (samples.length * 1000) / elapsed,
      peakSampledWalBytes: [0, 1].map((i) => Math.max(...sizes.map((s) => s[i]))),
      peakRssKiB: process.resourceUsage().maxRSS,
    }),
  );
} finally {
  check.close();
  a.closeWitness();
  a.db.close();
}
const reopened = openAuthority(path, witness);
try {
  assert.equal(reopened.db.prepare('SELECT COUNT(*) AS n FROM executions WHERE signing_at>0').get().n, 4096);
  assert.equal(
    await new SqliteSpendStore(reopened.db).getWindowTotal('fixture', 1e9, 10),
    4096n,
  );
  assert.equal(reopened.db.prepare('PRAGMA integrity_check').get().integrity_check, 'ok');
  console.log('restart and aged exposure passed');
} finally {
  reopened.closeWitness();
  reopened.db.close();
}
