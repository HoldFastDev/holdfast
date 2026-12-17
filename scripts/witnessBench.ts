import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openAuthority } from '../src/store/continuity.js';
import { openDatabase } from '../src/store/sqlite.js';
import { SqliteSpendStore } from '../src/store/stores.js';

const dir = mkdtempSync(join(tmpdir(), 'witness-cost-'));
const plain = openDatabase(join(dir, 'control'), { exclusive: true });
const live = openAuthority(join(dir, 'ledger'), join(dir, 'witness'));
try {
  const stores = [new SqliteSpendStore(plain), new SqliteSpendStore(live.db)];
  const samples: number[][] = [[], []];
  for (let nonce = 0; nonce < 220; nonce++) {
    for (const i of [nonce % 2, 1 - nonce % 2]) {
      const store = stores[i]!;
      const id = 'managed:' + nonce;
      const start = performance.now();
      const result = store.authorizeManaged('fixture', { id, at: 1, usd: 1n }, 1000n,
        { now: () => 1, wallet: 'fixture', chainId: 1, nonce, match: null });
      assert.ok(result.executionId);
      store.beforeSign('fixture', result.executionId, id);
      if (nonce >= 20) samples[i]!.push(performance.now() - start);
    }
  }
  for (const [i, rows] of samples.entries()) {
    rows.sort((a, b) => a - b);
    console.log(i ? 'witness' : 'control', 'authorize + signing permission ms p50/95/99',
      ...[99, 189, 197].map(n => rows[n]!.toFixed(3)));
  }
} finally { plain.close(); live.closeWitness(); live.db.close(); }
