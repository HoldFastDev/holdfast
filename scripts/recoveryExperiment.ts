import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SqliteSpendStore } from '../src/store/stores.js';
import { openDatabase, type Database } from '../src/store/sqlite.js';
import { SPEND_WINDOW_MS as day } from '../src/engine/spendStore.js';
import { buildStack, SMALL } from '../test/helpers/stack.js';

// Experiment only. One synthetic agent, one transaction, no real provider or receipt.
function initialize(db: Database) {
  db.exec(`
    CREATE TABLE journal(id TEXT PRIMARY KEY, amount INTEGER NOT NULL, stage TEXT NOT NULL);
    CREATE TRIGGER capture AFTER INSERT ON spend BEGIN
      INSERT INTO journal VALUES (NEW.id, NEW.usd_micro, 'reserved');
    END;
  `);
}

async function interrupt(file: string, point: string) {
  writeFileSync(file, '', { flag: 'wx' });
  const db = openDatabase(file);
  initialize(db);
  const s = buildStack({ db, now: () => day });
  const mark = (stage: string) => {
    assert.equal(db.prepare('UPDATE journal SET stage = ?').run(stage).changes, 1);
    if (point === stage) process.exit(73);
  };
  if (point === 'reserved') s.spendStore.beforeSign = () => process.exit(73);
  const sign = s.managed.signTransaction.bind(s.managed);
  s.managed.signTransaction = async (...args) => {
    mark('signing');
    const raw = await sign(...args);
    mark('signed');
    return raw;
  };
  const broadcast = s.managed.broadcast.bind(s.managed);
  s.managed.broadcast = async (...args) => {
    mark('submitting');
    const response = await broadcast(...args);
    assert.equal(s.chain.sent.length, 1);
    if (point === 'lost-response') process.exit(73);
    return response;
  };
  assert.ok('result' in await s.send(SMALL));
  mark('submitted');
  throw new Error('interruption point not reached');
}

function outstanding(db: Database, cutoff: number) {
  const stmt = db.prepare(`
    SELECT COALESCE(SUM(amount), 0) AS total FROM (
      SELECT usd_micro AS amount FROM spend WHERE at > ?
      UNION ALL
      SELECT amount FROM journal j WHERE stage != 'confirmed'
        AND NOT EXISTS (SELECT 1 FROM spend WHERE id = j.id AND at > ?)
    )`);
  stmt.setReadBigInts(true);
  return stmt.get(cutoff, cutoff)?.total;
}

async function experiment() {
  const dir = mkdtempSync(join(tmpdir(), 'holdfast-cycle3-'));
  for (const point of ['reserved', 'signing', 'signed', 'submitting', 'lost-response', 'submitted']) {
    const file = join(dir, point + '.db');
    const child = spawnSync(process.execPath, ['--import', 'tsx', fileURLToPath(import.meta.url), file, point],
      { timeout: 15000, stdio: 'ignore' });
    assert.equal(child.status, 73, point);
    for (let reopen = 0; reopen < 2; reopen++) {
      const db = openDatabase(file);
      try {
        const ledger = new SqliteSpendStore(db);
        const record = db.prepare('SELECT id,status,expected_hash,signing_at FROM executions').get()!;
        const expected = ['reserved','signing','signed'].includes(point) ? 'authorized'
          : point === 'submitted' ? 'submitted' : 'submitting';
        assert.equal(record.status, expected);
        assert.equal(record.signing_at === 0, point === 'reserved');
        if (expected !== 'authorized') assert.match(String(record.expected_hash), /^0x[0-9a-f]{64}$/);
        assert.equal(await ledger.getWindowTotal('agent-a', 2 * day, day), 13780000n);
        const stage = db.prepare('SELECT stage FROM journal').get()?.stage;
        assert.equal(stage, point === 'lost-response' ? 'submitting' : point);
        assert.equal(outstanding(db, 0), 13780000n);
        assert.equal(outstanding(db, day), 13780000n);
        assert.equal(db.prepare('SELECT COUNT(*) AS n FROM spend WHERE at > ?').get(day)?.n, 0);
        if (reopen === 1) {
          assert.equal(ledger.cancelBeforeSign(String(record.id)), point === 'reserved');
          assert.equal(await ledger.getWindowTotal('agent-a', 2 * day, day), point === 'reserved' ? 0n : 13780000n);
        }
        if (reopen === 1 && point === 'submitted') {
          const proof = { chainId: 1, hash: String(record.expected_hash), outcome: 'success' as const,
            blockHash: '0x' + 'ab'.repeat(32), feeWei: 10n };
          assert.equal(ledger.recordFinalized(String(record.id), proof), true);
          assert.equal(ledger.recordFinalized(String(record.id), proof), false);
          assert.equal(await ledger.getWindowTotal('agent-a', 2 * day, day), 0n);
          // Inject finality as a fixture only. Never infer it from submission.
          const finalize = db.prepare("UPDATE journal SET stage='confirmed' WHERE stage='submitted'");
          assert.equal(finalize.run().changes, 1);
          assert.equal(finalize.run().changes, 0);
          assert.equal(outstanding(db, day), 0n);
          assert.equal(outstanding(db, 0), 13780000n);
        }
      } finally {
        db.close();
      }
    }
    console.log(point, 'passed');
  }
  const measure = (label: string, run: (i: number) => void) => {
    const samples: number[] = [];
    for (let i = 0; i < 1000; i++) {
      const start = performance.now();
      run(i);
      if (i >= 100) samples.push((performance.now() - start) * 1000);
    }
    samples.sort((a, b) => a - b);
    console.log(label, ...[449, 854, 890].map(i => samples[i]!.toFixed(2)));
  };
  for (const mode of ['NORMAL', 'FULL']) {
    console.log(mode);
    const file = join(dir, mode + '.db');
    const db = openDatabase(file);
    db.exec('PRAGMA synchronous=' + mode);
    const ledger = new SqliteSpendStore(db);
    const ids: string[] = [];
    const hash = (i: number) => '0x' + (i + 1).toString(16).padStart(64, '0');
    measure('authorize us', i => {
      const result = ledger.authorizeManaged('fixture', { id: 'managed:' + i, at: day, usd: 1n }, 1000n,
        { now: () => day, wallet: 'fixture', chainId: 1, nonce: i, match: null });
      assert.ok(result.executionId);
      ids.push(result.executionId);
    });
    measure('signing marker us', i => ledger.beforeSign('fixture', ids[i]!, 'managed:' + i));
    measure('dispatch marker us', i => ledger.beforeSubmit(ids[i]!, 'managed:' + i, hash(i)));
    measure('trusted evidence write us', i => {
      assert.ok(ledger.recordFinalized(ids[i]!, { chainId: 1, hash: hash(i), outcome: 'success',
        blockHash: '0x' + 'ab'.repeat(32), feeWei: 10n }));
    });
    db.close();
    measure('reopen+read+close us (FULL on open)', () => {
      const reopened = openDatabase(file);
      assert.equal(reopened.prepare("SELECT count(*) AS n FROM executions WHERE status='success'").get()?.n, 1000);
      reopened.close();
    });
  }
  console.log('parent RSS bytes', process.memoryUsage().rss);
}

process.env.LOG_LEVEL = 'silent';
if (process.argv[2] && process.argv[3]) await interrupt(process.argv[2], process.argv[3]);
else await experiment();
