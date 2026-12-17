import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildStack, SMALL, TREASURY } from '../test/helpers/stack.js';
import { backup } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { openDatabase } from '../src/store/sqlite.js';
import { SqliteSpendStore } from '../src/store/stores.js';
import { SPEND_WINDOW_MS as day } from '../src/engine/spendStore.js';

const hash = '0x' + 'ab'.repeat(32);
const agent = 'fixture';
const proof = { chainId: 1, hash, blockHash: '0x' + 'cd'.repeat(32), outcome: 'success' as const, feeWei: 31n };

async function worker(path: string, task: string, slot: number) {
  const db = openDatabase(path);
  const store = new SqliteSpendStore(db);
  try {
    process.send!('ready');
    await new Promise<void>(resolve => process.once('message', () => resolve()));
    if (task === 'mandate') {
      const stack = buildStack({ db, policy: { mandates: { mode: 'required' } } });
      try {
        stack.chain.pending = slot;
        const result = await stack.send(SMALL);
        process.send!('result' in result ? 'accepted' : 'duplicate');
      } finally {
        stack.queue.dispose();
      }
    } else if (task === 'cancel') {
      const id = String(db.prepare('SELECT id FROM executions').get()!.id);
      if (slot === 0) process.send!(store.cancelBeforeSign(id) ? 'accepted' : 'duplicate');
      else {
        try {
          store.beforeSign(agent, id, 'managed:race');
          process.send!('accepted');
        } catch (error) {
          if (!(error instanceof Error) || error.message !== 'Stale signing permission') throw error;
          process.send!('duplicate');
        }
      }
    } else if (task === 'resolve') {
      const id = String(db.prepare('SELECT id FROM executions WHERE nonce=0').get()!.id);
      process.send!(store.recordFinalized(id, proof) ? 'accepted' : 'duplicate');
    } else {
      try {
        const result = store.authorizeManaged(agent, { id: 'managed:' + task + slot, at: day, usd: 5n }, 10n,
          { now: () => day, wallet: 'fixture', chainId: 1, nonce: task === 'nonce' ? 0 : slot + 1, match: null });
        process.send!(result.executionId ? 'accepted' : 'limited');
      } catch (error) {
        if (!(error instanceof Error) || !error.message.includes('Existing managed commitment')) throw error;
        process.send!('duplicate');
      }
    }
  } finally {
    db.close();
    process.disconnect!();
  }
}

async function race(path: string, task: string) {
  const children = [0, 1].map(i => spawn(process.execPath,
    ['--import', 'tsx', fileURLToPath(import.meta.url), path, task, String(i)],
    { stdio: ['ignore', 'ignore', 'inherit', 'ipc'], timeout: 20000 }));
  let ready = 0;
  const results = await Promise.all(children.map(child => new Promise<string>((resolve, reject) => {
    let result = '';
    child.on('message', msg => {
      if (msg !== 'ready') result = String(msg);
      else if (++ready === children.length) for (const peer of children) peer.send('go');
    });
    child.on('error', reject);
    child.on('exit', code => code === 0 && result ? resolve(result) : reject(new Error('Fixture child failed')));
  })));
  assert.deepEqual(results.sort(), ['accepted', task === 'budget' ? 'limited' : 'duplicate']);
  console.log(task, results.join(', '));
}

async function run() {
  const dir = mkdtempSync(join(tmpdir(), 'holdfast-storage-'));
  const tasks = join(dir, 'mandate.db');
  const owner = buildStack({ db: openDatabase(tasks), policy: { mandates: { mode: 'required' } } });
  try {
    const task = { task: 'One invoice', allow: [{ pay: { to: TREASURY, token: 'USDC', max: '10' } }], expiresIn: 600 };
    const created = await owner.adminJson('POST', '/admin/api/agents/agent-a/mandates', { body: JSON.stringify(task) });
    assert.equal(created.status, 201);
    await race(tasks, 'mandate');
    assert.equal(owner.mandateStore.all('agent-a')[0]?.usage.uses, 1);
    assert.equal(owner.db.prepare('SELECT COUNT(*) AS n FROM executions').get()?.n, 1);
    assert.equal(await owner.spendStore.getWindowTotal('agent-a', Date.now(), day), 13780000n);
  } finally {
    owner.queue.dispose();
    owner.db.close();
  }
  const raceFile = join(dir, 'cancel.db');
  const raceDb = openDatabase(raceFile);
  try {
    const ledger = new SqliteSpendStore(raceDb);
    const { executionId } = ledger.authorizeManaged(agent, { id: 'managed:race', at: day, usd: 5n }, 5n,
      { now: () => day, wallet: 'fixture', chainId: 1, nonce: 0, match: null });
    assert.ok(executionId);
    await race(raceFile, 'cancel');
    const row = raceDb.prepare('SELECT status,signing_at FROM executions WHERE id=?').get(executionId)!;
    const cancelled = row.status === 'cancelled';
    assert.ok(cancelled ? row.signing_at === 0 : Number(row.signing_at) > 0);
    assert.equal(await ledger.getWindowTotal(agent, 2 * day, day), cancelled ? 0n : 5n);
  } finally { raceDb.close(); }
  const file = join(dir, 'source.db');
  const copy = join(dir, 'backup.db');
  const db = openDatabase(file);
  try {
    await race(file, 'nonce');
    await race(file, 'budget');
    const store = new SqliteSpendStore(db);
    const row = db.prepare('SELECT id,reservation,agent_id FROM executions WHERE nonce=0').get()!;
    store.beforeSign(String(row.agent_id), String(row.id), String(row.reservation));
    store.beforeSubmit(String(row.id), String(row.reservation), hash);
    await backup(db, copy);
    await race(file, 'resolve');
    assert.equal(await store.getWindowTotal(agent, 2 * day, day), 5n);
    const restored = openDatabase(copy);
    try {
      assert.equal(restored.prepare('PRAGMA integrity_check').get()?.integrity_check, 'ok');
      const ledger = new SqliteSpendStore(restored);
      assert.equal(await ledger.getWindowTotal(agent, 2 * day, day), 10n);
      assert.ok(ledger.recordFinalized(String(row.id), proof));
      assert.equal(await ledger.getWindowTotal(agent, 2 * day, day), 5n);
      console.log('WAL backup, restore and reconciliation passed');
    } finally {
      restored.close();
    }
  } finally {
    db.close();
  }
}

if (process.send && process.argv[2] && process.argv[3]) await worker(process.argv[2], process.argv[3], Number(process.argv[4]));
else await run();
