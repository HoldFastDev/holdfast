import { expect, it } from 'vitest';
import { SPEND_WINDOW_MS as day } from '../src/engine/spendStore.js';
import { openDatabase } from '../src/store/sqlite.js';
import { SqliteSpendStore } from '../src/store/stores.js';

it('persists a renewed reservation exactly once at the rolling cutoff', async () => {
  const db = openDatabase(':memory:');
  try {
    const store = new SqliteSpendStore(db);
    const first = { id: 'invoice', usd: 40n, at: 1 };
    await store.reserve('a', first, 100n, day);
    const next = { ...first, at: 1 + day, usd: 60n };
    const results = await Promise.all([store.reserve('a', next, 100n, day), store.reserve('a', next, 100n, day)]);
    for (const result of results) expect(result).toEqual({ accepted: true, totalUsd: 60n });
    expect(await store.getWindowTotal('a', next.at, day)).toBe(60n);
    expect(await store.reserve('a', { ...next, id: 'other', usd: 40n }, 100n, day))
      .toEqual({ accepted: true, totalUsd: 100n });
  } finally {
    db.close();
  }
});

it('rolls back a failed renewal and allows a later retry', async () => {
  const db = openDatabase(':memory:');
  try {
    const store = new SqliteSpendStore(db);
    const entry = { id: 'invoice', usd: 20n, at: 1 };
    await store.record('a', entry);
    await store.record('a', { ...entry, usd: 30n });
    const renew = () => store.reserve('a', { ...entry, at: day + 1 }, 100n, day);
    db.exec("CREATE TEMP TRIGGER fail_write BEFORE UPDATE ON spend BEGIN SELECT RAISE(ABORT, 'fixture failure'); END");
    await expect(Promise.resolve().then(renew)).rejects.toThrow('fixture failure');
    expect(await store.getWindowTotal('a', 1, day)).toBe(20n);
    expect(await store.getWindowTotal('a', day + 1, day)).toBe(0n);
    db.exec('DROP TRIGGER fail_write');
    expect(await renew()).toEqual({ accepted: true, totalUsd: 20n });
    expect(await store.getWindowTotal('a', day + 1, day)).toBe(20n);
  } finally {
    db.close();
  }
});
