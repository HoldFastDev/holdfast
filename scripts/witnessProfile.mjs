import { DatabaseSync } from 'node:sqlite';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
const dir = mkdtempSync(join(tmpdir(), 'hf-profile-'));
for (const [mode, reuse] of [['DELETE', false], ['DELETE', true], ['PERSIST', true], ['WAL', true]]) {
  const file = join(dir, mode + reuse);
  let db = new DatabaseSync(file);
  db.exec('PRAGMA journal_mode=' + mode + '; CREATE TABLE state(t INTEGER); INSERT INTO state VALUES(0)');
  const sql = 'UPDATE state SET t=? WHERE t=?';
  let change = db.prepare(sql);
  db.exec('PRAGMA synchronous=FULL');
  if (!reuse) db.close();
  const sums = [0,0,0,0];
  for (let i=0; i<220; i++) {
    const start = performance.now();
    if (!reuse) db = new DatabaseSync(file);
    const opened = performance.now();
    if (!reuse) {
      db.exec('PRAGMA synchronous=FULL');
      change = db.prepare(sql);
    }
    const prepared = performance.now();
    if (change.run(i+1,i).changes !== 1) throw Error('update failed');
    const committed = performance.now();
    if (!reuse) db.close();
    if (i>=20) [opened-start, prepared-opened, committed-prepared, performance.now()-committed]
      .forEach((v,j) => sums[j]+=v);
  }
  if (reuse) db.close();
  console.log(mode, reuse ? 'cached' : 'reopen', 'mean us open/setup/write+commit/close', sums.map(x=>Math.round(x*5)));
}
