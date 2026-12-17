import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { expect, it } from 'vitest';
import { openDatabase, SCHEMA_VERSION } from '../src/store/sqlite.js';

const file = () => join(mkdtempSync(join(tmpdir(), 'hf-ledger-')), 'fixture.db');

it('excludes a second runtime until the first closes', () => {
  const path = file();
  const db = openDatabase(path, { exclusive: true });
  try {
    expect(() => openDatabase(path, { exclusive: true })).toThrow(/locked/);
  } finally {
    db.close();
  }
  openDatabase(path, { exclusive: true }).close();
}, 12000);

it('rejects a newer schema without holding the database open', () => {
  const path = file();
  const db = openDatabase(path);
  db.prepare('INSERT INTO schema_version VALUES (?)').run(SCHEMA_VERSION + 1);
  db.close();
  expect(() => openDatabase(path, { exclusive: true })).toThrow('newer');
  const check = new DatabaseSync(path);
  expect(check.prepare('SELECT MAX(version) AS v FROM schema_version').get()?.v).toBe(SCHEMA_VERSION + 1);
  check.close();
});

it('rolls back interrupted v3 migration and preserves pending identity across two upgrades', () => {
  const path = file();
  const db = openDatabase(path);
  db.exec(`
    DROP TRIGGER hf_spend_INSERT;
    DROP TRIGGER hf_spend_UPDATE;
    DROP TRIGGER hf_spend_DELETE;
    DROP TABLE executions;
    CREATE TABLE executions (
    id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, reservation TEXT NOT NULL,
    wallet TEXT NOT NULL, chain_id INTEGER NOT NULL, nonce INTEGER NOT NULL,
    mandate_id TEXT, usd_micro INTEGER NOT NULL CHECK(usd_micro >= 0), created_at INTEGER NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('authorized','submitting','submitted','success','reverted')),
    expected_hash TEXT, block_hash TEXT, fee_wei TEXT,
    UNIQUE(agent_id, reservation), UNIQUE(wallet, chain_id, nonce)
  ) STRICT;
    DELETE FROM schema_version WHERE version>=4;
    INSERT INTO executions(id,agent_id,reservation,wallet,chain_id,nonce,usd_micro,created_at,status,expected_hash)
      VALUES('id','fixture','managed:one','wallet',1,1,9,1,'submitting','fixture-hash');
    INSERT INTO spend VALUES('fixture','managed:one',9,1);
    CREATE TRIGGER stop BEFORE INSERT ON schema_version BEGIN SELECT RAISE(ABORT,'fixture'); END;
  `);
  db.close();
  expect(() => openDatabase(path)).toThrow('fixture');
  const check = new DatabaseSync(path);
  expect(check.prepare('PRAGMA table_info(executions)').all().some(c => c.name === 'approval_id')).toBe(false);
  check.exec(`DROP TRIGGER stop;
    CREATE TRIGGER stop6 BEFORE INSERT ON schema_version WHEN NEW.version=6
      BEGIN SELECT RAISE(ABORT,'migration6'); END;`);
  check.close();
  expect(() => openDatabase(path)).toThrow('migration6');
  const prior = new DatabaseSync(path);
  expect(prior.prepare('SELECT MAX(version) AS v FROM schema_version').get()?.v).toBe(5);
  prior.exec(`DROP TRIGGER stop6;
    INSERT INTO executions(rowid,id,agent_id,reservation,wallet,chain_id,nonce,usd_micro,created_at,status,
      signing_at,approval_id,instruction_key,instruction_digest)
      VALUES(42,'prior','fixture','managed:prior','wallet',1,2,0,1,'authorized',0,'approval','key','digest');
    INSERT INTO spend VALUES('fixture','managed:prior',0,1);`);
  prior.close();
  for (let i = 0; i < 2; i++) {
    const next = openDatabase(path);
    expect(next.prepare("SELECT * FROM executions WHERE id='id'").get()).toMatchObject({
      expected_hash: 'fixture-hash', status: 'submitting', approval_id: null,
    });
    expect(next.prepare('SELECT * FROM executions WHERE rowid=42').get()).toMatchObject({
      id: 'prior', signing_at: 0, cancellation_enabled: 0, approval_id: 'approval',
      instruction_key: 'key', instruction_digest: 'digest',
    });
    expect(next.prepare('SELECT SUM(usd_micro) AS total FROM spend').get()?.total).toBe(9);
    next.close();
  }
});
