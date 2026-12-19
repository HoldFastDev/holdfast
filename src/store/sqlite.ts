/**
 * Embedded SQLite (node:sqlite, built into Node >= 22.13): durable state with no external service
 * and no native npm module to compile. One file, WAL mode, versioned migrations.
 */
import { mkdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname } from 'node:path';
import type { DatabaseSync as DatabaseSyncType } from 'node:sqlite';

export type Database = DatabaseSyncType;

// Loaded through require so bundlers / test runners that don't know the `node:sqlite` builtin
// never try to transform it.
const { DatabaseSync } = createRequire(import.meta.url)('node:sqlite') as typeof import('node:sqlite');

// On an enrolled ledger, only the outer financial transaction can commit these writes.
// AFTER triggers skip ignored inserts, unmatched updates and other no-op retries.
const EXECUTION_COLUMNS_V8 = [
  'id', 'agent_id', 'wallet', 'chain_id', 'nonce', 'reservation', 'usd_micro', 'created_at', 'mandate_id',
  'approval_id', 'approved_by', 'signing_at', 'expected_hash', 'instruction_key', 'instruction_digest',
  'block_hash', 'fee_wei', 'inclusion_height', 'finalized_height', 'finalized_hash', 'observed_at',
  'cancellation_enabled', 'cancelled_at',
];

function triggerSql(columns: readonly string[], tables: readonly string[]): string[] {
  return tables.flatMap(table =>
    ['INSERT', 'UPDATE', 'DELETE'].map(action => {
      // Provider acknowledgement does not change exposure or expected transaction identity.
      const skipAck = table === 'executions' && action === 'UPDATE'
        ? ` AND NOT (OLD.status='submitting' AND NEW.status='submitted' AND ${
          columns.map(column => `OLD.${column} IS NEW.${column}`).join(' AND ')})`
        : '';
      return `CREATE TRIGGER IF NOT EXISTS hf_${table}_${action} AFTER ${action} ON ${table}
      WHEN EXISTS(SELECT 1 FROM continuity WHERE id=1)${skipAck}
      BEGIN SELECT CASE WHEN holdfast_changed() IS NOT 1
        THEN RAISE(ABORT, 'Authority write requires a witnessed transaction') END; END;`;
    }));
}

// On an enrolled ledger, only the outer financial transaction can commit these writes.
// AFTER triggers skip ignored inserts, unmatched updates and other no-op retries.
const AUTHORITY_TABLES = ['freezes', 'mandates', 'spend', 'executions'];
// Schema 8 as shipped. Never edit: installed ledgers carry exactly this text.
const authorityTriggersV8 = triggerSql(EXECUTION_COLUMNS_V8, AUTHORITY_TABLES);
const authorityTriggers = triggerSql([...EXECUTION_COLUMNS_V8, 'replaced_by'], AUTHORITY_TABLES);

const MIGRATIONS: readonly string[] = [
  // 1: core tables
  `
  CREATE TABLE spend (
    agent_id TEXT NOT NULL,
    id TEXT NOT NULL,
    usd_micro INTEGER NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY (agent_id, id)
  );
  CREATE INDEX spend_by_time ON spend (agent_id, at);

  CREATE TABLE freezes (
    agent_id TEXT PRIMARY KEY,
    frozen_at TEXT NOT NULL,
    frozen_by TEXT NOT NULL,
    reason TEXT NOT NULL
  );

  CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    agent_id TEXT NOT NULL,
    type TEXT NOT NULL,
    verdict TEXT,
    method TEXT,
    title TEXT NOT NULL,
    reason TEXT,
    tx_usd REAL,
    tx_hash TEXT,
    approval_id TEXT,
    target TEXT,
    detail TEXT
  );
  CREATE INDEX events_by_agent ON events (agent_id, id);
  CREATE INDEX events_by_time ON events (at);

  CREATE TABLE approvals (
    approval_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    reason TEXT NOT NULL,
    tx_usd REAL,
    target TEXT,
    calls TEXT NOT NULL,
    signing TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    resolved_at INTEGER,
    resolved_by TEXT,
    result TEXT,
    error TEXT,
    simulation_summary TEXT NOT NULL
  );
  CREATE INDEX approvals_by_status ON approvals (status, created_at);
  `,
  // 2: mandates (the owner's current tasks for each agent)
  `
  CREATE TABLE mandates (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    mandate TEXT NOT NULL,
    uses INTEGER NOT NULL DEFAULT 0,
    usd_micro INTEGER NOT NULL DEFAULT 0,
    spent TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE INDEX mandates_by_agent ON mandates (agent_id, expires_at);
  `,
  // 3: managed EVM authorizations. No signed bytes or signing material.
  `
  CREATE TABLE executions (
    id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, reservation TEXT NOT NULL,
    wallet TEXT NOT NULL, chain_id INTEGER NOT NULL, nonce INTEGER NOT NULL,
    mandate_id TEXT, usd_micro INTEGER NOT NULL CHECK(usd_micro >= 0), created_at INTEGER NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('authorized','submitting','submitted','success','reverted')),
    expected_hash TEXT, block_hash TEXT, fee_wei TEXT,
    UNIQUE(agent_id, reservation), UNIQUE(wallet, chain_id, nonce)
  ) STRICT;
  CREATE INDEX spend_totals ON spend(agent_id, at, usd_micro);
  `,
  // 4: owner decision binding and trusted Ethereum provider observations.
  `
  ALTER TABLE executions ADD COLUMN approval_id TEXT;
  ALTER TABLE executions ADD COLUMN approved_by TEXT;
  ALTER TABLE executions ADD COLUMN inclusion_height TEXT;
  ALTER TABLE executions ADD COLUMN finalized_height TEXT;
  ALTER TABLE executions ADD COLUMN finalized_hash TEXT;
  ALTER TABLE executions ADD COLUMN observed_at INTEGER;
  CREATE UNIQUE INDEX execution_approval ON executions(approval_id) WHERE approval_id IS NOT NULL;
  CREATE INDEX execution_pending ON executions(chain_id) WHERE status IN ('submitting','submitted');
  `,
  // 5: null signing marker means legacy evidence. Zero means authorization only.
  `
  ALTER TABLE executions ADD COLUMN signing_at INTEGER;
  ALTER TABLE executions ADD COLUMN instruction_key TEXT;
  ALTER TABLE executions ADD COLUMN instruction_digest TEXT;
  CREATE UNIQUE INDEX execution_instruction ON executions(agent_id,wallet,chain_id,instruction_key)
    WHERE instruction_key IS NOT NULL;
  `,
  // 6: retain cancelled identities while allowing fresh authorization of the same nonce.
  `
  ALTER TABLE executions RENAME TO executions_v5;
  CREATE TABLE executions (
    id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, reservation TEXT NOT NULL,
    wallet TEXT NOT NULL, chain_id INTEGER NOT NULL, nonce INTEGER NOT NULL,
    mandate_id TEXT, usd_micro INTEGER NOT NULL CHECK(usd_micro >= 0), created_at INTEGER NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('authorized','submitting','submitted','success','reverted','cancelled')),
    expected_hash TEXT, block_hash TEXT, fee_wei TEXT,
    approval_id TEXT, approved_by TEXT, inclusion_height TEXT, finalized_height TEXT,
    finalized_hash TEXT, observed_at INTEGER, signing_at INTEGER, instruction_key TEXT, instruction_digest TEXT,
    cancellation_enabled INTEGER NOT NULL DEFAULT 0 CHECK(cancellation_enabled IN (0,1)),
    cancelled_at INTEGER,
    CHECK ((status='cancelled' AND cancellation_enabled=1 AND signing_at IS 0 AND expected_hash IS NULL
      AND cancelled_at IS NOT NULL AND cancelled_at>0) OR (status!='cancelled' AND cancelled_at IS NULL))
  ) STRICT;
  INSERT INTO executions (rowid,id,agent_id,reservation,wallet,chain_id,nonce,mandate_id,usd_micro,created_at,status,expected_hash,block_hash,fee_wei,
      approval_id,approved_by,inclusion_height,finalized_height,finalized_hash,observed_at,signing_at,instruction_key,instruction_digest)
    SELECT rowid,id,agent_id,reservation,wallet,chain_id,nonce,mandate_id,usd_micro,created_at,status,expected_hash,block_hash,fee_wei,
      approval_id,approved_by,inclusion_height,finalized_height,finalized_hash,observed_at,signing_at,instruction_key,instruction_digest FROM executions_v5;
  DROP TABLE executions_v5;
  CREATE UNIQUE INDEX execution_reservation ON executions(agent_id,reservation) WHERE status!='cancelled';
  CREATE UNIQUE INDEX execution_nonce ON executions(wallet,chain_id,nonce) WHERE status!='cancelled';
  CREATE UNIQUE INDEX execution_approval ON executions(approval_id) WHERE approval_id IS NOT NULL;
  CREATE INDEX execution_pending ON executions(chain_id) WHERE status IN ('submitting','submitted');
  CREATE UNIQUE INDEX execution_instruction ON executions(agent_id,wallet,chain_id,instruction_key)
    WHERE instruction_key IS NOT NULL;
  `,
  // 7: independent rollback witness for managed financial authority.
  `CREATE TABLE IF NOT EXISTS continuity(id INTEGER PRIMARY KEY CHECK(id=1), token TEXT NOT NULL) STRICT;`,
  // 8: bind authority-bearing tables to the enrolled witness.
  authorityTriggersV8.join('\n'),
  // 9: a transaction whose nonce another finalized transaction consumed can never execute.
  // Executions triggers are rebuilt around the copy, so no authority write occurs during migration.
  `
  DROP TRIGGER IF EXISTS hf_executions_INSERT;
  DROP TRIGGER IF EXISTS hf_executions_UPDATE;
  DROP TRIGGER IF EXISTS hf_executions_DELETE;
  ALTER TABLE executions RENAME TO executions_v8;
  CREATE TABLE executions (
    id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, reservation TEXT NOT NULL,
    wallet TEXT NOT NULL, chain_id INTEGER NOT NULL, nonce INTEGER NOT NULL,
    mandate_id TEXT, usd_micro INTEGER NOT NULL CHECK(usd_micro >= 0), created_at INTEGER NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('authorized','submitting','submitted','success','reverted','cancelled','replaced')),
    expected_hash TEXT, block_hash TEXT, fee_wei TEXT,
    approval_id TEXT, approved_by TEXT, inclusion_height TEXT, finalized_height TEXT,
    finalized_hash TEXT, observed_at INTEGER, signing_at INTEGER, instruction_key TEXT, instruction_digest TEXT,
    cancellation_enabled INTEGER NOT NULL DEFAULT 0 CHECK(cancellation_enabled IN (0,1)),
    cancelled_at INTEGER, replaced_by TEXT,
    CHECK ((status='cancelled' AND cancellation_enabled=1 AND signing_at IS 0 AND expected_hash IS NULL
      AND cancelled_at IS NOT NULL AND cancelled_at>0) OR (status!='cancelled' AND cancelled_at IS NULL)),
    CHECK ((status='replaced') = (replaced_by IS NOT NULL)),
    CHECK (replaced_by IS NULL OR (replaced_by!=expected_hash OR expected_hash IS NULL))
  ) STRICT;
  INSERT INTO executions (rowid,id,agent_id,reservation,wallet,chain_id,nonce,mandate_id,usd_micro,created_at,status,expected_hash,block_hash,fee_wei,
      approval_id,approved_by,inclusion_height,finalized_height,finalized_hash,observed_at,signing_at,instruction_key,instruction_digest,
      cancellation_enabled,cancelled_at)
    SELECT rowid,id,agent_id,reservation,wallet,chain_id,nonce,mandate_id,usd_micro,created_at,status,expected_hash,block_hash,fee_wei,
      approval_id,approved_by,inclusion_height,finalized_height,finalized_hash,observed_at,signing_at,instruction_key,instruction_digest,
      cancellation_enabled,cancelled_at FROM executions_v8;
  DROP TABLE executions_v8;
  CREATE UNIQUE INDEX execution_reservation ON executions(agent_id,reservation) WHERE status!='cancelled';
  CREATE UNIQUE INDEX execution_nonce ON executions(wallet,chain_id,nonce) WHERE status!='cancelled';
  CREATE UNIQUE INDEX execution_approval ON executions(approval_id) WHERE approval_id IS NOT NULL;
  CREATE INDEX execution_pending ON executions(chain_id) WHERE status IN ('submitting','submitted');
  CREATE UNIQUE INDEX execution_instruction ON executions(agent_id,wallet,chain_id,instruction_key)
    WHERE instruction_key IS NOT NULL;
  CREATE TABLE IF NOT EXISTS nonce_evidence (
    execution_id TEXT NOT NULL REFERENCES executions(id), hash TEXT NOT NULL CHECK(hash GLOB '0x*' AND length(hash)=66),
    source TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (execution_id, hash)
  ) STRICT;
  ` + authorityTriggers.filter(sql => sql.includes(' ON executions\n')).join('\n'),
];

/** Opens (creating if needed) the database and applies pending migrations. `:memory:` for tests. */
export function openDatabase(path: string, options: { exclusive?: boolean } = {}): Database {
  if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true });
  const db = new DatabaseSync(path);
  try {
    // Runtime approval queues, policies and nonce caches are process-local.
    if (options.exclusive) db.exec('PRAGMA locking_mode=EXCLUSIVE');
    db.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;');
    db.function('holdfast_changed', () => {
      const state = witnesses.get(db);
      // Node 22 can surface JS exceptions after a statement commits. Abort in SQL instead.
      if (!state?.active) return 0;
      state.changed = true;
      return 1;
    });
    migrate(db);
    if (options.exclusive) {
      // SQLite omits IF NOT EXISTS and the final delimiter from stored DDL.
      const installed = new Set(db.prepare("SELECT sql FROM sqlite_schema WHERE type='trigger'").all().map(row => row.sql));
      if (authorityTriggers.some(sql => !installed.has(sql.replace(' IF NOT EXISTS', '').slice(0, -1)))) {
        throw new Error('Financial authority quarantined. Invalid continuity triggers.');
      }
    }
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

function migrate(db: Database): void {
  db.exec('CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)');
  const row = db.prepare('SELECT MAX(version) AS v FROM schema_version').get() as { v: number | null } | undefined;
  const current = row?.v ?? 0;
  if (current > MIGRATIONS.length) throw new Error('Database schema is newer than this build');
  for (let i = current; i < MIGRATIONS.length; i++) {
    transaction(db, () => {
      if (db.prepare('SELECT 1 FROM schema_version WHERE version=?').get(i + 1)) return;
      db.exec(MIGRATIONS[i]!);
      db.prepare('INSERT INTO schema_version (version) VALUES (?)').run(i + 1);
    });
  }
}

const witnesses = new WeakMap<Database, { active: boolean; changed: boolean; advance: () => void }>();

export function bindWitness(db: Database, advance: () => void): void {
  if (witnesses.has(db)) throw new Error('Witness already bound');
  witnesses.set(db, { active: false, changed: false, advance });
}

/** Runs `fn` in an IMMEDIATE transaction (takes the write lock up front: no lost updates). */
export function transaction<T>(db: Database, fn: () => T): T {
  const state = witnesses.get(db);
  db.exec('BEGIN IMMEDIATE');
  try {
    if (state) {
      state.active = true;
      state.changed = false;
    }
    const result = fn();
    if (state?.changed) state.advance();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  } finally {
    if (state) state.active = false;
  }
}

export const SCHEMA_VERSION = MIGRATIONS.length;
