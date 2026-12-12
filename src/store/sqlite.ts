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
];

/** Opens (creating if needed) the database and applies pending migrations. `:memory:` for tests. */
export function openDatabase(path: string): Database {
  if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true });
  const db = new DatabaseSync(path);
  db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;');
  db.exec('CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)');
  const row = db.prepare('SELECT MAX(version) AS v FROM schema_version').get() as { v: number | null } | undefined;
  const current = row?.v ?? 0;
  for (let i = current; i < MIGRATIONS.length; i++) {
    transaction(db, () => {
      db.exec(MIGRATIONS[i]!);
      db.prepare('INSERT INTO schema_version (version) VALUES (?)').run(i + 1);
    });
  }
  return db;
}

/** Runs `fn` in an IMMEDIATE transaction (takes the write lock up front: no lost updates). */
export function transaction<T>(db: Database, fn: () => T): T {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

export const SCHEMA_VERSION = MIGRATIONS.length;
