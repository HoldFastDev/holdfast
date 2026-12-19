import { randomUUID } from 'node:crypto';
import { dirname } from 'node:path';
import { mkdirSync, existsSync, statSync, writeFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { bindWitness, openDatabase, transaction } from './sqlite.js';

const quarantine = () => new Error('Financial authority quarantined. Verify ledger and witness continuity before restarting.');

/** Only the offline migration command may enroll an existing authoritative ledger. */
export function openAuthority(path: string, witnessPath: string, enroll = false) {
  if (!path || !witnessPath || path === ':memory:' || witnessPath === ':memory:') throw quarantine();
  const fresh = !existsSync(path);
  if (fresh && (enroll || existsSync(witnessPath))) throw quarantine();
  if (!fresh && !enroll && !existsSync(witnessPath)) {
    throw new Error(`Financial authority quarantined. ${path} exists but its witness ${witnessPath} does not. ` +
      'Upgrading from 0.17 or earlier: stop all writers, back up the database, then follow the upgrade steps in docs/operations.md ' +
      '(holdfast enroll-ledger <database> <witness>). Previously enrolled: the witness is missing. Restore it and do not re-enroll.');
  }
  if (enroll && existsSync(witnessPath)) throw quarantine();
  if (fresh) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, '', { flag: 'wx', mode: 0o600 });
  }
  const db = openDatabase(path, { exclusive: true });
  let connection: DatabaseSync | undefined;
  try {
    const read = db.prepare('SELECT token FROM continuity WHERE id=1');
    const token = () => read.get()?.token;
    if (token() === undefined) {
      if (!fresh && !enroll) throw quarantine();
      transaction(db, () => {
        const first = 'v2:' + randomUUID();
        db.prepare('INSERT INTO continuity VALUES(1,?)').run(first);
        writeFileSync(witnessPath, '', { flag: 'wx', mode: 0o600 });
        const witness = new DatabaseSync(witnessPath);
        try {
          witness.exec('PRAGMA synchronous=FULL; CREATE TABLE witness(id INTEGER PRIMARY KEY CHECK(id=1), token TEXT NOT NULL) STRICT');
          witness.prepare('INSERT INTO witness VALUES(1,?)').run(first);
        } finally { witness.close(); }
      });
    } else if (enroll) throw quarantine();

    if (!existsSync(witnessPath)) throw quarantine();
    const witness = connection = new DatabaseSync(witnessPath);
    const mode = witness.prepare('PRAGMA journal_mode=WAL').get();
    if (mode?.journal_mode !== 'wal') throw quarantine();
    witness.exec('PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000');
    const prior = token();
    if (typeof prior !== 'string' || witness.prepare('SELECT token FROM witness WHERE id=1').get()?.token !== prior) {
      throw quarantine();
    }
    // Retain both handles between commits. Never keep writing to a detached file.
    const identity = (file: string) => {
      const stat = statSync(file, { bigint: true });
      return [stat.dev, stat.ino, stat.birthtimeNs].join('/');
    };
    const files = [path, path + '-wal', witnessPath, witnessPath + '-wal'];
    const identities = files.map(identity);
    const ledgerUpdate = db.prepare('UPDATE continuity SET token=? WHERE id=1 AND token=?');
    const witnessUpdate = witness.prepare('UPDATE witness SET token=? WHERE id=1 AND token=?');
    const witnessToken = witness.prepare('SELECT token FROM witness WHERE id=1');
    let lost = false;
    function advance() {
      try {
        if (lost || db.isTransaction === false || files.some((file, i) => identity(file) !== identities[i])) throw quarantine();
        const current = token();
        const next = 'v2:' + randomUUID();
        if (typeof current !== 'string' || ledgerUpdate.run(next, current).changes !== 1) throw quarantine();
        // Commit witness first. A crash before ledger commit must quarantine the ledger.
        if (witnessUpdate.run(next, current).changes !== 1) throw quarantine();
      } catch (error) {
        lost = true;
        throw error;
      }
    }
    /** False once continuity is lost in this process: the caller must stop serving, reads included. */
    function healthy(): boolean {
      if (lost) return false;
      try {
        if (db.isTransaction || files.some((file, i) => identity(file) !== identities[i]) ||
            witnessToken.get()?.token !== token()) lost = true;
      } catch {
        lost = true;
      }
      return !lost;
    }
    // Retire the old coverage epoch once, including snapshots from before this upgrade.
    if (!prior.startsWith('v2:')) transaction(db, advance);
    bindWitness(db, advance);
    return { db, advance, healthy, closeWitness: () => witness.close() };
  } catch (error) {
    connection?.close();
    db.close();
    throw error;
  }
}
