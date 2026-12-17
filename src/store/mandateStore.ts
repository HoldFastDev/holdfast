/** Mandates that survive restarts: the task, what it has used, and whether it was revoked. */
import { fits, isLive, MandateError, type Mandate, type MandateState, type MandateStore } from '../engine/mandates.js';
import { transaction, type Database } from './sqlite.js';

interface Row {
  mandate: string;
  uses: number;
  usd_micro: bigint;
  spent: string;
  revoked: number;
}

const toJson = (m: Mandate): string => JSON.stringify(m, (_, v: unknown) => (typeof v === 'bigint' ? { $big: v.toString() } : v));
const fromJson = (text: string): Mandate =>
  JSON.parse(text, (_, v: unknown) =>
    typeof v === 'object' && v !== null && '$big' in v && Object.keys(v).length === 1 ? BigInt((v as { $big: string }).$big) : v,
  ) as Mandate;

export class SqliteMandateStore implements MandateStore {
  private readonly insertStmt;
  private readonly getStmt;
  private readonly byAgentStmt;
  private readonly revokeStmt;
  private readonly useStmt;

  constructor(private readonly db: Database) {
    this.insertStmt = db.prepare(
      'INSERT INTO mandates (id, agent_id, mandate, uses, usd_micro, spent, revoked, expires_at, created_at) VALUES (?, ?, ?, 0, 0, ?, 0, ?, ?)',
    );
    this.getStmt = db.prepare('SELECT mandate, uses, usd_micro, spent, revoked FROM mandates WHERE id = ?');
    this.getStmt.setReadBigInts(true);
    this.byAgentStmt = db.prepare('SELECT mandate, uses, usd_micro, spent, revoked FROM mandates WHERE agent_id = ? ORDER BY created_at DESC LIMIT 500');
    this.byAgentStmt.setReadBigInts(true);
    this.revokeStmt = db.prepare('UPDATE mandates SET revoked = 1 WHERE id = ? AND agent_id = ? AND revoked = 0');
    this.useStmt = db.prepare('UPDATE mandates SET uses = uses + 1, usd_micro = ?, spent = ? WHERE id = ?');
  }

  private state(row: Row | undefined): MandateState | undefined {
    if (!row) return undefined;
    const mandate = fromJson(row.mandate);
    return {
      mandate,
      usage: {
        uses: Number(row.uses),
        usd: BigInt(row.usd_micro),
        spent: (JSON.parse(row.spent) as string[]).map((x) => BigInt(x)),
        revoked: Number(row.revoked) === 1,
      },
    };
  }

  add(m: Mandate): void {
    transaction(this.db, () => {
      if (this.getStmt.get(m.id)) throw new MandateError(`id: a mandate "${m.id}" already exists`);
      this.insertStmt.run(m.id, m.agentId, toJson(m), JSON.stringify(m.actions.map(() => '0')), m.expiresAt, m.createdAt);
    });
  }

  get(id: string): MandateState | undefined {
    return this.state(this.getStmt.get(id) as Row | undefined);
  }

  all(agentId: string): MandateState[] {
    return (this.byAgentStmt.all(agentId) as unknown as Row[]).map((r) => this.state(r)!);
  }

  active(agentId: string, now: number): MandateState[] {
    return this.all(agentId)
      .filter((s) => isLive(s, now))
      .sort((x, y) => x.mandate.expiresAt - y.mandate.expiresAt);
  }

  revoke(agentId: string, id: string): boolean {
    return transaction(this.db, () => Number(this.revokeStmt.run(id, agentId).changes) > 0);
  }

  consume(id: string, spent: readonly bigint[], usd: bigint, now: number): boolean {
    return transaction(this.db, () => this.consumeLocked(id, spent, usd, now));
  }

  consumeLocked(id: string, spent: readonly bigint[], usd: bigint, now: number, agentId?: string): boolean {
    if (this.db.isTransaction === false) throw new Error('Mandate consumption requires a transaction');
    const s = this.get(id);
    if (!s || (agentId !== undefined && s.mandate.agentId !== agentId) || !isLive(s, now) || !fits(s, spent, usd)) return false;
    const total = s.usage.spent.map((v, i) => (v + (spent[i] ?? 0n)).toString());
    this.useStmt.run(s.usage.usd + usd, JSON.stringify(total), id);
    return true;
  }
}
