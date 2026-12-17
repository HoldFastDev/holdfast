import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

export interface FreezeRecord {
  agentId: string;
  /** ISO timestamp. */
  frozenAt: string;
  /** Who froze it, e.g. "telegram:123456". */
  frozenBy: string;
  reason: string;
}

/**
 * Per-agent kill switch. While an agent is frozen, every RPC call it makes fails with
 * BLOCK_CRITICAL. Async so a Redis/DB implementation can drop in.
 */
export interface CircuitBreaker {
  isFrozen(agentId: string): Promise<FreezeRecord | null>;
  freeze(agentId: string, frozenBy: string, reason: string): Promise<FreezeRecord>;
  /** Returns true if the agent was frozen. */
  unfreeze(agentId: string): Promise<boolean>;
  list(): Promise<FreezeRecord[]>;
}

export class InMemoryCircuitBreaker implements CircuitBreaker {
  protected readonly records = new Map<string, FreezeRecord>();

  constructor(private readonly now: () => number = Date.now) {}

  frozenNow(agentId: string): boolean {
    return this.records.has(agentId);
  }

  isFrozen(agentId: string): Promise<FreezeRecord | null> {
    return Promise.resolve(this.records.get(agentId) ?? null);
  }

  freeze(agentId: string, frozenBy: string, reason: string): Promise<FreezeRecord> {
    const existing = this.records.get(agentId);
    if (existing) return Promise.resolve(existing);
    const record: FreezeRecord = { agentId, frozenAt: new Date(this.now()).toISOString(), frozenBy, reason };
    this.records.set(agentId, record);
    this.persist();
    return Promise.resolve(record);
  }

  unfreeze(agentId: string): Promise<boolean> {
    const record = this.records.get(agentId);
    if (!record) return Promise.resolve(false);
    this.records.delete(agentId);
    try {
      this.persist();
    } catch (error) {
      this.records.set(agentId, record);
      throw error;
    }
    return Promise.resolve(true);
  }

  list(): Promise<FreezeRecord[]> {
    return Promise.resolve([...this.records.values()]);
  }

  protected persist(): void {
    // in-memory: nothing to do
  }
}

/**
 * Survives restarts: a compromised agent must not come back to life because the proxy rebooted.
 * Writes are atomic (temp file + rename). A corrupt state file stops startup rather than
 * silently unfreezing everyone.
 */
export class FileCircuitBreaker extends InMemoryCircuitBreaker {
  constructor(
    private readonly path: string,
    now?: () => number,
  ) {
    super(now);
    let text: string;
    try {
      text = readFileSync(path, 'utf8');
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return;
      throw err;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new Error(`circuit breaker state ${path} is not valid JSON; refusing to start`);
    }
    if (!Array.isArray(parsed)) throw new Error(`circuit breaker state ${path} must be a JSON array`);
    for (const r of parsed as Partial<FreezeRecord>[]) {
      if (typeof r?.agentId !== 'string') throw new Error(`circuit breaker state ${path} has an invalid record`);
      this.records.set(r.agentId, {
        agentId: r.agentId,
        frozenAt: String(r.frozenAt ?? ''),
        frozenBy: String(r.frozenBy ?? 'unknown'),
        reason: String(r.reason ?? ''),
      });
    }
  }

  protected override persist(): void {
    mkdirSync(dirname(this.path), { recursive: true });
    const tmp = `${this.path}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify([...this.records.values()], null, 2));
    renameSync(tmp, this.path);
  }
}
