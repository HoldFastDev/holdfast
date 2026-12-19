import type { MandateMatch } from './mandates.js';

export interface OwnerDecision {
  id: string;
  by: string;
  expiresAt: number;
}

export interface ManagedReservation {
  instruction?: { key: string; digest: string };
  /** heldTotal: rolling spend the owner saw when the payment was held over the daily limit. */
  approval?: OwnerDecision & { dailyOverride: boolean; heldTotal?: bigint };
  now: () => number;
  wallet: string;
  chainId: number;
  nonce: number;
  match: MandateMatch | null;
}

export const SPEND_WINDOW_MS = 24 * 60 * 60 * 1000;

export interface SpendEntry {
  /** Unique id (tx hash or UUID) so a retried request can't be double-counted in Redis. */
  id: string;
  /** Micro-USD. */
  usd: bigint;
  /** Epoch milliseconds. */
  at: number;
}

export interface ReserveResult {
  accepted: boolean;
  /** Window total after the reservation if accepted, otherwise the total it was checked against. */
  totalUsd: bigint;
}

/**
 * Rolling-window spend ledger.
 *
 * `reserve` MUST be atomic (check + append in one step). Otherwise parallel requests can each
 * see the same pre-spend total and collectively blow through the daily limit — the velocity
 * attack the tests exercise with Promise.all.
 *
 * Redis implementation sketch — one sorted set per agent, score = timestamp, member = "<id>:<usd>":
 *
 *   -- KEYS[1] = spend:<agentId>   ARGV = now, windowMs, id, usd, limit
 *   redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1] - ARGV[2])
 *   local total = 0
 *   for _, m in ipairs(redis.call('ZRANGE', KEYS[1], 0, -1)) do
 *     total = total + tonumber(string.match(m, ':(%d+)$'))
 *   end
 *   if total + ARGV[4] > tonumber(ARGV[5]) then return {0, total} end
 *   redis.call('ZADD', KEYS[1], ARGV[1], ARGV[3] .. ':' .. ARGV[4])
 *   redis.call('PEXPIRE', KEYS[1], ARGV[2])
 *   return {1, total + ARGV[4]}
 *
 * Micro-USD totals stay below 2^53 because only transactions under the soft limit are reserved.
 */
export interface SpendStore {
  authorizeManaged?(agentId: string, entry: SpendEntry, limit: bigint, operation: ManagedReservation):
    { totalUsd: bigint; executionId: string | null };
  /** Window total, including older unresolved managed commitments when journaled. */
  getWindowTotal(agentId: string, nowMs: number, windowMs: number): Promise<bigint>;
  /** Atomically append `entry` only if the window total plus `entry.usd` stays within `limitUsd`. */
  reserve(agentId: string, entry: SpendEntry, limitUsd: bigint, windowMs: number): Promise<ReserveResult>;
  /** Unconditional append, e.g. for a transaction a human approved. */
  record(agentId: string, entry: SpendEntry): Promise<void>;
}

/** Single-process store. All mutation happens synchronously inside each call, so `reserve` is atomic. */
export class InMemorySpendStore implements SpendStore {
  private readonly ledgers = new Map<string, SpendEntry[]>();

  private prune(agentId: string, nowMs: number, windowMs: number): SpendEntry[] {
    const cutoff = nowMs - windowMs;
    const live = (this.ledgers.get(agentId) ?? []).filter((e) => e.at > cutoff);
    this.ledgers.set(agentId, live);
    return live;
  }

  private static sum(entries: readonly SpendEntry[]): bigint {
    return entries.reduce((acc, e) => acc + e.usd, 0n);
  }

  getWindowTotal(agentId: string, nowMs: number, windowMs: number): Promise<bigint> {
    return Promise.resolve(InMemorySpendStore.sum(this.prune(agentId, nowMs, windowMs)));
  }

  reserve(agentId: string, entry: SpendEntry, limitUsd: bigint, windowMs: number): Promise<ReserveResult> {
    const live = this.prune(agentId, entry.at, windowMs);
    const total = InMemorySpendStore.sum(live);
    if (live.some((e) => e.id === entry.id)) return Promise.resolve({ accepted: true, totalUsd: total });
    if (total + entry.usd > limitUsd) return Promise.resolve({ accepted: false, totalUsd: total });
    live.push(entry);
    return Promise.resolve({ accepted: true, totalUsd: total + entry.usd });
  }

  record(agentId: string, entry: SpendEntry): Promise<void> {
    const ledger = this.ledgers.get(agentId) ?? [];
    if (!ledger.some((e) => e.id === entry.id)) ledger.push(entry);
    this.ledgers.set(agentId, ledger);
    return Promise.resolve();
  }
}
