import { resolveSimulationSettings, type SimulationSettings } from './engine/simulator.js';

// Load .env from the working directory if present (Node >= 20.12, no dotenv needed).
// Variables already set in the real environment take precedence.
try {
  process.loadEnvFile();
} catch (err) {
  if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
}

class ConfigError extends Error {
  override name = 'ConfigError';
}

function readUrl(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) throw new ConfigError(`${name} is required (see .env.example)`);
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new ConfigError(`${name} is not a valid URL`);
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new ConfigError(`${name} must use http or https`);
  }
  return url.toString();
}

function readInt(name: string, fallback: number, min: number, max: number): number {
  const value = process.env[name]?.trim();
  if (!value) return fallback;
  const n = Number(value);
  if (!Number.isInteger(n) || n < min || n > max) {
    throw new ConfigError(`${name} must be an integer between ${min} and ${max}`);
  }
  return n;
}

export interface Config {
  readonly upstreamRpcUrl: string;
  /** Confirm managed transactions from the upstream node's finalized blocks. On unless set to false. */
  readonly reconcileSettlement: boolean;
  readonly port: number;
  /** Address to listen on. 127.0.0.1 (default) keeps Holdfast off the network; Docker sets 0.0.0.0. */
  readonly host: string;
  readonly upstreamTimeoutMs: number;
  readonly maxBatchSize: number;
  readonly maxBodyBytes: number;
  readonly policyConfigPath: string;
  readonly simulation: SimulationSettings;
  /** null → headless: no Telegram bot, held requests expire unanswered. */
  readonly telegramBotToken: string | null;
  /** Default approver for every agent without a per-agent ownerTelegramId. */
  readonly ownerTelegramId: string | null;
  /** If set, frozen agents persist across restarts in this JSON file. */
  readonly circuitBreakerFile: string | null;
  /** Signing/broadcast calls per agent per minute. */
  readonly interceptRateLimitPerMinute: number;
  readonly maxPendingApprovalsPerAgent: number;
  /** SQLite file for spend, kill switch, audit trail and approval history (":memory:" = nothing persisted). */
  readonly databasePath: string;
  /** Hex SHA-256 of the dashboard admin token; null disables the dashboard and admin API. */
  readonly adminTokenSha256: string | null;
  /** Behind a reverse proxy: take the client address from the last X-Forwarded-For entry. */
  readonly trustProxy: boolean;
  /** Serve agents that have no token even when listening beyond this machine (off: refuse to start). */
  readonly allowAgentsWithoutToken: boolean;
  /** Audit events older than this are deleted. */
  readonly auditRetentionDays: number;
  /** File of known scam addresses (any format with 0x addresses); null = none. */
  readonly denylistPath: string | null;
  /** SHA-256 of a read-only dashboard token; null = none. */
  readonly viewerTokenSha256: string | null;
}

function readOptional(name: string): string | null {
  return process.env[name]?.trim() || null;
}

function readTelegramId(name: string): string | null {
  const value = readOptional(name);
  if (value !== null && !/^\d{1,20}$/.test(value)) throw new ConfigError(`${name} must be a numeric Telegram user id`);
  return value;
}

function readSha256(name: string): string | null {
  const value = readOptional(name)?.toLowerCase() ?? null;
  if (value !== null && !/^[0-9a-f]{64}$/.test(value)) throw new ConfigError(`${name} must be 64 hex characters (run: npm run admin:token)`);
  return value;
}

function readHost(name: string, fallback: string): string {
  const value = readOptional(name) ?? fallback;
  // An IPv4/IPv6 address or a host name; nothing that could smuggle a port or a path.
  if (!/^(?:[A-Za-z0-9.-]{1,253}|[0-9A-Fa-f:]{2,39})$/.test(value)) throw new ConfigError(`${name} must be an address such as 127.0.0.1 or 0.0.0.0`);
  return value;
}

function readBool(name: string): boolean {
  const value = readOptional(name)?.toLowerCase();
  if (value === undefined || value === null) return false;
  if (['1', 'true', 'yes'].includes(value)) return true;
  if (['0', 'false', 'no'].includes(value)) return false;
  throw new ConfigError(`${name} must be true or false`);
}

const upstreamRpcUrl = readUrl('UPSTREAM_RPC_URL');

export const config: Config = Object.freeze({
  upstreamRpcUrl,
  reconcileSettlement: readOptional('HOLDFAST_RECONCILE_SETTLEMENT') !== null
    ? readBool('HOLDFAST_RECONCILE_SETTLEMENT')
    : readOptional('HOLDFAST_RECONCILE_ETHEREUM') === null || readBool('HOLDFAST_RECONCILE_ETHEREUM'),
  port: readInt('PORT', 8787, 1, 65_535),
  host: readHost('HOST', '127.0.0.1'),
  upstreamTimeoutMs: readInt('UPSTREAM_TIMEOUT_MS', 15_000, 100, 300_000),
  maxBatchSize: readInt('MAX_BATCH_SIZE', 50, 1, 1_000),
  maxBodyBytes: readInt('MAX_BODY_BYTES', 1_048_576, 1_024, 50 * 1_048_576),
  policyConfigPath: process.env.POLICY_CONFIG_PATH?.trim() || 'config/policies.json',
  simulation: resolveSimulationSettings(process.env, upstreamRpcUrl),
  telegramBotToken: readOptional('TELEGRAM_BOT_TOKEN'),
  ownerTelegramId: readTelegramId('OWNER_TELEGRAM_ID'),
  circuitBreakerFile: readOptional('CIRCUIT_BREAKER_FILE'),
  interceptRateLimitPerMinute: readInt('INTERCEPT_RATE_LIMIT_PER_MINUTE', 30, 1, 10_000),
  maxPendingApprovalsPerAgent: readInt('MAX_PENDING_APPROVALS_PER_AGENT', 5, 1, 100),
  databasePath: readOptional('DATABASE_PATH') ?? 'data/firewall.db',
  adminTokenSha256: readSha256('ADMIN_TOKEN_SHA256'),
  trustProxy: readBool('TRUST_PROXY'),
  allowAgentsWithoutToken: readBool('ALLOW_AGENTS_WITHOUT_TOKEN'),
  auditRetentionDays: readInt('AUDIT_RETENTION_DAYS', 90, 1, 3650),
  denylistPath: readOptional('DENYLIST_PATH'),
  viewerTokenSha256: readSha256('VIEWER_TOKEN_SHA256'),
});
