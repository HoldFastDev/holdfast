import { basename, dirname, resolve } from 'node:path';
import type { Hono } from 'hono';
import { createAdminHandler, loadDashboardAssets } from './admin/adminApi.js';
import { createApp, type Readiness } from './app.js';
import { createAgentAuthenticator } from './auth.js';
import { config } from './config.js';
import { ApprovalQueue } from './engine/approvalQueue.js';
import { ApprovalService } from './engine/approvalService.js';
import { FileCircuitBreaker, type CircuitBreaker, type FreezeRecord } from './engine/circuitBreaker.js';
import { loadPolicyConfigFile } from './engine/config.js';
import { PolicyEngine } from './engine/policyEngine.js';
import { createSimulationProvider } from './engine/simulator.js';
import { SPEND_WINDOW_MS } from './engine/spendStore.js';
import { microToUsd } from './engine/usd.js';
import { log } from './logger.js';
import { SlidingWindowRateLimiter } from './rateLimiter.js';
import { createTelegramBot, registerTelegramHandlers, type TelegramRuntime } from './notifications/telegram.js';
import { createRpcHandler } from './rpcHandler.js';
import { loadAgentSigners, verifyAgentSigners } from './signer/load.js';
import { loadDenylist } from './engine/threats.js';
import { createPolicyEditor } from './admin/policyEditor.js';
import { ManagedSigning } from './signer/managed.js';
import { AuditLog } from './store/auditLog.js';
import { FINALITY_CHAINS, settlementReconciler } from './store/ethereumSettlement.js';
import { replaceStuckOperation } from './signer/replacement.js';
import type { Database } from './store/sqlite.js';
import { openAuthority } from './store/continuity.js';
import { ApprovalHistory, SqliteCircuitBreaker, SqliteSpendStore } from './store/stores.js';
import { SqliteMandateStore } from './store/mandateStore.js';
import { MandateService } from './engine/mandateService.js';
import { forwardToUpstream } from './upstream.js';
import { VERSION } from './version.js';
import { agentsOpenToTheNetwork } from './requestGuard.js';

export interface Runtime {
  app: Hono;
  telegram: TelegramRuntime | null;
  queue: ApprovalQueue;
  db: Database;
  /** Proves remote signers (KMS, Turnkey) can sign for their agents. Call before serving. */
  verifySigners(): Promise<void>;
  /** Agents that accept requests without a token. */
  agentsWithoutToken(): string[];
  /** Stops background timers (audit pruning). */
  dispose(): void;
}

/** Builds the whole proxy from config. A missing/invalid policy or breaker file throws (fail closed). */
export function buildRuntime(): Runtime {
  const policies = loadPolicyConfigFile(config.policyConfigPath);
  // Key isolation: agents with a `signer` never hold their own key; the firewall signs for them.
  const signers = loadAgentSigners(policies);
  const managed = new ManagedSigning({
    signers,
    chainIdFor: (agentId) => policies.get(agentId)?.chainId ?? 0,
    forward: forwardToUpstream,
  });

  // Durable state: spend ledger, kill switch, audit trail, approval history.
  const witnessPath = process.env.HOLDFAST_WITNESS_PATH ?? config.databasePath + '.witness';
  const { db, closeWitness, healthy } = openAuthority(config.databasePath, witnessPath);
  if (resolve(dirname(witnessPath)) === resolve(dirname(config.databasePath))) {
    log.warn('continuity.witness_colocated', {
      note: 'A backup or snapshot of this directory restores both files and defeats rollback detection. Set HOLDFAST_WITNESS_PATH to separate storage.',
    });
  }
  const audit = new AuditLog(db);
  const history = new ApprovalHistory(db);
  const interrupted = history.closeInterrupted();
  if (interrupted > 0) log.warn('approvals.interrupted_by_restart', { count: interrupted, note: 'recorded as expired. Verify execution outcomes before retrying.' });
  log.info('store.opened', { path: config.databasePath });
  const pruneAudit = (): void => {
    const removed = audit.prune(config.auditRetentionDays);
    if (removed > 0) log.info('audit.pruned', { removed, retentionDays: config.auditRetentionDays });
  };
  pruneAudit();
  const pruneTimer = setInterval(pruneAudit, 6 * 60 * 60 * 1000);
  pruneTimer.unref();

  const simulator = createSimulationProvider(config.simulation);
  log.info('simulation.mode', { mode: config.simulation.mode });

  const fileBreaker = config.circuitBreakerFile ? new FileCircuitBreaker(config.circuitBreakerFile) : undefined;
  if (fileBreaker && db.prepare('SELECT 1 FROM freezes LIMIT 1').get()) {
    throw new Error('SQLite freezes remain active. Review them in database mode before switching to file mode.');
  }
  const spendStore = new SqliteSpendStore(db, fileBreaker?.frozenNow.bind(fileBreaker));
  // A configured denylist that can't be read stops startup (fail closed).
  const threats = config.denylistPath ? loadDenylist(config.denylistPath, basename(config.denylistPath)) : undefined;
  if (threats) log.info('threats.loaded', { source: threats.source, addresses: threats.denylist.size });
  const mandateStore = new SqliteMandateStore(db);
  const engine = new PolicyEngine({ config: policies, spendStore, simulator, mandates: mandateStore, ...(threats ? { threats } : {}) });
  const mandates = new MandateService({
    store: mandateStore,
    policyFor: (agentId) => policies.get(agentId),
    audit,
    onChange: (event, agentId, m, by) => log.info(`mandate.${event}`, { agentId, mandateId: m.id, task: m.task, by }),
  });

  // CIRCUIT_BREAKER_FILE is still honoured; otherwise frozen agents live in the database.
  const rawBreaker: CircuitBreaker = fileBreaker ?? new SqliteCircuitBreaker(db);
  // Lost continuity stops every agent, reads, owner approvals and recovery included, until an operator
  // reconciles and restarts.
  const continuityLost = (agentId: string): FreezeRecord => ({
    agentId, frozenAt: new Date().toISOString(), frozenBy: 'holdfast',
    reason: 'Ledger continuity lost. Restart after verifying the ledger and witness.',
  });
  const breaker: CircuitBreaker = {
    isFrozen: async agentId => healthy() ? rawBreaker.isFrozen(agentId) : continuityLost(agentId),
    freeze: (agentId, by, reason) => rawBreaker.freeze(agentId, by, reason),
    unfreeze: agentId => rawBreaker.unfreeze(agentId),
    list: () => rawBreaker.list(),
  };
  log.info('circuit_breaker.mode', { store: config.circuitBreakerFile ? 'file' : 'database' });

  const ownerIdFor = (agentId: string): string | null => {
    const policy = policies.get(agentId);
    return policy ? (policy.ownerTelegramId ?? config.ownerTelegramId) : null;
  };

  const telegram = config.telegramBotToken ? createTelegramBot(config.telegramBotToken) : null;
  if (!telegram) {
    if (config.adminTokenSha256) log.info('telegram.disabled', { reason: 'TELEGRAM_BOT_TOKEN unset; approve held requests in the dashboard' });
    else log.warn('telegram.disabled', { reason: 'TELEGRAM_BOT_TOKEN and ADMIN_TOKEN_SHA256 unset; held requests will expire unanswered' });
  } else {
    const ownerless = [...policies.keys()].filter((id) => ownerIdFor(id) === null);
    if (ownerless.length > 0) log.warn('telegram.agents_without_owner', { agents: ownerless });
  }

  const queue = new ApprovalQueue({ maxPendingPerAgent: config.maxPendingApprovalsPerAgent });
  history.attach(queue);
  const approvals = new ApprovalService({
    queue,
    breaker,
    spend: engine,
    forward: forwardToUpstream,
    notifier: telegram?.notifier ?? null,
    ownerIdFor,
    audit,
  });
  if (telegram) registerTelegramHandlers(telegram.bot, approvals);

  const authenticate = createAgentAuthenticator(policies);
  const rpc = createRpcHandler({
    journal: spendStore,
    hasAgentToken: id => Boolean(policies.get(id)?.authTokenSha256),
    authorizeHeld: engine.authorizeHeld.bind(engine),
    evaluatePolicy: (request) => engine.evaluate(request),
    forward: forwardToUpstream,
    breaker,
    approvals,
    maxBatchSize: config.maxBatchSize,
    isKnownAgent: (agentId) => policies.has(agentId),
    authenticate,
    rateLimiter: new SlidingWindowRateLimiter(config.interceptRateLimitPerMinute, 60_000),
    managed,
    signIn: (agentId) => {
      const p = policies.get(agentId);
      return p ? { domains: p.signInDomains, chainId: p.chainId, address: p.agentAddress, maxLifetimeSec: p.maxSignatureLifetimeSec } : null;
    },
    audit,
    mandates,
    mandateMode: (agentId) => policies.get(agentId)?.mandates.mode ?? null,
    revalidate: async (request) => {
      if (request.kind !== 'transaction') return null;
      const blocking = await engine.revalidate(request);
      return blocking.length > 0 ? blocking.map((f) => f.message).join('; ') : null;
    },
  });

  const admin = createAdminHandler({
    tokenSha256: config.adminTokenSha256,
    viewerTokenSha256: config.viewerTokenSha256,
    policies: createPolicyEditor({ path: config.policyConfigPath, live: policies, audit, ...(threats ? { threats } : {}) }),
    mandates,
    agents: () =>
      [...policies].map(([agentId, p]) => ({
        agentId,
        address: p.agentAddress,
        chainId: p.chainId,
        managedKey: signers.has(agentId),
        softLimitUsd: microToUsd(p.softLimitUsd),
        dailyLimitUsd: microToUsd(p.dailyLimitUsd),
      })),
    spentTodayUsd: async (agentId) => microToUsd(await spendStore.getWindowTotal(agentId, Date.now(), SPEND_WINDOW_MS)),
    breaker,
    approvals,
    history,
    cancelExecution: id => spendStore.cancelBeforeSign(id),
    replaceExecution: async (id, body) => {
      const agentId = String(spendStore.replaceable(id)?.agent_id ?? '');
      const result = await replaceStuckOperation({
        ledger: spendStore, managed, forward: forwardToUpstream, policyFor: id => policies.get(id),
        halted: () => !healthy(),
      }, id, body);
      if (result.ok) {
        audit.record({ agentId, type: 'approval', title: `Owner unblocked a stuck nonce: ${result.status}`, detail: { execution: id, hash: result.hash } });
      }
      return result;
    },
    executions: before => spendStore.executionHistory(before),
    backlog: () => spendStore.backlog(config.reconcileSettlement),
    audit,
    assets: loadDashboardAssets(),
    version: VERSION,
  });
  const shownHost = config.host === '0.0.0.0' || config.host === '::' ? 'localhost' : config.host.includes(':') ? `[${config.host}]` : config.host;
  if (config.adminTokenSha256) log.info('dashboard.enabled', { url: `http://${shownHost}:${config.port}/dashboard` });
  else log.warn('dashboard.disabled', { reason: 'ADMIN_TOKEN_SHA256 unset (holdfast token)' });

  const readiness = async (): Promise<Readiness> => {
    const checks: Record<string, string> = {};
    try {
      db.prepare('SELECT 1').get();
      checks.database = 'ok';
      if (!healthy()) checks.database = 'error: ledger continuity lost';
    } catch (err) {
      checks.database = `error: ${(err as Error).message}`;
    }
    try {
      const res = await forwardToUpstream({ jsonrpc: '2.0', id: 'readyz', method: 'eth_chainId', params: [] });
      checks.upstream = 'result' in res ? 'ok' : `error: ${res.error.message}`;
    } catch (err) {
      checks.upstream = `error: ${(err as Error).message}`;
    }
    return { ok: Object.values(checks).every((v) => v === 'ok'), checks };
  };

  let timer: ReturnType<typeof setTimeout> | undefined;
  const shutdown = new AbortController();
  const chains = [...new Set([...signers.keys()].map(id => policies.get(id)!.chainId))];
  for (const chainId of chains) {
    if (!config.reconcileSettlement) log.warn('settlement.retain_only', { chainId, reason: 'disabled' });
    else if (!FINALITY_CHAINS.has(chainId)) log.warn('settlement.retain_only', { chainId, reason: 'no_finality_guarantee' });
  }
  const settled = chains.filter(chainId => FINALITY_CHAINS.has(chainId));
  log.info('settlement.backlog', { groups: spendStore.backlog(config.reconcileSettlement) });
  if (config.reconcileSettlement && settled.length > 0) {
    // One upstream serves one chain. A reconciler for any other chain fails its chain check and retains exposure.
    const reconcilers = settled.map(chainId => ({ chainId, run: settlementReconciler(db, spendStore, forwardToUpstream, chainId, shutdown.signal) }));
    let failures = 0;
    let turn = 0;
    const tick = async () => {
      let delay = 15000;
      const { chainId, run } = reconcilers[turn++ % reconcilers.length]!;
      try {
        const status = await run();
        failures = 0;
        if (status !== 'idle') delay = 3000;
        if (status === 'recorded' || status === 'replaced') log.info(`settlement.${status}`, { chainId });
      } catch (error) {
        failures = Math.min(failures + 1, 5);
        delay = 15000 * 2 ** (failures - 1);
        if (!shutdown.signal.aborted) {
          log.warn('settlement.unresolved', { chainId, reason: (error as Error).message, retryAfterMs: delay });
        }
      } finally {
        if (!shutdown.signal.aborted) timer = setTimeout(tick, delay).unref();
      }
    };
    timer = setTimeout(tick, 15000).unref();
  }

  return {
    app: createApp({ rpc, approvals, maxBodyBytes: config.maxBodyBytes, authenticate, admin, readiness, trustProxy: config.trustProxy, version: VERSION }),
    telegram,
    queue,
    db,
    verifySigners: () => verifyAgentSigners(signers),
    agentsWithoutToken: () => agentsOpenToTheNetwork('0.0.0.0', policies.values()),
    dispose: () => {
      shutdown.abort();
      closeWitness();
      clearTimeout(timer);
      clearInterval(pruneTimer);
    },
  };
}
