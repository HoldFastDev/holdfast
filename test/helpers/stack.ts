import { replaceStuckOperation } from '../../src/signer/replacement.js';
import { writeFileSync } from 'node:fs';
import { createPolicyEditor } from '../../src/admin/policyEditor.js';
/** A full firewall stack (SQLite in memory, fake chain) for end-to-end tests. */
import { createHash } from 'node:crypto';
import { encodeFunctionData, keccak256, type Address, type Hex } from 'viem';
import { createAdminHandler, type AdminRequest, type DashboardAssets } from '../../src/admin/adminApi.js';
import { ERC20_ABI } from '../../src/engine/abis.js';
import { ApprovalQueue } from '../../src/engine/approvalQueue.js';
import { ApprovalService } from '../../src/engine/approvalService.js';
import { parsePolicyConfig } from '../../src/engine/config.js';
import { PolicyEngine } from '../../src/engine/policyEngine.js';
import { SPEND_WINDOW_MS } from '../../src/engine/spendStore.js';
import { microToUsd } from '../../src/engine/usd.js';
import type { JsonRpcRequest, JsonRpcResponse } from '../../src/jsonrpc.js';
import { createRpcHandler } from '../../src/rpcHandler.js';
import { ManagedSigning } from '../../src/signer/managed.js';
import { signerFromPrivateKey, type AgentSigner } from '../../src/signer/signer.js';
import type { ThreatIntel } from '../../src/engine/threats.js';
import { AuditLog } from '../../src/store/auditLog.js';
import { openDatabase, type Database } from '../../src/store/sqlite.js';
import { ApprovalHistory, SqliteCircuitBreaker, SqliteSpendStore } from '../../src/store/stores.js';
import { SqliteMandateStore } from '../../src/store/mandateStore.js';
import { MandateService } from '../../src/engine/mandateService.js';

/** Anvil test account #1. Public test key: never fund it. */
export const KEY: Hex = '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d';
export const AGENT: Address = '0x70997970C51812dc3A010C7d01b50e0d17dc79C8';
export const TREASURY: Address = '0x2222222222222222222222222222222222222222';
export const ATTACKER: Address = '0xbadbadbadbadbadbadbadbadbadbadbadbadbad0';
export const USDC: Address = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
export const ADMIN_TOKEN = 'test-admin-token-0123456789abcdef';
export const VIEWER_TOKEN = 'test-viewer-token-0123456789abcdef';
const GWEI = 10n ** 9n;

export const usdc = (n: number): bigint => BigInt(n) * 1_000_000n;
export const transfer = (to: Address, amount: bigint): Hex => encodeFunctionData({ abi: ERC20_ABI, functionName: 'transfer', args: [to, amount] });
export const SMALL = { to: USDC, data: transfer(TREASURY, usdc(10)) };
export const DRAIN = { to: USDC, data: transfer(ATTACKER, usdc(10)) };
export const BIG = { to: USDC, data: transfer(TREASURY, usdc(1000)) };

export function policy(extra: Record<string, unknown> = {}) {
  return {
    chainId: 1,
    agentAddress: AGENT,
    allowedContracts: [USDC, TREASURY],
    whitelistedSpenders: [],
    allowedRecipients: [TREASURY],
    nativeUsdPrice: '3000',
    tokens: { [USDC]: { standard: 'erc20', symbol: 'USDC', decimals: 6, priceUsd: '1' } },
    maxSingleApprovalUsd: 1000,
    softLimitUsd: 500,
    dailyLimitUsd: 5000,
    ...extra,
  };
}

export class FakeChain {
  chainId = 1;
  pending = 0;
  readonly sent: Hex[] = [];
  /** eth_call answers keyed by `${to}:${selector}` (lowercase); unlisted calls answer 0x1. */
  readonly reads = new Map<string, Hex>();
  balanceWei = 0n;
  forward = async (req: JsonRpcRequest): Promise<JsonRpcResponse> => {
    const ok = (result: unknown): JsonRpcResponse => ({ jsonrpc: '2.0', id: req.id, result });
    switch (req.method) {
      case 'eth_chainId':
        return ok(`0x${this.chainId.toString(16)}`);
      case 'eth_getTransactionCount':
        return ok(`0x${this.pending.toString(16)}`);
      case 'eth_estimateGas':
        return ok('0xc350');
      case 'eth_getBlockByNumber':
        return ok({ baseFeePerGas: `0x${(10n * GWEI).toString(16)}` });
      case 'eth_maxPriorityFeePerGas':
        return ok(`0x${GWEI.toString(16)}`);
      case 'eth_call': {
        const [call] = req.params as [{ to?: string; data?: string }];
        const answer = this.reads.get(`${String(call?.to).toLowerCase()}:${String(call?.data).slice(0, 10).toLowerCase()}`);
        return ok(answer ?? '0x1');
      }
      case 'eth_getBalance':
        return ok(`0x${this.balanceWei.toString(16)}`);
      case 'eth_sendRawTransaction': {
        const raw = (req.params as Hex[])[0]!;
        this.sent.push(raw);
        this.pending++;
        return ok(keccak256(raw));
      }
      default:
        return ok('0x1');
    }
  };
}

export const ASSETS: DashboardAssets = { html: '<!doctype html><script src="/dashboard/app.js" defer></script>', js: 'console.log(1)', css: 'body{}' };

export function buildStack(
  opts: {
    db?: Database;
    chain?: FakeChain;
    fileBreaker?: import('../../src/engine/circuitBreaker.js').FileCircuitBreaker;
    authenticate?: (id: string, token: string | null) => boolean;
    now?: () => number;
    tokenSha256?: string | null;
    policy?: Record<string, unknown>;
    signer?: AgentSigner;
    threats?: ThreatIntel;
    /** Write the policy document here and enable editing it from the admin API. */
    policyPath?: string;
  } = {},
) {
  const db = opts.db ?? openDatabase(':memory:');
  const policyDocument = { agents: { 'agent-a': policy({ signer: { type: 'privateKeyEnv', env: 'UNUSED' }, ...opts.policy }), 'agent-b': policy() } };
  const config = parsePolicyConfig(policyDocument);
  if (opts.policyPath) writeFileSync(opts.policyPath, JSON.stringify(policyDocument, null, 2));
  const chainId = typeof opts.policy?.chainId === 'number' ? opts.policy.chainId : 1;
  const chain = opts.chain ?? new FakeChain();
  if (!opts.chain) chain.chainId = chainId;
  const audit = new AuditLog(db, opts.now);
  const history = new ApprovalHistory(db);
  const spendStore = new SqliteSpendStore(db, opts.fileBreaker?.frozenNow.bind(opts.fileBreaker));
  const breaker = opts.fileBreaker ?? new SqliteCircuitBreaker(db);
  const mandateStore = new SqliteMandateStore(db);
  const engine = new PolicyEngine({ config, spendStore, mandates: mandateStore, ...(opts.now ? { now: opts.now } : {}), ...(opts.threats ? { threats: opts.threats } : {}) });
  const mandates = new MandateService({ store: mandateStore, policyFor: (id) => config.get(id), audit, ...(opts.now ? { now: opts.now } : {}) });
  const queue = new ApprovalQueue();
  history.attach(queue);
  const signers = new Map([['agent-a', opts.signer ?? signerFromPrivateKey(KEY)]]);
  const managed = new ManagedSigning({ signers, chainIdFor: () => chainId, forward: chain.forward });
  const approvals = new ApprovalService({
    queue,
    breaker,
    spend: engine,
    forward: chain.forward,
    notifier: null,
    ownerIdFor: () => '1001',
    audit,
  });
  const rpc = createRpcHandler({
    journal: spendStore,
    ...(opts.authenticate ? { authenticate: opts.authenticate, hasAgentToken: () => true } : {}),
    authorizeHeld: engine.authorizeHeld.bind(engine),
    evaluatePolicy: (r) => engine.evaluate(r),
    forward: chain.forward,
    breaker,
    approvals,
    maxBatchSize: 10,
    isKnownAgent: (id) => config.has(id),
    managed,
    signIn: (id) => {
      const p = config.get(id);
      return p ? { domains: p.signInDomains, chainId: p.chainId, address: p.agentAddress, maxLifetimeSec: p.maxSignatureLifetimeSec } : null;
    },
    audit,
    mandates,
    mandateMode: (id) => config.get(id)?.mandates.mode ?? null,
  });
  const admin = createAdminHandler({
    tokenSha256: opts.tokenSha256 === undefined ? sha256Hex(ADMIN_TOKEN) : opts.tokenSha256,
    viewerTokenSha256: sha256Hex(VIEWER_TOKEN),
    policies: opts.policyPath ? createPolicyEditor({ path: opts.policyPath, live: config, audit }) : null,
    mandates,
    agents: () =>
      [...config].map(([agentId, p]) => ({
        agentId,
        address: p.agentAddress,
        chainId: p.chainId,
        managedKey: signers.has(agentId),
        softLimitUsd: microToUsd(p.softLimitUsd),
        dailyLimitUsd: microToUsd(p.dailyLimitUsd),
      })),
    spentTodayUsd: async (id) => microToUsd(await spendStore.getWindowTotal(id, Date.now(), SPEND_WINDOW_MS)),
    breaker,
    approvals,
    history,
    cancelExecution: id => spendStore.cancelBeforeSign(id),
    replaceExecution: (id, body) => replaceStuckOperation({ ledger: spendStore, managed, forward: chain.forward, policyFor: id => config.get(id) }, id, body),
    executions: before => spendStore.executionHistory(before),
    audit,
    assets: ASSETS,
    version: 'test',
    heartbeatMs: 50,
    ...(opts.now ? { now: opts.now } : {}),
  });

  let id = 0;
  const send = async (tx: Record<string, unknown>, agent = 'agent-a') =>
    (await rpc.handle({ jsonrpc: '2.0', id: ++id, method: 'eth_sendTransaction', params: [{ from: AGENT, ...tx }] }, agent)) as JsonRpcResponse;
  const call = async (method: string, params: unknown[], agent = 'agent-a') =>
    (await rpc.handle({ jsonrpc: '2.0', id: ++id, method, params }, agent)) as JsonRpcResponse;

  const request = (method: string, path: string, init: { token?: string | null; body?: string; ip?: string; signal?: AbortSignal } = {}): AdminRequest => {
    const url = new URL(`http://x${path}`);
    const token = init.token === undefined ? ADMIN_TOKEN : init.token;
    return {
      method,
      path: url.pathname,
      query: url.searchParams,
      header: (name) => (name.toLowerCase() === 'authorization' && token !== null ? `Bearer ${token}` : undefined),
      body: init.body ?? '',
      clientIp: init.ip ?? '10.0.0.1',
      ...(init.signal ? { signal: init.signal } : {}),
    };
  };
  const adminJson = async (method: string, path: string, init: Parameters<typeof request>[2] = {}) => {
    const res = await admin.handle(request(method, path, init));
    if (!res) throw new Error(`no admin route for ${path}`);
    return { status: res.status, headers: res.headers, body: JSON.parse(String(res.body)) as Record<string, unknown> };
  };

  return { policyDocument, config, db, managed, chain, audit, history, spendStore, breaker, engine, queue, approvals, rpc, admin, send, call, request, adminJson, mandates, mandateStore };
}

export function sha256Hex(s: string): string {
  return createHash('sha256').update(s, 'utf8').digest('hex');
}
