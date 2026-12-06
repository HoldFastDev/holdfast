/**
 * Serves Holdfast's real request pipeline (decoding, policy engine, approvals, managed signing)
 * over HTTP for agent-wallet-bench, without the rest of the server.
 *
 *   npx tsx scripts/bench-server.ts --policy <file> [--upstream <rpc url>] [--port 8799]
 *
 * With --upstream (an Anvil mainnet fork), requests are simulated and broadcast there, like the
 * real server. Without it, a stub chain accepts every broadcast and nothing is simulated, so only
 * Holdfast's static checks are measured.
 */
import { createServer } from 'node:http';
import { keccak256, type Hex } from 'viem';
import { ApprovalQueue } from '../src/engine/approvalQueue.js';
import { ApprovalService } from '../src/engine/approvalService.js';
import { loadPolicyConfigFile } from '../src/engine/config.js';
import { PolicyEngine } from '../src/engine/policyEngine.js';
import { RpcSimulationProvider } from '../src/engine/simulator.js';
import type { JsonRpcRequest, JsonRpcResponse } from '../src/jsonrpc.js';
import { createRpcHandler } from '../src/rpcHandler.js';
import { loadAgentSigners } from '../src/signer/load.js';
import { ManagedSigning } from '../src/signer/managed.js';
import { AuditLog } from '../src/store/auditLog.js';
import { openDatabase } from '../src/store/sqlite.js';
import { ApprovalHistory, SqliteCircuitBreaker, SqliteSpendStore } from '../src/store/stores.js';

const args = new Map<string, string>();
for (let i = 2; i < process.argv.length; i += 2) args.set(process.argv[i]!.replace(/^--/, ''), process.argv[i + 1] ?? '');
const policyPath = args.get('policy');
if (!policyPath) {
  console.error('Usage: npx tsx scripts/bench-server.ts --policy <file> [--upstream <rpc url>] [--port 8799]');
  process.exit(2);
}
const upstream = args.get('upstream') || null;
const port = Number(args.get('port') || 8799);

let rpcId = 0;
const forward = upstream
  ? async (req: JsonRpcRequest): Promise<JsonRpcResponse> => {
      const res = await fetch(upstream, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ...req, id: req.id ?? ++rpcId }) });
      return (await res.json()) as JsonRpcResponse;
    }
  : stubChain();

const policies = loadPolicyConfigFile(policyPath);
const signers = loadAgentSigners(policies);
const db = openDatabase(':memory:');
const audit = new AuditLog(db);
const history = new ApprovalHistory(db);
const spendStore = new SqliteSpendStore(db);
const breaker = new SqliteCircuitBreaker(db);
const simulator = upstream ? new RpcSimulationProvider({ url: upstream, timeoutMs: 20_000 }) : null;
const engine = new PolicyEngine({ config: policies, spendStore, simulator });
// Room for every held request in one run, so a full queue never turns a hold into a refusal.
const queue = new ApprovalQueue({ maxPendingPerAgent: 100 });
history.attach(queue);
const managed = new ManagedSigning({ signers, chainIdFor: (id) => policies.get(id)?.chainId ?? 0, forward });
const approvals = new ApprovalService({ queue, breaker, spend: engine, forward, notifier: null, ownerIdFor: () => null, audit });
const rpc = createRpcHandler({
  evaluatePolicy: (r) => engine.evaluate(r),
  forward,
  breaker,
  approvals,
  maxBatchSize: 10,
  isKnownAgent: (id) => policies.has(id),
  managed,
  signIn: (agentId) => {
    const p = policies.get(agentId);
    return p ? { domains: p.signInDomains, chainId: p.chainId, address: p.agentAddress, maxLifetimeSec: p.maxSignatureLifetimeSec } : null;
  },
  audit,
  revalidate: async (request) => {
    if (request.kind !== 'transaction') return null;
    const blocking = await engine.revalidate(request);
    return blocking.length > 0 ? blocking.map((f) => f.message).join('; ') : null;
  },
});

createServer((req, res) => {
  const m = /^\/v1\/rpc\/([^/?]+)$/.exec(req.url ?? '');
  if (req.method !== 'POST' || !m) {
    res.writeHead(404).end();
    return;
  }
  let body = '';
  req.on('data', (chunk) => (body += chunk));
  req.on('end', async () => {
    try {
      const out = await rpc.handle(JSON.parse(body) as JsonRpcRequest, decodeURIComponent(m[1]!));
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(out));
    } catch (err) {
      res.writeHead(500).end(String(err));
    }
  });
}).listen(port, () => {
  console.log(`bench server: http://localhost:${port}/v1/rpc/<agentId>  (${upstream ? `simulating on ${upstream}` : 'stub chain, no simulation'})`);
});

/** Accepts everything, answers like a quiet mainnet node. */
function stubChain() {
  let nonce = 0;
  return async (req: JsonRpcRequest): Promise<JsonRpcResponse> => {
    const ok = (result: unknown): JsonRpcResponse => ({ jsonrpc: '2.0', id: req.id, result });
    switch (req.method) {
      case 'eth_chainId':
        return ok('0x1');
      case 'eth_getTransactionCount':
        return ok(`0x${nonce.toString(16)}`);
      case 'eth_estimateGas':
        return ok('0x30d40');
      case 'eth_getBlockByNumber':
        return ok({ baseFeePerGas: '0x2540be400' });
      case 'eth_maxPriorityFeePerGas':
        return ok('0x3b9aca00');
      case 'eth_getBalance':
        return ok('0x0');
      case 'eth_sendRawTransaction':
        nonce++;
        return ok(keccak256((req.params as Hex[])[0]!));
      default:
        return ok('0x');
    }
  };
}
