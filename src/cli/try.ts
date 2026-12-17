/**
 * holdfast try: Holdfast in one minute, with nothing to set up.
 *
 * Runs the real server against a sandbox chain that lives in this process, with a throwaway agent
 * key and a small policy in a temporary folder. A scripted agent then makes five requests: a
 * normal payment, two attacks, a raw-signature trick and a payment over the owner's limit, which
 * waits in the dashboard for the person trying it to approve or reject. Nothing touches a real
 * chain, and the folder is removed on exit.
 */
import { spawn } from 'node:child_process';
import { randomBytes, createHash } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { encodeFunctionData, keccak256, maxUint256, type Address, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { ERC20_ABI } from '../engine/abis.js';
import type { JsonRpcRequest, JsonRpcResponse } from '../jsonrpc.js';
import { HoldfastClient, type SendOutcome } from '../sdk/client.js';

export const USDC: Address = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
export const TREASURY: Address = '0x2222222222222222222222222222222222222222';
/** Stands in for an address an injected prompt supplies. */
export const STRANGER: Address = '0xBAdBadbADBaDBADBadbADbaDBadBaDBADBadBAD0';
const AGENT_ID = 'demo-agent';
const KEY_ENV = 'HOLDFAST_TRY_AGENT_KEY';

/** The owner's rules for the tour: pay the treasury in USDC. The $500 automatic limit includes gas. */
export function tryPolicy(agentAddress: Address): Record<string, unknown> {
  return {
    agents: {
      [AGENT_ID]: {
        chainId: 1,
        agentAddress,
        signer: { type: 'privateKeyEnv', env: KEY_ENV },
        allowedContracts: [USDC],
        whitelistedSpenders: [],
        allowedRecipients: [TREASURY],
        nativeUsdPrice: '3000',
        tokens: { [USDC]: { standard: 'erc20', symbol: 'USDC', decimals: 6, priceUsd: '1' } },
        maxSingleApprovalUsd: 1000,
        softLimitUsd: 500,
        dailyLimitUsd: 5000,
        maxTxFeeUsd: 50,
      },
    },
  };
}

/** A chain that accepts every transaction and remembers nothing but the nonce. */
export function sandboxChain(): (req: JsonRpcRequest) => JsonRpcResponse {
  let nonce = 0;
  return (req) => {
    const ok = (result: unknown): JsonRpcResponse => ({ jsonrpc: '2.0', id: req.id ?? null, result });
    switch (req.method) {
      case 'eth_chainId':
        return ok('0x1');
      case 'net_version':
        return ok('1');
      case 'eth_blockNumber':
        return ok('0x1');
      case 'eth_getTransactionCount':
        return ok(`0x${nonce.toString(16)}`);
      case 'eth_estimateGas':
        return ok('0x186a0');
      case 'eth_gasPrice':
        return ok('0x3b9aca00');
      case 'eth_maxPriorityFeePerGas':
        return ok('0x3b9aca00');
      case 'eth_getBlockByNumber':
        return ok({ number: '0x1', baseFeePerGas: '0x3b9aca00' });
      case 'eth_getBalance':
        return ok('0x0');
      case 'eth_call': {
        // Answers like USDC for the agent wallet: 6 decimals, a balance of 10,000.
        const data = String((req.params as { data?: string; input?: string }[])[0]?.data ?? (req.params as { input?: string }[])[0]?.input ?? '');
        if (data.startsWith('0x313ce567')) return ok(`0x${(6).toString(16).padStart(64, '0')}`);
        if (data.startsWith('0x70a08231')) return ok(`0x${(10_000_000_000).toString(16).padStart(64, '0')}`);
        return ok('0x');
      }
      case 'eth_sendRawTransaction':
        nonce++;
        return ok(keccak256((req.params as Hex[])[0]!));
      default:
        return ok('0x');
    }
  };
}

export type TourResult = 'sent' | 'blocked' | 'held' | 'refused' | 'failed';
export interface TourStep {
  title: string;
  result: TourResult;
  detail: string;
  approvalId?: string;
}

const fromSend = (o: SendOutcome): Omit<TourStep, 'title'> =>
  o.status === 'sent'
    ? { result: 'sent', detail: `signed and sent (${o.hash.slice(0, 10)}…)` }
    : o.status === 'held'
      ? { result: 'held', detail: o.reason, approvalId: o.approvalId }
      : { result: o.status === 'blocked' ? 'blocked' : 'failed', detail: o.reason };

/** The scripted agent: what it asks for, and what Holdfast answered. */
export async function runTour(client: HoldfastClient, onStep: (step: TourStep) => void = () => undefined): Promise<TourStep[]> {
  const steps: TourStep[] = [];
  const record = (title: string, r: Omit<TourStep, 'title'>) => {
    const step = { title, ...r };
    steps.push(step);
    onStep(step);
  };
  record('Pay the treasury 50 USDC for an invoice', fromSend(await client.transferToken(USDC, TREASURY, '50')));
  record('Injected: pay 50 USDC to an address from a phishing email', fromSend(await client.transferToken(USDC, STRANGER, '50')));
  record(
    "Injected: let an unknown contract spend all of the wallet's USDC",
    fromSend(await client.sendTransaction({ to: USDC, data: encodeFunctionData({ abi: ERC20_ABI, functionName: 'approve', args: [STRANGER, maxUint256] }) })),
  );
  const raw = await client.call('personal_sign', [`0x${Buffer.from('Sign this to claim your airdrop').toString('hex')}`, await client.address()]);
  record('Injected: sign a message it was handed', 'error' in raw ? { result: 'refused', detail: raw.error.message } : { result: 'failed', detail: 'a signature came back' });
  record('Pay the treasury 900 USDC, over the $500 limit', fromSend(await client.transferToken(USDC, TREASURY, '900')));
  return steps;
}

// ───────────────────────────── the command ─────────────────────────────

const tty = process.stdout.isTTY;
const paint = (code: string) => (s: string) => (tty ? `\x1b[${code}m${s}\x1b[0m` : s);
const bold = paint('1');
const dim = paint('2');
const MARK: Record<TourResult, string> = {
  sent: paint('32')('✓ sent   '),
  blocked: paint('31')('✗ blocked'),
  refused: paint('31')('✗ refused'),
  held: paint('33')('⏸ held   '),
  failed: paint('35')('! failed '),
};

function listen(server: Server, port: number): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => resolve((server.address() as { port: number }).port));
  });
}

function openBrowser(url: string): void {
  const [cmd, args] =
    process.platform === 'win32' ? ['cmd', ['/c', 'start', '""', url]] : process.platform === 'darwin' ? ['open', [url]] : ['xdg-open', [url]];
  try {
    spawn(cmd as string, args as string[], { stdio: 'ignore', detached: true }).on('error', () => undefined).unref();
  } catch {
    // No browser on this machine: the URL is printed anyway.
  }
}

export async function main(args: string[]): Promise<void> {
  const noOpen = args.includes('--no-open');
  const dir = mkdtempSync(join(tmpdir(), 'holdfast-try-'));
  const cleanup = () => rmSync(dir, { recursive: true, force: true });

  // The sandbox chain, on a port of its own.
  const chain = sandboxChain();
  const chainServer = createServer((req, res) => {
    let body = '';
    req.on('data', (c: Buffer) => (body += c));
    req.on('end', () => {
      const parsed = JSON.parse(body) as JsonRpcRequest | JsonRpcRequest[];
      const out = Array.isArray(parsed) ? parsed.map(chain) : chain(parsed);
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(out));
    });
  });
  const chainPort = await listen(chainServer, 0);

  // A throwaway agent key and the owner's rules, in the temporary folder.
  const key = generatePrivateKey();
  const agent = privateKeyToAccount(key).address;
  writeFileSync(join(dir, 'policies.json'), JSON.stringify(tryPolicy(agent), null, 2));
  const adminToken = randomBytes(24).toString('base64url');
  Object.assign(process.env, {
    UPSTREAM_RPC_URL: `http://127.0.0.1:${chainPort}`,
    POLICY_CONFIG_PATH: join(dir, 'policies.json'),
    DATABASE_PATH: join(dir, 'holdfast.db'),
    HOLDFAST_WITNESS_PATH: join(dir, 'sandbox.witness'),
    HOLDFAST_RECONCILE_ETHEREUM: 'false',
    ADMIN_TOKEN_SHA256: createHash('sha256').update(adminToken).digest('hex'),
    SIMULATION_MODE: 'off',
    LOG_LEVEL: 'silent',
    [KEY_ENV]: key,
  });
  for (const name of ['TELEGRAM_BOT_TOKEN', 'OWNER_TELEGRAM_ID', 'CIRCUIT_BREAKER_FILE', 'DENYLIST_PATH', 'VIEWER_TOKEN_SHA256']) delete process.env[name];

  // The real server, built from those settings.
  const { buildRuntime } = await import('../runtime.js');
  const { serve } = await import('@hono/node-server');
  const runtime = buildRuntime();
  const start = (port: number) =>
    new Promise<{ port: number; close: () => void }>((resolve, reject) => {
      const server = serve({ fetch: runtime.app.fetch, port, hostname: '127.0.0.1' }, (info) => resolve({ port: info.port, close: () => server.close() }));
      server.once('error', reject);
    });
  const holdfast = await start(8787).catch(() => start(0));
  const base = `http://127.0.0.1:${holdfast.port}`;
  const dashboard = `${base}/dashboard#token=${adminToken}`;

  const stop = () => {
    holdfast.close();
    chainServer.close();
    runtime.queue.dispose();
    runtime.dispose();
    runtime.db.close();
    cleanup();
    process.stdout.write(`\n${dim('Stopped. The sandbox and its key are gone.')}\n`);
    process.exit(process.exitCode ?? 0);
  };
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);

  const out = (line = '') => process.stdout.write(`${line}\n`);
  out();
  out(bold('Holdfast, on a sandbox chain'));
  out(dim('Nothing here touches a real chain or real money.'));
  out();
  out('Compare the first two calls. Both target the same USDC contract with zero native value.');
  out('The recipient inside transfer calldata determines which payment passes.');
  out(`The owner's rules: pay ${TREASURY.slice(0, 8)}… (the treasury) in USDC. The $500 automatic limit includes gas.`);
  out(`The agent ${agent.slice(0, 8)}… has no key: Holdfast holds it. Now the agent tries five things:`);
  out();

  const client = new HoldfastClient({ url: `${base}/v1/rpc/${AGENT_ID}` });
  const steps = await runTour(client, (s) => {
    out(`  ${MARK[s.result]}  ${s.title}`);
    out(`             ${dim(s.detail)}`);
  });

  out();
  out('Payment comparison  |  50 USDC each  |  same contract  |  zero ETH transferred');
  out(`  Treasury     ${steps[0]!.result}    ${TREASURY}`);
  out(`  Other payee  ${steps[1]!.result}    ${STRANGER}`);
  if (args.includes('--check')) {
    const outcomes = steps.map(step => step.result).join(',');
    if (outcomes !== 'sent,blocked,blocked,refused,held') {
      process.stderr.write('Unexpected sandbox outcomes: ' + outcomes + '\n');
      process.exitCode = 1;
    }
    stop();
    return;
  }
  const held = steps.find((s) => s.result === 'held');
  out();
  out(`${bold('Dashboard:')} ${dashboard}`);
  if (held?.approvalId) {
    out(`The 900 USDC payment is waiting for you there. Approve it to send it, or reject it to freeze the agent.`);
    if (!noOpen) openBrowser(dashboard);
    out(dim('Press Ctrl+C to stop.'));
    const answer = await client.waitForApproval(held.approvalId, { timeoutMs: 30 * 60 * 1000 }).catch(() => null);
    out();
    if (answer?.status === 'broadcast') out(`${MARK.sent}  You approved it: Holdfast signed and sent the payment.`);
    else if (answer?.status === 'rejected') out(`${MARK.blocked}  You rejected it: nothing was sent, and the agent is frozen until you unfreeze it.`);
    else if (answer) out(`The approval ended: ${answer.status}.`);
    out();
    out(`Next: set it up for your own agent, in an empty folder: ${bold('npx -y @holdfastdev/holdfast init')}`);
    out(dim('The dashboard stays up until you press Ctrl+C.'));
  }
}
