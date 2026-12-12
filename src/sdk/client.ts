/**
 * Holdfast client: what an agent (or the MCP server) uses to transact through Holdfast.
 *
 * Every send resolves to one of four outcomes instead of throwing, because "blocked" and "held for
 * the owner" are normal answers an agent has to handle, not exceptions:
 *
 *   sent     the transaction passed policy and was broadcast (hash)
 *   held     waiting for the owner on Telegram / the dashboard (approvalId; poll or wait)
 *   blocked  refused by policy, simulation or the kill switch (reason; do not work around it)
 *   failed   anything else: reverts at gas estimation, node errors, bad parameters
 *
 * Only transport failures (Holdfast unreachable, HTTP errors) throw.
 * No dependencies beyond viem's ABI encoder; works in Node 18+, Bun, Deno and browsers.
 */
import { decodeAbiParameters, encodeFunctionData, getAddress, isAddress, type Address, type Hex } from 'viem';

export interface HoldfastClientOptions {
  /** The agent's endpoint, e.g. https://holdfast.example.com/v1/rpc/treasury-bot */
  url: string;
  /** The agent's bearer token (policy `authTokenSha256`), if configured. */
  token?: string | undefined;
  /** Injectable for tests and custom transports. */
  fetch?: typeof fetch;
  /** Per-request timeout. Default 60s (simulation and signing included). */
  timeoutMs?: number;
}

export interface TransactionRequest {
  to: Address;
  /** Wei. */
  value?: bigint;
  data?: Hex;
  gas?: bigint;
  maxFeePerGas?: bigint;
  maxPriorityFeePerGas?: bigint;
  /**
   * The most this should cost, in USD (value + tokens out + gas). Holdfast blocks the transaction
   * if decoding or simulation shows it would cost more. Use it whenever calldata comes from
   * somewhere else (a swap API, a website, another agent).
   */
  maxSpendUsd?: number;
}

export interface Finding {
  rule: string;
  verdict: string;
  message: string;
}

export interface SimulatedChange {
  asset: string;
  delta: string;
  usdValue: number | null;
  counterparty: string;
}

export type SendOutcome =
  | { status: 'sent'; hash: Hex }
  | { status: 'held'; approvalId: string; expiresAt: string; reason: string; ownerNotified: boolean; simulatedChanges: SimulatedChange[] }
  | { status: 'blocked'; verdict: 'REJECT' | 'BLOCK_CRITICAL'; reason: string; findings: Finding[] }
  | { status: 'failed'; reason: string };

export type SignOutcome =
  | { status: 'signed'; signature: Hex }
  | Exclude<SendOutcome, { status: 'sent' }>;

export type ApprovalStatus = 'pending' | 'processing' | 'broadcast' | 'failed' | 'rejected' | 'expired' | 'cancelled';

export interface ApprovalState {
  approvalId: string;
  status: ApprovalStatus;
  expiresAt: string;
  /** Tx hash (transactions) or signature (typed data) once broadcast. */
  result: string | null;
  error: string | null;
}

/** A task the owner gave the agent (a mandate). Transactions must fit one when mandates are required. */
export interface TaskInfo {
  id: string;
  task: string;
  status: 'active' | 'used' | 'expired' | 'revoked';
  /** What the task allows, as the owner wrote it. */
  allow: unknown[];
  maxUsd: number | null;
  uses: number;
  used: number;
  spentUsd: number;
  expiresAt: string;
  issuedBy: string;
  /** Per allowed action, what is left ("30 USDC left to pay"), or null. */
  remaining?: (string | null)[];
}

export interface Tasks {
  /** off: tasks are not used. optional: a matching task lifts the soft-limit hold. required: every transaction must fit a task. */
  mode: 'off' | 'optional' | 'required';
  tasks: TaskInfo[];
}

/** The exact text an owner signs to issue a task (EIP-191). */
export { mandateText } from '../engine/mandates.js';

export class HoldfastError extends Error {
  override name = 'HoldfastError';
  constructor(
    message: string,
    readonly status?: number,
  ) {
    super(message);
  }
}

type Blocked = Extract<SendOutcome, { status: 'blocked' }>;

/** Raised by reads when the agent is frozen, so sends can surface it as a `blocked` outcome. */
class BlockedError extends HoldfastError {
  constructor(readonly outcome: Blocked) {
    super(outcome.reason);
  }
}

interface RpcErrorObject {
  code: number;
  message: string;
  data?: unknown;
}

const HELD = -32001;
const FINAL: ReadonlySet<ApprovalStatus> = new Set(['broadcast', 'failed', 'rejected', 'expired', 'cancelled']);
const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const hex = (n: bigint): Hex => `0x${n.toString(16)}`;

const ERC20 = [
  { type: 'function', name: 'balanceOf', stateMutability: 'view', inputs: [{ name: 'a', type: 'address' }], outputs: [{ name: '', type: 'uint256' }] },
  { type: 'function', name: 'decimals', stateMutability: 'view', inputs: [], outputs: [{ name: '', type: 'uint8' }] },
  { type: 'function', name: 'symbol', stateMutability: 'view', inputs: [], outputs: [{ name: '', type: 'string' }] },
  { type: 'function', name: 'transfer', stateMutability: 'nonpayable', inputs: [{ name: 'to', type: 'address' }, { name: 'amount', type: 'uint256' }], outputs: [{ name: '', type: 'bool' }] },
  { type: 'function', name: 'approve', stateMutability: 'nonpayable', inputs: [{ name: 'spender', type: 'address' }, { name: 'amount', type: 'uint256' }], outputs: [{ name: '', type: 'bool' }] },
] as const;

/** "1.5" with 6 decimals → 1500000n. Exact (no floating point); rejects more decimals than the token has. */
export function parseAmount(amount: string, decimals: number): bigint {
  const s = amount.trim();
  if (!/^\d+(\.\d+)?$/.test(s)) throw new HoldfastError(`"${amount}" is not a positive decimal amount`);
  const [whole, frac = ''] = s.split('.') as [string, string?];
  if (frac.length > decimals) throw new HoldfastError(`"${amount}" has more than ${decimals} decimal places`);
  return BigInt(whole) * 10n ** BigInt(decimals) + BigInt((frac || '0').padEnd(decimals, '0').slice(0, decimals) || '0');
}

/** 1500000n with 6 decimals → "1.5". */
export function formatAmount(value: bigint, decimals: number): string {
  const neg = value < 0n;
  const v = neg ? -value : value;
  const base = 10n ** BigInt(decimals);
  const frac = (v % base).toString().padStart(decimals, '0').replace(/0+$/, '');
  return `${neg ? '-' : ''}${v / base}${frac ? `.${frac}` : ''}`;
}

export class HoldfastClient {
  private readonly fetchFn: typeof fetch;
  private readonly timeoutMs: number;
  private nextId = 1;
  private cachedAddress: Address | null = null;

  constructor(private readonly options: HoldfastClientOptions) {
    let url: URL;
    try {
      url = new URL(options.url);
    } catch {
      throw new HoldfastError(`Invalid Holdfast URL: ${options.url}`);
    }
    if (!/\/v1\/rpc\/[A-Za-z0-9_-]{1,64}\/?$/.test(url.pathname)) {
      throw new HoldfastError('The Holdfast URL must end in /v1/rpc/<agentId>');
    }
    this.fetchFn = options.fetch ?? globalThis.fetch.bind(globalThis);
    this.timeoutMs = options.timeoutMs ?? 60_000;
  }

  /** Raw JSON-RPC call. Returns the result, or the error object for the caller to interpret. */
  async call(method: string, params: unknown[] = []): Promise<{ result: unknown } | { error: RpcErrorObject }> {
    const body = JSON.stringify({ jsonrpc: '2.0', id: this.nextId++, method, params }, (_k, v: unknown) => (typeof v === 'bigint' ? hex(v) : v));
    const res = await this.http(this.options.url, { method: 'POST', body, headers: { 'content-type': 'application/json' } });
    const json = (await res.json()) as unknown;
    if (!isRecord(json)) throw new HoldfastError('Holdfast returned a malformed response');
    if (isRecord(json.error)) return { error: json.error as unknown as RpcErrorObject };
    return { result: json.result };
  }

  /** The agent's wallet address (the key is held by Holdfast, not the agent). */
  async address(): Promise<Address> {
    const r = await this.resolveFrom();
    if ('outcome' in r) throw new HoldfastError(r.outcome.reason);
    return r.address;
  }

  async sendTransaction(tx: TransactionRequest): Promise<SendOutcome> {
    const from = await this.resolveFrom();
    if ('outcome' in from) return from.outcome;
    const params: Record<string, unknown> = { from: from.address, to: tx.to, value: tx.value ?? 0n, data: tx.data ?? '0x' };
    if (tx.gas !== undefined) params.gas = tx.gas;
    if (tx.maxFeePerGas !== undefined) params.maxFeePerGas = tx.maxFeePerGas;
    if (tx.maxPriorityFeePerGas !== undefined) params.maxPriorityFeePerGas = tx.maxPriorityFeePerGas;
    if (tx.maxSpendUsd !== undefined) params.holdfast = { maxSpendUsd: tx.maxSpendUsd };
    const res = await this.call('eth_sendTransaction', [params]);
    if ('result' in res) return typeof res.result === 'string' ? { status: 'sent', hash: res.result as Hex } : { status: 'failed', reason: 'no transaction hash returned' };
    return interpret(res.error);
  }

  /** ERC-20 transfer by human amount, e.g. transferToken(USDC, alice, "25.50"). */
  async transferToken(token: Address, to: Address, amount: string): Promise<SendOutcome> {
    let decimals: number;
    try {
      decimals = await this.tokenDecimals(token);
    } catch (err) {
      if (err instanceof BlockedError) return err.outcome;
      throw err;
    }
    const data = encodeFunctionData({ abi: ERC20, functionName: 'transfer', args: [to, parseAmount(amount, decimals)] });
    return this.sendTransaction({ to: token, data });
  }

  async signTypedData(typedData: unknown): Promise<SignOutcome> {
    const from = await this.resolveFrom();
    if ('outcome' in from) return from.outcome;
    const res = await this.call('eth_signTypedData_v4', [from.address, typeof typedData === 'string' ? typedData : JSON.stringify(typedData, (_k, v: unknown) => (typeof v === 'bigint' ? v.toString() : v))]);
    if ('result' in res) return typeof res.result === 'string' ? { status: 'signed', signature: res.result as Hex } : { status: 'failed', reason: 'no signature returned' };
    return interpret(res.error) as SignOutcome;
  }

  async approvalStatus(approvalId: string): Promise<ApprovalState> {
    if (!/^[0-9a-f-]{36}$/.test(approvalId)) throw new HoldfastError('invalid approval id');
    const url = `${this.options.url.replace(/\/$/, '')}/approvals/${approvalId}`;
    const res = await this.http(url, { method: 'GET' }, [404]);
    if (res.status === 404) return { approvalId, status: 'expired', expiresAt: '', result: null, error: 'approval not found (expired or Holdfast restarted)' };
    const v = (await res.json()) as Record<string, unknown>;
    return {
      approvalId,
      status: String(v.status) as ApprovalStatus,
      expiresAt: String(v.expiresAt ?? ''),
      result: typeof v.result === 'string' ? v.result : null,
      error: typeof v.error === 'string' ? v.error : null,
    };
  }

  /** Polls until the owner decides or the approval expires. */
  async waitForApproval(approvalId: string, options: { pollMs?: number; timeoutMs?: number; signal?: AbortSignal } = {}): Promise<ApprovalState> {
    const pollMs = options.pollMs ?? 3_000;
    const deadline = Date.now() + (options.timeoutMs ?? 6 * 60_000);
    for (;;) {
      const state = await this.approvalStatus(approvalId);
      if (FINAL.has(state.status) || Date.now() >= deadline || options.signal?.aborted) return state;
      await new Promise((r) => setTimeout(r, pollMs));
    }
  }

  /** The tasks the owner has given this agent that are still active. */
  async tasks(): Promise<Tasks> {
    const res = await this.call('holdfast_mandates', []);
    if ('error' in res) throw new HoldfastError(res.error.message);
    const r = isRecord(res.result) ? res.result : {};
    const mode = r.mode === 'optional' || r.mode === 'required' ? r.mode : 'off';
    return { mode, tasks: Array.isArray(r.mandates) ? (r.mandates as TaskInfo[]) : [] };
  }

  /** Hands in a task the owner signed (EIP-191 over the canonical task text). The agent cannot create its own. */
  async submitSignedTask(mandate: Record<string, unknown>, signature: Hex): Promise<TaskInfo> {
    const res = await this.call('holdfast_submitMandate', [{ mandate, signature }]);
    if ('error' in res) throw new HoldfastError(res.error.message);
    return res.result as TaskInfo;
  }

  async nativeBalance(): Promise<bigint> {
    const res = await this.call('eth_getBalance', [await this.address(), 'latest']);
    if ('error' in res) throw new HoldfastError(res.error.message);
    return BigInt(String(res.result));
  }

  async tokenBalance(token: Address): Promise<{ raw: bigint; decimals: number; symbol: string }> {
    const owner = await this.address();
    const [raw, decimals, symbol] = await Promise.all([
      this.read(token, encodeFunctionData({ abi: ERC20, functionName: 'balanceOf', args: [owner] })).then((d) => decodeAbiParameters([{ type: 'uint256' }], d)[0] as bigint),
      this.tokenDecimals(token),
      this.read(token, encodeFunctionData({ abi: ERC20, functionName: 'symbol' }))
        .then((d) => String(decodeAbiParameters([{ type: 'string' }], d)[0]))
        .catch(() => 'tokens'),
    ]);
    return { raw, decimals, symbol };
  }

  /** The managed address, or the block outcome when the agent is frozen (a frozen agent can't even read). */
  private async resolveFrom(): Promise<{ address: Address } | { outcome: Blocked }> {
    if (this.cachedAddress) return { address: this.cachedAddress };
    const res = await this.call('eth_accounts');
    if ('error' in res) {
      const outcome = interpret(res.error);
      if (outcome.status === 'blocked') return { outcome };
      throw new HoldfastError(res.error.message);
    }
    const first = Array.isArray(res.result) ? res.result[0] : undefined;
    if (typeof first !== 'string' || !isAddress(first)) {
      throw new HoldfastError('Holdfast holds no key for this agent (it signs its own transactions); use eth_sendRawTransaction');
    }
    this.cachedAddress = getAddress(first);
    return { address: this.cachedAddress };
  }

  private readonly decimalsCache = new Map<string, number>();
  private async tokenDecimals(token: Address): Promise<number> {
    const key = token.toLowerCase();
    const cached = this.decimalsCache.get(key);
    if (cached !== undefined) return cached;
    const d = Number(decodeAbiParameters([{ type: 'uint8' }], await this.read(token, encodeFunctionData({ abi: ERC20, functionName: 'decimals' })))[0]);
    if (!Number.isInteger(d) || d > 36) throw new HoldfastError(`${token} does not look like an ERC-20 token`);
    this.decimalsCache.set(key, d);
    return d;
  }

  private async read(to: Address, data: Hex): Promise<Hex> {
    const res = await this.call('eth_call', [{ to, data }, 'latest']);
    if ('error' in res) {
      const outcome = interpret(res.error);
      if (outcome.status === 'blocked') throw new BlockedError(outcome);
      throw new HoldfastError(`eth_call failed: ${res.error.message}`);
    }
    if (typeof res.result !== 'string' || res.result === '0x') throw new HoldfastError(`${to} returned no data`);
    return res.result as Hex;
  }

  private async http(url: string, init: RequestInit, okStatuses: number[] = []): Promise<Response> {
    const headers = new Headers(init.headers);
    if (this.options.token) headers.set('authorization', `Bearer ${this.options.token}`);
    let res: Response;
    try {
      res = await this.fetchFn(url, { ...init, headers, signal: AbortSignal.timeout(this.timeoutMs) });
    } catch (err) {
      throw new HoldfastError(`Holdfast is unreachable at ${new URL(url).origin}: ${err instanceof Error ? err.message : String(err)}`);
    }
    if (!res.ok && !okStatuses.includes(res.status)) throw new HoldfastError(`Holdfast returned HTTP ${res.status}`, res.status);
    return res;
  }
}

/** Maps a Holdfast JSON-RPC error to an outcome. */
function interpret(error: RpcErrorObject): SendOutcome {
  const data = isRecord(error.data) ? error.data : {};
  if (error.code === HELD) {
    return {
      status: 'held',
      approvalId: String(data.approvalId ?? ''),
      expiresAt: String(data.expiresAt ?? ''),
      reason: String(data.reason ?? error.message),
      ownerNotified: data.notified === true,
      simulatedChanges: Array.isArray(data.simulationSummary)
        ? data.simulationSummary.filter(isRecord).map((c) => ({
            asset: String(c.asset ?? ''),
            delta: String(c.delta ?? ''),
            usdValue: typeof c.usdValue === 'number' ? c.usdValue : null,
            counterparty: String(c.counterparty ?? ''),
          }))
        : [],
    };
  }
  if (data.verdict === 'REJECT' || data.verdict === 'BLOCK_CRITICAL') {
    const findings: Finding[] = Array.isArray(data.findings)
      ? data.findings.filter(isRecord).map((f) => ({ rule: String(f.rule ?? ''), verdict: String(f.verdict ?? ''), message: String(f.message ?? '') }))
      : [];
    const blocking = findings.filter((f) => f.verdict === data.verdict).map((f) => f.message);
    const reason = blocking.length > 0 ? blocking.join('; ') : typeof data.reason === 'string' ? `${error.message}: ${data.reason}` : error.message;
    return { status: 'blocked', verdict: data.verdict, reason, findings };
  }
  return { status: 'failed', reason: error.message };
}

/** Raised by {@link holdfastAccount} when Holdfast doesn't sign; `outcome` says why. */
export class HoldfastSignatureRefused extends HoldfastError {
  constructor(readonly outcome: Exclude<SignOutcome, { status: 'signed' }>) {
    super(
      outcome.status === 'held'
        ? `Holdfast is waiting for the owner's approval (${outcome.reason}); approval id ${outcome.approvalId}`
        : `Holdfast refused to sign: ${outcome.reason}`,
    );
  }
}

/**
 * A viem-compatible account whose signatures come from Holdfast. Pass it to libraries that take a
 * viem account and only need typed-data signatures, such as x402 payment clients (EIP-3009
 * TransferWithAuthorization): each payment is checked, valued and counted against the agent's
 * limits like any transfer. Message and raw transaction signing are refused by design.
 */
export function holdfastAccount(client: HoldfastClient, address: Address) {
  const refuse = async (): Promise<never> => {
    throw new HoldfastError('Holdfast only signs typed data through this account; send transactions with HoldfastClient.sendTransaction');
  };
  return {
    address: getAddress(address),
    type: 'local' as const,
    source: 'holdfast' as const,
    signMessage: refuse,
    signTransaction: refuse,
    async signTypedData(typedData: unknown): Promise<Hex> {
      const outcome = await client.signTypedData(typedData);
      if (outcome.status === 'signed') return outcome.signature;
      throw new HoldfastSignatureRefused(outcome);
    },
  };
}
