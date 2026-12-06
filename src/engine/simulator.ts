import { decodeAbiParameters, getAddress, isAddress, toEventSelector, type Address, type Hex } from 'viem';

// ───────────────────────────── public types ─────────────────────────────

export type SimulationMode = 'off' | 'rpc' | 'tenderly';

export interface SimulationRequest {
  chainId: number;
  from: Address;
  to: Address;
  value: bigint;
  data: Hex;
  /** WETH-style token whose Deposit/Withdrawal events count as mint/burn. */
  wrappedNative: Address | null;
  /**
   * The signed tx's own gas settings. When present, providers simulate with realistic fees and
   * block context so contracts can't detect simulation via tx.gasprice == 0 / basefee == 0.
   */
  gas?: bigint | null;
  maxFeePerGas?: bigint | null;
  maxPriorityFeePerGas?: bigint | null;
  gasPrice?: bigint | null;
}

const hasFees = (req: SimulationRequest): boolean => req.maxFeePerGas != null || req.gasPrice != null;

export type TransferStandard = 'native' | 'erc20' | 'erc721' | 'erc1155';

/** One asset movement observed in the simulation, normalised across providers. */
export interface AssetTransfer {
  standard: TransferStandard;
  /** Token contract; null for the native asset. */
  token: Address | null;
  from: Address;
  to: Address;
  /** Base units (1 for an ERC-721). */
  amount: bigint;
  tokenId: bigint | null;
  /** Display hints from the provider. Never used for valuation — prices come only from policy config. */
  symbol: string | null;
  decimals: number | null;
}

export type SimulationResult =
  | { status: 'success'; provider: string; transfers: AssetTransfer[] }
  | { status: 'reverted'; provider: string; revertReason: string }
  /** The provider executed the call but cannot report balance changes (e.g. plain eth_call). */
  | { status: 'incomplete'; provider: string; reason: string };

export interface SimulationProvider {
  readonly name: string;
  simulate(request: SimulationRequest): Promise<SimulationResult>;
  /** The code at an address (eth_getCode), if the provider can read chain state. */
  getCode?(address: Address): Promise<Hex>;
}

/** Infrastructure failure: timeout, HTTP error, malformed response. Never means "the tx is fine". */
export class SimulationUnavailableError extends Error {
  override name = 'SimulationUnavailableError';
}

export class SimulationConfigError extends Error {
  override name = 'SimulationConfigError';
}

type FetchLike = (input: string, init: RequestInit) => Promise<Response>;

// ───────────────────────────── log normalisation ─────────────────────────────

export const ZERO_ADDRESS: Address = '0x0000000000000000000000000000000000000000';
/** eth_simulateV1 `traceTransfers` emits native transfers as ERC-20 Transfer logs from this address. */
export const NATIVE_TRANSFER_EMITTER = '0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee';

const TRANSFER_TOPIC = toEventSelector('Transfer(address,address,uint256)').toLowerCase();
const DEPOSIT_TOPIC = toEventSelector('Deposit(address,uint256)').toLowerCase();
const WITHDRAWAL_TOPIC = toEventSelector('Withdrawal(address,uint256)').toLowerCase();
const TRANSFER_SINGLE_TOPIC = toEventSelector('TransferSingle(address,address,address,uint256,uint256)').toLowerCase();
const TRANSFER_BATCH_TOPIC = toEventSelector('TransferBatch(address,address,address,uint256[],uint256[])').toLowerCase();

export interface RawLog {
  address: string;
  topics: readonly string[];
  data: string;
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function isRawLog(v: unknown): v is RawLog {
  return (
    isRecord(v) &&
    typeof v.address === 'string' &&
    Array.isArray(v.topics) &&
    v.topics.every((t) => typeof t === 'string') &&
    typeof v.data === 'string'
  );
}

function topicAddress(topic: string | undefined): Address | null {
  return topic && /^0x[0-9a-fA-F]{64}$/.test(topic) ? getAddress(`0x${topic.slice(26)}`) : null;
}

function dataWord(data: string, index: number): bigint | null {
  const hex = data.slice(2 + index * 64, 2 + (index + 1) * 64);
  return /^[0-9a-fA-F]{64}$/.test(hex) ? BigInt(`0x${hex}`) : null;
}

const toAddress = (v: unknown): Address | null =>
  typeof v === 'string' && isAddress(v, { strict: false }) ? getAddress(v) : null;

function transfer(
  standard: TransferStandard,
  token: Address | null,
  from: Address,
  to: Address,
  amount: bigint,
  tokenId: bigint | null = null,
  hints: { symbol?: unknown; decimals?: unknown } = {},
): AssetTransfer {
  return {
    standard,
    token,
    from,
    to,
    amount,
    tokenId,
    symbol: typeof hints.symbol === 'string' && hints.symbol.length > 0 ? hints.symbol : null,
    decimals: typeof hints.decimals === 'number' && Number.isInteger(hints.decimals) ? hints.decimals : null,
  };
}

/**
 * Extracts asset movements from event logs: ERC-20/721 Transfer, ERC-1155 TransferSingle/Batch,
 * eth_simulateV1 native-transfer pseudo-logs, and WETH Deposit/Withdrawal (as mint/burn).
 */
export function transfersFromLogs(logs: readonly RawLog[], wrappedNative: Address | null): AssetTransfer[] {
  const out: AssetTransfer[] = [];
  const weth = wrappedNative?.toLowerCase() ?? null;

  for (const log of logs) {
    const emitter = log.address.toLowerCase();
    const topic0 = log.topics[0]?.toLowerCase();
    const token = toAddress(log.address);
    if (!token) continue;

    if (topic0 === TRANSFER_TOPIC) {
      const from = topicAddress(log.topics[1]);
      const to = topicAddress(log.topics[2]);
      if (!from || !to) continue;
      if (log.topics.length === 3) {
        const amount = dataWord(log.data, 0);
        if (amount === null) continue;
        out.push(emitter === NATIVE_TRANSFER_EMITTER ? transfer('native', null, from, to, amount) : transfer('erc20', token, from, to, amount));
      } else if (log.topics.length === 4 && log.topics[3]) {
        out.push(transfer('erc721', token, from, to, 1n, BigInt(log.topics[3])));
      }
    } else if (weth !== null && emitter === weth && (topic0 === DEPOSIT_TOPIC || topic0 === WITHDRAWAL_TOPIC)) {
      const account = topicAddress(log.topics[1]);
      const amount = dataWord(log.data, 0);
      if (!account || amount === null) continue;
      out.push(
        topic0 === DEPOSIT_TOPIC
          ? transfer('erc20', token, ZERO_ADDRESS, account, amount)
          : transfer('erc20', token, account, ZERO_ADDRESS, amount),
      );
    } else if (topic0 === TRANSFER_SINGLE_TOPIC) {
      const from = topicAddress(log.topics[2]);
      const to = topicAddress(log.topics[3]);
      const id = dataWord(log.data, 0);
      const amount = dataWord(log.data, 1);
      if (from && to && id !== null && amount !== null) out.push(transfer('erc1155', token, from, to, amount, id));
    } else if (topic0 === TRANSFER_BATCH_TOPIC) {
      const from = topicAddress(log.topics[2]);
      const to = topicAddress(log.topics[3]);
      if (!from || !to) continue;
      try {
        const [ids, amounts] = decodeAbiParameters([{ type: 'uint256[]' }, { type: 'uint256[]' }] as const, log.data as Hex);
        ids.forEach((id: bigint, i: number) => out.push(transfer('erc1155', token, from, to, amounts[i] ?? 0n, id)));
      } catch {
        // malformed batch: ignore
      }
    }
  }
  return out;
}

/** Decodes Error(string), Panic(uint256) or names the custom error selector. */
export function decodeRevertReason(data: unknown): string | null {
  if (typeof data !== 'string' || !/^0x[0-9a-fA-F]*$/.test(data) || data.length < 10) return null;
  const selector = data.slice(0, 10).toLowerCase();
  const body = `0x${data.slice(10)}` as Hex;
  try {
    if (selector === '0x08c379a0') return decodeAbiParameters([{ type: 'string' }] as const, body)[0];
    if (selector === '0x4e487b71') return `panic 0x${decodeAbiParameters([{ type: 'uint256' }] as const, body)[0].toString(16)}`;
  } catch {
    // fall through
  }
  return `custom error ${selector}`;
}

// ───────────────────────────── JSON-RPC provider ─────────────────────────────

export const RPC_STRATEGIES = ['eth_simulateV1', 'debug_traceCall', 'alchemy_simulateAssetChanges', 'eth_call'] as const;
export type RpcStrategy = (typeof RPC_STRATEGIES)[number];

class RpcCallError extends Error {
  constructor(
    message: string,
    readonly code: number | null,
    readonly data: unknown,
  ) {
    super(message);
  }
}

const UNSUPPORTED_PATTERN = /does not exist|not (?:found|supported|available)|unsupported method|method not allowed|unknown method/i;
const REVERT_PATTERN = /revert|insufficient funds|out of gas|gas required exceeds/i;

const isUnsupported = (err: RpcCallError): boolean => err.code === -32601 || UNSUPPORTED_PATTERN.test(err.message);
const isRevert = (err: RpcCallError): boolean => err.code === 3 || REVERT_PATTERN.test(err.message);

const toQuantity = (n: bigint): Hex => `0x${n.toString(16)}`;

function timeoutAware(err: unknown, what: string): SimulationUnavailableError {
  const timedOut = (err as { name?: unknown } | null)?.name === 'TimeoutError';
  return new SimulationUnavailableError(timedOut ? `${what} timed out` : `${what} unreachable`);
}

export interface RpcSimulationOptions {
  url: string;
  timeoutMs: number;
  /** Force one method instead of probing. */
  method?: RpcStrategy | null;
  fetch?: FetchLike;
}

/**
 * Simulates through the upstream node. Probes, in order, eth_simulateV1 (traceTransfers),
 * debug_traceCall (callTracer + logs), alchemy_simulateAssetChanges, then eth_call (revert-only),
 * and remembers the first method the node supports.
 */
export class RpcSimulationProvider implements SimulationProvider {
  readonly name = 'rpc';
  private strategy: RpcStrategy | null;
  private readonly fetchImpl: FetchLike;

  constructor(private readonly options: RpcSimulationOptions) {
    this.strategy = options.method ?? null;
    this.fetchImpl = options.fetch ?? ((input, init) => fetch(input, init));
  }

  /** The method in use once probing has settled (for logs/diagnostics). */
  get activeStrategy(): RpcStrategy | null {
    return this.strategy;
  }

  async simulate(req: SimulationRequest): Promise<SimulationResult> {
    const candidates: readonly RpcStrategy[] = this.strategy ? [this.strategy] : RPC_STRATEGIES;
    for (const strategy of candidates) {
      try {
        const result = await this.run(strategy, req);
        this.strategy = strategy;
        return result;
      } catch (err) {
        if (err instanceof RpcCallError) {
          if (isUnsupported(err) && candidates.length > 1) continue;
          if (isRevert(err)) {
            this.strategy = strategy;
            return { status: 'reverted', provider: `rpc:${strategy}`, revertReason: decodeRevertReason(err.data) ?? err.message };
          }
          throw new SimulationUnavailableError(`${strategy} failed: ${err.message}`);
        }
        throw err;
      }
    }
    throw new SimulationUnavailableError('upstream RPC supports none of: ' + RPC_STRATEGIES.join(', '));
  }

  async getCode(address: Address): Promise<Hex> {
    try {
      const code = await this.call('eth_getCode', [address, 'latest']);
      if (typeof code !== 'string' || !/^0x[0-9a-fA-F]*$/.test(code)) throw new SimulationUnavailableError('eth_getCode returned an invalid result');
      return code.toLowerCase() as Hex;
    } catch (err) {
      if (err instanceof RpcCallError) throw new SimulationUnavailableError(`eth_getCode failed: ${err.message}`);
      throw err;
    }
  }

  private async call(method: string, params: unknown[]): Promise<unknown> {
    let res: Response;
    try {
      res = await this.fetchImpl(this.options.url, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
        signal: AbortSignal.timeout(this.options.timeoutMs),
      });
    } catch (err) {
      throw timeoutAware(err, 'simulation RPC');
    }
    let body: unknown;
    try {
      body = await res.json();
    } catch {
      throw new SimulationUnavailableError(`simulation RPC returned non-JSON (HTTP ${res.status})`);
    }
    if (isRecord(body) && isRecord(body.error)) {
      const { code, message, data } = body.error;
      throw new RpcCallError(typeof message === 'string' ? message : 'RPC error', typeof code === 'number' ? code : null, data);
    }
    if (!res.ok || !isRecord(body) || !('result' in body)) {
      throw new SimulationUnavailableError(`simulation RPC returned an invalid response (HTTP ${res.status})`);
    }
    return body.result;
  }

  private run(strategy: RpcStrategy, req: SimulationRequest): Promise<SimulationResult> {
    switch (strategy) {
      case 'eth_simulateV1':
        return this.viaSimulateV1(req);
      case 'debug_traceCall':
        return this.viaTraceCall(req);
      case 'alchemy_simulateAssetChanges':
        return this.viaAlchemy(req);
      case 'eth_call':
        return this.viaEthCall(req);
    }
  }

  /** Standard call object, including the signed tx's gas and fee fields when known. */
  private callObject(req: SimulationRequest, style: 'standard' | 'alchemy' = 'standard'): Record<string, string> {
    const call: Record<string, string> = { from: req.from, to: req.to, value: toQuantity(req.value), data: req.data };
    if (req.gas != null) call.gas = toQuantity(req.gas);
    if (style === 'alchemy') {
      const price = req.gasPrice ?? req.maxFeePerGas;
      if (price != null) call.gasPrice = toQuantity(price);
      return call;
    }
    if (req.maxFeePerGas != null) {
      call.maxFeePerGas = toQuantity(req.maxFeePerGas);
      if (req.maxPriorityFeePerGas != null) call.maxPriorityFeePerGas = toQuantity(req.maxPriorityFeePerGas);
    } else if (req.gasPrice != null) {
      call.gasPrice = toQuantity(req.gasPrice);
    }
    return call;
  }

  /**
   * Block context for eth_simulateV1: by default the simulated block has feeRecipient 0x0 and
   * prevRandao 0, both of which a contract can test for. Copy them from the latest real block.
   */
  private async realisticBlockOverrides(): Promise<Record<string, string> | null> {
    try {
      const block = await this.call('eth_getBlockByNumber', ['latest', false]);
      if (!isRecord(block)) return null;
      const overrides: Record<string, string> = {};
      if (typeof block.miner === 'string') overrides.feeRecipient = block.miner;
      if (typeof block.mixHash === 'string') overrides.prevRandao = block.mixHash;
      return overrides;
    } catch {
      return null; // best effort
    }
  }

  private async viaSimulateV1(req: SimulationRequest): Promise<SimulationResult> {
    const provider = 'rpc:eth_simulateV1';
    // With the tx's own fees, run with validation on: real base fee, balance and gas checks.
    const realistic = hasFees(req);
    const overrides = realistic ? await this.realisticBlockOverrides() : null;
    const blockStateCall: Record<string, unknown> = { calls: [this.callObject(req)] };
    if (overrides && Object.keys(overrides).length > 0) blockStateCall.blockOverrides = overrides;
    const result = await this.call('eth_simulateV1', [
      { blockStateCalls: [blockStateCall], traceTransfers: true, validation: realistic },
      'latest',
    ]);
    const block: unknown = Array.isArray(result) ? result[0] : undefined;
    const call: unknown = isRecord(block) && Array.isArray(block.calls) ? block.calls[0] : undefined;
    if (!isRecord(call)) throw new SimulationUnavailableError('unexpected eth_simulateV1 response');

    const error = isRecord(call.error) ? call.error : null;
    if (call.status === '0x0' || error) {
      const reason =
        decodeRevertReason(error?.data) ??
        decodeRevertReason(call.returnData) ??
        (typeof error?.message === 'string' ? error.message : 'execution reverted');
      return { status: 'reverted', provider, revertReason: reason };
    }
    if (call.status !== '0x1') throw new SimulationUnavailableError('eth_simulateV1 returned no call status');

    const logs = Array.isArray(call.logs) ? call.logs.filter(isRawLog) : [];
    return { status: 'success', provider, transfers: transfersFromLogs(logs, req.wrappedNative) };
  }

  private async viaTraceCall(req: SimulationRequest): Promise<SimulationResult> {
    const provider = 'rpc:debug_traceCall';
    const root = await this.call('debug_traceCall', [
      this.callObject(req),
      'latest',
      { tracer: 'callTracer', tracerConfig: { withLog: true } },
    ]);
    if (!isRecord(root)) throw new SimulationUnavailableError('unexpected debug_traceCall response');

    if (typeof root.error === 'string') {
      const reason =
        (typeof root.revertReason === 'string' && root.revertReason) || decodeRevertReason(root.output) || root.error;
      return { status: 'reverted', provider, revertReason: reason };
    }

    const native: AssetTransfer[] = [];
    const logs: RawLog[] = [];
    const VALUE_FRAMES = new Set(['CALL', 'CALLCODE', 'CREATE', 'CREATE2', 'SELFDESTRUCT']);

    const walk = (frame: Record<string, unknown>, isRoot: boolean): void => {
      // A reverted sub-call's value transfers and logs never happen.
      if (!isRoot && typeof frame.error === 'string') return;
      const value = typeof frame.value === 'string' && /^0x[0-9a-fA-F]+$/.test(frame.value) ? BigInt(frame.value) : 0n;
      const from = toAddress(frame.from);
      const to = toAddress(frame.to);
      if (value > 0n && from && to && typeof frame.type === 'string' && VALUE_FRAMES.has(frame.type.toUpperCase())) {
        native.push(transfer('native', null, from, to, value));
      }
      if (Array.isArray(frame.logs)) logs.push(...frame.logs.filter(isRawLog));
      if (Array.isArray(frame.calls)) for (const child of frame.calls) if (isRecord(child)) walk(child, false);
    };
    walk(root, true);

    return { status: 'success', provider, transfers: [...native, ...transfersFromLogs(logs, req.wrappedNative)] };
  }

  private async viaAlchemy(req: SimulationRequest): Promise<SimulationResult> {
    const provider = 'rpc:alchemy_simulateAssetChanges';
    const result = await this.call('alchemy_simulateAssetChanges', [this.callObject(req, 'alchemy')]);
    if (!isRecord(result)) throw new SimulationUnavailableError('unexpected alchemy_simulateAssetChanges response');

    if (result.error) {
      const reason =
        typeof result.error === 'string'
          ? result.error
          : isRecord(result.error) && typeof result.error.message === 'string'
            ? result.error.message
            : 'execution reverted';
      return { status: 'reverted', provider, revertReason: reason };
    }

    const transfers: AssetTransfer[] = [];
    for (const c of Array.isArray(result.changes) ? result.changes : []) {
      if (!isRecord(c) || c.changeType !== 'TRANSFER') continue;
      const from = toAddress(c.from);
      const to = toAddress(c.to);
      const token = toAddress(c.contractAddress);
      const hints = { symbol: c.symbol, decimals: c.decimals };
      const raw = typeof c.rawAmount === 'string' && /^\d+$/.test(c.rawAmount) ? BigInt(c.rawAmount) : null;
      const tokenId = typeof c.tokenId === 'string' && /^(0x[0-9a-fA-F]+|\d+)$/.test(c.tokenId) ? BigInt(c.tokenId) : null;
      if (!from || !to) return { status: 'incomplete', provider, reason: 'asset change without from/to' };

      if (c.assetType === 'NATIVE' && raw !== null) transfers.push(transfer('native', null, from, to, raw, null, hints));
      else if (c.assetType === 'ERC20' && token && raw !== null) transfers.push(transfer('erc20', token, from, to, raw, null, hints));
      else if ((c.assetType === 'ERC721' || c.assetType === 'SPECIAL_NFT') && token) {
        transfers.push(transfer('erc721', token, from, to, 1n, tokenId, hints));
      } else if (c.assetType === 'ERC1155' && token) {
        const amount = typeof c.amount === 'string' && /^\d+$/.test(c.amount) ? BigInt(c.amount) : 1n;
        transfers.push(transfer('erc1155', token, from, to, amount, tokenId, hints));
      } else {
        return { status: 'incomplete', provider, reason: `unrecognised asset change ${String(c.assetType)}` };
      }
    }
    return { status: 'success', provider, transfers };
  }

  private async viaEthCall(req: SimulationRequest): Promise<SimulationResult> {
    await this.call('eth_call', [this.callObject(req), 'latest']);
    return {
      status: 'incomplete',
      provider: 'rpc:eth_call',
      reason: 'upstream only supports eth_call: reverts are detected but balance changes cannot be extracted',
    };
  }
}

// ───────────────────────────── Tenderly provider ─────────────────────────────

export interface TenderlyOptions {
  account: string;
  project: string;
  accessKey: string;
  timeoutMs: number;
  baseUrl?: string;
  fetch?: FetchLike;
}

/** Tenderly Simulation API: POST /account/{account}/project/{project}/simulate. */
export class TenderlySimulationProvider implements SimulationProvider {
  readonly name = 'tenderly';
  private readonly fetchImpl: FetchLike;

  constructor(private readonly options: TenderlyOptions) {
    this.fetchImpl = options.fetch ?? ((input, init) => fetch(input, init));
  }

  async simulate(req: SimulationRequest): Promise<SimulationResult> {
    const base = this.options.baseUrl ?? 'https://api.tenderly.co/api/v1';
    const url = `${base}/account/${encodeURIComponent(this.options.account)}/project/${encodeURIComponent(this.options.project)}/simulate`;

    let res: Response;
    try {
      res = await this.fetchImpl(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'X-Access-Key': this.options.accessKey },
        body: JSON.stringify({
          network_id: String(req.chainId),
          from: req.from,
          to: req.to,
          input: req.data,
          value: req.value.toString(),
          gas: req.gas != null ? Number(req.gas) : 15_000_000,
          gas_price: (req.gasPrice ?? req.maxFeePerGas ?? 0n).toString(),
          save: false,
          save_if_fails: false,
          simulation_type: 'full',
        }),
        signal: AbortSignal.timeout(this.options.timeoutMs),
      });
    } catch (err) {
      throw timeoutAware(err, 'Tenderly');
    }

    let body: unknown;
    try {
      body = await res.json();
    } catch {
      throw new SimulationUnavailableError(`Tenderly returned non-JSON (HTTP ${res.status})`);
    }
    if (!res.ok) {
      const detail = isRecord(body) && isRecord(body.error) && typeof body.error.message === 'string' ? `: ${body.error.message}` : '';
      throw new SimulationUnavailableError(`Tenderly simulate HTTP ${res.status}${detail}`);
    }

    const tx = isRecord(body) && isRecord(body.transaction) ? body.transaction : null;
    if (!tx) throw new SimulationUnavailableError('unexpected Tenderly response');
    const info = isRecord(tx.transaction_info) ? tx.transaction_info : {};

    if (tx.status === false) {
      const trace = isRecord(info.call_trace) ? info.call_trace : {};
      // Prefer the decoded reason ("STF") over the generic message ("execution reverted").
      const reason =
        (typeof trace.error_reason === 'string' && trace.error_reason) ||
        (typeof tx.error_message === 'string' && tx.error_message) ||
        'execution reverted';
      return { status: 'reverted', provider: this.name, revertReason: reason };
    }

    const transfers: AssetTransfer[] = [];
    for (const c of Array.isArray(info.asset_changes) ? info.asset_changes : []) {
      if (!isRecord(c)) continue;
      const ti = isRecord(c.token_info) ? c.token_info : {};
      const standard = String(ti.standard ?? '').toUpperCase();
      const kind = String(ti.type ?? '');
      // Mints have no `from`, burns no `to`.
      const from = toAddress(c.from) ?? ZERO_ADDRESS;
      const to = toAddress(c.to) ?? ZERO_ADDRESS;
      const token = toAddress(ti.contract_address);
      const hints = { symbol: ti.symbol, decimals: ti.decimals };
      const raw = typeof c.raw_amount === 'string' && /^\d+$/.test(c.raw_amount) ? BigInt(c.raw_amount) : null;

      if (standard === 'ERC721' || kind === 'NonFungible') {
        const id = typeof c.token_id === 'string' && /^(0x[0-9a-fA-F]+|\d+)$/.test(c.token_id) ? BigInt(c.token_id) : null;
        if (!token) return { status: 'incomplete', provider: this.name, reason: 'ERC-721 change without contract' };
        transfers.push(transfer('erc721', token, from, to, 1n, id, hints));
      } else if (standard.includes('NATIVE') || kind === 'Native') {
        if (raw === null) return { status: 'incomplete', provider: this.name, reason: 'native change without raw_amount' };
        transfers.push(transfer('native', null, from, to, raw, null, hints));
      } else if (standard === 'ERC20' || kind === 'Fungible') {
        if (!token || raw === null) return { status: 'incomplete', provider: this.name, reason: 'ERC-20 change without contract or raw_amount' };
        transfers.push(transfer('erc20', token, from, to, raw, null, hints));
      } else {
        return { status: 'incomplete', provider: this.name, reason: `unrecognised token standard "${standard}"` };
      }
    }
    return { status: 'success', provider: this.name, transfers };
  }
}

// ───────────────────────────── configuration ─────────────────────────────

export type SimulationSettings =
  | { mode: 'off' }
  | { mode: 'rpc'; rpcUrl: string; method: RpcStrategy | null; timeoutMs: number }
  | { mode: 'tenderly'; account: string; project: string; accessKey: string; timeoutMs: number };

/**
 * SIMULATION_MODE=off|rpc|tenderly. When unset: tenderly if TENDERLY_ACCOUNT, TENDERLY_PROJECT and
 * TENDERLY_ACCESS_KEY are all set, otherwise rpc against SIMULATION_RPC_URL (default: the upstream).
 */
export function resolveSimulationSettings(env: Readonly<Record<string, string | undefined>>, upstreamRpcUrl: string): SimulationSettings {
  const get = (k: string) => env[k]?.trim() || undefined;
  const account = get('TENDERLY_ACCOUNT');
  const project = get('TENDERLY_PROJECT');
  const accessKey = get('TENDERLY_ACCESS_KEY');
  const hasTenderly = Boolean(account && project && accessKey);

  const rawTimeout = get('SIMULATION_TIMEOUT_MS');
  const timeoutMs = rawTimeout === undefined ? 10_000 : Number(rawTimeout);
  if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 120_000) {
    throw new SimulationConfigError('SIMULATION_TIMEOUT_MS must be an integer between 100 and 120000');
  }

  const requested = get('SIMULATION_MODE')?.toLowerCase();
  const mode = requested ?? (hasTenderly ? 'tenderly' : 'rpc');

  switch (mode) {
    case 'off':
      return { mode: 'off' };
    case 'tenderly':
      if (!account || !project || !accessKey) {
        throw new SimulationConfigError('SIMULATION_MODE=tenderly needs TENDERLY_ACCOUNT, TENDERLY_PROJECT and TENDERLY_ACCESS_KEY');
      }
      return { mode: 'tenderly', account, project, accessKey, timeoutMs };
    case 'rpc': {
      const method = get('SIMULATION_RPC_METHOD');
      if (method !== undefined && !(RPC_STRATEGIES as readonly string[]).includes(method)) {
        throw new SimulationConfigError(`SIMULATION_RPC_METHOD must be one of ${RPC_STRATEGIES.join(', ')}`);
      }
      const rpcUrl = get('SIMULATION_RPC_URL') ?? upstreamRpcUrl;
      try {
        new URL(rpcUrl);
      } catch {
        throw new SimulationConfigError('SIMULATION_RPC_URL is not a valid URL');
      }
      return { mode: 'rpc', rpcUrl, method: (method as RpcStrategy | undefined) ?? null, timeoutMs };
    }
    default:
      throw new SimulationConfigError('SIMULATION_MODE must be off, rpc or tenderly');
  }
}

export function createSimulationProvider(settings: SimulationSettings, fetchImpl?: FetchLike): SimulationProvider | null {
  const withFetch = fetchImpl ? { fetch: fetchImpl } : {};
  switch (settings.mode) {
    case 'off':
      return null;
    case 'rpc':
      return new RpcSimulationProvider({ url: settings.rpcUrl, timeoutMs: settings.timeoutMs, method: settings.method, ...withFetch });
    case 'tenderly':
      return new TenderlySimulationProvider({
        account: settings.account,
        project: settings.project,
        accessKey: settings.accessKey,
        timeoutMs: settings.timeoutMs,
        ...withFetch,
      });
  }
}
