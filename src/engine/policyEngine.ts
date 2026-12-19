import { randomUUID } from 'node:crypto';
import {
  decodeAbiParameters,
  encodeAbiParameters,
  formatUnits,
  getAddress,
  isAddress,
  maxUint256,
  toFunctionSelector,
  type Abi,
  type AbiFunction,
  type AbiParameter,
  type Address,
  type Hex,
} from 'viem';
import {
  ERC20_ABI,
  ERC721_ABI,
  WETH_ABI,
  PERMIT2_ABI,
  UNISWAP_V2_ROUTER_ABI,
  UNISWAP_V3_SWAP_ROUTER02_ABI,
  UNISWAP_V3_SWAP_ROUTER_ABI,
  UNIVERSAL_ROUTER_ABI,
  SEAPORT_ABI,
  SEAPORT_ADDRESSES,
  AAVE_POOL_ABI,
  ERC4626_ABI,
  CREDIT_DELEGATION_ABI,
} from './abis.js';
import { addressKey, type AddressKey, type AgentPolicy, type PolicyConfig } from './config.js';
import { InMemoryMandateStore, matchMandates, summarizeEffects, type Effect, type MandateMatch, type MandateStore } from './mandates.js';
import { assessSimulation, type SimulationAssessment } from './simulationPolicy.js';
import { SimulationUnavailableError, type SimulationProvider } from './simulator.js';
import { isDeepStrictEqual } from 'node:util';
import { type OwnerDecision, InMemorySpendStore, SPEND_WINDOW_MS, type SpendStore } from './spendStore.js';
import { counterpartiesOf, EMPTY_THREAT_INTEL, LOOKALIKE_CHARS, lookalikeOf, trustedAddresses, type ThreatIntel } from './threats.js';
import { validateTypedDataSchema } from './typedDataSchema.js';
import type { Finding, RuleId, SimulationReport, SimulationSummaryEntry, Verdict } from './types.js';
import { parseV3Path, uniswapV2PairAddress, uniswapV3PoolAddress } from './uniswap.js';
import { decodeUniversalRouterPlan, decodeV4Actions, UR_CONTRACT_BALANCE, V4_OPEN_DELTA, type UrCommand } from './universalRouter.js';
import { microToUsd, valueInMicroUsd } from './usd.js';

export type { Finding, RuleId, SimulationReport, SimulationSummaryEntry, Verdict } from './types.js';

// ───────────────────────────── public types ─────────────────────────────

export interface PolicyResult {
  inspectionOnly?: boolean;
  executionId?: string;
  verdict: Verdict;
  findings: Finding[];
  /** Decoded calls, e.g. ["router02.multicall", "router02.exactInputSingle"] or ["eip712:PermitSingle"]. */
  calls: string[];
  /** USD leaving the wallet (native value + worst-case gas + token outflows); null if it could not be valued. */
  txUsd: number | null;
  /** Rolling 24h spend; includes this request only when it was ALLOWed. */
  dailyTotalUsd: number | null;
  /** Simulated asset changes for the agent wallet (empty when simulation is off or did not run). */
  simulationSummary: SimulationSummaryEntry[];
  /** Simulation outcome; null when simulation is off or not applicable (typed data, static REJECT). */
  simulation: SimulationReport | null;
  /** The owner's task this request was matched to, when mandates are on and one covered it. */
  mandate?: { id: string; task: string } | null;
  /** What the request does, in plain sentences ("Pays 400 USDC to 0x…"), for the owner. */
  summary?: string[];
}

export interface TypedDataPayload {
  types: Record<string, unknown>;
  primaryType: string;
  domain: Record<string, unknown>;
  message: Record<string, unknown>;
}

/** Structurally compatible with the proxy's decoded eth_sendRawTransaction. */
export interface EngineTransaction {
  kind: 'transaction';
  agentId: string;
  from: Address;
  to: Address | null;
  value: bigint;
  data: Hex;
  chainId: number | null;
  hash?: Hex;
  reservationId?: string;
  instruction?: { key: string; digest: string };
  nonce?: number | null;
  /** legacy | eip2930 | eip1559 | eip4844 | eip7702 (from the signed envelope). */
  type?: string;
  gas?: bigint | null;
  maxFeePerGas?: bigint | null;
  maxPriorityFeePerGas?: bigint | null;
  gasPrice?: bigint | null;
  authorizationCount?: number;
  blobCount?: number;
  /** Declared intent: the most this should cost, USD. Exceeding it is BLOCK_CRITICAL. */
  expectMaxSpendUsd?: number;
}

/** Structurally compatible with the proxy's decoded eth_signTypedData_v4 (`to` = verifyingContract). */
export interface EngineTypedData {
  kind: 'typedData';
  agentId: string;
  from: Address;
  to: Address | null;
  chainId: number | null;
  data: TypedDataPayload;
}

export type EngineRequest = EngineTransaction | EngineTypedData;

export interface PolicyEngineOptions {
  config: PolicyConfig;
  spendStore?: SpendStore;
  /** Pre-execution simulator. Omit (or null) for SIMULATION_MODE=off. */
  simulator?: SimulationProvider | null;
  /** Injectable clock for tests. */
  now?: () => number;
  /** Known scam addresses (DENYLIST_PATH). */
  threats?: ThreatIntel;
  /** Where mandates (the owner's current tasks for each agent) are kept. */
  mandates?: MandateStore;
}

// ───────────────────────────── calldata decoding ─────────────────────────────

const ABIS = {
  erc20: ERC20_ABI,
  erc721: ERC721_ABI,
  permit2: PERMIT2_ABI,
  router02: UNISWAP_V3_SWAP_ROUTER02_ABI,
  router: UNISWAP_V3_SWAP_ROUTER_ABI,
  v2router: UNISWAP_V2_ROUTER_ABI,
  universalRouter: UNIVERSAL_ROUTER_ABI,
  weth: WETH_ABI,
  seaport: SEAPORT_ABI,
  aave: AAVE_POOL_ABI,
  erc4626: ERC4626_ABI,
  creditDelegation: CREDIT_DELEGATION_ABI,
} as const satisfies Record<string, Abi>;

const SEAPORTS: ReadonlySet<AddressKey> = new Set(SEAPORT_ADDRESSES.map(addressKey));

type Family = keyof typeof ABIS;
const ROUTER_FAMILIES: ReadonlySet<Family> = new Set<Family>(['router', 'router02', 'v2router']);

/** selector → ABI item, per family. */
const SELECTORS = new Map<Family, Map<string, AbiFunction>>(
  (Object.keys(ABIS) as Family[]).map((family) => [
    family,
    new Map(
      (ABIS[family] as Abi)
        .filter((item): item is AbiFunction => item.type === 'function')
        .map((item) => [toFunctionSelector(item).toLowerCase(), item]),
    ),
  ]),
);

// The ABI item is chosen at runtime by selector, so viem's literal-type inference can't apply.
const decodeParams: (params: readonly AbiParameter[], data: Hex) => readonly unknown[] = decodeAbiParameters as never;
const encodeParams: (params: readonly AbiParameter[], values: readonly unknown[]) => Hex = encodeAbiParameters as never;

interface DecodedCall {
  family: Family;
  name: string;
  args: readonly unknown[];
  /**
   * canonical — byte-identical to viem's re-encoding of the decoded args.
   * trailing  — canonical, plus extra bytes after the arguments.
   * dirty     — anything else: dirty high-order bits in addresses/small ints, non-zero padding,
   *             aliased offsets, or undecodable data. Contracts may read such bytes differently
   *             from this decoder, so they are never trusted.
   */
  encoding: 'canonical' | 'trailing' | 'dirty';
}

function decode(families: readonly Family[], data: Hex): DecodedCall | null {
  const selector = data.slice(0, 10);
  const body = data.slice(10);
  for (const family of families) {
    const fn = SELECTORS.get(family)?.get(selector);
    if (!fn) continue;
    let args: readonly unknown[];
    let canonical: string;
    try {
      args = decodeParams(fn.inputs, `0x${body}`);
      canonical = encodeParams(fn.inputs, args).slice(2);
    } catch {
      return { family, name: fn.name, args: [], encoding: 'dirty' };
    }
    const encoding = body === canonical ? 'canonical' : body.startsWith(canonical) ? 'trailing' : 'dirty';
    return { family, name: fn.name, args, encoding };
  }
  return null;
}

function familiesFor(policy: AgentPolicy, to: AddressKey): Family[] {
  // approve(address,uint256) and transferFrom(address,address,uint256) share selectors between
  // ERC-20 and ERC-721, so the configured token standard decides which ABI is tried first.
  if (SEAPORTS.has(to)) return ['seaport'];
  if (policy.aavePools.has(to)) return ['aave'];
  if (policy.erc4626Vaults.has(to)) return ['erc4626', 'erc20'];
  const rest: Family[] = ['router02', 'router', 'v2router', 'universalRouter', 'creditDelegation'];
  if (policy.tokens.get(to)?.standard === 'erc721') return ['erc721', 'erc20', 'permit2', ...rest];
  if (to === policy.permit2) return ['permit2', 'erc20', 'erc721', ...rest];
  if (to === policy.wrappedNative) return ['weth', 'erc20', 'erc721', 'permit2', ...rest];
  if (isRouter(policy, to)) return [...rest, 'erc20', 'erc721', 'permit2'];
  return ['erc20', 'erc721', 'permit2', ...rest];
}

const isRouter = (policy: AgentPolicy, to: AddressKey): boolean => policy.uniswapV3Routers.has(to) || policy.uniswapV2Routers.has(to);

// ───────────────────────────── internals ─────────────────────────────

const ZERO_ADDRESS = addressKey('0x0000000000000000000000000000000000000000');
/** SwapRouter02 MSG_SENDER: output goes to the caller. */
const MSG_SENDER = addressKey('0x0000000000000000000000000000000000000001');
/** SwapRouter02 ADDRESS_THIS: output stays in the router. */
const ADDRESS_THIS = addressKey('0x0000000000000000000000000000000000000002');
const MAX_MULTICALL_DEPTH = 1;
const ALLOWED_TX_TYPES: ReadonlySet<string> = new Set(['legacy', 'eip2930', 'eip1559']);

interface Outflow {
  asset: AddressKey | 'native';
  amount: bigint;
  label: string;
}

interface CallContext {
  policy: AgentPolicy;
  from: AddressKey;
  /** tx.value not yet attributed to a WETH-input swap. */
  nativeRemaining: bigint;
  /** Set inside a batch on the original SwapRouter: address(1)/(2) are literal recipients there. */
  literalSentinels?: boolean;
}

/** Longest an x402 payment to an unlisted payee may stay valid when the policy sets no lifetime. */

class Analysis {
  readonly findings: Finding[] = [];
  readonly outflows: Outflow[] = [];
  readonly calls: string[] = [];
  /** What the request does, in the terms mandates are written in (see engine/mandates.ts). */
  readonly effects: Effect[] = [];
  /** Pools/pairs the decoded swaps route through, and the two tokens each may receive. */
  readonly swapPools = new Set<AddressKey>();
  readonly poolTokens = new Map<AddressKey, Set<AddressKey>>();
  /** Tokens a swap left in the router; must be swept/unwrapped in the same multicall. */
  readonly routerHeld = new Set<AddressKey>();
  decodedSwap = false;
  /** A signed payment (EIP-3009) to a payee not in allowedRecipients, allowed only within the x402 limits. */
  unlistedPayee: AddressKey | null = null;
  /** Worst-case gas fee included in the outflows, micro-USD (for readable messages). */
  feeMicro = 0n;
  /** Rolling total the managed limit decision used, micro-USD. An owner override is bound to it. */
  windowTotal: bigint | null = null;

  reject(rule: RuleId, message: string): void {
    this.findings.push({ rule, verdict: 'REJECT', message });
  }
  review(rule: RuleId, message: string): void {
    this.findings.push({ rule, verdict: 'REQUIRE_HUMAN_APPROVAL', message });
  }
  block(rule: RuleId, message: string): void {
    this.findings.push({ rule, verdict: 'BLOCK_CRITICAL', message });
  }
  get blocked(): boolean {
    return this.findings.some((f) => f.verdict === 'BLOCK_CRITICAL');
  }
  get rejected(): boolean {
    return this.findings.some((f) => f.verdict === 'REJECT');
  }
  get needsReview(): boolean {
    return this.findings.some((f) => f.verdict === 'REQUIRE_HUMAN_APPROVAL');
  }
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

const asAddress = (v: unknown): AddressKey | null =>
  typeof v === 'string' && isAddress(v, { strict: false }) ? addressKey(v) : null;

/** Strict integer reader for decoded args and JSON typed data (bigint, safe integer, decimal or hex string). */
function asUint(v: unknown): bigint | null {
  if (typeof v === 'bigint') return v >= 0n ? v : null;
  if (typeof v === 'number') return Number.isSafeInteger(v) && v >= 0 ? BigInt(v) : null;
  if (typeof v === 'string' && /^(?:\d+|0x[0-9a-fA-F]+)$/.test(v)) return BigInt(v);
  return null;
}

const isEmptyList = (v: unknown): boolean => Array.isArray(v) && v.length === 0;

interface SeaportItem {
  type: bigint;
  token: AddressKey;
  id: bigint;
  start: bigint;
  end: bigint;
  recipient: AddressKey | null;
}

/** A Seaport offer or consideration item from typed data (named fields) or calldata (tuple). */
function seaportItem(raw: unknown, withRecipient = false): SeaportItem | null {
  const f = (name: string, i: number): unknown => (isRecord(raw) ? raw[name] : Array.isArray(raw) ? raw[i] : undefined);
  const type = asUint(f('itemType', 0));
  const token = asAddress(f('token', 1));
  const id = asUint(f('identifierOrCriteria', 2));
  const start = asUint(f('startAmount', 3));
  const end = asUint(f('endAmount', 4));
  if (type === null || type > 5n || token === null || id === null || start === null || end === null) return null;
  const recipient = withRecipient ? asAddress(f('recipient', 5)) : null;
  return { type, token, id, start, end, recipient };
}

const show = (key: AddressKey): Address => getAddress(key);
const fmtUsd = (micro: bigint): string => `$${microToUsd(micro)}`;
/** Human-friendly dollars for messages people read: "$1,001.32". */
const money = (micro: bigint): string =>
  `$${microToUsd(micro).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;

function describeAmount(amount: bigint): string {
  return amount >= 2n ** 160n - 1n ? 'unlimited' : amount.toString();
}

// ───────────────────────────── engine ─────────────────────────────

interface HeldTerms {
  dailyOverride: boolean;
  heldTotal: bigint;
  policy: AgentPolicy;
  usd: bigint;
  task: string | null;
  simulation: SimulationAssessment | null;
}

export class PolicyEngine {
  private readonly config: PolicyConfig;
  private readonly store: SpendStore;
  private readonly simulator: SimulationProvider | null;
  private readonly now: () => number;
  private readonly threats: ThreatIntel;
  readonly mandates: MandateStore;
  /** Keyed by the policy object, so a policy edited from the dashboard gets a fresh set. */
  private readonly trusted = new WeakMap<AgentPolicy, ReadonlySet<AddressKey>>();

  constructor(options: PolicyEngineOptions) {
    this.threats = options.threats ?? EMPTY_THREAT_INTEL;
    this.config = options.config;
    this.store = options.spendStore ?? new InMemorySpendStore();
    this.simulator = options.simulator ?? null;
    this.now = options.now ?? Date.now;
    this.mandates = options.mandates ?? new InMemoryMandateStore();
  }

  /**
   * Mandates (when on): does an active mandate of the owner's cover everything this request does?
   * In required mode, no match means REJECT. A match is returned so the caller can lift the soft
   * limit and record its use once the request is allowed.
   */
  private checkMandate(agentId: string, policy: AgentPolicy, a: Analysis): MandateMatch | null {
    if (policy.mandates.mode === 'off' || a.rejected || a.blocked) return null;
    const outflows = a.outflows.filter((o) => o.label !== 'max gas fee');
    let usd = 0n;
    for (const o of outflows) {
      if (o.asset === 'native') usd += valueInMicroUsd(o.amount, 18, policy.nativePrice);
      else {
        const t = policy.tokens.get(o.asset);
        if (t) usd += valueInMicroUsd(o.amount, t.decimals, t.price);
      }
    }
    // Revoking approvals only ever removes risk: no task needed.
    if (outflows.length === 0 && a.effects.length > 0 && a.effects.every((e) => e.kind === 'approve' && e.amount === 0n)) return null;
    const r = matchMandates(this.mandates.active(agentId, this.now()), a.effects, outflows, usd, policy);
    if (r.ok) return r.match;
    if (policy.mandates.mode === 'required') a.reject('mandate', `not part of any task the owner gave: ${r.reason}`);
    return null;
  }

  /** Records a mandate's use for an allowed request; refuses if another request used it up meanwhile. */
  private async settleMandate(result: PolicyResult, match: MandateMatch | null): Promise<PolicyResult> {
    if (!match) return result;
    const mandate = { id: match.state.mandate.id, task: match.state.mandate.task };
    if (result.verdict !== 'ALLOW' || result.executionId) return { ...result, mandate };
    if (this.mandates.consume(match.state.mandate.id, match.spent, match.usd, this.now())) return { ...result, mandate };
    const finding: Finding = { rule: 'mandate', verdict: 'REJECT', message: `the task "${mandate.task}" was used up by another request` };
    return { ...result, verdict: 'REJECT', findings: [...result.findings, finding], mandate };
  }

  private readonly held = new WeakMap<EngineTransaction, HeldTerms>();

  async authorizeHeld(original: EngineTransaction, nonce: number, reservationId: string, owner: OwnerDecision): Promise<string> {
    const prior = this.held.get(original);
    this.held.delete(original);
    if (!prior || prior.policy !== this.config.get(original.agentId)) throw new Error('Fresh policy review required');
    const result = await this.evaluateRequest({ ...original, nonce, reservationId }, { prior, owner });
    if (result.verdict !== 'ALLOW' || !result.executionId) throw new Error('Fresh authorization required');
    return result.executionId;
  }

  async evaluate(req: EngineRequest): Promise<PolicyResult> {
    return this.evaluateRequest(req);
  }

  private async evaluateRequest(req: EngineRequest, approval?: {
    prior: HeldTerms;
    owner: OwnerDecision;
  }): Promise<PolicyResult> {
    const policy = this.config.get(req.agentId);
    if (!policy) {
      return {
        verdict: 'REJECT',
        findings: [{ rule: 'agent', verdict: 'REJECT', message: `no policy configured for agent "${req.agentId}"` }],
        calls: [],
        txUsd: null,
        dailyTotalUsd: null,
        simulationSummary: [],
        simulation: null,
      };
    }

    const a = new Analysis();

    if (req.chainId === null) a.reject('chainId', 'missing chainId (signature would be replayable on any chain)');
    else if (req.chainId !== policy.chainId) a.reject('chainId', `chainId ${req.chainId} does not match policy chainId ${policy.chainId}`);

    if (addressKey(req.from) !== addressKey(policy.agentAddress)) {
      a.reject('sender', `signer ${req.from} is not the agent wallet ${policy.agentAddress}`);
    }

    // Known scam addresses and address-poisoning look-alikes: blocked outright, never approvable.
    this.checkThreats(req, policy, a);
    if (a.blocked) return this.finish(a, req.agentId, null);

    if (req.kind === 'typedData') {
      this.analyzeTypedData(req, policy, a);
      if (a.effects.length === 0 && req.to) {
        a.effects.push({ kind: 'call', to: addressKey(req.to), selector: `eip712:${req.data.primaryType}` });
      }
      const match = this.checkMandate(req.agentId, policy, a);
      // Signatures that move funds by themselves (EIP-3009, used by x402 payments) are spend.
      if (a.rejected || a.blocked || a.outflows.length === 0) return this.settleMandate(await this.finish(a, req.agentId, null), match);
      const usd = this.valueOutflows(a, policy);
      if (a.needsReview || usd === null) return this.settleMandate(await this.finish(a, req.agentId, usd), match);
      if (a.unlistedPayee !== null && (await this.overX402Limits(a, req.agentId, policy, usd))) {
        return this.settleMandate(await this.finish(a, req.agentId, usd), match);
      }
      return this.settleMandate(await this.applyLimits(a, req.agentId, policy, usd, null, null, match), match);
    }

    this.checkEnvelope(req, a);

    // Rule 1: destination must be allowlisted.
    if (req.to === null) {
      a.reject('allowedContracts', 'contract deployment is not allowed');
    } else if (!policy.allowedContracts.has(addressKey(req.to))) {
      a.reject('allowedContracts', `${req.to} is not in allowedContracts`);
    } else {
      this.analyzeTransaction(req, req.to, policy, a);
    }
    if (a.rejected) return this.finish(a, req.agentId, null);
    const match = this.checkMandate(req.agentId, policy, a);
    if (a.rejected) return this.finish(a, req.agentId, null);

    const staticUsd = this.valueOutflows(a, policy);

    // Simulate after static checks pass — including when they want a human, so the owner sees the
    // exact simulated balance changes. Simulation can only ever add restrictions.
    const sim = await this.simulate(req, policy, a);
    if (a.blocked) return this.finish(a, req.agentId, staticUsd, undefined, sim);

    // Spend what actually leaves the wallet, whichever is larger: decoded intent or simulated effect.
    const txUsd = staticUsd !== null && sim?.usdOut != null && sim.usdOut > staticUsd ? sim.usdOut : staticUsd;

    // Intent check: the agent said what this should cost; anything more is not what it asked for.
    if (req.expectMaxSpendUsd !== undefined) {
      const declared = BigInt(Math.round(req.expectMaxSpendUsd * 1e6));
      if (txUsd === null) {
        a.review('intent', `the agent expects to spend at most ${money(declared)}, but this transaction can't be valued: the owner should check it`);
      } else if (txUsd > declared) {
        a.block('intent', `this would spend ${money(txUsd)}, but the agent expected at most ${money(declared)}: the transaction does more than intended`);
        return this.finish(a, req.agentId, txUsd, undefined, sim);
      }
    }
    if (a.needsReview || txUsd === null) {
      if (req.reservationId && this.store.authorizeManaged) {
        if (!a.blocked && !a.rejected) {
          a.reject('intent', 'Inspection only. Managed signing requires priced effects and resolved checks. No approval is pending.');
          const result = await this.finish(a, req.agentId, txUsd, undefined, sim);
          return this.settleMandate({ ...result, inspectionOnly: true }, match);
        }
      }
      return this.settleMandate(await this.finish(a, req.agentId, txUsd, undefined, sim), match);
    }

    const task = match?.state.mandate.id ?? null;
    if (approval && (approval.prior.usd !== txUsd || approval.prior.task !== task ||
        !isDeepStrictEqual(approval.prior.simulation, sim))) {
      throw new Error('Financial effects changed. Fresh approval required');
    }
    const decision = await this.applyLimits(a, req.agentId, policy, txUsd,
      req.hash ?? req.reservationId ?? null, sim, match, req, approval ? { ...approval.owner, dailyOverride: approval.prior.dailyOverride, heldTotal: approval.prior.heldTotal } : undefined);
    if (req.reservationId && decision.verdict === 'REQUIRE_HUMAN_APPROVAL' && this.store.authorizeManaged) {
      this.held.set(req, {
        policy, usd: txUsd, task, simulation: structuredClone(sim),
        dailyOverride: decision.findings.some(f => f.rule === 'dailyLimit'),
        heldTotal: a.windowTotal ?? await this.store.getWindowTotal(req.agentId, this.now(), SPEND_WINDOW_MS),
      });
    }
    return this.settleMandate(decision, match);
  }

  /** Rule 4: per-request soft limit and rolling 24h spend. */
  private async applyLimits(
    a: Analysis,
    agentId: string,
    policy: AgentPolicy,
    txUsd: bigint,
    id: string | null,
    sim: SimulationAssessment | null,
    /** The task the owner gave for this, if any: no soft-limit hold for what the task covers. */
    match: MandateMatch | null = null,
    operation?: EngineTransaction,
    approval?: OwnerDecision & { dailyOverride: boolean; heldTotal?: bigint },
  ): Promise<PolicyResult> {
    const req = { agentId, hash: id };
    // A task covers what was decoded and matched; anything simulation found on top is not covered.
    const preapproved = match !== null && txUsd <= match.usd + a.feeMicro;
    if (!approval && txUsd > policy.softLimitUsd && !preapproved) {
      const gas = a.feeMicro > 0n ? ` (incl. up to ${money(a.feeMicro)} gas)` : '';
      a.review('softLimit', `transaction value ${money(txUsd)}${gas} exceeds soft limit ${money(policy.softLimitUsd)}`);
      if (operation?.reservationId && this.store.authorizeManaged) {
        const total = await this.store.getWindowTotal(agentId, this.now(), SPEND_WINDOW_MS);
        a.windowTotal = total;
        if (total + txUsd > policy.dailyLimitUsd) a.review('dailyLimit', 'This also exceeds the daily limit');
        return this.finish(a, agentId, txUsd, total, sim);
      }
      return this.finish(a, req.agentId, txUsd, undefined, sim);
    }
    if (operation?.reservationId && this.store.authorizeManaged) {
      if (policy !== this.config.get(agentId)) throw new Error('Policy changed during evaluation');
      if (operation.nonce == null || operation.chainId == null) throw new Error('Incomplete managed transaction');
      const { totalUsd, executionId } = this.store.authorizeManaged(
        agentId, { id: operation.reservationId, usd: txUsd, at: this.now() }, policy.dailyLimitUsd,
        { ...(approval ? { approval } : {}), ...(operation.instruction ? { instruction: operation.instruction } : {}),
          now: this.now, wallet: operation.from.toLowerCase(), chainId: operation.chainId, nonce: operation.nonce, match },
      );
      if (!executionId) {
        a.windowTotal = totalUsd;
        a.review('dailyLimit', 'Rolling spend plus unresolved commitments exceeds the daily limit');
      }
      const result = await this.finish(a, agentId, txUsd, totalUsd, sim);
      return executionId ? { ...result, executionId } : result;
    }
    if (txUsd === 0n) return this.finish(a, req.agentId, txUsd, undefined, sim);

    const reservation = await this.store.reserve(
      req.agentId,
      { id: req.hash ?? randomUUID(), usd: txUsd, at: this.now() },
      policy.dailyLimitUsd,
      SPEND_WINDOW_MS,
    );
    if (!reservation.accepted) {
      a.review(
        'dailyLimit',
        `24h spend would reach ${money(reservation.totalUsd + txUsd)}, over daily limit ${money(policy.dailyLimitUsd)}`,
      );
    }
    return this.finish(a, req.agentId, txUsd, reservation.totalUsd, sim);
  }

  /**
   * x402 limits for a signed payment to an unlisted payee: each payment at most maxPaymentUsd, and
   * at most x402.dailyLimitUsd of them in 24 hours (its own ledger, on top of the agent's daily
   * limit). Over either, the payment waits for the owner. Returns true if it was held.
   */
  private async overX402Limits(a: Analysis, agentId: string, policy: AgentPolicy, usd: bigint): Promise<boolean> {
    const limits = policy.x402;
    const payee = a.unlistedPayee;
    if (limits === null || payee === null) return false;
    if (usd > limits.maxPaymentUsd) {
      a.review('x402', `signed payment of ${money(usd)} to ${show(payee)}, a payee not in allowedRecipients, is over the x402 limit of ${money(limits.maxPaymentUsd)} per payment`);
      return true;
    }
    // '#' never appears in an agent id, so this ledger can't collide with an agent's own.
    const reservation = await this.store.reserve(`${agentId}#x402`, { id: randomUUID(), usd, at: this.now() }, limits.dailyLimitUsd, SPEND_WINDOW_MS);
    if (!reservation.accepted) {
      a.review('x402', `signed payments to unlisted payees would reach ${money(reservation.totalUsd + usd)} in 24 hours, over the x402 daily limit of ${money(limits.dailyLimitUsd)}`);
      return true;
    }
    return false;
  }

  /**
   * Re-runs only the simulation rules (used right before broadcasting a human-approved tx, since
   * chain state may have changed while it was held). Returns BLOCK_CRITICAL findings, if any.
   */
  async revalidate(req: EngineTransaction): Promise<Finding[]> {
    const policy = this.config.get(req.agentId);
    if (!policy || !this.simulator || req.to === null) return [];
    const a = new Analysis();
    if (policy.allowedContracts.has(addressKey(req.to))) this.analyzeTransaction(req, req.to, policy, a);
    const before = a.findings.length;
    await this.simulate(req, policy, a);
    return a.findings.slice(before).filter((f) => f.verdict === 'BLOCK_CRITICAL');
  }

  /** Count a transaction a human approved out-of-band toward the agent's 24h total. */
  async recordApprovedSpend(agentId: string, usd: number, id: string = randomUUID()): Promise<void> {
    await this.store.record(agentId, { id, usd: BigInt(Math.ceil(usd * 1e6)), at: this.now() });
  }

  private async simulate(req: EngineTransaction, policy: AgentPolicy, a: Analysis): Promise<SimulationAssessment | null> {
    if (!this.simulator || req.to === null) return null;
    try {
      // An agent wallet with code runs that code whenever it is called or paid. With EIP-7702 that
      // is a delegation someone signed for this key (a leaked key's usual fate: a "sweeper" that
      // forwards everything it receives). Nothing sent to or through such a wallet is safe.
      if (this.simulator.getCode) {
        const code = await this.simulator.getCode(req.from);
        if (code !== '0x') {
          const delegate = /^0xef0100[0-9a-f]{40}$/.test(code) ? getAddress(`0x${code.slice(8)}`) : null;
          a.block(
            'agentCode',
            delegate
              ? `the agent wallet is delegated with EIP-7702 to ${delegate}: that code runs on every call and payment and can move funds without Holdfast. Revoke the delegation (or use a fresh key) before using this wallet`
              : 'the agent wallet has contract code: it can move funds without Holdfast. Use a plain key-held account',
          );
          return null;
        }
      }
      const result = await this.simulator.simulate({
        chainId: policy.chainId,
        from: req.from,
        to: req.to,
        value: req.value,
        data: req.data,
        wrappedNative: policy.wrappedNative ? getAddress(policy.wrappedNative) : null,
        // Gas realism: simulate with the signed tx's own gas and fees so `tx.gasprice == 0` /
        // `basefee == 0` checks can't tell the simulation apart from the real thing.
        gas: req.gas ?? null,
        maxFeePerGas: req.maxFeePerGas ?? null,
        maxPriorityFeePerGas: req.maxPriorityFeePerGas ?? null,
        gasPrice: req.gasPrice ?? null,
      });
      const assessment = assessSimulation(result, {
        policy,
        agent: addressKey(req.from),
        swapPools: a.swapPools,
        poolTokens: a.poolTokens,
        decodedSwap: a.decodedSwap,
      });
      a.findings.push(...assessment.findings);
      return assessment;
    } catch (err) {
      // Fail closed, but this is an infrastructure problem, not proof of harm: hand it to a human.
      const reason = err instanceof SimulationUnavailableError || err instanceof Error ? err.message : String(err);
      a.review('simulation', `simulation unavailable (${this.simulator.name}): ${reason}`);
      return {
        findings: [],
        summary: [],
        usdOut: null,
        report: {
          provider: this.simulator.name,
          status: 'unavailable',
          revertReason: null,
          usdOut: null,
          usdIn: null,
          netLossUsd: null,
          lossBps: null,
          isTrade: a.decodedSwap,
        },
      };
    }
  }

  private async finish(
    a: Analysis,
    agentId: string,
    txUsd: bigint | null,
    dailyTotal?: bigint,
    sim: SimulationAssessment | null = null,
  ): Promise<PolicyResult> {
    const verdict: Verdict = a.blocked
      ? 'BLOCK_CRITICAL'
      : a.rejected
        ? 'REJECT'
        : a.needsReview
          ? 'REQUIRE_HUMAN_APPROVAL'
          : 'ALLOW';
    const total = dailyTotal ?? (await this.store.getWindowTotal(agentId, this.now(), SPEND_WINDOW_MS));
    const policy = this.config.get(agentId);
    return {
      ...(policy ? { summary: summarizeEffects(a.effects, policy) } : {}),
      verdict,
      findings: a.findings,
      calls: a.calls,
      txUsd: txUsd === null ? null : microToUsd(txUsd),
      dailyTotalUsd: microToUsd(total),
      simulationSummary: sim?.summary ?? [],
      simulation: sim?.report ?? null,
    };
  }

  private checkThreats(req: EngineRequest, policy: AgentPolicy, a: Analysis): void {
    const seen =
      req.kind === 'typedData'
        ? counterpartiesOf({ to: req.to, typedData: { domain: req.data.domain, message: req.data.message } })
        : counterpartiesOf({ to: req.to, data: req.data });
    let trusted = this.trusted.get(policy);
    if (!trusted) {
      trusted = trustedAddresses(policy);
      this.trusted.set(policy, trusted);
    }
    for (const addr of seen) {
      if (this.threats.denylist.has(addr) && !trusted.has(addr)) {
        a.block('threat', `${show(addr)} is a known scam address (${this.threats.source})`);
        continue;
      }
      const imitated = lookalikeOf(addr, trusted);
      if (imitated) {
        a.block(
          'lookalike',
          `address poisoning: ${show(addr)} imitates ${show(imitated)} (same first and last ${LOOKALIKE_CHARS} characters) but is a different address`,
        );
      }
    }
  }

  // ─────────────── transactions ───────────────

  /** Envelope-level attacks that don't depend on calldata. */
  private checkEnvelope(tx: EngineTransaction, a: Analysis): void {
    // EIP-7702 authorizations delegate the agent EOA's code to another contract: total takeover.
    if (tx.type === 'eip7702' || (tx.authorizationCount ?? 0) > 0) {
      a.reject('txType', 'EIP-7702 authorization lists are never allowed: they would hand control of the agent wallet to another contract');
    } else if (tx.type === 'eip4844' || (tx.blobCount ?? 0) > 0) {
      a.reject('txType', 'blob (EIP-4844) transactions are not allowed');
    } else if (tx.type !== undefined && !ALLOWED_TX_TYPES.has(tx.type)) {
      a.reject('txType', `transaction type ${tx.type} is not allowed`);
    }
  }

  private analyzeTransaction(tx: EngineTransaction, to: Address, policy: AgentPolicy, a: Analysis): void {
    if (tx.value > 0n) a.outflows.push({ asset: 'native', amount: tx.value, label: 'native value' });

    // Worst-case gas fee is real value leaving the wallet (and the priority fee goes to whoever
    // builds the block — an attacker can be that builder). Cap it and count it as spend.
    const price = tx.maxFeePerGas ?? tx.gasPrice ?? null;
    if (tx.gas != null && price !== null) {
      const feeWei = tx.gas * price;
      const feeUsd = valueInMicroUsd(feeWei, 18, policy.nativePrice);
      if (feeUsd > policy.maxTxFeeUsd) {
        a.reject('gasFee', `worst-case gas fee ${fmtUsd(feeUsd)} (gas ${tx.gas} × ${price} wei) exceeds maxTxFeeUsd ${fmtUsd(policy.maxTxFeeUsd)}`);
      }
      if (feeWei > 0n) {
        a.outflows.push({ asset: 'native', amount: feeWei, label: 'max gas fee' });
        a.feeMicro = feeUsd;
      }
    }

    const target = addressKey(to);
    const data = tx.data.toLowerCase() as Hex;
    if (data === '0x') {
      a.calls.push('native.transfer');
      // A whitelisted *contract* can run arbitrary code in receive()/fallback. Plain value transfers
      // only go to explicit payees, the agent itself, or WETH (whose receive() wraps to the sender).
      if (tx.value > 0n && target !== addressKey(tx.from) && !policy.allowedRecipients.has(target) && target !== policy.wrappedNative) {
        a.reject('recipient', `plain native transfer to ${show(target)}, which is not in allowedRecipients (its receive() hook could forward the funds anywhere)`);
      }
      if (tx.value > 0n && target === policy.wrappedNative) a.effects.push({ kind: 'swap', buy: target });
      else if (tx.value > 0n && target !== addressKey(tx.from)) a.effects.push({ kind: 'pay', asset: 'native', to: target, amount: tx.value });
      return;
    }

    const ctx: CallContext = { policy, from: addressKey(tx.from), nativeRemaining: tx.value };
    const effectsBefore = a.effects.length;
    this.analyzeCall(ctx, target, data, 0, a);
    // Whatever the decoder could not name in mandate terms is "a call to this function".
    if (a.effects.length === effectsBefore) a.effects.push({ kind: 'call', to: target, selector: data.slice(0, 10) });

    if (a.routerHeld.size > 0) {
      a.reject(
        'recipient',
        `swap output (${[...a.routerHeld].map(show).join(', ')}) is left in the router, where anyone can sweep it`,
      );
    }
    if (ctx.nativeRemaining > 0n) {
      a.review('calldata', `${ctx.nativeRemaining} wei of native value is attached but no decoded call spends it`);
    }
  }

  private analyzeCall(ctx: CallContext, to: AddressKey, data: Hex, depth: number, a: Analysis): void {
    if (data.length < 10) {
      a.reject('calldata', 'malformed calldata (shorter than a 4-byte selector)');
      return;
    }
    const call = decode(familiesFor(ctx.policy, to), data);
    if (!call) {
      a.calls.push(`unknown:${data.slice(0, 10)}`);
      a.review('calldata', `unrecognised function selector ${data.slice(0, 10)} on ${show(to)}`);
      return;
    }
    a.calls.push(`${call.family}.${call.name}`);

    if (call.encoding === 'dirty') {
      return a.reject('encoding', `non-canonical ABI encoding for ${call.name} (dirty high-order bits, bad padding or offsets)`);
    }
    if (call.encoding === 'trailing') {
      a.review('encoding', `calldata for ${call.name} carries extra bytes after its ABI arguments`);
    }

    // A selector only means what we think it means on the contract it belongs to.
    if (call.family === 'universalRouter' && !ctx.policy.universalRouters.has(to)) {
      return a.review('calldata', `Universal Router execute() called on ${show(to)}, which is not a configured universalRouter`);
    }
    if (ROUTER_FAMILIES.has(call.family) && !isRouter(ctx.policy, to)) {
      return a.review('calldata', `router function ${call.name} called on ${show(to)}, which is not a configured router`);
    }
    if (call.family === 'aave' && !ctx.policy.aavePools.has(to)) {
      return a.review('calldata', `Aave function ${call.name} called on ${show(to)}, which is not a configured aavePool`);
    }
    if (call.family === 'erc4626' && !ctx.policy.erc4626Vaults.has(to)) {
      return a.review('calldata', `vault function ${call.name} called on ${show(to)}, which is not a configured erc4626Vault`);
    }
    if (call.family === 'seaport' && !SEAPORTS.has(to)) {
      return a.review('calldata', `Seaport function ${call.name} called on ${show(to)}, which is not Seaport`);
    }
    if (call.family === 'permit2' && to !== ctx.policy.permit2) {
      return a.review('calldata', `Permit2 function ${call.name} called on ${show(to)}, which is not Permit2`);
    }

    switch (call.family) {
      case 'erc20':
        return this.erc20(ctx, to, call.name, call.args, a);
      case 'erc721':
        return this.erc721(ctx, to, call.name, call.args, a);
      case 'permit2':
        return this.permit2(ctx, call.name, call.args, a);
      case 'router':
      case 'router02':
        return this.router(ctx, to, call.name, call.args, depth, a, call.family === 'router');
      case 'v2router':
        return this.v2router(ctx, to, call.name, call.args, a);
      case 'weth':
        return this.weth(ctx, call.name, depth, a);
      case 'universalRouter':
        return this.universalRouter(ctx, to, call.args, depth, a);
      case 'seaport':
        return this.seaport(ctx, to, call.name, call.args, depth, a);
      case 'aave':
        return this.aave(ctx, to, call.name, call.args, depth, a);
      case 'erc4626':
        return this.erc4626(ctx, to, call.name, call.args, depth, a);
      case 'creditDelegation':
        return this.creditDelegation(ctx.policy, to, call.args[0], call.args[1], 'Aave approveDelegation', a);
    }
  }

  /** Who a lending position or a withdrawal may belong to: the agent, or an allowed recipient. */
  private beneficiary(ctx: CallContext, arg: unknown, label: string, what: string, a: Analysis): AddressKey | null {
    const who = asAddress(arg);
    if (who === null) {
      a.reject('calldata', `${label}: malformed address`);
      return null;
    }
    if (who !== ctx.from && !ctx.policy.allowedRecipients.has(who)) {
      a.reject('recipient', `${label}: ${what} ${show(who)}, which is not the agent or an allowed recipient`);
      return null;
    }
    return who;
  }

  /**
   * Aave V3. Supplying and repaying spend the agent's tokens (they count toward the limits), and
   * the position or the repaid debt must be the agent's own or an allowed recipient's. Withdrawals
   * go to the agent or an allowed recipient. Borrowing puts the collateral at risk of liquidation,
   * so it always goes to the owner.
   */
  private aave(ctx: CallContext, pool: AddressKey, fn: string, args: readonly unknown[], depth: number, a: Analysis): void {
    if (depth > 0) return a.review('calldata', `Aave ${fn} inside a batch is not expected`);
    const asset = asAddress(args[0]);
    if (asset === null) return a.reject('calldata', `Aave ${fn}: malformed asset`);
    switch (fn) {
      case 'supply':
      case 'deposit':
      case 'supplyWithPermit': {
        if (this.beneficiary(ctx, args[2], `Aave ${fn}`, 'the deposit would belong to', a) === null) return;
        const amount = asUint(args[1]);
        if (amount !== null) a.effects.push({ kind: 'deposit', into: pool, asset, amount });
        return this.addOutflow(a, asset, args[1], `Aave ${fn}`);
      }
      case 'withdraw': {
        const to = this.beneficiary(ctx, args[2], 'Aave withdraw', 'sends the withdrawal to', a);
        a.effects.push({ kind: 'withdraw', from: pool });
        if (to !== null && to !== ctx.from) {
          this.notePay(a, asset, to, args[1]);
          this.addOutflow(a, asset, args[1], 'Aave withdraw');
        }
        return;
      }
      case 'repay':
      case 'repayWithPermit': {
        if (this.beneficiary(ctx, args[3], `Aave ${fn}`, 'repays the debt of', a) === null) return;
        if (asUint(args[1]) === maxUint256) return a.review('calldata', `Aave ${fn}: repays the whole debt, an amount only known on-chain`);
        const amount = asUint(args[1]);
        if (amount !== null) a.effects.push({ kind: 'repay', into: pool, asset, amount });
        return this.addOutflow(a, asset, args[1], `Aave ${fn}`);
      }
      case 'borrow': {
        const onBehalfOf = asAddress(args[4]);
        return a.review(
          'calldata',
          onBehalfOf === ctx.from
            ? `Aave borrow: borrowing against the agent's collateral can get it liquidated`
            : `Aave borrow: borrows against ${String(args[4])}'s collateral through credit delegation`,
        );
      }
      case 'repayWithATokens':
      case 'setUserUseReserveAsCollateral':
        a.effects.push({ kind: 'manage', at: pool });
        return; // the agent's own position only
      default:
        a.review('calldata', `unhandled Aave function ${fn}`);
    }
  }

  /** ERC-4626 vaults: shares and withdrawn assets go to the agent or an allowed recipient. */
  private erc4626(ctx: CallContext, vault: AddressKey, fn: string, args: readonly unknown[], depth: number, a: Analysis): void {
    if (depth > 0) return a.review('calldata', `vault ${fn} inside a batch is not expected`);
    const asset = ctx.policy.erc4626Vaults.get(vault)!;
    switch (fn) {
      case 'deposit':
      case 'mint': {
        if (this.beneficiary(ctx, args[1], `vault ${fn}`, 'the vault shares would go to', a) === null) return;
        const amount = asUint(args[0]);
        // mint names shares, not assets, so it can't be held to a deposit amount: "a call" instead.
        if (fn === 'deposit' && amount !== null) a.effects.push({ kind: 'deposit', into: vault, asset, amount });
        // deposit names the assets paid in; mint names shares, valued at the shares' configured price.
        return fn === 'deposit' ? this.addOutflow(a, asset, args[0], 'vault deposit') : this.addOutflow(a, vault, args[0], 'vault mint');
      }
      case 'withdraw':
      case 'redeem': {
        if (asAddress(args[2]) !== ctx.from) return a.reject('recipient', `vault ${fn}: spends the shares of ${String(args[2])}, not the agent's`);
        const to = this.beneficiary(ctx, args[1], `vault ${fn}`, 'sends the withdrawal to', a);
        a.effects.push({ kind: 'withdraw', from: vault });
        if (to !== null && to !== ctx.from) {
          this.notePay(a, fn === 'withdraw' ? asset : vault, to, args[0]);
          this.addOutflow(a, fn === 'withdraw' ? asset : vault, args[0], `vault ${fn}`);
        }
        return;
      }
    }
  }

  /** Credit delegation: whoever it names can borrow against the agent's collateral. */
  private creditDelegation(policy: AgentPolicy, debtToken: AddressKey, delegateeArg: unknown, amountArg: unknown, label: string, a: Analysis): void {
    const delegatee = asAddress(delegateeArg);
    const amount = asUint(amountArg);
    if (delegatee === null || amount === null) return a.reject('approval', `${label}: malformed delegatee or amount`);
    a.effects.push({ kind: 'approve', token: debtToken, spender: delegatee, amount });
    if (amount === 0n) return; // revoking
    if (!policy.whitelistedSpenders.has(delegatee)) {
      return a.reject('approval', `${label}: lets ${show(delegatee)} borrow against the agent's collateral, and it is not whitelisted`);
    }
    a.review('approval', `${label}: lets ${show(delegatee)} borrow against the agent's collateral`);
  }

  /**
   * Seaport on-chain calls. validate() makes orders live without a signature, so each one gets the
   * same checks as a signed listing. cancel() and incrementCounter() only withdraw orders.
   */
  private seaport(ctx: CallContext, seaport: AddressKey, fn: string, args: readonly unknown[], depth: number, a: Analysis): void {
    if (depth > 0) return a.review('calldata', `Seaport ${fn} inside a batch is not expected`);
    if (fn === 'cancel' || fn === 'incrementCounter') {
      a.effects.push({ kind: 'manage', at: seaport });
      return;
    }
    const orders = Array.isArray(args[0]) ? args[0] : [];
    if (orders.length === 0) return a.reject('order', 'Seaport validate: no orders');
    orders.forEach((o, i) => {
      const parameters = isRecord(o) ? o.parameters : Array.isArray(o) ? o[0] : null;
      this.checkSeaportOrder(ctx.policy, ctx.from, parameters, `Seaport validate (order ${i + 1})`, a);
    });
  }

  /** WETH deposit()/withdraw(): value only moves between the agent's own ETH and WETH balances. */
  private weth(ctx: CallContext, fn: string, depth: number, a: Analysis): void {
    if (depth > 0) return a.review('calldata', `WETH ${fn} inside a batch is not expected`);
    // deposit() wraps every wei attached, crediting msg.sender (the agent).
    if (fn === 'deposit') ctx.nativeRemaining = 0n;
    if (ctx.policy.wrappedNative) a.effects.push({ kind: 'swap', buy: fn === 'deposit' ? ctx.policy.wrappedNative : 'native' });
  }

  private erc20(ctx: CallContext, token: AddressKey, fn: string, args: readonly unknown[], a: Analysis): void {
    switch (fn) {
      case 'transfer':
        this.checkRecipient(ctx, args[0], a);
        this.notePay(a, token, args[0], args[1]);
        return this.addOutflow(a, token, args[1], 'ERC-20 transfer');
      case 'transferFrom':
        this.checkRecipient(ctx, args[1], a);
        this.notePay(a, token, args[1], args[2]);
        return this.addOutflow(a, token, args[2], 'ERC-20 transferFrom');
      case 'approve':
        // Rule 2
        return this.checkApproval(ctx.policy, token, args[0], args[1], 'ERC-20 approve', a);
      case 'increaseAllowance':
        // Rule 2, and more: approve sets the allowance, but increaseAllowance adds to whatever is
        // already there, so repeated increments under the cap would add up to any amount.
        this.checkApproval(ctx.policy, token, args[0], args[1], 'ERC-20 increaseAllowance', a);
        if ((asUint(args[1]) ?? 0n) > 0n) {
          a.review('approval', 'ERC-20 increaseAllowance adds to the existing allowance, so the total can exceed maxSingleApprovalUsd; use approve with the full amount instead');
        }
        return;
      case 'permit':
        return this.checkApproval(ctx.policy, token, args[1], args[2], 'ERC-20 permit', a);
      case 'decreaseAllowance':
        return;
      default:
        a.review('calldata', `unhandled ERC-20 function ${fn}`);
    }
  }

  private erc721(ctx: CallContext, collection: AddressKey, fn: string, args: readonly unknown[], a: Analysis): void {
    switch (fn) {
      case 'approve': {
        const spender = asAddress(args[0]);
        if (spender === ZERO_ADDRESS) return; // clearing approval
        return this.checkApproval(ctx.policy, collection, args[0], 1n, 'ERC-721 approve', a);
      }
      case 'setApprovalForAll': {
        const operator = asAddress(args[0]);
        if (operator) a.effects.push({ kind: 'approve', token: collection, spender: operator, amount: args[1] === false ? 0n : maxUint256 });
        if (args[1] === false) return; // revoking
        if (!operator || !ctx.policy.whitelistedSpenders.has(operator)) {
          return a.reject('approval', `setApprovalForAll: operator ${String(args[0])} is not whitelisted`);
        }
        // Every item in the collection, now and later: never more than one approval may cover. The
        // selector is shared with ERC-1155, whose items Holdfast can't value at all.
        const tp = ctx.policy.tokens.get(collection);
        if (tp?.standard !== 'erc721') {
          return a.review('approval', `setApprovalForAll on ${show(collection)}, a collection with no configured value: every item it holds could be moved`);
        }
        a.review('approval', `setApprovalForAll lets ${show(operator)} move every ${tp.symbol} the agent holds, including future items`);
        return;
      }
      case 'transferFrom':
      case 'safeTransferFrom':
        this.checkRecipient(ctx, args[1], a);
        this.notePay(a, collection, args[1], 1n);
        return this.addOutflow(a, collection, 1n, `ERC-721 ${fn}`);
      default:
        a.review('calldata', `unhandled ERC-721 function ${fn}`);
    }
  }

  private permit2(ctx: CallContext, fn: string, args: readonly unknown[], a: Analysis): void {
    switch (fn) {
      case 'approve':
        return this.checkApproval(ctx.policy, asAddress(args[0]), args[1], args[2], 'Permit2 approve', a);
      case 'permit': {
        const single = isRecord(args[1]) ? args[1] : null;
        const details = single && isRecord(single.details) ? single.details : null;
        if (!single || !details) return a.reject('calldata', 'malformed Permit2 permit');
        return this.checkApproval(ctx.policy, asAddress(details.token), single.spender, details.amount, 'Permit2 permit', a);
      }
      case 'transferFrom': {
        this.checkRecipient(ctx, args[1], a);
        const token = asAddress(args[3]);
        if (!token) return a.reject('calldata', 'malformed Permit2 transferFrom');
        this.notePay(a, token, args[1], args[2]);
        return this.addOutflow(a, token, args[2], 'Permit2 transferFrom');
      }
      case 'lockdown':
      case 'invalidateNonces':
        return; // only ever reduce permissions
      default:
        a.review('calldata', `unhandled Permit2 function ${fn}`);
    }
  }

  private router(ctx: CallContext, router: AddressKey, fn: string, args: readonly unknown[], depth: number, a: Analysis, original: boolean): void {
    const params = isRecord(args[0]) ? args[0] : null;
    const { policy } = ctx;

    switch (fn) {
      case 'exactInputSingle':
      case 'exactOutputSingle':
      case 'exactInput':
      case 'exactOutput': {
        if (!params) return a.reject('calldata', `malformed ${fn} params`);
        const single = fn.endsWith('Single');
        const exactIn = fn.startsWith('exactInput');
        let hops: { tokenA: AddressKey; tokenB: AddressKey; fee: number }[] | null;
        if (single) {
          const tokenA = asAddress(params.tokenIn);
          const tokenB = asAddress(params.tokenOut);
          const fee = typeof params.fee === 'number' ? params.fee : null;
          hops = tokenA && tokenB && fee !== null ? [{ tokenA, tokenB, fee }] : null;
        } else {
          hops = parseV3Path(params.path);
        }
        if (!hops || hops.length === 0) return a.reject('calldata', `malformed ${fn}: cannot determine route`);
        // exactOutput paths are encoded tokenOut → … → tokenIn.
        const first = hops[0]!;
        const last = hops[hops.length - 1]!;
        const [tokenIn, tokenOut] = single || exactIn ? [first.tokenA, last.tokenB] : [last.tokenB, first.tokenA];
        const pools = hops.map((h) => ({
          pool: uniswapV3PoolAddress(policy.uniswapV3Factory, policy.uniswapV3PoolInitCodeHash, h.tokenA, h.tokenB, h.fee),
          tokens: [h.tokenA, h.tokenB],
        }));
        // Exact-output swaps are valued at their worst case, amountInMaximum.
        return this.recordSwap(ctx, router, a, {
          fn,
          tokenIn,
          tokenOut,
          pools,
          recipient: params.recipient,
          amount: exactIn ? params.amountIn : params.amountInMaximum,
          minOut: exactIn ? params.amountOutMinimum : params.amountOut,
          // The original SwapRouter (params with a deadline) reads address(1)/(2) literally.
          literal: original || ctx.literalSentinels === true,
        });
      }
      case 'multicall': {
        if (depth >= MAX_MULTICALL_DEPTH) return a.reject('calldata', 'nested multicall is not allowed');
        const inner = args[args.length - 1];
        if (!Array.isArray(inner) || !inner.every((d): d is Hex => typeof d === 'string')) {
          return a.reject('calldata', 'malformed multicall payload');
        }
        // A batch with an original-SwapRouter swap is on that router, whose payments (unwrap, sweep)
        // also take recipients literally.
        const lowered = inner.map((d) => d.toLowerCase() as Hex);
        if (lowered.some((d) => decode(['router02', 'router'], d)?.family === 'router')) ctx.literalSentinels = true;
        for (const call of lowered) this.analyzeCall(ctx, router, call, depth + 1, a);
        return;
      }
      case 'unwrapWETH9':
        if (args.length > 1) this.checkSwapRecipient(ctx, router, args[1], fn, a, false, ctx.literalSentinels);
        if (policy.wrappedNative) a.routerHeld.delete(policy.wrappedNative);
        return;
      case 'sweepToken': {
        if (args.length > 2) this.checkSwapRecipient(ctx, router, args[2], fn, a, false, ctx.literalSentinels);
        const token = asAddress(args[0]);
        if (token) a.routerHeld.delete(token);
        return;
      }
      case 'refundETH':
        return; // always refunds msg.sender
      default:
        a.review('calldata', `unhandled router function ${fn}`);
    }
  }

  private v2router(ctx: CallContext, router: AddressKey, fn: string, args: readonly unknown[], a: Analysis): void {
    // Normalise the eleven V2 swap shapes: [amount (in, or max in), bound (min out, or exact out), path, to].
    // ETH-in variants are paid with msg.value; ETH-out variants deliver native ETH to `to`.
    const ethIn = /^swap(Exact)?ETHFor/.test(fn);
    const exactIn = /^swapExact/.test(fn);
    let amount: unknown;
    let bound: unknown;
    let pathArg: unknown;
    let to: unknown;
    if (ethIn) {
      // (amountOutMin | amountOut, path, to, deadline), paid with msg.value (refund to msg.sender).
      [bound, pathArg, to] = args;
      amount = ctx.nativeRemaining;
    } else {
      [amount, bound, pathArg, to] = exactIn ? args : [args[1], args[0], args[2], args[3]];
    }
    const path = Array.isArray(pathArg) ? pathArg.map(asAddress) : null;
    if (!path || path.length < 2 || path.some((t) => t === null)) return a.reject('calldata', `malformed ${fn} path`);
    const tokens = path as AddressKey[];
    const { policy } = ctx;
    if ((ethIn && tokens[0] !== policy.wrappedNative) || (/ForETH/.test(fn) && tokens[tokens.length - 1] !== policy.wrappedNative)) {
      return a.reject('calldata', `${fn}: path must start or end with the wrapped native token`);
    }
    // V2 Router02 (the variants with a deadline) has no recipient constants: address(1) and
    // address(2) are real addresses there, and output sent to them is gone.
    const literal = args.length === (ethIn ? 4 : 5);
    const pools = tokens.slice(1).map((tokenB, i) => ({
      pool: uniswapV2PairAddress(policy.uniswapV2Factory, policy.uniswapV2PairInitCodeHash, tokens[i]!, tokenB),
      tokens: [tokens[i]!, tokenB],
    }));
    return this.recordSwap(ctx, router, a, {
      fn,
      tokenIn: tokens[0]!,
      tokenOut: tokens[tokens.length - 1]!,
      pools,
      recipient: to,
      amount,
      minOut: bound,
      literal,
    });
  }

  /** Shared by every swap decoder: output must be a listed asset; the route's pools may be paid. */
  private noteSwapRoute(ctx: CallContext, a: Analysis, fn: string, tokenOut: AddressKey, pools: { pool: AddressKey; tokens: AddressKey[] }[]): void {
    a.decodedSwap = true;
    a.effects.push({ kind: 'swap', buy: tokenOut });
    // Swaps only into assets the owner listed. An unlisted token can't be priced or checked, and
    // buying one is how agents get talked into worthless coins.
    if (tokenOut !== ctx.policy.wrappedNative && !ctx.policy.tokens.has(tokenOut) && !ctx.policy.allowedContracts.has(tokenOut)) {
      a.reject('allowedContracts', `swap ${fn}: output token ${show(tokenOut)} is not in allowedContracts or tokens`);
    }
    for (const { pool, tokens } of pools) {
      a.swapPools.add(pool);
      a.poolTokens.set(pool, new Set(tokens));
    }
  }

  /**
   * Universal Router execute(): a plan of commands run in order by one contract. Every command is
   * decoded and checked, and the router's balance is tracked through the plan, so that
   *  - value only ever comes back to the agent or an allowed recipient (never anyone else),
   *  - nothing the agent paid in is left in the router at the end (anyone could sweep it),
   *  - with enforceMinOutput, what the plan guarantees back is within maxSlippageBps of what went in,
   *  - approvals inside the plan (PERMIT2_PERMIT) follow the same spender and amount rules.
   * Commands it can't decode (V4 swaps, sub-plans, NFT markets) go to a human.
   */
  private universalRouter(ctx: CallContext, router: AddressKey, args: readonly unknown[], depth: number, a: Analysis): void {
    const { policy } = ctx;
    if (depth > 0) return a.reject('calldata', 'Universal Router execute() inside a batch is not allowed');
    const plan = decodeUniversalRouterPlan(args[0], args[1]);
    if (!plan) return a.reject('calldata', 'malformed Universal Router plan: commands and inputs do not line up');
    if (plan.length === 0) return a.review('calldata', 'Universal Router execute() with no commands');

    type Asset = AddressKey | 'native';
    // What the router holds on the agent's behalf. `min` is a guaranteed lower bound; `exact` means
    // min is the whole amount (so spending it explicitly empties the balance).
    const held = new Map<Asset, { min: bigint; exact: boolean }>();
    const hold = (asset: Asset, amount: bigint, exact: boolean): void => {
      const cur = held.get(asset);
      held.set(asset, cur ? { min: cur.min + amount, exact: cur.exact && exact } : { min: amount, exact });
    };
    /** Removes `amount` (or everything, if null) from the router balance; returns how much the plan can count on. */
    const take = (asset: Asset, amount: bigint | null): bigint => {
      const cur = held.get(asset);
      if (!cur) return 0n;
      if (amount === null || (cur.exact && amount >= cur.min)) {
        held.delete(asset);
        return cur.min;
      }
      const used = amount < cur.min ? amount : cur.min;
      held.set(asset, { min: cur.min - used, exact: cur.exact });
      return used;
    };
    const assetOf = (token: unknown): Asset | null => {
      const t = asAddress(token);
      return t === null ? null : t === ZERO_ADDRESS ? 'native' : t;
    };
    const showAsset = (x: Asset): string => (x === 'native' ? policy.nativeSymbol : show(x));

    // Value in (what the agent puts into the router) vs value guaranteed back to the agent or its
    // allowed recipients. Priced lazily; one unpriced asset makes the plan's floor unverifiable.
    let inUsd = 0n;
    let outUsd = 0n;
    let priced = true;
    let swaps = 0;
    const usd = (asset: Asset, amount: bigint): bigint => {
      if (amount === 0n) return 0n;
      const tp = asset === 'native' ? null : policy.tokens.get(asset);
      if (tp) return valueInMicroUsd(amount, tp.decimals, tp.price, 'floor');
      if (asset === 'native' || asset === policy.wrappedNative) return valueInMicroUsd(amount, 18, policy.nativePrice, 'floor');
      priced = false;
      return 0n;
    };

    type Dest = 'agent' | 'payee' | 'router' | null;
    const dest = (raw: unknown, label: string): Dest => {
      const r = asAddress(raw);
      if (r === null) {
        a.reject('recipient', `${label}: malformed recipient`);
        return null;
      }
      if (r === MSG_SENDER || r === ctx.from) return 'agent';
      if (r === ADDRESS_THIS || r === router) return 'router';
      if (policy.allowedRecipients.has(r)) {
        a.effects.push({ kind: 'payout', to: r });
        return 'payee';
      }
      a.reject('recipient', `${label}: recipient ${show(r)} is not the agent or an allowed recipient`);
      return null;
    };

    // ETH sent with the call sits in the router until a command uses it.
    if (ctx.nativeRemaining > 0n) {
      hold('native', ctx.nativeRemaining, true);
      inUsd += usd('native', ctx.nativeRemaining);
      ctx.nativeRemaining = 0n;
    }

    // ── Uniswap V4 ─────────────────────────────────────────────────────────────────────────
    // A V4_SWAP runs a list of actions inside the PoolManager: swaps create debts (what the
    // agent owes) and credits (what it is owed), and settle/take actions pay and collect them.
    // Each swap's own limits (amountIn or amountInMaximum, amountOutMinimum or amountOut) are
    // enforced on-chain, so they are the bounds: debts are worst cases, credits are guarantees.
    const v4Swap = (label: string, actionsArg: unknown, paramsArg: unknown): void => {
      const actions = decodeV4Actions(actionsArg, paramsArg);
      if (!actions) return a.reject('calldata', `${label}: actions and params do not line up`);
      if (actions.length === 0) return a.review('calldata', `${label}: no actions`);
      const poolManager = policy.uniswapV4PoolManager;
      if (!poolManager) return a.review('calldata', `${label}: no uniswapV4PoolManager is configured for chain ${policy.chainId}`);

      const debt = new Map<Asset, bigint>();
      const credit = new Map<Asset, bigint>();
      const tokens = new Set<AddressKey>();
      const owed = (c: Asset): bigint => debt.get(c) ?? 0n;
      const due = (c: Asset): bigint => credit.get(c) ?? 0n;
      /** The agent pays: through Permit2 for tokens; ETH always comes from the router's own balance. */
      const agentPays = (c: Asset, amount: bigint, what: string): void => {
        if (c === 'native') {
          take('native', amount);
          return;
        }
        this.addOutflow(a, c, amount, what);
        inUsd += usd(c, amount);
      };
      const deliver = (c: Asset, amount: bigint, to: Dest): void => {
        if (to === 'router') hold(c, amount, false);
        else if (to !== null) outUsd += usd(c, amount);
      };
      const hooksOk = (hooks: unknown, l: string): boolean => {
        const h = asAddress(hooks);
        if (h === null) {
          a.reject('calldata', `${l}: malformed hook address`);
          return false;
        }
        if (h !== ZERO_ADDRESS && !policy.allowedContracts.has(h)) {
          a.review('calldata', `${l}: the pool uses hook contract ${show(h)}, which is not in allowedContracts`);
        }
        return true;
      };

      for (const act of actions) {
        const l = `${label} › ${act.name}`;
        a.calls.push(`universalRouter.V4.${act.name}`);
        if (!act.ok) {
          if (act.reason === 'dirty') a.reject('encoding', `${l}: non-canonical encoding`);
          else a.review('calldata', `${l} is not a swap action; a human must check it`);
          continue;
        }

        if (act.swap) {
          const s = act.swap;
          let tokenIn: Asset | null;
          let tokenOut: Asset | null;
          if (s.kind === 'single') {
            if (!hooksOk(s.pool.hooks, l)) continue;
            const c0 = assetOf(s.pool.currency0);
            const c1 = assetOf(s.pool.currency1);
            if (!c0 || !c1 || typeof s.zeroForOne !== 'boolean') {
              a.reject('calldata', `${l}: malformed pool key`);
              continue;
            }
            [tokenIn, tokenOut] = s.zeroForOne ? [c0, c1] : [c1, c0];
          } else {
            if (s.hops.length === 0) {
              a.reject('calldata', `${l}: empty path`);
              continue;
            }
            if (!s.hops.every((h) => hooksOk(h.hooks, l))) continue;
            const hopAssets = s.hops.map((h) => assetOf(h.currency));
            const start = assetOf(s.currency);
            if (start === null || hopAssets.some((h) => h === null)) {
              a.reject('calldata', `${l}: malformed path`);
              continue;
            }
            // Exact-in: currencyIn → hops. Exact-out: hops → currencyOut, so the input is the first hop.
            [tokenIn, tokenOut] = s.exactIn ? [start, hopAssets[hopAssets.length - 1]!] : [hopAssets[0]!, start];
            for (const h of hopAssets) if (h && h !== 'native') tokens.add(h);
          }
          const amount = asUint(s.amount);
          const bound = asUint(s.bound);
          if (amount === null || bound === null) {
            a.reject('calldata', `${l}: malformed amounts`);
            continue;
          }
          swaps += 1;
          if (tokenOut === 'native') {
            a.decodedSwap = true;
            a.effects.push({ kind: 'swap', buy: 'native' });
          }
          else this.noteSwapRoute(ctx, a, l, tokenOut, []);
          for (const t of [tokenIn, tokenOut]) if (t !== 'native') tokens.add(t);
          if (s.exactIn) {
            // amountIn 0 swaps the whole credit an earlier action left in tokenIn.
            if (amount === V4_OPEN_DELTA) credit.delete(tokenIn);
            else debt.set(tokenIn, owed(tokenIn) + amount);
            credit.set(tokenOut, due(tokenOut) + bound);
          } else {
            if (amount === V4_OPEN_DELTA) {
              a.review('calldata', `${l}: an exact-output swap sized by an open debt is not decoded`);
              continue;
            }
            debt.set(tokenIn, owed(tokenIn) + bound);
            credit.set(tokenOut, due(tokenOut) + amount);
          }
          continue;
        }

        const x = act.args;
        const c = assetOf(x[0]);
        if (!c) {
          a.reject('calldata', `${l}: malformed currency`);
          continue;
        }
        switch (act.type) {
          case 0x0b: {
            // SETTLE: pay an amount (0: the whole debt), by the agent or from the router's balance.
            const amt = asUint(x[1]);
            if (amt === null || typeof x[2] !== 'boolean') {
              a.reject('calldata', `${l}: malformed amount`);
              continue;
            }
            if (amt >= UR_CONTRACT_BALANCE) {
              if (x[2]) a.reject('calldata', `${l}: pays from the agent an amount set by the router's own balance`);
              else take(c, null);
              debt.delete(c);
              continue;
            }
            const pay = amt === V4_OPEN_DELTA ? owed(c) : amt;
            if (x[2]) agentPays(c, pay, l);
            else take(c, pay);
            debt.set(c, owed(c) > pay ? owed(c) - pay : 0n);
            continue;
          }
          case 0x0c: {
            // SETTLE_ALL: the agent pays the whole debt, reverting above maxAmount.
            const max = asUint(x[1]);
            if (max === null) {
              a.reject('calldata', `${l}: malformed amount`);
              continue;
            }
            // The chain charges the full open debt, which may be more than this plan tracked (a TAKE
            // beyond the credit, say), up to maxAmount: count maxAmount.
            agentPays(c, owed(c) > max ? owed(c) : max, l);
            debt.delete(c);
            continue;
          }
          case 0x0d: {
            // SETTLE_PAIR: the agent pays both debts.
            const c1 = assetOf(x[1]);
            if (!c1) {
              a.reject('calldata', `${l}: malformed currency`);
              continue;
            }
            for (const cc of [c, c1]) {
              agentPays(cc, owed(cc), l);
              debt.delete(cc);
            }
            continue;
          }
          case 0x0e: {
            // TAKE: collect an amount (0: the whole credit) to a recipient.
            const amt = asUint(x[2]);
            const to = dest(x[1], l);
            if (amt === null) {
              a.reject('calldata', `${l}: malformed amount`);
              continue;
            }
            if (amt === V4_OPEN_DELTA || amt <= due(c)) {
              const got = amt === V4_OPEN_DELTA ? due(c) : amt;
              deliver(c, got, to);
              credit.set(c, due(c) - got);
              continue;
            }
            // PoolManager.take() doesn't check credit: taking more than is owed opens a debt for the
            // rest, which a later settle charges to the agent. The recipient gets all of it.
            deliver(c, amt, to);
            debt.set(c, owed(c) + (amt - due(c)));
            credit.delete(c);
            continue;
          }
          case 0x0f: {
            // TAKE_ALL: the whole credit to the agent, reverting below minAmount.
            const min = asUint(x[1]);
            if (min === null) {
              a.reject('calldata', `${l}: malformed amount`);
              continue;
            }
            deliver(c, due(c) > min ? due(c) : min, 'agent');
            credit.delete(c);
            continue;
          }
          case 0x10: {
            // TAKE_PORTION: bips/10,000 of the credit to a recipient (an interface fee, say).
            const bips = asUint(x[2]);
            const to = dest(x[1], l);
            if (bips === null || bips > 10_000n) {
              a.reject('calldata', `${l}: malformed portion`);
              continue;
            }
            const got = (due(c) * bips) / 10_000n;
            deliver(c, got, to);
            credit.set(c, due(c) - got);
            continue;
          }
          case 0x11: {
            // TAKE_PAIR: both credits to a recipient.
            const c1 = assetOf(x[1]);
            const to = dest(x[2], l);
            if (!c1) {
              a.reject('calldata', `${l}: malformed currency`);
              continue;
            }
            for (const cc of [c, c1]) {
              deliver(cc, due(cc), to);
              credit.delete(cc);
            }
            continue;
          }
          case 0x12:
            // CLOSE_CURRENCY: settles a debt from the agent, or takes a credit to the agent.
            if (owed(c) > 0n) agentPays(c, owed(c), l);
            if (due(c) > 0n) deliver(c, due(c), 'agent');
            debt.delete(c);
            credit.delete(c);
            continue;
          case 0x13: {
            // CLEAR_OR_TAKE: a credit up to amountMax is given up to the pool; above it, taken.
            const max = asUint(x[1]);
            if (max === null) {
              a.reject('calldata', `${l}: malformed amount`);
              continue;
            }
            if (max > 0n) a.review('calldata', `${l}: gives up to ${fmtUsd(usd(c, max))} of ${showAsset(c)} to the pool instead of collecting it`);
            else deliver(c, due(c), 'agent');
            credit.delete(c);
            continue;
          }
          case 0x14: {
            // SWEEP: the router's whole balance of a currency to a recipient.
            const to = dest(x[1], l);
            if (to !== null && to !== 'router') take(c, null);
            continue;
          }
        }
      }

      // Tokens the agent pays in move straight to the PoolManager.
      if (tokens.size > 0) {
        a.swapPools.add(poolManager);
        a.poolTokens.set(poolManager, new Set([...(a.poolTokens.get(poolManager) ?? []), ...tokens]));
      }
    };

    const runPlan = (commands: UrCommand[], where: string, nesting: number): void => {
      for (const [i, cmd] of commands.entries()) {
        const label = `Universal Router ${where}${cmd.name} (command ${i + 1})`;
        a.calls.push(`universalRouter.${cmd.name}`);
        if (!cmd.ok) {
          if (cmd.reason === 'dirty') a.reject('encoding', `${label}: non-canonical input encoding`);
          else a.review('calldata', `${label} is not decoded; a human must check it`);
          continue;
        }
        if (cmd.allowRevert) {
          a.reject('calldata', `${label} is marked allow-revert: it could fail silently and drop its output or guarantee`);
          continue;
        }
        if (cmd.reservedBits) a.review('calldata', `${label}: command byte has reserved bits set`);
        const x = cmd.args;

        switch (cmd.type) {
          case 0x00: // V3_SWAP_EXACT_IN
          case 0x01: // V3_SWAP_EXACT_OUT
          case 0x08: // V2_SWAP_EXACT_IN
          case 0x09: {
            // V2_SWAP_EXACT_OUT
            swaps += 1;
            const v3 = cmd.type <= 0x01;
            const exactIn = cmd.type === 0x00 || cmd.type === 0x08;
            let tokenIn: AddressKey;
            let tokenOut: AddressKey;
            let pools: { pool: AddressKey; tokens: AddressKey[] }[];
            if (v3) {
              const hops = parseV3Path(x[3]);
              if (!hops || hops.length === 0) {
                a.reject('calldata', `${label}: malformed path`);
                continue;
              }
              // Exact-output paths are encoded tokenOut → … → tokenIn.
              const first = hops[0]!;
              const last = hops[hops.length - 1]!;
              [tokenIn, tokenOut] = exactIn ? [first.tokenA, last.tokenB] : [last.tokenB, first.tokenA];
              pools = hops.map((h) => ({
                pool: uniswapV3PoolAddress(policy.uniswapV3Factory, policy.uniswapV3PoolInitCodeHash, h.tokenA, h.tokenB, h.fee),
                tokens: [h.tokenA, h.tokenB],
              }));
            } else {
              const path = Array.isArray(x[3]) ? x[3].map(asAddress) : null;
              if (!path || path.length < 2 || path.some((t) => t === null)) {
                a.reject('calldata', `${label}: malformed path`);
                continue;
              }
              const tokens = path as AddressKey[];
              [tokenIn, tokenOut] = [tokens[0]!, tokens[tokens.length - 1]!];
              pools = tokens.slice(1).map((tokenB, j) => ({
                pool: uniswapV2PairAddress(policy.uniswapV2Factory, policy.uniswapV2PairInitCodeHash, tokens[j]!, tokenB),
                tokens: [tokens[j]!, tokenB],
              }));
            }
            this.noteSwapRoute(ctx, a, cmd.name, tokenOut, pools);

            // amountIn (exact-in) or amountInMax (exact-out); output = amountOutMin or amountOut.
            const amountIn = asUint(exactIn ? x[1] : x[2]);
            const amountOut = asUint(exactIn ? x[2] : x[1]);
            if (amountIn === null || amountOut === null) {
              a.reject('calldata', `${label}: malformed amounts`);
              continue;
            }
            if (x[4] === true) {
              // payerIsUser: pulled straight from the agent through Permit2.
              if (amountIn >= UR_CONTRACT_BALANCE) {
                a.reject('calldata', `${label}: pays from the agent an amount set by the router's own balance`);
                continue;
              }
              this.addOutflow(a, tokenIn, amountIn, label);
              inUsd += usd(tokenIn, amountIn);
            } else if (exactIn) {
              take(tokenIn, amountIn === UR_CONTRACT_BALANCE ? null : amountIn);
            } else {
              // Exact-output spends *up to* amountInMax: whatever it doesn't use stays in the router.
              const cur = held.get(tokenIn);
              if (cur) held.set(tokenIn, { min: cur.min > amountIn ? cur.min - amountIn : 0n, exact: false });
            }
            const to = dest(x[0], label);
            if (to === 'router') hold(tokenOut, amountOut, !exactIn);
            else if (to !== null) outUsd += usd(tokenOut, amountOut);
            continue;
          }

          case 0x02: {
            // PERMIT2_TRANSFER_FROM: agent → recipient, through the agent's Permit2 allowance.
            const token = asAddress(x[0]);
            const amount = asUint(x[2]);
            if (!token || amount === null) {
              a.reject('calldata', `${label}: malformed token or amount`);
              continue;
            }
            const to = dest(x[1], label);
            if (to === 'agent' || to === null) continue;
            this.addOutflow(a, token, amount, label);
            if (to === 'router') {
              hold(token, amount, true);
              inUsd += usd(token, amount);
            }
            continue;
          }

          case 0x0d: {
            // PERMIT2_TRANSFER_FROM_BATCH
            const details = Array.isArray(x[0]) ? x[0] : [];
            for (const d of details) {
              const [from, toRaw, amountRaw, tokenRaw] = Array.isArray(d) ? d : [];
              const token = asAddress(tokenRaw);
              const amount = asUint(amountRaw);
              if (asAddress(from) !== ctx.from || !token || amount === null) {
                a.reject('calldata', `${label}: each transfer must be from the agent, with a valid token and amount`);
                continue;
              }
              const to = dest(toRaw, label);
              if (to === 'agent' || to === null) continue;
              this.addOutflow(a, token, amount, label);
              if (to === 'router') {
                hold(token, amount, true);
                inUsd += usd(token, amount);
              }
            }
            continue;
          }

          case 0x0a: {
            // PERMIT2_PERMIT: the router submits a Permit2 allowance the agent signed.
            const [single] = x;
            const [details, spender, sigDeadline] = Array.isArray(single) ? single : [];
            const [token, amount] = Array.isArray(details) ? details : [];
            this.checkApproval(policy, asAddress(token), spender, amount, label, a, 'permit');
            if (asUint(amount) !== 0n) this.checkSignatureLifetime(policy, sigDeadline, label, a);
            continue;
          }

          case 0x03: {
            // PERMIT2_PERMIT_BATCH
            const [batch] = x;
            const [list, spender, sigDeadline] = Array.isArray(batch) ? batch : [];
            const entries = Array.isArray(list) ? list : [];
            if (entries.length === 0) a.reject('permit', `${label}: empty permit batch`);
            for (const e of entries) {
              const [token, amount] = Array.isArray(e) ? e : [];
              this.checkApproval(policy, asAddress(token), spender, amount, label, a, 'permit');
            }
            if (entries.some((e) => Array.isArray(e) && asUint(e[1]) !== 0n)) this.checkSignatureLifetime(policy, sigDeadline, label, a);
            continue;
          }

          case 0x04: {
            // SWEEP: the router's whole balance of a token (or ETH) → recipient, at least amountMin.
            const asset = assetOf(x[0]);
            const min = asUint(x[2]);
            if (!asset || min === null) {
              a.reject('calldata', `${label}: malformed token or amount`);
              continue;
            }
            const to = dest(x[1], label);
            if (to === 'router' || to === null) continue;
            take(asset, null);
            outUsd += usd(asset, min);
            continue;
          }

          case 0x05: {
            // TRANSFER: an exact amount of the router's balance → recipient.
            const asset = assetOf(x[0]);
            const value = asUint(x[2]);
            if (!asset || value === null) {
              a.reject('calldata', `${label}: malformed token or amount`);
              continue;
            }
            const to = dest(x[1], label);
            if (to === 'router' || to === null) continue;
            outUsd += usd(asset, take(asset, value));
            continue;
          }

          case 0x06: {
            // PAY_PORTION: bips/10,000 of the router's balance → recipient (e.g. an interface fee).
            const asset = assetOf(x[0]);
            const bips = asUint(x[2]);
            if (!asset || bips === null || bips > 10_000n) {
              a.reject('calldata', `${label}: malformed token or portion`);
              continue;
            }
            const to = dest(x[1], label);
            if (to === 'router' || to === null) continue;
            const cur = held.get(asset);
            const share = cur ? (cur.min * bips) / 10_000n : 0n;
            if (cur) held.set(asset, { min: cur.min - share, exact: false });
            outUsd += usd(asset, share);
            continue;
          }

          case 0x0b: {
            // WRAP_ETH: router ETH → WETH for the recipient.
            const amount = asUint(x[1]);
            if (amount === null || !policy.wrappedNative) {
              a.reject('calldata', `${label}: malformed amount, or no wrappedNative configured`);
              continue;
            }
            const to = dest(x[0], label);
            if (to === null) continue;
            const cur = held.get('native');
            const all = amount === UR_CONTRACT_BALANCE;
            const exact = all ? (cur?.exact ?? true) : true;
            const got = take('native', all ? null : amount);
            const wrapped = all ? got : amount;
            if (to === 'router') hold(policy.wrappedNative, wrapped, exact);
            else outUsd += usd('native', got);
            continue;
          }

          case 0x0c: {
            // UNWRAP_WETH: the router's whole WETH balance → ETH for the recipient, at least amountMin.
            const min = asUint(x[1]);
            if (min === null || !policy.wrappedNative) {
              a.reject('calldata', `${label}: malformed amount, or no wrappedNative configured`);
              continue;
            }
            const to = dest(x[0], label);
            if (to === null) continue;
            const cur = held.get(policy.wrappedNative);
            held.delete(policy.wrappedNative);
            if (to === 'router') {
              if (cur) hold('native', cur.min, cur.exact);
            } else {
              outUsd += usd('native', min);
            }
            continue;
          }

          case 0x10:
            // V4_SWAP: a Uniswap V4 action list, run against the router's balance.
            v4Swap(label, x[0], x[1]);
            continue;

          case 0x21: {
            // EXECUTE_SUB_PLAN: a nested plan the router runs itself, sharing its balance. Checked inline.
            const sub = decodeUniversalRouterPlan(x[0], x[1]);
            if (!sub) {
              a.reject('calldata', `${label}: malformed sub-plan`);
              continue;
            }
            if (nesting >= 2) {
              a.review('calldata', `${label}: sub-plans nested more than twice`);
              continue;
            }
            runPlan(sub, `${where}sub-plan ${i + 1} › `, nesting + 1);
            continue;
          }

          case 0x0e:
            // BALANCE_CHECK_ERC20: reverts if a balance is too low. Read-only.
            continue;
        }
      }
    };
    runPlan(plan, '', 0);

    const left = [...held.entries()].filter(([, h]) => !(h.exact && h.min === 0n)).map(([asset]) => showAsset(asset));
    if (left.length > 0) {
      a.reject('recipient', `Universal Router plan leaves ${left.join(', ')} in the router, where anyone can sweep it`);
    }
    if (swaps > 0 && policy.enforceMinOutput) {
      if (!priced) {
        a.review('slippage', 'Universal Router plan: cannot verify its slippage floor without prices for every token it touches');
      } else if (outUsd * 10_000n < inUsd * BigInt(10_000 - policy.maxSlippageBps)) {
        a.reject(
          'slippage',
          `Universal Router plan guarantees back ${fmtUsd(outUsd)} for ${fmtUsd(inUsd)} in, below the maxSlippageBps ${policy.maxSlippageBps} floor (sandwichable)`,
        );
      }
    }
  }

  private recordSwap(
    ctx: CallContext,
    router: AddressKey,
    a: Analysis,
    s: {
      fn: string;
      tokenIn: AddressKey;
      tokenOut: AddressKey;
      pools: { pool: AddressKey; tokens: AddressKey[] }[];
      recipient: unknown;
      /** amountIn (exact-in) or amountInMaximum (exact-out). */
      amount: unknown;
      /** amountOutMinimum (exact-in) or amountOut (exact-out): what the agent is guaranteed on-chain. */
      minOut: unknown;
      /** The router reads address(1)/address(2) literally (no MSG_SENDER / ADDRESS_THIS constants). */
      literal?: boolean;
    },
  ): void {
    this.noteSwapRoute(ctx, a, s.fn, s.tokenOut, s.pools);

    const recipient = this.checkSwapRecipient(ctx, router, s.recipient, s.fn, a, true, s.literal === true);
    if (recipient !== null && (recipient === router || recipient === ADDRESS_THIS || (recipient === ZERO_ADDRESS && s.literal === true))) {
      a.routerHeld.add(s.tokenOut);
    }

    const amount = asUint(s.amount);
    if (amount === null) return a.reject('calldata', `swap ${s.fn}: malformed amount`);
    // SwapRouter02 reads an amountIn of 0 as "the router's whole balance" (CONTRACT_BALANCE), an
    // amount only known on-chain, so neither the spend nor the floor can be checked.
    if (amount === 0n && s.literal !== true) {
      return a.review('calldata', `swap ${s.fn}: an amount of 0 swaps whatever the router holds, which can't be valued before it runs`);
    }
    if (ctx.policy.enforceMinOutput) this.checkSwapFloor(ctx.policy, s.fn, s.tokenIn, amount, s.tokenOut, s.minOut, a);
    // Only the part of a WETH input actually covered by attached ETH is "paid with ETH"; the rest
    // is pulled from the agent's WETH balance and must be counted.
    let owed = amount;
    if (s.tokenIn === ctx.policy.wrappedNative && ctx.nativeRemaining > 0n) {
      const covered = owed < ctx.nativeRemaining ? owed : ctx.nativeRemaining;
      ctx.nativeRemaining -= covered;
      owed -= covered;
    }
    if (owed > 0n) a.outflows.push({ asset: s.tokenIn, amount: owed, label: `swap ${s.fn}` });
  }

  /**
   * The simulation only sees the price *now*. What protects the swap once it is in the mempool is
   * the floor in the calldata, which the (possibly hostile) agent chose. Require that floor to be
   * within maxSlippageBps of the configured price, so a sandwich can't take more than that.
   */
  private checkSwapFloor(policy: AgentPolicy, fn: string, tokenIn: AddressKey, amountIn: bigint, tokenOut: AddressKey, minOutArg: unknown, a: Analysis): void {
    const minOut = asUint(minOutArg);
    const pin = policy.tokens.get(tokenIn);
    const pout = policy.tokens.get(tokenOut);
    if (minOut === null) return a.reject('calldata', `swap ${fn}: malformed output bound`);
    if (!pin || !pout) {
      return a.review('slippage', `swap ${fn}: cannot verify the on-chain slippage floor without prices for both tokens`);
    }
    const valueIn = valueInMicroUsd(amountIn, pin.decimals, pin.price);
    const floor = valueInMicroUsd(minOut, pout.decimals, pout.price, 'floor');
    if (floor * 10_000n < valueIn * BigInt(10_000 - policy.maxSlippageBps)) {
      a.reject(
        'slippage',
        `swap ${fn}: guaranteed output worth ${fmtUsd(floor)} for ${fmtUsd(valueIn)} in is below the maxSlippageBps ${policy.maxSlippageBps} floor (sandwichable)`,
      );
    }
  }

  // ─────────────── typed data (Rule 3) ───────────────

  private analyzeTypedData(req: EngineTypedData, policy: AgentPolicy, a: Analysis): void {
    const { primaryType, message } = req.data;
    a.calls.push(`eip712:${primaryType}`);

    const schemaError = validateTypedDataSchema(req.data);
    if (schemaError) return a.reject('typedData', `typed data does not match its declared types: ${schemaError}`);

    const verifyingContract = req.to ? addressKey(req.to) : null;
    if (!verifyingContract) return a.reject('typedData', 'typed data has no domain.verifyingContract');
    if (!policy.allowedContracts.has(verifyingContract)) {
      return a.reject('allowedContracts', `verifyingContract ${req.to} is not in allowedContracts`);
    }

    if (verifyingContract === policy.permit2) return this.permit2TypedData(policy, primaryType, message, a);
    if (SEAPORTS.has(verifyingContract)) return this.seaportTypedData(policy, addressKey(req.from), primaryType, message, a);

    // EIP-3009 (USDC & co): a signature that moves funds by itself, no transaction needed.
    if (/^(Transfer|Receive)WithAuthorization$/.test(primaryType)) {
      const to = asAddress(message.to);
      const listed = to !== null && (to === addressKey(req.from) || policy.allowedRecipients.has(to));
      // x402: paying a service that isn't listed is allowed only within the agent's x402 limits.
      // ReceiveWithAuthorization is left out: only a contract call by the payee can redeem it.
      const x402 = to !== null && policy.x402 !== null && primaryType === 'TransferWithAuthorization';
      if (to === null || (!listed && !x402)) {
        return a.reject('recipient', `EIP-3009 ${primaryType}: recipient ${String(message.to)} is not in allowedRecipients`);
      }
      if (!listed) a.unlistedPayee = to;
      const from = asAddress(message.from);
      if (from !== addressKey(req.from)) return a.reject('typedData', `EIP-3009 ${primaryType}: from must be the agent wallet`);
      const value = asUint(message.value);
      if (value === null) return a.reject('typedData', `EIP-3009 ${primaryType}: value is not a valid amount`);
      // A payment to a payee nobody listed must expire within an hour even if the policy sets no
      // lifetime: an authorization that lasts can be redeemed long after the service is gone.
      this.checkSignatureLifetime(policy, message.validBefore, `EIP-3009 ${primaryType}`, a);
      // A signed payment (x402 and similar): valued and counted against the same limits as a transfer.
      if (to !== addressKey(req.from)) {
        a.outflows.push({ asset: verifyingContract, amount: value, label: `EIP-3009 ${primaryType}` });
        a.effects.push({ kind: 'pay', asset: verifyingContract, to, amount: value });
      }
      return;
    }

    if (primaryType === 'DelegationWithSig') {
      this.checkSignatureLifetime(policy, message.deadline, 'Aave DelegationWithSig', a);
      return this.creditDelegation(policy, verifyingContract, message.delegatee, message.value, 'Aave DelegationWithSig', a);
    }

    if (/permit/i.test(primaryType) || 'spender' in message) {
      // EIP-2612 { owner, spender, value, nonce, deadline } or DAI { holder, spender, nonce, expiry, allowed }
      let amount: bigint | null;
      let deadline: unknown;
      if ('allowed' in message) {
        // Signers encode any truthy value (1, "false", "no") as true: accept only real booleans.
        if (typeof message.allowed !== 'boolean') {
          return a.reject('permit', `${primaryType}.allowed must be a JSON boolean, got ${JSON.stringify(message.allowed)}`);
        }
        amount = message.allowed ? maxUint256 : 0n;
        deadline = message.expiry;
      } else {
        amount = asUint(message.value);
        deadline = message.deadline;
      }
      if (amount === null || asAddress(message.spender) === null) {
        return a.reject('permit', `unrecognised ${primaryType} message shape; refusing to sign`);
      }
      if (amount > 0n) this.checkSignatureLifetime(policy, deadline, `EIP-712 ${primaryType}`, a);
      return this.checkApproval(policy, verifyingContract, message.spender, amount, `EIP-712 ${primaryType}`, a, 'permit');
    }

    // Allowlisted primary types are signed without content checks: allowlist only types you trust.
    if (!policy.allowedTypedDataPrimaryTypes.has(primaryType)) {
      a.review('typedData', `typed data "${primaryType}" is not in allowedTypedDataPrimaryTypes`);
    }
  }

  private permit2TypedData(policy: AgentPolicy, primaryType: string, message: Record<string, unknown>, a: Analysis): void {
    // PermitSingle/PermitBatch (allowances) use `details`; (Batch)(Witness)TransferFrom use `permitted`.
    const isTransfer = 'permitted' in message;
    if (isTransfer && 'details' in message) return a.reject('permit', `Permit2 ${primaryType} has both details and permitted`);
    const source = isTransfer ? message.permitted : message.details;
    const entries: unknown[] = Array.isArray(source) ? source : source === undefined ? [] : [source];
    const grants = entries.map((e) => (isRecord(e) ? { token: asAddress(e.token), amount: asUint(e.amount) } : null));

    if (asAddress(message.spender) === null || grants.length === 0 || grants.some((g) => !g || !g.token || g.amount === null)) {
      return a.reject('permit', `unrecognised Permit2 ${primaryType} message shape; refusing to sign`);
    }
    if (grants.some((g) => g!.amount! > 0n)) {
      this.checkSignatureLifetime(policy, isTransfer ? message.deadline : message.sigDeadline, `Permit2 ${primaryType}`, a);
    }
    for (const g of grants) {
      this.checkApproval(policy, g!.token, message.spender, g!.amount, `Permit2 ${primaryType}`, a, 'permit');
    }
    if (isTransfer) {
      // SignatureTransfer: whoever submits it as the spender chooses where the tokens go, and a
      // witness (e.g. a UniswapX order) can route outputs anywhere. Not decodable → human.
      a.review(
        'permit',
        `Permit2 ${primaryType} is a signature transfer: the spender decides the recipient${'witness' in message ? ' and the witness data is not decoded' : ''}`,
      );
    }
  }

  /**
   * A signed Seaport order is a listing: anyone can fill it until it ends, taking what it offers
   * and paying what it asks. BulkOrder signs a tree of orders with one signature; every leaf is
   * checked (empty leaves are padding).
   */
  private seaportTypedData(policy: AgentPolicy, agent: AddressKey, primaryType: string, message: Record<string, unknown>, a: Analysis): void {
    if (primaryType === 'OrderComponents') return this.checkSeaportOrder(policy, agent, message, 'Seaport order', a);
    if (primaryType === 'BulkOrder') {
      const leaves: unknown[] = [];
      const walk = (node: unknown, depth: number): void => {
        if (Array.isArray(node) && depth < 25) node.forEach((n) => walk(n, depth + 1));
        else leaves.push(node);
      };
      walk(message.tree, 0);
      const orders = leaves.filter((l) => !(isRecord(l) && isEmptyList(l.offer) && isEmptyList(l.consideration)));
      if (orders.length === 0) return a.reject('order', 'Seaport BulkOrder: the tree holds no orders');
      orders.forEach((o, i) => this.checkSeaportOrder(policy, agent, o, `Seaport bulk order (leaf ${i + 1} of ${orders.length})`, a));
      return;
    }
    a.reject('order', `Seaport "${primaryType}" signatures are not orders this policy can check`);
  }

  private checkSeaportOrder(policy: AgentPolicy, agent: AddressKey, raw: unknown, label: string, a: Analysis): void {
    if (!isRecord(raw)) return a.reject('order', `${label}: malformed order`);
    const offerer = asAddress(raw.offerer);
    if (offerer !== agent) return a.reject('order', `${label}: the offerer ${String(raw.offerer)} is not the agent wallet`);

    const orderType = asUint(raw.orderType);
    if (orderType === null || orderType > 3n) return a.reject('order', `${label}: order type ${String(raw.orderType)} is not a plain listing (contract orders are not supported)`);

    const start = asUint(raw.startTime);
    const end = asUint(raw.endTime);
    const now = BigInt(Math.floor(this.now() / 1000));
    if (start === null || end === null || end <= start) return a.reject('order', `${label}: malformed start or end time`);
    if (end <= now) return a.reject('order', `${label}: the order has already ended`);
    if (end - now > BigInt(policy.maxOrderLifetimeSec)) {
      a.reject('order', `${label}: the order stays open for ${end - now}s, more than maxOrderLifetimeSec ${policy.maxOrderLifetimeSec}`);
    }

    const offer = Array.isArray(raw.offer) ? raw.offer : null;
    const consideration = Array.isArray(raw.consideration) ? raw.consideration : null;
    if (!offer || !consideration || offer.length === 0) return a.reject('order', `${label}: the order offers nothing or is malformed`);

    // What the agent gives: the most each item can cost over the order's life.
    let givenUsd = 0n;
    for (const item of offer) {
      const it = seaportItem(item);
      if (!it) return a.reject('order', `${label}: malformed offer item`);
      const most = it.start > it.end ? it.start : it.end;
      if (it.type === 0n) return a.reject('order', `${label}: offers native ${policy.nativeSymbol}, which a signature cannot give`);
      if (it.type === 4n || it.type === 5n) {
        return a.reject('order', `${label}: offers any item of ${show(it.token)} matching a criteria, not a specific one`);
      }
      const tp = policy.tokens.get(it.token);
      if (it.type === 2n) {
        if (tp?.standard !== 'erc721') return a.reject('order', `${label}: offers an NFT from ${show(it.token)}, a collection with no configured value`);
        if (it.start !== 1n || it.end !== 1n) return a.reject('order', `${label}: an ERC-721 item must have an amount of 1`);
        givenUsd += valueInMicroUsd(1n, 0, tp.price);
        a.outflows.push({ asset: it.token, amount: 1n, label: `${label}: NFT #${it.id}` });
        a.effects.push({ kind: 'list', collection: it.token });
      } else if (it.type === 1n) {
        if (tp?.standard !== 'erc20') return a.reject('order', `${label}: offers ${show(it.token)}, a token with no configured price`);
        givenUsd += valueInMicroUsd(most, tp.decimals, tp.price);
        a.outflows.push({ asset: it.token, amount: most, label: `${label}: ${tp.symbol}` });
        a.effects.push({ kind: 'list', collection: it.token });
      } else {
        return a.review('order', `${label}: offers ERC-1155 items, which this policy cannot value`);
      }
    }

    // What the agent gets: the least each item to the agent can pay. Anything else goes to fees.
    let receivedUsd = 0n;
    for (const item of consideration) {
      const it = seaportItem(item, true);
      if (!it || it.recipient === null) return a.reject('order', `${label}: malformed consideration item`);
      const least = it.start < it.end ? it.start : it.end;
      if (it.recipient !== agent) {
        if (!policy.orderFeeRecipients.has(it.recipient) && !policy.allowedRecipients.has(it.recipient)) {
          a.reject('order', `${label}: pays ${show(it.recipient)}, which is not the agent, an allowed recipient or an orderFeeRecipient`);
        }
        continue;
      }
      if (it.type === 0n || (it.type === 1n && it.token === policy.wrappedNative && !policy.tokens.has(it.token))) {
        receivedUsd += valueInMicroUsd(least, 18, policy.nativePrice, 'floor');
        continue;
      }
      const tp = policy.tokens.get(it.token);
      if (it.type === 1n && tp?.standard === 'erc20') receivedUsd += valueInMicroUsd(least, tp.decimals, tp.price, 'floor');
      else if (it.type === 2n && tp?.standard === 'erc721') receivedUsd += valueInMicroUsd(1n, 0, tp.price, 'floor');
      else return a.reject('order', `${label}: is paid in ${it.type === 0n ? policy.nativeSymbol : show(it.token)}, which has no configured price, so the sale price cannot be checked`);
    }
    if (receivedUsd * 10_000n < givenUsd * BigInt(10_000 - policy.maxSlippageBps)) {
      a.reject('order', `${label}: sells ${fmtUsd(givenUsd)} of assets for at least ${fmtUsd(receivedUsd)} to the agent, below the maxSlippageBps ${policy.maxSlippageBps} floor`);
    }
  }

  // ─────────────── shared checks ───────────────

  /** Every authorization the agent signs must expire, within maxSignatureLifetimeSec (an hour by default). */
  private checkSignatureLifetime(policy: AgentPolicy, deadlineArg: unknown, label: string, a: Analysis): void {
    const lifetime = policy.maxSignatureLifetimeSec;
    const deadline = asUint(deadlineArg);
    const nowSec = BigInt(Math.floor(this.now() / 1000));
    if (deadline === null || deadline === 0n) {
      a.reject('permit', `${label}: signature never expires; it must expire within ${lifetime}s`);
    } else if (deadline <= nowSec) {
      a.reject('permit', `${label}: signature deadline is already in the past`);
    } else if (deadline - nowSec > BigInt(lifetime)) {
      a.reject('permit', `${label}: signature is valid for ${deadline - nowSec}s, more than maxSignatureLifetimeSec ${lifetime}s`);
    }
  }

  /** Rules 2 & 3: spender must be whitelisted and the approved amount must be within maxSingleApprovalUsd. */
  private checkApproval(
    policy: AgentPolicy,
    token: AddressKey | null,
    spenderArg: unknown,
    amountArg: unknown,
    label: string,
    a: Analysis,
    rule: RuleId = 'approval',
  ): void {
    const amount = asUint(amountArg);
    const spender = asAddress(spenderArg);
    if (amount === null || spender === null || token === null) {
      return a.reject(rule, `${label}: malformed token, spender or amount`);
    }
    a.effects.push({ kind: 'approve', token, spender, amount });
    if (amount === 0n) return; // approving zero is a revocation

    if (!policy.whitelistedSpenders.has(spender)) {
      a.reject(rule, `${label}: spender ${show(spender)} is not whitelisted`);
    }

    const tokenPolicy = policy.tokens.get(token);
    if (!tokenPolicy) {
      return a.reject(rule, `${label}: token ${show(token)} has no configured price, so the approval cannot be capped`);
    }
    const usd = valueInMicroUsd(amount, tokenPolicy.decimals, tokenPolicy.price);
    if (usd > policy.maxSingleApprovalUsd) {
      const what =
        describeAmount(amount) === 'unlimited'
          ? `unlimited ${tokenPolicy.symbol}`
          : `${formatUnits(amount, tokenPolicy.decimals)} ${tokenPolicy.symbol} (~${money(usd)})`;
      a.reject(rule, `${label}: ${what} exceeds maxSingleApprovalUsd ${money(policy.maxSingleApprovalUsd)}`);
    }
  }

  /** Direct transfers may only go to allowedRecipients (or back to the agent itself). */
  private checkRecipient(ctx: CallContext, recipientArg: unknown, a: Analysis): void {
    const recipient = asAddress(recipientArg);
    if (recipient === null) return a.reject('recipient', 'malformed recipient');
    if (recipient === ctx.from || ctx.policy.allowedRecipients.has(recipient)) return;
    a.reject('recipient', `recipient ${show(recipient)} is not in allowedRecipients`);
  }

  /**
   * Swap/sweep/unwrap output must go to the agent or an allowed recipient. Swaps may also park output
   * in the router (tracked in routerHeld); sweeps/unwraps may not leave it there.
   */
  private checkSwapRecipient(
    ctx: CallContext,
    router: AddressKey,
    recipientArg: unknown,
    fn: string,
    a: Analysis,
    allowRouter: boolean,
    literal = false,
  ): AddressKey | null {
    const recipient = asAddress(recipientArg);
    if (recipient === null) {
      a.reject('recipient', `${fn}: malformed recipient`);
      return null;
    }
    if (literal && (recipient === MSG_SENDER || recipient === ADDRESS_THIS)) {
      a.reject('recipient', `${fn}: this router has no recipient constants, so ${show(recipient)} is a real address and the output would be lost`);
      return null;
    }
    // address(0) means the router only on the original SwapRouter; SwapRouter02 sends to it, burning the output.
    const toRouter = recipient === router || recipient === ADDRESS_THIS || (literal && recipient === ZERO_ADDRESS);
    if (recipient === ctx.from || recipient === MSG_SENDER || (allowRouter && toRouter)) return recipient;
    if (ctx.policy.allowedRecipients.has(recipient)) {
      // Output paid to someone else is a payment, and a task must say so.
      a.effects.push({ kind: 'payout', to: recipient });
      return recipient;
    }
    a.reject(
      'recipient',
      toRouter
        ? `${fn}: output would be left in the router, where anyone can sweep it`
        : `${fn}: output recipient ${show(recipient)} is not the agent or an allowed recipient`,
    );
    return recipient;
  }

  /** A payment to someone, in mandate terms (the recipient rules are checked separately). */
  private notePay(a: Analysis, asset: AddressKey, toArg: unknown, amountArg: unknown): void {
    const to = asAddress(toArg);
    const amount = asUint(amountArg);
    if (to !== null && amount !== null && amount > 0n) a.effects.push({ kind: 'pay', asset, to, amount });
  }

  private addOutflow(a: Analysis, asset: AddressKey, amountArg: unknown, label: string): void {
    const amount = asUint(amountArg);
    if (amount === null) return a.reject('calldata', `${label}: malformed amount`);
    if (amount > 0n) a.outflows.push({ asset, amount, label });
  }

  /** Sums outflows in micro-USD. Returns null (and flags for review) if any outflow can't be priced. */
  private valueOutflows(a: Analysis, policy: AgentPolicy): bigint | null {
    let total = 0n;
    let priced = true;
    for (const o of a.outflows) {
      if (o.asset === 'native') {
        total += valueInMicroUsd(o.amount, 18, policy.nativePrice);
        continue;
      }
      const token = policy.tokens.get(o.asset);
      if (!token) {
        priced = false;
        a.review('valuation', `${o.label}: token ${show(o.asset)} has no configured price`);
        continue;
      }
      total += valueInMicroUsd(o.amount, token.decimals, token.price);
    }
    return priced ? total : null;
  }
}
