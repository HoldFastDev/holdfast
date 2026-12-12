/**
 * Mandates: the owner's word on what the agent is doing right now.
 *
 * A policy says what an agent may ever do. A mandate says what it was asked to do: "pay invoice
 * 42, up to 50 USDC to Acme, once, before 6pm". With mandates required, a transaction must fit an
 * active mandate as well as the policy, so a prompt-injected agent can't spend inside the rules on
 * something nobody asked for. Mandates come from the owner (the admin API, or a message the owner
 * signed); an agent can read them and hand in a signed one, never write its own.
 *
 * Matching works on what a transaction does, as the policy engine decoded it (its "effects": who
 * is paid, who may spend, what a swap buys, where a deposit goes) and on what leaves the wallet
 * (its outflows). Every effect must be covered by one action of the same mandate, and every token
 * that leaves must be within what those actions allow. Anything the decoder could not name is
 * covered only by an explicit `call` action.
 */
import { getAddress, hashMessage, isAddress, parseUnits, formatUnits, recoverAddress, type Hex } from 'viem';
import { addressKey, type AddressKey, type AgentPolicy } from './config.js';

export type Asset = AddressKey | 'native';

/** What a transaction or signature does, in the terms mandates are written in. */
export type Effect =
  | { kind: 'pay'; asset: Asset; to: AddressKey; amount: bigint }
  /** A router paying an allowed recipient out of a plan (an amount known only on-chain). */
  | { kind: 'payout'; to: AddressKey }
  | { kind: 'approve'; token: AddressKey; spender: AddressKey; amount: bigint }
  | { kind: 'swap'; buy: Asset }
  | { kind: 'deposit'; into: AddressKey; asset: AddressKey; amount: bigint }
  | { kind: 'repay'; into: AddressKey; asset: AddressKey; amount: bigint }
  | { kind: 'withdraw'; from: AddressKey }
  | { kind: 'list'; collection: AddressKey }
  | { kind: 'manage'; at: AddressKey }
  | { kind: 'call'; to: AddressKey; selector: string };

export type MandateAction =
  | { type: 'pay'; to: AddressKey; token: Asset; max: bigint }
  | { type: 'swap'; sell: Asset; buy: Asset; maxSell: bigint }
  | { type: 'approve'; token: AddressKey; spender: AddressKey; max: bigint }
  | { type: 'deposit'; into: AddressKey; token: AddressKey; max: bigint }
  | { type: 'repay'; into: AddressKey; token: AddressKey; max: bigint }
  | { type: 'withdraw'; from: AddressKey }
  | { type: 'list'; collection: AddressKey }
  | { type: 'call'; to: AddressKey; selector: string | null };

export interface Mandate {
  id: string;
  agentId: string;
  /** What the owner asked for, in their words. Shown in logs, approvals and to the agent. */
  task: string;
  actions: MandateAction[];
  /** Total USD the mandate may move, in micro-USD, or null for no cap beyond the actions'. */
  maxUsd: bigint | null;
  maxUses: number;
  expiresAt: number;
  createdAt: number;
  /** "admin" or the signing issuer's address. */
  issuedBy: string;
  /** The JSON the mandate was made from, kept so it can be shown and re-verified. */
  source: Record<string, unknown>;
}

export interface MandateUsage {
  uses: number;
  usd: bigint;
  /** Amount used so far by each action, by index (pay, swap, deposit, repay). */
  spent: bigint[];
  revoked: boolean;
}

export interface MandateState {
  mandate: Mandate;
  usage: MandateUsage;
}

export class MandateError extends Error {}

/** Where mandates live. `consume` must be atomic: it re-checks what is left before recording use. */
export interface MandateStore {
  add(m: Mandate): void;
  get(id: string): MandateState | undefined;
  /** Unexpired, unrevoked mandates with uses left, soonest-expiring first. */
  active(agentId: string, now: number): MandateState[];
  /** Every mandate of the agent, newest first (for the dashboard and the admin API). */
  all(agentId: string): MandateState[];
  revoke(agentId: string, id: string): boolean;
  consume(id: string, spent: readonly bigint[], usd: bigint, now: number): boolean;
}

// ─────────────── parsing ───────────────

const ACTION_TYPES = ['pay', 'swap', 'approve', 'deposit', 'repay', 'withdraw', 'list', 'call'] as const;
const MAX_ACTIONS = 16;
const ID_RE = /^[A-Za-z0-9._:-]{1,80}$/;

export interface ParseOptions {
  agentId: string;
  policy: AgentPolicy;
  now: number;
  issuedBy: string;
  /** Signed mandates must carry their own id and an absolute expiry; admin ones may not. */
  signed: boolean;
  newId: () => string;
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function fail(path: string, message: string): never {
  throw new MandateError(`${path}: ${message}`);
}

function readAddress(v: unknown, path: string): AddressKey {
  if (typeof v !== 'string' || !isAddress(v, { strict: false })) fail(path, 'must be an address');
  return addressKey(v);
}

/** A token by address, by its symbol in the policy's tokens, or "ETH"/the native symbol. */
function readAsset(v: unknown, policy: AgentPolicy, path: string): Asset {
  if (typeof v !== 'string' || v.length === 0) fail(path, 'must be a token symbol or address');
  const upper = v.toUpperCase();
  if (upper === 'ETH' || upper === 'NATIVE' || upper === policy.nativeSymbol.toUpperCase()) return 'native';
  if (isAddress(v, { strict: false })) {
    const key = addressKey(v);
    if (!policy.tokens.has(key)) fail(path, `${v} is not in the policy's tokens, so its amounts can't be read`);
    return key;
  }
  for (const [key, t] of policy.tokens) if (t.symbol.toUpperCase() === upper) return key;
  fail(path, `unknown token "${v}": use an address or a symbol from the policy's tokens`);
}

function decimalsOf(asset: Asset, policy: AgentPolicy): number {
  return asset === 'native' ? 18 : policy.tokens.get(asset)!.decimals;
}

function readAmount(v: unknown, asset: Asset, policy: AgentPolicy, path: string): bigint {
  const text = typeof v === 'number' && Number.isFinite(v) ? String(v) : v;
  if (typeof text !== 'string' || !/^\d+(\.\d+)?$/.test(text)) fail(path, 'must be a positive decimal amount, like "50" or "0.25"');
  const decimals = decimalsOf(asset, policy);
  if ((text.split('.')[1] ?? '').length > decimals) fail(path, `has more than ${decimals} decimals`);
  const amount = parseUnits(text, decimals);
  if (amount <= 0n) fail(path, 'must be more than 0');
  return amount;
}

function readSelector(v: unknown, path: string): string | null {
  if (v === undefined || v === null || v === '*') return null;
  if (typeof v === 'string' && /^eip712:[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(v)) return v;
  if (typeof v !== 'string' || !/^0x[0-9a-fA-F]{8}$/.test(v)) fail(path, 'must be a 4-byte selector like "0xa9059cbb", "eip712:<primaryType>" or "*"');
  return v.toLowerCase();
}

function parseAction(raw: unknown, policy: AgentPolicy, path: string): MandateAction {
  if (!isRecord(raw)) fail(path, 'must be an object like { "pay": { … } }');
  const keys = Object.keys(raw);
  if (keys.length !== 1 || !(ACTION_TYPES as readonly string[]).includes(keys[0]!)) {
    fail(path, `must have exactly one of ${ACTION_TYPES.join(', ')}`);
  }
  const type = keys[0] as (typeof ACTION_TYPES)[number];
  const body = raw[type];
  const p = `${path}.${type}`;
  if (!isRecord(body)) fail(p, 'must be an object');
  switch (type) {
    case 'pay': {
      const token = readAsset(body.token, policy, `${p}.token`);
      return { type, to: readAddress(body.to, `${p}.to`), token, max: readAmount(body.max, token, policy, `${p}.max`) };
    }
    case 'swap': {
      const sell = readAsset(body.sell, policy, `${p}.sell`);
      const buy = readAsset(body.buy, policy, `${p}.buy`);
      if (sameSide(sell, buy, policy)) fail(p, 'sell and buy are the same asset');
      return { type, sell, buy, maxSell: readAmount(body.maxSell, sell, policy, `${p}.maxSell`) };
    }
    case 'approve': {
      const token = readAsset(body.token, policy, `${p}.token`);
      if (token === 'native') fail(`${p}.token`, 'native currency is never approved');
      return { type, token, spender: readAddress(body.spender, `${p}.spender`), max: readAmount(body.max, token, policy, `${p}.max`) };
    }
    case 'deposit':
    case 'repay': {
      const token = readAsset(body.token, policy, `${p}.token`);
      if (token === 'native') fail(`${p}.token`, 'use the wrapped token');
      return { type, into: readAddress(body.into, `${p}.into`), token, max: readAmount(body.max, token, policy, `${p}.max`) };
    }
    case 'withdraw':
      return { type, from: readAddress(body.from, `${p}.from`) };
    case 'list':
      return { type, collection: readAddress(body.collection, `${p}.collection`) };
    case 'call':
      return { type, to: readAddress(body.to, `${p}.to`), selector: readSelector(body.function, `${p}.function`) };
  }
}

const UNIT_SECONDS: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86400 };

/** 3600, "3600", "45m", "2h", "1d" → seconds; anything else → null. */
function durationSeconds(v: unknown): number | null {
  if (typeof v === 'number') return Number.isInteger(v) && v > 0 ? v : null;
  if (typeof v !== 'string') return null;
  const m = /^\s*(\d+)\s*([smhd]?)\s*$/.exec(v);
  if (!m) return null;
  const n = Number(m[1]) * UNIT_SECONDS[m[2] || 's']!;
  return n > 0 && Number.isSafeInteger(n) ? n : null;
}

function readExpiry(raw: Record<string, unknown>, now: number, signed: boolean, maxLifetimeSec: number): number {
  let at: number;
  if (raw.expiresAt !== undefined) {
    const v = raw.expiresAt;
    if (typeof v === 'number' && Number.isInteger(v) && v > 0) at = v * 1000;
    else if (typeof v === 'string' && !Number.isNaN(Date.parse(v)) && /\d{4}-\d{2}-\d{2}T/.test(v)) at = Date.parse(v);
    else fail('expiresAt', 'must be unix seconds or an ISO 8601 time');
  } else if (raw.expiresIn !== undefined && !signed) {
    const seconds = durationSeconds(raw.expiresIn);
    if (seconds === null) fail('expiresIn', 'must be seconds or a duration like "30m", "2h" or "1d"');
    at = now + seconds * 1000;
  } else {
    fail('expiresAt', signed ? 'a signed mandate needs an absolute expiresAt' : 'every task needs an end: set expiresIn (like "2h") or expiresAt');
  }
  if (at <= now) fail('expiresAt', 'is in the past');
  if (at - now > maxLifetimeSec * 1000) fail('expiresAt', `is more than ${maxLifetimeSec}s away (mandates.maxLifetimeSec)`);
  return at;
}

/** Validates a mandate request against the agent's policy. Throws MandateError with a path. */
export function parseMandate(raw: unknown, o: ParseOptions): Mandate {
  if (!isRecord(raw)) fail('mandate', 'must be a JSON object');
  const allowed = new Set(['id', 'agentId', 'task', 'allow', 'maxUsd', 'uses', 'expiresAt', 'expiresIn']);
  for (const k of Object.keys(raw)) if (!allowed.has(k)) fail(k, 'is not a mandate field');
  if (raw.agentId !== undefined && raw.agentId !== o.agentId) fail('agentId', `is for "${String(raw.agentId)}", not "${o.agentId}"`);
  if (o.signed && raw.agentId === undefined) fail('agentId', 'a signed mandate must name its agent');

  let id: string;
  if (raw.id === undefined) {
    if (o.signed) fail('id', 'a signed mandate needs its own id, so it can only be used once');
    id = o.newId();
  } else if (typeof raw.id === 'string' && ID_RE.test(raw.id)) id = raw.id;
  else fail('id', 'must be 1-80 letters, digits or . _ : -');

  if (typeof raw.task !== 'string' || raw.task.trim().length === 0 || raw.task.length > 300) fail('task', 'must say what the owner asked for (1-300 characters)');
  if (/[\r\n]/.test(raw.task)) fail('task', 'must be one line');

  if (!Array.isArray(raw.allow) || raw.allow.length === 0 || raw.allow.length > MAX_ACTIONS) fail('allow', `must list 1-${MAX_ACTIONS} actions`);
  const actions = raw.allow.map((x, i) => parseAction(x, o.policy, `allow[${i}]`));

  let maxUsd: bigint | null = null;
  if (raw.maxUsd !== undefined) {
    if (typeof raw.maxUsd !== 'number' || !Number.isFinite(raw.maxUsd) || raw.maxUsd <= 0) fail('maxUsd', 'must be a positive number of dollars');
    maxUsd = BigInt(Math.round(raw.maxUsd * 1e6));
  }
  const uses = raw.uses ?? 1;
  if (typeof uses !== 'number' || !Number.isInteger(uses) || uses < 1 || uses > 1000) fail('uses', 'must be a whole number from 1 to 1000');

  return {
    id,
    agentId: o.agentId,
    task: raw.task.trim(),
    actions,
    maxUsd,
    maxUses: uses,
    expiresAt: readExpiry(raw, o.now, o.signed, o.policy.mandates.maxLifetimeSec),
    createdAt: o.now,
    issuedBy: o.issuedBy,
    source: raw,
  };
}

// ─────────────── signing ───────────────

/**
 * The exact text an issuer signs (EIP-191 personal_sign) for a mandate: readable in any wallet's
 * signing prompt, and rebuilt here from the submitted JSON to check the signature. It is built
 * from the JSON as written (symbols stay symbols), so the owner sees what they wrote.
 */
export function mandateText(raw: Record<string, unknown>): string {
  const s = (v: unknown): string => (typeof v === 'string' ? v : JSON.stringify(v));
  const addr = (v: unknown): string => (typeof v === 'string' && isAddress(v, { strict: false }) ? getAddress(v) : s(v));
  const lines = [
    'Holdfast mandate',
    `Agent: ${s(raw.agentId)}`,
    `Task: ${s(raw.task)}`,
    `Id: ${s(raw.id)}`,
    `Expires: ${typeof raw.expiresAt === 'number' ? new Date(raw.expiresAt * 1000).toISOString() : s(raw.expiresAt)}`,
    `Uses: ${s(raw.uses ?? 1)}`,
  ];
  if (raw.maxUsd !== undefined) lines.push(`Budget: $${s(raw.maxUsd)}`);
  for (const a of Array.isArray(raw.allow) ? raw.allow : []) {
    const [type, b] = isRecord(a) ? (Object.entries(a)[0] ?? ['?', {}]) : ['?', {}];
    const x = isRecord(b) ? b : {};
    switch (type) {
      case 'pay':
        lines.push(`Allow: pay up to ${s(x.max)} ${s(x.token)} to ${addr(x.to)}`);
        break;
      case 'swap':
        lines.push(`Allow: swap up to ${s(x.maxSell)} ${s(x.sell)} for ${s(x.buy)}`);
        break;
      case 'approve':
        lines.push(`Allow: let ${addr(x.spender)} spend up to ${s(x.max)} ${s(x.token)}`);
        break;
      case 'deposit':
        lines.push(`Allow: deposit up to ${s(x.max)} ${s(x.token)} into ${addr(x.into)}`);
        break;
      case 'repay':
        lines.push(`Allow: repay up to ${s(x.max)} ${s(x.token)} at ${addr(x.into)}`);
        break;
      case 'withdraw':
        lines.push(`Allow: withdraw from ${addr(x.from)}`);
        break;
      case 'list':
        lines.push(`Allow: list NFTs from ${addr(x.collection)}`);
        break;
      case 'call':
        lines.push(`Allow: call ${addr(x.to)}, function ${x.function === undefined ? '*' : s(x.function)}`);
        break;
      default:
        lines.push(`Allow: ${s(a)}`);
    }
  }
  return lines.join('\n');
}

/** The issuer that signed `raw`, if it is one of `issuers`; throws MandateError otherwise. */
export async function verifyMandateSignature(raw: Record<string, unknown>, signature: unknown, issuers: ReadonlySet<AddressKey>): Promise<AddressKey> {
  if (issuers.size === 0) fail('signature', 'this agent accepts no signed mandates (mandates.issuers is empty)');
  if (typeof signature !== 'string' || !/^0x[0-9a-fA-F]{130}$/.test(signature)) fail('signature', 'must be a 65-byte hex signature');
  let signer: AddressKey;
  try {
    signer = addressKey(await recoverAddress({ hash: hashMessage(mandateText(raw)), signature: signature as Hex }));
  } catch {
    fail('signature', 'could not be verified');
  }
  if (!issuers.has(signer)) fail('signature', `was made by ${getAddress(signer)}, which is not in mandates.issuers`);
  return signer;
}

// ─────────────── matching ───────────────

/** Native and wrapped native are one asset as far as a swap's sides go (routers wrap and unwrap). */
function sameSide(x: Asset, y: Asset, policy: AgentPolicy): boolean {
  const n = (v: Asset): Asset => (v === policy.wrappedNative ? 'native' : v);
  return n(x) === n(y);
}

export interface MandateMatch {
  state: MandateState;
  spent: bigint[];
  usd: bigint;
}

export type MatchResult = { ok: true; match: MandateMatch } | { ok: false; reason: string };

export interface Outflow {
  asset: Asset;
  amount: bigint;
}

const showAsset = (a: Asset, policy: AgentPolicy): string => (a === 'native' ? policy.nativeSymbol : (policy.tokens.get(a)?.symbol ?? getAddress(a)));
const showAmount = (a: Asset, amount: bigint, policy: AgentPolicy): string =>
  a === 'native' || policy.tokens.has(a) ? `${formatUnits(amount, decimalsOf(a, policy))} ${showAsset(a, policy)}` : `${amount} of ${showAsset(a, policy)}`;

export function describeEffect(e: Effect, policy: AgentPolicy): string {
  switch (e.kind) {
    case 'pay':
      return `paying ${showAmount(e.asset, e.amount, policy)} to ${getAddress(e.to)}`;
    case 'payout':
      return `paying ${getAddress(e.to)} out of a swap`;
    case 'approve':
      return `letting ${getAddress(e.spender)} spend ${showAsset(e.token, policy)}`;
    case 'swap':
      return `a swap into ${showAsset(e.buy, policy)}`;
    case 'deposit':
      return `depositing ${showAmount(e.asset, e.amount, policy)} into ${getAddress(e.into)}`;
    case 'repay':
      return `repaying ${showAmount(e.asset, e.amount, policy)} at ${getAddress(e.into)}`;
    case 'withdraw':
      return `withdrawing from ${getAddress(e.from)}`;
    case 'list':
      return `listing NFTs from ${getAddress(e.collection)}`;
    case 'manage':
      return `changing the agent's position at ${getAddress(e.at)}`;
    case 'call':
      return `calling ${e.selector} on ${getAddress(e.to)}`;
  }
}

/** The largest allowance read as "everything": half of uint256 and up. */
const UNLIMITED = 2n ** 255n;

/**
 * What a request does, in plain sentences for the owner: "Pays 400 USDC to 0x2222…". Built from the
 * same decoded effects that tasks are matched against; repeats are dropped.
 */
export function summarizeEffects(effects: readonly Effect[], policy: AgentPolicy): string[] {
  const lines = effects.map((e): string => {
    switch (e.kind) {
      case 'pay':
        return `Pays ${showAmount(e.asset, e.amount, policy)} to ${getAddress(e.to)}`;
      case 'payout':
        return `Sends the proceeds of a swap to ${getAddress(e.to)}`;
      case 'approve':
        if (e.amount === 0n) return `Revokes ${getAddress(e.spender)}'s permission to spend ${showAsset(e.token, policy)}`;
        if (e.amount >= UNLIMITED) return `Lets ${getAddress(e.spender)} spend all of the agent's ${showAsset(e.token, policy)}`;
        return `Lets ${getAddress(e.spender)} spend up to ${showAmount(e.token, e.amount, policy)}`;
      case 'swap':
        return `Swaps into ${showAsset(e.buy, policy)}`;
      case 'deposit':
        return `Deposits ${showAmount(e.asset, e.amount, policy)} into ${getAddress(e.into)}`;
      case 'repay':
        return `Repays ${showAmount(e.asset, e.amount, policy)} of debt at ${getAddress(e.into)}`;
      case 'withdraw':
        return `Withdraws from ${getAddress(e.from)}`;
      case 'list':
        return `Lists NFTs from ${getAddress(e.collection)} for sale`;
      case 'manage':
        return `Changes the agent's position at ${getAddress(e.at)}`;
      case 'call':
        return e.selector.startsWith('eip712:')
          ? `Signs a ${e.selector.slice(7)} message for ${getAddress(e.to)}`
          : `Calls ${e.selector} on ${getAddress(e.to)}, which Holdfast can't decode`;
    }
  });
  return [...new Set(lines)];
}

function covers(x: MandateAction, e: Effect, left: bigint, policy: AgentPolicy): boolean {
  switch (e.kind) {
    case 'pay':
      return x.type === 'pay' && x.to === e.to && x.token === e.asset && e.amount <= left;
    case 'payout':
      return x.type === 'pay' && x.to === e.to;
    case 'approve':
      if (x.type === 'approve') return x.token === e.token && x.spender === e.spender && e.amount <= x.max;
      // A swap needs its sell token approved first: to a spender the policy already trusts (a
      // router, Permit2), for no more than is left to sell.
      return x.type === 'swap' && x.sell === e.token && policy.whitelistedSpenders.has(e.spender) && e.amount <= left;
    case 'swap':
      return x.type === 'swap' && sameSide(x.buy, e.buy, policy);
    case 'deposit':
      return x.type === 'deposit' && x.into === e.into && x.token === e.asset && e.amount <= left;
    case 'repay':
      return x.type === 'repay' && x.into === e.into && x.token === e.asset && e.amount <= left;
    case 'withdraw':
      return x.type === 'withdraw' && x.from === e.from;
    case 'list':
      return x.type === 'list' && x.collection === e.collection;
    case 'manage':
      return (
        ((x.type === 'deposit' || x.type === 'repay') && x.into === e.at) ||
        (x.type === 'withdraw' && x.from === e.at) ||
        (x.type === 'call' && x.to === e.at)
      );
    case 'call':
      return x.type === 'call' && x.to === e.to && (x.selector === null || x.selector === e.selector);
  }
}

/**
 * Does one mandate cover everything this transaction does? `outflows` are what leaves the wallet
 * (gas excluded); `usd` is their value in micro-USD.
 */
export function matchOne(state: MandateState, effects: readonly Effect[], outflows: readonly Outflow[], usd: bigint, policy: AgentPolicy): MatchResult {
  const { mandate: m, usage: u } = state;
  if (effects.length === 0 && outflows.length === 0) return { ok: false, reason: 'the transaction does nothing a mandate can name' };
  if (m.maxUsd !== null && u.usd + usd > m.maxUsd) return { ok: false, reason: `it would take "${m.task}" past its $${Number(m.maxUsd) / 1e6} budget` };

  const spent = m.actions.map(() => 0n);
  const left = (i: number): bigint => {
    const x = m.actions[i]!;
    const max = 'max' in x ? x.max : x.type === 'swap' ? x.maxSell : 0n;
    return max - u.spent[i]! - spent[i]!;
  };
  // Money each effect accounts for, per asset; the rest of the outflows must be swaps' sell side.
  const explained = new Map<Asset, bigint>();
  const swapBuys = new Set<number>();

  for (const e of effects) {
    if (e.kind === 'approve' && e.amount === 0n) continue; // a revocation only removes risk
    const i = m.actions.findIndex((x, j) => covers(x, e, left(j), policy));
    if (i < 0) return { ok: false, reason: `${describeEffect(e, policy)} is not part of "${m.task}"` };
    if (e.kind === 'pay' || e.kind === 'deposit' || e.kind === 'repay') {
      spent[i]! += e.amount;
      explained.set(e.asset, (explained.get(e.asset) ?? 0n) + e.amount);
    }
    if (e.kind === 'swap') swapBuys.add(i);
  }

  // What leaves the wallet beyond the named payments must be the sell side of a covered swap.
  const totals = new Map<Asset, bigint>();
  for (const o of outflows) totals.set(o.asset, (totals.get(o.asset) ?? 0n) + o.amount);
  for (const [asset, total] of totals) {
    let rest = total - (explained.get(asset) ?? 0n);
    if (rest <= 0n) continue;
    for (const i of swapBuys) {
      const x = m.actions[i]!;
      if (x.type !== 'swap' || !sameSide(x.sell, asset, policy)) continue;
      const take = rest < left(i) ? rest : left(i);
      if (take > 0n) {
        spent[i]! += take;
        rest -= take;
      }
    }
    if (rest > 0n) {
      const why = swapBuys.size > 0 ? 'more than the task allows' : 'not part of the task';
      return { ok: false, reason: `spending ${showAmount(asset, rest, policy)} is ${why} ("${m.task}")` };
    }
  }
  return { ok: true, match: { state, spent, usd } };
}

/** The first active mandate (soonest to expire) that covers the transaction, or why none did. */
export function matchMandates(states: readonly MandateState[], effects: readonly Effect[], outflows: readonly Outflow[], usd: bigint, policy: AgentPolicy): MatchResult {
  if (states.length === 0) return { ok: false, reason: 'the owner has given the agent no task right now (no active mandate)' };
  let first: string | null = null;
  for (const s of states) {
    const r = matchOne(s, effects, outflows, usd, policy);
    if (r.ok) return r;
    first ??= r.reason;
  }
  return { ok: false, reason: states.length === 1 ? first! : `no active mandate covers it (e.g. ${first})` };
}

// ─────────────── in-memory store ───────────────

export class InMemoryMandateStore implements MandateStore {
  private readonly states = new Map<string, MandateState>();

  add(m: Mandate): void {
    if (this.states.has(m.id)) throw new MandateError(`id: a mandate "${m.id}" already exists`);
    this.states.set(m.id, { mandate: m, usage: { uses: 0, usd: 0n, spent: m.actions.map(() => 0n), revoked: false } });
  }
  get(id: string): MandateState | undefined {
    return this.states.get(id);
  }
  active(agentId: string, now: number): MandateState[] {
    return [...this.states.values()]
      .filter((s) => s.mandate.agentId === agentId && isLive(s, now))
      .sort((x, y) => x.mandate.expiresAt - y.mandate.expiresAt);
  }
  all(agentId: string): MandateState[] {
    return [...this.states.values()].filter((s) => s.mandate.agentId === agentId).sort((x, y) => y.mandate.createdAt - x.mandate.createdAt);
  }
  revoke(agentId: string, id: string): boolean {
    const s = this.states.get(id);
    if (!s || s.mandate.agentId !== agentId || s.usage.revoked) return false;
    s.usage.revoked = true;
    return true;
  }
  consume(id: string, spent: readonly bigint[], usd: bigint, now: number): boolean {
    const s = this.states.get(id);
    if (!s || !isLive(s, now) || !fits(s, spent, usd)) return false;
    s.usage.uses += 1;
    s.usage.usd += usd;
    spent.forEach((v, i) => (s.usage.spent[i]! += v));
    return true;
  }
}

export function isLive(s: MandateState, now: number): boolean {
  return !s.usage.revoked && s.mandate.expiresAt > now && s.usage.uses < s.mandate.maxUses;
}

/** Re-checks budgets at consumption time (another request may have used them meanwhile). */
export function fits(s: MandateState, spent: readonly bigint[], usd: bigint): boolean {
  const m = s.mandate;
  if (m.maxUsd !== null && s.usage.usd + usd > m.maxUsd) return false;
  return m.actions.every((x, i) => {
    const max = 'max' in x ? x.max : x.type === 'swap' ? x.maxSell : null;
    return max === null || s.usage.spent[i]! + (spent[i] ?? 0n) <= max;
  });
}

/** A mandate as the API, the dashboard and the agent see it. */
export function mandateView(s: MandateState, policy: AgentPolicy | undefined, now: number): Record<string, unknown> {
  const m = s.mandate;
  const status = s.usage.revoked ? 'revoked' : m.expiresAt <= now ? 'expired' : s.usage.uses >= m.maxUses ? 'used' : 'active';
  return {
    id: m.id,
    agentId: m.agentId,
    task: m.task,
    status,
    allow: m.source.allow,
    maxUsd: m.maxUsd === null ? null : Number(m.maxUsd) / 1e6,
    uses: m.maxUses,
    used: s.usage.uses,
    spentUsd: Number(s.usage.usd) / 1e6,
    expiresAt: new Date(m.expiresAt).toISOString(),
    createdAt: new Date(m.createdAt).toISOString(),
    issuedBy: m.issuedBy,
    ...(policy ? { remaining: m.actions.map((x, i) => remainingText(x, s.usage.spent[i]!, policy)) } : {}),
  };
}

function remainingText(x: MandateAction, used: bigint, policy: AgentPolicy): string | null {
  if (x.type === 'pay') return `${formatUnits(x.max - used, decimalsOf(x.token, policy))} ${showAsset(x.token, policy)} left to pay`;
  if (x.type === 'swap') return `${formatUnits(x.maxSell - used, decimalsOf(x.sell, policy))} ${showAsset(x.sell, policy)} left to sell`;
  if (x.type === 'deposit' || x.type === 'repay') return `${formatUnits(x.max - used, decimalsOf(x.token, policy))} ${showAsset(x.token, policy)} left`;
  return null;
}
