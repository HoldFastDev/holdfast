import { formatUnits, getAddress } from 'viem';
import { addressKey, type AddressKey, type AgentPolicy } from './config.js';
import { ZERO_ADDRESS, type AssetTransfer, type SimulationResult } from './simulator.js';
import type { Finding, SimulationReport, SimulationSummaryEntry } from './types.js';
import { valueInMicroUsd } from './usd.js';

export interface SimulationContext {
  policy: AgentPolicy;
  /** tx.from */
  agent: AddressKey;
  /** Uniswap V3 pools derived from the statically decoded swap; the agent may pay these. */
  swapPools: ReadonlySet<AddressKey>;
  /** If given, a derived pool may only receive its own two tokens. */
  poolTokens?: ReadonlyMap<AddressKey, ReadonlySet<AddressKey>>;
  /** Static analysis decoded a swap, so this is a trade even if nothing comes back. */
  decodedSwap: boolean;
}

export interface SimulationAssessment {
  findings: Finding[];
  summary: SimulationSummaryEntry[];
  report: SimulationReport;
  /** Micro-USD that left the wallet; null if something outgoing could not be priced. */
  usdOut: bigint | null;
}

interface Leg {
  direction: 'out' | 'in';
  transfer: AssetTransfer;
  counterparty: AddressKey;
  /** Unsigned micro-USD (out rounds up, in rounds down); null if unpriced. */
  usd: bigint | null;
  entry: SimulationSummaryEntry;
}

const ZERO = addressKey(ZERO_ADDRESS);

/** Strips control, zero-width and bidi-override characters from untrusted labels (token symbols). */
export function sanitizeLabel(text: string, max = 24, trim = true): string {
  const stripped = text.replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g, '');
  const clean = trim ? stripped.trim() : stripped;
  return clean.length > max ? `${clean.slice(0, max)}…` : clean;
}

const fmtUsd = (micro: bigint): string => `$${(Number(micro) / 1e6).toFixed(2)}`;
const toUsdNumber = (micro: bigint): number => Number(micro) / 1e6;

function describeAsset(t: AssetTransfer, policy: AgentPolicy): { label: string; decimals: number | null } {
  if (t.standard === 'native') return { label: policy.nativeSymbol, decimals: 18 };
  const token = t.token ? policy.tokens.get(addressKey(t.token)) : undefined;
  // A provider-reported symbol is whatever the token contract claims ("USDC" costs nothing to
  // deploy), so it is only shown with a warning label, never as if it were a configured token.
  const address = t.token ? getAddress(t.token) : 'unknown';
  const claimed = t.symbol ? sanitizeLabel(t.symbol, 12) : '';
  const symbol = token?.symbol ?? (claimed ? `unverified "${claimed}" ${address}` : address);
  if (t.standard === 'erc721' || t.standard === 'erc1155') {
    return { label: t.tokenId === null ? symbol : `${symbol} #${t.tokenId}`, decimals: 0 };
  }
  return { label: symbol, decimals: token?.decimals ?? t.decimals };
}

/** Valuation uses configured prices only — provider-reported dollar values are ignored. */
function priceTransfer(t: AssetTransfer, policy: AgentPolicy, rounding: 'ceil' | 'floor'): bigint | null {
  if (t.standard === 'native') return valueInMicroUsd(t.amount, 18, policy.nativePrice, rounding);
  const token = t.token ? policy.tokens.get(addressKey(t.token)) : undefined;
  if (!token || token.standard !== t.standard) return null;
  return valueInMicroUsd(t.amount, token.decimals, token.price, rounding);
}

function toLeg(t: AssetTransfer, agent: AddressKey, policy: AgentPolicy): Leg | null {
  const from = addressKey(t.from);
  const to = addressKey(t.to);
  if ((from === agent) === (to === agent)) return null; // unrelated, or a self-transfer
  const direction = from === agent ? 'out' : 'in';
  const counterparty = direction === 'out' ? to : from;
  const usd = priceTransfer(t, policy, direction === 'out' ? 'ceil' : 'floor');
  const { label, decimals } = describeAsset(t, policy);
  const sign = direction === 'out' ? '-' : '+';
  return {
    direction,
    transfer: t,
    counterparty,
    usd,
    entry: {
      asset: label,
      token: t.token ? getAddress(t.token) : null,
      standard: t.standard,
      delta: `${sign}${decimals === null ? t.amount.toString() : formatUnits(t.amount, decimals)}`,
      rawDelta: `${sign}${t.amount}`,
      usdValue: usd === null ? null : (direction === 'out' ? -1 : 1) * toUsdNumber(usd),
      counterparty: getAddress(counterparty),
    },
  };
}

function sum(legs: readonly Leg[]): bigint | null {
  let total = 0n;
  for (const l of legs) {
    if (l.usd === null) return null;
    total += l.usd;
  }
  return total;
}

function describeLegs(legs: readonly Leg[]): string {
  if (legs.length === 0) return 'nothing';
  return legs
    .map((l) => `${l.entry.delta.slice(1)} ${l.entry.asset} (${l.usd === null ? 'unpriced' : fmtUsd(l.usd)})`)
    .join(', ');
}

/**
 * Deterministic rules over a simulation result:
 *  1. revert                → BLOCK_CRITICAL
 *  2. any asset leaving the agent to an address outside allowedContracts / allowedRecipients /
 *     the decoded swap's pools / the zero address (burn, WETH unwrap) → BLOCK_CRITICAL
 *  3. trade net loss above maxSlippageBps of value sent, or above maxSingleTxUsd → BLOCK_CRITICAL
 *  Anything the rules cannot evaluate (incomplete simulation, unpriced trade legs) → REQUIRE_HUMAN_APPROVAL.
 */
export function assessSimulation(result: SimulationResult, ctx: SimulationContext): SimulationAssessment {
  const { policy, agent } = ctx;
  const report: SimulationReport = {
    provider: result.provider,
    status: result.status,
    revertReason: null,
    usdOut: null,
    usdIn: null,
    netLossUsd: null,
    lossBps: null,
    isTrade: ctx.decodedSwap,
  };

  if (result.status === 'reverted') {
    report.revertReason = result.revertReason;
    return {
      findings: [{ rule: 'revert', verdict: 'BLOCK_CRITICAL', message: `Simulated transaction reverts: ${result.revertReason}` }],
      summary: [],
      report,
      usdOut: null,
    };
  }

  if (result.status === 'incomplete') {
    return {
      findings: [{ rule: 'simulation', verdict: 'REQUIRE_HUMAN_APPROVAL', message: `simulation incomplete (${result.provider}): ${result.reason}` }],
      summary: [],
      report,
      usdOut: null,
    };
  }

  const legs = result.transfers.map((t) => toLeg(t, agent, policy)).filter((l): l is Leg => l !== null);
  const outs = legs.filter((l) => l.direction === 'out');
  const ins = legs.filter((l) => l.direction === 'in');
  const usdOut = sum(outs);
  const usdIn = sum(ins);
  const isTrade = ctx.decodedSwap || (outs.length > 0 && ins.length > 0);
  Object.assign(report, {
    usdOut: usdOut === null ? null : toUsdNumber(usdOut),
    usdIn: usdIn === null ? null : toUsdNumber(usdIn),
    isTrade,
  });

  const summary = legs.map((l) => l.entry);
  const findings: Finding[] = [];

  // Rule: unauthorized recipient.
  const authorized = (leg: Leg): boolean => {
    const cp = leg.counterparty;
    if (cp === ZERO || policy.allowedContracts.has(cp) || policy.allowedRecipients.has(cp)) return true;
    if (!ctx.swapPools.has(cp)) return false;
    const tokens = ctx.poolTokens?.get(cp);
    return !tokens || (leg.transfer.token !== null && tokens.has(addressKey(leg.transfer.token)));
  };
  for (const leg of outs) {
    if (!authorized(leg)) {
      findings.push({
        rule: 'unauthorizedRecipient',
        verdict: 'BLOCK_CRITICAL',
        message: `${leg.entry.delta.slice(1)} ${leg.entry.asset} (${leg.usd === null ? 'unpriced' : fmtUsd(leg.usd)}) leaves the agent wallet to unauthorized address ${leg.entry.counterparty}`,
      });
    }
  }
  if (findings.length > 0) return { findings, summary, report, usdOut };

  // Rule: slippage / net value loss on trades.
  if (isTrade && outs.length > 0) {
    if (usdOut === null || usdIn === null) {
      const unpriced = legs.filter((l) => l.usd === null).map((l) => l.entry.asset);
      findings.push({
        rule: 'slippage',
        verdict: 'REQUIRE_HUMAN_APPROVAL',
        message: `cannot check slippage: no configured price for ${[...new Set(unpriced)].join(', ')}`,
      });
    } else if (usdOut > 0n) {
      const loss = usdOut - usdIn;
      report.netLossUsd = toUsdNumber(loss);
      report.lossBps = Number((loss * 1_000_000n) / usdOut) / 100;
      const overBps = loss > 0n && loss * 10_000n > BigInt(policy.maxSlippageBps) * usdOut;
      const overAbs = loss > policy.maxSingleTxUsd;
      if (overBps || overAbs) {
        const limits = [
          overBps ? `maxSlippageBps ${policy.maxSlippageBps}` : null,
          overAbs ? `maxSingleTxUsd ${fmtUsd(policy.maxSingleTxUsd)}` : null,
        ].filter(Boolean);
        findings.push({
          rule: 'slippage',
          verdict: 'BLOCK_CRITICAL',
          message: `Simulated net loss ${fmtUsd(loss)} (${report.lossBps} bps) exceeds ${limits.join(' and ')}: sent ${describeLegs(outs)}; received ${describeLegs(ins)}`,
        });
      }
    }
  } else if (usdOut === null) {
    const unpriced = outs.filter((l) => l.usd === null).map((l) => l.entry.asset);
    findings.push({
      rule: 'simulation',
      verdict: 'REQUIRE_HUMAN_APPROVAL',
      message: `simulated outflow has no configured price: ${[...new Set(unpriced)].join(', ')}`,
    });
  }

  return { findings, summary, report, usdOut };
}
