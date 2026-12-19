import { encodeFunctionData, getAddress, isAddress, parseAbi, type Address, type Hex } from 'viem';
import type { AgentPolicy } from '../engine/config.js';
import { parseFixed, valueInMicroUsd } from '../engine/usd.js';

/**
 * Safe's audited Allowance Module, as published in @safe-global/safe-modules-deployments.
 * Both deployed versions share one interface.
 */
export const ALLOWANCE_MODULE: Readonly<Record<number, Address>> = {
  1: '0xCFbFaC74C26F8647cBDb8c5caf80BB5b32E43134',
  10: '0xAA46724893dedD72658219405185Fb0Fc91e091C',
  8453: '0xAA46724893dedD72658219405185Fb0Fc91e091C',
  42161: '0xAA46724893dedD72658219405185Fb0Fc91e091C',
  11155111: '0xCFbFaC74C26F8647cBDb8c5caf80BB5b32E43134',
};

export const ALLOWANCE_ABI = parseAbi([
  'function addDelegate(address delegate)',
  'function setAllowance(address delegate, address token, uint96 allowanceAmount, uint16 resetTimeMin, uint32 resetBaseMin)',
  'function executeAllowanceTransfer(address safe, address token, address to, uint96 amount, address paymentToken, uint96 payment, address delegate, bytes signature)',
  'function generateTransferHash(address safe, address token, address to, uint96 amount, address paymentToken, uint96 payment, uint16 nonce) view returns (bytes32)',
  'function getTokenAllowance(address safe, address delegate, address token) view returns (uint256[5])',
]);

const SAFE_ABI = parseAbi(['function enableModule(address module)']);
const NATIVE: Address = '0x0000000000000000000000000000000000000000';
const DAY_MIN = 1440;
const UINT96_MAX = 2n ** 96n - 1n;

export interface VaultCap {
  symbol: string;
  token: Address;
  /** Base units the delegate may move per 24-hour window. */
  amount: bigint;
  decimals: number;
  /** Value at the policy's configured price, micro-USD. */
  usd: bigint;
}

export interface VaultPlan {
  chainId: number;
  safe: Address;
  module: Address;
  delegate: Address;
  caps: VaultCap[];
  /** Sum of caps at configured prices, micro-USD, per 24-hour window. */
  dailyUsd: bigint;
  transactions: { to: Address; value: '0'; data: Hex }[];
}

/** Parses `SYMBOL=amount` against the agent's configured tokens. `ETH` means the chain's native asset. */
export function parseCap(spec: string, policy: AgentPolicy): VaultCap {
  const match = /^([A-Za-z0-9.]{1,16})=([0-9]+(?:\.[0-9]+)?)$/.exec(spec);
  if (!match) throw new Error(`Cap "${spec}" must look like USDC=500`);
  const symbol = match[1]!;
  const wanted = symbol.toUpperCase();
  let token: Address;
  let decimals: number;
  let price: bigint;
  if (wanted === 'ETH') {
    token = NATIVE;
    decimals = 18;
    price = policy.nativePrice;
  } else {
    const found = [...policy.tokens.entries()].filter(([, t]) => t.standard === 'erc20' && t.symbol.toUpperCase() === wanted);
    if (found.length !== 1) throw new Error(`${symbol} is not exactly one ERC-20 token in this agent's policy`);
    token = getAddress(found[0]![0]);
    decimals = found[0]![1].decimals;
    price = found[0]![1].price;
  }
  let amount: bigint;
  try {
    amount = parseFixed(match[2]!, decimals);
  } catch {
    throw new Error(`${symbol} allows at most ${decimals} decimal places`);
  }
  if (amount <= 0n || amount > UINT96_MAX) throw new Error(`Cap for ${symbol} must be positive and fit the module's uint96`);
  return { symbol: wanted, token, amount, decimals, usd: valueInMicroUsd(amount, decimals, price) };
}

/**
 * The Safe batch that gives the agent's key a daily, on-chain spending cap per token.
 * The Safe's owners sign it, so the setup never depends on trusting the Holdfast host.
 */
export function planVault(policy: AgentPolicy, safe: string, caps: VaultCap[]): VaultPlan {
  const module = ALLOWANCE_MODULE[policy.chainId];
  if (!module) throw new Error(`Safe's Allowance Module is not deployed on chain ${policy.chainId}`);
  if (!isAddress(safe) || /^0x0{40}$/i.test(safe)) throw new Error('--safe must be the Safe account address');
  const delegate = getAddress(policy.agentAddress);
  if (getAddress(safe) === delegate) throw new Error('The Safe and the agent key must be different accounts');
  if (!caps.length) throw new Error('Give at least one --cap, for example --cap USDC=500');
  if (new Set(caps.map(c => c.token)).size !== caps.length) throw new Error('Each token can have one cap');
  const dailyUsd = caps.reduce((sum, c) => sum + c.usd, 0n);
  if (dailyUsd > policy.dailyLimitUsd) {
    throw new Error('The caps add up to more than the policy\'s dailyLimitUsd at configured prices. Lower them.');
  }
  return {
    chainId: policy.chainId,
    safe: getAddress(safe),
    module,
    delegate,
    caps,
    dailyUsd,
    transactions: [
      { to: getAddress(safe), value: '0', data: encodeFunctionData({ abi: SAFE_ABI, functionName: 'enableModule', args: [module] }) },
      { to: module, value: '0', data: encodeFunctionData({ abi: ALLOWANCE_ABI, functionName: 'addDelegate', args: [delegate] }) },
      ...caps.map(c => ({
        to: module, value: '0' as const,
        data: encodeFunctionData({ abi: ALLOWANCE_ABI, functionName: 'setAllowance', args: [delegate, c.token, c.amount, DAY_MIN, 0] }),
      })),
    ],
  };
}

/** The file Safe{Wallet}'s Transaction Builder imports. */
export function transactionBuilderJson(plan: VaultPlan, createdAt: number): string {
  return JSON.stringify({
    version: '1.0',
    chainId: String(plan.chainId),
    createdAt,
    meta: {
      name: 'Holdfast vault caps',
      description: `Enable Safe's Allowance Module and let ${plan.delegate} spend at most these amounts per 24 hours: ` +
        plan.caps.map(c => `${formatUnits(c.amount, c.decimals)} ${c.symbol}`).join(', '),
    },
    transactions: plan.transactions.map(t => ({ ...t, contractMethod: null, contractInputsValues: null })),
  }, null, 2);
}

export function formatUnits(amount: bigint, decimals: number): string {
  const base = 10n ** BigInt(decimals);
  const fraction = (amount % base).toString().padStart(decimals, '0').replace(/0+$/, '');
  return (amount / base).toLocaleString('en-US') + (fraction ? '.' + fraction : '');
}

export { NATIVE };
