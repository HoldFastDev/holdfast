import { getAddress, isAddress, type Address, type Hex } from 'viem';
import { RpcError } from '../jsonrpc.js';
import type { Eip1559Fields } from './signer.js';

/** What an agent asked for in eth_sendTransaction, validated. Gas and fees may be left to the firewall. */
export interface TxIntent {
  to: Address;
  value: bigint;
  data: Hex;
  gas: bigint | null;
  maxFeePerGas: bigint | null;
  maxPriorityFeePerGas: bigint | null;
}

export const MIN_GAS = 21_000n;
export const MAX_GAS = 30_000_000n;
/** Gas estimates get this much headroom (percent). */
export const GAS_BUFFER_PERCENT = 20n;
/** Used only when the node can't suggest a priority fee. */
export const FALLBACK_PRIORITY_FEE = 1_500_000_000n;

const ALLOWED_FIELDS = new Set(['from', 'to', 'data', 'input', 'value', 'gas', 'maxFeePerGas', 'maxPriorityFeePerGas', 'chainId', 'type']);
/** Fields with a specific reason, so the agent's developer knows what to change. */
const REFUSED_FIELDS: Record<string, string> = {
  nonce: 'the firewall assigns nonces; omit nonce',
  gasPrice: 'legacy gas pricing is not supported; use maxFeePerGas / maxPriorityFeePerGas or omit them',
  accessList: 'access lists are not supported',
  authorizationList: 'EIP-7702 delegations are never signed by the firewall',
  blobVersionedHashes: 'blob transactions are not supported',
  maxFeePerBlobGas: 'blob transactions are not supported',
  blobs: 'blob transactions are not supported',
  sidecars: 'blob transactions are not supported',
};

const QUANTITY = /^0x[0-9a-fA-F]{1,64}$/;
const DATA = /^0x([0-9a-fA-F]{2})*$/;
const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function quantity(value: unknown, field: string): bigint {
  if (typeof value !== 'string' || !QUANTITY.test(value)) throw new RpcError(`eth_sendTransaction: ${field} must be a hex quantity`, { field });
  return BigInt(value);
}

function optionalQuantity(value: unknown, field: string): bigint | null {
  return value === undefined || value === null ? null : quantity(value, field);
}

/**
 * Validates eth_sendTransaction params: `[{ to, data?, value?, gas?, maxFeePerGas?, maxPriorityFeePerGas? }]`.
 * Strict on purpose: anything the policy engine wouldn't see (nonce games, delegations, blobs,
 * unknown fields) is refused rather than silently dropped or signed.
 */
export function parseSendTransactionParams(params: unknown, expected: { from: Address; chainId: number }): TxIntent {
  if (!Array.isArray(params) || params.length !== 1 || !isRecord(params[0])) {
    throw new RpcError('eth_sendTransaction expects params: [transaction]');
  }
  const tx = params[0];
  for (const key of Object.keys(tx)) {
    if (REFUSED_FIELDS[key] !== undefined && tx[key] !== undefined && tx[key] !== null) {
      throw new RpcError(`eth_sendTransaction: ${REFUSED_FIELDS[key]}`, { field: key });
    }
    if (!ALLOWED_FIELDS.has(key) && REFUSED_FIELDS[key] === undefined) {
      throw new RpcError(`eth_sendTransaction: unsupported field "${key}"`, { field: key });
    }
  }

  if (tx.from !== undefined && tx.from !== null) {
    if (typeof tx.from !== 'string' || !isAddress(tx.from, { strict: false }) || tx.from.toLowerCase() !== expected.from.toLowerCase()) {
      throw new RpcError(`eth_sendTransaction: from must be the agent wallet ${expected.from}`, { field: 'from' });
    }
  }
  if (tx.to === undefined || tx.to === null) {
    throw new RpcError('eth_sendTransaction: contract deployment is not supported; "to" is required', { field: 'to' });
  }
  if (typeof tx.to !== 'string' || !isAddress(tx.to, { strict: false })) throw new RpcError('eth_sendTransaction: to must be an address', { field: 'to' });

  if (tx.type !== undefined && tx.type !== null && tx.type !== '0x2' && tx.type !== '0x02') {
    throw new RpcError('eth_sendTransaction: only EIP-1559 (type 0x2) transactions are supported', { field: 'type' });
  }
  if (tx.chainId !== undefined && tx.chainId !== null && quantity(tx.chainId, 'chainId') !== BigInt(expected.chainId)) {
    throw new RpcError(`eth_sendTransaction: chainId must be ${expected.chainId} for this agent`, { field: 'chainId' });
  }

  const data = tx.data ?? tx.input ?? '0x';
  if (typeof data !== 'string' || !DATA.test(data)) throw new RpcError('eth_sendTransaction: data must be 0x-prefixed hex bytes', { field: 'data' });
  if (tx.data !== undefined && tx.input !== undefined && tx.input !== null && String(tx.input).toLowerCase() !== String(tx.data).toLowerCase()) {
    throw new RpcError('eth_sendTransaction: data and input differ', { field: 'input' });
  }

  const gas = optionalQuantity(tx.gas, 'gas');
  if (gas !== null && (gas < MIN_GAS || gas > MAX_GAS)) {
    throw new RpcError(`eth_sendTransaction: gas must be between ${MIN_GAS} and ${MAX_GAS}`, { field: 'gas' });
  }
  const maxFeePerGas = optionalQuantity(tx.maxFeePerGas, 'maxFeePerGas');
  const maxPriorityFeePerGas = optionalQuantity(tx.maxPriorityFeePerGas, 'maxPriorityFeePerGas');
  if (maxFeePerGas !== null && maxPriorityFeePerGas !== null && maxPriorityFeePerGas > maxFeePerGas) {
    throw new RpcError('eth_sendTransaction: maxPriorityFeePerGas exceeds maxFeePerGas', { field: 'maxPriorityFeePerGas' });
  }

  return {
    to: getAddress(tx.to),
    value: optionalQuantity(tx.value, 'value') ?? 0n,
    data: data.toLowerCase() as Hex,
    gas,
    maxFeePerGas,
    maxPriorityFeePerGas,
  };
}

/** Chain reads needed to fill in gas and fees. */
export interface ChainReader {
  estimateGas(tx: { from: Address; to: Address; value: bigint; data: Hex }): Promise<bigint>;
  baseFeePerGas(): Promise<bigint>;
  maxPriorityFeePerGas(): Promise<bigint | null>;
}

/** Fills gas (estimate + 20%) and EIP-1559 fees (2 × base fee + tip) where the agent left them out. */
export async function completeTransaction(intent: TxIntent, from: Address, chainId: number, chain: ChainReader): Promise<Eip1559Fields> {
  let gas = intent.gas;
  if (gas === null) {
    const estimate = await chain.estimateGas({ from, to: intent.to, value: intent.value, data: intent.data });
    gas = (estimate * (100n + GAS_BUFFER_PERCENT) + 99n) / 100n;
    if (gas < MIN_GAS) gas = MIN_GAS;
    if (gas > MAX_GAS) gas = MAX_GAS;
  }

  let { maxFeePerGas, maxPriorityFeePerGas } = intent;
  if (maxPriorityFeePerGas === null) {
    const suggested = (await chain.maxPriorityFeePerGas()) ?? FALLBACK_PRIORITY_FEE;
    maxPriorityFeePerGas = maxFeePerGas !== null && suggested > maxFeePerGas ? maxFeePerGas : suggested;
  }
  if (maxFeePerGas === null) {
    maxFeePerGas = 2n * (await chain.baseFeePerGas()) + maxPriorityFeePerGas;
  }

  return { chainId, to: intent.to, value: intent.value, data: intent.data, gas, maxFeePerGas, maxPriorityFeePerGas };
}
