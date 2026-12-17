import {
  formatEther,
  isHex,
  keccak256,
  parseTransaction,
  recoverTransactionAddress,
  type Address,
  type Hex,
} from 'viem';
import { RpcError } from '../jsonrpc.js';
import { errorMessage } from '../logger.js';

type SerializedTransaction = Parameters<typeof recoverTransactionAddress>[0]['serializedTransaction'];

export interface DecodedTransaction {
  kind: 'transaction';
  /** Transaction hash (keccak256 of the signed payload) — what the network will report. */
  hash: Hex;
  /** legacy | eip2930 | eip1559 | eip4844 | eip7702 */
  type: string;
  /** Recovered from the signature: a raw transaction does not carry `from`. */
  from: Address;
  /** null for contract creation. */
  to: Address | null;
  value: bigint;
  data: Hex;
  /** null only for pre-EIP-155 legacy transactions, which are replayable on any chain. */
  chainId: number | null;
  nonce: number | null;
  gas: bigint | null;
  maxFeePerGas: bigint | null;
  maxPriorityFeePerGas: bigint | null;
  gasPrice: bigint | null;
  /** EIP-7702 authorizations carried by the tx (delegating the sender's code). */
  authorizationCount?: number;
  /** EIP-4844 blob hashes carried by the tx. */
  blobCount?: number;
  raw: Hex;
}

export type PreparedTransaction = Omit<DecodedTransaction, 'hash' | 'raw'> & {
  hash?: never;
  reservationId: string;
  instruction?: { key: string; digest: string };
};

const countOf = (v: unknown): number => (Array.isArray(v) ? v.length : 0);

/** Decodes the params of eth_sendRawTransaction: `[signedTransactionHex]`. */
export async function decodeRawTransaction(params: unknown): Promise<DecodedTransaction> {
  if (!Array.isArray(params) || params.length !== 1) {
    throw new RpcError('eth_sendRawTransaction expects params: [signedTransaction]');
  }

  const raw: unknown = params[0];
  if (typeof raw !== 'string' || !isHex(raw, { strict: true }) || raw.length < 4) {
    throw new RpcError('Invalid raw transaction: expected a 0x-prefixed hex string');
  }

  let tx: ReturnType<typeof parseTransaction>;
  try {
    tx = parseTransaction(raw);
  } catch (err) {
    throw new RpcError('Failed to decode raw transaction', { reason: errorMessage(err) });
  }

  let from: Address;
  try {
    from = await recoverTransactionAddress({ serializedTransaction: raw as SerializedTransaction });
  } catch (err) {
    throw new RpcError('Failed to recover sender from transaction signature', { reason: errorMessage(err) });
  }

  return {
    kind: 'transaction',
    hash: keccak256(raw),
    type: tx.type ?? 'legacy',
    from,
    to: tx.to ?? null,
    value: tx.value ?? 0n,
    data: tx.data ?? '0x',
    chainId: tx.chainId ?? null,
    nonce: tx.nonce ?? null,
    gas: tx.gas ?? null,
    maxFeePerGas: 'maxFeePerGas' in tx ? (tx.maxFeePerGas ?? null) : null,
    maxPriorityFeePerGas: 'maxPriorityFeePerGas' in tx ? (tx.maxPriorityFeePerGas ?? null) : null,
    gasPrice: 'gasPrice' in tx ? (tx.gasPrice ?? null) : null,
    authorizationCount: countOf((tx as { authorizationList?: unknown }).authorizationList),
    blobCount: countOf((tx as { blobVersionedHashes?: unknown }).blobVersionedHashes),
    raw,
  };
}

/** Fields written to the log for an intercepted transaction (raw bytes omitted). */
export function describeTransaction(tx: DecodedTransaction | PreparedTransaction): Record<string, unknown> {
  return {
    hash: tx.hash,
    type: tx.type,
    from: tx.from,
    to: tx.to,
    value: tx.value,
    valueEth: formatEther(tx.value),
    data: tx.data,
    chainId: tx.chainId,
    nonce: tx.nonce,
    gas: tx.gas,
    maxFeePerGas: tx.maxFeePerGas,
    maxPriorityFeePerGas: tx.maxPriorityFeePerGas,
    gasPrice: tx.gasPrice,
  };
}
