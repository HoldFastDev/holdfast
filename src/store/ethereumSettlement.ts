import { isAddress, isHex, keccak256, serializeTransaction } from 'viem';
import type { JsonRpcRequest, JsonRpcResponse } from '../jsonrpc.js';
import type { Database } from './sqlite.js';
import type { SqliteSpendStore } from './stores.js';

type Forward = (request: JsonRpcRequest) => Promise<JsonRpcResponse>;

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Missing RPC evidence');
  return value as Record<string, unknown>;
}

function quantity(value: unknown): bigint {
  if (typeof value !== 'string' || !/^0x(0|[1-9a-f][0-9a-f]{0,63})$/.test(value)) throw new Error('Invalid RPC quantity');
  return BigInt(value);
}

function hash(value: unknown): string {
  if (typeof value !== 'string' || !/^0x[0-9a-f]{64}$/.test(value)) throw new Error('Invalid RPC hash');
  return value;
}

/** Ethereum mainnet. Kept for callers that predate multi-chain settlement. */
export function ethereumReconciler(db: Database, ledger: SqliteSpendStore, forward: Forward, signal?: AbortSignal) {
  return settlementReconciler(db, ledger, forward, 1, signal);
}

/**
 * Chains whose `finalized` tag means irreversible: Ethereum and its Sepolia testnet, and rollups whose finalized
 * blocks are derived from finalized Ethereum data. A release here can never be undone by a reorg.
 */
export const FINALITY_CHAINS: ReadonlySet<number> = new Set([1, 10, 8453, 42161, 11155111, 11155420, 84532, 421614]);

// Trusts a consistent, authenticated node for one EIP-1559 chain that serves the `finalized` block tag.
// No caller-supplied receipt or finality flag.
export function settlementReconciler(db: Database, ledger: SqliteSpendStore, forward: Forward, chainId: number, signal?: AbortSignal) {
  if (!FINALITY_CHAINS.has(chainId)) throw new Error('Settlement requires a chain with Ethereum-backed finality');
  const chain = '0x' + chainId.toString(16);
  const next = db.prepare(`SELECT rowid,id,agent_id,wallet,nonce,reservation,expected_hash FROM executions
    WHERE chain_id=? AND (status IN ('submitting','submitted') OR (status='authorized' AND signing_at>0
      AND EXISTS (SELECT 1 FROM nonce_evidence n WHERE n.execution_id=executions.id)))
      AND rowid>? AND rowid<=? ORDER BY rowid LIMIT 1`);
  const evidence = db.prepare('SELECT hash FROM nonce_evidence WHERE execution_id=? ORDER BY created_at,hash');
  const last = db.prepare('SELECT MAX(rowid) AS last FROM executions');
  let cursor = 0;
  let end = 0;
  async function read(method: string, ...params: unknown[]) {
    signal?.throwIfAborted();
    const response = await forward({ jsonrpc: '2.0', id: 'settlement', method, params });
    signal?.throwIfAborted();
    if ('error' in response) throw new Error('Settlement RPC unavailable');
    return response.result;
  }

  return async function reconcileNext() {
    // Bound a pass so continuous arrivals cannot starve older pending rows.
    let row = next.get(chainId, cursor, end);
    if (!row) {
      cursor = 0;
      end = Number(last.get()?.last ?? 0);
      row = next.get(chainId, cursor, end);
    }
    if (!row) return 'idle';
    cursor = Number(row.rowid);
    if (await read('eth_chainId') !== chain) throw new Error('Unexpected settlement chain');
    const expected = row.expected_hash === null ? null : hash(row.expected_hash);
    if (expected !== null) {
      const outcome = await settle(row, expected);
      if (outcome !== 'pending') return outcome;
    }
    let failure: unknown = null;
    for (const candidate of evidence.all(String(row.id))) {
      try {
        const outcome = await replaced(row, hash(candidate.hash), expected);
        if (outcome !== 'pending') return outcome;
      } catch (error) {
        // Keep checking the other candidates. Report the inconsistency if none of them proves anything.
        failure ??= error;
      }
    }
    if (failure) throw failure;
    return 'pending';
  };

  type Row = Record<string, unknown>;

  async function settle(row: Row, expected: string): Promise<'pending' | 'recorded' | 'unchanged'> {
    const receipt = await read('eth_getTransactionReceipt', expected);
    if (receipt === null) return 'pending';
    const r = object(receipt);
    const block = hash(r.blockHash);
    const height = quantity(r.blockNumber);
    const index = quantity(r.transactionIndex);
    const wallet = String(row.wallet);
    if (hash(r.transactionHash) !== expected || r.from !== wallet || r.type !== '0x2' ||
        (r.status !== '0x0' && r.status !== '0x1')) throw new Error('Receipt mismatch');

    const head = object(await read('eth_getBlockByNumber', 'finalized', false));
    const finalized = quantity(head.number);
    const anchor = hash(head.hash);
    if (finalized < height) return 'pending';
    if (finalized === height && anchor !== block) throw new Error('Finalized block mismatch');
    const canonical = object(await read('eth_getBlockByNumber', r.blockNumber, false));
    if (canonical.hash !== block || canonical.number !== r.blockNumber || !Array.isArray(canonical.transactions) ||
        canonical.transactions[Number(index)] !== expected) throw new Error('Noncanonical receipt');

    const tx = object(await read('eth_getTransactionByHash', expected));
    if (tx.hash !== expected || tx.chainId !== chain || tx.type !== '0x2' || tx.from !== wallet ||
        tx.to !== r.to || tx.blockHash !== block || tx.blockNumber !== r.blockNumber ||
        tx.transactionIndex !== r.transactionIndex || quantity(tx.nonce) !== BigInt(String(row.nonce))) {
      throw new Error('Transaction mismatch');
    }
    const gas = quantity(r.gasUsed);
    const cap = quantity(tx.maxFeePerGas);
    const tip = quantity(tx.maxPriorityFeePerGas);
    const base = quantity(canonical.baseFeePerGas);
    if (typeof tx.to !== 'string' || !isAddress(tx.to) || !isHex(tx.input) ||
        !Array.isArray(tx.accessList) || tx.accessList.length !== 0) throw new Error('Unsupported transaction');
    const digest = keccak256(serializeTransaction({
      type: 'eip1559', chainId, nonce: Number(row.nonce), to: tx.to, value: quantity(tx.value),
      data: tx.input, gas: quantity(tx.gas), maxFeePerGas: cap, maxPriorityFeePerGas: tip,
    }));
    if (row.reservation !== `managed:${wallet}:${digest}`) throw new Error('Operation digest mismatch');
    const price = quantity(r.effectiveGasPrice);
    const ceiling = base + tip < cap ? base + tip : cap;
    // Mainnet charges exactly base plus tip. Some rollups charge only the base fee, never more than the ceiling.
    if (gas < 21000n || gas > quantity(tx.gas) || tip > cap || base > cap ||
        (chainId === 1 ? price !== ceiling : price < base || price > ceiling)) throw new Error('Fee mismatch');
    // The charge leaves the rolling window 24 hours after inclusion, not after authorization.
    const includedAt = quantity(canonical.timestamp) * 1000n;

    const again = object(await read('eth_getTransactionReceipt', expected));
    for (const key of ['transactionHash','transactionIndex','blockNumber','blockHash','from','to','type','status','gasUsed','effectiveGasPrice']) {
      if (again[key] !== r[key]) throw new Error('Receipt changed during verification');
    }
    const checked = object(await read('eth_getBlockByNumber', r.blockNumber, false));
    if (checked.hash !== block || checked.number !== r.blockNumber || checked.baseFeePerGas !== canonical.baseFeePerGas || checked.timestamp !== canonical.timestamp ||
        !Array.isArray(checked.transactions) || checked.transactions[Number(index)] !== expected) throw new Error('Canonical block changed');
    const pinned = object(await read('eth_getBlockByNumber', head.number, false));
    if (pinned.number !== head.number || pinned.hash !== anchor) throw new Error('Finalized anchor changed');
    if (await read('eth_chainId') !== chain) throw new Error('Settlement chain changed');
    signal?.throwIfAborted();
    const changed = ledger.recordFinalized(String(row.id), {
      chainId, hash: expected, blockHash: block, outcome: r.status === '0x1' ? 'success' : 'reverted',
      feeWei: gas * price, anchor, height: height.toString(), finalized: finalized.toString(),
      includedAt: Number(includedAt),
    });
    return changed ? 'recorded' : 'unchanged';
  }

  /**
   * Another finalized transaction from the wallet at the same nonce proves the operation can never execute.
   * The candidate may come from anyone: it is trusted only after the chain confirms all of this.
   */
  async function replaced(row: Row, candidate: string, expected: string | null): Promise<'pending' | 'replaced' | 'unchanged'> {
    if (candidate === expected) return 'pending';
    const receipt = await read('eth_getTransactionReceipt', candidate);
    if (receipt === null) return 'pending';
    const r = object(receipt);
    const block = hash(r.blockHash);
    const height = quantity(r.blockNumber);
    const index = quantity(r.transactionIndex);
    const wallet = String(row.wallet);
    if (hash(r.transactionHash) !== candidate || (r.status !== '0x0' && r.status !== '0x1')) throw new Error('Receipt mismatch');
    // Evidence anyone could have recorded. A transaction from another sender proves nothing: skip it.
    if (String(r.from).toLowerCase() !== wallet) return 'pending';
    const head = object(await read('eth_getBlockByNumber', 'finalized', false));
    const finalized = quantity(head.number);
    const anchor = hash(head.hash);
    if (finalized < height) return 'pending';
    if (finalized === height && anchor !== block) throw new Error('Finalized block mismatch');
    const canonical = object(await read('eth_getBlockByNumber', r.blockNumber, false));
    if (canonical.hash !== block || canonical.number !== r.blockNumber || !Array.isArray(canonical.transactions) ||
        canonical.transactions[Number(index)] !== candidate) throw new Error('Noncanonical receipt');
    const tx = object(await read('eth_getTransactionByHash', candidate));
    if (tx.hash !== candidate || String(tx.from).toLowerCase() !== wallet || tx.blockHash !== block ||
        tx.blockNumber !== r.blockNumber || tx.transactionIndex !== r.transactionIndex ||
        (tx.chainId !== undefined && tx.chainId !== chain) ||
        typeof tx.type !== 'string' || !/^0x[0-9a-f]{1,2}$/i.test(tx.type)) throw new Error('Transaction mismatch');
    const eip1559 = BigInt(tx.type) === 2n;
    // The wallet's transaction at another nonce proves nothing about this one: skip it.
    if (quantity(tx.nonce) !== BigInt(String(row.nonce))) return 'pending';
    // Holdfast signs only EIP-1559 with an empty access list. Rule out the operation itself under another signature,
    // and refuse to decide when the node leaves out a field that decision needs.
    if (eip1559) {
      if (!isHex(tx.input) || !Array.isArray(tx.accessList) || typeof tx.maxFeePerGas !== 'string' ||
          typeof tx.maxPriorityFeePerGas !== 'string' || typeof tx.gas !== 'string' || typeof tx.value !== 'string') {
        throw new Error('Incomplete transaction evidence');
      }
    }
    if (eip1559 && isHex(tx.input) && Array.isArray(tx.accessList) && tx.accessList.length === 0) {
      const digest = keccak256(serializeTransaction({
        type: 'eip1559', chainId, nonce: Number(row.nonce),
        ...(typeof tx.to === 'string' && isAddress(tx.to) ? { to: tx.to } : {}),
        value: quantity(tx.value), data: tx.input, gas: quantity(tx.gas),
        maxFeePerGas: quantity(tx.maxFeePerGas), maxPriorityFeePerGas: quantity(tx.maxPriorityFeePerGas),
      }));
      if (row.reservation === `managed:${wallet}:${digest}`) throw new Error('The operation executed under an unrecorded hash');
    }
    const again = object(await read('eth_getTransactionReceipt', candidate));
    for (const key of ['transactionHash','transactionIndex','blockNumber','blockHash','from','status','gasUsed','effectiveGasPrice']) {
      if (again[key] !== r[key]) throw new Error('Receipt changed during verification');
    }
    const pinned = object(await read('eth_getBlockByNumber', head.number, false));
    if (pinned.number !== head.number || pinned.hash !== anchor) throw new Error('Finalized anchor changed');
    if (await read('eth_chainId') !== chain) throw new Error('Settlement chain changed');
    signal?.throwIfAborted();
    const changed = ledger.recordReplaced(String(row.id), {
      chainId, hash: candidate, blockHash: block, feeWei: quantity(r.gasUsed) * quantity(r.effectiveGasPrice),
      anchor, height: height.toString(), finalized: finalized.toString(),
    });
    return changed ? 'replaced' : 'unchanged';
  }
}
