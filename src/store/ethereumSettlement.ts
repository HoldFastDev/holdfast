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

// Trusts a consistent, authenticated Ethereum mainnet node. No caller-supplied receipt or finality flag.
export function ethereumReconciler(db: Database, ledger: SqliteSpendStore, forward: Forward, signal?: AbortSignal) {
  const next = db.prepare(`SELECT rowid,id,wallet,nonce,reservation,expected_hash FROM executions
    WHERE chain_id=1 AND status IN ('submitting','submitted') AND rowid>? AND rowid<=? ORDER BY rowid LIMIT 1`);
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
    let row = next.get(cursor, end);
    if (!row) {
      cursor = 0;
      end = Number(last.get()?.last ?? 0);
      row = next.get(cursor, end);
    }
    if (!row) return 'idle';
    cursor = Number(row.rowid);
    const expected = hash(row.expected_hash);
    if (await read('eth_chainId') !== '0x1') throw new Error('Unexpected settlement chain');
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
    if (tx.hash !== expected || tx.chainId !== '0x1' || tx.type !== '0x2' || tx.from !== wallet ||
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
      type: 'eip1559', chainId: 1, nonce: Number(row.nonce), to: tx.to, value: quantity(tx.value),
      data: tx.input, gas: quantity(tx.gas), maxFeePerGas: cap, maxPriorityFeePerGas: tip,
    }));
    if (row.reservation !== `managed:${wallet}:${digest}`) throw new Error('Operation digest mismatch');
    const price = quantity(r.effectiveGasPrice);
    if (gas < 21000n || gas > quantity(tx.gas) || tip > cap || base > cap ||
        price !== (base + tip < cap ? base + tip : cap)) throw new Error('Fee mismatch');

    const again = object(await read('eth_getTransactionReceipt', expected));
    for (const key of ['transactionHash','transactionIndex','blockNumber','blockHash','from','to','type','status','gasUsed','effectiveGasPrice']) {
      if (again[key] !== r[key]) throw new Error('Receipt changed during verification');
    }
    const checked = object(await read('eth_getBlockByNumber', r.blockNumber, false));
    if (checked.hash !== block || checked.number !== r.blockNumber || checked.baseFeePerGas !== canonical.baseFeePerGas ||
        !Array.isArray(checked.transactions) || checked.transactions[Number(index)] !== expected) throw new Error('Canonical block changed');
    const pinned = object(await read('eth_getBlockByNumber', head.number, false));
    if (pinned.number !== head.number || pinned.hash !== anchor) throw new Error('Finalized anchor changed');
    if (await read('eth_chainId') !== '0x1') throw new Error('Settlement chain changed');
    signal?.throwIfAborted();
    const changed = ledger.recordFinalized(String(row.id), {
      chainId: 1, hash: expected, blockHash: block, outcome: r.status === '0x1' ? 'success' : 'reverted',
      feeWei: gas * price, anchor, height: height.toString(), finalized: finalized.toString(),
    });
    return changed ? 'recorded' : 'unchanged';
  };
}
