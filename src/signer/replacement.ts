import { isHex, keccak256, type Address } from 'viem';
import type { AgentPolicy } from '../engine/config.js';
import { valueInMicroUsd } from '../engine/usd.js';
import type { JsonRpcRequest, JsonRpcResponse } from '../jsonrpc.js';
import type { SqliteSpendStore } from '../store/stores.js';
import type { ManagedSigning } from './managed.js';

type Forward = (request: JsonRpcRequest) => Promise<JsonRpcResponse>;

export interface ReplacementDeps {
  ledger: SqliteSpendStore;
  managed: ManagedSigning;
  forward: Forward;
  policyFor: (agentId: string) => AgentPolicy | undefined;
  /** True once the ledger lost continuity: no new signatures at all. A frozen agent may still be unblocked. */
  halted?: () => boolean;
}

export type ReplacementResult =
  | { ok: true; status: 'recorded' | 'submitted' | 'unconfirmed'; hash: string; message?: string }
  | { ok: false; code: 404 | 409; message: string };

const SELF_TRANSFER_GAS = 21_000n;

async function rpc(forward: Forward, method: string, params: unknown[]): Promise<unknown> {
  const response = await forward({ jsonrpc: '2.0', id: 'replace', method, params });
  if ('error' in response) throw new Error(`${method} failed: ${response.error.message}`);
  return response.result;
}

/**
 * Owner action for a signed operation that is stuck at its nonce. Either records the hash of a transaction
 * that already used the nonce, or signs a zero-value transfer to the wallet itself at that nonce and broadcasts it.
 * Nothing is released here: the reconciler releases the reservation only after a different transaction at the
 * same nonce is finalized on chain.
 */
export async function replaceStuckOperation(deps: ReplacementDeps, id: string, body: unknown): Promise<ReplacementResult> {
  const row = deps.ledger.replaceable(id);
  if (!row) return { ok: false, code: 404, message: 'No signed, unsettled operation with this id' };
  const agentId = String(row.agent_id);
  const wallet = String(row.wallet);
  const nonce = Number(row.nonce);
  const chainId = Number(row.chain_id);

  const supplied = body && typeof body === 'object' && !Array.isArray(body) ? (body as Record<string, unknown>).hash : undefined;
  if (supplied !== undefined) {
    if (typeof supplied !== 'string' || !isHex(supplied) || supplied.length !== 66) {
      return { ok: false, code: 409, message: 'hash must be a 32-byte transaction hash' };
    }
    const hash = supplied.toLowerCase();
    if (hash === row.expected_hash) return { ok: false, code: 409, message: 'That is the operation itself, not a replacement' };
    // Catch an obvious mistake now. The reconciler still verifies everything before releasing anything.
    const seen = await rpc(deps.forward, 'eth_getTransactionByHash', [hash]) as Record<string, unknown> | null;
    if (seen && typeof seen === 'object' && (String(seen.from).toLowerCase() !== wallet ||
        seen.nonce == null || BigInt(String(seen.nonce)) !== BigInt(nonce))) {
      return { ok: false, code: 409, message: `That transaction is not from this wallet at nonce ${nonce}` };
    }
    deps.ledger.addNonceEvidence(id, hash, 'owner');
    return { ok: true, status: 'recorded', hash, message: 'Recorded. The reservation is released once this transaction is finalized at the same nonce.' };
  }

  const policy = deps.policyFor(agentId);
  // A zero-value transfer to the wallet itself moves nothing, so owners may run it while the agent stays frozen.
  if (deps.halted?.()) return { ok: false, code: 409, message: 'The ledger lost continuity. Restart after verifying it.' };
  if (!policy || policy.chainId !== chainId || !deps.managed.isManaged(agentId) ||
      deps.managed.address(agentId).toLowerCase() !== wallet) {
    return { ok: false, code: 409, message: 'This operation no longer matches the agent\'s managed key and chain' };
  }

  return deps.managed.exclusive(agentId, async () => {
    const read = (method: string, params: unknown[]) => rpc(deps.forward, method, params);
    if (Number(BigInt(String(await read('eth_chainId', [])))) !== chainId) {
      return { ok: false, code: 409, message: 'The upstream node serves a different chain' } as const;
    }
    const used = BigInt(String(await read('eth_getTransactionCount', [wallet, 'latest'])));
    if (used > BigInt(nonce)) {
      return { ok: false, code: 409, message: `Nonce ${nonce} is already used on chain. Send the hash of the transaction that used it as {"hash": "0x..."}.` } as const;
    }
    if (used < BigInt(nonce)) {
      return { ok: false, code: 409, message: `Earlier nonces are still unconfirmed. Resolve nonce ${used} first.` } as const;
    }

    const block = await read('eth_getBlockByNumber', ['latest', false]) as { baseFeePerGas?: string } | null;
    const base = BigInt(block?.baseFeePerGas ?? '0x0');
    let tip = BigInt(String(await read('eth_maxPriorityFeePerGas', [])));
    let cap = base * 2n + tip;
    // A node keeps the original only if the replacement pays at least 10% more on both fee fields.
    if (typeof row.expected_hash === 'string') {
      const original = await read('eth_getTransactionByHash', [row.expected_hash]) as Record<string, unknown> | null;
      if (original && typeof original === 'object' && original.blockNumber == null) {
        const bump = (value: unknown) => BigInt(String(value)) * 9n / 8n + 1n;
        if (original.maxPriorityFeePerGas != null) tip = tip > bump(original.maxPriorityFeePerGas) ? tip : bump(original.maxPriorityFeePerGas);
        if (original.maxFeePerGas != null) {
          const floor = bump(original.maxFeePerGas);
          cap = cap > floor ? cap : floor;
        }
      }
    }
    if (cap < tip) cap = tip;
    // Rollups such as Arbitrum charge L1 costs in gas units, so ask the node instead of assuming 21,000.
    const estimate = BigInt(String(await read('eth_estimateGas', [{ from: wallet, to: wallet, value: '0x0' }])));
    const gas = estimate * 6n / 5n > SELF_TRANSFER_GAS ? estimate * 6n / 5n : SELF_TRANSFER_GAS;
    const feeUsd = valueInMicroUsd(gas * cap, 18, policy.nativePrice);
    if (feeUsd > policy.maxTxFeeUsd) {
      return { ok: false, code: 409, message: 'The replacement fee would exceed maxTxFeeUsd. Retry when fees are lower.' } as const;
    }

    const fields = {
      chainId, to: wallet as Address, value: 0n, data: '0x' as const,
      gas, maxFeePerGas: cap, maxPriorityFeePerGas: tip,
    };
    const raw = await deps.managed.signTransaction(agentId, fields, nonce);
    const hash = keccak256(raw);
    // Record before broadcast, so a crash cannot lose the evidence that may release the reservation.
    deps.ledger.addNonceEvidence(id, hash, 'replacement');
    const response = await deps.managed.broadcast(agentId, 'replace', raw, nonce);
    if ('error' in response) {
      return { ok: true, status: 'unconfirmed', hash, message: `The node did not accept it: ${response.error.message}` } as const;
    }
    return { ok: true, status: 'submitted', hash } as const;
  });
}
