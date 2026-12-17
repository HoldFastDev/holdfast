import type { Address, Hex } from 'viem';
import { keccak256 } from 'viem';
import type { TypedDataPayload } from '../interceptors/signTypedData.js';
import { RpcError, type JsonRpcErrorObject, type JsonRpcId, type JsonRpcRequest, type JsonRpcResponse, type JsonValue } from '../jsonrpc.js';
import { errorMessage, log } from '../logger.js';
import type { AgentSigner, Eip1559Fields } from './signer.js';
import { completeTransaction, parseSendTransactionParams, type ChainReader } from './txRequest.js';

export interface ManagedSigningDeps {
  /** agentId → signer, only for agents whose key the firewall holds. */
  signers: ReadonlyMap<string, AgentSigner>;
  /** The chain each agent's policy is pinned to. */
  chainIdFor(agentId: string): number;
  /** Sends one JSON-RPC call upstream (forwardToUpstream in production). */
  forward(request: JsonRpcRequest): Promise<JsonRpcResponse>;
}

/**
 * Key isolation. For agents with a firewall-held key:
 *  - the agent sends *unsigned* eth_sendTransaction / eth_signTypedData_v4 requests;
 *  - the firewall fills gas and fees and assigns the nonce before policy evaluation;
 *  - the handler verifies the signed envelope against the authorized fields before broadcast;
 *  - nothing is signed for the outside world unless the verdict is ALLOW or the owner approved it.
 * Per-agent calls are serialised so concurrent requests can never reuse or skip a nonce.
 */
export class ManagedSigning {
  private readonly locks = new Map<string, Promise<unknown>>();
  /** Next nonce we expect to use, per agent (null = ask the chain). */
  private readonly nextNonce = new Map<string, number>();
  private readonly verifiedChains = new Set<number>();

  constructor(private readonly deps: ManagedSigningDeps) {}

  isManaged(agentId: string): boolean {
    return this.deps.signers.has(agentId);
  }

  address(agentId: string): Address {
    return this.signer(agentId).address;
  }

  /** Validates the agent's request and fills gas and fees. No nonce, no signature yet. */
  async prepare(agentId: string, params: unknown): Promise<Eip1559Fields> {
    const chainId = this.deps.chainIdFor(agentId);
    const from = this.address(agentId);
    const intent = parseSendTransactionParams(params, { from, chainId });
    await this.verifyChain(chainId);
    return completeTransaction(intent, from, chainId, this.reader());
  }

  /** Runs `fn` while holding this agent's signing lock. */
  async exclusive<T>(agentId: string, fn: () => Promise<T>): Promise<T> {
    const previous = this.locks.get(agentId) ?? Promise.resolve();
    let release!: () => void;
    const current = new Promise<void>((r) => (release = r));
    const chained = previous.then(() => current);
    this.locks.set(agentId, chained);
    await previous.catch(() => undefined);
    try {
      return await fn();
    } finally {
      release();
      if (this.locks.get(agentId) === chained) this.locks.delete(agentId);
    }
  }

  /** Call only inside `exclusive`. The higher of the chain's pending count and our own counter. */
  async reserveNonce(agentId: string): Promise<number> {
    const pending = Number(BigInt(await this.call('eth_getTransactionCount', [this.address(agentId), 'pending'])));
    const local = this.nextNonce.get(agentId);
    return local !== undefined && local > pending ? local : pending;
  }

  async signTransaction(agentId: string, fields: Eip1559Fields, nonce: number): Promise<Hex> {
    if (fields.chainId !== this.deps.chainIdFor(agentId)) throw new RpcError('Refusing to sign for a different chain than the agent policy');
    return this.signer(agentId).signTransaction({ ...fields, nonce });
  }

  signTypedData(agentId: string, data: TypedDataPayload): Promise<Hex> {
    return this.signer(agentId).signTypedData(data);
  }

  signMessage(agentId: string, message: string): Promise<Hex> {
    return this.signer(agentId).signMessage(message);
  }

  /** Call only inside `exclusive`. Broadcasts and advances the nonce only if the node accepted it. */
  async broadcast(agentId: string, id: JsonRpcId, raw: Hex, nonce: number): Promise<JsonRpcResponse> {
    let response: JsonRpcResponse;
    try {
      response = await this.deps.forward({ jsonrpc: '2.0', id, method: 'eth_sendRawTransaction', params: [raw] });
    } catch (err) {
      // Unknown whether the node took it: forget our counter and trust the chain next time.
      this.nextNonce.delete(agentId);
      throw err;
    }
    if ('result' in response && (typeof response.result !== 'string' || response.result.toLowerCase() !== keccak256(raw))) {
      this.nextNonce.delete(agentId);
      throw new RpcError('Provider transaction hash mismatch. Submission outcome unknown.');
    }
    if ('result' in response) this.nextNonce.set(agentId, nonce + 1);
    else {
      this.nextNonce.delete(agentId);
      log.warn('signer.submission_unconfirmed', { agentId, nonce, code: response.error.code });
    }
    return response;
  }

  private signer(agentId: string): AgentSigner {
    const s = this.deps.signers.get(agentId);
    if (!s) throw new RpcError('No firewall-held key for this agent');
    return s;
  }

  /** Never sign for a chain other than the policy's: a misconfigured upstream must not produce replayable signatures. */
  private async verifyChain(chainId: number): Promise<void> {
    if (this.verifiedChains.has(chainId)) return;
    const upstream = Number(BigInt(await this.call('eth_chainId', [])));
    if (upstream !== chainId) {
      log.error('signer.chain_mismatch', { expected: chainId, upstream });
      throw new RpcError(`Upstream node is on chain ${upstream}, agent policy is for chain ${chainId}; refusing to sign`);
    }
    this.verifiedChains.add(chainId);
  }

  private async call(method: string, params: unknown[]): Promise<string> {
    const res = await this.deps.forward({ jsonrpc: '2.0', id: `fw-${method}`, method, params });
    if ('error' in res) throw new RpcError(`${method} failed: ${res.error.message}`, { upstreamError: asJson(res.error) });
    if (typeof res.result !== 'string') throw new RpcError(`${method} returned an unexpected result`);
    return res.result;
  }

  private reader(): ChainReader {
    return {
      estimateGas: async (tx) => {
        const res = await this.deps.forward({
          jsonrpc: '2.0',
          id: 'fw-estimate',
          method: 'eth_estimateGas',
          params: [{ from: tx.from, to: tx.to, value: `0x${tx.value.toString(16)}`, data: tx.data }],
        });
        if ('error' in res) {
          // Usually "execution reverted": pass the node's message (and revert data) back to the agent.
          throw new RpcError(`Gas estimation failed: ${res.error.message}`, { upstreamError: asJson(res.error) });
        }
        return BigInt(String(res.result));
      },
      baseFeePerGas: async () => {
        const res = await this.deps.forward({ jsonrpc: '2.0', id: 'fw-block', method: 'eth_getBlockByNumber', params: ['latest', false] });
        const base = 'result' in res && res.result && typeof res.result === 'object' ? (res.result as { baseFeePerGas?: unknown }).baseFeePerGas : undefined;
        if (typeof base !== 'string') throw new RpcError('Could not read the base fee from the upstream node');
        return BigInt(base);
      },
      maxPriorityFeePerGas: async () => {
        try {
          return BigInt(await this.call('eth_maxPriorityFeePerGas', []));
        } catch (err) {
          log.warn('signer.priority_fee_unavailable', { reason: errorMessage(err) });
          return null;
        }
      },
    };
  }
}

/** Upstream error objects (with revert data) are plain JSON, but typed loosely. */
const asJson = (e: JsonRpcErrorObject): JsonValue => JSON.parse(JSON.stringify(e)) as JsonValue;
