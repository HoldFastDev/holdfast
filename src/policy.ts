import type { DecodedTransaction, PreparedTransaction } from './interceptors/sendRawTransaction.js';
import type { DecodedTypedData } from './interceptors/signTypedData.js';
import type { JsonRpcId } from './jsonrpc.js';

interface InterceptContext {
  /** From the /v1/rpc/:agentId path segment. */
  agentId: string;
  method: 'eth_sendRawTransaction' | 'eth_sendTransaction' | 'eth_signTypedData_v4';
  requestId: JsonRpcId;
  /**
   * The most the agent says this request should cost, in USD (eth_sendTransaction `holdfast.maxSpendUsd`).
   * If decoding or simulation shows it would cost more, it is blocked: the transaction does more than
   * the agent intended (typical of calldata from a compromised API or a manipulated quote).
   */
  expectMaxSpendUsd?: number;
}

/** Everything the policy engine sees for one intercepted call. Narrow on `kind`. */
export type InterceptedRequest = InterceptContext & (DecodedTransaction | PreparedTransaction | DecodedTypedData);

export type { PolicyResult, SimulationSummaryEntry, Verdict } from './engine/policyEngine.js';
