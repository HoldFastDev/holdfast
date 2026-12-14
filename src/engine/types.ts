/** Shared verdict types for the static policy engine and the simulation guard. */

/**
 * ALLOW                   — forward to upstream.
 * REJECT                  — static policy violation.
 * REQUIRE_HUMAN_APPROVAL  — hold for the owner.
 * BLOCK_CRITICAL          — simulation proved the tx is harmful or will revert; never offer "Approve".
 */
export type Verdict = 'ALLOW' | 'REJECT' | 'REQUIRE_HUMAN_APPROVAL' | 'BLOCK_CRITICAL';

export type RuleId =
  | 'agent'
  | 'chainId'
  | 'sender'
  | 'allowedContracts'
  | 'approval'
  | 'permit'
  | 'recipient'
  | 'calldata'
  | 'typedData'
  | 'valuation'
  | 'softLimit'
  | 'dailyLimit'
  | 'x402'
  | 'simulation'
  | 'revert'
  | 'unauthorizedRecipient'
  | 'slippage'
  | 'txType'
  | 'gasFee'
  | 'encoding'
  | 'threat'
  | 'lookalike'
  | 'intent'
  | 'agentCode'
  | 'order'
  | 'mandate';

export interface Finding {
  rule: RuleId;
  verdict: Exclude<Verdict, 'ALLOW'>;
  message: string;
}

/** One asset movement in or out of the agent wallet, ready to show a human. */
export interface SimulationSummaryEntry {
  /** "USDC", "ETH", "BAYC #42", or the token address if unknown. */
  asset: string;
  /** Token contract; null for the native asset. */
  token: string | null;
  standard: 'native' | 'erc20' | 'erc721' | 'erc1155';
  /** Signed, human-readable amount from the agent's perspective, e.g. "-1000" or "+0.3311". */
  delta: string;
  /** Signed amount in base units. */
  rawDelta: string;
  /** Signed USD value at configured prices; null when the asset has no configured price. */
  usdValue: number | null;
  /** The other side of the transfer. */
  counterparty: string;
}

export interface SimulationReport {
  provider: string;
  status: 'success' | 'reverted' | 'incomplete' | 'unavailable';
  revertReason: string | null;
  /** USD that left the agent wallet / arrived in it (null if any side could not be priced). */
  usdOut: number | null;
  usdIn: number | null;
  netLossUsd: number | null;
  /** Net loss as basis points of usdOut (trades only). */
  lossBps: number | null;
  isTrade: boolean;
}
