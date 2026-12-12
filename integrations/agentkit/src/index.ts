/**
 * Holdfast for Coinbase AgentKit.
 *
 * HoldfastWalletProvider is an AgentKit wallet provider whose key is held by Holdfast: every
 * transaction and signature any AgentKit action asks for goes through Holdfast's checks first, so
 * the agent's existing actions (transfers, swaps, approvals, anything) are covered without
 * changing them. holdfastActionProvider adds the actions the model needs to work with Holdfast:
 * its tasks, and the status of a request that is waiting for the owner.
 */
import { ActionProvider, EvmWalletProvider, type Action, type Network } from '@coinbase/agentkit';
import { HoldfastClient, HoldfastError, type SendOutcome, type SignOutcome } from '@holdfastdev/holdfast/sdk';
import {
  createPublicClient,
  getAddress,
  http,
  type Abi,
  type Address,
  type Chain,
  type ContractFunctionArgs,
  type ContractFunctionName,
  type Hex,
  type PublicClient,
  type ReadContractParameters,
  type ReadContractReturnType,
  type TransactionRequest,
} from 'viem';
import { z } from 'zod';

/** AgentKit's network ids for the chains Holdfast has presets for. */
const NETWORK_IDS: Record<number, string> = {
  1: 'ethereum-mainnet',
  8453: 'base-mainnet',
  84532: 'base-sepolia',
  42161: 'arbitrum-mainnet',
  10: 'optimism-mainnet',
  11155111: 'ethereum-sepolia',
};

export interface HoldfastWalletProviderConfig {
  /** The agent's Holdfast endpoint, e.g. http://127.0.0.1:8787/v1/rpc/treasury-bot */
  url: string;
  /** The agent's bearer token, if its policy sets authTokenSha256. */
  token?: string;
  /** The chain the agent's policy is for (from viem/chains). */
  chain: Chain;
  /**
   * When Holdfast sends a request to the owner, wait this long for the answer before telling the
   * agent it is still waiting. Default 0: return at once with the approval id.
   */
  approvalWaitMs?: number;
  /** For tests: a client and a public client to use instead of building them from `url`. */
  client?: HoldfastClient;
  publicClient?: PublicClient;
}

/** Raised when Holdfast does not sign or send. The message is written for the model to read. */
export class HoldfastRefusal extends HoldfastError {
  constructor(
    message: string,
    readonly outcome: Exclude<SendOutcome | SignOutcome, { status: 'sent' | 'signed' }>,
  ) {
    super(message);
  }
}

function explain(outcome: Exclude<SendOutcome | SignOutcome, { status: 'sent' | 'signed' }>): string {
  switch (outcome.status) {
    case 'held':
      return `Not sent yet: Holdfast is waiting for the owner's approval (${outcome.reason}). Approval id ${outcome.approvalId}. Check it later with holdfast_check_approval; do not submit it again.`;
    case 'blocked': {
      const noTask = outcome.findings.some((f) => f.rule === 'mandate');
      return noTask
        ? `Refused by Holdfast: ${outcome.reason}. This wallet only does what the owner has asked for; check holdfast_list_tasks, and if no task covers this, ask the user for one. Do not reshape the transaction to get around it.`
        : `Refused by Holdfast: ${outcome.reason}. Nothing was signed or sent. Do not try to work around this; tell the user.`;
    }
    case 'failed':
      return `Not sent: ${outcome.reason}`;
  }
}

export class HoldfastWalletProvider extends EvmWalletProvider {
  private constructor(
    private readonly client: HoldfastClient,
    private readonly address: Address,
    private readonly chain: Chain,
    private readonly publicClient: PublicClient,
    private readonly approvalWaitMs: number,
  ) {
    super();
  }

  /** Connects to Holdfast and reads the agent's address (Holdfast holds the key, the agent never does). */
  static async configure(config: HoldfastWalletProviderConfig): Promise<HoldfastWalletProvider> {
    const client = config.client ?? new HoldfastClient({ url: config.url, ...(config.token ? { token: config.token } : {}) });
    // Reads go through Holdfast too: it forwards them to its own node.
    const publicClient =
      config.publicClient ??
      (createPublicClient({
        chain: config.chain,
        transport: http(config.url, config.token ? { fetchOptions: { headers: { authorization: `Bearer ${config.token}` } } } : {}),
      }) as PublicClient);
    const address = await client.address();
    return new HoldfastWalletProvider(client, address, config.chain, publicClient, config.approvalWaitMs ?? 0);
  }

  /** The Holdfast client, for anything this provider doesn't wrap. */
  get holdfast(): HoldfastClient {
    return this.client;
  }

  getAddress(): string {
    return this.address;
  }

  getNetwork(): Network {
    return { protocolFamily: 'evm', chainId: String(this.chain.id), ...(NETWORK_IDS[this.chain.id] ? { networkId: NETWORK_IDS[this.chain.id] } : {}) };
  }

  getName(): string {
    return 'holdfast_wallet_provider';
  }

  async getBalance(): Promise<bigint> {
    return this.publicClient.getBalance({ address: this.address });
  }

  async nativeTransfer(to: string, value: string): Promise<string> {
    return this.sendTransaction({ to: getAddress(to), value: BigInt(value) } as TransactionRequest);
  }

  async sendTransaction(transaction: TransactionRequest): Promise<Hex> {
    if (!transaction.to) throw new HoldfastError('Holdfast does not deploy contracts for the agent: the transaction needs a "to" address');
    let outcome = await this.client.sendTransaction({
      to: getAddress(transaction.to),
      ...(transaction.value !== undefined ? { value: BigInt(transaction.value) } : {}),
      ...(transaction.data ? { data: transaction.data } : {}),
      ...(transaction.gas !== undefined ? { gas: BigInt(transaction.gas) } : {}),
    });
    if (outcome.status === 'held' && this.approvalWaitMs > 0) {
      const state = await this.client.waitForApproval(outcome.approvalId, { timeoutMs: this.approvalWaitMs });
      if (state.status === 'broadcast' && state.result) return state.result as Hex;
      if (state.status !== 'pending' && state.status !== 'processing') outcome = { status: 'failed', reason: `the owner's answer: ${state.status}${state.error ? ` (${state.error})` : ''}` };
    }
    if (outcome.status === 'sent') return outcome.hash;
    throw new HoldfastRefusal(explain(outcome), outcome);
  }

  async signTypedData(typedData: unknown): Promise<Hex> {
    const outcome = await this.client.signTypedData(typedData);
    if (outcome.status === 'signed') return outcome.signature;
    throw new HoldfastRefusal(explain(outcome), outcome);
  }

  /** Only Sign-In with Ethereum messages for domains the owner allowed are signed; Holdfast refuses the rest. */
  async signMessage(message: string | Uint8Array): Promise<Hex> {
    const hex = typeof message === 'string' ? (`0x${Buffer.from(message, 'utf8').toString('hex')}` as Hex) : (`0x${Buffer.from(message).toString('hex')}` as Hex);
    const res = await this.client.call('personal_sign', [hex, this.address]);
    if ('result' in res && typeof res.result === 'string') return res.result as Hex;
    throw new HoldfastError(`Refused by Holdfast: ${'error' in res ? res.error.message : 'no signature returned'}`);
  }

  /** Never served: a raw hash can authorise anything, so Holdfast doesn't sign one. */
  async sign(_hash: Hex): Promise<Hex> {
    throw new HoldfastError('Holdfast never signs a raw hash: it could authorise anything. Use a transaction or typed data.');
  }

  /** Never served: a transaction signed but not sent could be broadcast later, unchecked. */
  async signTransaction(_transaction: TransactionRequest): Promise<Hex> {
    throw new HoldfastError('Holdfast does not sign transactions without sending them; use sendTransaction.');
  }

  async waitForTransactionReceipt(txHash: Hex): Promise<any> {
    return this.publicClient.waitForTransactionReceipt({ hash: txHash });
  }

  async readContract<
    const abi extends Abi | readonly unknown[],
    functionName extends ContractFunctionName<abi, 'pure' | 'view'>,
    const args extends ContractFunctionArgs<abi, 'pure' | 'view', functionName>,
  >(params: ReadContractParameters<abi, functionName, args>): Promise<ReadContractReturnType<abi, functionName, args>> {
    return this.publicClient.readContract<abi, functionName, args>(params);
  }

  getPublicClient(): PublicClient {
    return this.publicClient;
  }
}

/** The actions the model needs to work with Holdfast. Use with HoldfastWalletProvider. */
export class HoldfastActionProvider extends ActionProvider<HoldfastWalletProvider> {
  constructor() {
    super('holdfast', []);
  }

  supportsNetwork(network: Network): boolean {
    return network.protocolFamily === 'evm';
  }

  override getActions(walletProvider: HoldfastWalletProvider): Action[] {
    const client = walletProvider.holdfast;
    return [
      {
        name: 'holdfast_list_tasks',
        description:
          'The tasks the owner has given this agent that are still active: what each allows, what is left, and when it expires. When the mode is "required", every transaction must fit one of these tasks or Holdfast refuses it.',
        schema: z.object({}),
        invoke: async () => {
          const t = await client.tasks();
          if (t.mode === 'off') return 'Tasks are not used for this wallet; only the owner\'s policy applies.';
          if (t.tasks.length === 0) {
            return t.mode === 'required'
              ? 'No active tasks, so every transaction will be refused. Ask the user to give you a task for what they want done.'
              : 'No active tasks. Transactions within the policy still work; larger ones wait for the owner.';
          }
          const lines = t.tasks.map((x) => {
            const left = (x.remaining ?? []).filter(Boolean).join(', ');
            return `- "${x.task}" (id ${x.id}): ${x.uses - x.used} of ${x.uses} use(s) left${left ? `, ${left}` : ''}; expires ${x.expiresAt}.`;
          });
          return [`Mode: ${t.mode}. Active tasks:`, ...lines].join('\n');
        },
      },
      {
        name: 'holdfast_check_approval',
        description: 'Status of a request Holdfast sent to the owner: pending, broadcast (with the tx hash or signature), rejected, expired, failed or cancelled.',
        schema: z.object({ approvalId: z.string().describe('The approval id Holdfast returned when the request was held') }),
        invoke: async (args: { approvalId: string }) => {
          const s = await client.approvalStatus(args.approvalId);
          const message: Record<string, string> = {
            pending: 'Still waiting for the owner. Nothing has been sent.',
            processing: 'The owner approved it; it is being sent now.',
            broadcast: `Approved by the owner and sent. Result: ${s.result ?? ''}`,
            failed: `Approved, but sending failed: ${s.error ?? 'unknown error'}`,
            rejected: 'The owner rejected it. Nothing was sent, and the agent is frozen until the owner unfreezes it.',
            expired: 'The approval expired. Nothing was sent.',
            cancelled: `Cancelled: ${s.error ?? 'cancelled'}. Nothing was sent.`,
          };
          return message[s.status] ?? s.status;
        },
      },
    ];
  }
}

export const holdfastActionProvider = () => new HoldfastActionProvider();
