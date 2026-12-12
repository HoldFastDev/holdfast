/**
 * Holdfast for GOAT.
 *
 * A GOAT EVM wallet client whose key Holdfast holds: every transaction and signature a GOAT tool
 * asks for is checked against the owner's policy before it is signed, so every plugin the agent
 * uses (transfers, swaps, lending, anything) is covered without changing it. When Holdfast
 * refuses or sends a request to the owner, the tool gets an error that says so, in the same words
 * Holdfast's MCP server gives a model.
 */
import { EVMWalletClient, type EVMReadRequest, type EVMReadResult, type EVMTransaction, type EVMTypedData, type Token } from '@goat-sdk/wallet-evm';
import { describeOutcome } from '@holdfastdev/holdfast/mcp';
import { HoldfastClient, HoldfastError, type SendOutcome, type SignOutcome } from '@holdfastdev/holdfast/sdk';
import { createPublicClient, encodeFunctionData, getAddress, http, type Address, type Chain, type Hex, type PublicClient } from 'viem';

export interface HoldfastWalletClientConfig {
  /** The agent's Holdfast endpoint, e.g. http://127.0.0.1:8787/v1/rpc/treasury-bot */
  url: string;
  /** The agent's bearer token, if its policy sets authTokenSha256. */
  token?: string;
  /** The chain the agent's policy is for (from viem/chains). */
  chain: Chain;
  /** Passed to GOAT: the tokens its core tools know by ticker. */
  tokens?: Token[];
  /** Passed to GOAT: whether its core tools include sending the native coin. Default true. */
  enableSend?: boolean;
  /** For tests: a client and a public client to use instead of building them from `url`. */
  client?: HoldfastClient;
  publicClient?: PublicClient;
}

/** Raised when Holdfast does not sign or send. The message is written for the model to read. */
export class HoldfastRefusal extends HoldfastError {
  constructor(readonly outcome: Exclude<SendOutcome | SignOutcome, { status: 'sent' | 'signed' }>) {
    super(describeOutcome(outcome).content.map((c) => c.text).join('\n'));
  }
}

export class HoldfastWalletClient extends EVMWalletClient {
  private constructor(
    private readonly client: HoldfastClient,
    private readonly address: Address,
    private readonly chain: Chain,
    private readonly publicClient: PublicClient,
    options: Pick<HoldfastWalletClientConfig, 'tokens' | 'enableSend'>,
  ) {
    super({ ...(options.tokens ? { tokens: options.tokens } : {}), enableSend: options.enableSend ?? true });
  }

  /** Connects to Holdfast and reads the agent's address (Holdfast holds the key, the agent never does). */
  static async create(config: HoldfastWalletClientConfig): Promise<HoldfastWalletClient> {
    const client = config.client ?? new HoldfastClient({ url: config.url, ...(config.token ? { token: config.token } : {}) });
    // Reads go through Holdfast too: it forwards them to its own node.
    const publicClient =
      config.publicClient ??
      (createPublicClient({
        chain: config.chain,
        transport: http(config.url, config.token ? { fetchOptions: { headers: { authorization: `Bearer ${config.token}` } } } : {}),
      }) as PublicClient);
    return new HoldfastWalletClient(client, await client.address(), config.chain, publicClient, config);
  }

  /** The Holdfast client, for its tasks and approvals. */
  get holdfast(): HoldfastClient {
    return this.client;
  }

  getAddress(): string {
    return this.address;
  }

  getChain() {
    return { type: 'evm' as const, id: this.chain.id, nativeCurrency: this.chain.nativeCurrency };
  }

  async sendTransaction(transaction: EVMTransaction): Promise<{ hash: string }> {
    if (transaction.options?.paymaster) throw new HoldfastError('Holdfast sends from the agent wallet itself; paymasters are not supported');
    const data =
      transaction.data ??
      (transaction.abi && transaction.functionName
        ? encodeFunctionData({ abi: transaction.abi, functionName: transaction.functionName, args: transaction.args ?? [] })
        : undefined);
    const outcome = await this.client.sendTransaction({
      to: getAddress(transaction.to),
      ...(transaction.value !== undefined ? { value: transaction.value } : {}),
      ...(data ? { data } : {}),
    });
    if (outcome.status === 'sent') return { hash: outcome.hash };
    throw new HoldfastRefusal(outcome);
  }

  async signTypedData(data: EVMTypedData): Promise<{ signature: string }> {
    const outcome = await this.client.signTypedData(data);
    if (outcome.status === 'signed') return { signature: outcome.signature };
    throw new HoldfastRefusal(outcome);
  }

  /** Only Sign-In with Ethereum messages for domains the owner allowed are signed; Holdfast refuses the rest. */
  async signMessage(message: string): Promise<{ signature: string }> {
    const res = await this.client.call('personal_sign', [`0x${Buffer.from(message, 'utf8').toString('hex')}` as Hex, this.address]);
    if ('result' in res && typeof res.result === 'string') return { signature: res.result };
    throw new HoldfastError(`Refused by Holdfast: ${'error' in res ? res.error.message : 'no signature returned'}`);
  }

  async read(request: EVMReadRequest): Promise<EVMReadResult> {
    const value = await this.publicClient.readContract({
      address: getAddress(request.address),
      abi: request.abi,
      functionName: request.functionName,
      args: request.args ?? [],
    } as Parameters<PublicClient['readContract']>[0]);
    return { value };
  }

  async getNativeBalance(): Promise<bigint> {
    return this.publicClient.getBalance({ address: this.address });
  }
}

/** Connects to Holdfast: `const wallet = await holdfast({ url, chain })`. */
export const holdfast = (config: HoldfastWalletClientConfig) => HoldfastWalletClient.create(config);
