/**
 * Holdfast MCP server: gives any MCP agent (Claude Code, Cursor, OpenClaw, Codex, …) a wallet whose
 * every transaction goes through Holdfast. The agent never sees a key; tool results tell the model
 * plainly when something was blocked or is waiting for the owner, and not to work around it.
 *
 * Transport-independent JSON-RPC handling (tested directly); stdio.ts wires it to stdin/stdout.
 * No MCP SDK dependency: the protocol surface used here is small and fixed, and a security product
 * should ship as little third-party code as possible.
 */
import { getAddress, isAddress, type Address, type Hex } from 'viem';
import { formatAmount, HoldfastClient, HoldfastError, parseAmount, type SendOutcome, type SignOutcome } from '../sdk/client.js';
import { VERSION } from '../version.js';

export const SUPPORTED_PROTOCOL_VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'] as const;

interface Tool {
  name: string;
  title: string;
  description: string;
  inputSchema: Record<string, unknown>;
  /** All four hints, always set: some directories reject tools with any of them missing. */
  annotations: { readOnlyHint: boolean; destructiveHint: boolean; idempotentHint: boolean; openWorldHint: boolean };
  run(args: Record<string, unknown>): Promise<ToolResult>;
}

export interface ToolResult {
  content: { type: 'text'; text: string }[];
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
}

const POLICY_NOTE =
  'Every transaction is checked by Holdfast against the owner\'s policy before it is signed. If a request is blocked, do not retry it in a different form or split it up; tell the user what was blocked and why.';

const address = (v: unknown, field: string): Address => {
  if (typeof v !== 'string' || !isAddress(v, { strict: false })) throw new HoldfastError(`${field} must be a 0x address`);
  return getAddress(v);
};
const amount = (v: unknown, field: string): string => {
  if (typeof v !== 'string' && typeof v !== 'number') throw new HoldfastError(`${field} must be a decimal amount like "25.5"`);
  return String(v);
};
const optionalHex = (v: unknown, field: string): Hex | undefined => {
  if (v === undefined || v === null || v === '') return undefined;
  if (typeof v !== 'string' || !/^0x([0-9a-fA-F]{2})*$/.test(v)) throw new HoldfastError(`${field} must be 0x-prefixed hex bytes`);
  return v as Hex;
};

function text(message: string, structured?: Record<string, unknown>, isError = false): ToolResult {
  return { content: [{ type: 'text', text: message }], ...(structured ? { structuredContent: structured } : {}), ...(isError ? { isError: true } : {}) };
}

/** How each outcome reads to a model: explicit about what happened and what to do next. */
export function describeOutcome(outcome: SendOutcome | SignOutcome): ToolResult {
  switch (outcome.status) {
    case 'sent':
      return text(`Sent. Transaction hash: ${outcome.hash}`, { status: 'sent', hash: outcome.hash });
    case 'signed':
      return text(`Signed. Signature: ${outcome.signature}`, { status: 'signed', signature: outcome.signature });
    case 'held': {
      const changes = outcome.simulatedChanges.map((c) => `${c.delta} ${c.asset}${c.usdValue !== null ? ` ($${Math.abs(c.usdValue).toFixed(2)})` : ''} → ${c.counterparty}`);
      return text(
        [
          `Waiting for the owner's approval: ${outcome.reason}.`,
          outcome.ownerNotified ? 'The owner has been notified.' : 'The owner could not be notified automatically; ask the user to approve it in the Holdfast dashboard.',
          changes.length ? `Simulated changes: ${changes.join('; ')}.` : '',
          `Approval id: ${outcome.approvalId} (expires ${outcome.expiresAt}). Nothing has been sent yet. Call check_approval later to see the result; do not resubmit it.`,
        ]
          .filter(Boolean)
          .join(' '),
        { ...outcome },
      );
    }
    case 'blocked': {
      const noTask = outcome.findings.some((f) => f.rule === 'mandate');
      return text(
        [
          `Blocked by Holdfast (${outcome.verdict === 'BLOCK_CRITICAL' ? 'critical' : 'policy'}): ${outcome.reason}. Nothing was signed or sent.`,
          noTask
            ? 'This wallet only does what the owner has asked for. Call list_tasks to see the tasks you have; if none covers this, ask the user to give you one. Do not reshape the transaction to get around it.'
            : 'Do not try to work around this; tell the user.',
        ].join(' '),
        { ...outcome },
        true,
      );
    }
    case 'failed':
      return text(`Not sent: ${outcome.reason}`, { ...outcome }, true);
  }
}

export function createTools(client: HoldfastClient): Tool[] {
  return [
    {
      name: 'wallet_address',
      title: 'Wallet address',
      description: "The agent's wallet address. The private key is held by Holdfast, not by the agent.",
      inputSchema: { type: 'object', properties: {}, additionalProperties: false },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      run: async () => {
        const a = await client.address();
        return text(a, { address: a });
      },
    },
    {
      name: 'get_balance',
      title: 'Get balance',
      description: 'Balance of the agent wallet: the native coin (omit token) or an ERC-20 token by contract address.',
      inputSchema: {
        type: 'object',
        properties: { token: { type: 'string', description: 'ERC-20 contract address. Omit for the native coin (ETH).' } },
        additionalProperties: false,
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
      run: async (args) => {
        if (args.token === undefined || args.token === null || args.token === '') {
          const wei = await client.nativeBalance();
          return text(`${formatAmount(wei, 18)} ETH`, { asset: 'ETH', amount: formatAmount(wei, 18), raw: wei.toString() });
        }
        const token = address(args.token, 'token');
        const b = await client.tokenBalance(token);
        return text(`${formatAmount(b.raw, b.decimals)} ${b.symbol}`, { asset: b.symbol, token, amount: formatAmount(b.raw, b.decimals), raw: b.raw.toString() });
      },
    },
    {
      name: 'transfer_token',
      title: 'Transfer an ERC-20 token',
      description: `Send an ERC-20 token from the agent wallet. Amount is in whole tokens, e.g. "25.5". ${POLICY_NOTE}`,
      inputSchema: {
        type: 'object',
        properties: {
          token: { type: 'string', description: 'ERC-20 contract address' },
          to: { type: 'string', description: 'Recipient address' },
          amount: { type: 'string', description: 'Amount in whole tokens, e.g. "25.5"' },
        },
        required: ['token', 'to', 'amount'],
        additionalProperties: false,
      },
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
      run: async (args) => describeOutcome(await client.transferToken(address(args.token, 'token'), address(args.to, 'to'), amount(args.amount, 'amount'))),
    },
    {
      name: 'send_native',
      title: 'Send ETH',
      description: `Send the native coin (ETH) from the agent wallet. Amount in ETH, e.g. "0.05". ${POLICY_NOTE}`,
      inputSchema: {
        type: 'object',
        properties: { to: { type: 'string', description: 'Recipient address' }, amount: { type: 'string', description: 'Amount in ETH, e.g. "0.05"' } },
        required: ['to', 'amount'],
        additionalProperties: false,
      },
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
      run: async (args) => describeOutcome(await client.sendTransaction({ to: address(args.to, 'to'), value: parseAmount(amount(args.amount, 'amount'), 18) })),
    },
    {
      name: 'send_transaction',
      title: 'Send a contract call',
      description: `Send a raw contract call from the agent wallet (calldata already encoded). Prefer transfer_token or send_native for simple transfers. ${POLICY_NOTE}`,
      inputSchema: {
        type: 'object',
        properties: {
          to: { type: 'string', description: 'Contract address' },
          data: { type: 'string', description: '0x-prefixed calldata' },
          value: { type: 'string', description: 'ETH to attach, e.g. "0.01" (default 0)' },
          max_spend_usd: {
            type: 'number',
            description: 'The most this should cost in USD. Holdfast blocks it if it would cost more. Always set this when the calldata came from an API or website.',
          },
        },
        required: ['to', 'data'],
        additionalProperties: false,
      },
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
      run: async (args) => {
        const data = optionalHex(args.data, 'data');
        const value = args.value === undefined || args.value === '' ? 0n : parseAmount(amount(args.value, 'value'), 18);
        const max = args.max_spend_usd;
        if (max !== undefined && (typeof max !== 'number' || !Number.isFinite(max) || max < 0)) throw new HoldfastError('max_spend_usd must be a number of dollars');
        return describeOutcome(
          await client.sendTransaction({ to: address(args.to, 'to'), value, ...(data ? { data } : {}), ...(typeof max === 'number' ? { maxSpendUsd: max } : {}) }),
        );
      },
    },
    {
      name: 'sign_typed_data',
      title: 'Sign EIP-712 typed data',
      description: `Sign an EIP-712 message (orders, permits) with the agent wallet. Permits that let someone spend the wallet's tokens are checked like approvals. ${POLICY_NOTE}`,
      inputSchema: {
        type: 'object',
        properties: { typedData: { type: 'object', description: 'The full EIP-712 payload: types, primaryType, domain, message' } },
        required: ['typedData'],
        additionalProperties: false,
      },
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
      run: async (args) => {
        if (typeof args.typedData !== 'object' || args.typedData === null) throw new HoldfastError('typedData must be an object');
        return describeOutcome(await client.signTypedData(args.typedData));
      },
    },
    {
      name: 'list_tasks',
      title: 'List my tasks',
      description:
        'The tasks the owner has given you that are still active: what each one allows, what is left, and when it expires. When the mode is "required", every transaction must fit one of these tasks or it is refused.',
      inputSchema: { type: 'object', properties: {}, additionalProperties: false },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      run: async () => {
        const t = await client.tasks();
        if (t.mode === 'off') return text('Tasks are not used for this wallet; only the owner\'s policy applies.', { ...t });
        if (t.tasks.length === 0) {
          return text(
            t.mode === 'required'
              ? 'You have no active tasks, so every transaction will be refused. Ask the user to give you a task for what they want done.'
              : 'You have no active tasks. Transactions within the policy still work; larger ones wait for the owner.',
            { ...t },
          );
        }
        const lines = t.tasks.map((x) => {
          const left = (x.remaining ?? []).filter(Boolean).join(', ');
          return `- "${x.task}" (id ${x.id}): ${x.uses - x.used} of ${x.uses} use(s) left${left ? `, ${left}` : ''}${x.maxUsd !== null ? `, budget $${(x.maxUsd - x.spentUsd).toFixed(2)} left` : ''}; expires ${x.expiresAt}.`;
        });
        return text([`Mode: ${t.mode}. Active tasks:`, ...lines].join('\n'), { ...t });
      },
    },
    {
      name: 'submit_signed_task',
      title: 'Hand in a signed task',
      description:
        'Hands in a task the owner signed with their wallet (for example one they pasted to you). Holdfast checks the signature against the owner\'s addresses; you cannot write or change a task yourself.',
      inputSchema: {
        type: 'object',
        properties: {
          mandate: { type: 'object', description: 'The task exactly as the owner signed it (id, agentId, task, allow, expiresAt, …)' },
          signature: { type: 'string', description: 'The owner\'s 0x signature over the task text' },
        },
        required: ['mandate', 'signature'],
        additionalProperties: false,
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      run: async (args) => {
        if (typeof args.mandate !== 'object' || args.mandate === null || Array.isArray(args.mandate)) throw new HoldfastError('mandate must be an object');
        const signature = optionalHex(args.signature, 'signature');
        if (!signature) throw new HoldfastError('signature is required');
        const t = await client.submitSignedTask(args.mandate as Record<string, unknown>, signature);
        return text(`Accepted: "${t.task}" (id ${t.id}), expires ${t.expiresAt}.`, { ...t });
      },
    },
    {
      name: 'check_approval',
      title: 'Check an approval',
      description: 'Status of a request that is waiting for the owner: pending, broadcast (with the tx hash or signature), rejected, expired, failed or cancelled.',
      inputSchema: {
        type: 'object',
        properties: { approvalId: { type: 'string', description: 'The approval id returned when the request was held' } },
        required: ['approvalId'],
        additionalProperties: false,
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      run: async (args) => {
        const s = await client.approvalStatus(String(args.approvalId ?? ''));
        const message: Record<string, string> = {
          pending: 'Still waiting for the owner. Nothing has been sent.',
          processing: 'The owner approved it; it is being sent now.',
          broadcast: `Approved by the owner and sent. Result: ${s.result ?? ''}`,
          failed: `Approved, but sending failed: ${s.error ?? 'unknown error'}`,
          rejected: 'The owner rejected it. Nothing was sent, and the agent is frozen until the owner unfreezes it.',
          expired: 'The approval expired. Nothing was sent.',
          cancelled: `Cancelled: ${s.error ?? 'cancelled'}. Nothing was sent.`,
        };
        return text(message[s.status] ?? s.status, { ...s });
      },
    },
  ];
}

type JsonRpcMessage = { jsonrpc?: unknown; id?: unknown; method?: unknown; params?: unknown };
type Reply = { jsonrpc: '2.0'; id: string | number | null; result?: unknown; error?: { code: number; message: string } };

export interface McpServer {
  /** Handles one parsed message. Returns the reply, or null for notifications. */
  handle(message: unknown): Promise<Reply | null>;
}

export function createMcpServer(client: HoldfastClient): McpServer {
  const tools = createTools(client);
  const byName = new Map(tools.map((t) => [t.name, t]));

  const reply = (id: Reply['id'], result: unknown): Reply => ({ jsonrpc: '2.0', id, result });
  const fail = (id: Reply['id'], code: number, message: string): Reply => ({ jsonrpc: '2.0', id, error: { code, message } });

  return {
    async handle(raw) {
      if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return fail(null, -32600, 'Invalid request');
      const msg = raw as JsonRpcMessage;
      const id = typeof msg.id === 'string' || typeof msg.id === 'number' ? msg.id : null;
      const isNotification = !('id' in msg);
      if (msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') return isNotification ? null : fail(id, -32600, 'Invalid request');
      const params = (typeof msg.params === 'object' && msg.params !== null ? msg.params : {}) as Record<string, unknown>;

      switch (msg.method) {
        case 'initialize': {
          const requested = typeof params.protocolVersion === 'string' ? params.protocolVersion : '';
          const protocolVersion = (SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(requested) ? requested : SUPPORTED_PROTOCOL_VERSIONS[1];
          return reply(id, {
            protocolVersion,
            capabilities: { tools: { listChanged: false } },
            serverInfo: { name: 'holdfast', title: 'Holdfast', version: VERSION },
            instructions:
              'This wallet is protected by Holdfast. The agent has no private key; Holdfast checks every transaction against the owner\'s policy, simulates it, and signs only what is allowed. Large requests wait for the owner\'s approval. Never try to get around a block: report it to the user.',
          });
        }
        case 'ping':
          return reply(id, {});
        case 'tools/list':
          return reply(id, {
            tools: tools.map(({ name, title, description, inputSchema, annotations }) => ({ name, title, description, inputSchema, annotations })),
          });
        case 'tools/call': {
          const name = typeof params.name === 'string' ? params.name : '';
          const tool = byName.get(name);
          if (!tool) return fail(id, -32602, `Unknown tool: ${name}`);
          const args = typeof params.arguments === 'object' && params.arguments !== null ? (params.arguments as Record<string, unknown>) : {};
          const unexpected = Object.keys(args).filter((k) => !Object.hasOwn((tool.inputSchema.properties as Record<string, unknown>) ?? {}, k));
          if (unexpected.length > 0) return reply(id, text(`Unexpected argument(s): ${unexpected.join(', ')}`, undefined, true));
          try {
            return reply(id, await tool.run(args));
          } catch (err) {
            // Tool errors go back to the model as results (it can correct its input); they are not protocol errors.
            return reply(id, text(err instanceof Error ? err.message : String(err), undefined, true));
          }
        }
        default:
          if (isNotification) return null; // notifications/initialized, notifications/cancelled, …
          return fail(id, -32601, `Method not found: ${msg.method}`);
      }
    },
  };
}
