/**
 * Holdfast for elizaOS.
 *
 * Gives an elizaOS agent a wallet whose key Holdfast holds: every transfer, contract call and
 * signature the agent asks for is checked against the owner's policy before it is signed. The
 * actions are Holdfast's MCP tools, so their wording and their answers (sent, refused, waiting for
 * the owner) are the same as for any MCP agent.
 *
 * Settings: HOLDFAST_URL (the agent's Holdfast endpoint) and, if its policy sets authTokenSha256,
 * HOLDFAST_TOKEN.
 */
import type { Action, ActionParameter, ActionResult, IAgentRuntime, Plugin, Provider } from '@elizaos/core';
import { createTools } from '@holdfastdev/holdfast/mcp';
import { HoldfastClient } from '@holdfastdev/holdfast/sdk';

type Tool = ReturnType<typeof createTools>[number];
type JsonSchemaProperty = { type?: string; description?: string };

const clients = new WeakMap<IAgentRuntime, { url: string; client: HoldfastClient }>();

/** The Holdfast client for this agent, from its settings; null if HOLDFAST_URL isn't set. */
export function holdfastClient(runtime: IAgentRuntime): HoldfastClient | null {
  const url = runtime.getSetting('HOLDFAST_URL');
  if (typeof url !== 'string' || url === '') return null;
  const cached = clients.get(runtime);
  if (cached?.url === url) return cached.client;
  const token = runtime.getSetting('HOLDFAST_TOKEN');
  const client = new HoldfastClient({ url, ...(typeof token === 'string' && token ? { token } : {}) });
  clients.set(runtime, { url, client });
  return client;
}

/** HOLDFAST_TRANSFER_TOKEN for transfer_token, and so on. */
const actionName = (tool: Tool) => `HOLDFAST_${tool.name.toUpperCase()}`;

function parametersOf(tool: Tool): ActionParameter[] {
  const schema = tool.inputSchema as { properties?: Record<string, JsonSchemaProperty>; required?: string[] };
  return Object.entries(schema.properties ?? {}).map(([name, p]) => ({
    name,
    description: p.description ?? name,
    required: (schema.required ?? []).includes(name),
    schema: { type: p.type === 'object' ? 'object' : 'string' } as ActionParameter['schema'],
  }));
}

function toAction(tool: Tool): Action {
  const name = actionName(tool);
  return {
    name,
    similes: [tool.name.toUpperCase()],
    description: tool.description,
    parameters: parametersOf(tool),
    validate: async (runtime) => holdfastClient(runtime) !== null,
    handler: async (runtime, _message, _state, options, callback): Promise<ActionResult> => {
      const client = holdfastClient(runtime);
      if (!client) return { success: false, text: 'Holdfast is not configured: set HOLDFAST_URL.', error: 'HOLDFAST_URL is not set' };
      // Built per call: the tools hold no state beyond the client.
      const run = createTools(client).find((t) => t.name === tool.name)!;
      let text: string;
      let ok: boolean;
      let data: Record<string, unknown> | undefined;
      try {
        const result = await run.run((options?.parameters ?? {}) as Record<string, unknown>);
        text = result.content.map((c) => c.text).join('\n');
        ok = result.isError !== true;
        data = result.structuredContent;
      } catch (err) {
        text = `Holdfast: ${err instanceof Error ? err.message : String(err)}`;
        ok = false;
      }
      await callback?.({ text, actions: [name] });
      return { success: ok, text, ...(data ? { data: data as ActionResult['data'] } : {}), ...(ok ? {} : { error: text }) };
    },
  };
}

/** The agent's address and tasks, for its prompt when the planner asks for them. */
export const holdfastWalletProvider: Provider = {
  name: 'HOLDFAST_WALLET',
  description: "The agent's wallet address and the tasks its owner has given it",
  dynamic: true,
  get: async (runtime) => {
    const client = holdfastClient(runtime);
    if (!client) return { text: '' };
    try {
      const [address, tasks] = await Promise.all([client.address(), client.tasks()]);
      const lines = [`Wallet ${address}. Its key is held by Holdfast, which checks every transaction against the owner's policy before signing it.`];
      if (tasks.mode !== 'off') {
        lines.push(
          tasks.tasks.length === 0
            ? `No active tasks from the owner${tasks.mode === 'required' ? ', so every transaction will be refused' : ''}.`
            : `Tasks from the owner: ${tasks.tasks.map((t) => `"${t.task}" (${t.uses - t.used} use(s) left)`).join('; ')}.`,
        );
      }
      return { text: lines.join(' '), values: { holdfastAddress: address, holdfastTaskMode: tasks.mode } };
    } catch (err) {
      return { text: `Holdfast is unreachable: ${err instanceof Error ? err.message : String(err)}` };
    }
  },
};

/** The plugin: one action per Holdfast tool, and the wallet provider. */
export const holdfastPlugin: Plugin = {
  name: 'holdfast',
  description: "A wallet whose every transaction is checked against the owner's policy before it is signed",
  // Only the tool definitions are needed here, not a live client.
  actions: createTools(new HoldfastClient({ url: 'http://holdfast.invalid/v1/rpc/definitions' })).map(toAction),
  providers: [holdfastWalletProvider],
};

export default holdfastPlugin;
