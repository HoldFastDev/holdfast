# Connecting MCP agents

`holdfast-mcp` gives an MCP client (Claude Code, Cursor, Claude Desktop, or any agent that runs
stdio MCP servers) a wallet whose every transaction goes through Holdfast. The agent gets tools,
not a key: the key stays in Holdfast, and so does the decision about what gets signed.

## Before you start

These commands pin the published 0.18.0-rc.4 preview. The risk calculator runs offline in the candidate CLI and is not an MCP tool. Use a disposable sandbox. Read the [migration guide](operations.md) before opening an existing ledger.

1. Holdfast is running for the agent: `npx -y @holdfastdev/holdfast@0.18.0-rc.4 init`, then `start`. See the
   [README](../README.md#quick-start).
2. Run the stdio server with `npx -y @holdfastdev/holdfast@0.18.0-rc.4`. From a checkout, `npm run build` and `node dist/mcp/stdio.js` work too.

The server reads two environment variables:

| Variable | |
| --- | --- |
| `HOLDFAST_URL` | The agent's endpoint, e.g. `http://127.0.0.1:8787/v1/rpc/my-agent`. Required. |
| `HOLDFAST_TOKEN` | The agent's bearer token, if its policy sets `authTokenSha256`. It is sent only to `HOLDFAST_URL`, as the `Authorization` header, and never shown to the model. |

## Claude Code

**Trying the demo?** `demo/mcp.json` points at the demo agent. Copy it to `.mcp.json` in the
project folder (`cp demo/mcp.json .mcp.json`, or `Copy-Item demo\mcp.json .mcp.json` in
PowerShell), run `npm run build`, then start `claude` in the project folder and approve the
`holdfast` server when asked. Set `HOLDFAST_URL` to use another agent.

For your own agent:

```bash
claude mcp add --env HOLDFAST_URL=http://127.0.0.1:8787/v1/rpc/my-agent --transport stdio holdfast \
  -- npx -y @holdfastdev/holdfast@0.18.0-rc.4
```

`holdfast init` gives every agent a token: pass it as `--env HOLDFAST_TOKEN=…`. Add `--scope project` to share the setup
through `.mcp.json`. In a shared file, reference the token as `${HOLDFAST_TOKEN}` instead of
writing it in.

## Cursor, Claude Desktop and other clients

Clients configured with an `mcpServers` JSON file (Cursor's `.cursor/mcp.json`, Claude Desktop's
`claude_desktop_config.json`, and most others) take the same entry:

```json
{
  "mcpServers": {
    "holdfast": {
      "command": "npx",
      "args": ["-y", "@holdfastdev/holdfast@0.18.0-rc.4"],
      "env": {
        "HOLDFAST_URL": "http://127.0.0.1:8787/v1/rpc/my-agent",
        "HOLDFAST_TOKEN": "…"
      }
    }
  }
}
```

Restart the client after editing the file.

## Tools

| Tool | Does | Changes anything |
| --- | --- | --- |
| `wallet_address` | The agent's address | No |
| `get_balance` | ETH, or an ERC-20 balance by token address | No |
| `transfer_token` | Send an ERC-20 amount in whole tokens (`"25.5"`) | Yes |
| `send_native` | Send ETH (`"0.05"`) | Yes |
| `send_transaction` | A contract call with encoded calldata | Yes |
| `sign_typed_data` | Sign an EIP-712 message (orders, permits) | Yes |
| `list_tasks` | The tasks the owner has given the agent, and what is left of each ([tasks](mandates.md)) | No |
| `submit_signed_task` | Hand in a task the owner signed | Adds the task, if the signature is the owner's |
| `check_approval` | Status of a request waiting for the owner | No |

Every tool sets all four MCP behaviour hints. Write tools are marked destructive, so clients that
ask before running such tools will ask.
Amounts are parsed exactly from decimal strings; there is no floating point anywhere between the
model and the signature.

## What the model is told

Every write ends in one of four outcomes, and the tool result says which in plain words:

- **Sent:** the transaction hash.
- **Waiting for the owner:** the reason, the simulated balance changes, the approval id and when
  it expires, and that nothing has been sent yet. The model is told to check back with
  `check_approval` and not to resubmit.
- **Blocked:** the policy reason, marked as an error, with an instruction not to work around it
  and to tell the user. A frozen agent gets this for every request.
- **Failed:** anything else, such as a malformed request, with the reason.

The server also sends these rules as MCP `instructions` when the client connects.

## Security notes

- The agent's process never sees a private key, and no tool can read one: the worst a hijacked
  model can do through these tools is ask, and Holdfast decides.
- `HOLDFAST_TOKEN` is removed from the server's environment as soon as the client is created.
- Protocol messages go to stdout only; logs go to stderr.
- The server adds no dependencies of its own: it is the SDK (`src/sdk/client.ts`) plus a small
  JSON-RPC loop, so the code between the model and Holdfast is short enough to read in one sitting.
