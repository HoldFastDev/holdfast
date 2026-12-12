# Holdfast for elizaOS

Gives an [elizaOS](https://github.com/elizaOS/eliza) agent a wallet whose key is held by
[Holdfast](https://github.com/HoldFastDev/holdfast). Every transfer, contract call and signature the
agent asks for is checked against the owner's policy before it is signed; the agent never holds the
key.

```bash
npm install @holdfastdev/plugin-holdfast
```

```typescript
import { holdfastPlugin } from '@holdfastdev/plugin-holdfast';

export const character = {
  name: 'Treasurer',
  plugins: [holdfastPlugin],
  settings: {
    HOLDFAST_URL: 'http://127.0.0.1:8787/v1/rpc/treasury-bot',
    secrets: { HOLDFAST_TOKEN: process.env.HOLDFAST_TOKEN }, // if the policy sets authTokenSha256
  },
};
```

Set up Holdfast and the agent's policy first: see the
[quick start](https://github.com/HoldFastDev/holdfast#quick-start).

## Actions

The actions are Holdfast's [MCP tools](https://github.com/HoldFastDev/holdfast/blob/main/docs/mcp.md),
so their wording and answers are the same as for any MCP agent:

| Action | Does |
| --- | --- |
| `HOLDFAST_WALLET_ADDRESS` | The agent's address |
| `HOLDFAST_GET_BALANCE` | ETH or token balance |
| `HOLDFAST_TRANSFER_TOKEN` | Send an ERC-20 token |
| `HOLDFAST_SEND_NATIVE` | Send ETH |
| `HOLDFAST_SEND_TRANSACTION` | Send an encoded contract call |
| `HOLDFAST_SIGN_TYPED_DATA` | Sign EIP-712 typed data |
| `HOLDFAST_LIST_TASKS` | The tasks the owner has given the agent ([tasks](https://github.com/HoldFastDev/holdfast/blob/main/docs/mandates.md)) |
| `HOLDFAST_SUBMIT_SIGNED_TASK` | Hand in a task the owner signed |
| `HOLDFAST_CHECK_APPROVAL` | The owner's answer to a held request |

A refused request comes back as a failed action, with the reason and an instruction not to work
around it. A request sent to the owner for approval comes back with its approval id.

The `HOLDFAST_WALLET` provider gives the agent its address and its tasks when the planner asks for
them.

## License

[FSL-1.1-ALv2](https://github.com/HoldFastDev/holdfast/blob/main/LICENSE.md), like Holdfast.
