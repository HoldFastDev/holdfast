# Holdfast for GOAT

A [GOAT](https://github.com/goat-sdk/goat) EVM wallet client whose key is held by
[Holdfast](https://github.com/HoldFastDev/holdfast). Every transaction and signature a GOAT tool
asks for is checked against the owner's policy before it is signed, so every plugin the agent uses
is covered without changing it.

```bash
npm install @holdfastdev/goat @goat-sdk/core @goat-sdk/wallet-evm viem
```

```typescript
import { getOnChainTools } from '@goat-sdk/adapter-vercel-ai';
import { erc20, USDC } from '@goat-sdk/plugin-erc20';
import { holdfast } from '@holdfastdev/goat';
import { base } from 'viem/chains';

const wallet = await holdfast({
  url: 'http://127.0.0.1:8787/v1/rpc/treasury-bot', // the agent's Holdfast endpoint
  token: process.env.HOLDFAST_TOKEN, // if its policy sets authTokenSha256
  chain: base,
});

const tools = await getOnChainTools({ wallet, plugins: [erc20({ tokens: [USDC] })] });
```

Set up Holdfast and the agent's policy first: see the
[quick start](https://github.com/HoldFastDev/holdfast#quick-start).

## What the agent sees

| Holdfast's answer | What the tool gets |
| --- | --- |
| Allowed | The transaction hash or signature, as from any wallet client |
| Refused | An error saying why, that nothing was signed, and not to work around it |
| Sent to the owner | An error saying it is waiting for approval, with the approval id |

The wording is the same as Holdfast's [MCP tools](https://github.com/HoldFastDev/holdfast/blob/main/docs/mcp.md).
`wallet.holdfast` is the Holdfast client, for the agent's
[tasks](https://github.com/HoldFastDev/holdfast/blob/main/docs/mandates.md) and the owner's answers.

## What it won't do

`signMessage` works only for Sign-In with Ethereum on domains the owner allowed. Paymasters are
refused: Holdfast sends from the agent wallet itself. Reads (`read`, balances) go through the same
Holdfast endpoint, which passes them to its own node.

## License

[FSL-1.1-ALv2](https://github.com/HoldFastDev/holdfast/blob/main/LICENSE.md), like Holdfast.
