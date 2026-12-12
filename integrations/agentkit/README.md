# Holdfast for Coinbase AgentKit

A wallet provider for [AgentKit](https://github.com/coinbase/agentkit) whose key is held by
[Holdfast](https://github.com/HoldFastDev/holdfast). Every transaction and signature an AgentKit
action asks for is checked against the owner's policy before it is signed: transfers, swaps,
approvals, every action you already use, without changing any of them.

```bash
npm install @holdfastdev/agentkit @coinbase/agentkit viem zod
```

```typescript
import { AgentKit, erc20ActionProvider, walletActionProvider } from '@coinbase/agentkit';
import { HoldfastWalletProvider, holdfastActionProvider } from '@holdfastdev/agentkit';
import { base } from 'viem/chains';

const walletProvider = await HoldfastWalletProvider.configure({
  url: 'http://127.0.0.1:8787/v1/rpc/treasury-bot', // the agent's Holdfast endpoint
  token: process.env.HOLDFAST_TOKEN, // if its policy sets authTokenSha256
  chain: base,
});

const agentKit = await AgentKit.from({
  walletProvider,
  actionProviders: [walletActionProvider(), erc20ActionProvider(), holdfastActionProvider()],
});
```

Set up Holdfast and the agent's policy first: see the
[quick start](https://github.com/HoldFastDev/holdfast#quick-start).

## What the agent sees

| Holdfast's answer | What the action gets |
| --- | --- |
| Allowed | The transaction hash or signature, as from any wallet provider |
| Refused | An error saying why, that nothing was signed, and not to work around it |
| Sent to the owner | An error saying it is waiting for approval, with the approval id; or, with `approvalWaitMs`, the hash once the owner approves |

`holdfastActionProvider()` adds two actions: `holdfast_list_tasks`, the tasks the owner has given
the agent ([tasks](https://github.com/HoldFastDev/holdfast/blob/main/docs/mandates.md)), and
`holdfast_check_approval`, the owner's answer to a held request.

## What it won't do

`sign` (a raw hash) and `signTransaction` (signing without sending) always throw: either could
authorise something Holdfast never checked. `signMessage` works only for Sign-In with Ethereum on
domains the owner allowed. Contract deployments are refused.

Reads (`getBalance`, `readContract`, receipts) go through the same Holdfast endpoint, which passes
them to its own node.

## License

[FSL-1.1-ALv2](https://github.com/HoldFastDev/holdfast/blob/main/LICENSE.md), like Holdfast.
