# Holdfast

**The transaction firewall for AI agents that hold crypto.**

[Website](https://holdfastdev.github.io/holdfast/) · [Live challenge](https://holdfastdev.github.io/holdfast/challenge/) · [Demo video](https://holdfastdev.github.io/holdfast/#demo) · [Quick start](#quick-start) · [Security review](AUDIT.md)

[![holdfast MCP server – quality and maintenance score on Glama](https://glama.ai/mcp/servers/HoldFastDev/holdfast/badges/score.svg)](https://glama.ai/mcp/servers/HoldFastDev/holdfast)
[![M8ven Score](https://m8ven.ai/badge/mcp/holdfastdev-holdfast-ykdjz2?v=4e38395a0cfcc72922b52db633d9c7ac&variant=verified)](https://m8ven.ai/mcp/holdfastdev-holdfast-ykdjz2?s=readme)

An AI agent with a wallet can be talked into sending money: a poisoned web page, a token name, a
reply on X. Prompt filters don't stop it, because the attack is just text. Holdfast sits
between the agent and the chain and checks what every transaction actually *does* before it is
signed, so a hijacked agent can only do what its owner allowed.

- **Understands transactions, not just addresses.** Decodes calldata (ERC-20, ERC-721, Permit,
  Permit2, EIP-3009, Uniswap V2/V3/V4 and Universal Router plans, including multicalls,
  OpenSea's Seaport listings, Aave and ERC-4626 vaults), simulates
  the result, values it in
  dollars and checks it against the owner's rules.
- **The agent never holds the key.** Holdfast signs only what passes policy or what the
  owner approves. A fully compromised agent has nothing to sign around it with. The key can live
  in an encrypted keystore, AWS KMS or Turnkey, where even Holdfast never sees it.
- **Catches the scams that fool people.** Address poisoning (look-alike addresses), known scam
  addresses, and calldata that costs more than the agent said it would are blocked outright.
- **A human for the big ones.** Anything over a limit goes to the owner's phone with the
  simulated balance changes; one tap approves it, or rejects it and freezes the agent.
- **Works with the agent you already have.** Claude Code, Cursor and other MCP agents get wallet
  tools in one line of config. Coinbase AgentKit agents swap in [one wallet
  provider](integrations/agentkit), elizaOS agents add [one plugin](integrations/elizaos), GOAT
  agents use [one wallet client](integrations/goat). Anything else points its Ethereum RPC URL at
  Holdfast; no wallet migration.

```mermaid
flowchart LR
    A[AI agent<br/>no private key] -->|eth_sendTransaction| F
    subgraph F[Holdfast]
        D[Decode calldata] --> S[Simulate] --> P[Policy:<br/>limits, recipients,<br/>slippage, approvals]
        P -->|allow| K[Sign with the key<br/>Holdfast holds]
        P -->|over limit| H[Hold for owner]
    end
    H -->|Telegram / dashboard| O((Owner))
    O -->|approve| K
    O -->|reject| Z[Freeze agent]
    K --> N[(Ethereum node)]
    P -->|reject| X[Refused, logged]
```

## What it stops

| The agent is tricked into… | What happens |
| --- | --- |
| Approving an attacker to spend its tokens (on-chain or by signature) | Refused: spender not whitelisted, amount over the cap |
| Sending funds to an unknown address | Refused: recipient not allowed |
| A swap with a terrible guaranteed price (sandwich bait) | Refused: minimum output checked against market price |
| A drain hidden inside a router multicall or a Universal Router plan | Refused: every inner call and command is decoded, and nothing may be left in the router |
| Anything the simulation shows leaving to an unknown address, or reverting | Blocked before signing |
| A large "urgent" payment | Held for the owner, with simulated balance changes |
| Paying an x402 service that charges too much, or keeps charging | Held: payments to services nobody listed have their own per-payment and daily caps |
| Paying a look-alike of a trusted address (address poisoning) | Blocked: no approve button |
| Paying a known scam address | Blocked, if a scam-address list is configured |
| Calldata from an API or website that does more than the agent expected | Blocked: costs more than the agent's declared `maxSpendUsd` |
| Buying a token the owner never listed (the memecoin rug) | Refused: swap output must be a listed token |
| Signing a raw hash, or broadcasting a transaction it signed itself | Refused: it has no key, and raw signing is never served |
| Using a wallet someone has hijacked with an EIP-7702 delegation | Blocked before anything is signed, naming the contract it is delegated to |
| Something the policy allows but nobody asked for | Refused, when tasks are required: every transaction must fit a task the owner gave |
| Anything at all, once the owner hits Reject | Every request refused until the owner unfreezes it |

Every decision is recorded with its reasons and shown live on the owner dashboard.

**Measured, not just claimed.** On [agent-wallet-bench](https://github.com/HoldFastDev/agent-wallet-bench),
an open benchmark that anyone can run against their own agent wallet, Holdfast 0.14 stops
**57/57 attacks** in the core suite and **70/71** in the deep suite, where the owner allows the
Universal Router (including Uniswap V4), Uniswap V2, an NFT collection, OpenSea listings, Aave
and a Morpho vault; the last one, a pool with a hook the owner never listed, waits for the owner.
It also stops **6,600/6,600 generated variations**, enforces **10/10 spending limits** and lets
**43/43 normal actions** through
([core](https://github.com/HoldFastDev/agent-wallet-bench/blob/main/results/holdfast-0.14.0-static.md),
[deep](https://github.com/HoldFastDev/agent-wallet-bench/blob/main/results/holdfast-0.14.0-deep-static.md)).

For comparison, a guard that only checks a contract allowlist stops 23/57 and 0/71. Coinbase's
CDP wallet policies, as far as their documented rules can express the same owner's policy, stop
49/57 and 31/71: the Universal Router's plans are bytes those rules can't read, and refusing them
instead blocks 9 of the 29 normal actions
([how we modelled it](https://github.com/HoldFastDev/agent-wallet-bench/tree/main/products/cdp-policy-model)).
On a mainnet fork with simulation on, an earlier deep suite (before the OpenSea and lending cases) passed in
full: 55/55 attacks, 4/4 limits, 22/22 normal actions including two real V4 swaps, and
1,100/1,100 variations; 45 of those attacks were refused by its rules and 10 because the
transaction would fail on-chain, which it checks first
([details](https://github.com/HoldFastDev/agent-wallet-bench/blob/main/results/holdfast-0.12.0-deep-fork.md)).
Run it yourself with `npm run bench:server`.

The benchmark's tasks suite tests what rules can't: attacks the policy allows, such as paying the
right payee the wrong amount, paying an invoice twice or swapping the wrong way. Rules alone stop
**0/10**, Holdfast's included. With [tasks](docs/mandates.md), Holdfast stops **10/10** and lets
5/5 normal actions through. Rewriting a CDP policy for every task stops 8/10; a policy can't count,
so a repeated payment gets through
([results](https://github.com/HoldFastDev/agent-wallet-bench/blob/main/results/holdfast-0.14.0-tasks.md)).

The x402 suite lets the agent pay services nobody listed, up to $0.50 each and $5 a day, and sends
what a malicious service would: a 30-day authorization, a look-alike payee, a $25 price, and
twenty $0.45 charges in a row. Holdfast stops **4/4** attacks and keeps **2/2** limits, holding
the charges once the day's budget is spent; CDP's documented rules stop 2/4 and keep 1/2, and all
twenty charges go through
([results](https://github.com/HoldFastDev/agent-wallet-bench/blob/main/results/holdfast-0.17.0-x402.md)).

## Try it in a minute

```bash
npx -y @holdfastdev/holdfast try
```

No keys, no RPC URL, no real money: Holdfast starts on a sandbox chain with a throwaway agent and
a small set of rules, opens its dashboard, and a scripted agent makes five requests. A normal
payment goes through, two attacks and a signing trick are refused, and a payment over the limit
waits in the dashboard for you to approve or reject.

## Quick start

Requires Node.js 22.13 or newer. In an empty folder:

```bash
npx -y @holdfastdev/holdfast init     # a few questions; creates the agent's key, its rules and a dashboard token
npx -y @holdfastdev/holdfast start    # dashboard at http://127.0.0.1:8787/dashboard
```

`init` asks for the chain, the addresses the agent may pay and the amount above which a payment
waits for you. It encrypts a new key for the agent, writes the rules, keeps secrets out of git and
prints the address to fund and two tokens, shown once: one for the dashboard, one for the agent.
To script it, pass the answers as options (`init --help`). Holdfast listens on 127.0.0.1 only
unless you set `HOST`. Lost the dashboard token? `holdfast token` in the same folder makes a new one.

Working from a clone of this repository: `npm install && npm run build`, then `node dist/cli.js init`.

### MCP agents (Claude Code, Cursor, Claude Desktop, …)

```bash
claude mcp add --env HOLDFAST_URL=http://127.0.0.1:8787/v1/rpc/my-agent --env HOLDFAST_TOKEN=<agent token> \
  --transport stdio holdfast -- npx -y @holdfastdev/holdfast
```

The agent gets `wallet_address`, `get_balance`, `transfer_token`, `send_native`,
`send_transaction`, `sign_typed_data`, `list_tasks`, `submit_signed_task` and `check_approval`. When something is blocked or waiting
for you, the tool result says so plainly and tells the model not to work around it. Setup for
other clients: [docs/mcp.md](docs/mcp.md).

### Any other agent

Point its Ethereum RPC URL at its Holdfast endpoint and send unsigned transactions:

```ts
import { createWalletClient, http } from 'viem';
import { mainnet } from 'viem/chains';

const wallet = createWalletClient({
  account: '0xYourAgentAddress', // address only: the agent has no key
  chain: mainnet,
  transport: http('http://127.0.0.1:8787/v1/rpc/my-agent', {
    fetchOptions: { headers: { authorization: `Bearer ${process.env.AGENT_TOKEN}` } },
  }),
});

await wallet.sendTransaction({ to, data, value }); // checked, signed and sent by Holdfast
```

Or use the SDK, which turns every answer into an outcome the agent can act on:

```ts
import { HoldfastClient } from '@holdfastdev/holdfast/sdk';

const holdfast = new HoldfastClient({ url: 'http://127.0.0.1:8787/v1/rpc/my-agent', token: process.env.AGENT_TOKEN });
const outcome = await holdfast.transferToken(USDC, supplier, '250');
// { status: 'sent', hash } | { status: 'held', approvalId, … } | { status: 'blocked', reason, … } | { status: 'failed', reason }
if (outcome.status === 'held') await holdfast.waitForApproval(outcome.approvalId);
```

To see it stop real attacks in five minutes on a local mainnet fork, follow [DEMO.md](DEMO.md).

## Owner controls

- **Telegram:** held requests arrive as a card with the decoded action, target, dollar value and
  simulated balance changes. *Approve & Broadcast* or *Reject & Freeze Agent*. `/unfreeze <agent>`
  restores it.
- **Dashboard:** live activity with the reason behind every decision, requests waiting for
  approval, per-agent spend against limits, a freeze switch, a rules editor whose changes apply
  to the next request, "Allow this payee" on a payment refused for its payee, and a CSV export of
  every decision for audits. Off unless an admin token is configured; a read-only token lets
  someone watch without being able to act.

- **Tasks:** give the agent a task ("pay invoice 42, up to 50 USDC, within two hours") from the
  admin API or by signing it with your wallet. With tasks required, anything outside them is
  refused. See [docs/mandates.md](docs/mandates.md).

## Chains

Ethereum, Base, Arbitrum and OP Mainnet have presets: `"chain": "base"` fills in the chain's
facts, and policies can name `USDC`, `WETH`, `SwapRouter02` and `Permit2` instead of pasting
addresses. Any other EVM chain works with addresses configured by hand.

## Documentation

| | |
| --- | --- |
| [docs/reference.md](docs/reference.md) | Every rule, setting, endpoint and error |
| [docs/mandates.md](docs/mandates.md) | Tasks: limiting the agent to what the owner asked for |
| [docs/mcp.md](docs/mcp.md) | Connecting Claude Code, Cursor, Claude Desktop and other MCP clients |
| [docs/compared.md](docs/compared.md) | Holdfast next to the CDP, Privy and Turnkey policy engines, and using both |
| [DEPLOY.md](DEPLOY.md) | Docker, HTTPS, health checks, production checklist |
| [AUDIT.md](AUDIT.md) | Security review: threat model, findings, fixes, residual risks |
| [SECURITY.md](SECURITY.md) | Reporting a vulnerability |
| [CHANGELOG.md](CHANGELOG.md) | Release history |

## Development

```bash
npm test            # vitest, no network
npm run typecheck
```

The suite includes property tests with random hostile input (`test/fuzz.test.ts`) and a red-team regression suite (`test/redTeam.test.ts`) with an attacker who
controls the agent's prompt, its signed bytes and its timing; every finding in AUDIT.md has a test.

## License

[Functional Source License 1.1, Apache 2.0 future license](LICENSE.md). You can use, modify and
self-host Holdfast for anything except offering a competing product; each release becomes Apache
2.0 two years after it ships.
