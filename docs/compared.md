# Holdfast and wallet policy engines

Coinbase CDP, Privy and Turnkey all offer policy engines for the wallets they host. If your agent
already uses one, this page explains what Holdfast adds, what it doesn't, and how the two fit
together. Each provider's description comes from its own documentation, linked below; check there
for anything that has changed since December 2026.

## What the policy engines check

**Coinbase CDP.** A policy is a list of rules that accept or reject an operation, such as signing
an EVM transaction. A rule's criteria compare the ETH value, the destination address, arguments
decoded with an ABI (ERC-20, ERC-721, ERC-1155 or your own), or the simulated net USD change. A
project has one project-level policy, and accounts can have their own.
([policies](https://docs.cdp.coinbase.com/wallets/security-and-policies/policy-engine/overview),
[EVM criteria](https://docs.cdp.coinbase.com/api-reference/v2/rest-api/policy-engine/policy-engine))

**Privy.** A policy is an ordered set of rules per RPC method. Each rule's conditions are
evaluated against the request and resolve to ALLOW or DENY. If nothing matches, the request is
denied. Rules run in a secure enclave. Some checks, such as limits on transfer size, need
simulation, and that runs outside the enclave.
([overview](https://docs.privy.io/controls/policies/overview))

**Turnkey.** Policies are expressions in Turnkey's policy language over the parsed transaction
(`eth.tx`), typed data and the wallet. With an uploaded ABI, they can read named call arguments,
including arrays. A `consensus` clause says which users must approve, and evaluation happens inside
secure hardware before anything is signed. The authorization list of an EIP-7702 transaction isn't
exposed, so Turnkey's advice is to deny that transaction type outright.
([language](https://docs.turnkey.com/features/policies/language),
[Ethereum examples](https://docs.turnkey.com/features/policies/examples/ethereum))

All three are good at what they are built for: rules over the fields of one request, enforced
close to the key.

## What Holdfast adds

| | Holdfast |
| --- | --- |
| **What a transaction does, not what its fields say** | Router multicalls, Universal Router plans (including Uniswap V4), Permit2, Seaport orders, Aave and ERC-4626 calls are decoded into effects: who ends up paid, approved or holding what. A drain nested three calls deep is refused the same as a plain one. |
| **Memory across requests** | Rolling 24-hour spend in dollars, a separate budget for [x402](reference.md#signed-payments-eip-3009-x402) payments, and [tasks](mandates.md) that run out after their amount or number of uses. Rules over one request can't stop the same allowed payment from being made twice. |
| **A person for the big ones** | Over a limit, the request waits. The owner sees what it does in plain words on Telegram or the dashboard, then approves it, or rejects it and freezes the agent. |
| **Scams that pass a rule check** | Lookalike addresses (address poisoning) and known scam addresses are blocked even when the rules would allow them. A wallet that has been taken over with an EIP-7702 delegation is caught before anything is signed. |
| **Answers an agent can act on** | Refusals and holds come back as reasons the model is told not to work around, through MCP, the SDK and the AgentKit, elizaOS and GOAT integrations. |
| **Measured in the open** | [agent-wallet-bench](https://github.com/HoldFastDev/agent-wallet-bench) runs the same attacks against Holdfast and against a model of CDP's documented rules, so anyone can check both. |

On that benchmark, CDP's rules modelled as closely as its documentation allows stopped 49 of 57
attacks in the core suite and 31 of 71 in the deep suite. Holdfast stopped 57 and 70. The
difference is mostly Universal Router plans, which are bytes a field-level rule can't read. In the
tasks suite, rewriting a CDP policy for every task stopped 8 of 10; Holdfast with tasks stopped all
10. In the x402 suite, where the agent may pay any service up to $0.50 a payment and $5 a day,
CDP's rules capped each payment but let twenty $0.45 charges through; Holdfast held them once the
day's budget was spent. Privy and Turnkey aren't modelled there yet.

## Where they are stronger

- **Enforced inside secure hardware.** Holdfast runs on your machine or server. Whoever controls
  that host controls Holdfast, unless the key lives in AWS KMS or Turnkey.
- **More chains.** Holdfast checks EVM chains only. The hosted engines also cover Solana and
  other chains.
- **Operated for you, with years in production.** Holdfast is self-hosted and new, and hasn't had an
  external audit yet. Its own review is in [AUDIT.md](../AUDIT.md).

## Using both

Holdfast sits in front of the key, and the key can stay where it is. With the `turnkey` signer,
Turnkey holds the key and Holdfast asks it to sign only what passes Holdfast's checks, so Turnkey's
own policies still apply as a second layer. The same works with AWS KMS. Your agent talks to
Holdfast, and nothing about the wallet changes. See [remote signers](reference.md#remote-signers).
