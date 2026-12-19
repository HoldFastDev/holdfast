# Holdfast

Holdfast checks supported Ethereum transactions before a managed wallet signs them. Two calls can send zero ETH to the same USDC contract and pay different people. Holdfast reads the recipient and amount from calldata, checks the owner's rules and reserves the payment against the agent's budget.

**Developer preview 0.18.0-rc.6**. Evaluate with disposable keys and synthetic assets. Production custody requires further review. [Read the migration procedure](docs/operations.md) before opening an existing database.

## Quick start

With Node 24 in an empty directory, run the [npm preview](https://www.npmjs.com/package/@holdfastdev/holdfast/v/0.18.0-rc.6).

```sh
npx -y @holdfastdev/holdfast@0.18.0-rc.6 try --check
```

The sandbox submits 50 USDC to the treasury and refuses the same transfer to an unlisted recipient. A 900 USDC payment waits for the owner because the automatic limit is $500. Omit `--check` to inspect the dashboard. No external RPC or funds are needed.

For an SDK integration, install with `npm install --save-exact @holdfastdev/holdfast@0.18.0-rc.6`. The preview uses the `next` tag. Unversioned installs still select the stable release.

### How much could an agent lose?

```sh
npx -y @holdfastdev/holdfast@0.18.0-rc.6 risk --demo
```

A $5,000 rolling limit can coexist with $10,000 of settlement exposure in one hour. The example shows how a prior payment changes the ceiling, what owner exceptions add and why an unrestricted host key exposes the treasury. The calculation assumes a complete inventory, fixed USD values and closed funding. Read the [model and input requirements](docs/risk.md) before relying on a number.

### From this checkout

```sh
npm ci
npm run build
node dist/cli.js try --check
node dist/cli.js risk --demo
```

### Cap the key on-chain (preview)

If the Holdfast host is compromised, a policy check on that host cannot stop the agent's key. `holdfast vault plan` writes a Safe batch that limits what the key can move per day, enforced by the chain. See [the vault guide](docs/vault.md).

## How authorization works

1. Decode supported calls, including nested router commands. Apply policy and configured simulation checks. A hard denial ends the request.
2. For managed transactions, an unresolved or unpriced effect can be inspected but cannot be approved. A priced limit exception can go to the owner for review and revalidation.
3. Record the reservation, task use and execution together. Cancellation can release an eligible reservation only before signing permission wins the race.
4. Keep uncertain exposure outstanding across restarts. A submission hash alone does not establish settlement.

The signer must be on the enforced path. Other key holders and wallet modules can act independently. Typed signatures have separate approval rules. See [coverage and recovery](docs/operations.md) and the [policy reference](docs/reference.md).

## Evaluation

Run `node scripts/acceptance.mjs` with [agent-wallet-bench](https://github.com/HoldFastDev/agent-wallet-bench/tree/aa65735eed135f67f529e913f423861ce719c501) in a sibling directory. This runs the local proxy against synthetic benign and limit cases in all four suites. The harness exits nonzero on any mismatch.

| Suite | Legitimate cases accepted | Limit expectations met |
| --- | ---: | ---: |
| Core | 13/14 | 4/4 |
| Deep | 28/29 | 6/6 |
| Tasks | 5/5 | No cases |
| x402 | 4/4 | 2/2 |

B09 lacks a sign-in expiry. DB18 requests authority over an entire NFT collection. Both are refused. These results measure compatibility and limits only. No competitor was run.

[Research fixture](https://github.com/HoldFastDev/holdfast/tree/main/experiments). A local Safe guard checks a single precommitted payment. The experiment is excluded from npm and can lock funds.

## Local configuration

Use Node 22.13 or Node 24. In a new sandbox directory, run the CLI you built with `init` and then `start`. Use a disposable chain and keep credentials outside the repository. The default listener is 127.0.0.1. The agent gets an RPC token. Keep the dashboard token with the owner.

### MCP agents (Claude Code, Cursor, Claude Desktop, …)

```bash
claude mcp add --env HOLDFAST_URL=http://127.0.0.1:8787/v1/rpc/my-agent --env HOLDFAST_TOKEN="$AGENT_TOKEN" \
  --transport stdio holdfast -- npx -y @holdfastdev/holdfast@0.18.0-rc.6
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
addresses. Other EVM configurations require manual validation. Settlement is confirmed from the upstream node's finalized blocks on any of these chains.

## Documentation

| | |
| --- | --- |
| [docs/reference.md](docs/reference.md) | Every rule, setting, endpoint and error |
| [docs/mandates.md](docs/mandates.md) | Tasks: limiting the agent to what the owner asked for |
| [docs/mcp.md](docs/mcp.md) | Connecting Claude Code, Cursor, Claude Desktop and other MCP clients |
| [docs/compared.md](docs/compared.md) | Holdfast next to the CDP, Privy and Turnkey policy engines, and using both |
| [DEPLOY.md](https://github.com/HoldFastDev/holdfast/blob/main/DEPLOY.md) | Docker, HTTPS, health checks, production checklist |
| [AUDIT.md](https://github.com/HoldFastDev/holdfast/blob/main/AUDIT.md) | Security review: threat model, findings, fixes, residual risks |
| [SECURITY.md](https://github.com/HoldFastDev/holdfast/blob/main/SECURITY.md) | Reporting a vulnerability |
| [CHANGELOG.md](https://github.com/HoldFastDev/holdfast/blob/main/CHANGELOG.md) | Release history |

## Development

```bash
npm test            # vitest, no network
npm run typecheck
```

The suite includes property tests with random hostile input (`test/fuzz.test.ts`) and a red-team regression suite (`test/redTeam.test.ts`) with an attacker who
controls the agent's prompt, its signed bytes and its timing; see [the historical review](https://github.com/HoldFastDev/holdfast/blob/main/AUDIT.md) for its scope.

## License

[FSL 1.1 with Apache 2.0 as the future license](LICENSE.md). This release is source-available under a competing-use restriction. See the license for the conversion terms.
