# Tasks (mandates)

A policy says what an agent may *ever* do. A task says what it may do *right now*: "pay invoice 42
to Treasury, up to 50 USDC, once, within two hours". With tasks required, a transaction that fits
no task is refused, even when the policy would allow it.

This closes the gap that rules alone leave open. A prompt-injected agent can only do what the
policy allows, but everything the policy allows is still open to it: paying an allowed recipient
the wrong amount, swapping into a listed token nobody asked for, repeating a payment. A task comes
from the owner, not the agent, so an injected agent can't write itself one.

## Turning it on

```json
"mandates": {
  "mode": "required",
  "issuers": ["0xYourOwnerWallet"],
  "maxLifetimeSec": 86400
}
```

| Field | Meaning |
| --- | --- |
| `mode` | `off` (the default when absent), `optional` (a matching task lifts the soft-limit hold, so routine work the owner asked for doesn't wait for approval), or `required` (every transaction must fit a task) |
| `issuers` | Owner addresses whose signed tasks the agent may hand in. Leave empty to issue tasks only through the admin API |
| `maxLifetimeSec` | The longest a task may last. Default 86400 (a day), range 60 to 2592000 |

A task never overrides the policy: limits, recipients, simulation and every other check still
apply. The task is a second, narrower gate.

## Giving a task

In the dashboard, each agent with tasks turned on has a Tasks section: its active tasks, with what
is left of each and when it ends, a Revoke button, and a form for a new payment or swap task. Other
kinds of task go through the admin API, with the owner token:

```bash
curl -X POST https://holdfast.example/admin/api/agents/agent-a/mandates \
  -H "authorization: Bearer $ADMIN_TOKEN" -H "content-type: application/json" \
  -d '{
    "task": "Pay invoice 42 to Treasury",
    "allow": [{ "pay": { "to": "0x2222…2222", "token": "USDC", "max": "50" } }],
    "expiresIn": "2h"
  }'
```

| Field | Meaning |
| --- | --- |
| `task` | What the owner asked for, in words. Shown to the agent, in the audit trail and on approvals |
| `allow` | 1 to 16 actions, below |
| `uses` | How many transactions the task covers. Default 1 |
| `maxUsd` | Optional dollar budget across all uses |
| `expiresIn` / `expiresAt` | Required. Seconds or `"30m"`, `"2h"`, `"1d"`; or unix seconds or an ISO time |
| `id` | Optional; generated if absent |

Tokens can be symbols from the policy's `tokens` (`"USDC"`, `"ETH"`) or addresses. Amounts are
human amounts (`"12.5"`).

| Action | Covers |
| --- | --- |
| `{ "pay": { "to", "token", "max" } }` | Transfers of that token (or ETH) to that address, up to `max` in total |
| `{ "swap": { "sell", "buy", "maxSell" } }` | Swaps from `sell` to `buy`, selling at most `maxSell` in total. Also covers approving the sell token to a spender in `whitelistedSpenders` (a router, Permit2), up to what is left to sell. ETH and WETH count as the same |
| `{ "approve": { "token", "spender", "max" } }` | Approvals of that spender up to `max` |
| `{ "deposit": { "into", "token", "max" } }` | Supplying to an Aave pool or depositing into a vault |
| `{ "repay": { "into", "token", "max" } }` | Repaying debt on an Aave pool |
| `{ "withdraw": { "from" } }` | Withdrawing from a pool or vault to the agent |
| `{ "list": { "collection" } }` | Seaport listings of NFTs from that collection |
| `{ "call": { "to", "selector" } }` | One function on one contract (`"0xa9059cbb"`, or `"eip712:Order"` for a typed-data signature) |

Matching works on what the transaction *does*, not on its shape: a payment hidden inside a router
multicall is still a payment, and a swap that also pays someone else does not fit a swap task.
Revoking an approval or permission always passes; it only makes the wallet safer.

The admin API also has `GET /admin/api/agents/:id/mandates` (owner or viewer token) and
`POST /admin/api/agents/:id/mandates/:mid/revoke` (owner token). Revoking takes effect on the next
request. Every new and revoked task is in the audit trail as an owner action, and each decision
names the task it used.

## Signed tasks

An owner who would rather not run admin calls can sign a task with their wallet and paste it to
the agent. The agent hands it in with `holdfast_submitMandate` (or the MCP tool
`submit_signed_task`); Holdfast checks the signature against `issuers`. A signed task must carry
its own `id`, `agentId` and an absolute `expiresAt`, and each id can be used once.

The owner signs readable text (EIP-191 `personal_sign`), so the wallet shows exactly what is being
approved:

```
Holdfast mandate
Agent: agent-a
Task: Pay invoice 42 to Treasury
Id: invoice-42
Expires: 2026-12-07T13:00:00.000Z
Uses: 1
Allow: pay up to 50 USDC to 0x2222222222222222222222222222222222222222
```

`mandateText(task)` from `holdfast/sdk` builds this text. A task the agent wrote or changed has no valid
signature and is refused.

## The agent's side

`holdfast_mandates` (MCP: `list_tasks`, SDK: `client.tasks()`) returns the mode and the active
tasks with what is left of each. When a transaction is refused for fitting no task, the MCP result
tells the model to check its tasks and ask the user, not to reshape the transaction.

## Limits

- A task bounds what is done, not why. If the owner gives a task to pay an address an attacker
  supplied, Holdfast will pay it; the policy's recipient rules still apply.
- Uses are counted per signed transaction. A transaction that is signed but never mined still
  uses the task.
- Matching covers the calls Holdfast decodes. Anything it can't decode fits only a `call` action
  naming that contract and function.
