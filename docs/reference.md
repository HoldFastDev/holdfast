# Reference

Everything the firewall does, in detail. For an overview start with the [README](../README.md).

## Routing

| Method | Behaviour |
| --- | --- |
| `eth_call`, `eth_getBalance`, `eth_blockNumber`, `eth_estimateGas` + supporting reads (`eth_chainId`, `eth_getTransactionCount`, `eth_feeHistory`, receipts, logs, …) | Forwarded unchanged |
| `eth_sendRawTransaction` | Decoded with `parseTransaction`, sender recovered with `recoverTransactionAddress`, logged, evaluated by the policy engine; forwarded only on `ALLOW` |
| `eth_signTypedData_v4` | EIP-712 payload parsed, digest computed with `hashTypedData`, logged, evaluated by the policy engine; forwarded only on `ALLOW` |
| Anything else | Rejected with `-32601 Method not allowed by proxy`, JSON-RPC's code for a method the server doesn't offer, so clients that probe optional methods such as `eth_fillTransaction` fall back |

Batches (JSON arrays) are supported; each call is routed independently.

Requests must be sent with `Content-Type: application/json` and without an `Origin` header (viem,
ethers and the Holdfast SDK already do this). Anything else gets a 415 or a 403. A browser always
sends `Origin`, and can't send JSON to another site without a CORS check Holdfast never grants, so
no web page the owner visits can drive an agent, even one without a token, and DNS rebinding gets
nowhere.

## Errors

Every error the proxy generates is a standard JSON-RPC error with `code: -32000`:

```json
{ "jsonrpc": "2.0", "id": 1, "error": { "code": -32000, "message": "Request rejected by policy", "data": { "verdict": "REJECT", "findings": [{ "rule": "approval", "verdict": "REJECT", "message": "..." }], "txUsd": 0, "dailyTotalUsd": 0 } } }
```

Errors returned **by the upstream node** (for example `code: 3` "execution reverted" with revert
data) pass through unchanged so clients can still decode reverts. The upstream URL is never
included in responses or logs.

## Policy engine

**0.18 managed transaction scope.** REVIEW in the rule descriptions below describes a rule finding. The final verdict also applies accounting requirements. Unknown effects, unresolved simulation checks, incremental allowances, borrowing and collection-wide grants can require inspection without being eligible for execution. Managed transactions in that state return REJECT. Inspect the activity event for the operation digest, calls and findings. No pending approval, spend reservation or mandate use is created. A displayed price can be partial. Only fully priced limit exceptions can be held for managed signing. See [continuity and authority](operations.md).

`src/engine/policyEngine.ts` decodes calldata against ERC-20, ERC-721, Permit2, Uniswap V3
(SwapRouter + SwapRouter02), Uniswap V2, Universal Router, Seaport, Aave V3 and ERC-4626 ABIs with viem and returns `ALLOW`, `REJECT`,
`REQUIRE_HUMAN_APPROVAL` or `BLOCK_CRITICAL`. Rules are loaded per agentId from `POLICY_CONFIG_PATH`
(start from `config/policies.example.json`). A missing or invalid file stops the server.

| # | Rule | Verdict |
| --- | --- | --- |
| 1 | `to` must be in `allowedContracts` (contract deployment always blocked) | REJECT |
| 2 | `approve` (also Permit2 `approve`, ERC-721 `approve`, on-chain `permit`): spender must be in `whitelistedSpenders` and value ≤ `maxSingleApprovalUsd`. `increaseAllowance` is checked the same way and then held for the owner, because it adds to the existing allowance and increments under the cap could add up to any total | REJECT / REVIEW |
| 3 | `eth_signTypedData_v4` EIP-2612 / DAI / Permit2 (single, batch, transfer, witness) messages: same spender and cap checks | REJECT |
| 4 | Rolling 24h spend: `txUsd > softLimitUsd` or projected 24h total `> dailyLimitUsd` | REQUIRE_HUMAN_APPROVAL |

Additional guards:
- `chainId` must match the policy, and missing chainIds are blocked.
- `agentAddress` pins the signer.
- Transfer, swap, sweep and unwrap recipients must be the agent or in `allowedRecipients`.
- `setApprovalForAll` operators must be whitelisted.
- A swap's output token must be in `allowedContracts` or `tokens` (REJECT otherwise); a listed token
  without a price still goes to a human when `enforceMinOutput` is on.
- WETH `deposit()` / `withdraw()` on the policy's `wrappedNative` move value only between the
  agent's own ETH and WETH, so they're allowed and don't count as spend.
- With simulation on, the agent wallet's own code is read before every transaction: a wallet with an
  EIP-7702 delegation or any other code is BLOCK_CRITICAL (`agentCode`), since that code can move
  funds without Holdfast. If the code can't be read, a human decides.
- Router recipient constants: on SwapRouter02 and the Universal Router, address(1) means the
  caller and address(2) the router. On the original SwapRouter and V2 Router02 they are real
  addresses, so a swap, unwrap or sweep paying them is refused (the output would be lost).
- Nested multicall is blocked.
- Unknown selectors, unrecognised typed data and outflows with no configured price go to a human.
- Messages the engine cannot parse are rejected.

### Universal Router

List a Universal Router in `universalRouters` (and in `allowedContracts`, plus `whitelistedSpenders`
if the agent grants it a Permit2 allowance) and Holdfast reads its `execute()` plans command by
command. Mainnet Universal Router: `0x66a9893cC07D91D95644AEDD05D03f95e1dBA8Af`. `execute()` on any
other address goes to a human.

| Command | Check |
| --- | --- |
| `V3_SWAP_EXACT_IN/OUT`, `V2_SWAP_EXACT_IN/OUT` | output token listed; recipient is the agent (`address(1)`), the router (`address(2)`) or an allowed recipient; paid by the agent through Permit2 (counted as spend) or from the router's balance |
| `PERMIT2_TRANSFER_FROM`, `…_BATCH` | from the agent only; to the agent, the router or an allowed recipient; counted as spend |
| `PERMIT2_PERMIT`, `…_BATCH` | spender whitelisted, amount within `maxSingleApprovalUsd`, signature deadline within `maxSignatureLifetimeSec` |
| `SWEEP`, `TRANSFER`, `PAY_PORTION`, `WRAP_ETH`, `UNWRAP_WETH` | recipient is the agent or an allowed recipient |
| `BALANCE_CHECK_ERC20` | allowed (read-only) |
| `V4_SWAP` | each V4 action decoded (see below) |
| `EXECUTE_SUB_PLAN` | its commands are checked inline, sharing the router balance (two levels at most) |
| position-manager calls and anything else | REQUIRE_HUMAN_APPROVAL |

Across the whole plan: nothing the agent sent or pulled in may be left in the router (anyone can
sweep it), a command with the allow-revert flag is refused, every input must be canonically
encoded, and with `enforceMinOutput` the value guaranteed back to the agent and its allowed
recipients (swap minimums, sweep and unwrap floors) must be at least `maxSlippageBps` of the value
put in. An interface fee taken with `PAY_PORTION` is fine if the fee address is in
`allowedRecipients` and the sweep floor after it still meets that bound.

### Uniswap V4

Inside a `V4_SWAP` command, swaps (`SWAP_EXACT_IN_SINGLE`, `SWAP_EXACT_IN`, `SWAP_EXACT_OUT_SINGLE`,
`SWAP_EXACT_OUT`, in the original and the later `minHopPriceX36` struct layouts) create debts and
credits. Each swap's own limits are enforced on-chain, so the debt is a worst case (amountIn or
amountInMaximum) and the credit a guarantee (amountOutMinimum or amountOut).

| Action | Check |
| --- | --- |
| `SETTLE`, `SETTLE_ALL`, `SETTLE_PAIR`, `CLOSE_CURRENCY` | a token debt paid by the agent counts as spend; ETH is always paid from the router's balance (the ETH sent with the call) |
| `TAKE`, `TAKE_PORTION`, `TAKE_PAIR` | recipient is the agent, the router or an allowed recipient |
| `TAKE_ALL` | to the agent |
| `CLEAR_OR_TAKE` | with an amountMax above 0, the output may be given up to the pool: no guarantee is counted |
| `SWEEP` | recipient is the agent or an allowed recipient |
| a pool whose hook is not in `allowedContracts`; liquidity, position and other actions | REQUIRE_HUMAN_APPROVAL |

The plan-level rules above apply across V4 and the other commands together.

All USD math is fixed-point bigint and rounds valuations up. Approving zero is treated as a
revocation and allowed. Approvals do not count toward the spend limits: they are bounded by
`whitelistedSpenders` and `maxSingleApprovalUsd` instead, which is why `increaseAllowance`, whose
total Holdfast can't see, is held. An allowance lasts until it is spent or revoked (a Permit2
allowance until its `expiration`), and the spender can use it without asking Holdfast again. So list
only spenders that move the agent's tokens when the agent itself calls them, such as a swap router or
Permit2, never an address someone else controls.

## Pre-execution simulation

Source: `src/engine/simulator.ts`, `src/engine/simulationPolicy.ts`.

Transactions that pass the static rules, including ones headed for human approval, are
simulated against the latest block from `tx.from`. Every native, ERC-20, ERC-721 and ERC-1155
movement in or out of the agent wallet goes into `simulationSummary`
(`{ asset, token, standard, delta, rawDelta, usdValue, counterparty }`), so the approval card can show
the owner exactly what will happen.

| Simulation rule | Verdict |
| --- | --- |
| Simulated tx reverts | BLOCK_CRITICAL `Simulated transaction reverts: <reason>` |
| Any asset leaves `tx.from` to an address outside `allowedContracts`, `allowedRecipients`, the Uniswap pools the decoded swap routes through, or `0x0` (burn / WETH unwrap) | BLOCK_CRITICAL |
| Trade loses more than `maxSlippageBps` of value sent, or more than `maxSingleTxUsd`, at configured prices | BLOCK_CRITICAL with the full sent/received breakdown |
| Simulator down, revert-only simulation, or trade legs with no configured price | REQUIRE_HUMAN_APPROVAL |

`BLOCK_CRITICAL` outranks every other verdict and should never offer an Approve button.
Blocked requests don't use up spend budget. Spend limits use the larger of the decoded and
simulated outflow.

Pool addresses are computed offline with CREATE2 from `uniswapV3Factory` and
`uniswapV3PoolInitCodeHash`, which default to the canonical Ethereum values. Override both on
chains with a different factory, such as Base or BNB. Routers the engine doesn't decode pay pools
it can't derive, so list those pools in `allowedRecipients` or those swaps will be blocked.

| `SIMULATION_MODE` | Behaviour |
| --- | --- |
| `off` | No simulation, no network (unit tests). |
| `rpc` (default) | Against `SIMULATION_RPC_URL` (default: upstream). Probes `eth_simulateV1` (traceTransfers) → `debug_traceCall` (callTracer + logs) → `alchemy_simulateAssetChanges` → `eth_call` (reverts only, so everything needs a human), then remembers the first that works. `SIMULATION_RPC_METHOD` forces one. |
| `tenderly` | Default when `TENDERLY_ACCOUNT`, `TENDERLY_PROJECT` and `TENDERLY_ACCESS_KEY` are all set. |

Provider-reported dollar values are ignored: valuation always uses the policy's configured prices.

## Human approval (Telegram)

Source: `src/engine/approvalQueue.ts`, `src/engine/approvalService.ts`, `src/notifications/telegram.ts`.

See [managed approval and recovery](operations.md) for the distinction between inspection and an executable hold. Only `REQUIRE_HUMAN_APPROVAL` is ever queued. `REJECT` and `BLOCK_CRITICAL` are final. A managed hold retains the original prepared fields and reassigns the nonce on approval. Other holds retain the signed raw transaction or typed-data call. Pending decisions last
for exactly **5 minutes**. The agent gets:

```json
{ "code": -32001, "message": "Held for human approval",
  "data": { "approvalId": "…", "expiresAt": "…", "reason": "Soft limit exceeded: …",
            "simulationSummary": [ … ], "notified": true,
            "statusUrl": "/v1/rpc/<agentId>/approvals/<approvalId>" } }
```

The agent polls `GET /v1/rpc/<agentId>/approvals/<approvalId>` for `status` (`pending`,
`broadcast`, `failed`, `rejected`, `expired`, `cancelled`) and the `result` (tx hash or
signature). An agent can only see its own approvals. Re-sending the same signed tx while it's held
returns the same `approvalId`.

The owner gets a Telegram card showing the agent, chain, reason, decoded action, target and every
simulated delta with its USD value and counterparty. It has two buttons: **✅ Approve & Broadcast**
and **🛑 Reject & Freeze Agent**.

- **Authorization:** every click checks `ctx.from?.id.toString()` against the agent's owner
  (`ownerTelegramId` in `policies.json`, otherwise `OWNER_TELEGRAM_ID`). Clicks from anyone else
  get "⛔ Not authorized" and change nothing.
- **Approve:** refused once expired, once already handled (double-clicks broadcast exactly once),
  or while the agent is frozen. Otherwise it calls `recordApprovedSpend` (the spend stays counted
  even if the upstream refuses the tx), replays the stored call upstream, and edits the card with
  the live tx hash or the upstream error.
- **Reject:** freezes the agent and cancels its other pending approvals. Every later call from
  that agent, reads included, fails with `BLOCK_CRITICAL: Agent frozen by owner` until the owner
  sends `/unfreeze <agentId>`.
- **Restarts:** freezes are stored in the database and survive restarts. (`CIRCUIT_BREAKER_FILE`
  still works if you prefer a JSON file; a corrupt one stops startup.)
- **Headless:** with `TELEGRAM_BOT_TOKEN` unset the proxy starts headless. Requests are still
  held (`notified: false`) and expire unanswered.
- **First contact:** the owner must send `/start` to the bot once so it can message them.

Pending approvals live in memory. If the firewall restarts while one is waiting, it is recorded as
expired in the approval history and is never sent; the agent's status poll returns 404.

## Hardening

See **AUDIT.md** for the full security review: findings, fixes, residual risks and the
deployment requirements the firewall depends on (egress lockdown, key custody). Hardening policy
fields:

| Field | Default | Purpose |
| --- | --- | --- |
| `agentAddress` | **required** | Signer pin; stops cross-agent policy use and freeze evasion |
| `authTokenSha256` | none | sha256 of the agent's bearer token (`Authorization: Bearer …` / `X-Agent-Token`) |
| `maxTxFeeUsd` | 50 | Cap on `gas × maxFeePerGas`; worst-case fee also counts as spend |
| `maxSignatureLifetimeSec` | 3600 (an hour) | Permit / Permit2 / EIP-3009 deadlines must fall within this window, 60 to 2,592,000 seconds. A signed authorization can be redeemed later without passing Holdfast again, so every one must expire |
| `enforceMinOutput` | on | Swap `amountOutMinimum` / `amountInMaximum` must be within `maxSlippageBps` of configured prices (blocks sandwichable swaps) |
| `uniswapV2Routers`, `uniswapV2Factory`, `uniswapV2PairInitCodeHash` | Ethereum V2 | V2 swap decoding and pair derivation |
| `universalRouters` | none | Universal Routers whose `execute()` plans are decoded (see above) |
| `uniswapV4PoolManager` | Ethereum's | Uniswap V4 PoolManager; without one, V4 swaps go to a human |
| `maxOrderLifetimeSec` | 86400 (a day) | Seaport orders must end within this window, up to a year. An open listing can be filled at today's price for as long as it lasts |
| `orderFeeRecipients` | none | Who a Seaport order may pay besides the agent and `allowedRecipients` (marketplace and creator fees) |
| `aavePools` | none | Aave V3 Pools whose calls are decoded (see Lending and vaults) |
| `erc4626Vaults` | none | `{ "<vault>": "<asset>" }`: ERC-4626 vaults whose calls are decoded |

Environment: `INTERCEPT_RATE_LIMIT_PER_MINUTE` (30) and `MAX_PENDING_APPROVALS_PER_AGENT` (5).
Unknown agentIds are refused, and only one signing/broadcast call is allowed per batch.

## Firewall-held keys (key isolation)

The firewall can hold an agent's key so the agent never has one. A hijacked agent then has nothing
to sign with except the firewall, which signs only what passes policy or what the owner approves.
Add a `signer` to the agent's policy:

```jsonc
"signer": { "type": "keystore", "path": "keys/treasury-bot.json" }   // password: SIGNER_KEYSTORE_PASSWORD
// demo only: { "type": "privateKeyEnv", "env": "DEMO_AGENT_PRIVATE_KEY" }
```

```bash
npm run keys:new -- keys/treasury-bot.json      # new key; prints the address for agentAddress
npm run keys:import -- keys/treasury-bot.json   # encrypt an existing key (IMPORT_PRIVATE_KEY or prompt)
```

Keystores are standard Web3 Secret Storage v3 files (geth, Foundry `cast wallet`, ethers), so
existing ones work. Startup fails if the password is missing or wrong, or if the key isn't the
policy's `agentAddress`. Secrets are removed from the environment once loaded and never logged.

For a firewall-held agent:

| Agent calls | Firewall does |
| --- | --- |
| `eth_sendTransaction` (unsigned: `to`, `data`, `value`, optional `gas` / EIP-1559 fees) | Fills gas (estimate + 20%) and fees (2 × base fee + tip), evaluates the prepared transaction before signing, then checks the signed envelope and sender before broadcast. Held requests authorize fixed fields with the then-current nonce assigned only on owner approval. |
| `eth_signTypedData_v4` | Evaluates, then signs locally if allowed or approved. |
| `eth_accounts` | Returns the agent wallet. |
| `eth_sendRawTransaction` | Refused: the agent has no key. |
| `personal_sign` | Refused, except Sign-In with Ethereum messages for sites in the agent's `signInDomains` (below). |
| `eth_sign`, `eth_signTransaction`, `eth_signTypedData(_v3)` | Refused for every agent. |

`eth_sendTransaction` is strict: `nonce`, `gasPrice`, access lists, EIP-7702 authorizations, blob
fields, unknown fields, a foreign `from` or `chainId`, and contract deployment are refused with a
reason. Per-agent signing is serialised, so concurrent requests never share or skip a nonce; a
refused broadcast resets the nonce to the chain's. The firewall checks the upstream's chain id
before its first signature and refuses to sign for any other chain. Agents without a `signer`
keep working exactly as before (`eth_sendRawTransaction`).

### Sign-In with Ethereum

Agents that log in to web apps can sign EIP-4361 messages, and only those, for the sites listed:

```jsonc
"signInDomains": ["app.example.com", "localhost:3000"]
```

A `personal_sign` request is signed only if the message is a well-formed EIP-4361 message (fields
present, in order, nothing else) that names this agent, the policy's chain and a listed site; its
URI is on the same host over https (http only for localhost); it was issued within the last 10
minutes; and any expiration is in the future and within `maxSignatureLifetimeSec`. Everything else,
including raw hashes and free-form text, is refused with the reason, and each sign-in is in the
audit log. An arbitrary signed message can authorise anything off-chain, which is why nothing
broader is ever signed.

## Dashboard, audit trail and persistence

```bash
npm run admin:token     # prints a dashboard token once; saves only its SHA-256 to .env
npm run dev             # then open http://localhost:8787/dashboard
```

The **owner dashboard** shows, live:

- every decision (allowed, blocked, held, refused), with the findings, simulated balance
  changes and tx hash behind it;
- requests waiting for approval, with **Approve & send** / **Reject & freeze** (the same
  approval path as Telegram, so double clicks, expiry and freezes behave identically);
- each agent's spend against its daily limit, key type, and a **Freeze / Unfreeze** switch;
- 24-hour totals: blocked, held, allowed, dollars stopped and moved.

**State is durable** (SQLite, built into Node, no extra service): daily spend, frozen agents,
the audit trail and approval history all survive restarts. Requests still waiting when the
firewall stops are recorded as expired and are never sent.

**Security of the dashboard itself:** it is off unless `ADMIN_TOKEN_SHA256` is set; the token is
compared as a SHA-256 digest in constant time; repeated wrong guesses from one address are
throttled (the real token always works); bearer auth means no CSRF; the page runs under a strict
Content-Security-Policy (no inline script, no third-party origins) and renders agent-controlled
text (token symbols, EIP-712 names) only through `textContent`. The admin API is
framework-independent (`src/admin/adminApi.ts`) and fully unit-tested.

See **DEPLOY.md** for Docker, HTTPS and the production checklist.

## MCP server and SDK

`holdfast-mcp` (`src/mcp/stdio.ts`) exposes an agent's endpoint as MCP tools over stdio; setup
for each client is in [mcp.md](mcp.md). It is built on the SDK and adds no dependencies.

The SDK (`src/sdk/client.ts`, `holdfast/sdk` once installed as a package) wraps an agent endpoint:

| Method | Returns |
| --- | --- |
| `address()` | The managed wallet address |
| `sendTransaction({ to, value?, data?, gas?, maxFeePerGas?, maxPriorityFeePerGas? })` | `SendOutcome` |
| `transferToken(token, to, "25.5")` | `SendOutcome` (amount in whole tokens; decimals read from the token) |
| `signTypedData(typedData)` | `SignOutcome` |
| `approvalStatus(id)` / `waitForApproval(id, { pollMs?, timeoutMs? })` | `pending`, `processing`, `broadcast` (with `result`), `failed`, `rejected`, `expired`, `cancelled` |
| `nativeBalance()` / `tokenBalance(token)` | Balances in base units |
| `parseAmount("1.5", 6)` / `formatAmount(1500000n, 6)` | Exact decimal conversion |

`SendOutcome` is `sent` (hash), `held` (approval id, expiry, reason, simulated changes, whether the
owner was notified), `blocked` (`REJECT` or `BLOCK_CRITICAL`, reason, findings) or `failed`
(reason). A frozen agent is `blocked` for every send. Policy answers never throw; only transport
problems do (`HoldfastError`, with the HTTP status when there is one). An approval id another
agent created reads as `expired`.

## Address threats

Checked on every transaction and signature, before anything else. Addresses are collected from
the target, every ABI word of calldata (including calls nested inside multicalls) and every string
in EIP-712 domains and messages.

| Rule | Verdict | When |
| --- | --- | --- |
| `lookalike` | BLOCK_CRITICAL | An address shares the first and last 4 hex characters with a trusted address (the agent, allowed contracts, recipients, spenders, routers, tokens) but is a different one: address poisoning. |
| `threat` | BLOCK_CRITICAL | An address is on the scam-address list (`DENYLIST_PATH`). Addresses the owner explicitly trusts are never blocked by the list. |
| `intent` | BLOCK_CRITICAL | The transaction would cost more than the agent's declared `holdfast.maxSpendUsd` (see below). |

`DENYLIST_PATH` points at any file containing 0x addresses (JSON array, JSON objects or one per
line). `npm run threats:update` downloads ScamSniffer's public phishing-address list (GPL-3.0,
published with a 7-day delay) to `data/denylist.json`; a download that looks broken never
replaces a working list. A configured list that can't be read stops startup.

### Declared intent

`eth_sendTransaction` accepts one Holdfast option: `{ ..., "holdfast": { "maxSpendUsd": 25 } }`.
If decoding or simulation shows the transaction would cost more (value, tokens out and gas), it is
blocked. Use it whenever calldata comes from somewhere else: a swap API, a website, another agent.
The SDK takes `maxSpendUsd` on `sendTransaction`; the MCP `send_transaction` tool takes
`max_spend_usd`.

## Signed payments (EIP-3009, x402)

`TransferWithAuthorization` and `ReceiveWithAuthorization` signatures move funds without a
transaction. They are valued like transfers and count against the same soft and daily limits:
small payments to allowed recipients are signed, large ones wait for the owner. `from` must be the
agent wallet.

An agent paying for APIs with x402 pays services nobody listed in advance. `x402` lets it, within
limits of their own:

```json
"x402": { "maxPaymentUsd": "0.50", "dailyLimitUsd": "10" }
```

| Payment | Verdict |
| --- | --- |
| to a payee in `allowedRecipients` | the agent's normal limits; outside the x402 budget |
| to any other payee, up to `maxPaymentUsd` and within `dailyLimitUsd` over 24 hours | signed, counted against both the x402 budget and the agent's daily limit |
| to any other payee, over either limit | REQUIRE_HUMAN_APPROVAL |
| to a known scam address or a lookalike of a trusted one | BLOCK_CRITICAL, as always |
| to any other payee, valid for longer than `maxSignatureLifetimeSec` (an hour unless set) | REJECT: an authorization that lasts can be redeemed after the service is gone |
| `ReceiveWithAuthorization` to a payee not listed | REJECT (only a contract call by the payee redeems it; x402 doesn't use it) |

Without `x402`, a payee must be in `allowedRecipients`. `x402.dailyLimitUsd` can't exceed the
agent's `dailyLimitUsd`. x402 clients pick the first payment option a server offers; with these
limits a malicious or compromised server can take at most `maxPaymentUsd` a time and
`dailyLimitUsd` a day before the owner is asked.

`holdfastAccount(client, address)` in the SDK is a viem-compatible account whose typed-data
signatures come from Holdfast, for libraries that take a viem account (such as x402 payment
clients). Held or refused signatures throw `HoldfastSignatureRefused` with the outcome attached.

## Marketplace orders (Seaport)

A signed Seaport order is a listing anyone can fill until it ends: they take what it offers and pay
what it asks. With Seaport 1.5 or 1.6 in `allowedContracts`, `OrderComponents` signatures, every
order in a `BulkOrder` tree (empty padding leaves aside) and orders made live on-chain with
`validate()` are checked:

| Check | Verdict |
| --- | --- |
| the offerer is the agent; the order type is 0–3 (no contract orders) | REJECT |
| it ends in the future and within `maxOrderLifetimeSec` | REJECT |
| every offered item is a specific NFT from a collection in `tokens` (`standard: "erc721"`) or a priced ERC-20; never native ETH or "any item matching a criteria" | REJECT |
| every payment goes to the agent, an `allowedRecipients` address or an `orderFeeRecipients` address | REJECT |
| what the agent receives at the lowest point of the order (Dutch auctions included), at configured prices, is at least the value of what it offers minus `maxSlippageBps`; payment in an unpriced token is refused | REJECT |
| ERC-1155 offers | REQUIRE_HUMAN_APPROVAL |

What the order offers counts as spend, so a listing worth more than `softLimitUsd` waits for the
owner. `cancel()` and `incrementCounter()` are allowed; other Seaport calls, such as buying, go to
a human.

## Lending and vaults

| Call | Check | Spend |
| --- | --- | --- |
| Aave `supply`, `deposit`, `supplyWithPermit` | `onBehalfOf` is the agent or in `allowedRecipients` | the amount |
| Aave `withdraw` | `to` is the agent or in `allowedRecipients` | only if paid to someone else |
| Aave `repay`, `repayWithPermit` | `onBehalfOf` is the agent or in `allowedRecipients`; repaying the whole debt (max amount) goes to a human | the amount |
| Aave `borrow` | always REQUIRE_HUMAN_APPROVAL: the collateral can be liquidated | |
| Aave `repayWithATokens`, `setUserUseReserveAsCollateral` | the agent's own position only: allowed | |
| ERC-4626 `deposit`, `mint` | `receiver` is the agent or in `allowedRecipients` | the assets (deposit) or the shares at their configured price (mint) |
| ERC-4626 `withdraw`, `redeem` | `owner` is the agent; `receiver` is the agent or in `allowedRecipients` | only if paid to someone else |
| Aave `approveDelegation`, `DelegationWithSig` (credit delegation) | the delegatee must be in `whitelistedSpenders`, and even then a human decides; zero revokes | |

Anything else on a configured pool or vault, and any of these inside a batch, goes to a human.
Vault shares are also ERC-20 tokens: their transfers and approvals get the usual checks. With
simulation on, deposited funds move to the aToken or the vault, so list those in
`allowedContracts`, and price aTokens and vault shares in `tokens`.

## Tasks (mandates)

`mandates: { mode, issuers, maxLifetimeSec }` in a policy. With `mode: "required"`, a transaction
that fits no active task the owner gave is refused (rule `mandate`); with `"optional"`, a matching
task skips the soft-limit hold. Admin routes: `GET`/`POST /admin/api/agents/:id/mandates`,
`POST /admin/api/agents/:id/mandates/:mid/revoke`. RPC: `holdfast_mandates`,
`holdfast_submitMandate [{ mandate, signature }]`. Full description in [mandates.md](mandates.md).

## Remote signers

| `signer.type` | Key lives in | Settings |
| --- | --- | --- |
| `keystore` | Encrypted file on the Holdfast host | `path`, `passwordEnv` |
| `awsKms` | AWS KMS (key spec `ECC_SECG_P256K1`, usage `SIGN_VERIFY`) | `keyId`, `region`, optional `endpoint`; credentials from `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` (names configurable) |
| `turnkey` | Turnkey | `organizationId`; API key from `TURNKEY_API_PRIVATE_KEY` (P-256, hex); signs with `agentAddress` |
| `privateKeyEnv` | An environment variable (development only) | `env` |

Remote signers receive only the 32-byte digest. Every signature is normalised (low-s, recovery
id) and must recover to `agentAddress` before it is used. At startup each remote signer must
report the right key and produce a valid probe signature (over a fixed digest that can never be a
transaction), or Holdfast refuses to start. A Turnkey activity that needs more approvals fails
closed. Credentials are removed from the environment after loading.

## Chain presets

`"chain": "ethereum" | "base" | "arbitrum" | "optimism"` fills `chainId`, `wrappedNative`,
`uniswapV3Factory` and `nativeSymbol` where the policy leaves them out, and lets address lists and
`tokens` use the names `USDC`, `WETH`, `SwapRouter02` and `Permit2`. A named token only needs
`priceUsd`. Presets grant nothing: a contract is allowed only where the policy lists it. A
`chainId` that contradicts the preset is an error. Addresses were checked against Uniswap's
deployment pages and Circle's USDC list.

## Editing rules from the dashboard

The **Rules** panel edits `config/policies.json` itself. A save is validated exactly like startup,
and on success the new limits, allowlists, tokens and prices apply to the next request; the
previous file is kept as `policies.json.previous` and the change is recorded in the activity log.
Refused, with the reason shown: invalid rules, a file changed by someone else since it was opened
(409), and anything tied to keys or identity (adding or removing agents, `agentAddress`, `signer`,
`chainId`), which needs a restart so keys are loaded and verified.

API: `GET /admin/api/policies` → `{ document, version }`; `POST /admin/api/policies` with
`{ document, version }` → `{ ok, version, changed }`. Bodies up to 512 KB.

## Roles

`ADMIN_TOKEN_SHA256` is the owner: everything. `VIEWER_TOKEN_SHA256` (optional, `holdfast token
--viewer`) sees everything but every change (approve, reject, freeze, rules) is
refused with 403. `GET /admin/api/me` returns the caller's role.

## Allowing a payee from the activity log

A payment refused only because its payee isn't listed shows **Allow this payee** in its details,
with the full address. Two clicks add it to that agent's `allowedRecipients` through the same
checks as the rules editor, and the change is recorded as made by the owner. It is refused for a
known scam address, a look-alike of an address the agent already trusts, and the zero address.
`POST /admin/api/agents/<id>/recipients` with `{ "address": "0x…" }` does the same (owner token).

## Activity export

The dashboard's **Export** button downloads the last 90 days of activity as CSV: every request,
approval, freeze and rule change, oldest first, with its verdict, reason, dollar value and
transaction hash. Either token can export. `GET /admin/api/export?format=csv|json&days=1-3650`
(optionally `&agent=<id>`) returns up to 100,000 events; when there are more, it returns the most
recent and the response carries `x-holdfast-truncated`. Text the agent chose, such as a token
name, can't run as a spreadsheet formula: cells that start with `=`, `+`, `-` or `@` are prefixed
with an apostrophe. Events are kept for `AUDIT_RETENTION_DAYS` (90 by default).

## Spend store

`SpendStore` requires an atomic `reserve` (check and record in one step). The firewall uses
`SqliteSpendStore` (one write transaction per reservation, durable). `InMemorySpendStore` is kept
for tests. `src/engine/spendStore.ts` includes a Lua sketch for a Redis sorted-set
version, which you'll need with more than one proxy instance. Call
`engine.recordApprovedSpend()` when a human approves a held transaction so it counts toward
the window.

## Tests

```bash
npm test        # vitest run
npm run typecheck
```

`test/policyEngine.test.ts` covers prompt-injection drain attempts, infinite approvals and
velocity attacks (sequential drip, parallel burst, window roll-over). `test/simulation.test.ts`
covers clean swaps, sandwich/high-slippage swaps, hidden drains through whitelisted contracts and
reverts using a mock simulator. It also tests each provider's response parsing with a fake
transport. `test/approvals.test.ts` covers approval expiry, unauthorized Telegram users,
double-click idempotency, spend recording on approval and freeze/unfreeze, using a fake
Telegram transport. `test/redTeam.test.ts` proves every attack vector in AUDIT.md is blocked.
`test/universalRouter.test.ts` and `test/uniswapV4.test.ts` cover Universal Router plans, V4 swaps and sub-plans (normal swaps, wraps, fees and split
routes allowed; 27 ways of moving value out of a plan refused) and `test/routerRecipients.test.ts`
the routers that read address(1) and address(2) literally, plus V2 native-currency swaps.
`test/lending.test.ts` covers Aave, ERC-4626 vaults and credit delegation, and
`test/seaport.test.ts` covers OpenSea listings: fair ones signed, and free, underpriced,
misdirected, criteria, long-lived and bulk-hidden ones refused, signed or made live with `validate()`.
`test/store.test.ts` covers durability (limits and freezes survive restarts, interrupted
approvals are closed, parallel reservations never exceed a limit) and the audit trail.
`test/admin.test.ts` covers the dashboard: fail-closed auth, throttling, CSP, no HTML sinks,
approve/reject/freeze from the browser and the live stream. `test/signer.test.ts` covers key isolation: keystore crypto (including the published Web3 Secret
Storage vector), fail-closed key loading, nonce safety under concurrency and stale nodes, held
transactions signed only on approval, and every bypass a hijacked agent could try.
`test/sdk.test.ts` covers every SDK outcome end to end, and `test/mcp.test.ts` the MCP handshake,
tool catalogue, what the model is told for each outcome, and the stdio process itself.
No test touches the network.

## Notes

- A raw transaction has no `from` field; it is recovered from the signature.
- `chainId: null` means a pre-EIP-155 legacy transaction, which is replayable across chains.
- Hosted RPC providers do not hold keys, so they will answer `eth_signTypedData_v4` with
  "method not found". Forwarding it is only useful if the upstream is a signer (a wallet
  service, a node with unlocked accounts, or your own signing backend).
