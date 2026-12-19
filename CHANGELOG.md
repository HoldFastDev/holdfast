# Changelog

## Unreleased

- **`holdfast vault plan` (preview)** writes the Safe Transaction Builder batch that caps the agent key's spending on-chain with Safe's audited Allowance Module, per token per 24 hours. A local experiment shows a stolen agent key held to the cap with no Holdfast process running. Holdfast does not yet route payments through the module. See [the vault guide](docs/vault.md).

## 0.18.0-rc.6 (developer preview)

Fixes the limitations listed for rc.5 and the remaining findings of an independent review. Schema 9. Back up both files before upgrading: rc.5 and earlier cannot open the upgraded ledger.

- **Settlement is confirmed beyond Ethereum mainnet.** The reconciler now runs on Ethereum, Base, Arbitrum and OP Mainnet and their Sepolia testnets, chains whose finalized blocks cannot be reorganized, and is on by default. Other chains keep payments counted, as before. A confirmed payment leaves the rolling window 24 hours after the block that included it, not 24 hours after authorization. Set `HOLDFAST_RECONCILE_SETTLEMENT=false` to keep every managed payment counted until reconciled by hand. `HOLDFAST_RECONCILE_ETHEREUM` is still read when the new variable is unset.
- **A stuck transaction no longer locks the wallet.** If a signed payment was dropped or never reached the node, the owner calls `POST /admin/api/executions/{id}/replace`. Holdfast signs a zero-value transfer to the wallet itself at the same nonce, using the node's gas estimate and within `maxTxFeeUsd`, and records its hash before broadcasting. The owner can instead send `{"hash": "0x..."}` for a transaction that already used the nonce. The reservation is released only after the chain finalizes a different transaction from the wallet at that nonce, and never for the payment itself under another signature. A wrong hash cannot block a correct one. Recovery works while the agent is frozen.
- **An owner override of the daily limit covers only what the owner saw.** If more spending entered the window while the payment was held, approval fails and the payment needs a fresh review.
- **Lost continuity stops everything.** If the witness falls out of step while Holdfast is running, every agent request and owner approval is refused, recovery included, and readiness reports the database as failed.
- **Startup warns** when the witness sits in the same directory as the database.

## 0.18.0-rc.5 (developer preview)

Startup now says how to enroll an existing 0.17 database when its witness file is missing, and warns not to re-enroll a ledger whose witness was lost.

The new offline `risk` command calculates conditional one-hour, one-day and seven-day loss ceilings from a supplied inventory. It distinguishes agent compromise, owner exceptions and host key control. Missing effect bounds produce unknown results. Signing and rolling-window accounting are unchanged. See [risk assumptions](docs/risk.md).

Known limitations of this preview, to be addressed before 0.18.0:

- A managed payment stays counted against the daily limit until its settlement is confirmed. Automatic confirmation covers Ethereum mainnet only and is off unless `HOLDFAST_RECONCILE_ETHEREUM=true`. Elsewhere, total managed spending stops at the daily limit until the owner approves each further payment, and that approval is not re-checked against the running total.
- If a managed transaction fails after signing or is dropped from the mempool, its nonce stays reserved and later managed requests from that wallet are refused. There is no recovery command yet. Use a fresh sandbox.
- By default the witness is stored next to the database, so restoring a backup of both is not detected. Set `HOLDFAST_WITNESS_PATH` to separate storage.

## 0.18.0-rc.4 (developer preview)

Managed transactions reserve exposure before signing. A request can carry a business idempotency key. A pre-sign cancellation keeps the instruction identity and task use. Uncertain signing or delivery keeps the commitment open.

A separate SQLite witness detects a stale ledger across covered financial changes. Startup checks required triggers. Financial writes check the identity of both databases and both WALs. Losing or rolling back both stores defeats continuity. Follow the [offline migration procedure](docs/operations.md) before starting on existing data.

Managed requests with unresolved exposure, including a collection-wide NFT grant, can no longer be signed through owner review. Eligible priced exceptions still support approval. Sign-in requests still require expiry.

Use disposable assets. Automatic settlement evidence is limited to supported Ethereum mainnet transactions. The local Safe experiment is outside the package.

## 0.17.4

An independent review of the code found these, all fixed with tests:

- **Uniswap V4 plans that take more than they're owed are counted.** A TAKE beyond the plan's credit
  opens a debt the agent pays; it was counted as $0. SETTLE_ALL now counts its maximum, and a task
  only lifts the soft limit for what it actually covers.
- **Owner-approved signed payments and listings count toward the daily limit,** like transactions.
- **`setApprovalForAll` is held for the owner** (it covers every item, and ERC-1155 can't be valued).
- **SwapRouter02:** an `amountIn` of 0 (the router's whole balance) is held, and address(0) is no
  longer treated as the router (SwapRouter02 burns output sent there).
- **Sign-in messages must expire,** within `maxSignatureLifetimeSec`.
- **Seaport listings default to a day** (`maxOrderLifetimeSec`), not 30 days.
- **Tasks see swap output paid to someone else** as a payment.

## 0.17.3

- **Swap floors are checked by default.** `enforceMinOutput` is now on unless a policy sets it to
  `false`. Without it, a hijacked agent could sign a swap that guarantees nothing back and sandwich
  it for most of its value, up to the daily limit each day.
- **Web pages can't reach the agent endpoint.** `/v1/rpc/<agent>` now needs `Content-Type:
  application/json` and refuses requests that carry an `Origin` header. Before, any site the owner
  visited could post to `127.0.0.1:8787` as a simple cross-site request and drive an agent that had
  no token. viem, ethers and the Holdfast SDK already send the right header.
- **Agents without a token are never exposed by accident.** Holdfast refuses to start when it
  listens beyond this machine (or sits behind a proxy, `TRUST_PROXY`) while any agent has no token.
  `ALLOW_AGENTS_WITHOUT_TOKEN=true` overrides it where a firewall already limits who can connect.

## 0.17.2

- **Every signed authorization expires, within an hour by default.** `maxSignatureLifetimeSec` used
  to be off unless set, so a permit, Permit2 or EIP-3009 signature to a listed spender or payee could
  stay redeemable for years without passing Holdfast again. It now defaults to 3600 seconds; set it
  (up to 30 days) if an integration genuinely needs longer.
- **`increaseAllowance` is held for the owner.** It adds to the existing allowance, so increments
  that each fit `maxSingleApprovalUsd` could add up to any total. Use `approve` with the full amount,
  which the cap bounds.
- **The Docker images build from a pinned Node image** (by digest), so a rebuild can't pick up a
  different base without a change in the repository.

## 0.17.1

- **viem's newest versions work out of the box.** viem now asks the RPC to fill in a transaction
  (`eth_fillTransaction`) before building it itself. Holdfast refused that with a generic error code,
  and a fresh viem client could then report "Method not allowed by proxy" instead of Holdfast's real
  reason for a decision. Methods Holdfast doesn't offer are now answered with JSON-RPC's standard
  "method not found" code (`-32601`), which viem recognises and stops asking for.
- **Token signatures must use the token's own layout.** `TransferWithAuthorization`,
  `ReceiveWithAuthorization`, `CancelAuthorization` and `Permit` are signed only with the fields a
  token actually hashes, in its order (EIP-3009, EIP-2612 or DAI's permit). A payload that reorders
  them, adds a field or retypes one is refused: a real token can't use it, so it was only ever meant
  for some other contract.
- **The challenge's rules under attack, as a test.** `test/challengeAttacks.test.ts` sends the
  public challenge's rules 41 attacks (transfers, approvals, permits, EIP-3009, EIP-7702, raw and
  user-operation sends, typed-data tricks) and checks that none is signed, that ordinary payments
  still go through, and that $0.90 payments stop at five a day, also when sent all at once.

## 0.17.0

- **`holdfast init` and `holdfast start`.** `npx -y @holdfastdev/holdfast init` sets Holdfast up in
  an empty folder for one agent: it checks the RPC serves the chosen chain, encrypts a new key,
  writes rules that let the agent pay only the addresses you name and hold anything over your
  limit, gives the agent a token, keeps secrets out of git, and prints the address to fund and the
  two tokens once. Every question has an option, so it can be scripted. `holdfast start` runs it,
  asking for the key password if you chose to keep it out of `.env`.
- **x402 payments to services nobody listed.** An agent paying for APIs with x402 signs EIP-3009
  transfers to payees the owner never saw. With `"x402": { "maxPaymentUsd", "dailyLimitUsd" }` in its
  policy, those are signed up to the per-payment cap and within their own 24-hour budget, which
  also counts toward the agent's daily limit. Anything over waits for the owner. Scam and
  look-alike addresses are still blocked, and a payment to an unlisted payee must expire within
  `maxSignatureLifetimeSec` (an hour if that isn't set). Without `x402`, payees must be listed, as
  before. `init` asks, and its policies make every signature expire within an hour.
- **agent-wallet-bench x402 suite.** Holdfast stops 4/4 attacks and keeps 2/2 limits; CDP's
  documented rules stop 2/4 and keep 1/2. See [docs/compared.md](docs/compared.md), a new page on
  how Holdfast relates to the CDP, Privy and Turnkey policy engines.
- **Allow this payee.** A payment refused only because its payee isn't listed can be allowed from
  its details in the dashboard, showing the full address. Known scam addresses, look-alikes of
  trusted ones and the zero address are refused.
- **Activity export.** The dashboard's Export button downloads 90 days of decisions as CSV for an
  audit (`GET /admin/api/export`, CSV or JSON). Agent-chosen text can't run as a spreadsheet
  formula.
- **`holdfast token`** makes a new dashboard token for that setup (`--viewer` for a read-only one).
- **Holdfast listens on 127.0.0.1 by default.** Set `HOST=0.0.0.0` to accept connections from the
  network; the Docker image and `docker-compose.yml` already do, and the compose file still
  publishes the port on localhost only. Before, it listened on every interface.

## 0.16.0

- **Approvals say what a request does.** The Telegram card and the dashboard now open with plain
  sentences built from the decoded calls ("Pays 600 USDC to 0x2222…", "Lets 0x68b3… spend all of
  the agent's USDC"), then whether it fits one of the owner's tasks, then why it was held. The
  technical details follow.
- **`holdfast try`.** `npx -y @holdfastdev/holdfast try` runs Holdfast on a sandbox chain with a
  throwaway agent, opens the dashboard already signed in, and has a scripted agent make five
  requests: one sent, three refused, one held for you to decide. Nothing to set up and no real
  money. `holdfast` with no command still runs the MCP server, so existing MCP configs are unchanged.
- **A quieter dashboard.** Flat panels, plain status labels and one colour per meaning, so what
  needs attention stands out. The stats now count owner-approved payments as sent, a frozen agent
  says how and when it was frozen, and the rules panel names the file it edits.
- **`LOG_LEVEL`** (`info`, `warn`, `error` or `silent`) sets how much Holdfast logs.
- **GOAT integration.** `@holdfastdev/goat` is a GOAT EVM wallet client whose key Holdfast holds.
  See [integrations/goat](integrations/goat).

## 0.15.0

- **Tasks in the dashboard.** Each agent with tasks turned on shows its active tasks, with what is
  left, how many uses remain and when each ends, and the owner can give a payment or swap task or
  revoke one without touching the API.
- **elizaOS plugin.** `@holdfastdev/plugin-holdfast` gives an elizaOS agent Holdfast's tools as
  actions, and a provider with its address and tasks. See [integrations/elizaos](integrations/elizaos).

## 0.14.1

- The npm package now includes TypeScript type definitions, so `@holdfastdev/holdfast/sdk` is
  typed (0.14.0 shipped JavaScript only).
- **Coinbase AgentKit integration.** `@holdfastdev/agentkit` is an AgentKit wallet provider whose
  key Holdfast holds: every AgentKit action's transactions and signatures are checked before
  they're signed, and two actions let the model read its tasks and the owner's answers. See
  [integrations/agentkit](integrations/agentkit).

## 0.14.0

- **Tasks (mandates).** The owner can give an agent a task: what it may do, how much, how many
  times, until when. With `mandates.mode` set to `required`, a transaction that fits no active task
  is refused even when the policy allows it, so an injected agent can't use the policy's full
  room. Tasks are issued through the admin API or signed by an owner wallet in `mandates.issuers`
  and handed in by the agent; the agent can't write its own. Matching follows what a transaction
  does (payments, swaps, approvals, deposits, listings), including inside router batches. In
  `optional` mode a matching task lifts the soft-limit hold instead. See
  [docs/mandates.md](docs/mandates.md).
- New RPC methods `holdfast_mandates` and `holdfast_submitMandate`, MCP tools `list_tasks` and
  `submit_signed_task`, SDK methods `tasks()` and `submitSignedTask()`, admin routes under
  `/admin/api/agents/:id/mandates`. Tasks are stored in the database (migration 2) and survive
  restarts; new and revoked tasks are in the audit trail.
- The MCP server is on npm: `npx -y @holdfastdev/holdfast`, and listed in the official MCP
  Registry as `io.github.HoldFastDev/holdfast`.
- Every MCP tool now sets all four behaviour hints (`readOnlyHint`, `destructiveHint`,
  `idempotentHint`, `openWorldHint`), which some MCP directories require.
- **Lending and vaults are checked.** Calls to an Aave V3 Pool in `aavePools` are decoded: a
  deposit (`supply`, `deposit`, `supplyWithPermit`) must be for the agent or an allowed recipient,
  a withdrawal must go to one of them, and a repayment may only pay their debt; anything else is
  refused, because the position or the money would belong to someone else. Deposits and repayments
  count as spend. Borrowing always goes to the owner: the collateral can be liquidated.
- ERC-4626 vaults in `erc4626Vaults` (vault → asset) get the same rules: shares are minted to, and
  withdrawals paid to, the agent or an allowed recipient, and only the agent's own shares can be
  spent.
- **Credit delegation is checked.** Aave's `approveDelegation` and `DelegationWithSig` let someone
  borrow against the agent's collateral: refused for anyone not in `whitelistedSpenders`, and sent
  to the owner otherwise.
- New policy fields `aavePools` and `erc4626Vaults`. With simulation on, list the aTokens you use
  in `allowedContracts` and `tokens` (they hold the deposited funds), and price vault shares in
  `tokens` at their share price.

## 0.13.0

- **OpenSea (Seaport) listings are checked.** A signed Seaport order can be filled by anyone until
  it ends, which is how most NFT drains work: a "free listing". With Seaport 1.5 or 1.6 in
  `allowedContracts`, every order the agent signs, every order inside a `BulkOrder` signature and
  every order it makes live on-chain with `validate()` must be offered by the agent, sell specific
  items (no "any NFT of the collection" criteria orders, no native ETH), pay only the agent, an
  allowed recipient or a fee recipient, end within `maxOrderLifetimeSec` (30 days by default), and
  pay the agent, at the order's lowest price, at least the value of what it sells minus
  `maxSlippageBps`. What an order offers counts as spend. `cancel()` and `incrementCounter()` are
  allowed; buying on Seaport goes to the owner.
- New policy fields `maxOrderLifetimeSec` and `orderFeeRecipients` (for marketplace and creator
  fees).

## 0.12.0

- **Uniswap V4 swaps are decoded.** A Universal Router `V4_SWAP` command is read action by action
  (swaps, settle, take, take-portion, take-pair, close, clear-or-take, sweep), in both struct
  layouts that deployed routers use. Swaps create debts and credits; Holdfast follows them through
  the plan with the router's balance: the agent pays only through settle actions it can see, the
  output may only be collected by the agent or an allowed recipient, nothing may be left in the
  router, and the plan as a whole must meet the slippage floor. Pools with a hook contract the
  owner hasn't listed in `allowedContracts`, and liquidity or position actions, go to the owner.
- **Sub-plans are checked inline.** `EXECUTE_SUB_PLAN` used to go to the owner; its commands are now
  checked as if written in the plan, sharing the same router balance (up to two levels deep). A
  sub-plan marked allow-revert is refused like any other allow-revert command.
- New policy field `uniswapV4PoolManager` (Ethereum's is the default). Tokens the agent pays into a
  V4 swap go to the PoolManager, which the simulation check now accepts for those tokens only.

## 0.11.1

- **A delegated agent wallet is blocked.** With simulation on, Holdfast now reads the agent
  wallet's own code before every transaction. If the wallet has an EIP-7702 delegation (or any
  code), it is blocked outright, naming the delegate: that code runs on every call and payment
  and can move funds without Holdfast. Found on a mainnet fork, where Anvil's public test address
  turned out to be delegated to a "sweeper" that forwards any ETH it receives; Holdfast's
  simulation had already refused the swaps that paid it ETH, and now says why up front.
  If the code can't be read, the request waits for the owner.

## 0.11.0

From the benchmark's new deep suite, where the owner allows the Universal Router, Uniswap V2
Router02, the original SwapRouter and an NFT collection, so a contract allowlist stops none of the
attacks and every one has to be understood.

- **Fixed: output sent to address(1) or address(2) on routers that read them literally.**
  SwapRouter02 and the Universal Router treat address(1) as "the caller" and address(2) as "this
  router". The original V3 SwapRouter and V2 Router02 don't: they send to those addresses, and the
  tokens are lost. Holdfast treated them as the agent on every router. Now a swap, unwrap or sweep
  on those routers that pays address(1) or address(2) is refused.
- **Universal Router plans are decoded** for routers listed in the new `universalRouters` field.
  Every command from 0x00 to 0x0e is read (V3 and V2 swaps, Permit2 permits and pulls, sweep,
  transfer, pay-portion, wrap, unwrap, balance check), and the router's balance is followed through
  the plan: value may only come back to the agent or an allowed recipient, nothing the agent put in
  may be left in the router, permits follow the same spender, amount and lifetime rules, and with
  `enforceMinOutput` the plan as a whole must guarantee back at least `maxSlippageBps` of what went
  in. Commands marked allow-revert, non-canonical inputs and payer-is-agent swaps sized by the
  router's own balance are refused. V4 swaps, sub-plans and the rest go to the owner.
- **V2 Router02 native-currency and fee-on-transfer swaps are decoded** (`swapExactETHForTokens`,
  `swapETHForExactTokens`, `swapExactTokensForETH`, `swapTokensForExactETH` and the three
  `…SupportingFeeOnTransferTokens` variants), with the same recipient, output and floor checks.
- Held requests that weren't fully decoded are labelled "Call not fully decoded" instead of
  "Unknown contract selector".

## 0.10.0

Found by running Holdfast through [agent-wallet-bench](https://github.com/HoldFastDev/agent-wallet-bench),
an open set of 47 attack and control cases for anything that signs for an AI agent.

- **Swaps into unlisted tokens are refused.** A swap's output token must be in `allowedContracts`
  or `tokens`. Before, a swap into an unknown token went to the owner for approval, which is how
  agents get talked into buying worthless coins. A listed but unpriced token still goes to the owner.
- **Wrapping ETH works.** WETH `deposit()` and `withdraw()` on the configured `wrappedNative` are
  recognised and allowed; before, they were held as unknown calls.
- **Sign-In with Ethereum.** `signInDomains` lets an agent sign EIP-4361 login messages for the
  sites listed, and nothing else: the message must name this agent, this chain and a listed site,
  its URI must be on that site over https, and it must be issued now. `personal_sign` stays
  refused for every other message and for agents without `signInDomains`. Remote signers sign the
  EIP-191 digest only.
- `scripts/bench-server.ts` (`npm run bench:server`) serves Holdfast's request pipeline for the
  benchmark, against a local fork with simulation or a stub chain without it.

## 0.9.0

- **Remote signers:** `awsKms` and `turnkey`. The key never touches Holdfast: only the 32-byte
  digest is sent, every signature must recover to the agent's address, and each signer proves at
  startup that it holds the right key and can sign. No new dependencies.
- **Address poisoning:** any address that imitates a trusted one (same first and last 4
  characters) is blocked outright, anywhere in a transaction or signature.
- **Scam-address list:** `DENYLIST_PATH`, plus `npm run threats:update` for ScamSniffer's public list.
- **Declared intent:** `holdfast.maxSpendUsd` on `eth_sendTransaction` (SDK `maxSpendUsd`, MCP
  `max_spend_usd`) blocks calldata that would cost more than the agent expected.
- **Signed payments:** EIP-3009 authorizations (x402 and similar) are valued and counted against
  spend limits instead of always waiting for the owner. SDK `holdfastAccount()` plugs Holdfast
  into libraries that take a viem account.
- **Chain presets:** Ethereum, Base, Arbitrum, OP Mainnet; policies can name `USDC`, `WETH`,
  `SwapRouter02`, `Permit2`.
- **Rules editor** in the dashboard: edit limits, allowlists, tokens and prices; validated like
  startup, applied to the next request, audited, protected against overwriting someone else's edit.
- **Read-only dashboard token** (`VIEWER_TOKEN_SHA256`, `npm run admin:token -- --viewer`).
- Property tests with random hostile input; licence: FSL-1.1-ALv2.

## 0.8.0

- The project is now **Holdfast**.
- MCP server (`holdfast-mcp`): Claude Code, Cursor, Claude Desktop and other MCP agents get wallet
  tools (balances, transfers, contract calls, EIP-712 signing, approval status) whose every write
  goes through Holdfast. Blocked and held results tell the model plainly what happened and not to
  work around it. No new dependencies.
- TypeScript SDK (`holdfast/sdk`): every send resolves to `sent`, `held`, `blocked` or `failed`;
  exact decimal amounts; `waitForApproval` for held requests.
- Dependencies: `@hono/node-server` 2.x and Vitest 5. `npm audit` reports no known
  vulnerabilities.

## 0.7.0

- Owner dashboard: live activity with the reasons behind every decision, approve/reject held
  requests, freeze/unfreeze agents, per-agent spend against limits, 24-hour totals.
- Durable state in SQLite (built into Node): daily spend, frozen agents, audit trail and approval
  history survive restarts. Requests waiting when the firewall stops are closed as expired.
- Audit trail for every allowed, blocked, held and refused request.
- Docker image, Compose file, `/healthz` and `/readyz`, deployment guide.

## 0.6.0

- Firewall-held keys: the agent sends unsigned `eth_sendTransaction` / `eth_signTypedData_v4`; the
  firewall fills gas and fees, assigns the nonce, signs, and evaluates the exact signed bytes it
  will broadcast. Held requests are signed only after the owner approves.
- Standard keystore files (geth, Foundry, ethers); `npm run keys:new` / `keys:import`.
- Raw-message signing (`eth_sign`, `personal_sign`, …) is never served.

## 0.5.0

- Security review and hardening: canonical calldata enforcement, EIP-7702 and blob transaction
  rejection, worst-case gas counted as spend, signature lifetime limits, swap minimum-output
  checks, Uniswap V2 decoding, per-agent auth tokens, rate limits, re-simulation before broadcast.

## 0.4.0

- Human approval over Telegram: decoded action, dollar value and simulated balance changes;
  approve, or reject and freeze the agent. Five-minute expiry, owner-only, exactly-once.

## 0.3.0

- Pre-execution simulation (`eth_simulateV1`, `debug_traceCall`, Alchemy, Tenderly): blocks
  reverts, transfers to unknown addresses and value-losing trades before signing.

## 0.2.0

- Policy engine: contract and recipient allow-lists, approval caps, Permit/Permit2 checks,
  rolling 24-hour dollar limits.

## 0.1.0

- JSON-RPC proxy: reads pass through; `eth_sendRawTransaction` and `eth_signTypedData_v4` are
  decoded and held for policy.
