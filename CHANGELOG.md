# Changelog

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
