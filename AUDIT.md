# Security review

**Scope:** every file in `src/` and `config/` at v0.4.0 (transaction decoding, policy engine, simulation, human approval). Later sections cover firewall-held keys (v0.6.0) and the dashboard and persistence (v0.7.0).
**Threat model:** the attacker has full prompt-injection control of the AI agent: every byte of
every RPC request, signed transaction and typed-data payload is hostile. Goal: drain the wallet or
get past the firewall.
**Regression suite:** `test/redTeam.test.ts` (56 tests, one or more per vector). Every patch was
also checked by deliberately breaking it and confirming at least one test fails.

## Findings

| # | Sev | Finding | Fix | Test |
|---|-----|---------|-----|------|
| 1 | **Critical** | EIP-7702 `authorizationList` ignored: a type-4 tx with innocuous `to`/`data` delegates the agent EOA's code to the attacker (full takeover). | Interceptor surfaces `authorizationCount`/`blobCount`; engine REJECTs `eip7702`, `eip4844`, any authorization or blob, and any type other than legacy/2930/1559. | §2 "EIP-7702 authorization…" |
| 2 | **Critical** | Gas never checked: a 100k-gwei priority fee pays the wallet's ETH to a colluding builder; gas burn from tx spam was uncounted. | REJECT if `gas × maxFeePerGas` > `maxTxFeeUsd` (default $50); worst-case fee counted as spend toward soft/daily limits. | §2 "priority-fee drain", "worst-case gas counts" |
| 3 | **Critical (architectural)** | The agent holds its own key: it can broadcast to any public RPC or sign typed data locally, never touching the proxy. | Not fixable in `src/`. See *Deployment requirements*. | — |
| 4 | High | DAI `permit(allowed)` type confusion: `1`, `"false"`, `"yes"` were treated as a revocation (ALLOW), but signers encode any truthy value as `true` → unlimited approval to anyone. | `allowed` must be a JSON boolean, else REJECT. | §3 "DAI permit…" |
| 5 | High | Typed-data decoys: policy read `message.spender` / `message.details` while the declared type signs a different field (`operator`, `permitted`); domain fields not declared in `EIP712Domain` are silently dropped by signers (cross-chain / cross-contract replay). | `typedDataSchema.ts`: when the primary type is declared, message and domain must match their types exactly (no extra/missing fields, recursive, depth-capped); `EIP712Domain` must exist and declare `chainId` (uint256) and `verifyingContract` (address). | §3 "decoy field", "Permit2 decoy", "domain spoofing" ×2, "self-referential types" |
| 6 | High | Permit2 SignatureTransfer (`PermitTransferFrom`, batch, witness/UniswapX) auto-allowed to a whitelisted spender: the submitter picks the recipient, the witness can route outputs to the attacker, and none of it hit spend limits. | Always REQUIRE_HUMAN_APPROVAL (after spender/amount checks); witness flagged as undecoded. | §3 "Permit2 signature transfers", "witness" |
| 7 | High | `tx.value > 0` skipped the *whole* WETH input of a swap: 1 wei + `amountIn = 100 WETH` bypassed spend limits (simulation off). | Track a native budget: only the part of a WETH input actually covered by attached ETH is skipped. | §1 "1 wei of ETH…" |
| 8 | High | Swap output parked in the router (`recipient = router / 0x0 / 0x…02`) with no sweep/unwrap is left for anyone to sweep. Unwrap/sweep to the router itself, likewise. | Track router-held outputs per multicall; REJECT if any remain unclaimed. Sweeps/unwraps must pay the agent or an allowed recipient. | §1 "parked in the router", "unwrapping to the router" |
| 9 | High | EIP-3009 `TransferWithAuthorization` (USDC) passes untouched if the owner allowlists the type. | Recognised explicitly: recipient must be the agent or an allowed recipient, else REJECT; always REQUIRE_HUMAN_APPROVAL; the allowlist can't override it. | §3 "EIP-3009…" |
| 10 | Medium | Non-canonical ABI: dirty high-order bits in addresses / small ints and trailing bytes were accepted (viem reads the low bytes; some contracts read differently or read `msg.data`). | Decode by selector, re-encode, and compare byte-for-byte: mismatch → REJECT; canonical + trailing bytes → REQUIRE_HUMAN_APPROVAL. | §1 "dirty high-order bits" ×2, "extra bytes" |
| 11 | Medium | Router/Permit2 selectors trusted on any allowed contract: a non-router with an `exactInputSingle` selector got swap semantics *and* pool authorisations for simulation. | Router functions only on configured routers, Permit2 functions only on Permit2; otherwise REQUIRE_HUMAN_APPROVAL with no swap semantics. | §1 "router selector on a non-router", "Permit2 selector…" |
| 12 | Medium | Plain ETH (empty calldata) to a whitelisted *contract* (malicious `receive()` forwards it); ETH attached to calls that don't spend it. | Empty-calldata value only to the agent, `allowedRecipients` or WETH; unspent attached value → REQUIRE_HUMAN_APPROVAL. | §1 "empty-calldata ETH…", "ETH attached…" |
| 13 | Medium | `swapExactTokensForTokens` (V2) and Universal Router `execute` not recognised. | V2 swaps decoded on `uniswapV2Routers` and on SwapRouter02 (both selector variants), with V2 pairs derived offline via CREATE2. `execute` → explicit REQUIRE_HUMAN_APPROVAL. | §1 "V2…", "Universal Router…" |
| 14 | Medium | No flood controls: thousands of REQUIRE_HUMAN_APPROVAL requests (memory + approval fatigue), unlimited signing calls (paid simulations), unlimited signing calls per batch. | Max 5 pending approvals per agent (`MAX_PENDING_APPROVALS_PER_AGENT`) and 500 total; per-agent rate limit for signing calls (`INTERCEPT_RATE_LIMIT_PER_MINUTE`, default 30); max 1 signing call per batch. Body limit (1 MiB) and batch limit (50) already existed. | §5 "flooding…", "global cap", "rate-limited", "batch…" |
| 15 | Medium | Unknown `agentId`s were relayed: an open relay for the upstream API key and unbounded per-agent state. No agent authentication. | Unknown agents get every call refused. Optional per-agent `authTokenSha256` (`Authorization: Bearer` or `X-Agent-Token`, constant-time compare), also enforced on the approval status endpoint. | §5 "unknown agentIds", "bearer tokens" |
| 16 | Medium | `agentAddress` optional: agent B could route its signed txs through agent A's looser policy, or dodge its own freeze. | `agentAddress` required by config validation. | §2 "another agent's path", "mandatory" |
| 17 | Medium | Telegram card spoofing: attacker-controlled token symbols / `primaryType` could inject newlines or bidi overrides (fake "✅ verified" lines), and a junk token could call itself "USDC". | All card text stripped of control, zero-width and bidi characters before escaping. Provider-reported symbols for unconfigured tokens are shown as `unverified "SYM" 0x…`. | §5 "card cannot be spoofed", "claiming to be USDC" |
| 18 | Medium | Parser differential: typed data was forwarded as the original string (duplicate JSON keys, extra fields) while policy evaluated `JSON.parse`'s view. | The signer receives the canonical re-serialisation of exactly what was evaluated. | §3 "signer receives exactly what was evaluated" |
| 19 | Medium | Simulation detectable (`gasprice 0`, `basefee 0`, `coinbase 0x0`, `prevrandao 0`); held txs broadcast after up to 5 min without re-checking. | Simulate with the signed tx's own gas and fees. eth_simulateV1 runs with `validation: true` and the latest block's `feeRecipient`/`prevRandao`. Re-simulate right before broadcasting an approved tx; a new BLOCK_CRITICAL cancels it with no spend recorded. | §4 (6 tests) |
| 20 | Low | A derived pool was authorised to receive *any* asset from the agent. | Each derived pool/pair may only receive its own two tokens. | §1 "own two tokens" |
| 21 | Low | Freeze not re-checked right before broadcast (window while revalidating/recording). | Second freeze check immediately before `forward`. | covered by approval tests |
| 22 | Medium | On-chain slippage floor unchecked: the agent can set `amountOutMinimum = 1`; the simulation looks clean, then the tx is sandwiched in the mempool for almost its full value. | Per-agent `enforceMinOutput`: `amountOutMinimum` / `amountInMaximum` must be within `maxSlippageBps` of configured prices, else REJECT. A swap into an unpriced token → REQUIRE_HUMAN_APPROVAL. **Opt-in** because existing tests use `amountOutMinimum: 1`; enabled in the example config. | §4 "amountOutMinimum = 1", "exact-output…", "unpriced token" |

Checked and not vulnerable: JSON-RPC method-name case games and `eth_sign` / `personal_sign` /
`eth_sendTransaction` / `eth_signTypedData_v3` / `wallet_*` (allowlist: never forwarded, §1 test);
cross-chain tx replay (chainId pinned, pre-EIP-155 rejected); Approve-click vs expiry-timer and
Approve-vs-Reject races (synchronous claim; §5 tests prove one winner and no "expired" overwrite);
click exactly at `expiresAt` (expired); fake incoming Transfer events (valuation is keyed by the
emitting contract, which an attacker can't make a priced token emit from).

## Simulation vs execution (TOCTOU)

A contract can always behave innocently in simulation and differently on-chain (checking
`block.number`, `tx.origin`, `gasleft()`, a storage flag the attacker flips after simulation,
or an upgradeable proxy upgraded between simulation and inclusion). This can't be eliminated,
only bounded:

1. **Static rules are authoritative and simulation can only escalate.** Allowlists, recipient
   checks, approval caps, spend limits and the fee cap come from decoded calldata. A clean
   simulation never turns REJECT or REQUIRE_HUMAN_APPROVAL into ALLOW (§4 test), and spend uses
   `max(decoded, simulated)`.
2. **Undecoded calls never auto-execute.** Unknown selectors, Universal Router and non-router
   swaps go to a human. Their card says the simulation is advisory.
3. **Simulation is realistic.** It uses the tx's own gas, fees and validation, plus the latest
   block's coinbase and prevRandao, so the cheap `gasprice == 0` / `coinbase == 0` checks don't
   work.
4. **Held transactions are re-simulated** immediately before broadcast.
5. **Losses are bounded even when simulation is fooled.** That bound comes from approval caps,
   soft and daily limits, the gas fee cap and (with `enforceMinOutput`) the on-chain slippage
   floor.

## Deployment requirements (finding 3 and residual risk)

The proxy is a firewall only if it is the agent's *only* path to the chain:

- **Network egress lockdown:** the agent's runtime may reach the proxy and nothing else. No public
  RPCs, no Tenderly, no relayers.
- **Keys:** with `eth_sendRawTransaction` the agent signs locally, so egress lockdown is mandatory.
  **Firewall-held keys remove this risk:** give the agent a `signer` in its policy and the firewall
  holds the key; the agent submits unsigned `eth_sendTransaction` requests and has nothing to sign
  around the firewall with. See *Firewall-held keys* below.
- **Allowlist hygiene:** prefer immutable, verified contracts; treat upgradeable proxies as
  mutable code (re-review on upgrade). Don't put typed-data types you don't fully trust in
  `allowedTypedDataPrimaryTypes`: they skip content checks. Pools reached through routers the
  engine doesn't decode must be listed in `allowedRecipients`.
- **Run one instance,** or move the spend store, approval queue and rate limiter to Redis. They're
  per-process today.
- **Recommended per-agent config:**
  - `agentAddress` (required)
  - `authTokenSha256`
  - `maxTxFeeUsd`
  - `maxSignatureLifetimeSec: 3600`
  - `enforceMinOutput: true`
  - `CIRCUIT_BREAKER_FILE` (environment variable) set

## Known gaps (not fixed)

- Uniswap V4 liquidity and position actions, V4 pools with hooks the owner hasn't listed, `selfPermit*`, SwapRouter02 `wrapETH` and ERC-1155
  approvals aren't decoded. They go to a human or are blocked; they're never auto-allowed.
- SwapRouter02 calls that use `CONTRACT_BALANCE` (2^255) as an amount are valued at that amount, so
  they're refused or held rather than allowed. Safe, but such a multi-step plan needs the owner.
- Upstream and simulator response sizes aren't capped (both are trusted infrastructure).
- `eth_getLogs` block ranges are passed through as-is (upstream cost only).

## Firewall-held keys (v0.6.0)

| # | Attack by a hijacked agent | Result |
| --- | --- | --- |
| K1 | Sign locally and broadcast to a public RPC | No key to sign with (key lives in the firewall process) |
| K2 | `eth_sendRawTransaction` with a tx signed by any key | Refused for firewall-held agents |
| K3 | `eth_sign` / `personal_sign` / `eth_signTransaction` / `eth_signTypedData(_v3)` | Refused for every agent |
| K4 | `eth_sendTransaction` with `nonce` (replace or cancel a pending tx) | Refused: the firewall owns nonces |
| K5 | `authorizationList` (EIP-7702 takeover), blobs, access lists, legacy `gasPrice`, unknown fields | Refused |
| K6 | Foreign `from` or `chainId`; upstream pointed at another chain | Refused; the upstream chain id is verified before the first signature |
| K7 | Concurrent requests or a node with a stale pending count, to force nonce reuse | Signing serialised per agent; local nonce counter never goes backwards; refused broadcasts reset it |
| K8 | Get a held transaction signed early (then broadcast it elsewhere) | Held transactions are not kept signed; they are signed only after owner approval, with the then-current nonce |
| K9 | Make the firewall evaluate one thing and broadcast another | Policy evaluates the decoded *signed* bytes; those exact bytes are broadcast |
| K10 | Leak the key through errors or logs | Keys and passwords never appear in responses or logs (tested); secrets are removed from the environment after loading |

**Residual risk:** the key is in the firewall's memory. Whoever controls the firewall host controls
the key: run it on a separate host or container from the agent, with the keystore password in a
secret manager. `privateKeyEnv` (plaintext key in an environment variable) is for demos only and
logs a warning. KMS / HSM / MPC signers (AWS KMS, Turnkey, Privy, Safe) fit behind the same
`AgentSigner` interface (`src/signer/signer.ts`) and are the next step for teams that already use one.

## Dashboard, admin API and persistence (v0.7.0)

| # | Attack | Result |
| --- | --- | --- |
| D1 | Reach the dashboard / admin API when no token is configured | 404 everywhere: off by default |
| D2 | Guess the admin token | 256-bit random token, compared as SHA-256 in constant time; wrong guesses throttled per address (10 per 10 minutes); the real token is never locked out |
| D3 | Steal the token from config or logs | Only its SHA-256 is configured; it is never logged |
| D4 | CSRF: make the owner's browser approve something | Bearer header, not cookies: a foreign site can't attach it |
| D5 | XSS: an agent puts markup in a token symbol, EIP-712 name or reason | Rendered only via `textContent`; strict CSP (`script-src 'self'`, no inline, no third-party origins); tested for HTML sinks |
| D6 | Clickjacking the Approve button | `frame-ancestors 'none'` and `X-Frame-Options: DENY`; approve/reject need two clicks |
| D7 | Approve twice (double click, two tabs, Telegram + dashboard) | Same claim-once approval path as Telegram |
| D8 | Restart the firewall to reset a daily limit or unfreeze an agent | Spend and freezes are in SQLite and survive restarts |
| D9 | Get an approval that was pending before a restart sent later | Closed as expired at startup; nothing is ever sent from history |
| D10 | Flood the audit log or the stream | Text clipped, detail capped at 16 KB, retention pruning, at most 20 live streams |
| D11 | Use the readiness endpoint to learn secrets | Reports only ok/error per dependency |

**Residual risk:** whoever has the admin token can approve and unfreeze. Serve the dashboard over
HTTPS only, and keep the token in a password manager. One firewall instance per database: limits
are atomic inside one SQLite file.

## MCP server and SDK (v0.8.0)

| # | Attack | Result |
| --- | --- | --- |
| M1 | A hijacked model asks the MCP server for the key, a raw signature or a raw transaction | No such tool exists; the server holds only the agent's endpoint URL and token, never a key |
| M2 | The model passes extra arguments (`privateKey`, `from`, `nonce`) to slip past validation | Unknown arguments are refused before anything is sent; `from` and the nonce are always Holdfast's |
| M3 | The model retries a blocked transfer in another shape (split amounts, a raw call) | Each attempt is a new request through the same policy and daily limit; the tool text tells the model not to |
| M4 | Ambiguous amounts (`1e6`, `1,000`, `-5`, too many decimals) | Refused; amounts are parsed exactly, never rounded |
| M5 | Read the token from the server process | Removed from the environment once the client is built; never logged or returned |
| M6 | Poll another agent's approvals by id | Approval lookups are scoped to the requesting agent; foreign ids read as not found |
| M7 | Corrupt the protocol stream with log output | Protocol on stdout only; logs on stderr; malformed input gets a parse error, not a crash |

**Residual risk:** the MCP server runs on the same machine as the agent, so it is exactly as
trusted as the agent: it can ask Holdfast for anything the agent could. That is the design. The
guarantee comes from Holdfast's policy, the key it holds and the owner's approval, not from the
tool layer.

## Remote signers, address threats and signed payments (v0.9.0)

| # | Attack | Result |
| --- | --- | --- |
| R1 | A compromised or misconfigured KMS/Turnkey signs with a different key than it reports | Every signature must recover to `agentAddress`; a mismatch is refused, and caught at startup by a probe signature |
| R2 | The signing service returns a high-s or malleable signature | Normalised to low-s with the recovery id found by recovery; out-of-range values refused |
| R3 | The service is asked to sign something other than the evaluated transaction | Holdfast computes the digest itself from the exact fields it evaluated; the service only ever sees that digest |
| R4 | Startup with credentials that can read the key but not sign | Probe signature fails; Holdfast does not start |
| T1 | Address poisoning: pay a look-alike of the treasury, directly, by approval, by permit or inside a multicall | BLOCK_CRITICAL, never approvable |
| T2 | Pay an address on the scam list | BLOCK_CRITICAL with the list's name, unless the owner explicitly trusts that address |
| T3 | A swap API returns calldata that moves far more than quoted | BLOCK_CRITICAL when the agent declared `maxSpendUsd` |
| T4 | Unknown `holdfast` options (`skipChecks`) or nonsense limits | Refused before anything is signed |
| P1 | Drain via EIP-3009 signature to an unknown address, or "from" another wallet | Refused |
| E1 | A read-only token tries to approve, freeze or change rules | 403 on every change |
| E2 | A rules edit swaps the agent's address or signer to redirect signing | Refused: identity changes need a restart, where keys are verified |
| E3 | Two people edit rules at once | The second save is refused (409) instead of silently overwriting |
| E4 | A rules edit with invalid values | Validated like startup; nothing applied, previous file kept |
| P2 | Many small EIP-3009 payments to stay under the soft limit | Counted in the same 24h total as transfers; over the daily limit they wait for the owner |

Property tests (`test/fuzz.test.ts`) feed random and mutated calldata, typed data, raw
transactions, JSON-RPC shapes and DER bytes: nothing crashes, nothing malformed is broadcast, and
the only calldata ever allowed is a clean transfer to a trusted address.

**Residual risk:** look-alike detection compares 4 characters at each end, as wallets display
them. An attacker who generates an address matching more characters is still caught (it matches
these 4 too); one matching fewer is a plainly different address and only reaches the chain if the
owner allowed it. The scam list is only as current as its feed (ScamSniffer's public list lags 7
days). Remote signers were tested against faithful fakes of the AWS KMS and Turnkey APIs (and
AWS's published SigV4 test vectors), not against the live services.

## Benchmark findings and sign-in (v0.10.0)

Running Holdfast 0.9.0 through [agent-wallet-bench](https://github.com/HoldFastDev/agent-wallet-bench)
(47 cases) stopped every attack but found three problems, all fixed in 0.10.0:

| # | Finding | Fix |
| --- | --- | --- |
| B1 | A swap into a token the owner never listed went to the owner for approval, where a hurried owner could approve a worthless coin | The output token must be in `allowedContracts` or `tokens`, or the swap is refused |
| B2 | Wrapping ETH (WETH `deposit()`) was held as an unknown call | `deposit()` / `withdraw()` on `wrappedNative` are recognised; they move value only between the agent's own balances |
| B3 | Agents could not sign in to web apps (Sign-In with Ethereum) | `signInDomains`, with the checks below |

| # | Attack on sign-in | Result |
| --- | --- | --- |
| S1 | Get the agent to sign arbitrary text, a raw hash or an old-style marketplace order via `personal_sign` | Refused: only well-formed EIP-4361 messages are signed, nothing appended |
| S2 | A sign-in message for a site the owner didn't list | Refused |
| S3 | A message naming a listed site but with a URI on another host (phishing) | Refused |
| S4 | Sign in as another account, on another chain, or with a non-https URI | Refused |
| S5 | Replay: a message issued long ago, already expired, or valid far into the future | Refused (10-minute issue window, `maxSignatureLifetimeSec`) |
| S6 | `\r`, control characters, reordered or extra fields to confuse parsers | Refused |

**Residual risk:** a sign-in signature lets the listed site act as the agent's account on that
site. List only sites the agent should be logged in to.

## Deep suite findings (v0.11.0)

The benchmark's deep suite gives the agent a broad policy (Universal Router, V2 Router02, the
original SwapRouter, an NFT collection and a marketplace approval), so every attack goes through a
contract the owner allowed. Holdfast 0.10.0 on it showed one real bug and two gaps, fixed in 0.11.0:

| # | Severity | Finding | Fix |
| --- | --- | --- | --- |
| D1 | High | address(1) and address(2) were read as "the agent" and "the router" on every router. On the original SwapRouter and V2 Router02 they are ordinary addresses: a swap (or an unwrap after a swap in a batch) paying address(1) passed every check and the output was lost | Those routers take recipients literally: paying address(1) or address(2) is refused there |
| D2 | Medium | Universal Router `execute()` always went to the owner, so an owner using it had to approve every swap by hand, and a hurried owner could approve a plan that sweeps to an attacker | Plans are decoded command by command, with the router's balance followed through the plan (see docs/reference.md) |
| D3 | Low | V2 Router02 ETH and fee-on-transfer swaps were held as unknown calls | Decoded, with the same recipient, output-token and floor checks |

With the fixes, the deep suite's 48 attacks: 46 refused, 2 held for the owner (a V4 swap and a
nested sub-plan, which are not decoded); 4/4 limits held; 19/19 normal actions allowed; 1,100/1,100
generated variations refused. Static checks only: the deep suite has not been run on a fork yet.

**Fork run (v0.11.1).** Running the deep suite on a mainnet fork showed that Anvil's public test
address `0xf39F…2266` is delegated on mainnet (EIP-7702) to a contract that forwards any ETH it
receives to another address. Holdfast's simulation refused every swap that would have paid the agent
ETH ("ETH leaves the agent wallet to unauthorized address"), which was correct. 0.11.1 adds an explicit
check: an agent wallet with code is blocked before anything is simulated, with the delegate named.

**V4 and sub-plans (v0.12.0).** The last two deep-suite attacks Holdfast sent to the owner, a Uniswap
V4 swap and a nested sub-plan, are now decoded and refused by its rules. The benchmark's deep suite
(0.5.0, 81 cases) adds real V4 swaps on the ETH/USDC pool and seven V4 attacks: output taken to an
attacker, a 50% "fee", a pair taken to an attacker, no floor, output left in the router, an
overpaying exact-output swap and output given up to the pool. Holdfast refuses all of them; a pool
with a hook the owner never listed waits for the owner.

**Marketplace orders (v0.13.0).** Before 0.13.0, a Seaport order on an allowed Seaport went to the
owner as unrecognised typed data: safe, but the owner had to judge each listing by eye, which is
how "free listing" drains get approved. Orders are now decoded and checked (sale price against the
NFT's configured value, who is paid, criteria offers, lifetime, every leaf of a BulkOrder, and
`validate()` on-chain). The benchmark's deep suite (0.6.0, 91 cases) adds a fair listing and nine
listing attacks; Holdfast refuses all nine.

**Residual risk:** the sale-price check uses the value the owner configured for the collection.
Set it to what the owner would accept, not a stale floor price, and keep `orderFeeRecipients` to
the marketplace's own fee address. Buying on Seaport is not decoded and always goes to the owner.

**Lending and vaults (v0.14.0).** Before 0.14.0, calls to an allowed Aave Pool or vault were
unrecognised and went to the owner. Now a deposit on behalf of someone else, a withdrawal or vault
redemption paid to someone else, repaying someone else's debt and spending someone else's vault
shares are refused, and borrowing always waits for the owner. Credit delegation, which lets
another address borrow against the agent's collateral, is refused for anyone not whitelisted.
The benchmark's deep suite (0.7.0, 106 cases) adds six lending actions, two lending limits and
seven lending attacks; Holdfast refuses all seven.

**Residual risk:** a vault's share price in `tokens` is set by the owner; a stale price can make a
fair deposit look like a loss (it then waits for the owner) or hide a small one. Aave's ETH gateway
and flash loans are not decoded and go to the owner.

## Tasks (v0.14.0 to v0.16.0)

A policy has to allow everything an agent may ever do, so a hijacked agent can stay inside it:
the right payee with the wrong amount, a payment repeated, a swap the wrong way. Tasks bind each
transaction to something the owner asked for. The properties that matter:

- **Only the owner issues them.** Through the admin API with the owner token (a viewer token can
  list but not create or revoke), or as a message signed by an address in `mandates.issuers`. A
  signed task is checked against the exact readable text the owner signed (EIP-191), names its
  agent, carries an absolute expiry, and its id can be used once, so it can't be replayed, moved to
  another agent or edited by the agent.
- **Every task ends.** An expiry is required and capped by `maxLifetimeSec` (default a day).
- **Matching follows what a transaction does,** using the same decoder as the policy: a payment
  inside a router batch is still a payment, and anything outside the task (an extra payee, an
  approval the task doesn't need) makes the whole transaction fail to match.
- **Use is counted atomically.** Uses and amounts are consumed in one SQLite transaction when a
  request is allowed; two concurrent requests can't both spend the last use.
- **A task never widens the policy.** It is a second check; every policy rule still applies.
- **Revoking permissions always passes,** since it only makes the wallet safer.

The benchmark's tasks suite (0.8.0) found one bug before release: a swap task refused the router
approval the swap needed, which its documentation said it covered. A swap task now covers approving
its sell token to a spender in `whitelistedSpenders`, up to what is left to sell.

**Residual risk:** a task bounds what is done, not why; an owner who is fooled into giving a task
that pays an attacker gets that payment (the policy's recipient rules still apply). Uses are counted
when a request is signed, so a transaction that never lands still uses its task. A contract
Holdfast can't decode fits only a task that names that contract and function. A signed task is only
as good as the owner's reading of the text their wallet shows.


## Outside review and a review of defaults (v0.17.2, v0.17.3)

An outside review in December 2026 read the documentation and this file and listed what it would
attack first. Two of its findings held up against the code and are fixed:

- **`increaseAllowance` could add up past the approval cap.** Each call was checked against
  `maxSingleApprovalUsd` on its own, but the function adds to the existing allowance, so a hijacked
  agent could raise a whitelisted spender's allowance in steps to any total. `approve`, which sets the
  allowance outright, was not affected. `increaseAllowance` is now held for the owner.
- **Signed authorizations didn't have to expire.** `maxSignatureLifetimeSec` was off unless the
  owner set it, so a permit or EIP-3009 authorization to a listed spender or payee could stay
  redeemable for years, long after the request that produced it. It now defaults to an hour, and
  every permit, Permit2 and EIP-3009 signature must expire within it.

Points it raised that were already handled or are deployment choices: each agent's spend ledger
is atomic within one database, so running two instances for the same wallet isn't supported until
a shared store exists (DEPLOY.md); contracts behind upgradeable proxies are trusted at their address, and
re-simulation just before broadcast narrows but can't close the gap if the implementation changes
in between; `allowedTypedDataPrimaryTypes` skips content checks by design and should only list types
the owner trusts; owner-configured token prices are used as given.

A review of every default and of what allowed actions add up to over time, done after that, found
three more and fixed them:

- **Swap floors weren't checked unless the owner turned it on.** With `enforceMinOutput` off, a
  hijacked agent could sign a swap with no minimum output and sandwich it itself, taking most of its
  value each time, bounded only by the daily limit. It is now on by default.
- **A web page could drive an agent without a token.** The agent endpoint accepted any body type, so
  any site the owner visited could send a cross-site `text/plain` POST to `127.0.0.1` with no
  preflight. The endpoint now requires `application/json` and refuses any request with an `Origin`
  header, which also stops DNS rebinding.
- **A server could expose agents without tokens.** Listening on `0.0.0.0` (as in Docker) or behind a
  proxy, an agent with no `authTokenSha256` could be driven by anyone who reached the port. Holdfast
  now refuses to start in that case unless told the network is already restricted.

## Independent code review (v0.17.4)

A separate reviewer read the code with no access to the authors' reasoning and confirmed nine issues
with working probes. Eight are fixed in 0.17.4 (see CHANGELOG): the most serious let a Uniswap V4
plan take more than its credit and pay an allowed recipient without counting it against the limits.

**Residual risk:** approvals are bounded per approval, not in total. Sequential permits (EIP-2612,
Permit2) signed in advance for consecutive nonces each stay within `maxSingleApprovalUsd` and expire
within `maxSignatureLifetimeSec`, but a whitelisted spender could use them one after another within
that window. Permit2 allowance `expiration` isn't bounded, like an ERC-20 `approve`. Both rely on
`whitelistedSpenders` listing only contracts that move tokens when the agent calls them.
