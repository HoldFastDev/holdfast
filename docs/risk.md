# Conditional loss bounds

Run `holdfast risk --demo` with the candidate installed. The demonstration uses the sandbox agent's actual rolling limit and two synthetic inventories. It makes no network requests and requires no credentials.

The question is how much USD value could leave a closed treasury during the next hour, day or week. A debit counts at settlement, including when authority was granted before the measurement began. The gross loss model credits no incoming value. A legitimate payment can count toward this ceiling. This is neither a forecast nor a live wallet assessment.

## Evaluate an inventory

From the built checkout run

```sh
node dist/cli.js risk --policy examples/risk/policy.json --state examples/risk/pending.json --json
```

The risk profile is separate from the signing configuration. Use `--config <file>` with a sanitized runtime configuration to compare the wallet, chain, agent IDs and daily limits through Holdfast's policy parser. Mismatches stop evaluation. A match establishes only those fields. The command cannot discover other keys, validate balances or inspect pending transactions. Use trusted JSON with unique field names. File hashes identify the input text and do not authenticate its origin.

### Policy

Use schema `holdfast-risk/2` on both inputs. Money fields are nonnegative decimal USD strings with up to six fractional digits. Round effect bounds upward before entry. A null optional ceiling means unknown. A zero ceiling is an assertion that no additional exposure is possible.

- Both files must identify the same nonzero lowercase EVM wallet and positive numeric chainId. Include every authorizing identity for that wallet. Other wallets require separate assessments.
- `newSignaturesUsd` covers additional draws from newly issued signatures outside direct charges. `otherEffectsUsd` covers remaining bounded effects. Neither channel may overlap a charge already counted. Use null when unknown.
- `agents` contains one unique `id` and `dailyUsd` per independently usable rolling 24-hour limit. Account for aliases and independent ledgers. Sum separate budgets even if they pay from the same wallet. The model assumes one serialized admission path per listed limit, no resets, no policy changes and monotonic time.
- `sharedDailyUsd` is a desired aggregate limit on new metered authorizations. It never reduces the calculated amount. If independent allocations exceed it, disconnected venues may each honor their own requests. Partition their rights or coordinate admission. This comparison excludes earlier rights and owner exceptions. It cannot certify enforcement.
- `newApprovalsUsd` bounds all additional asset withdrawals made possible by new permissions during seven days, including repeated approvals and signed permits. A per-approval cap alone is insufficient. Use null when the aggregate is unknown.
- `extraFeesUsd` covers only fees outside managed limits and existing gross effects. Do not add managed maximum gas twice.
- `ownerExceptionsUsd` bounds incremental loss from owner interventions over the entire week, including any additional liabilities. Use null if approval authority is unrestricted. This number is an assumption, not a new restriction on approvals.

### State

- The evidence object requires explicit confirmations for identities, valuations, assetInventory, commitments, allowances, signatures and metering. Each must be true for numeric results. These are assessor assertions. The CLI cannot authenticate them. Validate upward rounding on each valued debit and ensure aggregate charges cover principal and fees. Count allowance draws at gross value unless independent restrictions justify a smaller input. Include draws against later credits, not only current token balances.
- `snapshot` identifies the assessment. Set `complete` true only after reconciling all relevant wallets, signers, outstanding operations and spending rights. Include unresolved signatures, legacy entries, delegated rights and externally redeemable authority. A local timeout, revocation request or old authorization date alone does not establish non-execution.
- The supported `environment` is `fixed-usd-closed-key`. Values have fixed conservative USD ceilings for the duration. The inventory has no replenishment, external funding, price shocks, hidden leverage or unlisted routes. The host controls the treasury key. `assetsUsd` bounds all initial assets at risk, including any treasury gas assets. Agent compromise leaves the host and policy enforcement intact.
- `rights` lists unique liability IDs with `kind` and `grossUsd`. Kinds are pending, allowance, permit, delegation, swap, fee and other. Include principal and maximum uncovered fees once. A supported swap charges its full maximum input with no output credit. Reject that model for callbacks, unknown inputs or other unpriced effects. Use null for an unsupported amount. Every listed right is counted independently, without exclusion discounts. An empty list means independently verified absence.
- `agentDebtUsd` and `hostDebtUsd` bound additional economic liabilities beyond the initial asset pool over seven days, including borrowing, collateral effects, interest and costs not covered elsewhere. Host liability must cover the agent scenario. Unknown effects require null. No automated lending, derivative or market-risk valuation is provided.

## Derivation

Each horizon is half-open, starting at the snapshot. Let D be the sum of daily limits, R gross outstanding rights, A additional approval, signature and other exposure, F extra fees, V initial assets, L incremental liabilities and O owner exceptions. All calculations use integer microdollars.

```text
new(h)   = ceil(h / 24) × D
agent(h) = min(V, R + new(h) + A + F) + L_agent
owner(h) = agent(h) + O
host(h)  = V + L_host
```

Divide the horizon into intervals no longer than 24 hours. Each identity's rolling check must bound the gross total of new executable outflows in each interval. A cancelled operation can free capacity only if it cannot execute. For every newly authorized payment, its full economic effect must be covered by its charge or by a separately listed upper bound. Summing gives new(h). Earlier executable rights can settle in any interval, so add R. The closed pool bounds asset depletion by V. Additional debt can exceed that pool. The host scenario assumes bypass of all policy limits and no owner assistance.

The SQLite store retains unresolved managed entries outside the original window. Once finalized, an aged entry no longer occupies that window. A synthetic store test admits another $5,000 immediately after a prior $5,000 finalizes. The clean example yields $5,000, $5,000 and $35,000 for the agent. A pending $5,000 changes these to $10,000, $10,000 and $40,000. The model deliberately ignores potentially protective restrictions and can overestimate achievable loss. It does not change signing or settlement behavior.

## Interpreting the output

JSON values ending in MicroUsd are integer strings. Each scenario returns an upper bound, exact zero when nonnegative loss is bounded by zero, or unknown with a null value and reasons. No positive value is asserted attainable. The command exits 2 for incomplete results or invalid input. Component values alone must never be treated as a valid total. Recalculate on any change to authority, evidence, price assumptions or funding. The dashboard displays operational activity and cannot replace an independently reconciled inventory.
