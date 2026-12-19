# Operating the developer preview

## Upgrade and continuity

Use a fresh sandbox first. If both paths are absent, Holdfast creates a new authority. Check mounts and require both existing files before restarting a persistent installation. RC.4 verifies the expected SQLite trigger definitions on open. This assumes a trusted schema and filesystem. The 0.18 candidate adds a second SQLite file. The default is DATABASE_PATH plus .witness. Set HOLDFAST_WITNESS_PATH to an absolute path in a separately retained, writable directory for persistent use. Run exactly one runtime per authority. In Docker, persist both files across container replacement and mount the witness directory separately. Do not bake either into an image. The container user needs write access to both directories.

Both files use WAL with FULL synchronization. Persist each entire directory including SQLite sidecars. Never copy a running database file alone. Never remove a WAL, remount storage or replace files while running. Use reliable local filesystems with stable file identities and locking. A backup of the witness stored alongside the ledger can defeat independent rollback detection. The running process checks both database identities and both WAL identities before advancing authority.

For an enrolled RC.2 installation, first verify the current ledger independently against owner records, especially active freezes, task grants, consumed uses and revocations. Earlier witnesses cannot establish freshness for every restriction. Do this before the first start on RC.3 or newer. Open the verified current pair together using the existing paths. Schema 8 installs authority triggers and starts a new witness epoch once. Do not re-enroll an existing pair. Earlier ledger copies no longer match after that transition. The transition cannot repair a rollback that happened before upgrade. Older binaries cannot open schema 8.

For a new installation both files must be absent. For an existing pre-candidate ledger, stop writers and verify which database is authoritative, including WAL contents, wallet activity, unsettled operations and pending owner decisions. Make a consistent SQLite backup. Rehearse the migration on an isolated copy with a different test witness and no production signers. Never enroll a stale copy as live authority.

From the compiled checkout, the offline migration syntax is

```sh
node dist/cli.js enroll-ledger /path/to/current.db /separate/holdfast.witness
```

Use the exact same paths at startup. The command migrates the specified file in place and refuses an existing witness or enrolled identity. It cannot establish whether the operator supplied the latest file. Never point this command at the public challenge. Plan disk space for rebuilding the journal and its indexes. Older binaries cannot open the new schema. Reconcile pending decisions before any fresh authorization.

Each transaction that changes SQLite freezes, mandates, spend or execution authority advances the independent witness once before the ledger commits. This includes freeze and unfreeze, task creation, revocation and consumption, reservations, managed authorization, signing permission, pre-sign cancellation, expected hash and terminal settlement. A status-only provider acknowledgement does not change exposure. Use the supported owner and runtime interfaces. Direct authority writes outside the witnessed transaction wrapper are refused. Only after the main commit may signing begin. Witness loss, a stale token or a crash between commits prevents further protected commits. A missing or inconsistent witness at startup prevents startup. Stop all workers after an incident, preserve both databases and journals, isolate signing access, and reconcile with signer records and chain observations. Resume only with a verified current matching pair. If that cannot be established, remain offline. There is no reset or automatic repair command.

This detects ledger-only rollback across covered changes. It assumes trusted paths, SQLite durability and cooperative writers. Restoring both files, starting with both absent, changing both paths, or an administrator replacing both is outside this guarantee. The witness does not track file-backed freezes, policy files, credentials, approval or audit history, provider acknowledgements, forwarding itself or issued signatures. Spend and task writes are covered even when the signature path has no managed execution journal. Use SQLite freeze mode for witnessed emergency restrictions. Check that emergency changes succeeded and stop signing access externally if a write fails. A running instance checks the witness at protected commits. It cannot retract a signature or stop an in-flight operation that already obtained permission. Settlement reconciliation is on by default and trusts the configured upstream node's receipts, transactions and finalized blocks.

## What an owner can approve

Managed transactions that exceed priced limits can enter the pending queue. The final operation uses the prepared destination, amount, calldata, chain and fee fields. The nonce is reassigned at approval and the policy, task, simulation and financial limits are checked again. A materially changed request needs fresh review. Repeated requests can refer to the original pending intent and retain its original fee terms. Hard denials cannot be approved.

Inspection-only entries appear in activity with findings and a digest where available. They create no new task use or commitment. Existing commitments continue to count.

Inspect GET /admin/api/executions with owner access. POST /admin/api/executions/{id}/cancel can release an eligible pre-sign reservation. The mandate remains consumed and the instruction key remains bound. Never infer cancellation from elapsed time or a missing provider response. Positive or legacy signing markers retain exposure.

## Settlement

The reconciler confirms managed transactions on the chain the upstream node serves. It runs only where finalized blocks cannot be reorganized: Ethereum (1), OP Mainnet (10), Base (8453), Arbitrum One (42161) and their Sepolia testnets (11155111, 11155420, 84532, 421614). On any other chain, managed payments stay counted and startup logs `settlement.retain_only` with `no_finality_guarantee`. The node must answer the `finalized` block tag. A payment that succeeded or reverted stays in the rolling window for 24 hours after its block. `HOLDFAST_RECONCILE_SETTLEMENT=false` turns this off; every managed payment then stays counted until you reconcile it yourself. Rows the reconciler cannot verify stay counted, and the `settlement.unresolved` log line gives the reason.

## Unblocking a stuck nonce

A signed payment that was dropped, rejected by the node or never broadcast keeps its nonce, and later managed requests from that wallet are refused with "Existing managed commitment requires reconciliation". Find it in GET /admin/api/executions, then call POST /admin/api/executions/{id}/replace with owner access:

- With an empty body, Holdfast signs a zero-value transfer from the wallet to itself at that nonce, with the node's gas estimate plus 20%, fees above the original's and a worst-case fee within `maxTxFeeUsd`, records its hash, then broadcasts it. Retry later if fees are too high or the node refuses it. The `maxTxFeeUsd` check does not include rollup L1 data fees.
- With `{"hash": "0x..."}`, Holdfast records a transaction that already used the nonce, for example one you sent from another wallet app. A hash the node knows from another wallet or nonce is refused.

Recovery works while the agent is frozen, so you can unblock it without reopening agent traffic. It is refused once continuity is lost.

The reservation is released only after a different transaction from the wallet at that nonce is finalized. If the original payment is what got included, it is recorded as settled instead. Task uses stay consumed. The replacement's own gas is not counted toward the daily limit.

## Continuity while running

If the witness falls out of step while Holdfast is running, every agent request is refused, reads included, owner approvals and recovery fail, and /readyz reports the database as failed. Stop the process and follow the incident steps above. Startup logs `continuity.witness_colocated` when the witness shares the database's directory.

### Decision examples

| Request | Result under managed signing |
| --- | --- |
| Supported, priced payment within policy | Automatic if all checks pass. An eligible priced limit exception can be held, rechecked and signed after approval. |
| Unknown call or unpriced outflow | Refused. Unresolved review findings are available for inspection only. |
| Aave borrow or nonzero credit delegation in a transaction | Unresolved borrowing risk prevents an executable hold. A disallowed delegate is refused. |
| NFT setApprovalForAll grant (DB18) | The 0.17.4 fixture was held. The preview refuses it even with a listed operator. It covers future assets too. |
| Positive increaseAllowance or a swap spending an unknown whole balance | Inspection only when the resulting exposure cannot be established. A prohibited spender or route remains a denial. |
| Fixed allowance | The token, spender and amount must pass the applicable checks. An approved allowance enables later spending by another party. |
| Typed Permit, Permit2 or DelegationWithSig | Separate signature path. Supported requests can sign automatically or after review if policy permits. Hard denials remain final. Transaction cancellation and settlement do not revoke a signature. |

B09 still fails when the sign-in lacks an expiration. The benchmark treats both B09 and DB18 as legitimate. Neither refusal is counted as a pass.
