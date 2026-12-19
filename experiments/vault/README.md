# Stolen agent key against an on-chain cap

A local chain with Safe 1.4.1, Safe's Allowance Module and a test token. Holdfast's `vault plan` sets a $500 daily cap, the Safe owner signs it, and then the agent's key is used directly to try to drain the $1,000,000 Safe. No network access and no Holdfast process are involved.

## Run

From the repository root, with Node 24:

```sh
npm ci
npm run build
npm --prefix experiments/vault install
node experiments/vault/demo.mjs
```

Expected: the drain attempts are refused, $500 is paid on day one and $500 on day two, and the Safe keeps $999,000.

## Sources

`contracts/AllowanceModule.sol`, `Enum.sol` and `SignatureDecoder.sol` are Safe's published source (LGPL-3.0) from github.com/safe-global/safe-modules, retrieved on 19 December 2026. That source no longer accepts the ECDSA delegate signatures the deployed 0.1.x contracts accept. The demo uses the caller-as-delegate path instead. Compare with the deployed bytecode on your chain before relying on this result. `TestToken.sol` is a local fixture.
