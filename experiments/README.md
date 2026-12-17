# One payment through a Safe guard

This local experiment asks whether an owner-approved Safe transaction still has to match an invoice when the normal application check is skipped. Use disposable accounts only. The guard can strand funds, including the unspent balance. Do not install it on a funded wallet.

## Reproduce

Use Node 24 and Anvil on PATH. From the repository root run

```sh
npm ci
npm run build
npm install --prefix ../hf-lab --ignore-scripts --no-audit --no-fund --legacy-peer-deps @safe-global/safe-contracts@1.4.1 solc@0.8.30
node experiments/safe.mjs ../hf-lab
```

The script runs a local chain, creates a Safe proxy and a test credit contract, then parses a one-use payment mandate. The policy permits at most 50 units. The compiler selects 40, binds the transfer to the Safe transaction digest and checks that digest against Safe's own construction. Inspect the coverage output before reading the receipts.

Expect `digestParity: true`, `authorized: "success"`, 40 units at the payee and 12 reversions. Changing the recipient, asset, amount, gas, refund or operator fails. The harness also checks administration, module changes, expiry, included revocation and replay. Changing the amount even within the cap fails because the enrolled transaction is exact.

## Where enforcement ends

- The digest binds chain, wallet, nonce, CALL, token address, transfer calldata, native value and refund fields. The guard checks the operator, deadline and revocation. Expiry rounds down to whole seconds.
- An owner must authenticate the task and verify the mapping, installed guard, deadline, digest and revoker. An off-chain revocation has no effect until the revocation transaction is included. A competing payment may be included first.
- The fixture assumes no enabled modules or alternative execution routes. Refusing owner transactions that install modules or remove the guard does not constrain pre-existing modules. There is no general recovery route.
- The local credit contract implements simple transfers. Exact calldata cannot establish the effects of a different token implementation. There is no general translation of USD limits, task histories or arbitrary contract behavior.

The Safe contracts and compiler tooling are separate research dependencies. The npm package includes neither the fixture nor its guard.
