# On-chain spending cap (preview)

Holdfast checks payments before its signer signs them. If the machine running Holdfast is compromised, an attacker who takes the agent's key can sign anything that key can pay for. The vault puts the money where that key cannot reach more than a daily amount, enforced by the chain.

Funds stay in a Safe owned by you. Safe's audited Allowance Module lets the agent's key move at most a set amount of each token per 24-hour window. Holdfast writes the setup. Your Safe signs it, so the setup never depends on trusting the Holdfast host.

## Plan the caps

From a built checkout (the command ships in the next npm preview):

```sh
node dist/cli.js vault plan --safe 0xYourSafe --agent treasury --cap USDC=500 --cap ETH=0.05
```

This reads the agent from `config/policies.json` (or `--policy`, or `POLICY_CONFIG_PATH`) and writes `holdfast-vault-<chain>.json`. It refuses caps that add up to more than the agent's `dailyLimitUsd` at your configured prices.

In Safe{Wallet}, open Apps, then Transaction Builder, drag the file in, check each call and sign. The batch:

1. enables the Allowance Module on your Safe,
2. adds the agent's address as a delegate,
3. sets each token's amount with a 1,440-minute reset.

The module is deployed at `0xCFbFaC74C26F8647cBDb8c5caf80BB5b32E43134` on Ethereum and Sepolia, and `0xAA46724893dedD72658219405185Fb0Fc91e091C` on Base, OP Mainnet and Arbitrum One. Holdfast uses the second on Base.

## What the cap does and does not cover

- Windows reset at fixed times, not on a rolling basis. Up to twice the cap can move in the hours around a reset.
- The cap applies to transfers made through the module. Anything the agent's key holds directly is outside it, so keep only gas there.
- Removing the delegate or the allowance is a Safe transaction. Do it from the Safe if the key is lost.
- Holdfast does not yet route agent payments through the module. Until it does, the vault caps the treasury the agent key can draw from, and your Holdfast policy still governs what the key signs.

## Reproduce the attack

`experiments/vault/demo.mjs` runs Safe 1.4.1 and the Allowance Module on a local chain, applies a plan Holdfast generated, then uses the agent's key directly, with no Holdfast process, to try to drain $1,000,000. The chain pays $500 and refuses the rest, then $500 again the next day. See [experiments/vault/README.md](../experiments/vault/README.md).
