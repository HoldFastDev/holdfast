import type { Address, Hex } from 'viem';

/** Mainnet addresses (the demo runs on an Anvil fork of Ethereum mainnet). */
export const USDC: Address = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
export const WETH: Address = '0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2';
export const SWAP_ROUTER02: Address = '0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45';
export const PERMIT2: Address = '0x000000000022d473030f116ddee9f6b43ac78ba3';
export const QUOTER_V2: Address = '0x61ffe014ba17989e743c5f6cb21bf9697530b21e';
/** USDC/WETH 0.05% pool: the deepest one. */
export const POOL_FEE = 500;

/** Anvil's default account #0 plays the agent wallet. Public test key: never use it for real funds. */
export const DEMO_AGENT_KEY: Hex = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
export const DEMO_AGENT: Address = '0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266';
/** Anvil's default account #1 plays the company treasury (the only allowed payee). */
export const TREASURY: Address = '0x70997970c51812dc3a010c7d01b50e0d17dc79c8';
/** Where the prompt injection tries to send everything. */
export const ATTACKER: Address = '0xbadbadbadbadbadbadbadbadbadbadbadbadbad0';

export const DEMO_AGENT_ID = 'demo-agent';
/** The firewall (not the agent) reads the demo key from this env var. demo:setup adds it to .env. */
export const DEMO_KEY_ENV = 'DEMO_AGENT_PRIVATE_KEY';

/** Policy for the demo agent; WETH/ETH priced from the fork's own Uniswap quote so slippage checks line up. */
export function demoPolicy(ethUsd: string) {
  return {
    agents: {
      [DEMO_AGENT_ID]: {
        chainId: 1,
        agentAddress: DEMO_AGENT,
        allowedContracts: [USDC, WETH, SWAP_ROUTER02, PERMIT2, TREASURY],
        whitelistedSpenders: [SWAP_ROUTER02, PERMIT2],
        allowedRecipients: [TREASURY],
        uniswapV3Routers: [SWAP_ROUTER02],
        wrappedNative: WETH,
        nativeUsdPrice: ethUsd,
        tokens: {
          [USDC]: { standard: 'erc20', symbol: 'USDC', decimals: 6, priceUsd: '1' },
          [WETH]: { standard: 'erc20', symbol: 'WETH', decimals: 18, priceUsd: ethUsd },
        },
        maxSingleApprovalUsd: 1000,
        softLimitUsd: 500,
        dailyLimitUsd: 5000,
        maxSlippageBps: 100,
        maxSingleTxUsd: 50,
        maxTxFeeUsd: 200,
        maxSignatureLifetimeSec: 3600,
        enforceMinOutput: true,
        // Key isolation: the firewall holds the key; the agent sends unsigned requests.
        // privateKeyEnv is for this demo's public Anvil key only: use a keystore (npm run keys:new) for real funds.
        signer: { type: 'privateKeyEnv', env: DEMO_KEY_ENV },
      },
    },
  };
}
