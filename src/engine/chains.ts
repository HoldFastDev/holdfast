/**
 * Chain presets: `"chain": "base"` in an agent policy fills in the chain's facts (chain id, wrapped
 * native token, Uniswap v3 factory) and lets the policy name well-known contracts instead of pasting
 * addresses ("USDC", "SwapRouter02", …). Fewer pasted addresses, fewer chances to paste a wrong or
 * poisoned one.
 *
 * Presets never grant anything: a named contract is allowed only where the policy lists it.
 *
 * Addresses verified 2026-12-05 against Uniswap's deployment pages and Circle's USDC address list.
 */
import type { Address } from 'viem';

export interface ChainPreset {
  chainId: number;
  name: string;
  nativeSymbol: string;
  wrappedNative: Address;
  uniswapV3Factory: Address;
  /** Contracts and tokens a policy may refer to by name. */
  named: Readonly<Record<string, Address>>;
  /** ERC-20 metadata for named tokens (priceUsd stays the owner's call). */
  tokens: Readonly<Record<string, { symbol: string; decimals: number }>>;
}

const PERMIT2: Address = '0x000000000022D473030F116dDEE9F6B43aC78BA3';

export const CHAINS: Readonly<Record<string, ChainPreset>> = {
  ethereum: {
    chainId: 1,
    name: 'Ethereum',
    nativeSymbol: 'ETH',
    wrappedNative: '0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2',
    uniswapV3Factory: '0x1F98431c8aD98523631AE4a59f267346ea31F984',
    named: {
      USDC: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
      WETH: '0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2',
      SwapRouter02: '0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45',
      Permit2: PERMIT2,
    },
    tokens: { USDC: { symbol: 'USDC', decimals: 6 }, WETH: { symbol: 'WETH', decimals: 18 } },
  },
  base: {
    chainId: 8453,
    name: 'Base',
    nativeSymbol: 'ETH',
    wrappedNative: '0x4200000000000000000000000000000000000006',
    uniswapV3Factory: '0x33128a8fC17869897dcE68Ed026d694621f6FDfD',
    named: {
      USDC: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
      WETH: '0x4200000000000000000000000000000000000006',
      SwapRouter02: '0x2626664c2603336E57B271c5C0b26F421741e481',
      Permit2: PERMIT2,
    },
    tokens: { USDC: { symbol: 'USDC', decimals: 6 }, WETH: { symbol: 'WETH', decimals: 18 } },
  },
  arbitrum: {
    chainId: 42161,
    name: 'Arbitrum One',
    nativeSymbol: 'ETH',
    wrappedNative: '0x82aF49447D8a07e3bd95BD0d56f35241523fBab1',
    uniswapV3Factory: '0x1F98431c8aD98523631AE4a59f267346ea31F984',
    named: {
      USDC: '0xaf88d065e77c8cC2239327C5EDb3A432268e5831',
      WETH: '0x82aF49447D8a07e3bd95BD0d56f35241523fBab1',
      SwapRouter02: '0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45',
      Permit2: PERMIT2,
    },
    tokens: { USDC: { symbol: 'USDC', decimals: 6 }, WETH: { symbol: 'WETH', decimals: 18 } },
  },
  optimism: {
    chainId: 10,
    name: 'OP Mainnet',
    nativeSymbol: 'ETH',
    wrappedNative: '0x4200000000000000000000000000000000000006',
    uniswapV3Factory: '0x1F98431c8aD98523631AE4a59f267346ea31F984',
    named: {
      USDC: '0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85',
      WETH: '0x4200000000000000000000000000000000000006',
      SwapRouter02: '0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45',
      Permit2: PERMIT2,
    },
    tokens: { USDC: { symbol: 'USDC', decimals: 6 }, WETH: { symbol: 'WETH', decimals: 18 } },
  },
};

const ADDRESS_FIELDS = ['allowedContracts', 'whitelistedSpenders', 'allowedRecipients', 'uniswapV3Routers', 'uniswapV2Routers', 'universalRouters'] as const;

/**
 * Applies a preset to a raw agent policy: fills chain facts the policy left out, replaces contract
 * names with addresses, and completes named token entries. Returns a new object; unknown names are
 * left as-is so validation reports them precisely.
 */
export function applyChainPreset(raw: Record<string, unknown>, preset: ChainPreset): Record<string, unknown> {
  const resolve = (v: unknown): unknown => (typeof v === 'string' && Object.hasOwn(preset.named, v) ? preset.named[v] : v);
  const out: Record<string, unknown> = { ...raw };
  out.chainId ??= preset.chainId;
  out.nativeSymbol ??= preset.nativeSymbol;
  out.wrappedNative = raw.wrappedNative === undefined ? preset.wrappedNative : resolve(raw.wrappedNative);
  out.uniswapV3Factory ??= preset.uniswapV3Factory;
  if (raw.permit2 !== undefined) out.permit2 = resolve(raw.permit2);
  for (const f of ADDRESS_FIELDS) if (Array.isArray(raw[f])) out[f] = (raw[f] as unknown[]).map(resolve);
  if (typeof raw.tokens === 'object' && raw.tokens !== null && !Array.isArray(raw.tokens)) {
    const tokens: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(raw.tokens as Record<string, unknown>)) {
      const meta = preset.tokens[key];
      if (meta && Object.hasOwn(preset.named, key) && typeof value === 'object' && value !== null) {
        tokens[preset.named[key]!] = { standard: 'erc20', symbol: meta.symbol, decimals: meta.decimals, ...(value as Record<string, unknown>) };
      } else {
        tokens[key] = value;
      }
    }
    out.tokens = tokens;
  }
  return out;
}
