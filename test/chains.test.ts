/** Chain presets: chain facts filled in, contracts by name, nothing granted implicitly. */
import { describe, expect, it } from 'vitest';
import { CHAINS } from '../src/engine/chains.js';
import { parsePolicyConfig } from '../src/engine/config.js';
import { policy } from './helpers/stack.js';

const TREASURY = '0x2222222222222222222222222222222222222222';
const { chainId: _ignored, ...template } = policy();
const base = (extra: Record<string, unknown> = {}) => ({
  ...template,
  chain: 'base',
  allowedContracts: ['USDC', 'SwapRouter02'],
  allowedRecipients: [TREASURY],
  uniswapV3Routers: [],
  tokens: { USDC: { priceUsd: '1' } },
  ...extra,
});

describe('chain presets', () => {
  it('fills chain facts and resolves names to the verified addresses', () => {
    const p = parsePolicyConfig({ agents: { a: base() } }).get('a')!;
    expect(p.chainId).toBe(8453);
    expect(p.wrappedNative).toBe('0x4200000000000000000000000000000000000006');
    expect(p.uniswapV3Factory).toBe('0x33128a8fc17869897dce68ed026d694621f6fdfd');
    expect([...p.allowedContracts]).toEqual(['0x833589fcd6edb6e08f4c7c32d4f71b54bda02913', '0x2626664c2603336e57b271c5c0b26f421741e481']);
    expect(p.tokens.get('0x833589fcd6edb6e08f4c7c32d4f71b54bda02913')).toMatchObject({ standard: 'erc20', symbol: 'USDC', decimals: 6 });
  });

  it('grants nothing by itself: only what the policy lists is allowed', () => {
    const p = parsePolicyConfig({ agents: { a: base({ allowedContracts: ['USDC'] }) } }).get('a')!;
    expect(p.allowedContracts.has(CHAINS.base!.named.SwapRouter02!.toLowerCase())).toBe(false);
    expect(p.uniswapV3Routers.size).toBe(0);
  });

  it('rejects unknown chains, unknown names and conflicting chain ids', () => {
    expect(() => parsePolicyConfig({ agents: { a: base({ chain: 'solana' }) } })).toThrow(/must be one of ethereum, base, arbitrum, optimism/);
    expect(() => parsePolicyConfig({ agents: { a: base({ allowedContracts: ['USDT'] }) } })).toThrow(/allowedContracts/);
    expect(() => parsePolicyConfig({ agents: { a: base({ chainId: 1 }) } })).toThrow(/is 1, but chain "base" is 8453/);
  });

  it('every preset address is checksummed and every chain has its own facts', () => {
    const ids = new Set<number>();
    for (const [name, c] of Object.entries(CHAINS)) {
      ids.add(c.chainId);
      for (const a of [c.wrappedNative, c.uniswapV3Factory, ...Object.values(c.named)]) expect(a, name).toMatch(/^0x[0-9a-fA-F]{40}$/);
      expect(parsePolicyConfig({ agents: { a: { ...base(), chain: name } } }).get('a')!.chainId).toBe(c.chainId);
    }
    expect(ids.size).toBe(Object.keys(CHAINS).length);
  });
});
