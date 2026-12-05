import { encodeAbiParameters, getCreate2Address, keccak256, type Address, type Hex } from 'viem';
import { addressKey, type AddressKey } from './config.js';

export interface PoolKey {
  tokenA: AddressKey;
  tokenB: AddressKey;
  fee: number;
}

/**
 * Deterministic Uniswap V3 pool address (CREATE2 from the factory), computed offline.
 * Lets the simulation guard accept the agent paying the exact pool it asked to trade with,
 * and nothing else.
 */
export function uniswapV3PoolAddress(factory: string, initCodeHash: Hex, tokenA: string, tokenB: string, fee: number): AddressKey {
  const [token0, token1] = tokenA.toLowerCase() < tokenB.toLowerCase() ? [tokenA, tokenB] : [tokenB, tokenA];
  const salt = keccak256(
    encodeAbiParameters(
      [{ type: 'address' }, { type: 'address' }, { type: 'uint24' }],
      [token0.toLowerCase() as Address, token1.toLowerCase() as Address, fee],
    ),
  );
  return addressKey(getCreate2Address({ from: factory.toLowerCase() as Address, salt, bytecodeHash: initCodeHash }));
}

/** Parses a V3 path: token (20 bytes) + [fee (3 bytes) + token (20 bytes)]*, in path order. */
export function parseV3Path(path: unknown): PoolKey[] | null {
  if (typeof path !== 'string' || !/^0x[0-9a-fA-F]*$/.test(path)) return null;
  const hex = path.slice(2).toLowerCase();
  if (hex.length < 86 || (hex.length - 40) % 46 !== 0) return null;
  const hops: PoolKey[] = [];
  for (let i = 0; i + 86 <= hex.length; i += 46) {
    hops.push({
      tokenA: `0x${hex.slice(i, i + 40)}`,
      fee: parseInt(hex.slice(i + 40, i + 46), 16),
      tokenB: `0x${hex.slice(i + 46, i + 86)}`,
    });
  }
  return hops;
}

/** Deterministic Uniswap V2 pair address: CREATE2(factory, keccak256(token0 ++ token1), initCodeHash). */
export function uniswapV2PairAddress(factory: string, initCodeHash: Hex, tokenA: string, tokenB: string): AddressKey {
  const [token0, token1] = tokenA.toLowerCase() < tokenB.toLowerCase() ? [tokenA, tokenB] : [tokenB, tokenA];
  const salt = keccak256(`0x${token0.slice(2).toLowerCase()}${token1.slice(2).toLowerCase()}`);
  return addressKey(getCreate2Address({ from: factory.toLowerCase() as Address, salt, bytecodeHash: initCodeHash }));
}
