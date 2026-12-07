import { decodeAbiParameters, encodeAbiParameters, type AbiParameter, type Hex } from 'viem';

/**
 * Uniswap Universal Router command decoding (commands 0x00–0x0e, shared by Universal Router
 * v1.2 and v2). Each command byte is `flags | type`: bit 0x80 lets the command fail without
 * reverting the whole transaction, and the low six bits pick the command.
 *
 * Decoding is strict: an input is accepted only if it is byte-identical to the canonical ABI
 * encoding of what it decodes to (the router reads its inputs with hand-written assembly, so
 * dirty bits or aliased offsets could be read differently on-chain than here).
 */

export const UR_FLAG_ALLOW_REVERT = 0x80;
export const UR_RESERVED_BITS = 0x40;
export const UR_COMMAND_MASK = 0x3f;

/** amountIn = CONTRACT_BALANCE: use the router's whole balance of the token. */
export const UR_CONTRACT_BALANCE = 1n << 255n;

export const UR_COMMAND_NAMES: Readonly<Record<number, string>> = {
  0x00: 'V3_SWAP_EXACT_IN',
  0x01: 'V3_SWAP_EXACT_OUT',
  0x02: 'PERMIT2_TRANSFER_FROM',
  0x03: 'PERMIT2_PERMIT_BATCH',
  0x04: 'SWEEP',
  0x05: 'TRANSFER',
  0x06: 'PAY_PORTION',
  0x08: 'V2_SWAP_EXACT_IN',
  0x09: 'V2_SWAP_EXACT_OUT',
  0x0a: 'PERMIT2_PERMIT',
  0x0b: 'WRAP_ETH',
  0x0c: 'UNWRAP_WETH',
  0x0d: 'PERMIT2_TRANSFER_FROM_BATCH',
  0x0e: 'BALANCE_CHECK_ERC20',
  // Recognised by name only, never decoded: they go to a human.
  0x10: 'V4_SWAP',
  0x11: 'V3_POSITION_MANAGER_PERMIT',
  0x12: 'V3_POSITION_MANAGER_CALL',
  0x13: 'V4_INITIALIZE_POOL',
  0x14: 'V4_POSITION_MANAGER_CALL',
  0x21: 'EXECUTE_SUB_PLAN',
};

const p = (type: string, components?: AbiParameter[]): AbiParameter => (components ? { type, components } : { type }) as AbiParameter;

const PERMIT_DETAILS = [p('address'), p('uint160'), p('uint48'), p('uint48')];

const INPUTS: Readonly<Record<number, readonly AbiParameter[]>> = {
  // recipient, amountIn | amountOut, amountOutMin | amountInMax, path, payerIsUser
  0x00: [p('address'), p('uint256'), p('uint256'), p('bytes'), p('bool')],
  0x01: [p('address'), p('uint256'), p('uint256'), p('bytes'), p('bool')],
  // token, recipient, amount
  0x02: [p('address'), p('address'), p('uint160')],
  // PermitBatch { details[], spender, sigDeadline }, signature
  0x03: [p('tuple', [p('tuple[]', PERMIT_DETAILS), p('address'), p('uint256')]), p('bytes')],
  // token, recipient, amountMin
  0x04: [p('address'), p('address'), p('uint256')],
  // token, recipient, value
  0x05: [p('address'), p('address'), p('uint256')],
  // token, recipient, bips
  0x06: [p('address'), p('address'), p('uint256')],
  0x08: [p('address'), p('uint256'), p('uint256'), p('address[]'), p('bool')],
  0x09: [p('address'), p('uint256'), p('uint256'), p('address[]'), p('bool')],
  // PermitSingle { details, spender, sigDeadline }, signature
  0x0a: [p('tuple', [p('tuple', PERMIT_DETAILS), p('address'), p('uint256')]), p('bytes')],
  // recipient, amount
  0x0b: [p('address'), p('uint256')],
  // recipient, amountMin
  0x0c: [p('address'), p('uint256')],
  // AllowanceTransferDetails[] { from, to, amount, token }
  0x0d: [p('tuple[]', [p('address'), p('address'), p('uint160'), p('address')])],
  // owner, token, minBalance
  0x0e: [p('address'), p('address'), p('uint256')],
  // V4_SWAP: actions, params (see decodeV4Actions)
  0x10: [p('bytes'), p('bytes[]')],
  // EXECUTE_SUB_PLAN: commands, inputs (a nested plan, run by the router itself)
  0x21: [p('bytes'), p('bytes[]')],
};

export type UrCommand =
  | { ok: true; type: number; name: string; allowRevert: boolean; reservedBits: boolean; args: readonly unknown[] }
  | { ok: false; type: number; name: string; allowRevert: boolean; reservedBits: boolean; reason: 'undecoded' | 'dirty' };

const decodeParams: (params: readonly AbiParameter[], data: Hex) => readonly unknown[] = decodeAbiParameters as never;
const encodeParams: (params: readonly AbiParameter[], values: readonly unknown[]) => Hex = encodeAbiParameters as never;

/** Splits `commands` into bytes and decodes each input. Returns null if the shapes don't line up. */
export function decodeUniversalRouterPlan(commands: unknown, inputs: unknown): UrCommand[] | null {
  if (typeof commands !== 'string' || !/^0x(?:[0-9a-fA-F]{2})*$/.test(commands)) return null;
  if (!Array.isArray(inputs) || !inputs.every((i): i is Hex => typeof i === 'string')) return null;
  const bytes = commands.slice(2).match(/../g)?.map((b) => parseInt(b, 16)) ?? [];
  if (bytes.length !== inputs.length) return null;

  return bytes.map((byte, i) => {
    const type = byte & UR_COMMAND_MASK;
    const head = {
      type,
      name: UR_COMMAND_NAMES[type] ?? `0x${type.toString(16).padStart(2, '0')}`,
      allowRevert: (byte & UR_FLAG_ALLOW_REVERT) !== 0,
      reservedBits: (byte & UR_RESERVED_BITS) !== 0,
    };
    const params = INPUTS[type];
    if (!params) return { ok: false, ...head, reason: 'undecoded' };
    const data = inputs[i]!.toLowerCase() as Hex;
    try {
      const args = decodeParams(params, data);
      if (encodeParams(params, args).toLowerCase() !== data) return { ok: false, ...head, reason: 'dirty' };
      return { ok: true, ...head, args };
    } catch {
      return { ok: false, ...head, reason: 'dirty' };
    }
  });
}

// ── Uniswap V4 (the V4_SWAP command) ────────────────────────────────────────────────────────

/** V4 amounts: 0 means "the whole open delta" (OPEN_DELTA) for swaps, settles and takes. */
export const V4_OPEN_DELTA = 0n;

export const V4_ACTION_NAMES: Readonly<Record<number, string>> = {
  0x00: 'INCREASE_LIQUIDITY',
  0x01: 'DECREASE_LIQUIDITY',
  0x02: 'MINT_POSITION',
  0x03: 'BURN_POSITION',
  0x04: 'INCREASE_LIQUIDITY_FROM_DELTAS',
  0x05: 'MINT_POSITION_FROM_DELTAS',
  0x06: 'SWAP_EXACT_IN_SINGLE',
  0x07: 'SWAP_EXACT_IN',
  0x08: 'SWAP_EXACT_OUT_SINGLE',
  0x09: 'SWAP_EXACT_OUT',
  0x0a: 'DONATE',
  0x0b: 'SETTLE',
  0x0c: 'SETTLE_ALL',
  0x0d: 'SETTLE_PAIR',
  0x0e: 'TAKE',
  0x0f: 'TAKE_ALL',
  0x10: 'TAKE_PORTION',
  0x11: 'TAKE_PAIR',
  0x12: 'CLOSE_CURRENCY',
  0x13: 'CLEAR_OR_TAKE',
  0x14: 'SWEEP',
  0x15: 'WRAP',
  0x16: 'UNWRAP',
  0x17: 'MINT_6909',
  0x18: 'BURN_6909',
  0x19: 'UNWIND_WITH_FALLBACK',
  0x1a: 'SUBSCRIBE',
  0x1b: 'UNSUBSCRIBE',
};

const POOL_KEY = p('tuple', [p('address'), p('address'), p('uint24'), p('int24'), p('address')]);
const PATH_KEY = p('tuple[]', [p('address'), p('uint24'), p('int24'), p('address'), p('bytes')]);
/**
 * Swap parameter structs, in the two layouts deployed routers use: the original v4-periphery
 * release, and the later one that adds per-hop price limits (minHopPriceX36). Every field the
 * checks rely on sits in the same place, or is read by name from whichever layout decodes
 * canonically.
 */
const SWAP_LAYOUTS: Readonly<Record<number, readonly { layout: 'v1' | 'v2'; params: readonly AbiParameter[] }[]>> = {
  // ExactInputSingleParams / ExactOutputSingleParams: poolKey, zeroForOne, amount, bound, [minHopPriceX36,] hookData
  0x06: [
    { layout: 'v1', params: [p('tuple', [POOL_KEY, p('bool'), p('uint128'), p('uint128'), p('bytes')])] },
    { layout: 'v2', params: [p('tuple', [POOL_KEY, p('bool'), p('uint128'), p('uint128'), p('uint256'), p('bytes')])] },
  ],
  // ExactInputParams / ExactOutputParams: currency, path, [minHopPriceX36[],] amount, bound
  0x07: [
    { layout: 'v1', params: [p('tuple', [p('address'), PATH_KEY, p('uint128'), p('uint128')])] },
    { layout: 'v2', params: [p('tuple', [p('address'), PATH_KEY, p('uint256[]'), p('uint128'), p('uint128')])] },
  ],
};

const SETTLEMENT_INPUTS: Readonly<Record<number, readonly AbiParameter[]>> = {
  0x0b: [p('address'), p('uint256'), p('bool')], // SETTLE: currency, amount, payerIsUser
  0x0c: [p('address'), p('uint256')], // SETTLE_ALL: currency, maxAmount
  0x0d: [p('address'), p('address')], // SETTLE_PAIR: currency0, currency1
  0x0e: [p('address'), p('address'), p('uint256')], // TAKE: currency, recipient, amount
  0x0f: [p('address'), p('uint256')], // TAKE_ALL: currency, minAmount
  0x10: [p('address'), p('address'), p('uint256')], // TAKE_PORTION: currency, recipient, bips
  0x11: [p('address'), p('address'), p('address')], // TAKE_PAIR: currency0, currency1, recipient
  0x12: [p('address')], // CLOSE_CURRENCY: currency
  0x13: [p('address'), p('uint256')], // CLEAR_OR_TAKE: currency, amountMax
  0x14: [p('address'), p('address')], // SWEEP: currency, recipient
};

export interface V4Pool {
  currency0: unknown;
  currency1: unknown;
  hooks: unknown;
}
export type V4Swap =
  | { kind: 'single'; exactIn: boolean; pool: V4Pool; zeroForOne: unknown; amount: unknown; bound: unknown }
  | { kind: 'path'; exactIn: boolean; currency: unknown; hops: { currency: unknown; hooks: unknown }[]; amount: unknown; bound: unknown };

export type V4Action =
  | { ok: true; type: number; name: string; swap?: V4Swap; args: readonly unknown[] }
  | { ok: false; type: number; name: string; reason: 'undecoded' | 'dirty' };

function decodeCanonical(params: readonly AbiParameter[], data: Hex): readonly unknown[] | null {
  try {
    const args = decodeParams(params, data);
    return encodeParams(params, args).toLowerCase() === data ? args : null;
  } catch {
    return null;
  }
}

/** Decodes a V4_SWAP command's actions. Returns null if the shapes don't line up. */
export function decodeV4Actions(actions: unknown, params: unknown): V4Action[] | null {
  if (typeof actions !== 'string' || !/^0x(?:[0-9a-fA-F]{2})*$/.test(actions)) return null;
  if (!Array.isArray(params) || !params.every((i): i is Hex => typeof i === 'string')) return null;
  const bytes = actions.slice(2).match(/../g)?.map((b) => parseInt(b, 16)) ?? [];
  if (bytes.length !== params.length) return null;

  return bytes.map((type, i): V4Action => {
    const name = V4_ACTION_NAMES[type] ?? `0x${type.toString(16).padStart(2, '0')}`;
    const data = params[i]!.toLowerCase() as Hex;
    const swapKey = type === 0x06 || type === 0x08 ? 0x06 : type === 0x07 || type === 0x09 ? 0x07 : null;
    if (swapKey !== null) {
      const exactIn = type === 0x06 || type === 0x07;
      for (const { params: shape } of SWAP_LAYOUTS[swapKey]!) {
        const decoded = decodeCanonical(shape, data);
        if (!decoded) continue;
        const t = decoded[0] as unknown[];
        if (swapKey === 0x06) {
          const [key, zeroForOne, amount, bound] = t;
          const [currency0, currency1, , , hooks] = (Array.isArray(key) ? key : []) as unknown[];
          return { ok: true, type, name, args: decoded, swap: { kind: 'single', exactIn, pool: { currency0, currency1, hooks }, zeroForOne, amount, bound } };
        }
        const [currency, path] = t;
        const [amount, bound] = t.slice(-2);
        const hops = (Array.isArray(path) ? path : []).map((h) => {
          const [hopCurrency, , , hooks] = (Array.isArray(h) ? h : []) as unknown[];
          return { currency: hopCurrency, hooks };
        });
        return { ok: true, type, name, args: decoded, swap: { kind: 'path', exactIn, currency, hops, amount, bound } };
      }
      return { ok: false, type, name, reason: 'dirty' };
    }
    const shape = SETTLEMENT_INPUTS[type];
    if (!shape) return { ok: false, type, name, reason: 'undecoded' };
    const decoded = decodeCanonical(shape, data);
    return decoded ? { ok: true, type, name, args: decoded } : { ok: false, type, name, reason: 'dirty' };
  });
}

