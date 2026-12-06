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
