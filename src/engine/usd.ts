/**
 * Fixed-point USD arithmetic. No floats are used in any comparison the policy depends on.
 *
 *  - Prices are stored with 18 decimals ("price units") so sub-cent tokens keep precision.
 *  - Limits and valuations are in micro-USD (6 decimals).
 *  - Valuations round UP, so dust-sized amounts can never round down to $0 and slip past a cap.
 */
export const PRICE_DECIMALS = 18;
export const USD_DECIMALS = 6;

const DECIMAL_PATTERN = /^(\d+)(?:\.(\d+))?$/;

/** Parses a non-negative decimal (number or string) into a fixed-point bigint. Throws on bad input. */
export function parseFixed(value: unknown, decimals: number): bigint {
  let text: string;
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || value < 0 || value > 1e15) throw new Error('must be a finite number between 0 and 1e15');
    text = value.toFixed(Math.min(decimals, 20));
  } else if (typeof value === 'string') {
    text = value.trim();
  } else {
    throw new Error('must be a number or decimal string');
  }

  const match = DECIMAL_PATTERN.exec(text);
  if (!match) throw new Error(`"${text}" is not a non-negative decimal`);
  const whole = match[1] ?? '0';
  const fraction = match[2] ?? '';
  if (fraction.replace(/0+$/, '').length > decimals) throw new Error(`more than ${decimals} decimal places`);
  return BigInt(whole + fraction.padEnd(decimals, '0').slice(0, decimals));
}

function ceilDiv(a: bigint, b: bigint): bigint {
  return a === 0n ? 0n : (a - 1n) / b + 1n;
}

/**
 * USD value (micro-USD) of `amount` base units of a token with `tokenDecimals`.
 * Rounds up by default (value leaving the wallet); pass 'floor' for value arriving.
 */
export function valueInMicroUsd(amount: bigint, tokenDecimals: number, priceScaled: bigint, rounding: 'ceil' | 'floor' = 'ceil'): bigint {
  const divisor = 10n ** BigInt(tokenDecimals + PRICE_DECIMALS - USD_DECIMALS);
  return rounding === 'ceil' ? ceilDiv(amount * priceScaled, divisor) : (amount * priceScaled) / divisor;
}

/** micro-USD → dollars, for logs and API output only. */
export function microToUsd(micro: bigint): number {
  return Number(micro) / 10 ** USD_DECIMALS;
}
