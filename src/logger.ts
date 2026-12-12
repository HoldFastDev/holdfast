type Level = 'info' | 'warn' | 'error';

/** JSON.stringify cannot handle bigint (tx value, gas, fees), so render it as a decimal string. */
function replacer(_key: string, value: unknown): unknown {
  return typeof value === 'bigint' ? value.toString() : value;
}

const RANK: Record<string, number> = { info: 0, warn: 1, error: 2, silent: 3 };

/** LOG_LEVEL=info (default), warn, error or silent; read on every write so it can change at run time. */
function enabled(level: Level): boolean {
  const min = RANK[process.env.LOG_LEVEL?.trim().toLowerCase() ?? 'info'] ?? 0;
  return RANK[level]! >= min;
}

function write(level: Level, event: string, fields: Record<string, unknown>): void {
  if (!enabled(level)) return;
  const line = JSON.stringify({ level, time: new Date().toISOString(), event, ...fields }, replacer);
  if (level === 'error') console.error(line);
  else console.log(line);
}

export const log = {
  info: (event: string, fields: Record<string, unknown> = {}) => write('info', event, fields),
  warn: (event: string, fields: Record<string, unknown> = {}) => write('warn', event, fields),
  error: (event: string, fields: Record<string, unknown> = {}) => write('error', event, fields),
};

export function errorMessage(err: unknown): string {
  if (err instanceof Error) {
    // viem errors carry a concise `shortMessage`; prefer it over the multi-line `message`.
    const short = (err as { shortMessage?: unknown }).shortMessage;
    return typeof short === 'string' && short.length > 0 ? short : err.message;
  }
  return String(err);
}
