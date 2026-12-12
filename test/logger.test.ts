/** LOG_LEVEL decides what reaches the console. */
import { afterEach, describe, expect, it } from 'vitest';
import { log } from '../src/logger.js';

describe('LOG_LEVEL', () => {
  const original = { log: console.log, error: console.error, level: process.env.LOG_LEVEL };
  afterEach(() => {
    console.log = original.log;
    console.error = original.error;
    if (original.level === undefined) delete process.env.LOG_LEVEL;
    else process.env.LOG_LEVEL = original.level;
  });

  const capture = (level: string | undefined) => {
    const lines: string[] = [];
    console.log = (l: string) => lines.push(l);
    console.error = (l: string) => lines.push(l);
    if (level === undefined) delete process.env.LOG_LEVEL;
    else process.env.LOG_LEVEL = level;
    log.info('a');
    log.warn('b');
    log.error('c');
    return lines.map((l) => (JSON.parse(l) as { event: string }).event);
  };

  it('logs everything by default and less as the level rises', () => {
    expect(capture(undefined)).toEqual(['a', 'b', 'c']);
    expect(capture('warn')).toEqual(['b', 'c']);
    expect(capture('error')).toEqual(['c']);
    expect(capture('silent')).toEqual([]);
    expect(capture('nonsense')).toEqual(['a', 'b', 'c']);
  });
});
