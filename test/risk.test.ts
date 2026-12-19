import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { tryPolicy } from '../src/cli/try.js';
import { calculate, parseRiskInput } from '../src/cli/risk.js';
import { openDatabase } from '../src/store/sqlite.js';
import { SqliteSpendStore } from '../src/store/stores.js';

const load = (name: string) => JSON.parse(readFileSync(new URL('../examples/risk/' + name + '.json', import.meta.url), 'utf8'));
const p = load('policy');
const s = load('clean');
const pending = load('pending');
const agent = (state: unknown, policy = p) => calculate(policy, state).horizons.map(h => h.agent.microUsd);

describe('conditional USD bounds', () => {
  it('adds historical exposure to fresh admission without charging managed fees twice', async () => {
    const db = openDatabase(':memory:');
    try {
      const store = new SqliteSpendStore(db);
      const limit = 5_000_000_000n;
      const day = 86400000;
      const now = Date.now();
      const reserve = (at: number, nonce: number) => store.authorizeManaged('a',
        { id: 'managed:' + nonce, usd: limit, at }, limit,
        { wallet: 'fixture', chainId: 1, nonce, match: null, now: () => at });
      const first = reserve(now - day - 1, 0).executionId!;
      const hash = '0x' + 'ab'.repeat(32);
      store.beforeSign('a', first, 'managed:0');
      store.beforeSubmit(first, 'managed:0', hash);
      expect(await store.getWindowTotal('a', now, day)).toBe(limit);
      expect(reserve(now, 1).executionId).toBeFalsy();
      store.recordFinalized(first, { chainId: 1, hash, blockHash: hash, outcome: 'success', feeWei: 1n });
      expect(await store.getWindowTotal('a', now, day)).toBe(0n);
      expect(reserve(now, 1).executionId).toBeTruthy();
      expect(agent(pending)).toEqual([2n * limit, 2n * limit, 8n * limit].map(String));
    } finally { db.close(); }
  });

  it('includes independently exercisable permissions, fees and incremental liabilities', () => {
    const rights = ['pending', 'allowance', 'permit', 'delegation', 'swap', 'fee']
      .map(kind => ({ id: kind, kind, grossUsd: '0.000001' }));
    const h = calculate({ ...p, newApprovalsUsd: '2', extraFeesUsd: '1' },
      { ...s, rights, agentDebtUsd: '3', hostDebtUsd: '5' }).horizons[0]!;
    expect(h.agent.microUsd).toBe('5006000006');
    expect(h.withOwner.microUsd).toBe('6006000006');
    expect(h.host.microUsd).toBe('1000005000000');
  });

  it('checks identity coverage and rolling limits against the real sandbox policy', () => {
    const config = tryPolicy('0x1111111111111111111111111111111111111111');
    expect(calculate(p, s, config).checkedRuntimeLimits).toBe(true);
    expect(() => calculate({ ...p, agents: [{ id: 'demo-agent', dailyUsd: '4999' }] }, s, config)).toThrow();
    expect(() => calculate({ ...p, agents: [{ id: 'other', dailyUsd: '5000' }] }, s, config)).toThrow();
    expect(calculate(p, { ...s, agentDebtUsd: '1' }).horizons[0]!.host.status).toBe('unknown');
  });

  it('counts unmetered draws and requires positive evidence for every channel', () => {
    expect(agent(s, { ...p, newSignaturesUsd: '20', otherEffectsUsd: '1.25' })[0]).toBe('5021250000');
    for (const key of Object.keys(s.evidence)) {
      const result = calculate(p, { ...s, evidence: { ...s.evidence, [key]: false } });
      expect(result.horizons.every(row => row.agent.microUsd === null && row.host.microUsd === null)).toBe(true);
    }
    for (const key of ['newSignaturesUsd', 'otherEffectsUsd', 'extraFeesUsd']) {
      expect(agent(s, { ...p, [key]: null })[0]).toBeNull();
    }
    expect(() => calculate(p, { ...s, chainId: 2 })).toThrow();
    expect(() => calculate(p, s, tryPolicy('0x2222222222222222222222222222222222222222'))).toThrow();
    expect(() => parseRiskInput(String.raw`{"rights":[{"grossUsd":"5000","gross\u0055sd":"0"}]}`)).toThrow('Duplicate');
    expect(parseRiskInput(JSON.stringify(pending))).toEqual(pending);
  });

  it('keeps disconnected budgets additive and reports a coordination requirement', () => {
    const result = calculate({ ...p, agents: [...p.agents, { id: 'second', dailyUsd: '2000' }] }, s);
    expect(result.partition).toContain('requires coordination');
    expect(result.horizons[0]!.agent.microUsd).toBe('7000000000');
  });

  it('rejects unsupported assumptions and refuses to infer missing inventory', () => {
    for (const patch of [{ complete: false }, { environment: 'replenishing' },
      { rights: [{ id: 'a', kind: 'bridge', grossUsd: '0' }] },
      { rights: [{ id: 'a', kind: 'permit', grossUsd: null }] }]) {
      expect(agent({ ...s, ...patch })).toEqual([null, null, null]);
    }
    expect(agent(s, { ...p, newApprovalsUsd: null })).toEqual([null, null, null]);
    expect(() => calculate(p, { ...s, rights: [{ ...pending.rights[0], exclusive: true }] })).toThrow();
    expect(() => calculate({ ...p, agents: [...p.agents, ...p.agents] }, s)).toThrow();
    for (const value of [-1, '0.0000001', '1e6', 'NaN', null]) expect(() => calculate(p, { ...s, assetsUsd: value })).toThrow();
  });

  it('dominates a finite reference ledger over rolling admission and delayed completion', () => {
    // Six four-hour slots per day. A pending debit can post in any slot, even after expiry.
    for (const daily of [1, 2, 3]) {
      const profile = { ...p, agents: [{ id: 'a', dailyUsd: String(daily) }] };
      const state = { ...s, rights: [{ id: 'old', kind: 'pending', grossUsd: '2' }] };
      let visits = 0;
      const cap = BigInt(agent(state, profile)[1]!);
      function visit(history: number[], outstanding: number, posted: number) {
        if (history.length === 6) {
          visits++;
          if (BigInt(posted) * 1000000n > cap) throw new Error('Loss exceeds computed bound');
          return;
        }
        const spent = history.reduce((a, b) => a + b, 0);
        for (let x = 0; x + spent <= daily; x++) {
          for (const pay of new Set([0, outstanding + x])) visit([...history, x], outstanding + x - pay, posted + pay);
        }
      }
      visit([], 2, 0);
      expect(visits).toBeGreaterThan(0);
    }
  });

  it('is monotone in exposure across deterministic generated inventories beyond Number precision', () => {
    let seed = 127n;
    for (let i = 0; i < 300; i++) {
      seed = (seed * 48271n) % 2147483647n;
      const x = seed ** 3n;
      const state = { ...s, assetsUsd: String(10n ** 40n), agentDebtUsd: String(x) };
      const a = BigInt(agent(state)[2]!);
      const b = BigInt(agent({ ...state, agentDebtUsd: String(x + 1n) })[2]!);
      expect(b - a).toBe(1000000n);
    }
  });
});
