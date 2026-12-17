import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, it, vi } from 'vitest';
import { SPEND_WINDOW_MS as day } from '../src/engine/spendStore.js';
import { openDatabase } from '../src/store/sqlite.js';
import { SqliteSpendStore } from '../src/store/stores.js';
import { buildStack, SMALL, TREASURY, VIEWER_TOKEN } from './helpers/stack.js';

const reservation = 'managed:transfer';
function authorize(store: SqliteSpendStore, key = 'one') {
  const result = store.authorizeManaged('agent', { id: reservation, at: day, usd: 10n }, 10n, {
    now: () => day, wallet: 'wallet', chainId: 1, nonce: 0, match: null, instruction: { key, digest: 'digest' },
  });
  if (!result.executionId) throw new Error('authorization failed');
  return result.executionId;
}

it.each(['sign', 'cancel'])('preserves the %s winner across independent connections and restart', async winner => {
  const path = join(mkdtempSync(join(tmpdir(), 'cancel-')), 'db');
  const db = openDatabase(path);
  const peer = openDatabase(path);
  const owner = new SqliteSpendStore(db);
  const worker = new SqliteSpendStore(peer);
  const id = authorize(owner);
  const sign = () => worker.beforeSign('agent', id, reservation);
  try {
    if (winner === 'sign') sign();
    expect(owner.cancelBeforeSign(id)).toBe(winner === 'cancel');
    expect(sign).toThrow('Stale');
    expect(await worker.getWindowTotal('agent', day, day)).toBe(winner === 'cancel' ? 0n : 10n);
  } finally { peer.close(); db.close(); }

  const reopened = openDatabase(path);
  try {
    const ledger = new SqliteSpendStore(reopened);
    expect(() => ledger.beforeSign('agent', id, reservation)).toThrow('Stale');
    expect(ledger.cancelBeforeSign(id)).toBe(winner === 'cancel');
    if (winner === 'cancel') {
      expect(ledger.backlog(true)).toHaveLength(0);
      expect(ledger.executionHistory(Number.MAX_SAFE_INTEGER)[0]).toMatchObject({
        id, status: 'cancelled', cancelled_at: expect.any(Number), signing_at: 0, reserved_micro_usd: '10',
      });
      expect(() => ledger.beforeSubmit(id, reservation, 'hash')).toThrow('stale');
      expect(ledger.instruction('agent', 'wallet', 1, 'one')).toMatchObject({ id, status: 'cancelled' });
      expect(() => authorize(ledger)).toThrow(/UNIQUE/);
      const replacement = authorize(ledger, 'two');
      expect(ledger.cancelBeforeSign(id)).toBe(true);
      expect(() => ledger.beforeSign('agent', id, reservation)).toThrow('Stale');
      ledger.beforeSign('agent', replacement, reservation);
    } else {
      expect(() => authorize(ledger, 'two')).toThrow('commitment');
    }
    expect(await ledger.getWindowTotal('agent', 3 * day, day)).toBe(10n);
  } finally { reopened.close(); }
});

it('retains legacy exposure and rolls back cancellation on accounting mismatch', async () => {
  const db = openDatabase(':memory:');
  try {
    const ledger = new SqliteSpendStore(db);
    const id = authorize(ledger);
    db.exec('UPDATE executions SET cancellation_enabled=0');
    expect(ledger.cancelBeforeSign(id)).toBe(false);
    db.exec('UPDATE executions SET cancellation_enabled=1, signing_at=NULL');
    expect(ledger.cancelBeforeSign(id)).toBe(false);
    db.exec('UPDATE executions SET signing_at=0; UPDATE spend SET at=1');
    expect(() => ledger.cancelBeforeSign(id)).toThrow('mismatch');
    expect(ledger.instruction('agent', 'wallet', 1, 'one')?.status).toBe('authorized');
    expect(await ledger.getWindowTotal('agent', 3 * day, day)).toBe(10n);
  } finally { db.close(); }
});

it.each(['revoked', 'expired'])('retains %s mandate usage on owner cancellation', async state => {
  const s = buildStack({ policy: { mandates: { mode: 'required' } } });
  try {
    const task = { task: 'Invoice', allow: [{ pay: { to: TREASURY, token: 'USDC', max: '10' } }], expiresIn: 600 };
    const base = '/admin/api/agents/agent-a/mandates';
    const created = await s.adminJson('POST', base, { body: JSON.stringify(task) });
    const signer = vi.spyOn(s.managed, 'signTransaction');
    vi.spyOn(s.spendStore, 'beforeSign').mockImplementationOnce(() => { throw new Error('interrupted'); });
    expect(await s.send(SMALL)).toHaveProperty('error');
    const row = s.db.prepare('SELECT id FROM executions').get()!;
    const url = '/admin/api/executions/' + row.id + '/cancel';
    expect((await s.adminJson('POST', url, { token: VIEWER_TOKEN })).status).toBe(403);
    if (state === 'revoked') await s.adminJson('POST', base + '/' + created.body.id + '/revoke');
    else {
      const future = Date.now() + 601_000;
      vi.spyOn(Date, 'now').mockReturnValue(future);
    }
    const before = s.db.prepare('SELECT * FROM mandates').get();
    expect(before).toMatchObject({ uses: 1, revoked: state === 'revoked' ? 1 : 0 });
    if (state === 'expired') expect(Number(before?.expires_at)).toBeLessThan(Date.now());
    expect((await s.adminJson('POST', url)).status).toBe(200);
    expect((await s.adminJson('POST', url)).status).toBe(200);
    expect(s.db.prepare('SELECT * FROM mandates').get()).toEqual(before);
    expect(await s.spendStore.getWindowTotal('agent-a', Date.now(), day)).toBe(0n);
    expect(signer).not.toHaveBeenCalled();
  } finally { vi.restoreAllMocks(); s.queue.dispose(); s.db.close(); }
});
