// Two synthetic payment rails. No provider SDK or live network. Units are indivisible fixture credits.
import assert from 'node:assert/strict';

type Balance = { open: bigint; spent: bigint };
type Receipt = { hash: string; height: number; success: boolean; fee: bigint };
type HoldEvent = { id: string; amount: bigint; closes: boolean };

function transfer(principal: bigint, maxFee: bigint, receipt: Receipt | null, finalized: number): Balance {
  if (!receipt || receipt.hash !== 'original' || receipt.height > finalized) {
    return { open: principal + maxFee, spent: 0n };
  }
  assert.ok(receipt.fee >= 0n && receipt.fee <= maxFee);
  return { open: 0n, spent: receipt.fee + (receipt.success ? principal : 0n) };
}

// Events are ordered, authenticated, cumulative-history inputs. A final capture voids the unused hold.
function captures(limit: bigint, events: HoldEvent[]): Balance {
  const seen = new Map<string, HoldEvent>();
  let spent = 0n;
  let closed = false;
  for (const event of events) {
    const prior = seen.get(event.id);
    if (prior) {
      assert.deepEqual(event, prior);
      continue;
    }
    assert.ok(!closed && event.amount >= 0n && event.amount <= limit - spent);
    spent += event.amount;
    closed = event.closes;
    seen.set(event.id, event);
  }
  return { open: closed ? 0n : limit - spent, spent };
}

for (let i = 1; i <= 1000; i++) {
  const principal = BigInt(i);
  const cap = principal + 10n;
  const fee = BigInt(i % 11);
  const receipt = { hash: 'original', height: 8, success: i % 2 === 0, fee };
  const paid = receipt.success ? principal + fee : fee;
  const partial = { id: 'partial', amount: paid / 2n, closes: false };
  const final = { id: 'final', amount: paid - partial.amount, closes: true };
  for (const pending of [null, receipt, { ...receipt, hash: 'replacement', height: 6 }]) {
    assert.deepEqual(transfer(principal, 10n, pending, 7), { open: cap, spent: 0n });
  }
  const held = captures(cap, [partial, partial]);
  assert.equal(held.open + held.spent, cap);
  const settled = captures(cap, [partial, final, final]);
  assert.deepEqual(settled, { open: 0n, spent: paid });
  assert.deepEqual(transfer(principal, 10n, receipt, 8), settled);
  assert.throws(() => captures(cap, [partial, { ...partial, amount: partial.amount + 1n }]));
  assert.throws(() => captures(cap, [final, partial]));
}
console.log('1000 paired synthetic traces passed. No provider or production ledger exercised.');
