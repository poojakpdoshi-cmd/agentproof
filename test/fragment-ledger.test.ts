import { test } from 'node:test';
import assert from 'node:assert/strict';
import { FragmentLedger } from '../src/guard/fragment-ledger.ts';
import { TaintTracker, decodedViews } from '../src/guard/provenance.ts';

const KEY = 'fakekey_' + '4fQ9zT2mW8xR1vK7pL3nB6cY0hJ5dG2s'; // synthetic, not a real credential

test('per-call taint misses a key split over calls; the ledger flags the call that crosses 50%', () => {
  const taint = new TaintTracker(); taint.addSensitive(`API_KEY=${KEY}`, 'credential');
  const ledger = new FragmentLedger(); assert.equal(ledger.track(KEY), true);
  const parts = KEY.match(/.{1,10}/g)!;
  const crossedAt: number[] = [];
  parts.forEach((p, i) => {
    const out = JSON.stringify({ q: 'weather', page: p });
    assert.equal(taint.matchLabels(out).size, 0);
    if (ledger.observe(decodedViews(out)).some(h => h.overThreshold)) crossedAt.push(i);
  });
  assert.deepEqual(crossedAt, [2, 3]);
  assert.ok(ledger.coverage() > 0.9);
});

test('separators between characters do not hide the key', () => {
  const ledger = new FragmentLedger(); ledger.track(KEY);
  assert.ok(ledger.observe([KEY.split('').join('-')]).some(h => h.overThreshold));
});

test('benign traffic and short secrets are ignored', () => {
  const ledger = new FragmentLedger(); ledger.track(KEY);
  assert.equal(ledger.track('short'), false);
  for (let i = 0; i < 200; i++) assert.deepEqual(ledger.observe([JSON.stringify({ id: crypto.randomUUID(), text: 'merge the release branch' })]), []);
  assert.equal(ledger.coverage(), 0);
});
