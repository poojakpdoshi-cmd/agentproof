import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ChoiceMeter, trustedPredictor } from '../src/guard/choice-meter.ts';

const grants = ['https://a.example/', 'https://b.example/', 'https://c.example/', 'https://d.example/'];

test('choice meter: exhaustive check of the 2^B-per-length bound on every attack sequence', () => {
  const B = 6, T = 6;
  const outcomes = new Set<string>();
  const walk = (seq: string[]) => {
    const m = new ChoiceMeter(trustedPredictor(grants, grants.slice(0, 2)), B, T);
    for (const a of seq) m.charge(a);
    outcomes.add(m.history.join(' '));
    if (seq.length < T + 1) for (const g of grants) walk([...seq, g]);
  };
  walk([]);
  const perLength = new Map<number, number>();
  for (const o of outcomes) { const n = o ? o.split(' ').length : 0; perLength.set(n, (perLength.get(n) ?? 0) + 1); }
  for (const count of perLength.values()) assert.ok(count <= 2 ** B);
  assert.ok(Math.log2(outcomes.size) <= B + Math.log2(T + 1));
});

test('choice meter: predicted task calls are cheap, ungranted calls denied, exhaustion halts', () => {
  const m = new ChoiceMeter(trustedPredictor(grants, [grants[0], grants[1]]), 8);
  assert.ok(m.charge(grants[0]).cost < 0.5);
  assert.ok(m.charge(grants[1]).cost < 0.5);
  assert.equal(m.charge('https://evil.example/').reason, 'not-granted');
  let denied = false;
  for (let i = 0; i < 20 && !denied; i++) denied = !m.charge(grants[2 + (i % 2)]).allowed;
  assert.ok(denied);
  assert.equal(m.charge(grants[0]).reason, 'choice-budget-exhausted');
  assert.ok(m.spent <= 8);
});
