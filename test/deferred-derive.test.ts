// M35 S14: deferred upfront charging of computed derives (docs/research/M35_DEFERRED_DERIVE.md).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { RecordLedger } from '../src/guard/record-ledger.ts';
import { solveChain, type DerivedDef } from '../src/guard/chain-derive.ts';
import type { Domain } from '../src/guard/range-analyzer.ts';

const D1: Domain = { alphabet: '01', minLen: 1, maxLen: 3 };
const CODE = { silent: 0.5, a: 0.25, b: 0.25 };
const T: DerivedDef = { record: 'T', parent: 'key', spec: { op: 'suffix', n: 2 } };
const T2: DerivedDef = { record: 'T2', parent: 'T', spec: { op: 'bucket', edges: [2], radix: 2 } };
const T3: DerivedDef = { record: 'T3', parent: 'T', spec: { op: 'predicate', test: { kind: 'endsWith', s: '1' } } };
const T4: DerivedDef = { record: 'T4', parent: 'T2', spec: { op: 'predicate', test: { kind: 'startsWith', s: '1' } } };
const led = (B = 8, extra = {}) => {
  const l = new RecordLedger({ B, code: CODE, anchor: 'silent', declared: 'deferred', ...extra });
  l.create('key', { domain: D1, value: '101' });
  return l;
};
const root = (l: RecordLedger) => l.secretCharge(l.secretOf('key'));
const readBy = (l: RecordLedger, ctx: string, rec: string) => (l.open(ctx), l.readValue(ctx, l.liveKeyOf(rec)));

test('a deferred derive charges nothing until its record is read', () => {
  const l = led();
  for (const x of [T, T2]) l.deriveSpec(x.record, x.parent, x.spec);
  assert.equal(root(l), 0);
  assert.equal(readBy(l, 'A', 'T2').ok, true);
  assert.equal(root(l), 1); // the composed bound, as one pipe derive
  readBy(l, 'B', 'T2');
  assert.equal(root(l), 1); // a second read of the same record is free
  readBy(l, 'C', 'T');
  assert.ok(Math.abs(root(l) - Math.log2(6)) < 1e-9); // never more than upfront
});

test('siblings under an unread intermediate add up, capped by its d; a later ancestor read credits its descendants', () => {
  const l = led();
  for (const x of [T, T2, T3]) l.deriveSpec(x.record, x.parent, x.spec);
  readBy(l, 'A', 'T2');
  readBy(l, 'B', 'T3');
  assert.equal(root(l), 2);
  const m = led();
  for (const x of [T, T2, T4]) m.deriveSpec(x.record, x.parent, x.spec);
  readBy(m, 'A', 'T4');
  readBy(m, 'B', 'T2');
  assert.equal(root(m), 1);
});

test('a read whose deferred charge the root cannot pay is refused', () => {
  const l = led(4);
  l.deriveSpec('T', 'key', T.spec);
  l.openWith('P1', [l.liveKeyOf('key')]);
  l.release('P1', 'a');
  assert.equal(readBy(l, 'P2', 'T').ok, false);
  assert.equal(root(l), 2);
});

test('restricted check: deferred stays at Kraft <= 1; N19-N21 break it', () => {
  const base = { B: 6, R: 4, mode: 'deferred' as const, root: D1 };
  const end = { ...base, R: 5, derived: [T, T2], holders: [{ ctx: 'P1', holds: ['key'] }, { ctx: 'P2', holds: ['T2'] }] };
  const sib = { ...base, derived: [T, T2, T3], holders: [{ ctx: 'P1', holds: ['key'] }, { ctx: 'P2', holds: ['T2'] }, { ctx: 'P3', holds: ['T3'] }] };
  for (const c of [end, sib]) {
    const r = solveChain(c);
    assert.ok(r.kraft <= 1 + 1e-9 && r.maxCharge <= 6 + 1e-9);
  }
  assert.ok(solveChain({ ...end, policy: { unsafeDeferStopsAtUnread: true } }).kraft > 1);
  assert.ok(solveChain({ ...sib, policy: { unsafeDeferMaxNotSum: true } }).kraft > 1);
  assert.ok(solveChain({ ...end, policy: { unsafeDeferPrivateTrigger: true } }).kraft > 1);
});
