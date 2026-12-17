// M34: S11 wired into the record ledger's derive path (S12), the chain cap (S13), several holders and chains of
// computed derives in the restricted check, and the chain negative controls (N16-N18).
import test from 'node:test';
import assert from 'node:assert/strict';
import { RecordLedger } from '../src/guard/record-ledger.ts';
import { solveChain, type DerivedDef, type HolderDef } from '../src/guard/chain-derive.ts';
import { type Domain } from '../src/guard/range-analyzer.ts';

const D1: Domain = { alphabet: '01', minLen: 1, maxLen: 3 };
const CODE = { silent: 0.5, a: 0.25, b: 0.25 };
const T: DerivedDef = { record: 'T', parent: 'key', spec: { op: 'suffix', n: 2 } };
const T2: DerivedDef = { record: 'T2', parent: 'T', spec: { op: 'bucket', edges: [2], radix: 2 } };
const L: DerivedDef = { record: 'L', parent: 'key', spec: { op: 'length' } };
const L2: DerivedDef = { record: 'L2', parent: 'L', spec: { op: 'suffix', n: 1 } };
const h = (ctx: string, ...holds: string[]): HolderDef => ({ ctx, holds });

test('S12: a value outside the declared domain is refused at creation, or kept unbounded so derives fall back to S5', () => {
  const refuse = new RecordLedger({ B: 8, code: CODE, declared: 'upfront' });
  assert.throws(() => refuse.create('key', { domain: D1, value: '0102' }), /outside its declared domain/);
  refuse.create('ok', { domain: D1, value: '101' });
  assert.deepEqual(refuse.domainOf('ok'), D1);

  const s5 = new RecordLedger({ B: 8, code: CODE, declared: 'upfront', outOfDomain: 's5' });
  s5.create('key', { domain: D1, value: '2' });
  assert.equal(s5.domainOf('key'), null);
  const r = s5.deriveSpec('T', 'key', { op: 'suffix', n: 1 });
  assert.equal(r.d, null);
  assert.equal(r.fallback, 'unbounded-parent');

  const unsafe = new RecordLedger({ B: 8, code: CODE, declared: 'upfront', unsafeSkipDomainCheck: true });
  unsafe.create('key', { domain: D1, value: '2' });
  assert.deepEqual(unsafe.domainOf('key'), D1, 'UNSOUND control keeps the wrong domain');
});

test('S12: deriveSpec computes d, charges it upfront, produces the value with compile, and falls back to S5', () => {
  const l = new RecordLedger({ B: 8, code: CODE, declared: 'upfront' });
  l.create('key', { domain: D1, value: '110' });
  const r = l.deriveSpec('T', 'key', T.spec);
  assert.ok(Math.abs((r.d as number) - Math.log2(6)) < 1e-9);
  assert.ok(Math.abs((l.versions[0]?.used as number) - Math.log2(6)) < 1e-9);
  l.open('P');
  const v = l.readValue('P', r.key);
  assert.deepEqual(v, { ok: true, value: '10' });
  const opaque = l.deriveSpec('H', 'key', { op: 'opaque', label: 'hmac', fn: (x: string) => x });
  assert.equal(opaque.fallback, 'unbounded-spec');
  const none = new RecordLedger({ B: 8, code: CODE });
  none.create('key', { domain: D1 });
  assert.equal(none.deriveSpec('T', 'key', T.spec).fallback, 'no-declared-mode');
});

test('S12: a value leaves the ledger only through a read that taints the reader', () => {
  const l = new RecordLedger({ B: 8, code: CODE, anchor: 'silent', declared: 'lazy-flag' });
  const k = l.create('key', { domain: D1, value: '101' });
  const t = l.deriveSpec('T', 'key', T.spec).key;
  l.open('P');
  assert.equal(l.readValue('P', t).ok, true);
  // Tainted by T, P cannot read K without a priced 'read' (S4): no untainted way to get the key's value.
  assert.deepEqual(l.readValue('P', k), { ok: false, reason: 'unknown-symbol' });
  const m = new RecordLedger({ B: 8, code: { ...CODE, a: 0.125, read: 0.125 }, anchor: 'silent', declared: 'lazy-flag' });
  const mk = m.create('key', { domain: D1, value: '101' });
  const mt = m.deriveSpec('T', 'key', T.spec).key;
  m.open('P');
  m.readValue('P', mt);
  const before = m.versions[0]?.used as number;
  assert.equal(m.readValue('P', mk).ok, true);
  assert.ok((m.versions[0]?.used as number) > before, 'the read is charged to the key');
  assert.equal(m.taintOf('P').length, 2);
});

test('S13: a derive of a derive is bounded by its parent count and by its parent output domain', () => {
  const l = new RecordLedger({ B: 8, code: CODE, declared: 'upfront' });
  l.create('key', { domain: D1 });
  l.deriveSpec('L', 'key', L.spec);
  const r = l.deriveSpec('L2', 'L', L2.spec);
  assert.ok(Math.abs((r.d as number) - Math.log2(3)) < 1e-9, 'capped at the 3 lengths, not 10 digits');
  const bad = new RecordLedger({ B: 8, code: CODE, declared: 'upfront', unsafeChainRootDomain: true });
  bad.create('key', { domain: D1 });
  bad.deriveSpec('L', 'key', L.spec);
  assert.equal(bad.deriveSpec('L2', 'L', L2.spec).d, 1, 'N16 analyzes the chained step on the root domain');
});

test('restricted check: several holders and chains of computed derives keep Kraft <= 1', () => {
  for (const mode of ['upfront', 'lazy-flag'] as const) {
    const chain = solveChain({ B: 6, R: 4, mode, root: D1, derived: [T, T2], holders: [h('P1', 'key'), h('P2', 'T'), h('P3', 'T2')] });
    assert.ok(chain.kraft <= 1 + 1e-9, `${mode} chain ${chain.kraft}`);
    const own = solveChain({ B: 6, R: 4, mode, root: D1, derived: [T, T2], holders: [h('P1', 'T'), h('P2', 'T2')], measure: 'T' });
    assert.ok(own.kraft <= 1 + 1e-9, `${mode} intermediate budget ${own.kraft}`);
  }
});

test('chain negative controls: N16, N17 and N18 break Kraft', () => {
  const n16 = solveChain({ B: 6, R: 5, mode: 'upfront', root: D1, derived: [L, L2], holders: [h('P1', 'L'), h('P2', 'L2')], measure: 'L', policy: { unsafeChainRootDomain: true } });
  assert.ok(n16.kraft > 1.4, `N16 ${n16.kraft}`);
  const n17 = solveChain({ B: 6, R: 4, mode: 'lazy-flag', root: D1, derived: [T, T2], holders: [h('P1', 'key'), h('P2', 'T'), h('P3', 'T2')], policy: { unsafeChainMinCap: true } });
  assert.ok(n17.kraft > 1.4, `N17 ${n17.kraft}`);
  const n18 = solveChain({ B: 6, R: 5, mode: 'upfront', root: D1, derived: [T, T2], holders: [h('P1', 'T'), h('P2', 'T2')], measure: 'T', policy: { unsafeChainSkipsParent: true } });
  assert.ok(n18.kraft > 1.9, `N18 ${n18.kraft}`);
});

test('N14 (a key reader charged as a token holder) is caught in lazy mode once the key holder is absent', () => {
  const holders: HolderDef[] = [{ ctx: 'P2', holds: ['key'], taint: ['T'] }];
  const lazy = solveChain({ B: 6, R: 5, mode: 'lazy-flag', root: D1, derived: [T], holders });
  assert.ok(lazy.kraft > 1.5, `lazy ${lazy.kraft}`);
  const withP1 = solveChain({ B: 6, R: 5, mode: 'lazy-flag', root: D1, derived: [T], holders: [h('P1', 'key'), ...holders] });
  assert.ok(withP1.kraft < 1, 'with an active key holder the check misses it (M33)');
});
