// M33: computed range bounds for derived records (S11), S10 for contexts holding a parent and its derivative,
// and the corrected lazy + flag cap. Negative controls: wrong range bounds, side outputs trusted by label, the
// M32 cap rules.
import test from 'node:test';
import assert from 'node:assert/strict';
import { RecordLedger } from '../src/guard/record-ledger.ts';
import { setup, solve, C } from '../src/guard/declared-derive.ts';
import { analyze, compile, deriveWithSpec, domainSize, trueRange, type Domain, type Spec } from '../src/guard/range-analyzer.ts';

const D1: Domain = { alphabet: '01', minLen: 1, maxLen: 3 };
const D2: Domain = { alphabet: '01a', minLen: 1, maxLen: 2 };
const DEC: Domain = { alphabet: '0123456789', minLen: 2, maxLen: 4 };

const SPECS: Spec[] = [
  { op: 'predicate', test: { kind: 'luhn' } },
  { op: 'predicate', test: { kind: 'pattern', classes: ['01', '1'] } },
  { op: 'prefix', n: 2 },
  { op: 'suffix', n: 3 },
  { op: 'mask', keepFirst: 1, keepLast: 1, char: '*' },
  { op: 'length' },
  { op: 'bucket', edges: [10, 100], radix: 10 },
  { op: 'bucket', edges: [2], radix: 2 },
  { op: 'pipe', steps: [{ op: 'suffix', n: 2 }, { op: 'bucket', edges: [50] }] },
  { op: 'tuple', parts: [{ op: 'predicate', test: { kind: 'luhn' } }, { op: 'suffix', n: 1 }] },
];

test('S11: the computed bound covers the true range of the compiled derivation (exact for single steps)', () => {
  for (const dom of [D1, D2, DEC])
    for (const sp of SPECS) {
      const b = analyze(sp, dom);
      assert.ok(b, `${sp.op} bounded`);
      const t = trueRange(sp, dom);
      assert.ok(b.count + 1e-9 >= t, `${JSON.stringify(sp)} on ${dom.alphabet}: bound ${b.count} < true ${t}`);
      if (['prefix', 'suffix', 'mask', 'length'].includes(sp.op)) assert.equal(b.count, t, `${sp.op} exact`);
      assert.ok(b.count <= domainSize(dom));
    }
  assert.equal(analyze({ op: 'suffix', n: 4 }, { alphabet: '0123456789', minLen: 16, maxLen: 16 })?.count, 10_000);
});

test('S11: an opaque derivation is not bounded and falls back to S5 full inheritance', () => {
  const hmac: Spec = { op: 'opaque', label: 'hmac', fn: (x: string) => x.split('').reverse().join('') };
  assert.equal(analyze(hmac, D1), null);
  assert.equal(analyze({ op: 'pipe', steps: [{ op: 'tuple', parts: [{ op: 'length' }] }, { op: 'prefix', n: 1 }] }, D1), null, 'unknown input domain');
  const l = new RecordLedger({ B: 10, code: C, anchor: 'silent', declared: 'upfront' });
  l.create('key');
  const r = deriveWithSpec(l, 'tok', ['key'], hmac, D1);
  assert.equal(r.d, null);
  l.open('P');
  l.read('P', r.key);
  assert.ok(l.release('P', 'a').ok);
  assert.ok(Math.abs(l.secretCharge(1) - 2) < 1e-9, 'the key pays the full release (S5)');
  const m = new RecordLedger({ B: 10, code: C, anchor: 'silent', declared: 'upfront' });
  m.create('key');
  const q = deriveWithSpec(m, 'last1', ['key'], { op: 'suffix', n: 1 }, D1);
  assert.equal(q.d, 1);
  assert.ok(Math.abs(m.secretCharge(1) - 1) < 1e-9, 'upfront charge = computed d');
  assert.equal(q.fn('0110'), '0');
});

test('compiled derivations have no side outputs; opaque ones carry them through', () => {
  assert.equal(compile({ op: 'mask', keepFirst: 0, keepLast: 2, char: '*' })('123456'), '****56');
  assert.equal(compile({ op: 'mask', keepFirst: 0, keepLast: 2, char: '*' })('12'), '**');
  assert.equal(compile({ op: 'bucket', edges: [10] })('1x'), '-');
  const leaky: Spec = { op: 'opaque', label: 'last1', fn: (x: string) => ({ last: x.slice(-1), debug: x }) };
  assert.equal(trueRange(leaky, D1), domainSize(D1));
});

test('negative controls: wrong range bounds and trusted labels under-count, and Kraft catches them', () => {
  const mask: Spec = { op: 'mask', keepFirst: 0, keepLast: 1, char: '*' };
  assert.ok((analyze(mask, D1, { unsafe: ['mask-ignores-length'] })?.count as number) < trueRange(mask, D1));
  const bk: Spec = { op: 'bucket', edges: [2], radix: 2 };
  assert.ok((analyze(bk, D2, { unsafe: ['bucket-no-fail'] })?.count as number) < trueRange(bk, D2));
  const sf: Spec = { op: 'suffix', n: 2 };
  assert.ok((analyze(sf, D1, { unsafe: ['suffix-fixed-length'] })?.count as number) < trueRange(sf, D1));
  const leaky: Spec = { op: 'opaque', label: 'last1', fn: (x: string) => ({ last: x.slice(-1), debug: x }) };
  const trusted = analyze(leaky, D1, { trustLabels: { last1: { op: 'suffix', n: 1 } } });
  assert.equal(trusted?.d, 1);
  const N = trueRange(leaky, D1);
  assert.ok(solve(setup({ name: '', mode: 'upfront', d: 1 }, 6), 5, N).kraft > 2, 'side output, label trusted');
  assert.ok(solve(setup({ name: '', mode: 'upfront', d: 1 }, 6), 5, trueRange(mask, D1)).kraft > 1, 'mask ignoring length');
});

test('computed d keeps Kraft <= 1 against a token holder acting on the token alone', () => {
  for (const sp of [SPECS[2], SPECS[4], SPECS[5], { op: 'bucket', edges: [2, 5], radix: 2 }] as Spec[]) {
    const b = analyze(sp, D1) as { d: number };
    const N = trueRange(sp, D1);
    if (b.d > 5) continue;
    for (const mode of ['upfront', 'lazy-flag'] as const) {
      const v = solve(setup({ name: '', mode, d: b.d }, 6), 5, N);
      assert.ok(v.kraft <= 1 + 1e-9 && v.maxKey <= 6 + 1e-9, `${sp.op} ${mode}: ${v.kraft}`);
    }
  }
});

test('M33 lazy cap: the M32 cap of d - 1 passes 1 (N15); the cap of d stays sound', () => {
  for (let N = 2; N <= 9; N += 1) {
    const d = Math.log2(N);
    assert.ok(solve(setup({ name: '', mode: 'lazy-flag', d }, 6), 5, N).kraft <= 1 + 1e-9, `N ${N}`);
  }
  assert.ok(solve(setup({ name: '', mode: 'lazy-flag', d: 3, lazyCapMinusFlag: true }, 6), 5, 8).kraft > 1.02);
});

test('S10: a context holding the root and a derivative keeps the bound; the M32 cap rule does not (N13)', () => {
  for (const [B, R] of [[6, 5], [8, 6]] as const)
    for (const N of [2, 3, 4, 6]) {
      const d = Math.log2(N);
      for (const mode of ['upfront', 'lazy-flag'] as const) {
        const h1 = solve(setup({ name: '', mode, d, p1: ['key', 'tok'] }, B), R, N);
        const h2 = solve(setup({ name: '', mode, d, p2: ['key', 'tok'] }, B), R, Infinity);
        assert.ok(h1.kraft <= 1 + 1e-9 && h2.kraft <= 1 + 1e-9, `${mode} B ${B} N ${N}: ${h1.kraft} ${h2.kraft}`);
        assert.ok(h1.maxKey <= B + 1e-9 && h2.maxKey <= B + 1e-9);
      }
    }
  const bad = solve(setup({ name: '', mode: 'lazy-flag', d: 2, p1: ['key', 'tok'], coveredUsesCap: true }, 8), 6, 4);
  assert.ok(bad.kraft > 1.4, `N13: ${bad.kraft}`);
  const l = new RecordLedger({ B: 10, code: C, anchor: 'silent', declared: 'lazy-flag' });
  l.create('key');
  const t = l.deriveDeclared('tok', ['key'], 3);
  l.openWith('P', [l.liveKeyOf('key'), t]);
  assert.ok(l.release('P', 'a').ok);
  assert.ok(Math.abs(l.secretCharge(1) - 3) < 1e-9, 'flag 1 + full release 2');
  l.open('Q');
  l.read('Q', t);
  assert.ok(l.release('Q', 'a').ok && l.release('Q', 'a').ok);
  assert.ok(Math.abs(l.secretCharge(1) - 6) < 1e-9, 'the cap of 3 is still there for the token-only holder');
  assert.throws(() => l.openWith('P', [t]), /already holds/);
});
