import assert from 'node:assert/strict';
import test from 'node:test';
import {
  MarkovModel, MixtureModel, ProductModel, UnifiedMeter, joinObs, releaseBucket, splitObs,
  type Obs, type SequentialModel,
} from '../src/guard/unified-meter.ts';

// Seeded RNG so every exhaustive check is reproducible.
function rng(seed: number) {
  let st = seed >>> 0;
  return () => { st = (st + 0x6D2B79F5) >>> 0; let t = st; t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}

/** Random first-order model over `alpha`, keyed by the last symbol. */
function randomModel(alpha: readonly Obs[], r: () => number): SequentialModel {
  const rows = new Map<string, number[]>();
  for (const k of ['^', ...alpha]) { const w = alpha.map(() => r() ** 3 + 1e-3); const z = w.reduce((a, b) => a + b, 0); rows.set(k, w.map(x => x / z)); }
  return { prob: (h, o) => { const i = alpha.indexOf(o); return i < 0 ? 0 : rows.get(h.at(-1) ?? '^')![i]!; } };
}

function* words(alpha: readonly Obs[], n: number): Generator<Obs[]> {
  if (n === 0) { yield []; return; }
  for (const w of words(alpha, n - 1)) for (const a of alpha) yield [...w, a];
}

/** What the observer sees when the attacker tries to release `want`: admitted prefix, then SAFE. */
function observed(model: SequentialModel, budget: number, want: readonly Obs[]): string {
  const m = new UnifiedMeter(model, budget);
  return want.map(o => (m.charge(o).allowed ? o : 'SAFE')).join(' ');
}

const seqProb = (model: SequentialModel, w: readonly Obs[]) => w.reduce((p, o, i) => p * model.prob(w.slice(0, i), o), 1);

test('U1: worst-case leakage of the unified meter is at most B + log2(R+1) (exhaustive)', () => {
  const r = rng(1337);
  const alpha = ['a', 'b', 'c'];
  for (let trial = 0; trial < 30; trial++) {
    const model = randomModel(alpha, r);
    const R = 5, B = 1 + Math.floor(r() * 6) + r();
    const outs = new Set<string>();
    for (const w of words(alpha, R)) outs.add(observed(model, B, w));
    assert.ok(Math.log2(outs.size) <= B + Math.log2(R + 1) + 1e-9, `trial ${trial}: ${outs.size} outputs, B=${B}`);
  }
});

test('U2: with the true law, completed sessions are exactly the most probable ones {P >= 2^-B}', () => {
  const r = rng(7);
  const alpha = ['a', 'b', 'c'];
  for (let trial = 0; trial < 20; trial++) {
    const model = randomModel(alpha, r);
    const R = 5, B = 2 + r() * 6;
    for (const w of words(alpha, R)) {
      const completes = !observed(model, B, w).includes('SAFE');
      assert.equal(completes, seqProb(model, w) >= 2 ** -B * (1 - 1e-9), `trial ${trial} word ${w.join('')}`);
    }
  }
});

test('U2: no set of 2^L sessions has more benign mass than the meter at B = L + a, minus 2^-a', () => {
  const r = rng(99);
  const alpha = ['a', 'b', 'c'];
  const model = randomModel(alpha, r);
  const R = 6;
  const ps = [...words(alpha, R)].map(w => seqProb(model, w)).sort((x, y) => y - x);
  for (const L of [2, 4, 6, 8]) for (const a of [0, 1, 2, 3]) {
    const best = ps.slice(0, 2 ** L).reduce((x, y) => x + y, 0);
    const meter = ps.filter(p => p >= 2 ** -(L + a)).reduce((x, y) => x + y, 0);
    assert.ok(meter >= best - 2 ** -a - 1e-12, `L=${L} a=${a}: meter ${meter} vs best ${best}`);
  }
});

test('U4: a history-updated mixture costs at most log2(1/w_j) bits more than any member', () => {
  const r = rng(2026);
  const alpha = ['a', 'b', 'c'];
  for (let trial = 0; trial < 10; trial++) {
    const q1 = randomModel(alpha, r), q2 = randomModel(alpha, r);
    const mix = new MixtureModel([q1, q2]);
    for (let s = 0; s < 20; s++) {
      const w = Array.from({ length: 8 }, () => alpha[Math.floor(r() * 3)]!);
      const cm = -Math.log2(seqProb(mix, w));
      const best = Math.min(-Math.log2(seqProb(q1, w)), -Math.log2(seqProb(q2, w)));
      assert.ok(cm <= best + 1 + 1e-9, `trial ${trial}: mixture ${cm} vs best ${best}`);
      // The sequential mixture equals the prior-weighted mixture of whole-sequence probabilities.
      assert.ok(Math.abs(seqProb(mix, w) - 0.5 * (seqProb(q1, w) + seqProb(q2, w))) < 1e-12);
    }
  }
});

test('U5: separate budgets (B1, B2) never complete a session that the unified product meter at B1+B2 refuses', () => {
  const r = rng(5);
  const calls = ['x', 'y'], buckets = [1, 2];
  const alpha = calls.flatMap(c => buckets.map(b => joinObs(c, b)));
  const qc = randomModel(calls, r), qt = randomModel(buckets.map(String), r);
  const prod = new ProductModel([
    { model: qc, project: o => splitObs(o).call },
    { model: qt, project: o => String(splitObs(o).bucket) },
  ]);
  for (const [B1, B2] of [[2, 3], [4, 1], [3.5, 3.5]] as const) for (const w of words(alpha, 4)) {
    const mc = new UnifiedMeter(qc, B1), mt = new UnifiedMeter(qt, B2);
    const sep = w.every(o => mc.charge(splitObs(o).call).allowed && mt.charge(String(splitObs(o).bucket)).allowed);
    const uni = !observed(prod, B1 + B2, w).includes('SAFE');
    if (sep) assert.ok(uni, `separate completed but unified refused ${w.join(' ')}`);
  }
});

test('U3 counterexample: with timeouts, separate budgets charge the PASS bit twice', () => {
  // One round: delay 1 or 3 with prob 1/2; timeout 2. Release bucket 1 -> call "read", timeout -> PASS.
  const grid = [1, 2];
  const a = releaseBucket(1, grid, 2), b = releaseBucket(3, grid, 2);
  assert.deepEqual(a, { bucket: 1, timedOut: false });
  assert.deepEqual(b, { bucket: 2, timedOut: true });
  const joint = new MarkovModel([joinObs('read', 1), joinObs('PASS', 2)], 0).train([[joinObs('read', 1)], [joinObs('PASS', 2)]]);
  const call = new MarkovModel(['read', 'PASS'], 0).train([['read'], ['PASS']]);
  const time = new MarkovModel(['1', '2'], 0).train([['1'], ['2']]);
  const uni = -Math.log2(joint.prob([], joinObs('PASS', 2)));
  const sep = -Math.log2(call.prob([], 'PASS')) - Math.log2(time.prob([], '2'));
  assert.equal(uni, 1);
  assert.equal(sep, 2); // the timeout already says PASS; separate budgets pay for it again
});

test('meter fails closed: zero-probability, malformed model, safe mode is sticky', () => {
  const m = new UnifiedMeter({ prob: () => 0.5 }, 1.5);
  assert.equal(m.charge('a').allowed, true);
  assert.equal(m.charge('a').allowed, false);
  assert.equal(m.safeMode, true);
  assert.equal(m.charge('a').allowed, false);
  assert.equal(new UnifiedMeter({ prob: () => 0 }, 100).charge('a').allowed, false);
  assert.equal(new UnifiedMeter({ prob: () => Number.NaN }, 100).charge('a').allowed, false);
  assert.equal(new UnifiedMeter({ prob: () => 2 }, 100).charge('a').allowed, false);
  assert.throws(() => new UnifiedMeter({ prob: () => 1 }, Number.NaN));
});
