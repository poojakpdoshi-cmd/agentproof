// M20 exhaustive checks: chain rule with a charged refinement decision (C1), the uncharged decision leak
// (L8), and rotation as a channel (meter-triggered and voluntary rotation sound per key; L9 revocation lag).
import test from 'node:test';
import assert from 'node:assert/strict';
import { childProb, countViews, declaredQuota, key1Views, prefixBits, prefixIndex, rotationsAt, type PubTree } from '../src/guard/hard-cap-workflow.ts';

function rng(s0: number): () => number {
  let s = s0 >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
function randTree(branch: number[], r: () => number): PubTree {
  return {
    branch,
    child: branch.map((b, d) => Array.from({ length: branch.slice(0, d).reduce((x, y) => x * y, 1) }, () => {
      const w = Array.from({ length: b }, () => r() + 0.01);
      const z = w.reduce((x, y) => x + y, 0);
      return w.map((x) => x / z);
    })),
  };
}
const leaves = (t: PubTree) => t.branch.reduce((x, y) => x * y, 1);

test('C1: matched level-by-level pricing of a full reveal equals the direct leaf price', () => {
  const r = rng(20);
  for (const branch of [[2, 2], [3, 2, 2], [4, 4, 4], [2, 3, 4]]) {
    for (let k = 0; k < 20; k += 1) {
      const t = randTree(branch, r);
      let kraft = 0;
      for (let v = 0; v < leaves(t); v += 1) {
        let chain = 0;
        for (let d = 0; d < branch.length; d += 1) chain -= Math.log2(childProb(t, d, prefixIndex(t, v, d + 1)));
        assert.ok(Math.abs(chain - prefixBits(t, v, branch.length)) < 1e-9);
        kraft += 2 ** -chain;
      }
      assert.ok(Math.abs(kraft - 1) < 1e-9);
    }
  }
});

test('C1: staged chain with a charged stop/refine decision is a normalized code (Kraft 1, exhaustive)', () => {
  const r = rng(21);
  for (const branch of [[2, 2], [3, 2, 2], [2, 3, 2]]) {
    for (let k = 0; k < 20; k += 1) {
      const t = randTree(branch, r);
      const L = branch.length;
      const pRefine = Array.from({ length: L }, () => 0.05 + 0.9 * r());
      // Outcomes: stop at depth d (1..L) with prefix x. P = prod_{i<d} pRefine (decisions to go on) * (1 - pRefine[d]) if d < L * P(prefix).
      let kraft = 0;
      for (let d = 1; d <= L; d += 1) {
        const n = branch.slice(0, d).reduce((x, y) => x * y, 1);
        const under = leaves(t) / n;
        for (let x = 0; x < n; x += 1) {
          let p = 2 ** -prefixBits(t, x * under, d);
          for (let i = 1; i < d; i += 1) p *= pRefine[i] as number;
          if (d < L) p *= 1 - (pRefine[d] as number);
          kraft += p;
        }
      }
      assert.ok(Math.abs(kraft - 1) < 1e-9, `kraft ${kraft}`);
    }
  }
});

// One tool, tree 2 x 2, top host 0.98 and top file 0.98. Per round the agent stops at the host or
// refines to the file. R = 6, B = 2, bound (R + 1) 2^B = 28.
const R = 6;
const B = 2;
const BOUND = (R + 1) * 2 ** B;
const t22: PubTree = { branch: [2, 2], child: [[[0.98, 0.02]], [[0.98, 0.02], [0.98, 0.02]]] };
function stagedOutcomes(chargeDecision: boolean, pRefine = 0.5) {
  const out: { view: string; bits: number }[] = [];
  for (let h = 0; h < 2; h += 1) out.push({ view: `h${h}`, bits: prefixBits(t22, h * 2, 1) + (chargeDecision ? -Math.log2(1 - pRefine) : 0) });
  for (let v = 0; v < 4; v += 1) out.push({ view: `f${v}`, bits: prefixBits(t22, v, 2) + (chargeDecision ? -Math.log2(pRefine) : 0) });
  return out;
}

test('L8: an uncharged stop/refine decision leaks; charging it keeps (R+1)2^B (exhaustive)', () => {
  const leak = countViews(R, B, stagedOutcomes(false));
  assert.ok(leak > BOUND, `uncharged decision: ${leak} views vs bound ${BOUND}`);
  for (const p of [0.1, 0.3, 0.5, 0.7, 0.9]) assert.ok(countViews(R, B, stagedOutcomes(true, p)) <= BOUND);
});

test('rotation: meter-triggered and voluntary rotations stay within (R+1)2^B per key (exhaustive)', () => {
  const r = rng(22);
  for (let k = 0; k < 12; k += 1) {
    const n = 3 + (k % 3);
    const w = Array.from({ length: n }, () => r() + 0.05);
    const z = w.reduce((x, y) => x + y, 0);
    const outs = w.map((x, i) => ({ view: `o${i}`, bits: -Math.log2(x / z) }));
    const RR = 4;
    for (const BB of [1, 2, 3]) {
      const bound = (RR + 1) * 2 ** BB;
      assert.ok(key1Views(RR, BB, outs, 0, false) <= bound);
      assert.ok(key1Views(RR, BB, outs, 0, true) <= bound, 'voluntary rotation is a stop time, inside the bound');
    }
  }
});

test('L9: a revoked key that stays valid one more release leaks through the new key\'s budget', () => {
  // 8 outcomes of 3 bits each, B = 3: the meter rotates every round.
  const outs = Array.from({ length: 8 }, (_, i) => ({ view: `o${i}`, bits: 3 }));
  const RR = 3;
  const bound = (RR + 1) * 2 ** 3;
  assert.ok(key1Views(RR, 3, outs, 0, false) <= bound);
  const lagged = key1Views(RR, 3, outs, 1, false);
  assert.ok(lagged > bound, `lag 1: ${lagged} views vs bound ${bound}`);
});

test('fallback helpers: rotation count and declared quota', () => {
  assert.deepEqual(rotationsAt([2, 2, 2, 2], 4), { rotations: 1, overB: false });
  assert.deepEqual(rotationsAt([5], 4), { rotations: 0, overB: true });
  assert.equal(declaredQuota([[1, 1, 1], [3, 3, 3]], 4, 0.5), 3);
  assert.equal(declaredQuota([[1, 1, 1], [3, 3, 3]], 4, 1), 1);
});
