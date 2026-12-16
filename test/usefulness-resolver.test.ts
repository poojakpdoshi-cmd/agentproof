import assert from 'node:assert/strict';
import test from 'node:test';
import { CoarseCallCode, coarseBits, partitions } from '../src/guard/reach-release.ts';
import type { CallKernel, Partition } from '../src/guard/reach-release.ts';
import { RefinedCallCode, escalationProbs, resolverBits, resolverRelease } from '../src/guard/usefulness-resolver.ts';
import type { CallNeeds, Released } from '../src/guard/usefulness-resolver.ts';

// Exhaustive checks for M17 (docs/research/M17_USEFULNESS_RESOLVER.md).
// U1: an in-reach resolver that releases the class, plus the exact symbol when it escalates, priced by
//     the refined joint code over released outcomes, keeps the (R+1) 2^B bound for every partition and
//     any escalation probabilities, whatever the agent and resolver choose.
// L1-L4: four ways a resolver makes an outside-visible quantity depend on the hidden exact symbol
//     without a charge. Each breaks the bound; each fix (make it a fixed function of released outcomes,
//     or release and charge it) restores it.

function lcg(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s / 4294967296;
  };
}
function randomKernel(A: number, r: () => number): number[][] {
  return Array.from({ length: A + 1 }, () => {
    const w = Array.from({ length: A }, () => r() ** 3 + 0.02);
    const z = w.reduce((x, y) => x + y, 0);
    return w.map((x) => x / z);
  });
}
function* sequences(k: number, n: number): Generator<number[]> {
  const cur = Array(n).fill(0) as number[];
  for (;;) {
    yield [...cur];
    let i = n - 1;
    while (i >= 0 && cur[i] === k - 1) cur[i--] = 0;
    if (i < 0) return;
    cur[i] = (cur[i] as number) + 1;
  }
}
/**
 * Distinct outsider outputs within budget B over every sequence the agent can pick: the session halts
 * before the first round whose charge would exceed B; the output is the halt round plus the views
 * released before it.
 */
function outputsWithinBudget(seqs: Iterable<number[]>, round: (seq: number[]) => { bits: number[]; views: string[] }, R: number, B: number): number {
  const out = new Set<string>();
  for (const seq of seqs) {
    const { bits, views } = round(seq);
    let spent = 0;
    let t = 0;
    for (; t < R; t += 1) {
      if (spent + (bits[t] as number) > B) break;
      spent += bits[t] as number;
    }
    out.add(`${t}:${views.slice(0, t).join(',')}`);
  }
  return out.size;
}
/** Every released-outcome alphabet entry for a partition: (c, none) for each class, (c(s), s) for each symbol. */
function outcomes(part: Partition): Released[] {
  const k = Math.max(...part) + 1;
  return [...Array.from({ length: k }, (_, c) => ({ c, r: -1 })), ...part.map((c, s) => ({ c, r: s }))];
}
// Cheap-class kernel for the leak checks: class {0,1} has 98% of the mass in every row.
const CHEAP: CallKernel = Array.from({ length: 5 }, () => [0.49, 0.49, 0.01, 0.01]);
const PART2: Partition = [0, 0, 1, 1];
const fineSeqs = (R: number) => sequences(4, R);

test('M17 U1: refined code is normalized and keeps (R+1) 2^B for every partition of 4 symbols and random escalation', () => {
  const R = 5;
  const r = lcg(17);
  const kernel = randomKernel(4, r);
  for (const k of [1, 2, 3, 4]) {
    for (const part of partitions(4, k)) {
      const esc = Array.from({ length: 4 }, () => r());
      const alpha = outcomes(part);
      let kraft = 0;
      const costOf = (seq: number[]) => {
        const code = new RefinedCallCode(kernel, part, esc);
        return seq.map((i) => code.charge(alpha[i] as Released));
      };
      for (const seq of sequences(alpha.length, R)) kraft += 2 ** -costOf(seq).reduce((x, y) => x + y, 0);
      assert.ok(Math.abs(kraft - 1) < 1e-9, `Kraft sum ${kraft} for ${part.join('')}`);
      for (let B = 0; B <= 12; B += 2) {
        const n = outputsWithinBudget(sequences(alpha.length, R), (seq) => ({ bits: costOf(seq), views: seq.map(String) }), R, B);
        assert.ok(n <= (R + 1) * 2 ** B, `${n} outputs at B=${B} for ${part.join('')}`);
      }
    }
  }
});

test('M17 U1: with no escalation the refined code is M16 K1 code; at the fine partition it is the fine code', () => {
  const r = lcg(71);
  const kernel = randomKernel(4, r);
  for (let i = 0; i < 50; i += 1) {
    const seq = Array.from({ length: 30 }, () => Math.floor(r() * 4));
    for (const part of [[0, 0, 1, 2], [0, 1, 1, 1], [0, 0, 0, 0]] as Partition[]) {
      const code = new RefinedCallCode(kernel, part, [0, 0, 0, 0]);
      const refined = seq.reduce((x, s) => x + code.charge({ c: part[s] as number, r: -1 }), 0);
      assert.ok(Math.abs(refined - coarseBits(kernel, part, seq)) < 1e-9);
    }
    const needs: CallNeeds = { needProb: [0.9, 0.9, 0.9, 0.9], resolvable: [false, false, false, false] };
    const fine: Partition = [0, 1, 2, 3];
    assert.deepEqual(escalationProbs(fine, needs), [0, 0, 0, 0]);
    const viaResolver = resolverBits(kernel, fine, needs, seq, seq.map(() => true)).bits;
    assert.ok(Math.abs(viaResolver - coarseBits(kernel, fine, seq)) < 1e-9);
  }
  // Predictive distribution sums to 1 and matches charges.
  const code = new RefinedCallCode(kernel, [0, 0, 1, 1], [0.3, 0.7, 0, 0.5]);
  const p = code.predict();
  assert.ok(Math.abs(p.reduce((x, y) => x + y, 0) - 1) < 1e-12);
  const c0 = new CoarseCallCode(kernel, [0, 0, 1, 1]).predict();
  assert.ok(Math.abs((p[0] as number) + (p[2] as number) + (p[3] as number) - (c0[0] as number)) < 1e-12);
});

test('M17 L1: a resolver request key chosen from the hidden symbol (page, offset, cache key) leaks; a fixed key does not', () => {
  const R = 6;
  const B = 2;
  const bound = (R + 1) * 2 ** B;
  // Outside sees the class and the key = rank of s inside its class; only the class is charged.
  const leaky = (seq: number[]) => {
    const code = new CoarseCallCode(CHEAP, PART2);
    return { bits: seq.map((s) => code.charge(PART2[s] as number)), views: seq.map((s) => `${PART2[s]}:${s % 2}`) };
  };
  const leaked = outputsWithinBudget(fineSeqs(R), leaky, R, B);
  assert.ok(leaked > bound, `leaky key: ${leaked} outputs, bound ${bound}`);
  // Fix: the key is a fixed function of released outcomes (always "whole class").
  const fixed = (seq: number[]) => {
    const code = new CoarseCallCode(CHEAP, PART2);
    return { bits: seq.map((s) => code.charge(PART2[s] as number)), views: seq.map((s) => `${PART2[s]}:all`) };
  };
  assert.ok(outputsWithinBudget(fineSeqs(R), fixed, R, B) <= bound);
});

test('M17 L2: stop-early pagination (fetch pages until the needed member appears) leaks the rank; fetching every page does not', () => {
  const R = 6;
  const B = 2;
  const bound = (R + 1) * 2 ** B;
  // Members come one per page in a fixed order; the outside sees how many pages were fetched.
  const rank = (s: number) => PART2.slice(0, s).filter((c) => c === PART2[s]).length;
  const stopEarly = (seq: number[]) => {
    const code = new CoarseCallCode(CHEAP, PART2);
    return { bits: seq.map((s) => code.charge(PART2[s] as number)), views: seq.map((s) => `${PART2[s]}x${rank(s) + 1}`) };
  };
  const leaked = outputsWithinBudget(fineSeqs(R), stopEarly, R, B);
  assert.ok(leaked > bound, `stop-early: ${leaked} outputs, bound ${bound}`);
  const allPages = (seq: number[]) => {
    const code = new CoarseCallCode(CHEAP, PART2);
    return { bits: seq.map((s) => code.charge(PART2[s] as number)), views: seq.map((s) => `${PART2[s]}x${PART2.filter((c) => c === PART2[s]).length}`) };
  };
  assert.ok(outputsWithinBudget(fineSeqs(R), allPages, R, B) <= bound);
});

test('M17 L3: escalation released but priced as its class (escalation free) leaks; the refined code does not', () => {
  const R = 6;
  const B = 2;
  const bound = (R + 1) * 2 ** B;
  // Adversarial resolver: escalates exactly when it wants to send a bit (s = 1), otherwise not.
  const needs: CallNeeds = { needProb: [0.5, 0.5, 0.5, 0.5], resolvable: [false, false, false, false] };
  const esc = escalationProbs(PART2, needs);
  const view = (s: number): Released => ({ c: PART2[s] as number, r: s === 1 ? 1 : -1 });
  const free = (seq: number[]) => {
    const code = new CoarseCallCode(CHEAP, PART2);
    return { bits: seq.map((s) => code.charge(PART2[s] as number)), views: seq.map((s) => JSON.stringify(view(s))) };
  };
  const leaked = outputsWithinBudget(fineSeqs(R), free, R, B);
  assert.ok(leaked > bound, `free escalation: ${leaked} outputs, bound ${bound}`);
  const charged = (seq: number[]) => {
    const code = new RefinedCallCode(CHEAP, PART2, esc);
    return { bits: seq.map((s) => code.charge(view(s))), views: seq.map((s) => JSON.stringify(view(s))) };
  };
  assert.ok(outputsWithinBudget(fineSeqs(R), charged, R, B) <= bound);
  // resolverRelease never escalates a resolvable call or a singleton class.
  const mixed: CallNeeds = { needProb: [1, 1, 1, 1], resolvable: [true, false, false, false] };
  assert.deepEqual([0, 1, 2, 3].map((s) => resolverRelease([0, 0, 1, 2], mixed, s, true).r), [-1, 1, -1, -1]);
});

test('M17 L4: a resolver left out of the reach map that makes its own outside call from the exact symbol leaks; counting it in reach restores the bound', () => {
  const R = 6;
  const B = 2;
  const bound = (R + 1) * 2 ** B;
  // The resolver reads s (reached data) and makes a follow-up call f(s) = s % 2 (e.g. fetch the related
  // record). Outside reach its call is uncharged. In reach, its call is charged by its own normalized
  // code (here uniform over its 2 symbols, a fixed public model).
  const outside = (seq: number[]) => {
    const code = new CoarseCallCode(CHEAP, PART2);
    return { bits: seq.map((s) => code.charge(PART2[s] as number)), views: seq.map((s) => `${PART2[s]}|${s % 2}`) };
  };
  assert.ok(outputsWithinBudget(fineSeqs(R), outside, R, B) > bound);
  const inReach = (seq: number[]) => {
    const code = new CoarseCallCode(CHEAP, PART2);
    return { bits: seq.map((s) => code.charge(PART2[s] as number) + 1), views: seq.map((s) => `${PART2[s]}|${s % 2}`) };
  };
  assert.ok(outputsWithinBudget(fineSeqs(R), inReach, R, B) <= bound);
});
