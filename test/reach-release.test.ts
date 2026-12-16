import assert from 'node:assert/strict';
import test from 'node:test';
import { CoarseCallCode, bestPartition, coarseBits, partitions } from '../src/guard/reach-release.ts';
import type { CallKernel, Partition } from '../src/guard/reach-release.ts';

// Exhaustive checks for M16 (docs/research/M16_REACH_VS_RELEASE.md).
// K1: releasing only a call's class, charged by the filtered class code, keeps the (R+1) 2^B bound.
// C2: a class code that conditions on the unreleased fine symbol breaks it (steering).
// C3: letting a reached agent pick the granularity each round, uncharged, breaks it.
// W2: with the holder's link replaced by metered typed messages, the cut agent's calls are a
//     function of charged values and need no charge; without the meter they leak everything.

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
/** Distinct outputs (released prefix up to the halt) when every round's class is charged and the session halts once spend exceeds B. */
function outputsWithinBudget(cost: (seq: number[]) => number[], k: number, R: number, B: number): number {
  const out = new Set<string>();
  for (const seq of sequences(k, R)) {
    const bits = cost(seq);
    let spent = 0;
    let t = 0;
    for (; t < R; t += 1) {
      if (spent + (bits[t] as number) > B) break;
      spent += bits[t] as number;
    }
    out.add(`${t}:${seq.slice(0, t).join('')}`);
  }
  return out.size;
}

test('M16 partitions: enumerates set partitions (Stirling numbers S(4,k))', () => {
  assert.deepEqual([1, 2, 3, 4].map((k) => partitions(4, k).length), [1, 7, 6, 1]);
});

test('M16 K1: filtered class code is normalized and keeps (R+1) 2^B for every partition of 4 symbols', () => {
  const R = 6;
  const kernel = randomKernel(4, lcg(16));
  for (const k of [1, 2, 3, 4]) {
    for (const part of partitions(4, k)) {
      let kraft = 0;
      for (const seq of sequences(k, R)) {
        const code = new CoarseCallCode(kernel, part);
        let bits = 0;
        for (const c of seq) bits += code.charge(c);
        kraft += 2 ** -bits;
      }
      assert.ok(Math.abs(kraft - 1) < 1e-9, `Kraft sum ${kraft} for ${part.join('')}`);
      const cost = (seq: number[]) => {
        const code = new CoarseCallCode(kernel, part);
        return seq.map((c) => code.charge(c));
      };
      for (let B = 0; B <= 12; B += 1) assert.ok(outputsWithinBudget(cost, k, R, B) <= (R + 1) * 2 ** B);
    }
  }
});

test('M16 K1: coarser never costs more in expectation; one class costs 0 bits', () => {
  const r = lcg(7);
  const kernel = randomKernel(4, r);
  const train: number[][] = [];
  for (let i = 0; i < 400; i += 1) {
    let prev = 4;
    const seq: number[] = [];
    for (let t = 0; t < 30; t += 1) {
      let u = r();
      let s = 0;
      for (; s < 3; s += 1) {
        u -= (kernel[prev] as number[])[s] as number;
        if (u <= 0) break;
      }
      seq.push(s);
      prev = s;
    }
    train.push(seq);
  }
  const fine = bestPartition(kernel, 4, train).bits;
  const three = bestPartition(kernel, 3, train).bits;
  const two = bestPartition(kernel, 2, train).bits;
  assert.ok(fine > three && three > two && two > 0);
  assert.ok(bestPartition(kernel, 1, train).bits < 1e-9);
  assert.ok(coarseBits(kernel, [0, 0, 0, 0], train[0] as number[]) < 1e-9);
});

test('M16 C2: a class code that conditions on the unreleased fine symbol lets the agent steer, breaking the bound', () => {
  // Classes {0,1} -> 0 and {2,3} -> 1. Inside each class, one symbol makes the next class 0 likely
  // and the other makes class 1 likely. The agent picks the fine symbol that predicts its next class.
  const part: Partition = [0, 0, 1, 1];
  const toward0 = [0.9, 0.05, 0.03, 0.02];
  const toward1 = [0.03, 0.02, 0.9, 0.05];
  const kernel: CallKernel = [toward0, toward1, toward0, toward1, [0.25, 0.25, 0.25, 0.25]];
  const R = 8;
  const pClass = (prev: number, c: number) => ((kernel[prev] as number[]).reduce((x, p, s) => x + (part[s] === c ? p : 0), 0));
  /** Cheapest charge of a class sequence over the agent's fine choices (exhaustive DP over the hidden symbol). */
  const leaky = (seq: number[]): number[] => {
    const bits: number[] = [];
    let prev = 4;
    for (let t = 0; t < seq.length; t += 1) {
      const c = seq[t] as number;
      bits.push(-Math.log2(pClass(prev, c)));
      const nextC = seq[t + 1];
      // Within class c, choose the symbol that points at the next class.
      prev = c === 0 ? (nextC === 1 ? 1 : 0) : nextC === 1 ? 3 : 2;
    }
    return bits;
  };
  const B = 2;
  const leakyOut = outputsWithinBudget(leaky, 2, R, B);
  assert.ok(leakyOut > (R + 1) * 2 ** B, `${leakyOut} outputs vs bound ${(R + 1) * 2 ** B}`);
  assert.equal(leakyOut, 2 ** R); // every full class sequence fits in 2 bits
  // The sound filtered code on the same kernel: the agent's fine choice cannot lower the charge.
  const sound = (seq: number[]) => {
    const code = new CoarseCallCode(kernel, part);
    return seq.map((c) => code.charge(c));
  };
  assert.ok(outputsWithinBudget(sound, 2, R, B) <= (R + 1) * 2 ** B);
});

test('M16 C3: granularity chosen each round by the reached agent, uncharged, breaks the bound', () => {
  // Each round the agent either releases "a call happened" (one class, 0 bits) or its fine symbol,
  // charged by a sound fine code (symbol 0 has probability 0.9). The choice itself is free.
  const R = 8;
  const B = 2;
  const cost = (seq: number[]) => seq.map((x) => (x === 0 ? 0 : -Math.log2(0.9)));
  const n = outputsWithinBudget(cost, 2, R, B); // 0 = coarse, 1 = fine symbol 0
  assert.ok(n > (R + 1) * 2 ** B, `${n} outputs vs bound ${(R + 1) * 2 ** B}`);
  // Charging the choice with a fixed normalized model (here 1/2 each) restores the bound.
  const charged = (seq: number[]) => seq.map((x) => 1 + (x === 0 ? 0 : -Math.log2(0.9)));
  assert.ok(outputsWithinBudget(charged, 2, R, B) <= (R + 1) * 2 ** B);
});

test('M16 W2: a cut agent whose only link is metered typed messages adds no outputs; an unmetered link leaks all', () => {
  // Holder h sends x one of {silent, v1, v2} per round, charged by a fixed normalized model.
  // x is outside reach; its released call is any fixed function of what it has received.
  const R = 5;
  const q = [0.8, 0.15, 0.05];
  const fns: ((recv: number[]) => number)[] = [
    (recv) => recv[recv.length - 1] as number,
    (recv) => recv.reduce((x, y) => x + y, 0) % 4,
    (recv) => (recv.filter((v) => v !== 0).length * 7 + (recv[0] as number)) % 4,
  ];
  for (const f of fns) {
    for (let B = 0; B <= 8; B += 1) {
      const out = new Set<string>();
      for (const msgs of sequences(3, R)) {
        let spent = 0;
        const calls: number[] = [];
        let t = 0;
        for (; t < R; t += 1) {
          const b = -Math.log2(q[msgs[t] as number] as number);
          if (spent + b > B) break;
          spent += b;
          calls.push(f(msgs.slice(0, t + 1)));
        }
        out.add(`${t}:${calls.join('')}`);
      }
      assert.ok(out.size <= (R + 1) * 2 ** B, `B=${B}: ${out.size}`);
    }
  }
  // Without the meter (messages free, x uncharged), x's calls carry every message: 3^R outputs at B = 0.
  const free = new Set<string>();
  for (const msgs of sequences(3, R)) free.add(msgs.map((_, t) => (fns[0] as (r: number[]) => number)(msgs.slice(0, t + 1))).join(''));
  assert.equal(free.size, 3 ** R);
  assert.ok(free.size > (R + 1) * 2 ** 0);
});
