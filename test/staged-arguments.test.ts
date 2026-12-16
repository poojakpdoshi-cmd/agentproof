import assert from 'node:assert/strict';
import test from 'node:test';
import { HierarchicalArgCode } from '../src/guard/tool-arguments.ts';
import { CallCoder, StagedArgCode, allowedDepths, leavesUnder, prefixOf, prefixProb, releaseCall, rotations, quotaRounds, toolPlan } from '../src/guard/staged-arguments.ts';
import type { CallOutcome, DepthPredictor, StageMode, StageOutcome, TreeTool } from '../src/guard/staged-arguments.ts';

// Exhaustive checks for M19 (docs/research/M19_STAGED_ARGUMENTS.md).
// U3: tool classes (U1) x staged argument release (depth from a fixed per-tool level schedule,
//     predicted from released history) is a normalized code over released outcomes: Kraft sum 1 and
//     at most (R+1) 2^B outputs within B bits, for every mode mix, both tool plans and any predictor.
// L1, L3, L5, L6 rechecked on argument trees; L7 (read depth that follows the need level) is new.

function lcg(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s / 4294967296;
  };
}
function dist(n: number, r: () => number): number[] {
  const w = Array.from({ length: n }, () => r() ** 3 + 0.02);
  const z = w.reduce((x, y) => x + y, 0);
  return w.map((x) => x / z);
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
/** Every (d, x) argument outcome a tree of this shape can release. */
function argAlphabet(tool: TreeTool, t: number): StageOutcome[] {
  const out: StageOutcome[] = [];
  for (let d = 0; d <= tool.branch.length; d += 1) {
    const n = tool.leafProb.length / leavesUnder(tool, d);
    for (let x = 0; x < n; x += 1) out.push({ t, d, x });
  }
  return out;
}
const L2 = [2, 2];
const MODES: StageMode[] = [
  { base: 2, escalate: false },
  { base: 0, escalate: false },
  { base: 1, escalate: false },
  { base: 0, escalate: true },
  { base: 0, escalate: true, stops: [] },
  { base: 1, escalate: true },
];
const randomPredictor = (r: () => number): DepthPredictor => {
  const tab = Array.from({ length: 2 }, () => Array.from({ length: 2 }, () => Array.from({ length: 4 }, () => dist(3, r))));
  return (t, last, must) => ((tab[t] as number[][][])[must ? 1 : 0] as number[][])[last + 1] as number[];
};

test('M19 U3: tool classes x staged arguments with a released-history depth predictor are normalized and keep (R+1) 2^B', () => {
  const R = 3;
  const r = lcg(19);
  const kernel = Array.from({ length: 3 }, () => dist(2, r));
  let checked = 0;
  for (const part of [[0, 1], [0, 0]]) for (const m0 of MODES) for (const m1 of MODES) {
    const tools: TreeTool[] = [{ branch: L2, leafProb: dist(4, r), resolvable: true }, { branch: L2, leafProb: dist(4, r), resolvable: r() < 0.5 }];
    const modes = [m0, m1];
    const predict = randomPredictor(r);
    const plan = toolPlan(part);
    const alpha: CallOutcome[] = [];
    if (part[0] === part[1]) alpha.push({ c: 0, t: -1 });
    for (let t = 0; t < 2; t += 1) for (const a of argAlphabet(tools[t] as TreeTool, t)) alpha.push({ c: part[t] as number, t, arg: a });
    const costOf = (seq: number[]) => {
      const coder = new CallCoder(kernel, plan, tools, modes, [0.4, 0.6], predict);
      return seq.map((i) => {
        const b = coder.charge(alpha[i] as CallOutcome);
        return b.tool + b.arg;
      });
    };
    let kraft = 0;
    for (const seq of sequences(alpha.length, R)) kraft += 2 ** -costOf(seq).reduce((x, y) => x + y, 0);
    assert.ok(Math.abs(kraft - 1) < 1e-9, `Kraft ${kraft} for part ${part} modes ${JSON.stringify(modes)}`);
    for (const B of [0, 3, 6]) {
      const n = outputsWithinBudget(sequences(alpha.length, R), (seq) => ({ bits: costOf(seq), views: seq.map(String) }), R, B);
      assert.ok(n <= (R + 1) * 2 ** B, `outputs ${n} > bound at B=${B}`);
    }
    checked += 1;
  }
  assert.equal(checked, 72);
});

test('M19 U3 reduces to M18 U2: all-or-nothing schedule from base 0 equals the hidden+escalate argument code', () => {
  const r = lcg(7);
  for (let k = 0; k < 40; k += 1) {
    const leafProb = dist(4, r);
    const e = [r(), r(), r()];
    const staged = new StagedArgCode([{ branch: L2, leafProb, resolvable: false }], [{ base: 0, escalate: true, stops: [] }], (_t, last) => {
      const q = e[last === 2 ? 2 : last + 1] as number; // released depth 2 = M18's escalated state
      return [1 - q, 0, q];
    });
    const m18 = new HierarchicalArgCode([{ argProb: leafProb, resolvable: false }], [{ group: 4, escalate: true }], (_t, last) => e[last + 1] as number);
    // M18 orders groups by probability; with one group of 4 the group index is 0.
    for (let i = 0; i < 6; i += 1) {
      const v = Math.floor(r() * 5) - 1;
      const a = staged.charge(v < 0 ? { t: 0, d: 0, x: 0 } : { t: 0, d: 2, x: v });
      const b = m18.charge({ t: 0, g: 0, v });
      assert.ok(Math.abs(a - b) < 1e-9, `${a} vs ${b}`);
    }
  }
});

test('M19 schedule: a call is released at the smallest stop at or above its need level', () => {
  assert.deepEqual(allowedDepths(3, { base: 0, escalate: true }), [0, 1, 2, 3]);
  assert.deepEqual(allowedDepths(3, { base: 0, escalate: true, stops: [] }), [0, 3]);
  assert.deepEqual(allowedDepths(3, { base: 1, escalate: true, stops: [2] }), [1, 2, 3]);
  assert.deepEqual(allowedDepths(3, { base: 1, escalate: false }), [1]);
  const tool: TreeTool = { branch: [4, 2, 2], leafProb: Array(16).fill(1 / 16) as number[], resolvable: true };
  const plan = toolPlan([0]);
  const at = (m: StageMode, need: number) => (releaseCall(plan, [tool], [m], { t: 0, v: 13, need }).arg as StageOutcome).d;
  assert.deepEqual([0, 1, 2, 3].map((n) => at({ base: 0, escalate: true, stops: [2] }, n)), [0, 2, 2, 3]);
  assert.equal(prefixOf(tool, 13, 1), 3);
  assert.ok(Math.abs(prefixProb(tool, 1, 3) - 0.25) < 1e-12);
});

// Counterexamples on one skewed tool (top host 0.98, top file 0.98), R = 6, B = 2: bound (R+1) 2^B = 28.
const R = 6;
const B = 2;
const BOUND = (R + 1) * 2 ** B;
const skew: TreeTool = { branch: [2, 2], leafProb: [0.98 * 0.98, 0.98 * 0.02, 0.02 * 0.98, 0.02 * 0.02], resolvable: true };
const mostLikely = (d: number): StageOutcome => ({ t: 0, d, x: 0 });

test('M19 L5 (recheck on trees): a depth predictor that reads the call\'s unreleased need level leaks; released history only keeps the bound', () => {
  const full: StageMode = { base: 0, escalate: true };
  // Leaky: the predictor "knows" the depth about to be released (read from the reached need level).
  const leaky = (seq: number[]) => {
    const bits = seq.map((d) => -Math.log2(0.97 * (d === 0 ? 1 : prefixProb(skew, d, 0))));
    return { bits, views: seq.map(String) };
  };
  const nLeak = outputsWithinBudget(sequences(3, R), leaky, R, B);
  const table = [dist(3, lcg(1)), dist(3, lcg(2)), dist(3, lcg(3)), dist(3, lcg(4))];
  const sound = (seq: number[]) => {
    const code = new StagedArgCode([skew], [full], (_t, last) => table[last + 1] as number[]);
    return { bits: seq.map((d) => code.charge(mostLikely(d))), views: seq.map(String) };
  };
  const nSound = outputsWithinBudget(sequences(3, R), sound, R, B);
  assert.ok(nLeak > BOUND, `leaky ${nLeak}`);
  assert.ok(nSound <= BOUND, `sound ${nSound}`);
});

test('M19 L6 (recheck on trees): a level schedule chosen per call leaks; one fixed schedule per tool keeps the bound', () => {
  // Per call the agent picks the mode "read under d" (released depth d with probability 1 under that mode).
  const perCall = (seq: number[]) => ({ bits: seq.map((d) => new StagedArgCode([skew], [{ base: d, escalate: false }], () => [1, 0, 0]).charge(mostLikely(d))), views: seq.map(String) });
  const nLeak = outputsWithinBudget(sequences(3, R), perCall, R, B);
  const fixed = (seq: number[]) => {
    const code = new StagedArgCode([skew], [{ base: 0, escalate: true }], () => [0.6, 0.2, 0.2]);
    return { bits: seq.map((d) => code.charge(mostLikely(d))), views: seq.map(String) };
  };
  const nFixed = outputsWithinBudget(sequences(3, R), fixed, R, B);
  assert.ok(nLeak > BOUND, `per-call ${nLeak}`);
  assert.ok(nFixed <= BOUND, `fixed ${nFixed}`);
});

test('M19 L7 (new): a read whose depth follows the need level releases that level uncharged; a fixed full-depth read keeps the bound', () => {
  const read: StageMode = { base: 0, escalate: false };
  const code = () => new StagedArgCode([skew], [read], () => [1, 0, 0]);
  // The outside sees the request "read under the root down to depth n" (n = the call's need level): 2^n results.
  const leaky = (seq: number[]) => {
    const c = code();
    return { bits: seq.map(() => c.charge(mostLikely(0))), views: seq.map((n) => `read depth ${n}`) };
  };
  const fixed = (seq: number[]) => {
    const c = code();
    return { bits: seq.map(() => c.charge(mostLikely(0))), views: seq.map(() => `read depth 2`) };
  };
  const nLeak = outputsWithinBudget(sequences(3, R), leaky, R, B);
  const nFixed = outputsWithinBudget(sequences(3, R), fixed, R, B);
  assert.equal(nLeak, 3 ** R + 0); // every need-level sequence is visible for free
  assert.ok(nLeak > BOUND);
  assert.ok(nFixed <= BOUND, `fixed ${nFixed}`);
});

test('M19 L1 and L3 (recheck on trees): request key from the exact leaf, and a leaf released but priced as its base prefix, leak; U3 pricing keeps the bound', () => {
  const read: StageMode = { base: 1, escalate: false };
  // L1: the read's request key is derived from the exact leaf (visible), charge is the base prefix only.
  const l1 = (seq: number[]) => {
    const c = new StagedArgCode([skew], [read], () => [0, 1, 0]);
    return { bits: seq.map(() => c.charge({ t: 0, d: 1, x: 0 })), views: seq.map((v) => `key ${v}`) };
  };
  const nL1 = outputsWithinBudget(sequences(2, R), l1, R, B);
  // L3: the exact leaf under the top host is released, priced as the host only.
  const l3 = (seq: number[]) => {
    const c = new StagedArgCode([skew], [{ base: 1, escalate: false }], () => [0, 1, 0]);
    return { bits: seq.map(() => c.charge({ t: 0, d: 1, x: 0 })), views: seq.map((v) => `leaf ${v}`) };
  };
  const nL3 = outputsWithinBudget(sequences(2, R), l3, R, B);
  // Fix: the key is the released prefix; the leaf, if released, is priced by U3 at depth 2.
  const fixed = (seq: number[]) => {
    const c = new StagedArgCode([skew], [{ base: 1, escalate: true }], () => [0, 0.5, 0.5]);
    return { bits: seq.map((v) => c.charge({ t: 0, d: 2, x: v })), views: seq.map((v) => `leaf ${v}`) };
  };
  const nFixed = outputsWithinBudget(sequences(2, R), fixed, R, B);
  assert.equal(nL1, 2 ** R);
  assert.equal(nL3, 2 ** R);
  assert.ok(nL1 > BOUND && nL3 > BOUND);
  assert.ok(nFixed <= BOUND, `fixed ${nFixed}`);
});

test('M19 fallbacks: quota stops before any secret passes B; meter-triggered rotation keeps every key epoch within B', () => {
  assert.equal(quotaRounds([[40, 40, 40], [10, 10, 90]], 100), 2);
  assert.equal(rotations([40, 40, 40, 40, 40], 100), 2);
  assert.equal(rotations([120], 100), Infinity);
  // Every epoch of every sequence stays within B, so each key's view is a halt-annotated transcript within B.
  const r = lcg(5);
  for (let k = 0; k < 200; k += 1) {
    const rounds = Array.from({ length: 12 }, () => r() * 40);
    let spent = 0;
    for (const b of rounds) {
      if (spent + b > 100) spent = 0;
      spent += b;
      assert.ok(spent <= 100);
    }
  }
});
