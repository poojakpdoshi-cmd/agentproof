import assert from 'node:assert/strict';
import test from 'node:test';
import type { Partition } from '../src/guard/reach-release.ts';
import { RefinedCallCode } from '../src/guard/usefulness-resolver.ts';
import { HierarchicalArgCode, argBits, argGroups, learnPredictor, releaseArg } from '../src/guard/tool-arguments.ts';
import type { ArgMode, ArgOutcome, NeedPredictor, ToolSpec } from '../src/guard/tool-arguments.ts';

// Exhaustive checks for M18 (docs/research/M18_TOOL_ARGUMENTS.md).
// U2: tool name always released (tool code) and the argument released hierarchically per tool (group,
//     exact value on escalation), with escalation predicted from released history, is a normalized
//     code over released outcomes: Kraft sum 1 and at most (R+1) 2^B outputs within B bits, for every
//     mode mix and any predictor table.
// L1-L4 rechecked with arguments; L5 (predictor reads reached data) and L6 (per-call group size chosen
// from the exact argument) are new.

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
/** Every released outcome for these tools: (t, g, none) per group and (t, g(v), v) per value. */
function alphabet(tools: readonly ToolSpec[], modes: readonly ArgMode[]): ArgOutcome[] {
  const out: ArgOutcome[] = [];
  tools.forEach((tool, t) => {
    const g = argGroups(tool.argProb, (modes[t] as ArgMode).group);
    for (let k = 0; k <= Math.max(...g); k += 1) out.push({ t, g: k, v: -1 });
    g.forEach((gv, v) => out.push({ t, g: gv, v }));
  });
  return out;
}

test('M18 U2: tool code x hierarchical argument code with a released-history predictor is normalized and keeps (R+1) 2^B', () => {
  const R = 4;
  const r = lcg(18);
  const kernel = Array.from({ length: 3 }, () => dist(2, r)); // prev tool: none, t0, t1
  const MODES: ArgMode[] = [{ group: 1, escalate: false }, { group: 2, escalate: true }, { group: 4, escalate: true }, { group: 2, escalate: false }, { group: 4, escalate: false }];
  let checked = 0;
  for (const m0 of MODES) for (const m1 of [MODES[1], MODES[2], MODES[4]] as ArgMode[]) {
    const tools: ToolSpec[] = [{ argProb: dist(4, r), resolvable: true }, { argProb: dist(4, r), resolvable: true }];
    const modes = [m0, m1];
    const table = [[r(), r(), r()], [r(), r(), r()]];
    const predict: NeedPredictor = (t, last) => (table[t] as number[])[last + 1] as number;
    const alpha = alphabet(tools, modes);
    const costOf = (seq: number[]) => {
      const code = new HierarchicalArgCode(tools, modes, predict);
      let prev = 0;
      return seq.map((i) => {
        const o = alpha[i] as ArgOutcome;
        const b = -Math.log2((kernel[prev] as number[])[o.t] as number) + code.charge(o);
        prev = o.t + 1;
        return b;
      });
    };
    let kraft = 0;
    for (const seq of sequences(alpha.length, R)) kraft += 2 ** -costOf(seq).reduce((x, y) => x + y, 0);
    assert.ok(Math.abs(kraft - 1) < 1e-9, `Kraft ${kraft} for modes ${JSON.stringify(modes)}`);
    for (const B of [0, 3, 6, 10]) {
      const n = outputsWithinBudget(sequences(alpha.length, R), (seq) => ({ bits: costOf(seq), views: seq.map(String) }), R, B);
      assert.ok(n <= (R + 1) * 2 ** B, `${n} outputs at B=${B}`);
    }
    checked += 1;
  }
  assert.equal(checked, 15);
});

test('M18 U2: with a constant predictor the argument code is M17 U1 code; exact mode is the plain argument code; hidden over-fetch is free', () => {
  const r = lcg(81);
  for (let i = 0; i < 40; i += 1) {
    const p = dist(8, r);
    const e = r();
    const tools: ToolSpec[] = [{ argProb: p, resolvable: true }];
    const seq = Array.from({ length: 30 }, () => ({ v: Math.floor(r() * 8), needed: r() < 0.5 }));
    for (const G of [2, 4, 8]) {
      const part: Partition = argGroups(p, G);
      const m17 = new RefinedCallCode(Array.from({ length: 9 }, () => p), part, p.map(() => e));
      const m18 = argBits(tools, [{ group: G, escalate: true }], () => e, seq.map((c) => ({ t: 0, ...c })));
      const ref = seq.reduce((x, c) => x + m17.charge({ c: part[c.v] as number, r: c.needed ? c.v : -1 }), 0);
      assert.ok(Math.abs(m18.bits - ref) < 1e-9, `G=${G}: ${m18.bits} vs ${ref}`);
    }
    const exact = argBits(tools, [{ group: 1, escalate: false }], () => e, seq.map((c) => ({ t: 0, ...c })));
    assert.ok(Math.abs(exact.bits - seq.reduce((x, c) => x - Math.log2(p[c.v] as number), 0)) < 1e-9);
    const hidden = argBits(tools, [{ group: 8, escalate: false }], () => e, seq.map((c) => ({ t: 0, ...c })));
    assert.ok(Math.abs(hidden.bits) < 1e-9);
    assert.equal(hidden.results, 30 * 8);
  }
  // Sticky need: the released-history predictor charges less than the flat rate on sticky traces.
  const rr = lcg(5);
  const trace = () => {
    let need = rr() < 0.3;
    return Array.from({ length: 30 }, () => {
      need = rr() < (need ? 0.9 : 0.1);
      return { t: 0, needed: need };
    });
  };
  const learned = learnPredictor(1, Array.from({ length: 300 }, trace));
  assert.ok((learned.table[0] as number[])[2] as number > 0.8 && ((learned.table[0] as number[])[1] as number) < 0.2);
  const tools: ToolSpec[] = [{ argProb: dist(8, rr), resolvable: false }];
  let sticky = 0;
  let flat = 0;
  for (let i = 0; i < 200; i += 1) {
    const calls = trace().map((c) => ({ ...c, v: Math.floor(rr() * 8) }));
    sticky += argBits(tools, [{ group: 8, escalate: true }], learned.sticky, calls).bits;
    flat += argBits(tools, [{ group: 8, escalate: true }], learned.flat, calls).bits;
  }
  assert.ok(sticky < flat, `sticky ${sticky} flat ${flat}`);
});

// Leak checks: one tool, arguments 0..3 with 98% of the mass on {0, 1}; group size 2 (groups {0,1}, {2,3}).
const CHEAP: ToolSpec[] = [{ argProb: [0.49, 0.49, 0.01, 0.01], resolvable: true }];
const R6 = 6;
const B2 = 2;
const BOUND = (R6 + 1) * 2 ** B2;
const ESC: ArgMode[] = [{ group: 2, escalate: true }];
const READ: ArgMode[] = [{ group: 2, escalate: false }];
const flatPredict: NeedPredictor = () => 0.5;
/** Charge each argument as released by the sound resolver (never escalating) and show `view` outside. */
const plain = (modes: ArgMode[], view: (v: number, g: number) => string, predict: NeedPredictor = flatPredict) => (seq: number[]) => {
  const code = new HierarchicalArgCode(CHEAP, modes, predict);
  return { bits: seq.map((v) => code.charge(releaseArg(code, modes, 0, v, false))), views: seq.map((v) => view(v, code.groupOf(0, v))) };
};

test('M18 L1 (recheck): a request key from the exact argument leaks; a key fixed by the group does not', () => {
  const rank = (v: number) => v % 2;
  assert.ok(outputsWithinBudget(sequences(4, R6), plain(READ, (v, g) => `${g}:${rank(v)}`), R6, B2) > BOUND);
  assert.ok(outputsWithinBudget(sequences(4, R6), plain(READ, (_v, g) => `${g}:all`), R6, B2) <= BOUND);
});

test('M18 L2 (recheck): stop-early paging through an argument group leaks the rank; fetching every page does not', () => {
  assert.ok(outputsWithinBudget(sequences(4, R6), plain(READ, (v, g) => `${g}x${(v % 2) + 1}`), R6, B2) > BOUND);
  assert.ok(outputsWithinBudget(sequences(4, R6), plain(READ, (_v, g) => `${g}x2`), R6, B2) <= BOUND);
});

test('M18 L3 (recheck): an exact argument released but priced as its group leaks; the U2 code does not', () => {
  const escalateOn = (v: number) => v === 1;
  // Priced as its group: the code charges no escalation flag (e = 0) and the exact value goes out free.
  const free = plain(ESC, (v, g) => (escalateOn(v) ? `${g}=${v}` : `${g}`), () => 0);
  assert.ok(outputsWithinBudget(sequences(4, R6), free, R6, B2) > BOUND);
  const charged = (seq: number[]) => {
    const code = new HierarchicalArgCode(CHEAP, ESC, flatPredict);
    const os = seq.map((v) => ({ t: 0, g: code.groupOf(0, v), v: escalateOn(v) ? v : -1 }));
    return { bits: os.map((o) => code.charge(o)), views: os.map((o) => `${o.g}=${o.v}`) };
  };
  assert.ok(outputsWithinBudget(sequences(4, R6), charged, R6, B2) <= BOUND);
});

test('M18 L4 (recheck): a resolver outside the reach map making its own call from the exact argument leaks; in reach and charged it does not', () => {
  assert.ok(outputsWithinBudget(sequences(4, R6), plain(READ, (v, g) => `${g}|${v % 2}`), R6, B2) > BOUND);
  const inReach = (seq: number[]) => {
    const base = plain(READ, (v, g) => `${g}|${v % 2}`)(seq);
    return { bits: base.bits.map((b) => b + 1), views: base.views };
  };
  assert.ok(outputsWithinBudget(sequences(4, R6), inReach, R6, B2) <= BOUND);
});

test('M18 L5: an escalation predictor that reads reached data (an unreleased argument) leaks; one that reads released history does not', () => {
  // One non-resolvable tool, argument hidden (group 4), 97% of calls use argument 0. The agent picks
  // (argument, escalate?) each round: 8 choices. Hidden state = parity of the last argument, not
  // released on a non-escalated call. The leaky predictor lets the agent make its next outcome cheap:
  // e = 0.98 after an odd argument, 0.02 after an even one.
  const HOT: ToolSpec[] = [{ argProb: [0.97, 0.01, 0.01, 0.01], resolvable: false }];
  const ALL: ArgMode[] = [{ group: 4, escalate: true }];
  const run = (leaky: boolean) => (seq: number[]) => {
    let hidden = 0;
    const learned = learnPredictor(1, []);
    const predictor: NeedPredictor = leaky ? () => (hidden === 1 ? 0.98 : 0.02) : learned.sticky;
    const code = new HierarchicalArgCode(HOT, ALL, predictor);
    const bits: number[] = [];
    const views: string[] = [];
    for (const x of seq) {
      const v = x % 4;
      const esc = x >= 4;
      const o = { t: 0, g: code.groupOf(0, v), v: esc ? v : -1 };
      bits.push(code.charge(o));
      views.push(`${o.g}=${o.v}`);
      hidden = v % 2;
    }
    return { bits, views };
  };
  const leaked = outputsWithinBudget(sequences(8, R6), run(true), R6, B2);
  assert.ok(leaked > BOUND, `leaky predictor: ${leaked} outputs, bound ${BOUND}`);
  assert.ok(outputsWithinBudget(sequences(8, R6), run(false), R6, B2) <= BOUND);
});

test('M18 L6: choosing the group size per call from the exact argument (exact when cheap, hidden otherwise) leaks; a fixed mode per tool does not', () => {
  // Over-fetch cap applied per call: the resolver releases the exact argument when it is a hot value
  // (v = 0, no over-fetch needed) and the whole-tool read otherwise, priced as the fixed hidden mode.
  const HIDDEN: ArgMode[] = [{ group: 4, escalate: false }];
  const perCall = plain(HIDDEN, (v) => (v === 0 ? 'exact0' : 'all'));
  assert.ok(outputsWithinBudget(sequences(4, R6), perCall, R6, B2) > BOUND);
  // Fixed per tool: hidden for every call (the view never depends on v), or exact for every call, charged.
  assert.ok(outputsWithinBudget(sequences(4, R6), plain(HIDDEN, () => 'all'), R6, B2) <= BOUND);
  assert.ok(outputsWithinBudget(sequences(4, R6), plain([{ group: 1, escalate: false }], (v) => `v${v}`), R6, B2) <= BOUND);
});
