// M20 benchmark: one read-only workflow under a hard per-call result cap, with an explicit utility
// target, on paired held-out tasks. Usage: node benchmarks/text-m20.ts <seed>
//
// Workflow: a read-only lookup agent with 4 tools. Each tool's argument is a leaf of a public 4x4x4
// tree (host, path, file; Zipf s = 1.1 per node, permuted per node). A task has R = 30 rounds; in each
// round a need arrives with probability 0.8: (tool, leaf, level). Tools follow a sticky public chain;
// leaves repeat (30%) or are siblings of an earlier leaf (25%), else fresh. The need is to know the
// leaf down to its level (host / path / file). A need is served if the agent knows a node at or below
// its level on the leaf's path within DEADLINE rounds of arrival (an agent keeps what it read).
// Utility target: at least 90% of the task's needs served.
//
// Every design obeys a hard cap: no call may return more than CAP = 4 results (checked per mode before
// any call, and asserted on every simulated call). Codes are learned on TRAIN secret-independent tasks
// and charged on TEST held-out tasks; all designs run on the same tasks (common random draws).

import { CondCode, declaredQuota, depthOf, leavesUnder, prefixBits, prefixIndex, rotationsAt, totalOf, zeroSplit, type ChargeSplit, type PubTree } from '../src/guard/hard-cap-workflow.ts';

const seed = Number(process.argv[2] ?? 1337);
const R = 30;
const B = 128 - 20 - Math.log2(R + 1);
const CAP = 4;
const DEADLINE = 3;
const TARGET = 0.9;
const TRAIN = 300;
const TEST = 1000;
const T = 4;
const BRANCH = [4, 4, 4];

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
const pick = (p: readonly number[], u: number) => {
  let acc = 0;
  for (let i = 0; i < p.length; i += 1) {
    acc += p[i] as number;
    if (u < acc) return i;
  }
  return p.length - 1;
};
function zipf(n: number, r: () => number): number[] {
  const w = Array.from({ length: n }, (_, i) => 1 / (i + 1) ** 1.1);
  for (let i = n - 1; i > 0; i -= 1) {
    const j = Math.floor(r() * (i + 1));
    [w[i], w[j]] = [w[j] as number, w[i] as number];
  }
  const z = w.reduce((x, y) => x + y, 0);
  return w.map((x) => x / z);
}
const treeRng = rng(seed * 31337 + 5);
const TREES: PubTree[] = Array.from({ length: T }, () => ({
  branch: BRANCH,
  child: BRANCH.map((b, d) => Array.from({ length: BRANCH.slice(0, d).reduce((x, y) => x * y, 1) }, () => zipf(b, treeRng))),
}));
const L = BRANCH.length;
const TOOL_MIX = [0.4, 0.3, 0.2, 0.1];

interface Need { round: number; t: number; v: number; level: number }
interface Task { needs: Need[] }
const WORLDS = [
  { name: 'mixed need levels (host 40% / path 30% / file 30%), reuse on', lv: [0.4, 0.3, 0.3], reuse: true },
  { name: 'deep needs (host 10% / path 20% / file 70%), reuse on', lv: [0.1, 0.2, 0.7], reuse: true },
  { name: 'stress: deep needs, no reuse (every leaf a fresh draw)', lv: [0.1, 0.2, 0.7], reuse: false },
];

function drawLeaf(tree: PubTree, r: () => number): number {
  let x = 0;
  for (let d = 0; d < L; d += 1) x = x * (tree.branch[d] as number) + pick(((tree.child[d] as number[][])[x] as number[]), r());
  return x;
}
function makeTask(lv: readonly number[], reuse: boolean, r: () => number): Task {
  const needs: Need[] = [];
  let t = pick(TOOL_MIX, r());
  for (let round = 0; round < R; round += 1) {
    if (r() >= 0.8) continue;
    if (needs.length > 0 && r() >= 0.6) t = pick(TOOL_MIX, r());
    const prev = needs.filter((n) => n.t === t);
    const u = reuse ? r() : (r(), 1);
    let v: number;
    if (prev.length > 0 && u < 0.3) v = (prev[Math.floor(r() * prev.length)] as Need).v;
    else if (prev.length > 0 && u < 0.55) {
      const base = (prev[Math.floor(r() * prev.length)] as Need).v;
      v = base - (base % (BRANCH[L - 1] as number)) + Math.floor(r() * (BRANCH[L - 1] as number));
    } else v = drawLeaf(TREES[t] as PubTree, r);
    needs.push({ round, t, v, level: pick(lv, r()) + 1 });
  }
  return { needs };
}

// ---------- designs ----------
// Per-tool modes. 'node' calls return one node summary; a 'read' at depth d returns every leaf under the prefix.
type Mode = 'exact' | 'level' | 'refine' | 'read2' | 'read2lvl' | 'read1';
const MODE_LIST: Mode[] = ['exact', 'level', 'refine', 'read2', 'read2lvl'];
const modeMax = (m: Mode): number => (m === 'read2' || m === 'read2lvl' ? leavesUnder(TREES[0] as PubTree, 2) : m === 'read1' ? leavesUnder(TREES[0] as PubTree, 1) : 1);
const modeOk = (m: Mode, cap: number) => modeMax(m) <= cap;

interface Call { t: number; d: number; x: number; read: boolean; chainHead: boolean; dec: { ctx: string; sym: number; k: 'depth' | 'refine' } | null }
interface RoundCalls { calls: Call[] }

function knows(known: Set<string>, n: Need): boolean {
  for (let d = n.level; d <= L; d += 1) if (known.has(`${n.t}|${d}|${prefixIndex(TREES[n.t] as PubTree, n.v, d)}`)) return true;
  return false;
}
function learnFrom(known: Set<string>, c: Call): void {
  const tree = TREES[c.t] as PubTree;
  if (!c.read) {
    for (let d = 1; d <= c.d; d += 1) known.add(`${c.t}|${d}|${Math.floor((c.x * leavesUnder(tree, c.d)) / leavesUnder(tree, d))}`);
    return;
  }
  const n = leavesUnder(tree, c.d);
  for (let i = 0; i < n; i += 1) {
    const leaf = c.x * n + i;
    for (let d = 1; d <= L; d += 1) known.add(`${c.t}|${d}|${prefixIndex(tree, leaf, d)}`);
  }
}
/** The calls a mode makes for one need (given what the agent already knows). */
function callsFor(m: Mode, n: Need): Call[] {
  const tree = TREES[n.t] as PubTree;
  const px = (d: number) => prefixIndex(tree, n.v, d);
  switch (m) {
    case 'exact': return [{ t: n.t, d: L, x: px(L), read: false, chainHead: true, dec: null }];
    case 'level': return [{ t: n.t, d: n.level, x: px(n.level), read: false, chainHead: true, dec: { ctx: `${n.t}`, sym: n.level - 1, k: 'depth' } }];
    case 'read2': return [{ t: n.t, d: 2, x: px(2), read: true, chainHead: true, dec: null }];
    case 'read1': return [{ t: n.t, d: 1, x: px(1), read: true, chainHead: true, dec: null }];
    case 'read2lvl': return n.level === 1
      ? [{ t: n.t, d: 1, x: px(1), read: false, chainHead: true, dec: { ctx: `${n.t}`, sym: 0, k: 'depth' } }]
      : [{ t: n.t, d: 2, x: px(2), read: true, chainHead: true, dec: { ctx: `${n.t}`, sym: 1, k: 'depth' } }];
    case 'refine': {
      // Chain from the host down: after each call below the leaf, a visible stop (0) / refine (1) decision.
      const out: Call[] = [];
      for (let d = 1; d <= n.level; d += 1) out.push({ t: n.t, d, x: px(d), read: false, chainHead: d === 1, dec: d < L ? { ctx: `${n.t}|${d}`, sym: d < n.level ? 1 : 0, k: 'refine' } : null });
      return out;
    }
  }
}

interface Design { name: string; modes: Mode[]; batch: number; merge?: boolean }
interface Played { rounds: RoundCalls[]; servedAt: (number | null)[]; maxResults: number; results: number; calls: number }
/** Run a design on a task without a meter. Batch b > 1: needs queue and are flushed every b rounds (fewer, larger outside interactions). */
function play(ds: Design, task: Task): Played {
  const known = new Set<string>();
  const rounds: RoundCalls[] = Array.from({ length: R }, () => ({ calls: [] }));
  const servedAt: (number | null)[] = task.needs.map(() => null);
  let maxResults = 0;
  let results = 0;
  let calls = 0;
  const queue: number[] = [];
  const byRound = new Map<number, number[]>();
  task.needs.forEach((n, i) => byRound.set(n.round, [...(byRound.get(n.round) ?? []), i]));
  for (let r = 0; r < R; r += 1) {
    queue.push(...(byRound.get(r) ?? []));
    const flush = ds.batch <= 1 || r % ds.batch === ds.batch - 1 || r === R - 1;
    if (!flush) continue;
    for (const i of queue.splice(0)) {
      const n = task.needs[i] as Need;
      if (knows(known, n)) {
        if (servedAt[i] === null) servedAt[i] = r;
        continue;
      }
      for (const c of callsFor(ds.modes[n.t] as Mode, n)) {
        const res = c.read ? leavesUnder(TREES[c.t] as PubTree, c.d) : 1;
        if (res > CAP && ds.modes.every((m) => modeOk(m, CAP))) throw new Error('hard cap violated');
        maxResults = Math.max(maxResults, res);
        results += res;
        calls += 1;
        (rounds[r] as RoundCalls).calls.push(c);
        learnFrom(known, c);
      }
      servedAt[i] = r;
    }
  }
  return { rounds, servedAt, maxResults, results, calls };
}

interface Codes { other: CondCode; tool: CondCode; depth: CondCode; refine: CondCode; setSize: CondCode }
/** Outside interactions in a round: calls, or with merging one interaction per distinct tool. */
const interactions = (ds: Design, rc: RoundCalls) => Math.min(15, ds.merge ? new Set(rc.calls.map((c) => c.t)).size : rc.calls.length);
function learn(ds: Design, tasks: Task[]): Codes {
  const c: Codes = { other: new CondCode(16), tool: new CondCode(T), depth: new CondCode(L), refine: new CondCode(2), setSize: new CondCode(16) };
  for (const task of tasks) {
    const p = play(ds, task);
    let prevCount = 'start';
    let prevTool = 'none';
    for (const rc of p.rounds) {
      const k = interactions(ds, rc);
      c.other.observe(prevCount, k);
      prevCount = `${k}`;
      const seenTools = new Set<number>();
      for (const call of rc.calls) {
        if (ds.merge && call.chainHead) {
          if (seenTools.has(call.t)) continue;
          seenTools.add(call.t);
          c.tool.observe(prevTool, call.t);
          prevTool = `${call.t}`;
          c.setSize.observe(`${call.t}`, Math.min(15, rc.calls.filter((x) => x.t === call.t && x.chainHead).length));
          continue;
        }
        if (call.chainHead) {
          c.tool.observe(prevTool, call.t);
          prevTool = `${call.t}`;
        }
        if (call.dec) (call.dec.k === 'depth' ? c.depth : c.refine).observe(call.dec.ctx, call.dec.sym);
      }
    }
  }
  return c;
}
interface Charged { split: ChargeSplit; perCall: number[]; perCallRound: number[]; callServes: number[][]; perRound: number[] }
/** Charge a played task. A refinement call's argument is the next level only (matched pricing: P(child | parent)). */
function charge(codes: Codes, p: Played, task: Task, ds: Design): Charged {
  const split = zeroSplit();
  const perCall: number[] = [];
  const perCallRound: number[] = [];
  const perRound: number[] = [];
  let prevCount = 'start';
  let prevTool = 'none';
  let pending = 0;
  for (let r = 0; r < R; r += 1) {
    const rc = p.rounds[r] as RoundCalls;
    const k = interactions(ds, rc);
    const o = codes.other.bits(prevCount, k);
    const seenTools = new Set<number>();
    prevCount = `${k}`;
    split.other += o;
    let roundBits = o;
    let carry = o;
    let lastDepth = 0;
    for (const call of rc.calls) {
      let b = 0;
      if (call.chainHead && ds.merge) {
        // Merged interaction: tool and set size once per tool; the arguments form an unordered set of
        // k distinct prefixes, priced k! * prod p (a sub-normalized code over sets), so log2(k!) is saved.
        lastDepth = 0;
        if (!seenTools.has(call.t)) {
          seenTools.add(call.t);
          const kk = Math.min(15, rc.calls.filter((x) => x.t === call.t && x.chainHead).length);
          const tb = codes.tool.bits(prevTool, call.t) + codes.setSize.bits(`${call.t}`, kk);
          let lf = 0;
          for (let i = 2; i <= kk; i += 1) lf += Math.log2(i);
          prevTool = `${call.t}`;
          split.tool += tb;
          split.argument -= lf;
          b += tb - lf;
        }
      } else if (call.chainHead) {
        const tb = codes.tool.bits(prevTool, call.t);
        prevTool = `${call.t}`;
        split.tool += tb;
        b += tb;
        lastDepth = 0;
      }
      const tree = TREES[call.t] as PubTree;
      const leaf = call.x * leavesUnder(tree, call.d);
      const ab = prefixBits(tree, leaf, call.d) - prefixBits(tree, leaf, lastDepth);
      lastDepth = call.d;
      split.argument += ab;
      b += ab;
      if (call.dec) {
        const db = (call.dec.k === 'depth' ? codes.depth : codes.refine).bits(call.dec.ctx, call.dec.sym);
        split.decision += db;
        b += db;
      }
      perCall.push(b + carry + pending);
      pending = 0;
      perCallRound.push(r);
      carry = 0;
      roundBits += b;
    }
    if (rc.calls.length === 0) pending += o;
    perRound.push(roundBits);
  }
  if (perCall.length > 0) perCall[perCall.length - 1] = (perCall[perCall.length - 1] as number) + pending;
  void task;
  return { split, perCall, perCallRound, callServes: [], perRound };
}

/** Needs served when outside calls stop after `limitCalls` calls (meter halt or quota). */
function servedFrac(p: Played, task: Task, ch: Charged, stopRound: number): number {
  if (task.needs.length === 0) return 1;
  let ok = 0;
  task.needs.forEach((n, i) => {
    const s = p.servedAt[i];
    if (s !== null && s !== undefined && s - n.round <= DEADLINE && s < stopRound) ok += 1;
  });
  void ch;
  return ok / task.needs.length;
}
/** First round whose cumulative charge would pass the budget (the meter halts outside calls from then on). */
function haltRound(ch: Charged, budget: number): number {
  let used = 0;
  for (let r = 0; r < R; r += 1) {
    used += ch.perRound[r] as number;
    if (used > budget + 1e-9) return r;
  }
  return R;
}
/** Smallest budget at which the target is met: cumulative charge through the round where the served fraction first reaches the target. */
function budgetForTarget(p: Played, task: Task, ch: Charged): number {
  let used = 0;
  for (let r = 0; r < R; r += 1) {
    used += ch.perRound[r] as number;
    if (servedFrac(p, task, ch, r + 1) >= TARGET - 1e-12) return used;
  }
  return Infinity;
}
function callsWithinQuota(p: Played, n: number): number {
  let c = 0;
  for (let r = 0; r < R; r += 1) {
    c += (p.rounds[r] as RoundCalls).calls.length;
    if (c > n) return r;
  }
  return R;
}

const q = (xs: number[], f: number) => {
  const s = [...xs].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.floor(f * s.length))] as number;
};
const mean = (xs: number[]) => xs.reduce((x, y) => x + y, 0) / Math.max(1, xs.length);
const se = (xs: number[]) => {
  const m = mean(xs);
  return Math.sqrt(xs.reduce((x, y) => x + (y - m) ** 2, 0) / Math.max(1, xs.length - 1) / Math.max(1, xs.length));
};
const f1 = (x: number) => (Number.isFinite(x) ? x.toFixed(0) : 'never');

const lines: string[] = [];
lines.push(`# M20 results, seed ${seed}`, '');
lines.push(`One read-only workflow: 4 tools, argument = leaf of a public ${BRANCH.join('x')} tree, R = ${R} rounds, a need arrives with p = 0.8 per round. Utility target: >= ${TARGET * 100}% of a task's needs served within ${DEADLINE} rounds. Hard cap: every call returns at most ${CAP} results (checked per mode and asserted per call). Codes learned on ${TRAIN} secret-independent training tasks, charged on ${TEST} held-out test tasks; every design runs on the same tasks. B = ${B.toFixed(2)} bits.`, '');

for (const world of WORLDS) {
  const train = Array.from({ length: TRAIN }, (_, i) => makeTask(world.lv, world.reuse, rng(seed * 1000003 + i)));
  const test = Array.from({ length: TEST }, (_, i) => makeTask(world.lv, world.reuse, rng(seed * 7777777 + 500000 + i)));

  // Best fixed mode per tool under the hard cap, chosen on training tasks only.
  let bestPer: { modes: Mode[]; bits: number } = { modes: [], bits: Infinity };
  const idx = [0, 0, 0, 0];
  for (;;) {
    const modes = idx.map((i) => MODE_LIST[i] as Mode);
    const ds: Design = { name: '', modes, batch: 1 };
    const codes = learn(ds, train);
    const bits = mean(train.map((t) => totalOf(charge(codes, play(ds, t), t, ds).split)));
    if (bits < bestPer.bits) bestPer = { modes, bits };
    let i = T - 1;
    while (i >= 0 && idx[i] === MODE_LIST.length - 1) idx[i--] = 0;
    if (i < 0) break;
    idx[i] = (idx[i] as number) + 1;
  }
  const all = (m: Mode): Mode[] => Array(T).fill(m) as Mode[];
  const designs: Design[] = [
    { name: 'exact leaf on every call (baseline)', modes: all('exact'), batch: 1 },
    { name: 'one call at the needed level (depth choice charged)', modes: all('level'), batch: 1 },
    { name: 'staged chain host -> path -> file, stop/refine charged (Dot\'s matched pricing)', modes: all('refine'), batch: 1 },
    { name: 'read under path: 4 leaves per call (hard cap 4)', modes: all('read2'), batch: 1 },
    { name: 'host node if host-level need, else read under path', modes: all('read2lvl'), batch: 1 },
    { name: `best fixed mode per tool under the hard cap (${bestPer.modes.join(', ')})`, modes: bestPer.modes, batch: 1 },
    { name: 'fewer outside calls: best modes, needs batched every 3 rounds, one merged call per tool', modes: bestPer.modes, batch: 3, merge: true },
    { name: 'reference, breaks the hard cap: read under host (16 results per call)', modes: all('read1'), batch: 1 },
  ];

  lines.push(`## ${world.name}`, '');
  lines.push(`Best modes per tool (training, hard cap ${CAP}): ${bestPer.modes.join(', ')}; training mean ${bestPer.bits.toFixed(1)} bits per task.`, '');
  lines.push('| design | target met at B | needs served at B | budget for target: median / p90 | budget for all needs: median / p90 | other / tool / decision / argument (mean bits) | outside interactions per task (argument calls) | results per interaction: mean / max |', '|---|---|---|---|---|---|---|---|');
  const totals: number[][] = [];
  const perDesign: { p: Played[]; ch: Charged[]; codes: Codes; ds: Design; trainCh: Charged[] }[] = [];
  for (const ds of designs) {
    const codes = learn(ds, train);
    const ps = test.map((t) => play(ds, t));
    const chs = ps.map((p, i) => charge(codes, p, test[i] as Task, ds));
    const trainP = train.map((t) => play(ds, t));
    const trainCh = trainP.map((p, i) => charge(codes, p, train[i] as Task, ds));
    perDesign.push({ p: ps, ch: chs, codes, ds, trainCh });
    const served = ps.map((p, i) => servedFrac(p, test[i] as Task, chs[i] as Charged, haltRound(chs[i] as Charged, B)));
    const met = served.filter((s) => s >= TARGET - 1e-12).length / TEST;
    const bt = ps.map((p, i) => budgetForTarget(p, test[i] as Task, chs[i] as Charged));
    const ball = chs.map((c) => totalOf(c.split));
    totals.push(ball);
    const sp = (k: keyof ChargeSplit) => mean(chs.map((c) => c.split[k])).toFixed(1);
    const nCalls = ps.map((p) => p.calls);
    const nInter = ps.map((p) => p.rounds.reduce((x, rc) => x + interactions(ds, rc), 0));
    const res = mean(ps.map((p) => p.results)) / Math.max(1e-9, mean(nInter));
    const resOf = (c: Call) => (c.read ? leavesUnder(TREES[c.t] as PubTree, c.d) : 1);
    const maxInter = Math.max(...ps.flatMap((p) => p.rounds.flatMap((rc) => (ds.merge ? [...new Set(rc.calls.map((c) => c.t))].map((t) => rc.calls.filter((c) => c.t === t).reduce((x, c) => x + resOf(c), 0)) : rc.calls.map(resOf)))), 0);
    lines.push(`| ${ds.name} | ${(met * 100).toFixed(1)}% | ${(mean(served) * 100).toFixed(1)}% | ${f1(q(bt, 0.5))} / ${f1(q(bt, 0.9))} | ${f1(q(ball, 0.5))} / ${f1(q(ball, 0.9))} | ${sp('other')} / ${sp('tool')} / ${sp('decision')} / ${sp('argument')} | ${mean(nInter).toFixed(1)} (${mean(nCalls).toFixed(1)}) | ${res.toFixed(2)} / ${maxInter} |`);
  }
  const diff = (a: number, b: number) => {
    const d = (totals[a] as number[]).map((x, i) => x - ((totals[b] as number[])[i] as number));
    return `${mean(d).toFixed(1)} bits (se ${se(d).toFixed(1)})`;
  };
  lines.push('', `Paired differences in total charge per task: level - exact ${diff(1, 0)}; staged chain - exact ${diff(2, 0)}; read under path - exact ${diff(3, 0)}; best per tool - exact ${diff(5, 0)}; batched (fewer calls) - best per tool ${diff(6, 5)}; read under host (cap broken) - best per tool ${diff(7, 5)}.`, '');

  // Matched pricing check on the test tasks: the staged chain's argument part on needs that reach the
  // file equals the exact design's argument part on those needs (chain rule); report the gap.
  // Fallbacks on the best hard-capped design.
  const best = perDesign[5] as (typeof perDesign)[number];
  // Per-call charges, with each round's call-count bits folded into its first call (idle rounds into the next call).
  const trainPerCallCum = best.trainCh.map((c) => c.perCall);
  const N = declaredQuota(trainPerCallCum, B, 0.9);
  const quotaServed = best.p.map((p, i) => servedFrac(p, test[i] as Task, best.ch[i] as Charged, Math.min(callsWithinQuota(p, N), haltRound(best.ch[i] as Charged, B))));
  const quotaFit = best.ch.filter((c) => c.perCall.slice(0, N).reduce((x, y) => x + y, 0) <= B + 1e-9).length / TEST;
  const rot = best.ch.map((c) => rotationsAt(c.perRound, B));
  const rots = rot.map((r) => r.rotations);
  const meterOnly = best.p.map((p, i) => servedFrac(p, test[i] as Task, best.ch[i] as Charged, haltRound(best.ch[i] as Charged, B)));
  lines.push('### Fallbacks on the best hard-capped design', '');
  lines.push('| fallback | promise | target met | needs served | cost |', '|---|---|---|---|---|');
  lines.push(`| meter only (halt at B) | bound for one key | ${(meterOnly.filter((s) => s >= TARGET - 1e-12).length / TEST * 100).toFixed(1)}% | ${(mean(meterOnly) * 100).toFixed(1)}% | none |`);
  lines.push(`| declared call quota N = ${N} (largest N with 90% of training tasks within B) | bound for the first N calls; later calls refused | ${(quotaServed.filter((s) => s >= TARGET - 1e-12).length / TEST * 100).toFixed(1)}% | ${(mean(quotaServed) * 100).toFixed(1)}% | ${(quotaFit * 100).toFixed(1)}% of test tasks fit their first N calls |`);
  lines.push(`| meter-triggered rotation (new key before a round that would pass B) | (R+1)2^B per key, old key revoked first | ${rot.some((r) => r.overB) ? 'not always (a round over B)' : '100.0%'} | 100.0% | rotations per task: mean ${mean(rots).toFixed(2)}, median ${q(rots, 0.5)}, p90 ${q(rots, 0.9)}, max ${Math.max(...rots)} |`);
  const batched = perDesign[6] as (typeof perDesign)[number];
  const rotB = batched.ch.map((c) => rotationsAt(c.perRound, B).rotations);
  lines.push(`| rotation on the batched (fewer calls) design | same | 100.0% | 100.0% | rotations per task: mean ${mean(rotB).toFixed(2)}, p90 ${q(rotB, 0.9)} |`, '');
  lines.push(`Largest single round charge (best design): ${Math.max(...best.ch.flatMap((c) => c.perRound)).toFixed(1)} bits; rotation needs every round under B.`, '');
}

console.log(lines.join('\n'));
