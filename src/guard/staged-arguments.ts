// M19: staged argument release and hidden tool names in small capped groups
// (docs/research/M19_STAGED_ARGUMENTS.md).
//
// An argument is a path in a public tree (e.g. host, then path, then file). A call needs its argument
// at the outside only down to some level (0 = not at all, L = the exact leaf). Per tool, a fixed public
// mode says how the argument is released:
//   base b, escalate   release the prefix at depth max(b, need level): the outside sees exactly the
//                      levels it needs, never less than b;
//   base b, read       release the prefix at depth b and the outside returns every leaf under it
//                      (a fixed-size, full-depth read; needs a read-only "resolvable" tool); an
//                      in-reach resolver picks the leaf.
// Theorem U3: price each round's argument outcome (d, x) for tool t by
//   P(d, x) = P_depth(d | released depth history of t) * P(prefix x at depth d | t),
// where P_depth is normalized over the depths the mode allows. It is a normalized distribution over
// the round's outcomes that depends on released outcomes only, so with any sound tool code it keeps
// (R+1) 2^B. Conditions found by counterexample: the depth predictor reads released history only (L5
// again), the mode is fixed per tool (L6 again), and a read's depth is fixed by the mode (L7: a read
// whose depth follows the call's need level releases that level uncharged).
//
// Tool names: tools are partitioned into public classes. A class of one releases the tool. In a larger
// class only read-only tools stay hidden: such a call releases the class, and the tool (and then its
// argument) is escalated exactly when the call needs its argument; a non-read-only tool is always
// escalated. A hidden call is served by a class read: the outside runs every read-only member once.
// The tool part is priced by M17's RefinedCallCode (U1). When a read-only tool in a hidden class is
// escalated the argument is known to be needed, which is public given the release, so the argument code
// may condition on it ("must need").

import { RefinedCallCode } from './usefulness-resolver.ts';
import type { CallKernel, Partition } from './reach-release.ts';

export interface TreeTool {
  /** Branching per argument level, top first (e.g. [4, 2, 2]: 4 hosts, 2 paths per host, 2 files per path). */
  readonly branch: readonly number[];
  /** Public probability of each leaf, leaves in mixed-radix order (secret-independent). */
  readonly leafProb: readonly number[];
  /** Read-only: the outside can answer a whole subtree (or run the tool unasked) without harm. */
  readonly resolvable: boolean;
}

export interface StageMode {
  /** Depth always released: 0 = nothing, L = the exact leaf. */
  readonly base: number;
  /** Escalate (true), or read every leaf under the base prefix (false). */
  readonly escalate: boolean;
  /**
   * Level schedule when escalating: the depths a call may be released at, besides base (L is always
   * included). A call is released at the smallest stop at or above its need level. Omitted = every
   * depth (release exactly the needed level); [] = all-or-nothing (base, or the exact leaf).
   */
  readonly stops?: readonly number[];
}

export interface StageOutcome { readonly t: number; readonly d: number; readonly x: number }

/** Depth predictor: weights over released depths 0..L for tool t, from released history only. `last` = last released depth of t (-1 = none yet). */
export type DepthPredictor = (t: number, last: number, mustNeed: boolean) => readonly number[];

export const levels = (tool: TreeTool): number => tool.branch.length;
/** Leaves under one node at depth d. */
export function leavesUnder(tool: TreeTool, d: number): number {
  return tool.branch.slice(d).reduce((x, y) => x * y, 1);
}
/** Node id at depth d containing leaf v. */
export function prefixOf(tool: TreeTool, v: number, d: number): number {
  return Math.floor(v / leavesUnder(tool, d));
}
export function prefixProb(tool: TreeTool, d: number, x: number): number {
  const n = leavesUnder(tool, d);
  let p = 0;
  for (let v = x * n; v < (x + 1) * n; v += 1) p += tool.leafProb[v] as number;
  return p;
}
export function validStage(tool: TreeTool, m: StageMode): boolean {
  return m.base === levels(tool) || m.escalate || tool.resolvable;
}
/** Results the outside returns per call under a mode: fixed per mode (one, or every leaf under the base prefix). */
export function stageResults(tool: TreeTool, m: StageMode): number {
  return m.escalate || m.base === levels(tool) ? 1 : leavesUnder(tool, m.base);
}
/** The released depth for a call with need level `need` (0..L). */
export function releasedDepth(tool: TreeTool, m: StageMode, need: number): number {
  const L = levels(tool);
  if (m.base === L || !m.escalate) return m.base;
  if (need <= m.base) return m.base;
  for (const d of allowedDepths(L, m)) if (d >= need) return d;
  return L;
}
/** Depths a mode can release at, ascending (base first). */
export function allowedDepths(L: number, m: StageMode): number[] {
  if (m.base === L || !m.escalate) return [m.base];
  const stops = m.stops ?? Array.from({ length: L }, (_, d) => d + 1);
  return [...new Set([m.base, ...stops.filter((d) => d > m.base && d < L), L])].sort((x, y) => x - y);
}

/** Theorem U3's argument code. */
export class StagedArgCode {
  private readonly tools: readonly TreeTool[];
  private readonly modes: readonly StageMode[];
  private readonly predict: DepthPredictor;
  private readonly last: number[];
  constructor(tools: readonly TreeTool[], modes: readonly StageMode[], predict: DepthPredictor) {
    this.tools = tools;
    this.modes = modes;
    this.predict = predict;
    this.last = tools.map(() => -1);
  }
  /** Depth distribution for tool t this round (normalized over allowed depths). */
  depthProbs(t: number, mustNeed = false): number[] {
    const tool = this.tools[t] as TreeTool;
    const m = this.modes[t] as StageMode;
    const L = levels(tool);
    const out = Array(L + 1).fill(0) as number[];
    if (m.base === L || !m.escalate) {
      out[m.base] = 1;
      return out;
    }
    // Allowed depths: the mode's schedule; when the call is known to need its argument and the base is 0,
    // depth 0 is impossible.
    const allowed = allowedDepths(L, m).filter((d) => !(mustNeed && m.base === 0 && d === 0));
    const w = this.predict(t, this.last[t] as number, mustNeed);
    let z = 0;
    for (const d of allowed) z += Math.max(0, (w[d] as number) ?? 0);
    for (const d of allowed) out[d] = z > 0 ? Math.max(0, w[d] as number) / z : 1 / allowed.length;
    return out;
  }
  /** Charge a released outcome and update released history. Returns bits. */
  charge(o: StageOutcome, mustNeed = false): number {
    const tool = this.tools[o.t] as TreeTool;
    const z = (this.depthProbs(o.t, mustNeed)[o.d] ?? 0) * (o.d === 0 ? (o.x === 0 ? 1 : 0) : prefixProb(tool, o.d, o.x));
    if ((this.modes[o.t] as StageMode).escalate) this.last[o.t] = o.d;
    return z > 0 ? -Math.log2(z) : Infinity;
  }
}

export function releaseStaged(tools: readonly TreeTool[], modes: readonly StageMode[], t: number, v: number, need: number): StageOutcome {
  const tool = tools[t] as TreeTool;
  const d = releasedDepth(tool, modes[t] as StageMode, need);
  return { t, d, x: prefixOf(tool, v, d) };
}

/** A call: tool t, leaf v, need level 0..L (how deep the outside needs the argument). */
export interface TreeCall { readonly t: number; readonly v: number; readonly need: number }

/** Public tool-class plan: partition of tools plus per-tool escalation rule for the tool name. */
export interface ToolPlan { readonly part: Partition; readonly sizes: number[] }
export function toolPlan(part: Partition): ToolPlan {
  const sizes: number[] = [];
  for (const c of part) sizes[c] = (sizes[c] ?? 0) + 1;
  return { part, sizes };
}
/** Static tool-escalation probability per tool: 0 if alone in its class; 1 if not read-only; else P(need >= 1). */
export function toolEscalation(plan: ToolPlan, tools: readonly TreeTool[], needRate: readonly number[]): number[] {
  return plan.part.map((c, t) => ((plan.sizes[c] as number) === 1 ? 0 : (tools[t] as TreeTool).resolvable ? (needRate[t] as number) : 1));
}
/** Results of a hidden call (class read): one per read-only member. */
export function classReadResults(plan: ToolPlan, tools: readonly TreeTool[], c: number): number {
  return plan.part.reduce((x, cc, t) => (cc === c && (tools[t] as TreeTool).resolvable ? x + 1 : x), 0);
}
/** Largest number of results any call can return under this plan and these modes (fixed, public). */
export function maxResults(plan: ToolPlan, tools: readonly TreeTool[], modes: readonly StageMode[]): number {
  let mx = 1;
  plan.part.forEach((c, t) => {
    if ((plan.sizes[c] as number) > 1) mx = Math.max(mx, classReadResults(plan, tools, c));
    mx = Math.max(mx, stageResults(tools[t] as TreeTool, modes[t] as StageMode));
  });
  return mx;
}

export interface SessionEval { perRound: number[]; toolBits: number; argBits: number; argByTool: number[]; escalations: number; results: number; hiddenCalls: number }

/**
 * Charge one agent's calls (one per round): tool part by U1 over the plan's classes, argument part by
 * U3 when the tool is released. `kernel` is the public tool kernel (rows: previous tool, last = none).
 */
/** One round's released call outcome: class c, tool t (-1 = hidden), and the argument outcome when the tool is released. */
export interface CallOutcome { readonly c: number; readonly t: number; readonly arg?: StageOutcome }

/** U1 (tool classes) x U3 (staged arguments): a normalized code over a round's released call outcome. */
export class CallCoder {
  private readonly plan: ToolPlan;
  private readonly tools: readonly TreeTool[];
  private readonly toolCode: RefinedCallCode;
  private readonly argCode: StagedArgCode;
  constructor(kernel: CallKernel, plan: ToolPlan, tools: readonly TreeTool[], modes: readonly StageMode[], needRate: readonly number[], predict: DepthPredictor) {
    this.plan = plan;
    this.tools = tools;
    this.toolCode = new RefinedCallCode(kernel, plan.part, toolEscalation(plan, tools, needRate));
    this.argCode = new StagedArgCode(tools, modes, predict);
  }
  /** Bits for a released outcome; Infinity if the outcome is impossible under the plan. */
  charge(o: CallOutcome): { tool: number; arg: number } {
    const multi = (this.plan.sizes[o.c] as number) > 1;
    // A singleton class releases its tool; RefinedCallCode then needs r = -1.
    const tb = this.toolCode.charge({ c: o.c, r: multi ? o.t : -1 });
    const t = multi ? o.t : this.plan.part.indexOf(o.c);
    if (t < 0) return { tool: tb, arg: o.arg === undefined ? 0 : Infinity };
    if (o.arg === undefined || o.arg.t !== t) return { tool: tb, arg: Infinity };
    const mustNeed = multi && (this.tools[t] as TreeTool).resolvable;
    return { tool: tb, arg: this.argCode.charge(o.arg, mustNeed) };
  }
}

/** What the firewall releases for a call. */
export function releaseCall(plan: ToolPlan, tools: readonly TreeTool[], modes: readonly StageMode[], call: TreeCall): CallOutcome {
  const c = plan.part[call.t] as number;
  const tool = tools[call.t] as TreeTool;
  const multi = (plan.sizes[c] as number) > 1;
  if (multi && tool.resolvable && call.need === 0) return { c, t: -1 };
  return { c, t: call.t, arg: releaseStaged(tools, modes, call.t, call.v, call.need) };
}

/**
 * Charge one agent's calls (one per round): tool part by U1 over the plan's classes, argument part by
 * U3 when the tool is released. `kernel` is the public tool kernel (rows: previous tool, last = none).
 */
export function chargeCalls(kernel: CallKernel, plan: ToolPlan, tools: readonly TreeTool[], modes: readonly StageMode[], needRate: readonly number[], predict: DepthPredictor, calls: readonly TreeCall[]): SessionEval {
  const coder = new CallCoder(kernel, plan, tools, modes, needRate, predict);
  const out: SessionEval = { perRound: [], toolBits: 0, argBits: 0, argByTool: tools.map(() => 0), escalations: 0, results: 0, hiddenCalls: 0 };
  for (const call of calls) {
    const o = releaseCall(plan, tools, modes, call);
    const { tool: tb, arg: ab } = coder.charge(o);
    const multi = (plan.sizes[o.c] as number) > 1;
    if (o.t >= 0) {
      out.results += stageResults(tools[o.t] as TreeTool, modes[o.t] as StageMode);
      if (multi) out.escalations += 1;
    } else {
      out.results += classReadResults(plan, tools, o.c);
      out.hiddenCalls += 1;
    }
    out.toolBits += tb;
    out.argBits += ab;
    out.argByTool[call.t] = (out.argByTool[call.t] as number) + ab;
    out.perRound.push(tb + ab);
  }
  return out;
}

/**
 * Learn a depth predictor for one tool and one mode base from secret-independent traces of need
 * levels: P(released depth | last released depth), add-one smoothed over allowed depths, separately
 * for all calls and for calls known to need their argument (must-need context).
 */
export function learnDepthTable(L: number, mode: StageMode, traces: readonly (readonly number[])[]): { free: number[][]; must: number[][] } {
  const allowed = allowedDepths(L, mode);
  const tool: TreeTool = { branch: Array(L).fill(1) as number[], leafProb: [1], resolvable: true };
  const mk = () => Array.from({ length: L + 2 }, () => Array.from({ length: L + 1 }, (_, d) => (allowed.includes(d) ? 1 : 0)));
  const free = mk();
  const must = mk();
  for (const tr of traces) {
    let lastF = -1;
    let lastM = -1;
    for (const need of tr) {
      const d = releasedDepth(tool, mode, need);
      (free[lastF + 1] as number[])[d] = ((free[lastF + 1] as number[])[d] as number) + 1;
      lastF = d;
      if (need >= 1) {
        (must[lastM + 1] as number[])[d] = ((must[lastM + 1] as number[])[d] as number) + 1;
        lastM = d;
      }
    }
  }
  const norm = (rows: number[][]) => rows.map((r) => {
    const z = r.reduce((x, y) => x + y, 0);
    return r.map((x) => x / z);
  });
  return { free: norm(free), must: norm(must) };
}

/** Call quota fallback: rounds served before any secret's charge would pass B (per secret, per round charges). */
export function quotaRounds(perRoundBySecret: readonly (readonly number[])[], B: number): number {
  let r = 0;
  const spent = perRoundBySecret.map(() => 0);
  for (; r < (perRoundBySecret[0] as number[]).length; r += 1) {
    const next = perRoundBySecret.map((rs, k) => (spent[k] as number) + (rs[r] as number));
    if (next.some((x) => x > B)) break;
    next.forEach((x, k) => { spent[k] = x; });
  }
  return r;
}
/** Rotations needed: the secret is replaced whenever its next round would take its charge over B (meter-triggered). Infinity if one round alone exceeds B. */
export function rotations(perRound: readonly number[], B: number): number {
  let n = 0;
  let spent = 0;
  for (const b of perRound) {
    if (b > B) return Infinity;
    if (spent + b > B) {
      n += 1;
      spent = 0;
    }
    spent += b;
  }
  return n;
}
