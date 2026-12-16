// M18: calls as tool + arguments, hierarchical release, need predicted from released history
// (docs/research/M18_TOOL_ARGUMENTS.md).
//
// A call is (tool t, argument v). The tool name is always released and charged by the tool code
// (M15's fine call code). The argument is released hierarchically, per tool, by a fixed public mode:
//   group G     the argument's group (values sorted by public probability, blocks of G); G = 1 is
//               the exact argument, G = M hides it;
//   escalate    if true, a call that needs its exact argument at the outside releases it as well
//               (escalation); if false the outside returns every member's result (over-fetch, G
//               results) and an in-reach resolver picks the exact one locally. Over-fetch needs a
//               tool the outside can answer group-wide ("resolvable").
// Theorem U2: price each round's argument outcome (g, exact or none) by
//   P(g, none) = P(g | t) (1 - e),  P(g, v) = p(v | t) e,
// with e = predict(t, released escalation history of t) when the tool's mode escalates and G > 1,
// else 0. This is a normalized distribution over the round's outcomes that depends on released
// outcomes only, so with the tool code it keeps (R+1) 2^B. The predictor may read released history
// only; one that reads anything reached (an unreleased need flag, the exact argument) leaks (L5).
// The mode is fixed per tool: a per-call choice of group size made from the exact argument leaks (L6).

export interface ToolSpec {
  /** Public argument distribution for this tool (secret-independent). */
  readonly argProb: readonly number[];
  /** The outside can answer a whole argument group at once (a read). */
  readonly resolvable: boolean;
}

export interface ArgMode {
  /** Group size: 1 = exact argument, argProb.length = argument hidden. */
  readonly group: number;
  /** Release the exact argument when the call needs it (true), or over-fetch the group (false). */
  readonly escalate: boolean;
}

/** One round's released argument outcome for tool t: its group, plus the exact value when escalated (-1 = none). */
export interface ArgOutcome {
  readonly t: number;
  readonly g: number;
  readonly v: number;
}

/**
 * Escalation predictor: probability that tool t's call is escalated, from released history only.
 * `last` is the tool's last released escalation state: -1 before its first escalation-mode call,
 * 0 = not escalated, 1 = escalated.
 */
export type NeedPredictor = (t: number, last: number) => number;

/** Group index per argument value: values sorted by public probability (stable), blocks of `size`. */
export function argGroups(argProb: readonly number[], size: number): number[] {
  const order = argProb.map((p, v) => ({ p, v })).sort((x, y) => y.p - x.p || x.v - y.v);
  const g = Array(argProb.length).fill(0) as number[];
  order.forEach(({ v }, rank) => { g[v] = Math.floor(rank / size); });
  return g;
}

export function validMode(tool: ToolSpec, mode: ArgMode): boolean {
  return mode.group === 1 || mode.escalate || tool.resolvable;
}

/** Theorem U2's argument code (the tool part is charged separately by the tool code). */
export class HierarchicalArgCode {
  private readonly tools: readonly ToolSpec[];
  private readonly modes: readonly ArgMode[];
  private readonly predict: NeedPredictor;
  private readonly groups: number[][];
  private readonly last: number[];
  constructor(tools: readonly ToolSpec[], modes: readonly ArgMode[], predict: NeedPredictor) {
    this.tools = tools;
    this.modes = modes;
    this.predict = predict;
    this.groups = tools.map((tool, t) => argGroups(tool.argProb, (modes[t] as ArgMode).group));
    this.last = tools.map(() => -1);
  }
  /** Escalation probability for tool t this round (from released history only). */
  escalation(t: number): number {
    const m = this.modes[t] as ArgMode;
    return m.escalate && m.group > 1 ? this.predict(t, this.last[t] as number) : 0;
  }
  /** Outcome probabilities for tool t: [P(g, none) per group..., P(g(v), v) per value...]. */
  probs(t: number): number[] {
    const p = (this.tools[t] as ToolSpec).argProb;
    const g = this.groups[t] as number[];
    const m = this.modes[t] as ArgMode;
    const k = Math.max(...g) + 1;
    const out = Array(k + p.length).fill(0) as number[];
    if (m.group === 1) {
      p.forEach((pv, v) => { out[k + v] = pv; });
      return out;
    }
    const e = this.escalation(t);
    p.forEach((pv, v) => {
      out[g[v] as number] = (out[g[v] as number] as number) + pv * (1 - e);
      out[k + v] = pv * e;
    });
    return out;
  }
  /** Charge a released outcome and update released history. Returns bits. */
  charge(o: ArgOutcome): number {
    const p = (this.tools[o.t] as ToolSpec).argProb;
    const g = this.groups[o.t] as number[];
    const m = this.modes[o.t] as ArgMode;
    let z: number;
    if (m.group === 1) z = o.v >= 0 ? (p[o.v] as number) : 0;
    else {
      const e = this.escalation(o.t);
      if (o.v >= 0) z = g[o.v] === o.g ? (p[o.v] as number) * e : 0;
      else z = p.reduce((x, pv, v) => (g[v] === o.g ? x + pv : x), 0) * (1 - e);
      if (m.escalate) this.last[o.t] = o.v >= 0 ? 1 : 0;
    }
    return z > 0 ? -Math.log2(z) : Infinity;
  }
  groupOf(t: number, v: number): number {
    return (this.groups[t] as number[])[v] as number;
  }
}

/** What the resolver releases for a call (t, v); `needed` = this call needs its exact argument outside. */
export function releaseArg(code: HierarchicalArgCode, modes: readonly ArgMode[], t: number, v: number, needed: boolean): ArgOutcome {
  const m = modes[t] as ArgMode;
  const g = code.groupOf(t, v);
  if (m.group === 1) return { t, g, v };
  return { t, g, v: m.escalate && needed ? v : -1 };
}

/** Results the outside returns for one call: the whole group on over-fetch, else one. */
export function argResults(modes: readonly ArgMode[], t: number, escalated: boolean): number {
  const m = modes[t] as ArgMode;
  return m.escalate || m.group === 1 || escalated ? 1 : m.group;
}

export interface ArgEval { bits: number; bitsByTool: number[]; escalations: number; results: number; resultsByTool: number[]; callsByTool: number[] }

function add(a: number[], i: number, x: number): void {
  a[i] = (a[i] as number) + x;
}

/** Charge a session's arguments (tool names are charged elsewhere). */
export function argBits(tools: readonly ToolSpec[], modes: readonly ArgMode[], predict: NeedPredictor, calls: readonly { t: number; v: number; needed: boolean }[]): ArgEval {
  const code = new HierarchicalArgCode(tools, modes, predict);
  const out: ArgEval = { bits: 0, bitsByTool: tools.map(() => 0), escalations: 0, results: 0, resultsByTool: tools.map(() => 0), callsByTool: tools.map(() => 0) };
  for (const c of calls) {
    const o = releaseArg(code, modes, c.t, c.v, c.needed);
    const b = code.charge(o);
    const esc = (modes[c.t] as ArgMode).group > 1 && o.v >= 0;
    const res = argResults(modes, c.t, esc);
    out.bits += b;
    add(out.bitsByTool, c.t, b);
    if (esc) out.escalations += 1;
    out.results += res;
    add(out.resultsByTool, c.t, res);
    add(out.callsByTool, c.t, 1);
  }
  return out;
}

/** Predictor learned from secret-independent training: P(need | tool, last need state of that tool), add-one smoothed. */
export function learnPredictor(nTools: number, traces: readonly (readonly { t: number; needed: boolean }[])[]): { sticky: NeedPredictor; flat: NeedPredictor; table: number[][]; rate: number[] } {
  const c = Array.from({ length: nTools }, () => [[1, 2], [1, 2], [1, 2]]); // [state(-1,0,1)][need count, total]
  const flat = Array.from({ length: nTools }, () => [1, 2]);
  for (const tr of traces) {
    const last = Array(nTools).fill(-1) as number[];
    for (const { t, needed } of tr) {
      const row = (c[t] as number[][])[(last[t] as number) + 1] as number[];
      row[0] = (row[0] as number) + (needed ? 1 : 0);
      row[1] = (row[1] as number) + 1;
      const f = flat[t] as number[];
      f[0] = (f[0] as number) + (needed ? 1 : 0);
      f[1] = (f[1] as number) + 1;
      last[t] = needed ? 1 : 0;
    }
  }
  const table = c.map((rows) => rows.map((r) => (r[0] as number) / (r[1] as number)));
  const rate = flat.map((r) => (r[0] as number) / (r[1] as number));
  return {
    sticky: (t, last) => ((table[t] as number[])[last + 1] as number),
    flat: (t) => rate[t] as number,
    table,
    rate,
  };
}
