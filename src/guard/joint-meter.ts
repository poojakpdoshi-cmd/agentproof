// Multi-agent choice accounting (M5).
//
// Question: if every agent in a team runs its own leakage budget (M4 choice meter), does the
// team leak at most the sum of the budgets? No. When the external observer sees the merged
// stream of calls, the ORDER in which agents' calls interleave is a channel no per-agent meter
// sees: with every agent following a probability-1 plan (zero per-agent leakage), the
// interleaving alone carries log2 multinomial(n; n_1..n_k) bits, about 2n bits for two agents
// with n calls each. See docs/research/M5_MULTI_AGENT_COMPOSITION.md for proofs.
//
// Two remedies with proven bounds:
//  - JointChoiceMeter: one budget over the merged trace, charged with a predictor that reads
//    only the observed merged history. Leakage <= B + log2(T+1) for the whole team.
//  - LockstepRelease: release calls in rounds, one slot per agent, in fixed agent order. The
//    released stream is then a function of the per-agent sequences alone, so per-agent budgets
//    compose additively: leakage <= sum_i (B_i + log2(T_i+1)). Release timing is out of scope.

export type Dist = ReadonlyMap<string, number>; // probabilities, summing to 1
export type SeqPredictor = (ownHistory: readonly string[]) => Dist;
export type TeamEvent = { readonly agent: number; readonly action: string };
// Predicts which agent acts next. It may read ONLY the observed merged history: never which
// agents have calls pending (agent-controlled, unobserved), never tool output or messages.
export type SchedulePredictor = (merged: readonly TeamEvent[]) => ReadonlyMap<number, number>;

export type JointCharge = { allowed: boolean; cost: number; spent: number; reason: string };

// Expects agents to take turns: the agent after the last one acts next with probability rho.
export function roundRobinSchedule(k: number, rho: number): SchedulePredictor {
  if (k < 1 || !(rho > 0 && rho <= 1) || (k === 1 && rho !== 1)) throw new Error('invalid schedule');
  return merged => {
    const next = merged.length ? (merged[merged.length - 1]!.agent + 1) % k : 0;
    const out = new Map<number, number>();
    for (let a = 0; a < k; a++) out.set(a, a === next ? rho : (1 - rho) / (k - 1));
    return out;
  };
}

// Plan-following predictor: the next planned action with probability `follow`, the rest spread
// over the other granted actions.
export function planPredictor(grants: readonly string[], plan: readonly string[], follow = 0.9): SeqPredictor {
  return history => {
    const next = plan[history.length];
    const out = new Map<string, number>();
    const others = grants.filter(g => g !== next);
    for (const g of grants) out.set(g, next === undefined ? 1 / grants.length
      : g === next ? (others.length ? follow : 1) : (1 - follow) / others.length);
    return out;
  };
}

export class JointChoiceMeter {
  readonly merged: TeamEvent[] = [];
  readonly histories: string[][];
  spent = 0;
  halted = false;
  private readonly agents: readonly SeqPredictor[];
  private readonly schedule: SchedulePredictor;
  readonly budgetBits: number;
  readonly maxEvents: number;
  constructor(agents: readonly SeqPredictor[], schedule: SchedulePredictor, budgetBits: number, maxEvents = 1000) {
    this.agents = agents; this.schedule = schedule; this.budgetBits = budgetBits; this.maxEvents = maxEvents;
    this.histories = agents.map(() => []);
  }

  charge(agent: number, action: string): JointCharge {
    if (this.halted) return { allowed: false, cost: 0, spent: this.spent, reason: 'team-choice-budget-exhausted' };
    const pAgent = this.schedule(this.merged).get(agent) ?? 0;
    const own = this.histories[agent];
    const pAction = own ? (this.agents[agent]!(own).get(action) ?? 0) : 0;
    if (!(pAgent > 0) || !(pAction > 0)) return { allowed: false, cost: 0, spent: this.spent, reason: 'not-granted' };
    const cost = -Math.log2(pAgent) - Math.log2(pAction);
    if (this.spent + cost > this.budgetBits + 1e-9 || this.merged.length >= this.maxEvents) {
      this.halted = true; // fail closed for the rest of the session
      return { allowed: false, cost, spent: this.spent, reason: 'team-choice-budget-exhausted' };
    }
    this.spent += cost;
    this.merged.push({ agent, action });
    own!.push(action);
    return { allowed: true, cost, spent: this.spent, reason: 'within-team-choice-budget' };
  }

  leakageBound(): number { return this.budgetBits + Math.log2(this.maxEvents + 1); }
}

export const PASS = '\u0000pass'; // agent takes its round slot without a call (never released)
export const DONE = '\u0000done'; // agent has finished; later rounds skip it

// Releases calls in rounds. Round r is released once every still-active agent has submitted its
// r-th item; items go out in agent index order. Arrival order never affects the output.
export class LockstepRelease {
  private readonly queues: string[][];
  private readonly done: boolean[];
  readonly released: TeamEvent[] = [];
  rounds = 0;
  readonly k: number;
  constructor(k: number) {
    this.k = k;
    this.queues = Array.from({ length: k }, () => []);
    this.done = Array.from({ length: k }, () => false);
  }

  submit(agent: number, item: string): TeamEvent[] {
    if (!Number.isInteger(agent) || agent < 0 || agent >= this.k) throw new Error('unknown agent');
    if (this.done[agent]) throw new Error('agent already finished');
    this.queues[agent]!.push(item);
    const out: TeamEvent[] = [];
    for (;;) {
      const active = this.queues.map((_, a) => a).filter(a => !this.done[a]);
      if (!active.length || active.some(a => this.queues[a]!.length === 0)) break;
      for (const a of active) {
        const x = this.queues[a]!.shift()!;
        if (x === DONE) this.done[a] = true;
        else if (x !== PASS) out.push({ agent: a, action: x });
      }
      this.rounds++;
    }
    this.released.push(...out);
    return out;
  }
}

// log2 of the multinomial coefficient (n_1+...+n_k)! / (n_1! ... n_k!), exact via BigInt.
export function multinomial(ns: readonly number[]): bigint {
  let total = 0, r = 1n;
  for (const n of ns) for (let j = 1; j <= n; j++) { total++; r = r * BigInt(total) / BigInt(j); }
  return r;
}

export function log2Big(x: bigint): number {
  const s = x.toString(2);
  return s.length <= 52 ? Math.log2(Number(x)) : (s.length - 53) + Math.log2(Number(BigInt('0b' + s.slice(0, 53))));
}

// Interleaving codec: encodes a secret index < multinomial(ns) as an agent-label word in which
// agent i appears ns[i] times (lexicographic unranking). This is the attack of Theorem 2.
export function unrankInterleaving(ns: readonly number[], secret: bigint): number[] {
  const left = [...ns]; const word: number[] = []; let s = secret;
  if (s < 0n || s >= multinomial(ns)) throw new Error('secret out of range');
  while (left.some(n => n > 0)) {
    for (let a = 0; a < left.length; a++) {
      if (!left[a]) continue;
      left[a]!--; const c = multinomial(left);
      if (s < c) { word.push(a); break; }
      s -= c; left[a]!++;
    }
  }
  return word;
}

export function rankInterleaving(ns: readonly number[], word: readonly number[]): bigint {
  const left = [...ns]; let s = 0n;
  for (const w of word) {
    for (let a = 0; a < w; a++) {
      if (!left[a]) continue;
      left[a]!--; s += multinomial(left); left[a]!++;
    }
    left[w]!--;
  }
  return s;
}
