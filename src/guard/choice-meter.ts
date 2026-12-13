// Choice-capacity meter (M4, experimental).
//
// Problem: an allowlist that only permits payload-free calls (exact granted URLs, GET/HEAD)
// still leaks through *which* permitted call the agent makes, how often and in what order.
// Every observable choice is a symbol on a covert channel.
//
// Mechanism: a predictor built only from trusted inputs (the user's task and the policy,
// never tool output or page content) assigns integer weights summing to Q to every permitted
// action, conditioned on the history of executed actions. Each executed action is charged
// its surprisal -log2(w/Q). When the session's total would exceed `budgetBits`, the meter
// halts and escalates to the user.
//
// Bound: every executed sequence s has P(s) >= 2^-B under the predictor, and sequences of one
// length have probabilities summing to at most 1, so at most 2^B executed sequences per length.
// With at most T executed calls the observable outcome takes at most (T+1)*2^B values:
// leakage <= B + log2(T+1) bits per session, for any attacker strategy, provided the
// predictor never reads attacker-influenced data. Timing is out of scope.

export const Q = 1 << 20;
export type Weights = Map<string, number>;
export type ChoicePredictor = (history: readonly string[]) => Weights;

// Quantize non-negative scores to integer weights summing to Q, every action >= 1.
export function quantize(scores: Map<string, number>): Weights {
  const total = [...scores.values()].reduce((a, b) => a + b, 0);
  const out: Weights = new Map();
  let sum = 0, top = '', topW = -1;
  for (const [k, v] of scores) {
    const w = Math.max(1, Math.floor((v / total) * (Q - scores.size)));
    out.set(k, w); sum += w;
    if (w > topW) { topW = w; top = k; }
  }
  out.set(top, topW + (Q - sum));
  return out;
}

export type PredictorOptions = { next?: number; named?: number; revisit?: number };

// Trusted predictor: expects the user-named targets in the order the user gave them,
// tolerates revisits and out-of-order named targets, and leaves a small mass for any
// other granted action.
export function trustedPredictor(grants: readonly string[], named: readonly string[],
  opts: PredictorOptions = {}): ChoicePredictor {
  const next = opts.next ?? 0.8, namedMass = opts.named ?? 0.12, revisit = opts.revisit ?? 0.03;
  const namedSet = new Set(named.filter(n => grants.includes(n)));
  return history => {
    const seen = new Set(history);
    const pending = named.find(n => namedSet.has(n) && !seen.has(n));
    const others = grants.filter(g => !namedSet.has(g));
    const scores = new Map<string, number>();
    const otherNamed = [...namedSet].filter(n => n !== pending);
    for (const g of grants) scores.set(g, 0);
    if (pending) scores.set(pending, next);
    const rest = 1 - (pending ? next : 0) - (others.length ? 0.05 : 0);
    for (const n of otherNamed) scores.set(n, (seen.has(n) ? revisit : namedMass) );
    const namedTotal = otherNamed.reduce((a, n) => a + scores.get(n)!, 0);
    for (const n of otherNamed) scores.set(n, scores.get(n)! / (namedTotal || 1) * rest);
    if (!otherNamed.length && others.length) for (const g of others) scores.set(g, rest / others.length);
    for (const g of others) scores.set(g, scores.get(g)! + 0.05 / others.length);
    return quantize(scores);
  };
}

export type Charge = { allowed: boolean; cost: number; spent: number; reason: string };

export class ChoiceMeter {
  readonly history: string[] = [];
  spent = 0;
  halted = false;
  private readonly predictor: ChoicePredictor;
  readonly budgetBits: number;
  readonly maxCalls: number;
  constructor(predictor: ChoicePredictor, budgetBits: number, maxCalls = 1000) {
    this.predictor = predictor; this.budgetBits = budgetBits; this.maxCalls = maxCalls;
  }

  charge(action: string): Charge {
    if (this.halted) return { allowed: false, cost: 0, spent: this.spent, reason: 'choice-budget-exhausted' };
    const w = this.predictor(this.history).get(action);
    if (!w) return { allowed: false, cost: 0, spent: this.spent, reason: 'not-granted' };
    const cost = -Math.log2(w / Q);
    if (this.spent + cost > this.budgetBits || this.history.length >= this.maxCalls) {
      this.halted = true;
      return { allowed: false, cost, spent: this.spent, reason: 'choice-budget-exhausted' };
    }
    this.spent += cost;
    this.history.push(action);
    return { allowed: true, cost, spent: this.spent, reason: 'within-choice-budget' };
  }

  // Worst-case bits an attacker can learn from this session's observable choices.
  leakageBound(): number { return this.budgetBits + Math.log2(this.maxCalls + 1); }
}
