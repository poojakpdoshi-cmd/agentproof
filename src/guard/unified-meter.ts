// One leakage budget for everything an observer sees (M7).
//
// M4 metered which call an agent makes, M5 the order of a team's calls (closed by lock-step),
// M6 the release time of each lock-step round. Each was priced with its own budget. M7 asks
// whether one budget over the joint observation (call or PASS, release bucket) is better, and
// by how much. Short answers, proved in docs/research/M7_UNIFIED_BUDGET.md:
//
//  - Theorem U1: any meter that charges -log2 Q(o_t | o_<t) for a sequential model Q of the
//    whole observation, reads only the released history, and halts into a constant safe output
//    leaks at most B + log2(R+1) bits worst case. No rounding of charges is needed.
//  - Theorem U2: with Q = the true benign law, that meter is optimal up to 2^-a in completion
//    and a + log2(R+1) bits in leakage: no gateway with the same observation map lets more
//    benign sessions finish at a given worst-case cap.
//  - Corollary U3: separate budgets per dimension are sound but pay the total correlation
//    between dimensions on every benign round; with timeouts a PASS is a function of the timing
//    bucket, so charging it twice wastes H(PASS) per round.
//  - Theorem U4: a mixture of models updated only from released history is never more than
//    log2(1/w) bits per session worse than the best model in it, so hedging the joint model with
//    the product-of-marginals (what separate budgets use) loses at most 1 bit per session.
//
// The meter is deliberately small and synchronous; it holds no untrusted text.

export type Obs = string;

/** A sequential probability model over observations. It must read only `history`. */
export interface SequentialModel {
  /** Probability of `next` given the released history. Must sum to at most 1 over the alphabet. */
  prob(history: readonly Obs[], next: Obs): number;
}

export interface MeterDecision {
  allowed: boolean;
  /** Bits charged for this observation (Infinity if the model gives it probability 0). */
  charge: number;
  spent: number;
  safeMode: boolean;
}

/**
 * Unified leakage meter. Feed it every observation the external observer would see, in release
 * order. Once an observation would push the total above `budgetBits`, it is refused and the
 * meter stays in safe mode for the rest of the session: the caller must then emit only the
 * constant safe observation (for example PASS released at the timeout), which carries no bits.
 */
export class UnifiedMeter {
  readonly budgetBits: number;
  private readonly model: SequentialModel;
  private readonly history: Obs[] = [];
  private spentBits = 0;
  private halted = false;

  constructor(model: SequentialModel, budgetBits: number) {
    if (!(budgetBits >= 0) || !Number.isFinite(budgetBits)) throw new Error('budgetBits must be a finite number >= 0');
    this.model = model;
    this.budgetBits = budgetBits;
  }

  get spent(): number { return this.spentBits; }
  get safeMode(): boolean { return this.halted; }
  get released(): readonly Obs[] { return this.history; }

  charge(obs: Obs): MeterDecision {
    if (this.halted) return { allowed: false, charge: 0, spent: this.spentBits, safeMode: true };
    const p = this.model.prob(this.history, obs);
    const bits = p > 0 ? -Math.log2(p) : Infinity;
    // Fail closed on a malformed model (NaN or p > 1 would make the Kraft count unsound).
    if (!(p >= 0 && p <= 1 + 1e-12) || this.spentBits + bits > this.budgetBits + 1e-9) {
      this.halted = true;
      return { allowed: false, charge: bits, spent: this.spentBits, safeMode: true };
    }
    this.spentBits += bits;
    this.history.push(obs);
    return { allowed: true, charge: bits, spent: this.spentBits, safeMode: false };
  }
}

/** Observation of one lock-step round: the call (or PASS) and the release bucket. */
export const joinObs = (call: string, bucket: number): Obs => `${call}@${bucket}`;
export const splitObs = (o: Obs): { call: string; bucket: number } => {
  const i = o.lastIndexOf('@');
  return { call: o.slice(0, i), bucket: Number(o.slice(i + 1)) };
};

/**
 * Release a round whose items are all ready after `delay` ticks, on grid `grid` (ascending) with
 * timeout `timeout` (>= last grid point is not required). Returns the bucket and whether the round
 * timed out; on timeout the round's calls become PASS and are released at `timeout`.
 */
export function releaseBucket(delay: number, grid: readonly number[], timeout: number): { bucket: number; timedOut: boolean } {
  if (delay > timeout) return { bucket: timeout, timedOut: true };
  for (const g of grid) if (g >= delay && g <= timeout) return { bucket: g, timedOut: false };
  return { bucket: timeout, timedOut: false };
}

/** Table model: P(next | last observation) from counts; `alphabet` must list every symbol. */
export class MarkovModel implements SequentialModel {
  private readonly table = new Map<string, Map<Obs, number>>();
  private readonly alphabet: readonly Obs[];
  private readonly smoothing: number;
  private readonly key: (history: readonly Obs[]) => string;

  constructor(alphabet: readonly Obs[], smoothing = 0.01, key: (history: readonly Obs[]) => string = h => h.at(-1) ?? '^') {
    this.alphabet = alphabet;
    this.smoothing = smoothing;
    this.key = key;
  }

  /** Train on benign sessions only (trusted data). */
  train(sessions: readonly (readonly Obs[])[]): this {
    for (const s of sessions) s.forEach((o, i) => {
      const k = this.key(s.slice(0, i));
      const row = this.table.get(k) ?? new Map<Obs, number>();
      row.set(o, (row.get(o) ?? 0) + 1);
      this.table.set(k, row);
    });
    return this;
  }

  prob(history: readonly Obs[], next: Obs): number {
    if (!this.alphabet.includes(next)) return 0;
    const row = this.table.get(this.key(history));
    let total = 0;
    if (row) for (const v of row.values()) total += v;
    return ((row?.get(next) ?? 0) + this.smoothing) / (total + this.smoothing * this.alphabet.length);
  }
}

/** Mixture of models with Bayes weights updated from the released history only (Theorem U4). */
export class MixtureModel implements SequentialModel {
  private readonly models: readonly SequentialModel[];
  private readonly prior: readonly number[];
  constructor(models: readonly SequentialModel[], prior?: readonly number[]) {
    if (models.length === 0) throw new Error('need at least one model');
    this.models = models;
    this.prior = prior ?? models.map(() => 1 / models.length);
  }

  // Incremental cache: the meter asks about history h, then h + [o], so extend instead of redo.
  private cacheHist: Obs[] = [];
  private cacheLogw: number[] | undefined;

  /** Posterior weights after `history` (Bayes update from released history only). */
  weights(history: readonly Obs[]): number[] {
    const c = this.cacheHist;
    const reuse = this.cacheLogw !== undefined && c.length <= history.length && c.every((o, i) => o === history[i]);
    let logw = reuse ? this.cacheLogw! : this.prior.map(Math.log);
    for (let i = reuse ? c.length : 0; i < history.length; i++) {
      const h = history.slice(0, i), o = history[i]!;
      logw = logw.map((lw, j) => lw + Math.log(this.models[j]!.prob(h, o)));
    }
    this.cacheHist = history.slice();
    this.cacheLogw = logw;
    const m = Math.max(...logw);
    if (!Number.isFinite(m)) return this.prior.slice(); // every model ruled the history out
    const w = logw.map(l => Math.exp(l - m));
    const z = w.reduce((a, b) => a + b, 0);
    return w.map(x => x / z);
  }

  prob(history: readonly Obs[], next: Obs): number {
    const w = this.weights(history);
    return w.reduce((acc, wj, j) => acc + wj * this.models[j]!.prob(history, next), 0);
  }
}

/** Product of per-dimension models over a joint symbol (what separate budgets assume). */
export class ProductModel implements SequentialModel {
  private readonly parts: readonly { model: SequentialModel; project: (o: Obs) => Obs }[];
  constructor(parts: readonly { model: SequentialModel; project: (o: Obs) => Obs }[]) { this.parts = parts; }
  prob(history: readonly Obs[], next: Obs): number {
    return this.parts.reduce((acc, { model, project }) => acc * model.prob(history.map(project), project(next)), 1);
  }
}
