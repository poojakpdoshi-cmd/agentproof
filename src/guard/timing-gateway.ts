/**
 * M6: release-timing mitigation for a lock-stepped agent team.
 *
 * Model (see docs/research/M6_TIMING_FRONTIER.md): rounds r = 1..R. In each round the gateway
 * waits until every agent's call is ready (delay X_r ticks after the round starts, X_r in 1..D,
 * benign X_r i.i.d. with pmf `pmf`) and releases the round at offset Y_r >= X_r. The observer sees
 * the release offsets. Colluding agents choose X_r freely in 1..D. A policy is deterministic and
 * causal. Order and content are handled by M5 lock-step and per-agent meters; this file is timing.
 *
 * Plain functions, no dependencies, so the proofs' small cases can be checked exhaustively.
 */

export type Pmf = number[]; // pmf[d - 1] = P(X = d), d = 1..D

export function entropyBits(p: number[]): number {
  let h = 0;
  for (const q of p) if (q > 0) h -= q * Math.log2(q);
  return h;
}

/** Interval quantizer q_G: x -> smallest grid point >= x. Grid must be sorted and end at D. */
export function quantize(grid: number[], x: number): number {
  for (const g of grid) if (g >= x) return g;
  throw new Error(`delay ${x} above grid ${grid.join(',')}`);
}

export function gridStats(pmf: Pmf, grid: number[]): { cost: number; entropy: number; probs: number[] } {
  const probs = grid.map(() => 0);
  let cost = 0;
  pmf.forEach((p, i) => {
    const y = quantize(grid, i + 1);
    probs[grid.indexOf(y)] += p;
    cost += p * y;
  });
  return { cost, entropy: entropyBits(probs), probs };
}

/**
 * Minimise H(q_G(X)) + lambda * E[q_G(X)] over grids G ending at D (dynamic programme over the
 * last grid point). Lemma M6.2 shows this also minimises over ALL valid deterministic maps.
 */
export function lagrangianGrid(pmf: Pmf, lambda: number): number[] {
  const D = pmf.length;
  const cum = [0];
  for (const p of pmf) cum.push(cum[cum.length - 1] + p);
  const best: number[] = new Array(D + 1).fill(Infinity);
  const prev: number[] = new Array(D + 1).fill(-1);
  best[0] = 0;
  for (let b = 1; b <= D; b++) {
    for (let a = 0; a < b; a++) {
      const mass = cum[b] - cum[a];
      const term = mass > 0 ? -mass * Math.log2(mass) + lambda * mass * b : 0;
      if (best[a] + term < best[b]) {
        best[b] = best[a] + term;
        prev[b] = a;
      }
    }
  }
  const grid: number[] = [];
  for (let b = D; b > 0; b = prev[b]) grid.unshift(b);
  // Drop grid points that receive no mass (they change nothing).
  return grid.filter((g, i) => i === grid.length - 1 || cum[g] - cum[i === 0 ? 0 : grid[i - 1]] > 0);
}

export interface HullPoint { cost: number; entropy: number; grid: number[] }

/** Lower convex hull of (E[q_G(X)], H(q_G(X))) over interval quantizers, via Lagrangian sweep. */
export function frontier(pmf: Pmf): HullPoint[] {
  const seen = new Map<string, HullPoint>();
  for (let i = 0; i <= 400; i++) {
    const lambda = i === 0 ? 0 : Math.pow(10, -4 + (i * 8) / 400);
    const grid = lagrangianGrid(pmf, lambda);
    const key = grid.join(',');
    if (!seen.has(key)) seen.set(key, { ...gridStats(pmf, grid), grid });
  }
  const pts = [...seen.values()].sort((a, b) => a.cost - b.cost || a.entropy - b.entropy);
  const hull: HullPoint[] = [];
  for (const p of pts) {
    while (hull.length >= 2) {
      const [a, b] = hull.slice(-2);
      if ((b.entropy - a.entropy) * (p.cost - a.cost) >= (p.entropy - a.entropy) * (b.cost - a.cost) - 1e-12) hull.pop();
      else break;
    }
    hull.push(p);
  }
  return hull;
}

/** phi-hat(c): least per-round entropy at mean offset <= c (lower convex envelope; 0 at c >= D). */
export function floorBitsPerRound(hull: HullPoint[], c: number): number {
  if (c <= hull[0].cost) return c < hull[0].cost - 1e-9 ? Infinity : hull[0].entropy;
  for (let i = 1; i < hull.length; i++) {
    const a = hull[i - 1];
    const b = hull[i];
    if (c <= b.cost) return a.entropy + ((b.entropy - a.entropy) * (c - a.cost)) / (b.cost - a.cost);
  }
  return hull[hull.length - 1].entropy;
}

// ---------------------------------------------------------------- policies

/** A deterministic causal release policy. `state` must be a function of past releases only. */
export interface Policy {
  name: string;
  init: string;
  step(state: string, x: number): { y: number; state: string };
}

export function noMitigation(): Policy {
  return { name: 'none (release when ready)', init: '', step: (_s, x) => ({ y: x, state: '' }) };
}

export function constantTime(D: number): Policy {
  return { name: `constant-time (always ${D})`, init: '', step: () => ({ y: D, state: '' }) };
}

/** Koepf-Duermuth style bucketing: every round uses the same m-point grid. */
export function bucketing(grid: number[]): Policy {
  return { name: `bucketing (${grid.length} buckets)`, init: '', step: (_s, x) => ({ y: quantize(grid, x), state: '' }) };
}

/**
 * Askarov-Zhang-Myers style predictive mitigation (simplified: quantum only grows). Predict
 * offset q; on a miss release at the smallest q*2^j >= x (capped at D) and keep that quantum.
 */
export function doubling(q0: number, D: number): Policy {
  return {
    name: `predictive doubling (q0=${q0})`,
    init: String(q0),
    step: (s, x) => {
      let q = Number(s);
      while (q < x) q = Math.min(D, q * 2);
      return { y: q, state: String(q) };
    },
  };
}

/**
 * M6 metered gateway: quantize with grid G, charge each release its surprisal under the public
 * prior p_G (rounded UP to 1/units bit, which keeps the Kraft sum <= 1), and once a release would
 * push the total over the budget, release at D for the rest of the session (safe mode).
 */
export function meteredGateway(pmf: Pmf, grid: number[], budgetBits: number, units = 16): Policy {
  const { probs } = gridStats(pmf, grid);
  const charge = probs.map((p) => (p > 0 ? Math.ceil(-Math.log2(p) * units) : Infinity));
  const budget = Math.floor(budgetBits * units);
  const D = pmf.length;
  return {
    name: `metered gateway (${grid.length} buckets, B=${budgetBits.toFixed(1)})`,
    init: '0',
    step: (s, x) => {
      if (s === 'safe') return { y: D, state: 'safe' };
      const used = Number(s);
      const y = quantize(grid, x);
      const c = charge[grid.indexOf(y)];
      if (used + c <= budget) return { y, state: String(used + c) };
      return { y: D, state: 'safe' };
    },
  };
}

/**
 * Exact log2 of the number of distinct release vectors an attacker can force in R rounds
 * (= worst-case min-entropy capacity for a deterministic gateway). Counts distinct output strings
 * by DFS over policy states, merging states that give the same output (union of continuations).
 */
export function capacityBits(policy: Policy, R: number, D: number): number {
  // Map: output y -> set of successor states, for a given state.
  const succ = new Map<string, Map<number, string[]>>();
  const next = (s: string) => {
    let m = succ.get(s);
    if (!m) {
      m = new Map();
      for (let x = 1; x <= D; x++) {
        const { y, state } = policy.step(s, x);
        const arr = m.get(y) ?? [];
        if (!arr.includes(state)) arr.push(state);
        m.set(y, arr);
      }
      succ.set(s, m);
    }
    return m;
  };
  // count(stateSet, r) = number of distinct output strings of length R - r from any state in set.
  const memo = new Map<string, number>(); // log2 counts
  const count = (states: string[], r: number): number => {
    if (r === R) return 0;
    const key = `${r}|${[...states].sort().join(';')}`;
    const hit = memo.get(key);
    if (hit !== undefined) return hit;
    const byY = new Map<number, Set<string>>();
    for (const s of states) for (const [y, ss] of next(s)) {
      const set = byY.get(y) ?? new Set();
      ss.forEach((t) => set.add(t));
      byY.set(y, set);
    }
    let maxL = -Infinity;
    const logs: number[] = [];
    for (const set of byY.values()) {
      const l = count([...set], r + 1);
      logs.push(l);
      maxL = Math.max(maxL, l);
    }
    const total = maxL + Math.log2(logs.reduce((acc, l) => acc + Math.pow(2, l - maxL), 0));
    memo.set(key, total);
    return total;
  };
  return count([policy.init], 0);
}

/** Run a policy on a delay sequence; returns the release offsets. */
export function run(policy: Policy, xs: number[]): number[] {
  let s = policy.init;
  return xs.map((x) => {
    const out = policy.step(s, x);
    s = out.state;
    return out.y;
  });
}

/**
 * M6 rate-matched gateway: like meteredGateway, but each round picks, from a public list of
 * frontier grids, the finest grid whose entropy fits the budget left per round left (times
 * `margin`). The choice depends only on past releases (used budget and round index), so the
 * predictor stays prefix-measurable and the bound B + log2(R+1) still holds (Lemma M5.1).
 */
export function rateMatchedGateway(pmf: Pmf, hull: HullPoint[], budgetBits: number, R: number, margin = 0.9, units = 16): Policy {
  const D = pmf.length;
  const budget = Math.floor(budgetBits * units);
  const opts = hull
    .map((h) => ({ grid: h.grid, entropy: h.entropy, charge: gridStats(pmf, h.grid).probs.map((p) => (p > 0 ? Math.ceil(-Math.log2(p) * units) : Infinity)) }))
    .sort((a, b) => a.entropy - b.entropy);
  return {
    name: `rate-matched gateway (B=${budgetBits.toFixed(1)})`,
    init: '0:0',
    step: (s, x) => {
      if (s === 'safe') return { y: D, state: 'safe' };
      const [t, used] = s.split(':').map(Number);
      const rate = (margin * (budget - used)) / units / Math.max(1, R - t);
      let pick = opts[0];
      for (const o of opts) if (o.entropy <= rate) pick = o;
      const y = quantize(pick.grid, x);
      const c = pick.charge[pick.grid.indexOf(y)];
      if (used + c <= budget) return { y, state: `${t + 1}:${used + c}` };
      return { y: D, state: 'safe' };
    },
  };
}
