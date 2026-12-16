// M20: one read-only workflow under a hard per-call result cap
// (docs/research/M20_HARD_CAP_WORKFLOW.md).
//
// Accounting only; not wired into the firewall. A call releases (tool, argument prefix at depth d) of a
// public tree. Its charge is split into four parts, each a normalized code that reads released history
// only:
//   other       how many outside calls this round (0, 1, 2, ...), P(c | previous round's count);
//   tool        P(tool | previous released tool);
//   decision    the visible choice of depth: for a staged chain, stop or refine after each call
//               (P(refine | tool, depth)); for a one-shot "needed level" call, P(depth | tool);
//   argument    -log2 P(prefix | tool), the product of public child probabilities along the path.
// The hard cap is a property of the mode, checked before any call: a read under depth d returns every
// leaf under the prefix, so it is allowed only if leavesUnder(d) <= cap.
//
// Two checks (Theorem C1 and the leak list below) are exercised exhaustively in
// test/hard-cap-workflow.test.ts:
//   C1  chain rule: with matched (public) child probabilities, releasing the prefix level by level and
//       always refining to the leaf costs exactly -log2 P(leaf), plus the decision code, which is 0 bits
//       only when refinement is deterministic. A stopped chain costs -log2 P(prefix) + decision bits.
//   L8  an uncharged stop/refine decision leaks: it is the agent's choice and visible.
//   L9  rotation with revocation lag: a key that stays valid for one more release after rotation
//       can be leaked in that release, which is charged to the new key only.

/** Public tree: branching per level and child probabilities per node (row-major by parent index). */
export interface PubTree { branch: number[]; child: number[][][] }

export const depthOf = (t: PubTree): number => t.branch.length;
export function leavesUnder(t: PubTree, d: number): number {
  let n = 1;
  for (let i = d; i < t.branch.length; i += 1) n *= t.branch[i] as number;
  return n;
}
/** Index of the depth-d prefix of leaf v (d = 0 is the root, index 0). */
export function prefixIndex(t: PubTree, v: number, d: number): number {
  return Math.floor(v / leavesUnder(t, d));
}
/** P(next level child | parent prefix) for the depth-(d+1) prefix x. */
export function childProb(t: PubTree, d: number, x: number): number {
  const b = t.branch[d] as number;
  return ((t.child[d] as number[][])[Math.floor(x / b)] as number[])[x % b] as number;
}
/** -log2 P(prefix at depth d) for the prefix of leaf v. */
export function prefixBits(t: PubTree, v: number, d: number): number {
  let bits = 0;
  for (let i = 0; i < d; i += 1) bits -= Math.log2(childProb(t, i, prefixIndex(t, v, i + 1)));
  return bits;
}

/** A learned categorical code with add-1/2 smoothing, conditioned on a public context key. */
export class CondCode {
  private readonly counts = new Map<string, number[]>();
  private readonly k: number;
  constructor(k: number) {
    this.k = k;
  }
  observe(ctx: string, sym: number): void {
    const c = this.counts.get(ctx) ?? Array(this.k).fill(0.5);
    c[sym] = (c[sym] as number) + 1;
    this.counts.set(ctx, c);
  }
  prob(ctx: string, sym: number): number {
    const c = this.counts.get(ctx) ?? Array(this.k).fill(0.5);
    return (c[sym] as number) / c.reduce((x, y) => x + y, 0);
  }
  bits(ctx: string, sym: number): number {
    return -Math.log2(this.prob(ctx, sym));
  }
}

export interface ChargeSplit { other: number; tool: number; decision: number; argument: number }
export const zeroSplit = (): ChargeSplit => ({ other: 0, tool: 0, decision: 0, argument: 0 });
export const totalOf = (s: ChargeSplit): number => s.other + s.tool + s.decision + s.argument;

/** Rotations needed when each round's charge is added to the live key and the key is replaced before a round that would pass B. */
export function rotationsAt(perRound: readonly number[], B: number): { rotations: number; overB: boolean } {
  let used = 0;
  let rot = 0;
  let overB = false;
  for (const c of perRound) {
    if (c > B) overB = true;
    if (used > 0 && used + c > B + 1e-9) {
      rot += 1;
      used = 0;
    }
    used += c;
  }
  return { rotations: rot, overB };
}

/** Largest N such that at least `frac` of the training sessions keep their first N calls within B. */
export function declaredQuota(perCallByTask: readonly (readonly number[])[], B: number, frac: number): number {
  let best = 0;
  const maxLen = Math.max(0, ...perCallByTask.map((p) => p.length));
  for (let n = 1; n <= maxLen; n += 1) {
    const ok = perCallByTask.filter((p) => p.slice(0, n).reduce((x, y) => x + y, 0) <= B + 1e-9).length;
    if (ok / perCallByTask.length >= frac) best = n;
  }
  return best;
}

// ---------- exhaustive view counting (small models, used by the tests) ----------

/**
 * Per round the agent picks one outcome; `outcomes` lists each outcome's released view label and its
 * charge. Counts distinct released transcripts of length <= R whose charge stays within B (the meter
 * halts before a round that would pass B, so the halt time is a view too: views are prefixes).
 */
export function countViews(R: number, B: number, outcomes: readonly { view: string; bits: number }[]): number {
  const seen = new Set<string>();
  const go = (r: number, used: number, view: string): void => {
    seen.add(view);
    if (r === R) return;
    for (const o of outcomes) if (used + o.bits <= B + 1e-9) go(r + 1, used + o.bits, `${view}|${o.view}`);
  };
  go(0, 0, '');
  return seen.size;
}

/**
 * Distinct views of key 1 over all agent transcripts of length R. Each round the agent picks an outcome
 * (released, charged to the live key's meter); the meter rotates the key before a round that would pass
 * B. With `voluntary`, the agent may also rotate before any round (its own choice, uncharged). Key 1's
 * view is everything released while it was live, the rotation time, plus `lag` rounds after rotation
 * (a key that stays valid for `lag` more releases). Sound iff the count stays within (R+1)·2^B.
 */
export function key1Views(R: number, B: number, outcomes: readonly { view: string; bits: number }[], lag: number, voluntary: boolean): number {
  const seen = new Set<string>();
  const n = outcomes.length;
  const total = n ** R;
  const masks = voluntary ? 2 ** R : 1;
  for (let s = 0; s < total; s += 1) {
    const seq: number[] = [];
    let x = s;
    for (let r = 0; r < R; r += 1) {
      seq.push(x % n);
      x = Math.floor(x / n);
    }
    for (let mask = 0; mask < masks; mask += 1) {
      let used = 0;
      let rotatedAt = -1;
      const view: string[] = [];
      for (let r = 0; r < R; r += 1) {
        const o = outcomes[seq[r] as number] as { view: string; bits: number };
        if (rotatedAt < 0 && ((mask >> r) & 1 || used + o.bits > B + 1e-9)) rotatedAt = r;
        if (rotatedAt < 0) {
          used += o.bits;
          view.push(o.view);
        } else if (r - rotatedAt < lag) view.push(`~${o.view}`);
        else break;
      }
      seen.add(`${rotatedAt}:${view.join('|')}`);
    }
  }
  return seen.size;
}
