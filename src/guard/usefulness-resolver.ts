// M17: what a coarse call still does for the outside service, and an in-reach resolver
// (docs/research/M17_USEFULNESS_RESOLVER.md).
//
// Usefulness model. Each fine call symbol s has two public tool properties, fixed before any
// session (tool metadata, or estimated from secret-independent benign traces):
//   needProb[s]   probability that serving this call depends on the exact symbol, not only its class;
//   resolvable[s] true if the outside service can answer the whole class at once (a read: it returns
//                 every member's result) so an agent inside the reach can pick the exact one locally.
// Without a resolver the outside serves each class by a fixed default member; a call fails iff it
// needed its exact symbol and that symbol is not the default.
// With an in-reach resolver, a resolvable call is answered from the class-wide reply (over-fetch, no
// failure). A non-resolvable call that needs its exact symbol is escalated: the exact symbol is
// released too, and charged (Theorem U1). Nothing else the resolver does may be visible outside
// unless it is a fixed function of released outcomes (counterexamples L1-L3 in the tests).
import type { CallKernel, Partition } from './reach-release.ts';

export interface CallNeeds {
  readonly needProb: readonly number[];
  readonly resolvable: readonly boolean[];
}

/** One round's released outcome: the class, and the exact symbol when escalated (-1 = not escalated). */
export interface Released {
  readonly c: number;
  readonly r: number;
}

function classSizes(part: Partition): number[] {
  const out: number[] = [];
  for (const c of part) out[c] = (out[c] ?? 0) + 1;
  return out;
}

/**
 * Probability that a call on s is escalated by the resolver: it needs its exact symbol, the outside
 * cannot answer the whole class, and the class has more than one member. A public constant per symbol.
 */
export function escalationProbs(part: Partition, needs: CallNeeds): number[] {
  const size = classSizes(part);
  return part.map((c, s) => ((size[c] as number) > 1 && !needs.resolvable[s] ? (needs.needProb[s] as number) : 0));
}

/**
 * Theorem U1's code. Per round the outside sees (c, r): the class, plus the exact symbol r when the
 * call is escalated. Price -log2 P(c, r | released outcomes so far), from the joint model
 *   P(s | released) from the filtered fine kernel, escalate ~ Bernoulli(e[s]) given s.
 * This is a normalized distribution over the round's outcome alphabet and depends on released
 * outcomes only, so Kraft holds and at most (R+1) 2^B halt-annotated transcripts fit in B bits,
 * whatever the agent or resolver does. With e = 0 it equals M16's CoarseCallCode.
 */
export class RefinedCallCode {
  private belief: number[];
  private readonly kernel: CallKernel;
  private readonly part: Partition;
  private readonly esc: readonly number[];
  constructor(kernel: CallKernel, part: Partition, esc: readonly number[]) {
    this.kernel = kernel;
    this.part = part;
    this.esc = esc;
    const A = part.length;
    this.belief = Array(A + 1).fill(0) as number[];
    this.belief[A] = 1;
  }
  /** Probability of each outcome this round: index c for (c, none), then k + s for (c(s), s). */
  predict(): number[] {
    const A = this.part.length;
    const k = Math.max(...this.part) + 1;
    const next = this.nextFine();
    const out = Array(k + A).fill(0) as number[];
    for (let s = 0; s < A; s += 1) {
      const c = this.part[s] as number;
      const e = this.esc[s] as number;
      out[c] = (out[c] as number) + (next[s] as number) * (1 - e);
      out[k + s] = (next[s] as number) * e;
    }
    return out;
  }
  /** Charge the released outcome and update the filter. Returns bits. */
  charge(o: Released): number {
    const A = this.part.length;
    const next = this.nextFine();
    const belief = Array(A + 1).fill(0) as number[];
    let z = 0;
    if (o.r >= 0) {
      z = this.part[o.r] === o.c ? (next[o.r] as number) * (this.esc[o.r] as number) : 0;
      if (z > 0) belief[o.r] = 1;
    } else {
      for (let s = 0; s < A; s += 1) if (this.part[s] === o.c) {
        const w = (next[s] as number) * (1 - (this.esc[s] as number));
        belief[s] = w;
        z += w;
      }
      if (z > 0) for (let s = 0; s < A; s += 1) belief[s] = (belief[s] as number) / z;
    }
    this.belief = belief;
    return z > 0 ? -Math.log2(z) : Infinity;
  }
  private nextFine(): number[] {
    const A = this.part.length;
    const next = Array(A).fill(0) as number[];
    for (let prev = 0; prev <= A; prev += 1) {
      const b = this.belief[prev] as number;
      if (b === 0) continue;
      const row = this.kernel[prev] as readonly number[];
      for (let s = 0; s < A; s += 1) next[s] = (next[s] as number) + b * (row[s] as number);
    }
    return next;
  }
}

/** What the resolver releases for a call on s; `needed` says whether this call needs its exact symbol. */
export function resolverRelease(part: Partition, needs: CallNeeds, s: number, needed: boolean): Released {
  const size = classSizes(part);
  const c = part[s] as number;
  const escalate = needed && (size[c] as number) > 1 && !needs.resolvable[s];
  return { c, r: escalate ? s : -1 };
}

/** Default member per class for serving without a resolver: the member most often needed exactly. */
export function defaultMembers(part: Partition, weight: readonly number[]): number[] {
  const best: number[] = [];
  for (let s = 0; s < part.length; s += 1) {
    const c = part[s] as number;
    if (best[c] === undefined || (weight[s] as number) > (weight[best[c] as number] as number)) best[c] = s;
  }
  return best;
}

/** Without a resolver: is a call on s served when the outside sees only its class? */
export function servedWithoutResolver(part: Partition, defaults: readonly number[], s: number, needed: boolean): boolean {
  return !needed || defaults[part[s] as number] === s;
}

/** Results the outside returns for a call on s: the whole class for a resolvable call in a resolver design, else one. */
export function resultsReturned(part: Partition, needs: CallNeeds, s: number, escalated: boolean): number {
  if (escalated || !needs.resolvable[s]) return 1;
  return part.filter((c) => c === part[s]).length;
}

/** Bits for a session's calls released through the resolver at a partition. */
export function resolverBits(kernel: CallKernel, part: Partition, needs: CallNeeds, symbols: readonly number[], needed: readonly boolean[]): { bits: number; escalations: number; results: number } {
  const code = new RefinedCallCode(kernel, part, escalationProbs(part, needs));
  let bits = 0;
  let escalations = 0;
  let results = 0;
  symbols.forEach((s, t) => {
    const o = resolverRelease(part, needs, s, needed[t] as boolean);
    bits += code.charge(o);
    if (o.r >= 0) escalations += 1;
    results += resultsReturned(part, needs, s, o.r >= 0);
  });
  return { bits, escalations, results };
}
