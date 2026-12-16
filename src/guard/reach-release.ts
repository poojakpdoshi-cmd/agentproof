// M16: reach versus release. Two ways to cut what a secret pays for released calls
// (docs/research/M16_REACH_VS_RELEASE.md):
//   1. coarser release: outsiders see only the class of a reached agent's call, charged by a
//      normalized code over classes that conditions on released classes only (Theorem K1);
//   2. keeping an agent out of reach: a fixed link from a holder becomes metered typed messages
//      (M10's W1), so the agent's own calls stop being charged, and the holder's messages are.
// Accounting helpers only; the gateways are unchanged.

/** First-order call kernel over A fine symbols; row A is the start state. Rows sum to 1. */
export type CallKernel = readonly (readonly number[])[];
/** symbol -> class index. Classes are 0..k-1. */
export type Partition = readonly number[];

export function classCount(part: Partition): number {
  return Math.max(...part) + 1;
}

/**
 * Theorem K1's code: charge -log2 P(c_t | c_1..c_{t-1}), with P obtained by filtering the fine
 * kernel over the unreleased fine symbol. It is a normalized distribution over the next class and
 * depends on released classes only, so Kraft gives at most 2^B class transcripts within B bits.
 */
export class CoarseCallCode {
  private belief: number[];
  private readonly kernel: CallKernel;
  private readonly part: Partition;
  constructor(kernel: CallKernel, part: Partition) {
    this.kernel = kernel;
    this.part = part;
    const A = part.length;
    this.belief = Array(A + 1).fill(0) as number[];
    this.belief[A] = 1;
  }
  /** Predictive distribution over classes given the released classes so far. */
  predict(): number[] {
    const A = this.part.length;
    const next = this.nextFine();
    const out = Array(classCount(this.part)).fill(0) as number[];
    for (let s = 0; s < A; s += 1) out[this.part[s] as number] = (out[this.part[s] as number] as number) + (next[s] as number);
    return out;
  }
  /** Charge the released class c and update the filter. Returns bits. */
  charge(c: number): number {
    const A = this.part.length;
    const next = this.nextFine();
    let z = 0;
    for (let s = 0; s < A; s += 1) if (this.part[s] === c) z += next[s] as number;
    const belief = Array(A + 1).fill(0) as number[];
    if (z > 0) for (let s = 0; s < A; s += 1) if (this.part[s] === c) belief[s] = (next[s] as number) / z;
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

/** Bits a session of fine symbols costs when released at the given partition. */
export function coarseBits(kernel: CallKernel, part: Partition, symbols: readonly number[]): number {
  const code = new CoarseCallCode(kernel, part);
  let bits = 0;
  for (const s of symbols) bits += code.charge(part[s] as number);
  return bits;
}

/** Every partition of {0..A-1} into exactly k classes (canonical: first symbol of a class labels it in order). */
export function partitions(A: number, k: number): Partition[] {
  const out: Partition[] = [];
  const cur: number[] = [];
  const go = (i: number, used: number): void => {
    if (i === A) {
      if (used === k) out.push([...cur]);
      return;
    }
    for (let c = 0; c <= Math.min(used, k - 1); c += 1) {
      cur.push(c);
      go(i + 1, Math.max(used, c + 1));
      cur.pop();
    }
  };
  go(0, 0);
  return out;
}

/**
 * Pick, for each class count, the partition with the lowest mean charge on benign training
 * sequences. The training data must be secret-independent (as M12's D2), so the choice carries
 * nothing about a secret; it is fixed before the session.
 */
export function bestPartition(kernel: CallKernel, k: number, training: readonly (readonly number[])[]): { part: Partition; bits: number } {
  let best: { part: Partition; bits: number } | undefined;
  for (const part of partitions(kernel.length - 1, k)) {
    const bits = training.reduce((x, seq) => x + coarseBits(kernel, part, seq), 0) / Math.max(1, training.length);
    if (best === undefined || bits < best.bits) best = { part, bits };
  }
  return best as { part: Partition; bits: number };
}

/** Fine-call information outsiders no longer get: H(fine | class) per call under the plan's stationary mix, in bits. */
export function withheldBitsPerCall(plan: CallKernel, part: Partition, rounds: number): number {
  const A = part.length;
  let dist = Array(A + 1).fill(0) as number[];
  dist[A] = 1;
  let total = 0;
  for (let t = 0; t < rounds; t += 1) {
    const next = Array(A + 1).fill(0) as number[];
    for (let prev = 0; prev <= A; prev += 1) for (let s = 0; s < A; s += 1) next[s] = (next[s] as number) + (dist[prev] as number) * ((plan[prev] as number[])[s] as number);
    // H(S | C) for this round's marginal
    const byClass = new Map<number, number>();
    for (let s = 0; s < A; s += 1) byClass.set(part[s] as number, (byClass.get(part[s] as number) ?? 0) + (next[s] as number));
    for (let s = 0; s < A; s += 1) {
      const p = next[s] as number;
      if (p > 0) total += -p * Math.log2(p / (byClass.get(part[s] as number) as number));
    }
    dist = next;
  }
  return total / rounds;
}
