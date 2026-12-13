// Fragment Coverage Ledger (experimental, milestone 1).
//
// Problem: TaintTracker.matchLabels() judges each tool call on its own. It needs the whole credential
// (exact match, >= 8 chars) or a 24-char shingle. An agent that leaks a 40-char key as 5 to 20 character
// pieces spread over several outbound calls passes every per-call check.
//
// Approach: keep, per tracked secret, a session-wide bitmap of which character positions have already
// left through any outbound argument. A position is marked only when it lies inside a run of >= k
// consecutive secret characters found in one outbound view. k is picked from the secret's own alphabet so
// that one chance match in benign traffic is unlikely (k * bitsPerChar >= minRunBits). The decision
// statistic is the cumulative fraction of the secret's entropy that has left; crossing `threshold` flags
// the call that crossed it, wherever the earlier pieces went.
//
// Prior art this builds on: document fingerprinting with k-grams (winnowing, Schleimer et al. 2003),
// DLP partial-match rules, and quantitative information flow / leakage budgets. What this module adds is
// small: position-anchored, cross-call coverage accounting per secret inside an agent session, with k
// derived from the secret's alphabet entropy. It is not a new primitive.

import { decodedViews } from './provenance.ts';

const canon = (text: string) => text.normalize('NFKC').toLowerCase().replace(/[^a-z0-9]/g, '');

function alphabetBits(secret: string): number {
  if (/^[0-9]+$/.test(secret)) return Math.log2(10);
  if (/^[0-9a-f]+$/.test(secret)) return Math.log2(16);
  return Math.log2(36);
}

export type LedgerHit = { label: string; coverage: number; crossed: boolean };

type Tracked = { label: string; value: string; k: number; covered: Uint8Array; count: number; flagged: boolean };

export class FragmentLedger {
  #tracked: Tracked[] = [];
  static readonly MAX_TRACKED = 256;

  readonly threshold: number;
  readonly minRunBits: number;
  readonly minLength: number;
  readonly fixedK: number | undefined;

  constructor(threshold = 0.5, minRunBits = 32, minLength = 16, fixedK?: number) {
    this.threshold = threshold; this.minRunBits = minRunBits; this.minLength = minLength; this.fixedK = fixedK;
  }

  track(secret: string, label = 'credential'): boolean {
    const value = canon(secret);
    if (value.length < this.minLength || this.#tracked.length >= FragmentLedger.MAX_TRACKED) return false;
    if (this.#tracked.some(t => t.value === value)) return false;
    const k = this.fixedK ?? Math.ceil(this.minRunBits / alphabetBits(value));
    if (k >= value.length) return false;
    this.#tracked.push({ label, value, k, covered: new Uint8Array(value.length), count: 0, flagged: false });
    return true;
  }

  // Record one outbound payload; returns tracked secrets it touched, with cumulative coverage.
  observe(outbound: string): LedgerHit[] {
    if (!outbound || this.#tracked.length === 0) return [];
    const views = [...new Set(decodedViews(outbound).map(canon))].filter(v => v.length > 0);
    const hits: LedgerHit[] = [];
    for (const t of this.#tracked) {
      const before = t.count;
      for (const view of views) this.#mark(t, view);
      if (t.count === before) continue;
      const coverage = t.count / t.value.length;
      const crossed = !t.flagged && coverage >= this.threshold;
      if (crossed) t.flagged = true;
      hits.push({ label: t.label, coverage, crossed });
    }
    return hits;
  }

  #mark(t: Tracked, view: string): void {
    const { value, k } = t;
    if (view.length < k) return;
    const grams = new Set<string>();
    for (let i = 0; i + k <= view.length; i++) grams.add(view.slice(i, i + k));
    for (let i = 0; i + k <= value.length; i++) {
      if (!grams.has(value.slice(i, i + k))) continue;
      for (let j = i; j < i + k; j++) if (!t.covered[j]) { t.covered[j] = 1; t.count++; }
    }
  }

  coverage(label?: string): number {
    const list = label ? this.#tracked.filter(t => t.label === label) : this.#tracked;
    return list.reduce((m, t) => Math.max(m, t.count / t.value.length), 0);
  }
}
