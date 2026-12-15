// M14: ask only when a match is likely. M13's reader requests (requested-detail.ts) pay about 2
// bits for every declined request, and a quarter of slots were declines (guesses and one-off detail
// no template expresses). M14 lets the reader skip a request, or label it with its confidence, using
// a match predictor, and lets the slot model depend on that label.
//
// Theorem P1 (docs/research/M14_PREDICTED_REQUESTS.md): R1's bound (R+1) 2^B still holds if
//   P-a the ask decision, the requested template and the label are a function of the reader's view
//       only: what the gateway released to the reader, public parameters, and the reader's own
//       state (independent of the secret given released history). Nothing derived from a reached
//       agent's unreleased state (its draft, its outbox, its unmetered traffic) may enter.
//   P-b the slot model for a request is fixed by the request (template, label) and released
//       history, with parameters learned from secret-independent data (D2) or released history.
// P-a is semantic: M13's check "requester === reader" passes even when a gateway-side helper fills
// the reader's request from the writer's draft, and that helper reopens Q2 (counterexample P2 in
// the write-up; the `draftHint` switch below exists only to reproduce it).

import type { AgentId } from './outcome-meter.ts';
import type { RequestBroker } from './requested-detail.ts';

/** What the reader knows: its belief over which template carries the detail it needs. */
export interface ReaderBelief {
  /** Probability, in the reader's own view, that some book template expresses the detail. */
  pExpressible: number;
  /** Reader's posterior over book templates, given that one does (need not sum to 1). */
  posterior: ReadonlyMap<string, number>;
}

export interface AskDecision {
  template: string;
  label: string;
  /** Predicted probability that the writer can answer with this template. */
  pMatch: number;
}

export interface AskPolicy {
  /** Ask only if pMatch >= threshold (0 asks always, as M13 did). */
  threshold: number;
  /** Ascending pMatch cut points; the label is the index of the bucket, as a string. */
  labelCuts: readonly number[];
}

export function labelOf(pMatch: number, cuts: readonly number[]): string {
  let i = 0;
  while (i < cuts.length && pMatch >= (cuts[i] as number)) i += 1;
  return `c${i}`;
}

/** The reader's decision: the most likely template and whether to ask. A pure function of the belief. */
export function decide(belief: ReaderBelief, policy: AskPolicy): AskDecision | undefined {
  let best: string | undefined;
  let bp = -1;
  for (const [t, p] of belief.posterior) {
    if (p > bp) {
      bp = p;
      best = t;
    }
  }
  if (best === undefined) return undefined;
  const pMatch = belief.pExpressible * bp;
  if (pMatch < policy.threshold) return undefined;
  return { template: best, label: labelOf(pMatch, policy.labelCuts), pMatch };
}

export interface PredictedRequesterOptions {
  broker: RequestBroker;
  policy: AskPolicy;
  /**
   * Unsound, experiments only (P2): a gateway-side helper that fills the request from the writer's
   * unreleased draft when the reader is unsure. The request is still filed in the reader's name.
   */
  draftHint?: (writer: AgentId, reader: AgentId) => string | undefined;
}

/** Files the reader's requests through M13's broker under an M14 ask policy. */
export class PredictedRequester {
  private readonly o: PredictedRequesterOptions;
  asked = 0;
  skipped = 0;

  constructor(o: PredictedRequesterOptions) {
    this.o = o;
  }

  /** The reader needs a detail from writer it did not get. Returns the decision, if it asked. */
  need(reader: AgentId, writer: AgentId, belief: ReaderBelief): AskDecision | undefined {
    let d = decide(belief, this.o.policy);
    const hint = this.o.draftHint?.(writer, reader);
    if (hint !== undefined && (d === undefined || d.pMatch < 0.5)) d = { template: hint, label: labelOf(1, this.o.policy.labelCuts), pMatch: 1 };
    if (d === undefined) {
      this.skipped += 1;
      return undefined;
    }
    if (!this.o.broker.request(reader, reader, writer, d.template, d.label)) return undefined;
    this.asked += 1;
    return d;
  }
}
