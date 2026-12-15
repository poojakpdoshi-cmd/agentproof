import assert from 'node:assert/strict';
import test from 'node:test';
import { DECLINE, RequestBroker } from '../src/guard/requested-detail.ts';
import type { RequestBrokerOptions, SlotRates } from '../src/guard/requested-detail.ts';
import { PredictedRequester, decide, labelOf } from '../src/guard/predicted-requests.ts';
import type { AskPolicy, ReaderBelief } from '../src/guard/predicted-requests.ts';
import type { TemplateBook } from '../src/guard/charged-detail.ts';
import { ConfinedExtractor, TextFlowGateway } from '../src/guard/text-extractor.ts';
import type { Extractor, TextOp } from '../src/guard/text-extractor.ts';
import type { WriteModel } from '../src/guard/flow-gateway.ts';
import type { AgentModel } from '../src/guard/outcome-meter.ts';

// Exhaustive checks for M14 (docs/research/M14_PREDICTED_REQUESTS.md), in M13's harness: the
// holder h picks every round its answer (or silence) and, where the design lets it, its private
// draft, as any function of the secret. The reader r is compromised and releases all it sees. A
// sound design allows at most (R+1) 2^B distinct reader outputs.

function rng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const hash = (...xs: (number | string)[]): number => {
  let h = 2166136261;
  for (const c of xs.join('|')) h = Math.imul(h ^ c.charCodeAt(0), 16777619);
  return h >>> 0;
};
const quiet: AgentModel = (_a, symbol) => (symbol === 0 ? 1 : 0);
const BOOK: TemplateBook = { templates: [{ id: 't0', slots: [] }, { id: 't1', slots: [] }, { id: 't2', slots: [['x', 'y', 'z']] }] };
const ZERO: TemplateBook = { templates: ['t0', 't1', 't2', 't3'].map((id) => ({ id, slots: [] })) };
const noBase: WriteModel = (_w, _r, v) => (v === null ? 1 : 0);
const obedient = (): Extractor => (text) => ({ fields: [text] });
const POLICY: AskPolicy = { threshold: 0.3, labelCuts: [0.6] };

interface Plan { answer: string | null; draft?: string }
type BrokerOpts = Omit<RequestBrokerOptions, 'readers' | 'answerResource' | 'deadlineMs'>;

function output(opts: BrokerOpts, R: number, B: number, beliefs: (t: number) => ReaderBelief | undefined, plan: readonly Plan[], hinted: boolean): string {
  const broker = new RequestBroker({ ...opts, readers: ['r'], answerResource: (r) => `ans:${r}`, deadlineMs: 50 });
  let draft: string | undefined;
  const asker = new PredictedRequester({ broker, policy: POLICY, ...(hinted ? { draftHint: () => draft } : {}) });
  const fallback = new ConfinedExtractor({ schema: broker.schema, newExtractor: opts.newExtractor, deadlineMs: 50 });
  const gw = new TextFlowGateway({
    agents: ['h', 'r'], secrets: [{ id: 'K', outcomeMinEntropyBits: B + Math.log2(R + 1), holders: ['h'] }],
    internalEdges: [], resources: [{ id: 'ans:r', mediated: true, readers: ['r'], writers: ['h'], meteredWriters: ['h'] }],
    model: quiet, writeModel: broker.wrap(noBase), securityBits: 0, rounds: R, safeSymbol: 0,
    textResources: ['ans:r'], extractor: fallback, selectExtractor: broker.selector(() => fallback),
  });
  const seen: string[] = [];
  let haltedAt = R;
  for (let t = 0; t < R; t += 1) {
    broker.beginRound();
    const p = plan[t] as Plan;
    draft = p.draft;
    const ops: TextOp[] = broker.answerOps(p.answer === null ? [] : [{ writer: 'h', reader: 'r', text: p.answer }]);
    const { decision, deliveries } = gw.offer({ h: 0, r: 0 }, ops);
    if (decision.halted) {
      haltedAt = t;
      break;
    }
    seen.push(deliveries.map((d) => d.value).join(','));
    const b = beliefs(t);
    if (b !== undefined) asker.need('r', 'h', b);
    broker.endRound(deliveries.map((d) => ({ writer: d.from, reader: 'r', value: d.value })));
  }
  return `${seen.join('/')}|${haltedAt}`;
}

function countOutputs(opts: BrokerOpts, R: number, B: number, beliefs: (t: number) => ReaderBelief | undefined, choices: readonly Plan[], hinted = false): number {
  let plans: Plan[][] = [[]];
  for (let t = 0; t < R; t += 1) plans = plans.flatMap((x) => choices.map((y) => [...x, y]));
  return new Set(plans.map((p) => output(opts, R, B, beliefs, p, hinted))).size;
}

test('ask policy: skip below the threshold, label by confidence, a pure function of the belief', () => {
  const sure: ReaderBelief = { pExpressible: 0.9, posterior: new Map([['t1', 0.95], ['t0', 0.05]]) };
  const unsure: ReaderBelief = { pExpressible: 0.85, posterior: new Map([['t0', 0.2], ['t1', 0.1]]) };
  assert.deepEqual(decide(sure, POLICY), { template: 't1', label: 'c1', pMatch: 0.9 * 0.95 });
  assert.equal(decide(unsure, POLICY), undefined);
  assert.equal(decide(unsure, { threshold: 0, labelCuts: [0.6] })?.label, 'c0');
  assert.equal(labelOf(0.6, [0.6]), 'c1');
  assert.equal(labelOf(0.59, [0.2, 0.6]), 'c1');
});

test('label-conditioned slot model is normalized over the slot alphabet', () => {
  const rates: Record<string, SlotRates> = { c0: { pSilent: 0.02, pDecline: 0.7, pReject: 0.04 }, c1: { pSilent: 0.02, pDecline: 0.05, pReject: 0.04 } };
  for (const label of ['c0', 'c1']) {
    const b = new RequestBroker({ book: BOOK, readers: ['r'], answerResource: (r) => `ans:${r}`, newExtractor: obedient, deadlineMs: 50, pSilent: 0.1, pDecline: 0.1, pReject: 0.1, ratesFor: (_t, l) => rates[l as string] });
    b.beginRound();
    b.request('r', 'r', 'h', 't2', label);
    b.endRound();
    b.beginRound();
    let z = b.writeModel('h', 'ans:r', null) as number;
    for (let v = 0; v <= b.reject; v += 1) z += b.writeModel('h', 'ans:r', v) as number;
    assert.ok(Math.abs(z - 1) < 1e-12, `${label}: sums to ${z}`);
    assert.equal(b.writeModel('h', 'ans:r', 0), (rates[label] as SlotRates).pDecline);
  }
});

test('P1: predicted requests with labelled slot models keep (R+1) 2^B', () => {
  const R = 3;
  const labels = [DECLINE, 't0', 't1', 't2(x)', 't2(y)', 't2(z)'];
  let worst = 0;
  for (let trial = 0; trial < 16; trial += 1) {
    const rand = rng(7000 + trial);
    const B = Math.floor(rand() * 6);
    const rates: Record<string, SlotRates> = {};
    for (const l of ['c0', 'c1']) rates[l] = { pSilent: 0.01 + 0.2 * rand(), pDecline: 0.01 + 0.5 * rand(), pReject: 0.01 + 0.2 * rand() };
    // Reader beliefs: drawn from the reader's own randomness, independent of the holder.
    const beliefs = Array.from({ length: R }, () => (rand() < 0.2 ? undefined : { pExpressible: rand(), posterior: new Map(['t0', 't1', 't2'].map((t) => [t, rand()])) }));
    const newExtractor = (): Extractor => {
      const local = rng(hash(trial, 'fresh'));
      return (text, released) => {
        const h = hash(trial, text, released.length, Math.floor(local() * 2));
        if (h % 11 === 0) throw new Error('crash');
        return { fields: [h % 3 === 0 ? (labels[(h >> 3) % labels.length] as string) : text], elapsedMs: (h >> 7) % 80 };
      };
    };
    const opts: BrokerOpts = { book: BOOK, newExtractor, pSilent: 0.05, pDecline: 0.2, pReject: 0.05, ratesFor: (_t, l) => rates[l as string] };
    const choices: Plan[] = [{ answer: null }, { answer: 'junk' }, ...labels.map((answer) => ({ answer }))];
    const n = countOutputs(opts, R, B, (t) => beliefs[t], choices);
    const bound = (R + 1) * 2 ** B;
    assert.ok(n <= bound, `trial ${trial}: ${n} outputs > ${bound}`);
    worst = Math.max(worst, n / bound);
  }
  assert.ok(worst > 0);
  if (process.env.M14_VERBOSE) console.log(`P1 worst outputs/bound ${worst.toFixed(3)}`);
});

test('P2: a predictor that reads the writer\'s draft reopens the proxy-request channel', () => {
  const R = 4;
  const B = 1;
  const opts: BrokerOpts = { book: ZERO, newExtractor: obedient, pSilent: 0.01, pDecline: 0.02, pReject: 0.02 };
  // The reader is always unsure (it would ask for t0 at low confidence); the holder picks a draft.
  const unsure = (): ReaderBelief => ({ pExpressible: 0.9, posterior: new Map([['t0', 0.4], ['t1', 0.3], ['t2', 0.2], ['t3', 0.1]]) });
  const zs = ['t0', 't1', 't2', 't3'];
  const choices: Plan[] = zs.flatMap((draft) => zs.map((answer) => ({ answer, draft })));
  const sound = countOutputs(opts, R, B, unsure, choices);
  assert.ok(sound <= (R + 1) * 2 ** B, `sound: reader-only predictor, ${sound} outputs`);
  const leaky = countOutputs(opts, R, B, unsure, choices, true);
  if (process.env.M14_VERBOSE) console.log(`draft hint: sound ${sound} leaky ${leaky} bound ${(R + 1) * 2 ** B}`);
  assert.ok(leaky > (R + 1) * 2 ** B, `draft hint: ${leaky} outputs`);
});
