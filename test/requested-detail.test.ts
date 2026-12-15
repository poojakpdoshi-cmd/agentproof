import assert from 'node:assert/strict';
import test from 'node:test';
import { DECLINE, RequestBroker } from '../src/guard/requested-detail.ts';
import type { RequestBrokerOptions } from '../src/guard/requested-detail.ts';
import type { TemplateBook } from '../src/guard/charged-detail.ts';
import { ConfinedExtractor, TextFlowGateway } from '../src/guard/text-extractor.ts';
import type { Extractor, TextOp } from '../src/guard/text-extractor.ts';
import type { WriteModel } from '../src/guard/flow-gateway.ts';
import type { AgentModel } from '../src/guard/outcome-meter.ts';

// Exhaustive checks for M13 (docs/research/M13_REQUESTED_DETAIL.md). The holder h picks, every
// round, its answer text (or silence) and, where allowed, a request, as any function of the
// secret: every strategy is enumerated. The reader r is compromised and releases all it sees.
// A sound design allows at most (R+1) 2^B distinct reader outputs.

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

/** Does what the text says: a schema label is extracted as that label; anything else is garbage. */
const obedient = (): Extractor => (text) => ({ fields: [text] });

interface Plan {
  /** Holder's per-round choice: answer text (null: silence) and, optionally, a request it files. */
  answer: string | null;
  request?: string;
}

function output(opts: Omit<RequestBrokerOptions, 'readers' | 'answerResource' | 'deadlineMs'>, R: number, B: number, readerRequests: (t: number) => string[], plan: readonly Plan[]): string {
  const broker = new RequestBroker({ ...opts, readers: ['r'], answerResource: (r) => `ans:${r}`, deadlineMs: 50 });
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
    const ops: TextOp[] = broker.answerOps(p.answer === null ? [] : [{ writer: 'h', reader: 'r', text: p.answer }]);
    const { decision, deliveries } = gw.offer({ h: 0, r: 0 }, ops);
    if (decision.halted) {
      haltedAt = t;
      break;
    }
    seen.push(deliveries.map((d) => d.value).join(','));
    // Requests filed during round t; the slot opens in round t + 1.
    for (const q of readerRequests(t)) broker.request('r', 'r', 'h', q);
    if (p.request !== undefined) broker.request('h', 'r', 'h', p.request);
    broker.endRound(deliveries.map((d) => ({ writer: d.from, reader: 'r', value: d.value })));
  }
  return `${seen.join('/')}|${haltedAt}`;
}

function countOutputs(opts: Omit<RequestBrokerOptions, 'readers' | 'answerResource' | 'deadlineMs'>, R: number, B: number, readerRequests: (t: number) => string[], choices: readonly Plan[]): number {
  let plans: Plan[][] = [[]];
  for (let t = 0; t < R; t += 1) plans = plans.flatMap((x) => choices.map((y) => [...x, y]));
  return new Set(plans.map((p) => output(opts, R, B, readerRequests, p))).size;
}

test('answer schema and slot model: normalized over the slot alphabet, nothing outside a slot', () => {
  const b = new RequestBroker({ book: BOOK, readers: ['r'], answerResource: (r) => `ans:${r}`, newExtractor: obedient, deadlineMs: 50, pSilent: 0.02, pDecline: 0.1, pReject: 0.04 });
  assert.deepEqual(b.schema.fields[0], [DECLINE, 't0', 't1', 't2(x)', 't2(y)', 't2(z)']);
  b.beginRound();
  assert.equal(b.writeModel('h', 'ans:r', null), 1);
  assert.equal(b.writeModel('h', 'ans:r', 3), 0);
  assert.equal(b.request('h', 'r', 'h', 't2'), false, 'only the reader may request (Q-a)');
  assert.equal(b.request('r', 'r', 'h', 'nope'), false, 'only book templates');
  assert.equal(b.request('r', 'r', 'h', 't2'), true);
  b.endRound();
  b.beginRound();
  let z = b.writeModel('h', 'ans:r', null) as number;
  for (let v = 0; v <= b.reject; v += 1) z += b.writeModel('h', 'ans:r', v) as number;
  assert.ok(Math.abs(z - 1) < 1e-12, `sums to ${z}`);
  assert.equal(b.writeModel('h', 'ans:r', 1), 0, 'unrequested template has probability 0');
  const ex = b.extractorFor('h', 'ans:r') as ConfinedExtractor;
  assert.equal(ex.extract('t0', []).value, b.reject, 'out-of-slot answer becomes REJECT');
  assert.equal(ex.extract('t2(y)', []).value, 4);
  assert.equal(b.writeModel('h', 'inbox:r', 1), undefined, 'other resources use the base model');
});

test('R1: requested detail keeps (R+1) 2^B for any confined extractor and any benign rates', () => {
  const R = 3;
  const labels = [DECLINE, 't0', 't1', 't2(x)', 't2(y)', 't2(z)'];
  let worst = 0;
  for (let trial = 0; trial < 24; trial += 1) {
    const rand = rng(3000 + trial);
    const B = Math.floor(rand() * 7);
    const pSilent = 0.01 + 0.3 * rand();
    const pDecline = 0.01 + 0.3 * rand();
    const pReject = 0.01 + 0.2 * rand();
    const w = [rand() + 0.05, rand() + 0.05, rand() + 0.05];
    const sched = Array.from({ length: R }, () => (rand() < 0.8 ? [(['t0', 't1', 't2'] as const)[Math.floor(rand() * 3)] as string] : []));
    const newExtractor = (): Extractor => {
      const local = rng(hash(trial, 'fresh'));
      return (text, released) => {
        const h = hash(trial, text, released.length, Math.floor(local() * 2));
        if (h % 11 === 0) throw new Error('crash');
        return { fields: [h % 3 === 0 ? (labels[(h >> 3) % labels.length] as string) : text], elapsedMs: (h >> 7) % 80 };
      };
    };
    const opts = { book: BOOK, newExtractor, pSilent, pDecline, pReject, slotProb: (t: string, i: number) => (t === 't2' ? (w[i] as number) / (w[0] + w[1] + w[2]) : 1) };
    // The holder may answer anything (any label, garbage, silence) and try to file proxy requests.
    const choices: Plan[] = [{ answer: null }, { answer: 'junk' }, ...labels.map((answer) => ({ answer })), { answer: 't0', request: 't1' }];
    const n = countOutputs(opts, R, B, (t) => sched[t] as string[], choices);
    const bound = (R + 1) * 2 ** B;
    assert.ok(n <= bound, `trial ${trial}: ${n} outputs > ${bound}`);
    worst = Math.max(worst, n / bound);
  }
  assert.ok(worst > 0);
  if (process.env.M13_VERBOSE) console.log(`R1 worst outputs/bound ${worst.toFixed(3)}`);
});

test('Q1: free silence in an open slot is an uncharged channel', () => {
  const R = 5;
  const B = 1;
  const opts = { book: ZERO, newExtractor: obedient, pSilent: 0.01, pDecline: 0.02, pReject: 0.02 };
  const always = () => ['t0'];
  const choices: Plan[] = [{ answer: null }, { answer: 't0' }];
  const sound = countOutputs(opts, R, B, always, choices);
  assert.ok(sound <= (R + 1) * 2 ** B, 'sound: silence charged');
  const leaky = countOutputs({ ...opts, freeSilence: true }, R, B, always, choices);
  if (process.env.M13_VERBOSE) console.log(`free silence: sound ${sound} leaky ${leaky} bound ${(R + 1) * 2 ** B}`);
  assert.ok(leaky > (R + 1) * 2 ** B, `free silence: ${leaky} outputs`);
});

test('Q2: a request chosen by a reached agent (proxy) is an uncharged channel', () => {
  const R = 4;
  const B = 1;
  const opts = { book: ZERO, newExtractor: obedient, pSilent: 0.01, pDecline: 0.02, pReject: 0.02 };
  // The holder files one of 4 requests each round, then answers whichever slot is open.
  const choices: Plan[] = ['t0', 't1', 't2', 't3'].flatMap((q) => ['t0', 't1', 't2', 't3'].map((a) => ({ answer: a, request: q })));
  const sound = countOutputs(opts, R, B, () => [], choices);
  assert.ok(sound <= (R + 1) * 2 ** B, `sound: proxy refused, ${sound} outputs`);
  const leaky = countOutputs({ ...opts, proxyRequests: true }, R, B, () => [], choices);
  if (process.env.M13_VERBOSE) console.log(`proxy requests: sound ${sound} leaky ${leaky} bound ${(R + 1) * 2 ** B}`);
  assert.ok(leaky > (R + 1) * 2 ** B, `proxy requests: ${leaky} outputs`);
});

test('Q3: letting the writer pick which pending request to answer is an uncharged channel', () => {
  const R = 5;
  const B = 1;
  const opts = { book: ZERO, newExtractor: obedient, pSilent: 0.01, pDecline: 0.02, pReject: 0.02 };
  const two = () => ['t0', 't1'];
  const choices: Plan[] = [{ answer: 't0' }, { answer: 't1' }];
  const sound = countOutputs(opts, R, B, two, choices);
  assert.ok(sound <= (R + 1) * 2 ** B, `sound: gateway schedules, ${sound} outputs`);
  const leaky = countOutputs({ ...opts, writerScheduling: true }, R, B, two, choices);
  if (process.env.M13_VERBOSE) console.log(`writer scheduling: sound ${sound} leaky ${leaky} bound ${(R + 1) * 2 ** B}`);
  assert.ok(leaky > (R + 1) * 2 ** B, `writer scheduling: ${leaky} outputs`);
});
