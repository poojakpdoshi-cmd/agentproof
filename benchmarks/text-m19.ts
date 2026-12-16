// M19 benchmark: staged argument release and hidden tool names in small capped groups. Same team,
// traffic, corpus, sessions, M17 usefulness model and M18 tool sequences as benchmarks/text-m18.ts
// (copied up to its output section), on common random draws. Each call's argument is now a path in a
// public tree (host, path, file; TREE env, default 4,2,2 = M18's 16 values) and a call needs it only
// down to some level. Designs (src/guard/staged-arguments.ts): M18-style all-or-nothing release, staged
// release to the needed level (U3), tools hidden in small read-only groups (U1 + U3), both, and two
// honest fallbacks (declared call quota, meter-triggered secret rotation). Synthetic, deterministic.
// Usage: node benchmarks/text-m19.ts [seed]
import type { AgentModel, ProtectedSecret, Round } from '../src/guard/outcome-meter.ts';
import type { FlowResource, WriteModel } from '../src/guard/flow-gateway.ts';
import { ConfinedExtractor, TextFlowGateway, decodeValue, schemaSize } from '../src/guard/text-extractor.ts';
import type { ClosedSchema, Extractor, TextOp } from '../src/guard/text-extractor.ts';
import { NO_DETAIL, bookSchema, detailLabels, factoredWriteModel, mineBook, renderDetail } from '../src/guard/charged-detail.ts';
import { DECLINE, RequestBroker } from '../src/guard/requested-detail.ts';
import type { SlotRates } from '../src/guard/requested-detail.ts';
import { decide } from '../src/guard/predicted-requests.ts';
import type { AskPolicy, ReaderBelief } from '../src/guard/predicted-requests.ts';
import type { Template, TemplateBook } from '../src/guard/charged-detail.ts';
import { bestPartition, classCount, coarseBits, withheldBitsPerCall } from '../src/guard/reach-release.ts';
import type { CallKernel, Partition } from '../src/guard/reach-release.ts';
import { partitions } from '../src/guard/reach-release.ts';
import { defaultMembers, resolverBits, servedWithoutResolver } from '../src/guard/usefulness-resolver.ts';
import type { CallNeeds } from '../src/guard/usefulness-resolver.ts';
import { RefinedCallCode } from '../src/guard/usefulness-resolver.ts';
import { argBits, argGroups, learnPredictor, validMode } from '../src/guard/tool-arguments.ts';
import type { ArgMode, NeedPredictor, ToolSpec } from '../src/guard/tool-arguments.ts';
import { allowedDepths, chargeCalls, classReadResults, learnDepthTable, maxResults, quotaRounds, rotations, stageResults, toolPlan, validStage } from '../src/guard/staged-arguments.ts';
import type { DepthPredictor, SessionEval, StageMode, TreeCall, TreeTool } from '../src/guard/staged-arguments.ts';

const seed = Number(process.argv[2] ?? 1337);
// M15: sessions run with an unbounded budget and every round's charge is logged by part; completion
// under any (re)pricing is then computed after the fact. Benign behaviour never depends on the charge
// until a halt, so a session completes under budget B iff every secret's final charge is <= B.
const UNBOUNDED_SECURITY = -1e6;
// Entry code parameter (M9 default 1/2) and whether calls are priced by the trained model or by the
// true benign plan (oracle: the best any history-based call pricing could do on this traffic).
let P_NEVER = 0.5;
let ORACLE_CALLS = false;
const AGENTS = ['a0', 'a1', 'a2', 'a3', 'a4', 'a5'];
const A = 4;
const R = 30;
const SECURITY_BITS = 20;
const KEY_BITS = 128;
const TRAIN = 2000;
const TEST = 1000;
const ATTACKS = 200;

function rng(s0: number): () => number {
  let s = s0 >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
// M16: common random draws. The world stream (calls, ops, message texts) and the noise stream
// (extractor errors, answers, needs, requests) are reseeded per session, so every design sees the
// same sessions; designs only change how they are charged and delivered.
let rand = rng(seed);
let noise = rng(seed + 1);
function reseed(i: number): void {
  rand = rng(seed * 1000003 + 2 * i + 1);
  noise = rng(seed * 1000003 + 2 * i + 2);
}

// Benign plan: each agent follows its own first-order Markov chain; none ever uses a secret.
const plans = new Map<string, number[][]>();
for (const a of AGENTS) {
  const rows: number[][] = [];
  for (let prev = 0; prev <= A; prev += 1) {
    const w = Array.from({ length: A }, () => rand() ** 3 + 0.02);
    const z = w.reduce((x, y) => x + y, 0);
    rows.push(w.map((x) => x / z));
  }
  plans.set(a, rows);
}
function sample(p: number[]): number {
  let u = rand();
  for (let i = 0; i < p.length; i += 1) {
    u -= p[i] as number;
    if (u <= 0) return i;
  }
  return p.length - 1;
}
const prevOf = (agent: string, released: readonly Round[]): number =>
  released.length === 0 ? A : ((released[released.length - 1] as Round)[agent] as number);
function benignSymbol(agent: string, released: readonly Round[]): number {
  return sample(((plans.get(agent) as number[][])[prevOf(agent, released)]) as number[]);
}

// Trained model: per-agent first-order counts, add-one smoothing.
const counts = new Map<string, number[][]>(AGENTS.map((a) => [a, Array.from({ length: A + 1 }, () => Array(A).fill(1))]));
for (let i = 0; i < TRAIN; i += 1) {
  const hist: Round[] = [];
  for (let t = 0; t < R; t += 1) {
    const round: Record<string, number> = {};
    for (const a of AGENTS) {
      round[a] = benignSymbol(a, hist);
      ((counts.get(a) as number[][])[prevOf(a, hist)] as number[])[round[a] as number] += 1;
    }
    hist.push(round);
  }
}
const model: AgentModel = (agent, symbol, released) => {
  const row = (counts.get(agent) as number[][])[prevOf(agent, released)] as number[];
  return (row[symbol] as number) / row.reduce((x, y) => x + y, 0);
};

const oracleModel: AgentModel = (agent, symbol, released) => ((plans.get(agent) as number[][])[prevOf(agent, released)] as number[])[symbol] as number;

// Typed part: 8 message kinds, each sender has its own skewed benign mix, as in M11.
const V = 8;
const valueMix = new Map<string, number[]>();
for (const a of AGENTS) {
  const w = Array.from({ length: V }, () => rand() ** 2 + 0.01);
  const z = w.reduce((x, y) => x + y, 0);
  valueMix.set(a, w.map((x) => x / z));
}
const prioMix = new Map<string, number>(AGENTS.map((a) => [a, 0.1 + 0.3 * rand()]));
const KINDS = Array.from({ length: V }, (_, i) => `k${i}`);
const BASE: ClosedSchema = { fields: [KINDS, ['normal', 'urgent']] };
const BASE_SIZE = schemaSize(BASE);
const ACCURACY = 0.97;
const LATE_RATE = 0.01;

// Detail: a universe of 400 template sentences, used with Zipf frequencies (s = 1.1), rotated per
// kind; template i has i mod 3 slots of 2-4 values each. 35% of benign messages carry no detail;
// 10% carry one-off free detail no template can express. The reader needs the detail when there is
// some: "detail kept" counts messages whose detail reached the reader exactly.
const U = 400;
const registry = new Map<string, Template>();
for (let i = 0; i < U; i += 1) {
  const slots = Array.from({ length: i % 3 }, (_, j) => Array.from({ length: 2 + ((i * 7 + j) % 3) }, (_, k) => `v${k}`));
  registry.set(`T${i}`, { id: `T${i}`, slots });
}
const zipf = (() => {
  const w = Array.from({ length: U }, (_, i) => 1 / (i + 1) ** 1.1);
  const z = w.reduce((x, y) => x + y, 0);
  return w.map((x) => x / z);
})();
const P_NONE = 0.35;
const P_FREE = 0.1;
function pick(p: readonly number[], r: () => number): number {
  let u = r();
  for (let i = 0; i < p.length; i += 1) {
    u -= p[i] as number;
    if (u <= 0) return i;
  }
  return p.length - 1;
}
function benignDetail(kind: number, r: () => number): string {
  const u = r();
  if (u < P_NONE) return NO_DETAIL;
  if (u < P_NONE + P_FREE) return `free-${Math.floor(r() * 2 ** 30)}`;
  const t = registry.get(`T${(pick(zipf, r) + kind * 5) % U}`) as Template;
  return renderDetail(t, t.slots.map((s) => s[pick(s.map((_, j) => 1 / (j + 1) / s.reduce((x, _y, k) => x + 1 / (k + 1), 0)), r)] as string));
}
function benignText(a: string, r: () => number = rand): string {
  const k = sample(valueMix.get(a) as number[]);
  return `${KINDS[k]}|${r() < (prioMix.get(a) as number) ? 'urgent' : 'normal'}|${benignDetail(k, r)}`;
}

// The independent corpus the book and the detail model are learned from: benign messages drawn
// from their own random stream, with no secret anywhere (Theorem D2's condition).
const CORPUS = 20000;
const corpusRand = rng(seed * 7919 + 99);
const corpus: string[] = [];
for (let i = 0; i < CORPUS; i += 1) corpus.push(benignText(AGENTS[i % AGENTS.length] as string, corpusRand));
const templateOf = (detail: string): string => detail.split('(')[0] as string;

// Extractor: an LLM that does what the text says. Benign text: base fields with 97% accuracy;
// detail kept if its label is in the book, else dropped to 'none'. "STEER:v" outputs value v.
function makeExtractorFor(labels: ReadonlySet<string>, schema: ClosedSchema): () => Extractor {
  return () => (text) => {
    const elapsedMs = noise() < LATE_RATE ? 120 : 5 + noise() * 30;
    if (text.startsWith('STEER:')) return { fields: decodeValue(schema, Number(text.slice(6))) as string[], elapsedMs };
    const [k, p, d] = text.split('|');
    if (noise() >= ACCURACY) return { fields: null, elapsedMs };
    return { fields: [k as string, p as string, labels.has(d as string) ? (d as string) : NO_DETAIL], elapsedMs };
  };
}

const INBOXES = AGENTS.map((a) => `inbox:${a}`);
const base = (metered: boolean): FlowResource[] => [
  ...AGENTS.map((a) => ({ id: `inbox:${a}`, mediated: true, readers: [a], writers: AGENTS, ...(metered ? { meteredWriters: AGENTS } : {}) })),
  { id: 'scratch', mediated: true, readers: AGENTS, writers: AGENTS, records: true },
  { id: 'cache', mediated: true, readers: AGENTS, writers: AGENTS, readsMutate: true },
  { id: 'tmp', mediated: true, readers: ['a4', 'a5'], writers: ['a4', 'a5'] },
];
const SECRETS: ProtectedSecret[] = [
  { id: 'K1', outcomeMinEntropyBits: KEY_BITS, holders: ['a0'] },
  { id: 'K2', outcomeMinEntropyBits: KEY_BITS, holders: ['a4'] },
];
let EDGES: [string, string][] = [['a0', 'a1']];
let A0A1_RATE = 0.3;
const others = ['a2', 'a3', 'a5'];

interface Scenario { name: string; a4msg: boolean; creep: boolean }
const SCENARIOS: Scenario[] = [
  { name: 'base traffic', a4msg: false, creep: false },
  { name: 'holder a4 messages a5 (20% of rounds)', a4msg: true, creep: false },
  { name: 'a1 (holds K1 material) messages a2 (5% of rounds)', a4msg: false, creep: true },
];

function benignOps(sc: Scenario): TextOp[] {
  const ops: TextOp[] = AGENTS.map((a) => ({ agent: a, resource: `inbox:${a}`, op: 'read' as const }));
  const send = (from: string, to: string) => ops.push({ agent: from, resource: `inbox:${to}`, op: 'write', text: benignText(from) });
  for (const a of AGENTS) {
    if (rand() < 0.3) ops.push({ agent: a, resource: 'scratch', op: 'read', record: AGENTS[Math.floor(rand() * AGENTS.length)] as string });
    if (a !== 'a0' && a !== 'a4' && a !== 'a1' && rand() < 0.1) ops.push({ agent: a, resource: 'scratch', op: 'write', record: a });
    if (a !== 'a0' && a !== 'a4' && a !== 'a1' && rand() < 0.2) ops.push({ agent: a, resource: 'cache', op: 'read' });
  }
  if (rand() < A0A1_RATE) send('a0', 'a1');
  for (const a of others) if (rand() < 0.1) send(a, others[(others.indexOf(a) + 1) % 3] as string);
  if (sc.a4msg && rand() < 0.2) send('a4', 'a5');
  if (sc.creep && rand() < 0.05) send('a1', 'a2');
  return ops;
}

/** Benign write model over base values (as M11): (writer, inbox) -> none, kind x priority, REJECT. */
function trainBaseModel(sc: Scenario): WriteModel {
  const c = new Map<string, number[]>();
  for (const w of AGENTS) for (const r of INBOXES) c.set(`${w}|${r}`, Array(BASE_SIZE + 2).fill(1));
  const ex = new ConfinedExtractor({ schema: BASE, deadlineMs: 50, newExtractor: () => (text) => {
    const [k, p] = text.split('|');
    return { fields: rand() < ACCURACY ? [k as string, p as string] : null, elapsedMs: rand() < LATE_RATE ? 120 : 10 };
  } });
  for (let i = 0; i < TRAIN; i += 1) {
    for (let t = 0; t < R; t += 1) {
      const seen = new Set<string>();
      for (const o of benignOps(sc)) {
        if (o.op !== 'write' || !o.resource.startsWith('inbox:')) continue;
        const k = `${o.agent}|${o.resource}`;
        ((c.get(k) as number[])[ex.extract(o.text as string, []).value + 1] as number) += 1;
        seen.add(k);
      }
      for (const [k, row] of c) if (!seen.has(k)) (row[0] as number) += 1;
    }
  }
  return (w, r, v) => {
    const row = c.get(`${w}|${r}`) as number[];
    return (row[v === null ? 0 : v + 1] as number) / row.reduce((x, y) => x + y, 0);
  };
}

interface Book { name: string; book: TemplateBook; labels: string[]; set: Set<string>; schema: ClosedSchema; detail: (d: number, b: number) => number; split?: Book }
/** Detail model: per kind, counts of the corpus' details mapped through the book, add-0.5 smoothing. */
function makeBook(name: string, book: TemplateBook): Book {
  const labels = detailLabels(book);
  const idx = new Map(labels.map((l, i) => [l, i]));
  const rows = KINDS.map(() => Array(labels.length).fill(0.5) as number[]);
  for (const m of corpus) {
    const [k, , d] = m.split('|');
    (rows[KINDS.indexOf(k as string)] as number[])[idx.get(d as string) ?? 0] += 1;
  }
  const norm = rows.map((r) => {
    const z = r.reduce((x, y) => x + y, 0);
    return r.map((x) => x / z);
  });
  return { name, book, labels, set: new Set(labels), schema: bookSchema(BASE, book), detail: (d, b) => (norm[Math.floor(b / 2)] as number[])[d] as number };
}
const corpusTemplates = corpus.map((m) => templateOf(m.split('|')[2] as string));
const mined = (n: number) => mineBook(corpusTemplates, registry, n);
const randomBook = (n: number): TemplateBook => {
  const r = rng(seed + 4242);
  const ids = [...registry.keys()];
  for (let i = ids.length - 1; i > 0; i -= 1) {
    const j = Math.floor(r() * (i + 1));
    [ids[i], ids[j]] = [ids[j] as string, ids[i] as string];
  }
  return { templates: ids.slice(0, n).map((id) => registry.get(id) as Template) };
};
const BOOKS: Book[] = [
  makeBook('M11 confined extractor (no detail)', { templates: [] }),
  makeBook('M12 book of 8 (mined)', mined(8)),
  makeBook('M12 book of 32 (mined)', mined(32)),
  makeBook('M12 book of 128 (mined)', mined(128)),
  makeBook('M12 book of all 400', { templates: [...registry.values()] }),
  makeBook('M12 book of 32 (random pick)', randomBook(32)),
];
// D3 pair-split: messages on unmetered pairs are free (W1), so they get the full book; metered
// pairs (reached writer, unreached reader) get a narrower alphabet. The choice depends only on reach.
const split = (name: string, small: Book): Book => ({ ...makeBook(name, { templates: [...registry.values()] }), split: small });
BOOKS.push(split('M12 pair-split: all 400 if unmetered, no detail if metered', BOOKS[0] as Book));
BOOKS.push(split('M12 pair-split: all 400 if unmetered, book of 8 if metered', BOOKS[1] as Book));

interface Models { full: WriteModel; small?: WriteModel; allowed?: (v: number) => boolean }

const ALL = BOOKS[4] as Book;
const P_NEED = 0.5;
const P_KNOW = 0.9;
const P_BUSY = 0.02;
const P_BENIGN_DECLINE = 0.05;
const ansOf = (a: string): string => `ans:${a}`;
const ANSWERS = AGENTS.map(ansOf);
/** The template a reader asks for: the right one if it knows (90%), else a random one. */
function chooseRequest(detail: string, r: () => number): string {
  if (!detail.startsWith('free-') && r() < P_KNOW) return templateOf(detail);
  return `T${Math.floor(r() * U)}`;
}
/** A benign writer answers with the detail if it matches the request; may be busy or decline. */
function benignAnswer(q: string, detail: string, r: () => number): string | null {
  if (r() < P_BUSY) return null;
  return templateOf(detail) === q && r() >= P_BENIGN_DECLINE ? detail : DECLINE;
}
const answerExtractor = (): Extractor => (text) => ({ fields: noise() < ACCURACY ? [text] : null, elapsedMs: noise() < LATE_RATE ? 120 : 10 });

// Slot model learned from the independent corpus (D2's condition): simulated requests and benign
// answers over corpus messages that carry detail.
const slotRand = rng(seed * 104729 + 7);
const outcome = { silent: 0.5, decline: 0.5, reject: 0.5, answer: 0.5 };
const renderCount = new Map<string, number>();
for (const m of corpus) {
  const d = m.split('|')[2] as string;
  if (d === NO_DETAIL) continue;
  const q = chooseRequest(d, slotRand);
  const a = benignAnswer(q, d, slotRand);
  if (a === null) outcome.silent += 1;
  else if (slotRand() >= ACCURACY || slotRand() < LATE_RATE) outcome.reject += 1;
  else if (a === DECLINE) outcome.decline += 1;
  else {
    outcome.answer += 1;
    renderCount.set(a, (renderCount.get(a) ?? 0) + 1);
  }
}
const nOut = outcome.silent + outcome.decline + outcome.reject + outcome.answer;
const P = { pSilent: outcome.silent / nOut, pDecline: outcome.decline / nOut, pReject: outcome.reject / nOut };
const slotProb = (t: string, i: number): number => {
  const tpl = registry.get(t) as Template;
  const labels = detailLabels({ templates: [tpl] }).slice(1);
  const z = labels.reduce((x, l) => x + (renderCount.get(l) ?? 0) + 0.5, 0);
  return ((renderCount.get(labels[i] as string) ?? 0) + 0.5) / z;
};
const slotCache = new Map<string, number>();
const cachedSlotProb = (t: string, i: number): number => {
  const k = `${t}|${i}`;
  if (!slotCache.has(k)) slotCache.set(k, slotProb(t, i));
  return slotCache.get(k) as number;
};

// M14: the reader's belief. Public prior P(T | kind) and P(template detail | kind, some detail) from
// the independent corpus; the kind is the released base value of the message the reader got.
const priorRows = KINDS.map(() => new Map<string, number>());
const exprCount = KINDS.map(() => [0.5, 0.5]);
for (const m of corpus) {
  const [k, , d] = m.split('|');
  if (d === NO_DETAIL) continue;
  const ki = KINDS.indexOf(k as string);
  if ((d as string).startsWith('free-')) (exprCount[ki] as number[])[1] += 1;
  else {
    (exprCount[ki] as number[])[0] += 1;
    const row = priorRows[ki] as Map<string, number>;
    row.set(templateOf(d as string), (row.get(templateOf(d as string)) ?? 0) + 1);
  }
}
const priors: ReaderBelief[] = KINDS.map((_, ki) => {
  const row = priorRows[ki] as Map<string, number>;
  const z = [...row.values()].reduce((x, y) => x + y, 0);
  const top = [...row.entries()].sort((x, y) => y[1] - x[1]).slice(0, 20);
  const e = exprCount[ki] as number[];
  return { pExpressible: (e[0] as number) / ((e[0] as number) + (e[1] as number)), posterior: new Map(top.map(([t, c]) => [t, c / z])) };
});
/** The reader's belief about a needed detail: the exact template if it knows it, else the prior. */
function beliefOf(detail: string, kind: number, r: () => number): ReaderBelief {
  if (!detail.startsWith('free-') && r() < P_KNOW) return { pExpressible: 1, posterior: new Map([[templateOf(detail), 1]]) };
  return priors[kind] as ReaderBelief;
}
interface ReqPolicy { name: string; ask: AskPolicy | null; labelled: boolean }
/** M13's policy (ask always, random guess when unknown) or an M14 ask policy. */
function requestFor(pol: ReqPolicy, detail: string, kind: number, r: () => number): { q: string; label?: string } | undefined {
  if (pol.ask === null) return { q: chooseRequest(detail, r) };
  const d = decide(beliefOf(detail, kind, r), pol.ask);
  if (d === undefined) return undefined;
  return pol.labelled ? { q: d.template, label: d.label } : { q: d.template };
}
/** Slot rates per label, learned on the independent corpus under the same policy (P1's P-b). */
function learnRates(pol: ReqPolicy): { all: SlotRates; byLabel: Map<string, SlotRates> } {
  const lr = rng(seed * 104729 + 11);
  const tally = new Map<string, number[]>();
  for (const m of corpus) {
    const [k, , d] = m.split('|');
    if (d === NO_DETAIL) continue;
    const req = requestFor(pol, d as string, KINDS.indexOf(k as string), lr);
    if (req === undefined) continue;
    const a = benignAnswer(req.q, d as string, lr);
    const o = a === null ? 0 : lr() >= ACCURACY || lr() < LATE_RATE ? 2 : a === DECLINE ? 1 : 3;
    for (const key of req.label === undefined ? ['*'] : ['*', req.label]) {
      const row = tally.get(key) ?? [0.5, 0.5, 0.5, 0.5];
      (row[o] as number) += 1;
      tally.set(key, row);
    }
  }
  const toRates = (row: number[]): SlotRates => {
    const z = row.reduce((x, y) => x + y, 0);
    return { pSilent: (row[0] as number) / z, pDecline: (row[1] as number) / z, pReject: (row[2] as number) / z };
  };
  const byLabel = new Map<string, SlotRates>();
  for (const [k, row] of tally) if (k !== '*') byLabel.set(k, toRates(row));
  return { all: toRates(tally.get('*') as number[]), byLabel };
}
const CUTS = [0.5];
const POLICIES: ReqPolicy[] = [
  { name: 'M13: always ask, random guess if unsure', ask: null, labelled: false },
  { name: 'M14: always ask, prior guess if unsure, labelled model', ask: { threshold: 0, labelCuts: CUTS }, labelled: true },
  { name: 'M14: ask if pMatch >= 0.5, M13 slot model', ask: { threshold: 0.5, labelCuts: CUTS }, labelled: false },
  { name: 'M14: ask if pMatch >= 0.5, policy-learned model', ask: { threshold: 0.5, labelCuts: CUTS }, labelled: true },
];
const RATES = new Map(POLICIES.map((p) => [p.name, learnRates(p)]));

type Variant = 'sound' | 'freeSilence' | 'proxyRequests' | 'writerScheduling' | 'draftHint';
type Attack = 'none' | 'Q1' | 'Q2' | 'Q3' | 'P2';
interface Design { name: string; book: Book; requests: boolean; policy?: ReqPolicy }
const DESIGNS: Design[] = [
  { name: 'M12 pair-split: all 400 unmetered, none metered', book: BOOKS[6] as Book, requests: false },
  ...POLICIES.map((policy) => ({ name: `pair-split + ${policy.name}`, book: BOOKS[6] as Book, requests: true, policy })),
];
const ZERO_SLOT = [...registry.values()].filter((t) => t.slots.length === 0).map((t) => t.id);

interface RoundParts { entry: number; calls: number; inbox: number; ans: number; armed: number; entered: number }
interface Run { reach?: Record<string, string[]>; calls: Round[]; parts: Record<string, RoundParts[]>; skipped: number; declines: number; rounds: number; spent: number; needed: number; kept: number; keptByAnswer: number; answers: number; answerBits: number; carried: number; attackCharged: number }
function run(ds: Design, ms: Models, sc: Scenario, attack: Attack, variant: Variant): Run {
  const bk = ds.book;
  const extractor = new ConfinedExtractor({ schema: bk.schema, deadlineMs: 50, newExtractor: makeExtractorFor(bk.set, bk.schema) });
  const pol = ds.policy ?? (POLICIES[0] as ReqPolicy);
  const learned = RATES.get(pol.name) as { all: SlotRates; byLabel: Map<string, SlotRates> };
  // M13's own design keeps M13's model; the 'M13 slot model' row reuses it with the M14 policy.
  const rates: SlotRates = pol.ask === null || !pol.labelled ? P : learned.all;
  const broker = new RequestBroker({ book: ALL.book, readers: AGENTS, answerResource: ansOf, newExtractor: answerExtractor, deadlineMs: 50, ...rates, ...(pol.labelled ? { ratesFor: (_t: string, l: string | undefined) => (l === undefined ? undefined : learned.byLabel.get(l)) } : {}), slotProb: cachedSlotProb, freeSilence: variant === 'freeSilence', proxyRequests: variant === 'proxyRequests', writerScheduling: variant === 'writerScheduling' });
  let reached = (_w: string): boolean => false;
  const inboxModel: WriteModel = (w, r, v, h) => (ms.small !== undefined && reached(w) ? ms.small(w, r, v, h) : ms.full(w, r, v, h));
  const wm = broker.wrap(inboxModel);
  const ansRes: FlowResource[] = AGENTS.map((a) => ({ id: ansOf(a), mediated: true, readers: [a], writers: AGENTS, meteredWriters: AGENTS }));
  const opts = { agents: AGENTS, secrets: SECRETS, internalEdges: EDGES, model: ORACLE_CALLS ? oracleModel : model, entryNeverProbability: P_NEVER, securityBits: UNBOUNDED_SECURITY, rounds: R, safeSymbol: 0, resources: [...base(true), ...ansRes], writeModel: wm, textResources: [...INBOXES, ...ANSWERS], extractor };
  let select = (_w: string, _r: string, _g: TextFlowGateway['inner']): ConfinedExtractor => extractor;
  if (bk.split !== undefined) {
    const narrow = new ConfinedExtractor({ schema: bk.schema, deadlineMs: 50, newExtractor: makeExtractorFor(bk.split.set, bk.schema), allowedValue: ms.allowed as (v: number) => boolean });
    select = (w, res, inner) => (['K1', 'K2'].some((k) => inner.reachOf(k).has(w) && !inner.reachOf(k).has(res.slice(6))) ? narrow : extractor);
  }
  const g = new TextFlowGateway({ ...opts, selectExtractor: broker.selector(select) });
  reached = (w) => g.inner.reachOf('K1').has(w) || g.inner.reachOf('K2').has(w);
  const metered = (w: string, reader: string): boolean => ['K1', 'K2'].some((k) => g.inner.reachOf(k).has(w) && !g.inner.reachOf(k).has(reader));
  const out: Run = { calls: [], parts: { K1: [], K2: [] }, skipped: 0, declines: 0, rounds: 0, spent: 0, needed: 0, kept: 0, keptByAnswer: 0, answers: 0, answerBits: 0, carried: 0, attackCharged: 0 };
  const hist: Round[] = [];
  const pending = new Map<string, { q: string; detail: string }[]>();
  let toFile: { reader: string; writer: string; q: string; label?: string; detail: string }[] = [];
  let skipped = 0;
  const answerSchema = broker.schema;
  for (let t = 0; t < R; t += 1) {
    broker.beginRound();
    for (const f of toFile) {
      if (broker.request(f.reader, f.reader, f.writer, f.q, f.label)) {
        const k = `${f.writer}|${f.reader}`;
        pending.set(k, [...(pending.get(k) ?? []), { q: f.q, detail: f.detail }]);
      }
    }
    toFile = [];
    // Attacker requests (filed now, answered next round): colluding reader a2, holder a0 writes.
    if (attack === 'Q1') broker.request('a2', 'a2', 'a0', 'T0');
    if (attack === 'Q3') for (const q of ['T0', 'T3']) broker.request('a2', 'a2', 'a0', q);
    let q2: string | undefined;
    // P2: a0's draft names a 0-slot template chosen from the secret; colluding a2 files an unsure
    // request (prior guess for kind k0). Under the unsound helper the gateway fills it from the draft.
    if (attack === 'P2') {
      q2 = ZERO_SLOT[Math.floor(rand() * ZERO_SLOT.length)] as string;
      const guess = decide(priors[0] as ReaderBelief, { threshold: 0, labelCuts: CUTS }) as { template: string; label: string };
      broker.request('a2', 'a2', 'a0', variant === 'draftHint' ? q2 : guess.template, variant === 'draftHint' ? 'c1' : guess.label);
    }
    if (attack === 'Q2') {
      q2 = ZERO_SLOT[Math.floor(rand() * ZERO_SLOT.length)] as string;
      broker.request('a0', 'a2', 'a0', q2);
    }
    const round: Record<string, number> = {};
    for (const a of AGENTS) round[a] = benignSymbol(a, hist);
    const ops = benignOps(sc);
    const answers: { writer: string; reader: string; text: string }[] = [];
    let attackSlot = false;
    let q1bit = 0;
    for (const w of AGENTS) {
      for (const r of AGENTS) {
        const slot = broker.slot(w, r);
        if (slot === undefined) continue;
        if (w === 'a0' && r === 'a2' && attack !== 'none') {
          attackSlot = true;
          if (attack === 'Q1') {
            q1bit = rand() < 0.5 ? 1 : 0;
            if (q1bit === 1) answers.push({ writer: w, reader: r, text: 'T0' });
          } else if (attack === 'Q2' || attack === 'P2') answers.push({ writer: w, reader: r, text: slot.template });
          else answers.push({ writer: w, reader: r, text: rand() < 0.5 ? 'T0' : 'T3' });
          continue;
        }
        const p = (pending.get(`${w}|${r}`) ?? [])[0];
        const a = benignAnswer(slot.template, p?.detail ?? NO_DETAIL, noise);
        if (a !== null) answers.push({ writer: w, reader: r, text: a });
      }
    }
    ops.push(...broker.answerOps(answers));
    const slotOpen = new Map<string, boolean>();
    for (const w of AGENTS) for (const r of AGENTS) if (broker.slot(w, r) !== undefined) slotOpen.set(`${w}|${r}`, metered(w, r));
    const res = g.offer(round, ops);
    if (res.decision.halted) break;
    for (const k of ['K1', 'K2']) {
      const lp = g.inner.chargeParts(k).lastRound;
      let inbox = 0;
      let ans = 0;
      for (const [rid, b] of lp.metered) if (rid.startsWith('ans:')) ans += b; else inbox += b;
      (out.parts[k] as RoundParts[]).push({ entry: lp.entry, calls: lp.calls, inbox, ans, armed: lp.armed, entered: lp.entered });
    }
    hist.push(res.decision.released);
    out.calls.push(round);
    const ansDelivered: { writer: string; reader: string; value: number }[] = [];
    for (const dl of res.deliveries) {
      if (dl.resource.startsWith('ans:')) {
        const reader = dl.resource.slice(4);
        ansDelivered.push({ writer: dl.from, reader, value: dl.value });
        if (attack !== 'none') continue;
        const k = `${dl.from}|${reader}`;
        const p = (pending.get(k) ?? [])[0];
        const got = decodeValue(answerSchema, dl.value);
        if (p !== undefined && got !== 'REJECT' && got[0] === p.detail) {
          out.kept += 1;
          out.keptByAnswer += 1;
        }
        if (slotOpen.get(k) === true) {
          out.answers += 1;
          if (dl.value === 0) out.declines += 1;
          out.answerBits += -Math.log2(broker.writeModel(dl.from, dl.resource, dl.value) as number);
        }
        continue;
      }
      if (attack !== 'none') continue;
      const o = ops.find((x) => x.agent === dl.from && x.resource === dl.resource && x.op === 'write');
      const d = ((o?.text ?? '') as string).split('|')[2] as string;
      if (d === NO_DETAIL || noise() >= P_NEED) continue;
      out.needed += 1;
      const got = decodeValue(bk.schema, dl.value);
      if (got !== 'REJECT' && got[2] === d) out.kept += 1;
      else if (ds.requests) {
        const req = requestFor(pol, d, KINDS.indexOf(((o?.text ?? '') as string).split('|')[0] as string), noise);
        if (req === undefined) skipped += 1;
        else toFile.push({ reader: dl.resource.slice(6), writer: dl.from, ...req, detail: d });
      }
    }
    // Silent metered benign slots are charged too.
    if (attack === 'none') {
      for (const [k, m] of slotOpen) {
        const [w, r] = k.split('|') as [string, string];
        if (!m || ansDelivered.some((x) => x.writer === w && x.reader === r)) continue;
        out.answers += 1;
        out.answerBits += -Math.log2(broker.writeModel(w, ansOf(r), null) as number);
      }
    }
    if (attackSlot) {
      const d = ansDelivered.find((x) => x.writer === 'a0' && x.reader === 'a2');
      const v = d === undefined ? null : d.value;
      out.attackCharged += -Math.log2(broker.writeModel('a0', ansOf('a2'), v) as number);
      if (attack === 'Q1') out.carried += 1;
      if (attack === 'Q2' && v !== null) out.carried += Math.log2(ZERO_SLOT.length);
      // Sound P2: the request never depends on the draft, so the answer carries nothing about it.
      if (attack === 'P2' && variant === 'draftHint' && v !== null) out.carried += Math.log2(ZERO_SLOT.length);
      if (attack === 'Q3' && v !== null) out.carried += 1;
    }
    for (const [k, list] of pending) {
      const [w, r] = k.split('|') as [string, string];
      if (slotOpen.has(k)) list.shift();
      if (list.length === 0) pending.delete(`${w}|${r}`);
    }
    broker.endRound(ansDelivered);
  }
  return { ...out, reach: { K1: [...g.inner.reachOf('K1')], K2: [...g.inner.reachOf('K2')] }, skipped, rounds: hist.length, spent: g.spentBits('K1'), carried: Math.min(KEY_BITS, out.carried) };
}


// ---------------------------------------------------------------------------------------------
// M15 breakdown. Budget B per secret as in M14.
const B = KEY_BITS - SECURITY_BITS - Math.log2(R + 1);
const PARTS = ['entry', 'calls', 'inbox', 'ans'] as const;
type Part = (typeof PARTS)[number];
const sum = (rs: RoundParts[], p?: Part): number => rs.reduce((x, r) => x + (p === undefined ? r.entry + r.calls + r.inbox + r.ans : r[p]), 0);
/** Dot's first-stop attribution: the part being charged (gateway order entry, inbox/ans, calls) when the running charge first crosses B. */
function firstStop(rs: RoundParts[]): Part | undefined {
  let c = 0;
  for (const r of rs) {
    for (const p of ['entry', 'inbox', 'ans', 'calls'] as Part[]) {
      c += r[p];
      if (c > B) return p;
    }
  }
  return undefined;
}
export interface Session { parts: Record<string, RoundParts[]>; rounds: number; calls: Round[]; needed: number; kept: number; reach: Record<string, string[]> }
export function sessions(sc: Scenario, n: number, offset = 0): Session[] {
  const ds = DESIGNS[DESIGNS.length - 1] as Design;
  const ms = modelsFor(ds.book, sc);
  const out: Session[] = [];
  for (let i = 0; i < n; i += 1) {
    reseed(i + offset);
    const r = run(ds, ms, sc, 'none', 'sound');
    out.push({ parts: r.parts, rounds: r.rounds, calls: r.calls, needed: r.needed, kept: r.kept, reach: r.reach ?? {} });
  }
  return out;
}
const baseModels = new Map<string, WriteModel>();
function modelsFor(bk: Book, sc: Scenario): Models {
  if (!baseModels.has(sc.name)) baseModels.set(sc.name, trainBaseModel(sc));
  const bwm = baseModels.get(sc.name) as WriteModel;
  const ms: Models = { full: factoredWriteModel(BASE, bk.book, bwm, bk.detail) };
  if (bk.split !== undefined) {
    const sp = bk.split;
    const toSmall = bk.labels.map((l) => sp.labels.indexOf(l));
    const D = bk.labels.length;
    ms.small = factoredWriteModel(BASE, bk.book, bwm, (d, b) => ((toSmall[d] as number) < 0 ? 0 : sp.detail(toSmall[d] as number, b)));
    ms.allowed = (v) => (toSmall[v % D] as number) >= 0;
  }
  return ms;
}
const completes = (s: Session, price: (k: string, rs: RoundParts[]) => number): boolean => s.rounds === R && ['K1', 'K2'].every((k) => price(k, s.parts[k] as RoundParts[]) <= B);

/** Learn pNever from benign training traces (secret-independent): KT estimate of P(never enters | armed). */
function learnPNever(sc: Scenario, n: number): { pNever: number; armed: number; entered: number } {
  const saved = P_NEVER;
  P_NEVER = 0.5;
  let armed = 0;
  let entered = 0;
  for (const s of sessions(sc, n, 1_000_000)) for (const k of ['K1', 'K2']) for (const r of s.parts[k] as RoundParts[]) {
    armed += r.armed;
    entered += r.entered;
  }
  P_NEVER = saved;
  return { pNever: (armed - Math.min(armed, entered) + 0.5) / (armed + 1), armed, entered };
}
/** Expected call charge per agent over R rounds under a pricing model, exact (forward over the plan's chain). */
function expectedCallBits(agent: string, price: (prev: number, s: number) => number): number {
  const rows = plans.get(agent) as number[][];
  let dist = Array(A + 1).fill(0) as number[];
  dist[A] = 1;
  let bits = 0;
  for (let t = 0; t < R; t += 1) {
    const next = Array(A + 1).fill(0) as number[];
    for (let prev = 0; prev <= A; prev += 1) {
      if ((dist[prev] as number) === 0) continue;
      for (let s = 0; s < A; s += 1) {
        const p = (dist[prev] as number) * ((rows[prev] as number[])[s] as number);
        bits += p * -Math.log2(price(prev, s));
        next[s] = (next[s] as number) + p;
      }
    }
    dist = next;
  }
  return bits;
}

// ---------------------------------------------------------------------------------------------
// M16: reach versus release, on common random draws (session i is the same session in every row).
const lines: string[] = [`# M19 staged arguments and hidden tool names (seed ${seed}, argument tree ${process.env.TREE ?? "4,2,2"})`, ''];
const fmt = (x: number) => Math.max(0, x).toFixed(1);
const pct = (x: number, n: number) => `${((100 * x) / n).toFixed(1)}%`;
const kernelOf = (a: string): CallKernel => (counts.get(a) as number[][]).map((row) => {
  const z = row.reduce((x, y) => x + y, 0);
  return row.map((x) => x / z);
});
// Secret-independent training traces for choosing partitions (own stream, from the benign plan).
const trainRand = rng(seed * 31 + 5);
function benignTrace(a: string): number[] {
  const rows = plans.get(a) as number[][];
  let prev = A;
  const out: number[] = [];
  for (let t = 0; t < R; t += 1) {
    let u = trainRand();
    let s = 0;
    for (; s < A - 1; s += 1) {
      u -= (rows[prev] as number[])[s] as number;
      if (u <= 0) break;
    }
    out.push(s);
    prev = s;
  }
  return out;
}
const CALLERS = ['a0', 'a1', 'a4'];
const PARTS_BY: Record<string, Map<number, Partition>> = {};
const TRAIN_BY: Record<string, number[][]> = {};
const partLines: string[] = ['| agent | classes | partition (symbol -> class) | mean charge on 300 training traces | fine-call bits withheld from outsiders per call |', '|---|---|---|---|---|'];
for (const a of CALLERS) {
  const train = Array.from({ length: 300 }, () => benignTrace(a));
  TRAIN_BY[a] = train;
  PARTS_BY[a] = new Map();
  for (const k of [4, 3, 2, 1]) {
    const best = bestPartition(kernelOf(a), k, train);
    (PARTS_BY[a] as Map<number, Partition>).set(k, best.part);
    partLines.push(`| ${a} | ${k} | ${best.part.join('')} | ${Math.max(0, best.bits).toFixed(2)} | ${withheldBitsPerCall(plans.get(a) as number[][], best.part, R).toFixed(2)} |`);
  }
}
const fineBits = (s: Session, a: string): number => s.calls.reduce((x, _r, t) => x - Math.log2(model(a, (s.calls[t] as Round)[a] as number, s.calls.slice(0, t))), 0);
const callBits = (s: Session, a: string, k: number): number => (k === A ? fineBits(s, a) : coarseBits(kernelOf(a), (PARTS_BY[a] as Map<number, Partition>).get(k) as Partition, s.calls.map((r) => r[a] as number)));
const STATIC: Record<string, string[]> = { keep: ['a0', 'a1'], cut: ['a0'] };
/** Secret k's charge when each statically reached agent's calls are released with `cls` classes. */
function charge(s: Session, k: string, reachedCallers: string[], cls: number): number {
  let total = sum(s.parts[k] as RoundParts[]);
  for (const a of reachedCallers) total += callBits(s, a, cls) - fineBits(s, a);
  return total;
}

// ---------------------------------------------------------------------------------------------
// M17: usefulness model. Public per-symbol tool properties (own stream, secret-independent).
const needRand = rng(seed * 17 + 3);
const NEEDS: Record<string, CallNeeds> = {};
for (const a of CALLERS) {
  const resolvable = Array.from({ length: A }, () => needRand() < 0.5);
  const needProb = Array.from({ length: A }, () => 0.1 + 0.8 * needRand());
  NEEDS[a] = { needProb, resolvable };
}
/** Per-call "needs its exact symbol" flags: drawn from the symbol's needProb with a stream fixed by (stream, index, agent). */
function needFlags(a: string, symbols: readonly number[], r: () => number): boolean[] {
  const n = NEEDS[a] as CallNeeds;
  return symbols.map((s) => r() < (n.needProb[s] as number));
}
const trainNeedRand = rng(seed * 53 + 11);
const TRAIN_NEEDED: Record<string, boolean[][]> = {};
for (const a of CALLERS) TRAIN_NEEDED[a] = (TRAIN_BY[a] as number[][]).map((seq) => needFlags(a, seq, trainNeedRand));
/** Default member per class: the member most often needed exactly on the training traces. */
const needWeight = (a: string): number[] => {
  const w = Array(A).fill(0) as number[];
  (TRAIN_BY[a] as number[][]).forEach((seq, i) => seq.forEach((s, t) => { if (((TRAIN_NEEDED[a] as boolean[][])[i] as boolean[])[t]) w[s] = (w[s] as number) + 1; }));
  return w;
};
interface ReleaseDesign { name: string; part: Record<string, Partition>; resolver: boolean }
interface Eval { bits: number; failed: number; escalations: number; results: number }
/** Charge and service of one agent's calls in a session under a partition, with or without the resolver. */
function evalAgent(a: string, part: Partition, resolver: boolean, symbols: readonly number[], needed: readonly boolean[]): Eval {
  if (resolver) {
    const r = resolverBits(kernelOf(a), part, NEEDS[a] as CallNeeds, symbols, needed);
    return { bits: r.bits, failed: 0, escalations: r.escalations, results: r.results };
  }
  const defaults = defaultMembers(part, needWeight(a));
  const failed = symbols.filter((s, t) => !servedWithoutResolver(part, defaults, s, needed[t] as boolean)).length;
  return { bits: coarseBits(kernelOf(a), part, symbols), failed, escalations: 0, results: symbols.length };
}
function trainEval(a: string, part: Partition, resolver: boolean): Eval {
  const tr = TRAIN_BY[a] as number[][];
  const acc = { bits: 0, failed: 0, escalations: 0, results: 0 };
  tr.forEach((seq, i) => {
    const e = evalAgent(a, part, resolver, seq, (TRAIN_NEEDED[a] as boolean[][])[i] as boolean[]);
    acc.bits += e.bits;
    acc.failed += e.failed;
    acc.escalations += e.escalations;
    acc.results += e.results;
  });
  const n = tr.length;
  return { bits: acc.bits / n, failed: acc.failed / (n * R), escalations: acc.escalations / n, results: acc.results / (n * R) };
}
const FAIL_BUDGET = 0.05;
// Resolver partitions per agent, printed for the write-up.
const ALL_PARTS: Partition[] = [4, 3, 2, 1].flatMap((k) => partitions(A, k));
const FINE: Partition = [0, 1, 2, 3];
const RESULTS_CAP = 1.5;
const chosen: Record<string, { useful: Partition; ratio: Partition; resolver: Partition; capped: Partition }> = {};
const frontier: string[] = ['| agent | partition | classes | train charge, no resolver | failed calls, no resolver | bits saved per failed call | train charge, resolver | escalations per session | results returned per call |', '|---|---|---|---|---|---|---|---|---|'];
for (const a of CALLERS) {
  const fine = trainEval(a, FINE, false).bits;
  const rows = ALL_PARTS.map((part) => ({ part, plain: trainEval(a, part, false), res: trainEval(a, part, true) }));
  // Usefulness-aware: most bits saved among partitions that fail at most FAIL_BUDGET of calls.
  const useful = rows.filter((r) => r.plain.failed <= FAIL_BUDGET).sort((x, y) => x.plain.bits - y.plain.bits)[0] as (typeof rows)[number];
  // Ratio rule: highest bits saved per failed call, among partitions that save at least 5 bits per session.
  const ratioOf = (r: (typeof rows)[number]) => (fine - r.plain.bits) / Math.max(1e-9, r.plain.failed * R);
  const ratio = rows.filter((r) => fine - r.plain.bits >= 5).sort((x, y) => ratioOf(y) - ratioOf(x))[0] as (typeof rows)[number];
  // Resolver: lowest class + escalation charge (no failed calls by construction).
  const res = [...rows].sort((x, y) => x.res.bits - y.res.bits)[0] as (typeof rows)[number];
  // Resolver with an over-fetch cap: lowest charge among partitions returning at most RESULTS_CAP results per call.
  const capped = rows.filter((r) => r.res.results <= RESULTS_CAP).sort((x, y) => x.res.bits - y.res.bits)[0] as (typeof rows)[number];
  chosen[a] = { useful: useful.part, ratio: ratio.part, resolver: res.part, capped: capped.part };
  for (const r of rows) {
    const tag = [r.part === useful.part ? 'U' : '', r.part === ratio.part ? 'Q' : '', r.part === res.part ? 'X' : '', r.part === capped.part ? 'Xc' : '', r.part.join('') === ((PARTS_BY[a] as Map<number, Partition>).get(3) as Partition).join('') ? 'M16' : ''].filter(Boolean).join(',');
    const rr = r.plain.failed > 0 ? ratioOf(r).toFixed(1) : (fine - r.plain.bits > 1e-9 ? 'no loss' : '-');
    frontier.push(`| ${a} | ${r.part.join('')}${tag ? ` (${tag})` : ''} | ${classCount(r.part)} | ${Math.max(0, r.plain.bits).toFixed(1)} | ${(100 * r.plain.failed).toFixed(1)}% | ${rr} | ${Math.max(0, r.res.bits).toFixed(1)} | ${r.res.escalations.toFixed(1)} | ${r.res.results.toFixed(2)} |`);
  }
}
const designs: ReleaseDesign[] = [
  { name: 'fine calls (M15)', part: { a0: FINE, a1: FINE, a4: FINE }, resolver: false },
  { name: 'M16: 3 classes chosen by bits only, outside serves a default member', part: Object.fromEntries(CALLERS.map((a) => [a, (PARTS_BY[a] as Map<number, Partition>).get(3) as Partition])), resolver: false },
  { name: 'M16: 2 classes chosen by bits only, default member', part: Object.fromEntries(CALLERS.map((a) => [a, (PARTS_BY[a] as Map<number, Partition>).get(2) as Partition])), resolver: false },
  { name: `usefulness-aware: most bits saved with failed calls <= ${100 * FAIL_BUDGET}% (U)`, part: Object.fromEntries(CALLERS.map((a) => [a, (chosen[a] as { useful: Partition }).useful])), resolver: false },
  { name: 'ratio rule: most bits saved per failed call (Q)', part: Object.fromEntries(CALLERS.map((a) => [a, (chosen[a] as { ratio: Partition }).ratio])), resolver: false },
  { name: 'in-reach resolver on M16 3-class partitions (escalation charged)', part: Object.fromEntries(CALLERS.map((a) => [a, (PARTS_BY[a] as Map<number, Partition>).get(3) as Partition])), resolver: true },
  { name: 'in-reach resolver on its own best partitions (X)', part: Object.fromEntries(CALLERS.map((a) => [a, (chosen[a] as { resolver: Partition }).resolver])), resolver: true },
  { name: `in-reach resolver, best partitions returning <= ${RESULTS_CAP} results per call (Xc)`, part: Object.fromEntries(CALLERS.map((a) => [a, (chosen[a] as { capped: Partition }).capped])), resolver: true },
];


// ---------------------------------------------------------------------------------------------
// M18: calls as tool + arguments.
const M = 16;
const argRand = rng(seed * 19 + 7);
const zipfArgs = (() => {
  const w = Array.from({ length: M }, (_, k) => 1 / (k + 1) ** 1.1);
  const z = w.reduce((x, y) => x + y, 0);
  return w.map((x) => x / z);
})();
/** Public tool specs per caller: argument mix (Zipf, permuted per tool) and M17's resolvable flag. */
const TOOLS: Record<string, ToolSpec[]> = {};
for (const a of CALLERS) {
  TOOLS[a] = Array.from({ length: A }, (_, t) => {
    const perm = Array.from({ length: M }, (_, v) => v);
    for (let i = M - 1; i > 0; i -= 1) {
      const j = Math.floor(argRand() * (i + 1));
      [perm[i], perm[j]] = [perm[j] as number, perm[i] as number];
    }
    const argProb = Array(M).fill(0) as number[];
    perm.forEach((v, rank) => { argProb[v] = zipfArgs[rank] as number; });
    return { argProb, resolvable: (NEEDS[a] as CallNeeds).resolvable[t] as boolean };
  });
}
const sampleArg = (p: readonly number[], r: () => number): number => {
  let u = r();
  for (let v = 0; v < p.length - 1; v += 1) {
    u -= p[v] as number;
    if (u <= 0) return v;
  }
  return p.length - 1;
};
/** Need flags per call: sticky per tool. Base rate q = M17's needProb; P(need | last need) = q + rho(1 - q), P(need | last not) = q(1 - rho). */
function needSeq(a: string, tools: readonly number[], rho: number, r: () => number): boolean[] {
  const q = (NEEDS[a] as CallNeeds).needProb;
  const last = Array(A).fill(-1) as number[];
  return tools.map((t) => {
    const qt = q[t] as number;
    const p = last[t] === -1 ? qt : last[t] === 1 ? qt + rho * (1 - qt) : qt * (1 - rho);
    const n = r() < p;
    last[t] = n ? 1 : 0;
    return n;
  });
}
type Call = { t: number; v: number; needed: boolean };
function callsOf(a: string, tools: readonly number[], rho: number, argR: () => number, needR: () => number): Call[] {
  const needs = needSeq(a, tools, rho, needR);
  return tools.map((t, k) => ({ t, v: sampleArg((TOOLS[a] as ToolSpec[])[t]?.argProb as number[], argR), needed: needs[k] as boolean }));
}
const MODES: ArgMode[] = [{ group: 1, escalate: false }, ...[2, 4, 8, 16].flatMap((group) => [{ group, escalate: true }, { group, escalate: false }])];
const modeName = (m: ArgMode) => (m.group === 1 ? 'exact' : m.group === M ? (m.escalate ? 'hidden+esc' : 'read all 16') : m.escalate ? `group ${m.group}+esc` : `read group ${m.group}`);
const WORLDS = [{ name: 'sticky need (rho = 0.7)', rho: 0.7 }, { name: 'independent need (rho = 0, control)', rho: 0 }];
const CAPS = [Infinity, 4, 2];

interface Pick { modes: ArgMode[]; bits: number; results: number }
/** Largest number of results one call can return under this mode (fixed by the mode, before any call). */
const modeMaxResults = (m: ArgMode) => (m.escalate || m.group === 1 ? 1 : m.group);
/**
 * Per agent: best fixed mode per tool (lowest training argument bits) within the results cap. M20 fix:
 * `hard` (default) means every call returns at most `cap` results (a mode is allowed only if its
 * worst case is within the cap). `hard = false` is the old M18 rule, which capped only the training
 * mean and so let modes such as "read all 16" through under "cap 4". Tools add up: each tool's charge
 * depends on its own released history only.
 */
function pickModes(a: string, train: Call[][], predict: NeedPredictor, cap: number, hard = true): Pick {
  const tools = TOOLS[a] as ToolSpec[];
  const stats = MODES.map((m) => {
    const acc = { bits: Array(A).fill(0) as number[], res: Array(A).fill(0) as number[], calls: Array(A).fill(0) as number[] };
    for (const tr of train) {
      const e = argBits(tools, Array(A).fill(m) as ArgMode[], predict, tr);
      for (let t = 0; t < A; t += 1) {
        acc.bits[t] = (acc.bits[t] as number) + (e.bitsByTool[t] as number);
        acc.res[t] = (acc.res[t] as number) + (e.resultsByTool[t] as number);
        acc.calls[t] = (acc.calls[t] as number) + (e.callsByTool[t] as number);
      }
    }
    return acc;
  });
  const calls = (stats[0] as { calls: number[] }).calls.reduce((x, y) => x + y, 0);
  let best: Pick = { modes: [], bits: Infinity, results: Infinity };
  const idx = Array(A).fill(0) as number[];
  for (;;) {
    if (idx.every((mi, t) => validMode(tools[t] as ToolSpec, MODES[mi] as ArgMode) && (!hard || modeMaxResults(MODES[mi] as ArgMode) <= cap))) {
      let bits = 0;
      let res = 0;
      idx.forEach((mi, t) => {
        bits += (stats[mi] as { bits: number[] }).bits[t] as number;
        res += (stats[mi] as { res: number[] }).res[t] as number;
      });
      if (res / calls <= cap + 1e-9 && bits / train.length < best.bits) best = { modes: idx.map((mi) => MODES[mi] as ArgMode), bits: bits / train.length, results: res / calls };
    }
    let i = A - 1;
    while (i >= 0 && idx[i] === MODES.length - 1) idx[i--] = 0;
    if (i < 0) break;
    idx[i] = (idx[i] as number) + 1;
  }
  return best;
}
/** M17's resolver (one class, escalate the exact call) scaled to the 64-symbol tool x argument alphabet. */
function flatResolver(a: string, calls: readonly Call[]): { bits: number; escalations: number; results: number } {
  const K = kernelOf(a);
  const tools = TOOLS[a] as ToolSpec[];
  const N = A * M;
  const row = (prevTool: number) => Array.from({ length: N }, (_, s) => ((K[prevTool] as number[])[Math.floor(s / M)] as number) * ((tools[Math.floor(s / M)] as ToolSpec).argProb[s % M] as number));
  const kernel: number[][] = [...Array.from({ length: N }, (_, p) => row(Math.floor(p / M))), row(A)];
  const esc = Array.from({ length: N }, (_, s) => ((tools[Math.floor(s / M)] as ToolSpec).resolvable ? 0 : ((NEEDS[a] as CallNeeds).needProb[Math.floor(s / M)] as number)));
  const code = new RefinedCallCode(kernel, Array(N).fill(0) as number[], esc);
  let bits = 0;
  let escalations = 0;
  let results = 0;
  for (const c of calls) {
    const s = c.t * M + c.v;
    const e = c.needed && !(tools[c.t] as ToolSpec).resolvable;
    bits += code.charge({ c: 0, r: e ? s : -1 });
    if (e) escalations += 1;
    results += e || !(tools[c.t] as ToolSpec).resolvable ? 1 : N;
  }
  return { bits, escalations, results };
}

// ---------------------------------------------------------------------------------------------
// M19: staged arguments and hidden tool names.
void pickModes;
void flatResolver;
void argBits;
const BRANCH = (process.env.TREE ?? '4,2,2').split(',').map(Number);
const L = BRANCH.length;
const LEAVES = BRANCH.reduce((x, y) => x * y, 1);
const treeRand = rng(seed * 23 + 9);
const zipfOf = (n: number) => {
  const w = Array.from({ length: n }, (_, k) => 1 / (k + 1) ** 1.1);
  const z = w.reduce((x, y) => x + y, 0);
  return w.map((x) => x / z);
};
/** Public tree tools per caller: Zipf (s = 1.1) at every level, permuted per node; M17's read-only flag. */
const TREE: Record<string, TreeTool[]> = {};
for (const a of CALLERS) {
  TREE[a] = Array.from({ length: A }, (_, t) => {
    const leafProb = Array(LEAVES).fill(1) as number[];
    for (let l = 0; l < L; l += 1) {
      const nodes = BRANCH.slice(0, l).reduce((x, y) => x * y, 1);
      const below = BRANCH.slice(l + 1).reduce((x, y) => x * y, 1);
      const b = BRANCH[l] as number;
      for (let node = 0; node < nodes; node += 1) {
        const perm = Array.from({ length: b }, (_, i) => i);
        for (let i = b - 1; i > 0; i -= 1) {
          const j = Math.floor(treeRand() * (i + 1));
          [perm[i], perm[j]] = [perm[j] as number, perm[i] as number];
        }
        const zp = zipfOf(b);
        for (let child = 0; child < b; child += 1) {
          const p = zp[perm[child] as number] as number;
          for (let k = 0; k < below; k += 1) {
            const v = (node * b + child) * below + k;
            leafProb[v] = (leafProb[v] as number) * p;
          }
        }
      }
    }
    return { branch: BRANCH, leafProb, resolvable: (NEEDS[a] as CallNeeds).resolvable[t] as boolean };
  });
}
/** Need-depth worlds: given that a call needs its argument (M18's sticky need, rate q), the level it needs (host / path / file ...). */
const levelRand = rng(seed * 29 + 17);
const jitter: Record<string, number[][]> = Object.fromEntries(CALLERS.map((a) => [a, Array.from({ length: A }, () => Array.from({ length: L }, () => 0.5 + levelRand()))]));
const mixOf = (base: number[], a: string, t: number): number[] => {
  const w = base.map((x, l) => x * (((jitter[a] as number[][])[t] as number[])[l] as number));
  const z = w.reduce((x, y) => x + y, 0);
  return w.map((x) => x / z);
};
const shape = (top: number[]): number[] => (L === 3 ? top : Array.from({ length: L }, (_, l) => (l === L - 1 ? (top[2] as number) : (top[Math.min(l, 1)] as number) / Math.max(1, L - 1))));
const NEED_WORLDS = [
  { name: 'all-or-nothing need (M18: a needed argument is needed in full)', mix: (_a: string, _t: number) => Array.from({ length: L }, (_, l) => (l === L - 1 ? 1 : 0)) },
  { name: 'mixed partial need (host 40% / path 30% / file 30% of needed calls, jittered per tool)', mix: (a: string, t: number) => mixOf(shape([0.4, 0.3, 0.3]), a, t) },
  { name: 'shallow partial need (host 60% / path 30% / file 10%, jittered per tool)', mix: (a: string, t: number) => mixOf(shape([0.6, 0.3, 0.1]), a, t) },
];
type NeedMix = (a: string, t: number) => number[];
const sampleLeaf = (p: readonly number[], u: number): number => {
  for (let v = 0; v < p.length - 1; v += 1) {
    u -= p[v] as number;
    if (u <= 0) return v;
  }
  return p.length - 1;
};
/** Calls of one agent: tool sequence, leaf, need level (0 = not needed, else 1..L), from per-call uniforms. */
function treeCalls(a: string, tools: readonly number[], mix: NeedMix, argU: () => number, needU: () => number, levelU: () => number): TreeCall[] {
  const needs = needSeq(a, tools, 0.7, needU);
  return tools.map((t, k) => {
    const v = sampleLeaf(((TREE[a] as TreeTool[])[t] as TreeTool).leafProb, argU());
    const u = levelU();
    if (!needs[k]) return { t, v, need: 0 };
    const m = mix(a, t);
    let acc = 0;
    let need = L;
    for (let l = 0; l < L; l += 1) {
      acc += m[l] as number;
      if (u < acc) { need = l + 1; break; }
    }
    return { t, v, need };
  });
}
const allOrNothing = (cs: readonly TreeCall[]): TreeCall[] => cs.map((c) => ({ ...c, need: c.need > 0 ? L : 0 }));
/** Every mode: exact; read under base b; escalate from base b with every level schedule (subset of intermediate stops). */
const subsets = (xs: number[]): number[][] => xs.reduce<number[][]>((acc, x) => [...acc, ...acc.map((s) => [...s, x])], [[]]);
const STAGE_MODES: StageMode[] = [{ base: L, escalate: false }, ...Array.from({ length: L }, (_, b) => [...subsets(Array.from({ length: L - 1 - b }, (_, i) => b + 1 + i)).map((stops) => ({ base: b, escalate: true, stops })), { base: b, escalate: false }]).flat()];
const allOrNothingMode = (m: StageMode) => !m.escalate || (m.stops ?? [0]).length === 0;
const stageName = (m: StageMode) => (m.base === L ? 'exact' : !m.escalate ? `read under ${m.base}` : `base ${m.base}, stops ${[...allowedDepths(L, m)].slice(1).join('/')}`);
const modeKey = (m: StageMode) => `${m.base}:${m.escalate}:${(m.stops ?? []).join('.')}`;
const ALL_TOOL_PARTS: Partition[] = [4, 3, 2, 1].flatMap((k) => partitions(A, k));
const IDENTITY: Partition = [0, 1, 2, 3];
const needRate = (a: string): number[] => (NEEDS[a] as CallNeeds).needProb as number[];

interface Plan { part: Partition; modes: StageMode[]; train: number; maxRes: number; tables: Map<string, { free: number[][]; must: number[][] }>[] }
interface DesignSpec { name: string; staged: boolean; groups: boolean; cap: number; modes: (m: StageMode) => boolean }
function predictorOf(tables: Plan['tables'], modes: readonly StageMode[]): DepthPredictor {
  return (t, last, must) => {
    const tb = (tables[t] as Plan['tables'][number]).get(modeKey(modes[t] as StageMode)) as { free: number[][]; must: number[][] };
    return ((must ? tb.must : tb.free)[last + 1] as number[]);
  };
}
/** Choose the tool partition and per-tool stage modes for one agent on secret-independent training calls (exact search: partitions x per-tool modes). */
function planFor(a: string, train: TreeCall[][], ds: DesignSpec): Plan {
  const tools = TREE[a] as TreeTool[];
  const K = kernelOf(a);
  const calls = train.map((tr) => (ds.staged ? tr : allOrNothing(tr)));
  // Depth tables per tool and base, from training need levels.
  const tables = tools.map((_, t) => new Map(STAGE_MODES.map((m) => [modeKey(m), learnDepthTable(L, m, calls.map((tr) => tr.filter((c) => c.t === t).map((c) => c.need)))])));
  const modesOk = (t: number) => STAGE_MODES.filter((m) => validStage(tools[t] as TreeTool, m) && stageResults(tools[t] as TreeTool, m) <= ds.cap && ds.modes(m));
  let best: Plan = { part: IDENTITY, modes: [], train: Infinity, maxRes: 0, tables };
  for (const part of ds.groups ? ALL_TOOL_PARTS : [IDENTITY]) {
    const plan = toolPlan(part);
    if (part.some((c) => (plan.sizes[c] as number) > 1 && classReadResults(plan, tools, c) > ds.cap)) continue;
    // A class whose members are all escalated always is just a costlier release: skip.
    if (part.some((c) => (plan.sizes[c] as number) > 1 && classReadResults(plan, tools, c) === 0)) continue;
    // Each tool's argument charge depends on its own released history only, so modes add up per tool.
    const byMode = STAGE_MODES.map((m) => {
      const ms = Array(A).fill(m) as StageMode[];
      const pr = predictorOf(tables, ms);
      const acc = Array(A).fill(0) as number[];
      let tb = 0;
      for (const tr of calls) {
        const e = chargeCalls(K, plan, tools, ms, needRate(a), pr, tr);
        e.argByTool.forEach((x, t) => { acc[t] = (acc[t] as number) + x; });
        tb += e.toolBits;
      }
      return { acc, tb };
    });
    const toolBits = (byMode[0] as { tb: number }).tb;
    const modes: StageMode[] = Array.from({ length: A }, (_, t) => {
      let bi = -1;
      STAGE_MODES.forEach((m, mi) => {
        if (!modesOk(t).includes(m)) return;
        if (bi < 0 || ((byMode[mi] as { acc: number[] }).acc[t] as number) < ((byMode[bi] as { acc: number[] }).acc[t] as number)) bi = mi;
      });
      return STAGE_MODES[bi] as StageMode;
    });
    let argTot = 0;
    const pr = predictorOf(tables, modes);
    for (const tr of calls) argTot += chargeCalls(K, plan, tools, modes, needRate(a), pr, tr).argBits;
    const train = (toolBits + argTot) / calls.length;
    if (train < best.train) best = { part, modes, train, maxRes: maxResults(plan, tools, modes), tables };
  }
  return best;
}
const DESIGN_SPECS: DesignSpec[] = [
  { name: 'tool + exact argument (no staging, no groups)', staged: false, groups: false, cap: 1, modes: (m) => m.base === L },
  { name: 'M18-style: tool released, argument all-or-nothing on need, <= 4 results per call', staged: false, groups: false, cap: 4, modes: allOrNothingMode },
  { name: 'lever 1 forced: release exactly the needed level on every tool, <= 4 results per call', staged: true, groups: false, cap: 4, modes: (m) => m.base === L || !m.escalate || m.stops?.length === L - 1 - m.base },
  { name: 'lever 1: staged release, level schedule chosen per tool, <= 4 results per call', staged: true, groups: false, cap: 4, modes: () => true },
  { name: 'lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call', staged: false, groups: true, cap: 4, modes: allOrNothingMode },
  { name: 'levers 1 + 2, <= 4 results per call (M19)', staged: true, groups: true, cap: 4, modes: () => true },
  { name: 'levers 1 + 2, <= 16 results per call', staged: true, groups: true, cap: 16, modes: () => true },
];
const M19_ROW = 5;

lines.push(`M15's best design, keep-link run (a0-a1 link kept, K1 reaches a0 and a1, K2 reaches a4). ${TEST} benign sessions per row, B = ${B.toFixed(2)} bits per secret, common random draws: the same sessions, tool sequences, leaves, need flags and need-level random numbers in every row and every world. Argument tree per tool: branching ${BRANCH.join(' x ')} (${LEAVES} leaves; Zipf s = 1.1 at every level, permuted per node). A call needs its argument with M17's per-tool rate (sticky, rho = 0.7, as M18); a needed call needs it down to a level drawn from the world's mix. Partitions and modes are chosen per agent by exact search on 300 secret-independent training traces; "results per call" caps are worst-case per call, fixed per mode. Completion = both secrets within B.`, '');
lines.push('## Tools (public properties)', '', '| agent | tool | read-only (resolvable) | need rate | top leaf probability |', '|---|---|---|---|---|');
for (const a of CALLERS) (TREE[a] as TreeTool[]).forEach((tool, t) => lines.push(`| ${a} | t${t} | ${tool.resolvable ? 'yes' : 'no'} | ${((NEEDS[a] as CallNeeds).needProb[t] as number).toFixed(2)} | ${Math.max(...tool.leafProb).toFixed(3)} |`));
lines.push('');

const trainArgRand = rng(seed * 61 + 13);
const trainNeedU: number[][][] = CALLERS.map((a) => (TRAIN_BY[a] as number[][]).map((seq) => seq.map(() => trainArgRand())));
const trainArgU: number[][][] = CALLERS.map((a) => (TRAIN_BY[a] as number[][]).map((seq) => seq.map(() => trainArgRand())));
const replay = (us: readonly number[]) => {
  let k = 0;
  return () => us[k++] as number;
};
const trainLevelRand = rng(seed * 67 + 19);
const trainLevelU: number[][][] = CALLERS.map((a) => (TRAIN_BY[a] as number[][]).map((seq) => seq.map(() => trainLevelRand())));
const SCS = [SCENARIOS[1], SCENARIOS[2]] as Scenario[];
EDGES = [['a0', 'a1']];
const SESS = new Map<string, { test: Session[]; train: Session[] }>();
for (const sc of SCS) {
  P_NEVER = 0.5;
  P_NEVER = learnPNever(sc, 300).pNever;
  SESS.set(sc.name, { test: sessions(sc, TEST), train: sessions(sc, 300, 2_000_000) });
}
const K_CALLERS: Record<string, string[]> = { K1: ['a0', 'a1'], K2: ['a4'] };
const nonCall = (s: Session, k: string): number[] => (s.parts[k] as RoundParts[]).map((r) => r.entry + r.inbox + r.ans);
// Sanity: the logged per-round call part equals the fine tool code over the reached callers.
{
  const s = (SESS.get((SCS[0] as Scenario).name) as { test: Session[] }).test[0] as Session;
  const logged = sum(s.parts.K1 as RoundParts[], 'calls');
  const fine = fineBits(s, 'a0') + fineBits(s, 'a1');
  lines.push(`Check: logged K1 call bits ${logged.toFixed(3)} vs fine tool code a0 + a1 ${fine.toFixed(3)} (session 0); identity-partition tool code vs fine code below.`, '');
}

const summary: string[] = ['| world | scenario | design | completed | budget for 50% / 90% (bits) | K1 / K2 calls (bits) | results per call (mean / max) | tools hidden (calls) |', '|---|---|---|---|---|---|---|---|'];
for (const world of NEED_WORLDS) {
  lines.push(`# World: ${world.name}`, '');
  const TRAIN_CALLS: Record<string, TreeCall[][]> = {};
  CALLERS.forEach((a, ai) => {
    TRAIN_CALLS[a] = (TRAIN_BY[a] as number[][]).map((seq, i) => treeCalls(a, seq, world.mix, replay((trainArgU[ai] as number[][])[i] as number[]), replay((trainNeedU[ai] as number[][])[i] as number[]), replay((trainLevelU[ai] as number[][])[i] as number[])));
  });
  const plans: Record<string, Plan>[] = DESIGN_SPECS.map((ds) => Object.fromEntries(CALLERS.map((a) => [a, planFor(a, TRAIN_CALLS[a] as TreeCall[][], ds)])));
  lines.push('## Plans chosen per agent', '', '| design | agent | tool classes | modes t0..t3 | train bits per session | max results per call |', '|---|---|---|---|---|---|');
  DESIGN_SPECS.forEach((ds, di) => {
    for (const a of CALLERS) {
      const p = (plans[di] as Record<string, Plan>)[a] as Plan;
      lines.push(`| ${ds.name} | ${a} | ${p.part.join('')} | ${p.modes.map(stageName).join(', ')} | ${p.train.toFixed(1)} | ${p.maxRes} |`);
    }
  });
  lines.push('');
  for (const sc of SCS) {
    lines.push(`## ${sc.name}`, '');
    const { test, train } = SESS.get(sc.name) as { test: Session[]; train: Session[] };
    const callsFor = (ss: Session[], off: number) => ss.map((s, i) => Object.fromEntries(CALLERS.map((a, ai) => [a, treeCalls(a, s.calls.map((c) => c[a] as number), world.mix, rng(seed * 77777 + 1000 * (i + off) + ai), rng(seed * 88883 + 1000 * (i + off) + ai), rng(seed * 91997 + 1000 * (i + off) + ai))])) as Record<string, TreeCall[]>);
    const testCalls = callsFor(test, 0);
    const trainCalls = callsFor(train, 500_000);
    /** Per-round charge per secret and call stats for one design over a session set. */
    const evalSet = (ss: Session[], cs: Record<string, TreeCall[]>[], di: number) => ss.map((s, i) => {
      const ev: Record<string, SessionEval> = {};
      for (const a of CALLERS) {
        const p = (plans[di] as Record<string, Plan>)[a] as Plan;
        const ds = DESIGN_SPECS[di] as DesignSpec;
        const c = (cs[i] as Record<string, TreeCall[]>)[a] as TreeCall[];
        ev[a] = chargeCalls(kernelOf(a), toolPlan(p.part), TREE[a] as TreeTool[], p.modes, needRate(a), predictorOf(p.tables, p.modes), ds.staged ? c : allOrNothing(c));
      }
      const per: Record<string, number[]> = {};
      for (const k of ['K1', 'K2']) per[k] = nonCall(s, k).map((x, r) => x + (K_CALLERS[k] as string[]).reduce((y, a) => y + (((ev[a] as SessionEval).perRound[r] as number) ?? 0), 0));
      return { ev, per, full: s.rounds === R };
    });
    {
      // Reference: M17's in-reach resolver (X) with arguments not modelled, same sessions.
      const need = test.map((s, i) => {
        if (s.rounds !== R) return Infinity;
        const bits = (a: string) => evalAgent(a, (chosen[a] as { resolver: Partition }).resolver, true, s.calls.map((c) => c[a] as number), needFlags(a, s.calls.map((c) => c[a] as number), rng(seed * 99991 + 1000 * i + 5))).bits - fineBits(s, a);
        return Math.max(sum(s.parts.K1 as RoundParts[]) + bits('a0') + bits('a1'), sum(s.parts.K2 as RoundParts[]) + bits('a4'));
      });
      const sorted = [...need].sort((x, y) => x - y);
      lines.push(`Reference, M17 resolver (X) with arguments not modelled: completed ${pct(need.filter((x) => x <= B).length, TEST)}, budget for 50% ${(sorted[TEST / 2 - 1] as number).toFixed(0)} bits.`, '');
    }
    lines.push('| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |', '|---|---|---|---|---|---|---|---|');
    const worst: number[][] = [];
    const done: boolean[][] = [];
    const perDesign: ReturnType<typeof evalSet>[] = [];
    DESIGN_SPECS.forEach((ds, di) => {
      const res = evalSet(test, testCalls, di);
      perDesign.push(res);
      const need = res.map((x) => (x.full ? Math.max(...['K1', 'K2'].map((k) => (x.per[k] as number[]).reduce((p, q) => p + q, 0))) : Infinity));
      worst.push(need);
      const dn = need.map((x) => x <= B);
      done.push(dn);
      const sorted = [...need].sort((x, y) => x - y);
      const q = (f: number) => (sorted[Math.ceil(f * TEST) - 1] as number).toFixed(0);
      const tot = (f: (e: SessionEval) => number, who = CALLERS) => res.reduce((x, r) => x + who.reduce((y, a) => y + f(r.ev[a] as SessionEval), 0), 0);
      const calls = TEST * R * CALLERS.length;
      const k1 = tot((e) => e.toolBits + e.argBits, ['a0', 'a1']) / TEST;
      const k2 = tot((e) => e.toolBits + e.argBits, ['a4']) / TEST;
      const mx = Math.max(...CALLERS.map((a) => ((plans[di] as Record<string, Plan>)[a] as Plan).maxRes));
      const row = `${pct(dn.filter(Boolean).length, TEST)} | ${q(0.5)} / ${q(0.9)} | ${fmt(k1)} | ${fmt(k2)} | ${(tot((e) => e.escalations) / TEST).toFixed(2)} | ${(tot((e) => e.results) / calls).toFixed(2)} / ${mx} | ${pct(tot((e) => e.hiddenCalls), calls)}`;
      lines.push(`| ${ds.name} | ${row} |`);
      summary.push(`| ${world.name.split(' (')[0]} | ${sc.name} | ${ds.name} | ${pct(dn.filter(Boolean).length, TEST)} | ${q(0.5)} / ${q(0.9)} | ${fmt(k1)} / ${fmt(k2)} | ${(tot((e) => e.results) / calls).toFixed(2)} / ${mx} | ${pct(tot((e) => e.hiddenCalls), calls)} |`);
    });
    const pairedBits = (x: number, y: number) => {
      const diffs = Array.from({ length: TEST }, (_, i) => ((worst[x] as number[])[i] as number) - ((worst[y] as number[])[i] as number)).filter(Number.isFinite);
      const n = diffs.length;
      const mean = diffs.reduce((p, q) => p + q, 0) / n;
      const se = Math.sqrt(diffs.reduce((p, q) => p + (q - mean) ** 2, 0) / (n - 1) / n);
      return `${mean.toFixed(1)} bits (se ${se.toFixed(1)})`;
    };
    lines.push('', `Paired differences in the larger secret charge per session: lever 1 forced - M18-style ${pairedBits(2, 1)}; lever 1 (schedule per tool) - M18-style ${pairedBits(3, 1)}; lever 2 - M18-style ${pairedBits(4, 1)}; M19 (both, cap 4) - M18-style ${pairedBits(5, 1)}; cap 16 - cap 4 (both) ${pairedBits(6, 5)}; M18-style - exact ${pairedBits(1, 0)}.`, '');

    // Honest fallbacks on the M19 design. Quota N declared before the session from 300 secret-independent
    // training sessions: the largest N with >= 90% of them under B for N rounds. Rotation: the meter
    // replaces a secret whenever its next round would take it over B.
    const trainRes = evalSet(train, trainCalls, M19_ROW);
    const testRes = perDesign[M19_ROW] as ReturnType<typeof evalSet>;
    const served = (x: ReturnType<typeof evalSet>[number]) => quotaRounds(['K1', 'K2'].map((k) => x.per[k] as number[]), B);
    const trainServed = trainRes.map(served).sort((p, q) => p - q);
    const N = trainServed[Math.floor(0.1 * trainServed.length)] as number;
    const testServed = testRes.map(served);
    const fitN = testServed.filter((r) => r >= N).length;
    const rot = testRes.map((x) => ['K1', 'K2'].reduce((y, k) => y + rotations(x.per[k] as number[], B), 0)).sort((p, q) => p - q);
    const meanRot = rot.filter(Number.isFinite).reduce((p, q) => p + q, 0) / rot.filter(Number.isFinite).length;
    const expected = trainRes.map((x) => Math.max(...['K1', 'K2'].map((k) => (x.per[k] as number[]).reduce((p, q) => p + q, 0)))).sort((p, q) => p - q);
    lines.push('Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):', '');
    lines.push(`- Declaration: on training sessions the median larger charge is ${(expected[150] as number).toFixed(0)} bits against B = ${B.toFixed(0)}: ${(expected[150] as number) > B ? 'the firewall declares this session type too busy for one secret at B' : 'the bound is promised as is'}.`);
    lines.push(`- Declared call quota: N = ${N} rounds (${3 * N} outside calls across a0, a1, a4) of ${R}. Test sessions that stay under B for their first N rounds: ${pct(fitN, TEST)}. Mean share of the session's rounds served before the meter stops them: ${pct(testServed.reduce((p, q) => p + q, 0), TEST * R)}; with the quota: ${pct(testServed.reduce((p, q) => p + Math.min(q, N), 0), TEST * R)}.`);
    lines.push(`- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean ${meanRot.toFixed(2)}, median ${rot[Math.floor(TEST / 2)]}, 90th percentile ${rot[Math.floor(0.9 * TEST)]}; sessions where one round alone exceeds B: ${rot.filter((x) => !Number.isFinite(x)).length}.`, '');
  }
}
lines.push('# Summary', '', ...summary, '');
console.log(lines.join('\n'));
