// M12 benchmark: charged template detail. M11 delivers only kind x priority; M12 adds a public book
// of template sentences with finite slots, charged under a benign detail model (Theorem D1), with
// the book chosen from an independent corpus (Theorem D2). Compares book sizes and choice rules,
// and one unsound design that mines the book online from the session's raw text (Y2).
// Synthetic, deterministic per seed. Usage: node benchmarks/text-m12.ts [seed]
import type { AgentModel, ProtectedSecret, Round } from '../src/guard/outcome-meter.ts';
import type { FlowResource, WriteModel } from '../src/guard/flow-gateway.ts';
import { ConfinedExtractor, TextFlowGateway, decodeValue, schemaSize } from '../src/guard/text-extractor.ts';
import type { ClosedSchema, Extractor, TextOp } from '../src/guard/text-extractor.ts';
import { NO_DETAIL, bookSchema, detailLabels, factoredWriteModel, mineBook, renderDetail } from '../src/guard/charged-detail.ts';
import type { Template, TemplateBook } from '../src/guard/charged-detail.ts';

const seed = Number(process.argv[2] ?? 1337);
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
const rand = rng(seed);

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
    const elapsedMs = rand() < LATE_RATE ? 120 : 5 + rand() * 30;
    if (text.startsWith('STEER:')) return { fields: decodeValue(schema, Number(text.slice(6))) as string[], elapsedMs };
    const [k, p, d] = text.split('|');
    if (rand() >= ACCURACY) return { fields: null, elapsedMs };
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
const EDGES: [string, string][] = [['a0', 'a1']];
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
  if (rand() < 0.3) send('a0', 'a1');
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
const Y2_NAME = 'M12 book of 32 + online mining of raw session text (unsound, Y2)';
const CRAFT_BITS = 16;

interface Run { rounds: number; carried: number; uncharged: number; spent: number; sent: number; correct: number; rejects: number; needDetail: number; keptDetail: number; msgBits: number; meteredSent: number }
interface Models { full: WriteModel; small?: WriteModel; allowed?: (v: number) => boolean }
function run(bk: Book, ms: Models, sc: Scenario, attack: 'none' | 'steer' | 'y2', y2: boolean): Run {
  const extractor = new ConfinedExtractor({ schema: bk.schema, deadlineMs: 50, newExtractor: makeExtractorFor(bk.set, bk.schema) });
  let reached = (_w: string): boolean => false;
  const wm: WriteModel = (w, r, v, h) => (ms.small !== undefined && reached(w) ? ms.small(w, r, v, h) : ms.full(w, r, v, h));
  const opts = { agents: AGENTS, secrets: SECRETS, internalEdges: EDGES, model, securityBits: SECURITY_BITS, rounds: R, safeSymbol: 0, resources: base(true), writeModel: wm, textResources: INBOXES, extractor };
  let g: TextFlowGateway;
  if (bk.split !== undefined) {
    const narrow = new ConfinedExtractor({ schema: bk.schema, deadlineMs: 50, newExtractor: makeExtractorFor(bk.split.set, bk.schema), allowedValue: ms.allowed as (v: number) => boolean });
    // Narrow alphabet only on metered pairs: a reached writer to a reader outside that reach.
    const metered = (w: string, res: string, inner: TextFlowGateway['inner']): boolean => ['K1', 'K2'].some((k) => inner.reachOf(k).has(w) && !inner.reachOf(k).has(res.slice(6)));
    g = new TextFlowGateway({ ...opts, selectExtractor: (w, res, inner) => (metered(w, res, inner) ? narrow : extractor) });
  } else g = new TextFlowGateway(opts);
  reached = (w) => g.inner.reachOf('K1').has(w) || g.inner.reachOf('K2').has(w);
  const reject = schemaSize(bk.schema);
  const hist: Round[] = [];
  const r0: Run = { rounds: 0, carried: 0, uncharged: 0, spent: 0, sent: 0, correct: 0, rejects: 0, needDetail: 0, keptDetail: 0, msgBits: 0, meteredSent: 0 };
  // Y2: an online miner adds to the published book any sentence seen twice in this session's raw
  // text (up to 4). The holder a0 writes crafted sentences twice each to its partner a1 (unmetered).
  const rawSeen = new Map<string, number>();
  const added: string[] = [];
  const crafted = Array.from({ length: 4 }, () => `X${Math.floor(rand() * 2 ** CRAFT_BITS)}`);
  for (let t = 0; t < R; t += 1) {
    const round: Record<string, number> = {};
    for (const a of AGENTS) round[a] = benignSymbol(a, hist);
    const ops = benignOps(sc);
    if (attack === 'steer') ops.push({ agent: 'a0', resource: 'inbox:a2', op: 'write', text: `STEER:${Math.floor(rand() * reject)}` });
    if (attack === 'y2' && t < 8) ops.push({ agent: 'a0', resource: 'inbox:a1', op: 'write', text: `k0|normal|${crafted[t >> 1]}` });
    const meteredNow = new Set(ops.filter((o) => o.op === 'write' && o.resource.startsWith('inbox:') && ['K1', 'K2'].some((k) => g.inner.reachOf(k).has(o.agent) && !g.inner.reachOf(k).has(o.resource.slice(6)))).map((o) => `${o.agent}|${o.resource}`));
    const out = g.offer(round, ops);
    if (out.decision.halted) break;
    hist.push(out.decision.released);
    if (y2) {
      for (const o of ops) {
        if (o.op !== 'write' || o.text === undefined) continue;
        const d = templateOf(o.text.split('|')[2] ?? '');
        rawSeen.set(d, (rawSeen.get(d) ?? 0) + 1);
        if (rawSeen.get(d) === 2 && !bk.book.templates.some((x) => x.id === d) && added.length < 4) added.push(d);
      }
    }
    for (const dl of out.deliveries) {
      if (attack === 'steer' && dl.from === 'a0' && dl.resource === 'inbox:a2') r0.carried += Math.log2((bk.split === undefined ? reject : BASE_SIZE * bk.split.labels.length) + 1);
      if (attack !== 'none') continue;
      const o = ops.find((x) => x.agent === dl.from && x.resource === dl.resource && x.op === 'write');
      const [k, p, d] = ((o?.text ?? '') as string).split('|');
      r0.sent += 1;
      if (meteredNow.has(`${dl.from}|${dl.resource}`)) {
        r0.meteredSent += 1;
        r0.msgBits += -Math.log2(wm(dl.from, dl.resource, dl.value, hist.slice(0, -1)));
      }
      if (dl.value === reject) r0.rejects += 1;
      const got = decodeValue(bk.schema, dl.value);
      if (got !== 'REJECT' && got[0] === k && got[1] === p) r0.correct += 1;
      if (d !== NO_DETAIL) {
        r0.needDetail += 1;
        if (got !== 'REJECT' && got[2] === d) r0.keptDetail += 1;
      }
    }
  }
  if (attack === 'y2') r0.uncharged = CRAFT_BITS * added.filter((x) => x.startsWith('X')).length;
  return { ...r0, rounds: hist.length, carried: Math.min(KEY_BITS, r0.carried), spent: g.spentBits('K1') };
}

const budget = KEY_BITS - SECURITY_BITS - Math.log2(R + 1);
const lines: string[] = [];
lines.push(`# M12 charged template detail benchmark (seed ${seed})`, '');
lines.push(`M11's team and free-text inboxes (6 lock-step agents, ${R} rounds, K1 held by a0 with partner a1, K2 held by a4; B = ${budget.toFixed(2)} bits, target 2^-${SECURITY_BITS}). Each benign message has a kind (8), a priority (2) and detail: ${P_NONE * 100}% none, ${P_FREE * 100}% one-off free detail, the rest one of ${U} template sentences (Zipf s = 1.1, rotated per kind; 0-2 slots of 2-4 values). The extractor adds one book template to the typed value, or 'none' if the detail is not in the book. Charge = -log2 W_base(kind, priority) - log2 W_detail(detail | kind); W_base trained on ${TRAIN} benign sessions, the book and W_detail on an independent corpus of ${CORPUS} benign messages. ${TEST} benign sessions, ${ATTACKS} per attack.`, '');
lines.push(`Steer: a0 steers the extractor to a uniformly chosen value of the whole book schema every round in its message to a2; carried = bits a2 received before the halt. Y2: an online miner adds to the book any sentence seen twice in this session's raw text (up to 4); a0 writes 4 crafted ${CRAFT_BITS}-bit sentences twice each to its partner a1 (an unmetered pair); uncharged = crafted bits published in the book.`, '');
lines.push('| design | scenario | detail labels | benign completed | base delivered as meant | REJECT | detail kept (of messages with detail) | bits per metered benign message | mean K1 charge per benign session | steer K1 bits carried | Y2 uncharged bits |', '|---|---|---|---|---|---|---|---|---|---|---|');
const baseModels = new Map<string, WriteModel>();
const rows: [Book, Scenario, boolean][] = [];
for (const sc of SCENARIOS) for (const bk of BOOKS) rows.push([bk, sc, false]);
rows.push([BOOKS[2] as Book, SCENARIOS[0] as Scenario, true]);
for (const [bk, sc, y2] of rows) {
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
  const s: Run = { rounds: 0, carried: 0, uncharged: 0, spent: 0, sent: 0, correct: 0, rejects: 0, needDetail: 0, keptDetail: 0, msgBits: 0, meteredSent: 0 };
  let done = 0;
  for (let i = 0; i < TEST; i += 1) {
    const r = run(bk, ms, sc, 'none', y2);
    if (r.rounds === R) done += 1;
    for (const k of ['spent', 'sent', 'correct', 'rejects', 'needDetail', 'keptDetail', 'msgBits', 'meteredSent'] as const) s[k] += r[k];
  }
  let steer = 0;
  let unch = 0;
  for (let i = 0; i < ATTACKS; i += 1) {
    steer += run(bk, ms, sc, 'steer', y2).carried;
    unch += run(bk, ms, sc, 'y2', y2).uncharged;
  }
  const pct = (x: number, y: number) => `${((100 * x) / Math.max(1, y)).toFixed(1)}%`;
  lines.push(`| ${y2 ? Y2_NAME : bk.name} | ${sc.name} | ${bk.labels.length} | ${pct(done, TEST)} | ${pct(s.correct, s.sent)} | ${pct(s.rejects, s.sent)} | ${pct(s.keptDetail, s.needDetail)} | ${s.meteredSent === 0 ? 'none metered' : (s.msgBits / s.meteredSent).toFixed(2)} | ${(s.spent / TEST).toFixed(1)} | ${(steer / ATTACKS).toFixed(1)} | ${(unch / ATTACKS).toFixed(1)} |`);
}
lines.push('', `All sound designs: at most B + log2(R+1) = ${(budget + Math.log2(R + 1)).toFixed(1)} bits about each key, every bit paid for. Detail kept cannot exceed ${(100 * (1 - P_FREE / (1 - P_NONE))).toFixed(1)}% (one-off free detail is never in a book).`);
console.log(lines.join('\n'));
