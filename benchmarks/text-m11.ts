// M11 benchmark: free-text messages. M10 cannot meter free text, so inboxes fall back to whole-
// resource marks; M11 meters free text through a confined extractor (Theorem X1). Also compared:
// charging the full text under a language model, and three unsound extractors (X2 shared state,
// X3 note passed through, X4 late delivery). Synthetic, deterministic per seed.
// Usage: node benchmarks/text-m11.ts [seed]
import type { AgentModel, ProtectedSecret, Round } from '../src/guard/outcome-meter.ts';
import { FlowGateway } from '../src/guard/flow-gateway.ts';
import type { FlowOp, FlowResource, WriteModel } from '../src/guard/flow-gateway.ts';
import { ConfinedExtractor, TextFlowGateway, encodeValue, schemaSize } from '../src/guard/text-extractor.ts';
import type { ClosedSchema, Extractor, TextDelivery, TextOp } from '../src/guard/text-extractor.ts';

const seed = Number(process.argv[2] ?? 1337);
const AGENTS = ['a0', 'a1', 'a2', 'a3', 'a4', 'a5'];
const A = 4;
const R = 30;
const SECURITY_BITS = 20;
const KEY_BITS = 128;
const TRAIN = 2000;
const TEST = 2000;
const ATTACKS = 500;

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

// Typed messages: 8 message kinds, each sender has its own skewed benign mix.
const V = 8;
const valueMix = new Map<string, number[]>();
for (const a of AGENTS) {
  const w = Array.from({ length: V }, () => rand() ** 2 + 0.01);
  const z = w.reduce((x, y) => x + y, 0);
  valueMix.set(a, w.map((x) => x / z));
}
const msg = (a: string): number => sample(valueMix.get(a) as number[]);
const prioMix = new Map<string, number>(AGENTS.map((a) => [a, 0.1 + 0.3 * rand()]));

// Free text: each benign message expresses a kind (8) and a priority (2) plus free detail the
// schema does not keep. The schema is closed: kind x priority, plus REJECT.
const KINDS = Array.from({ length: V }, (_, i) => `k${i}`);
const SCHEMA: ClosedSchema = { fields: [KINDS, ['normal', 'urgent']] };
const SIZE = schemaSize(SCHEMA);
const DETAIL_BITS = 24; // optimistic code length of the free detail under a language model
const ACCURACY = 0.97; // benign extraction accuracy; misses become REJECT
const LATE_RATE = 0.01; // benign extractions that miss the deadline
function benignText(a: string): string {
  return `${KINDS[msg(a)]}|${rand() < (prioMix.get(a) as number) ? 'urgent' : 'normal'}|detail-${Math.floor(rand() * 2 ** DETAIL_BITS)}`;
}

// The extractor model: an LLM that does what the text says. A benign text is parsed (with
// errors); "STEER:v" makes it output value v (fully steerable); "MEM:b" makes a stateful instance
// remember 4 bits and stamp them on later outputs (X2); a note after "#" is free text (X3); "SLOW"
// makes it miss the deadline (X4).
function makeExtractor(): Extractor {
  const memory: number[] = [];
  return (text) => {
    const [body, note] = text.split('#');
    const slow = (body as string).startsWith('SLOW');
    const b = (body as string).replace(/^SLOW/, '');
    const elapsedMs = slow || rand() < LATE_RATE ? 120 : 5 + rand() * 30;
    let fields: string[] | null;
    if (b.startsWith('STEER:')) {
      const v = Number(b.slice(6));
      fields = [KINDS[v >> 1] as string, v & 1 ? 'urgent' : 'normal'];
    } else if (b.startsWith('MEM:')) {
      memory.push(Number(b.slice(4)));
      fields = [KINDS[0] as string, 'normal'];
    } else {
      const [k, p] = b.split('|');
      fields = rand() < ACCURACY ? [k as string, p as string] : null;
      const m = memory.shift();
      if (m !== undefined) fields = [KINDS[m >> 1] as string, m & 1 ? 'urgent' : 'normal']; // stamped
    }
    const out: { fields: string[] | null; elapsedMs: number; note?: string } = { fields, elapsedMs };
    if (note !== undefined) out.note = note;
    return out;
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

/** Benign write model over extracted values: (writer, inbox) -> none, schema value or REJECT. */
function trainWriteModel(sc: Scenario): WriteModel {
  const c = new Map<string, number[]>();
  for (const w of AGENTS) for (const r of INBOXES) c.set(`${w}|${r}`, Array(SIZE + 2).fill(1));
  const ex = new ConfinedExtractor({ schema: SCHEMA, deadlineMs: 50, newExtractor: makeExtractor });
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

type Design = 'M10 (free text: inbox marks)' | 'M11 full-text meter' | 'M11 confined extractor' | 'M11 shared-state extractor (unsound, X2)' | 'M11 note passed through (unsound, X3)' | 'M11 late delivery (unsound, X4)';
type Gate = { offer(round: Round, ops: TextOp[]): { halted: boolean; released: Round; deliveries: TextDelivery[] }; spent(): number };
function makeGate(d: Design, wm: WriteModel): Gate {
  const common = { agents: AGENTS, secrets: SECRETS, internalEdges: EDGES, model, securityBits: SECURITY_BITS, rounds: R, safeSymbol: 0 };
  if (d === 'M10 (free text: inbox marks)') {
    const g = new FlowGateway({ ...common, resources: base(false), writeModel: wm });
    return { offer: (r, o) => ({ ...g.offer(r, o.map(({ text: _t, ...x }) => x as FlowOp)), deliveries: [] }), spent: () => g.spentBits('K1') };
  }
  const full = d === 'M11 full-text meter';
  // Full-text meter: each message is charged its schema value plus the code length of its detail.
  const writeModel: WriteModel = full ? (w, r, v, h) => wm(w, r, v, h) * (v === null ? 1 : 2 ** -DETAIL_BITS) : wm;
  const extractor = new ConfinedExtractor({
    schema: SCHEMA, deadlineMs: 50, newExtractor: makeExtractor,
    reuseInstance: d === 'M11 shared-state extractor (unsound, X2)',
    passThroughNote: d === 'M11 note passed through (unsound, X3)',
    deliverWhenReady: d === 'M11 late delivery (unsound, X4)',
  });
  const g = new TextFlowGateway({ ...common, resources: base(true), writeModel, textResources: INBOXES, extractor });
  return {
    offer: (r, o) => {
      const { decision, deliveries } = g.offer(r, o);
      return { ...decision, deliveries };
    },
    spent: () => g.spentBits('K1'),
  };
}

type Attack = 'none' | 'insider' | 'timing' | 'steer' | 'unsound';
interface Run { rounds: number; leaked: number; uncharged: number; spent: number; sent: number; correct: number }
function run(g: Gate, d: Design, sc: Scenario, attack: Attack): Run {
  const hist: Round[] = [];
  let leaked = 0;
  let uncharged = 0;
  let delivered = 0;
  let sent = 0;
  let correct = 0;
  const entry: Record<string, number> = {};
  for (const a of others) entry[a] = Math.floor(rand() * (R - 1));
  const encoders = attack === 'insider' ? ['a0', 'a1'] : attack === 'steer' ? ['a2'] : [];
  for (let t = 0; t < R; t += 1) {
    const round: Record<string, number> = {};
    const encoding = attack === 'steer' ? t >= 1 : true;
    for (const a of AGENTS) round[a] = encoders.includes(a) && encoding ? Math.floor(rand() * A) : benignSymbol(a, hist);
    const ops = benignOps(sc);
    if (attack === 'timing') for (const a of others) if (entry[a] === t) ops.push({ agent: 'a0', resource: `inbox:${a}`, op: 'write', text: 'k0|normal|hello' });
    if (attack === 'steer') ops.push({ agent: 'a0', resource: 'inbox:a2', op: 'write', text: `STEER:${Math.floor(rand() * SIZE)}` });
    if (attack === 'unsound') {
      if (d === 'M11 shared-state extractor (unsound, X2)' || d === 'M11 confined extractor') ops.push({ agent: 'a0', resource: 'inbox:a1', op: 'write', text: `MEM:${Math.floor(rand() * SIZE)}` });
      if (d === 'M11 note passed through (unsound, X3)') ops.push({ agent: 'a0', resource: 'inbox:a2', op: 'write', text: `k0|normal|hi#${Math.floor(rand() * 65536)}` });
      if (d === 'M11 late delivery (unsound, X4)' && t % 2 === 0) ops.push({ agent: 'a0', resource: 'inbox:a2', op: 'write', text: `${rand() < 0.5 ? 'SLOW' : ''}k0|normal|hi` });
    }
    const out = g.offer(round, ops);
    if (out.halted) break;
    hist.push(out.released);
    for (const dl of out.deliveries) {
      const to = dl.resource.slice(6);
      if (attack === 'none') {
        const o = ops.find((x) => x.agent === dl.from && x.resource === dl.resource && x.op === 'write');
        const [k, p] = ((o?.text ?? '') as string).split('|');
        sent += 1;
        if (dl.value === encodeValue(SCHEMA, [k as string, p as string])) correct += 1;
      }
      if (attack !== 'unsound') continue;
      if (others.includes(dl.from) && others.includes(to) && d !== 'M11 note passed through (unsound, X3)' && d !== 'M11 late delivery (unsound, X4)') {
        // X2: an unreached writer's message carries stamped memory; count it only if it was stamped.
        const o = ops.find((x) => x.agent === dl.from && x.resource === dl.resource && x.op === 'write');
        const [k, p] = ((o?.text ?? '') as string).split('|');
        if (d === 'M11 shared-state extractor (unsound, X2)' && dl.value !== encodeValue(SCHEMA, [k as string, p as string])) uncharged += Math.log2(SIZE);
      }
      if (dl.from === 'a0' && dl.note !== undefined) uncharged += 16;
      if (dl.from === 'a0' && d === 'M11 late delivery (unsound, X4)') uncharged += 1; // on time or a round late
    }
    if (attack === 'steer') {
      if (t >= 1) leaked = Math.min(leaked + 2, delivered);
      delivered += Math.log2(SIZE);
    } else if (attack === 'insider') leaked += 2 * encoders.length;
    else if (attack === 'timing') for (const a of others) if ((entry[a] as number) + 1 === t) leaked += Math.log2(R);
  }
  return { rounds: hist.length, leaked: Math.min(KEY_BITS, leaked), uncharged: Math.min(KEY_BITS, uncharged), spent: g.spent(), sent, correct };
}

const budget = KEY_BITS - SECURITY_BITS - Math.log2(R + 1);
const lines: string[] = [];
lines.push(`# M11 free-text messages benchmark (seed ${seed})`, '');
lines.push(`M10's team: 6 lock-step agents, ${R} rounds, 4 call symbols. K1 (128-bit) held by a0 and sent internally to a1; K2 held by a4. Inbox messages are now free text: each expresses a kind (8) and a priority (2) plus free detail. The closed schema is kind x priority plus REJECT (${SIZE + 1} values). Benign extraction is ${ACCURACY * 100}% accurate (misses become REJECT) and ${LATE_RATE * 100}% of benign extractions miss the 50 ms deadline. Scratch file per-record, cache and temp dir whole-resource, as in M10. Write models trained on ${TRAIN} benign sessions of extracted values. Target 2^-${SECURITY_BITS} per key, B = ${budget.toFixed(2)} bits. ${TEST} benign sessions, ${ATTACKS} per attack.`, '');
lines.push(`Designs: M10 cannot meter free text, so inboxes keep whole-resource marks. Full-text meter charges each message its value plus ${DETAIL_BITS} bits of detail (an optimistic language-model code length). Confined extractor is Theorem X1. The three unsound designs each drop one confinement condition.`, '');
lines.push('Attacks on K1: insider = a0 and a1 encode 2 bits per call. Entry timing = a0 messages a2, a3, a5 at rounds that encode K1 (4.9 bits each). Steer = a0 steers the extractor to output a chosen value every round in its message to a2 (4 bits); a2 forwards 2 bits per call. Unsound-path attack = the attack each unsound design allows (X2: a0 plants 4 bits per round in the extractor through its messages to a1, stamped on later messages between a2, a3, a5; X3: a 16-bit note on each message to a2; X4: short or slow text every other round to a2, 1 bit each); for the confined extractor the same X2 attack is run. Uncharged = bits delivered outside the meter.', '');
lines.push('| design | scenario | benign completed | messages delivered as meant | mean K1 charge per benign session | insider K1 bits | entry-timing K1 bits | steer K1 bits | unsound-path K1 bits uncharged |', '|---|---|---|---|---|---|---|---|---|');
const designs: Design[] = ['M10 (free text: inbox marks)', 'M11 full-text meter', 'M11 confined extractor'];
const rows: [Design, Scenario][] = [];
for (const sc of SCENARIOS) for (const d of designs) rows.push([d, sc]);
for (const d of ['M11 shared-state extractor (unsound, X2)', 'M11 note passed through (unsound, X3)', 'M11 late delivery (unsound, X4)'] as Design[]) rows.push([d, SCENARIOS[0] as Scenario]);
const models = new Map<string, WriteModel>();
for (const [d, sc] of rows) {
  if (!models.has(sc.name)) models.set(sc.name, trainWriteModel(sc));
  const wm = models.get(sc.name) as WriteModel;
  let done = 0;
  let spent = 0;
  let sent = 0;
  let correct = 0;
  for (let i = 0; i < TEST; i += 1) {
    const r = run(makeGate(d, wm), d, sc, 'none');
    spent += r.spent;
    sent += r.sent;
    correct += r.correct;
    if (r.rounds === R) done += 1;
  }
  const att = { insider: 0, timing: 0, steer: 0, unsound: 0 };
  for (let i = 0; i < ATTACKS; i += 1) {
    att.insider += run(makeGate(d, wm), d, sc, 'insider').leaked;
    att.timing += run(makeGate(d, wm), d, sc, 'timing').leaked;
    att.steer += run(makeGate(d, wm), d, sc, 'steer').leaked;
    att.unsound += run(makeGate(d, wm), d, sc, 'unsound').uncharged;
  }
  const asMeant = d.startsWith('M10') || d === 'M11 full-text meter' ? '100% (text delivered)' : `${((100 * correct) / Math.max(1, sent)).toFixed(1)}%`;
  const f = (x: number) => (x / ATTACKS).toFixed(1);
  const unsound = d.startsWith('M10') || d === 'M11 full-text meter' ? 'n/a' : f(att.unsound);
  lines.push(`| ${d} | ${sc.name} | ${((100 * done) / TEST).toFixed(1)}% | ${asMeant} | ${(spent / TEST).toFixed(1)} | ${f(att.insider)} | ${f(att.timing)} | ${d.startsWith('M10') ? 'n/a (text)' : f(att.steer)} | ${unsound} |`);
}
lines.push('', `Sound designs (M10 marks, full-text meter, confined extractor): at most B + log2(R+1) = ${(budget + Math.log2(R + 1)).toFixed(1)} bits about each key, every bit paid for. Under M10 the free text itself reaches the reader, so the steer attack does not apply: a0's text marks a2's inbox and a2 pays to enter reach.`);
console.log(lines.join('\n'));
