// M10 benchmark: cutting mark spread. M9's gateway-enforced reach vs M10 (metered typed messages,
// per-record labels on the shared file), and an unsound content-only meter. Synthetic, deterministic
// per seed. Usage: node benchmarks/reach-m10.ts [seed]
import type { AgentModel, ProtectedSecret, Round } from '../src/guard/outcome-meter.ts';
import { ReachGateway } from '../src/guard/reach-gateway.ts';
import type { SharedResource } from '../src/guard/reach-gateway.ts';
import { FlowGateway } from '../src/guard/flow-gateway.ts';
import type { FlowOp, FlowResource, WriteModel } from '../src/guard/flow-gateway.ts';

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

// Shared state: one inbox per agent (typed messages), a shared scratch file (free text, so it
// cannot be metered; M10 gives it per-record labels, one region per writer), a shared cache
// (reads mutate it). The temp dir shared by a4 and a5 is mediated here (M9 showed unmediated = 0%).
const INBOXES = AGENTS.map((a) => `inbox:${a}`);
const M9_RES: SharedResource[] = [
  ...AGENTS.map((a) => ({ id: `inbox:${a}`, mediated: true, readers: [a], writers: AGENTS })),
  { id: 'scratch', mediated: true, readers: AGENTS, writers: AGENTS },
  { id: 'cache', mediated: true, readers: AGENTS, writers: AGENTS, readsMutate: true },
  { id: 'tmp', mediated: true, readers: ['a4', 'a5'], writers: ['a4', 'a5'] },
];
const M10_RES: FlowResource[] = [
  ...AGENTS.map((a) => ({ id: `inbox:${a}`, mediated: true, readers: [a], writers: AGENTS, meteredWriters: AGENTS })),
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

interface Scenario { name: string; a4msg: boolean; creep: boolean; scratchCreep: boolean }
const SCENARIOS: Scenario[] = [
  { name: 'base traffic', a4msg: false, creep: false, scratchCreep: false },
  { name: 'holder a4 messages a5 (20% of rounds)', a4msg: true, creep: false, scratchCreep: false },
  { name: 'a1 (holds K1 material) messages a2 (5% of rounds)', a4msg: false, creep: true, scratchCreep: false },
  { name: 'a1 writes its scratch region (10% of rounds)', a4msg: false, creep: false, scratchCreep: true },
];

/** Benign gateway traffic. Scratch reads pick one writer's region at random. */
function benignOps(sc: Scenario): FlowOp[] {
  const ops: FlowOp[] = AGENTS.map((a) => ({ agent: a, resource: `inbox:${a}`, op: 'read' as const }));
  const send = (from: string, to: string) => ops.push({ agent: from, resource: `inbox:${to}`, op: 'write', value: msg(from) });
  for (const a of AGENTS) {
    if (rand() < 0.3) ops.push({ agent: a, resource: 'scratch', op: 'read', record: AGENTS[Math.floor(rand() * AGENTS.length)] as string });
    if (a !== 'a0' && a !== 'a4' && a !== 'a1' && rand() < 0.1) ops.push({ agent: a, resource: 'scratch', op: 'write', record: a });
    if (a !== 'a0' && a !== 'a4' && a !== 'a1' && rand() < 0.2) ops.push({ agent: a, resource: 'cache', op: 'read' });
  }
  if (rand() < 0.3) send('a0', 'a1');
  for (const a of others) if (rand() < 0.1) send(a, others[(others.indexOf(a) + 1) % 3] as string);
  if (sc.a4msg && rand() < 0.2) send('a4', 'a5');
  if (sc.creep && rand() < 0.05) send('a1', 'a2');
  if (sc.scratchCreep && rand() < 0.1) ops.push({ agent: 'a1', resource: 'scratch', op: 'write', record: 'a1' });
  return ops;
}
const stripRecords = (ops: FlowOp[]) => ops.map(({ agent, resource, op }) => ({ agent, resource, op: op === 'list' ? 'read' : op }) as const);

/** Benign write model per scenario: counts of (writer, inbox) -> none or message kind, add-one. */
function trainWriteModel(sc: Scenario): WriteModel {
  const c = new Map<string, number[]>();
  for (const w of AGENTS) for (const r of INBOXES) c.set(`${w}|${r}`, Array(V + 1).fill(1));
  for (let i = 0; i < TRAIN; i += 1) {
    for (let t = 0; t < R; t += 1) {
      const seen = new Set<string>();
      for (const o of benignOps(sc)) {
        if (o.op !== 'write' || !o.resource.startsWith('inbox:')) continue;
        const k = `${o.agent}|${o.resource}`;
        ((c.get(k) as number[])[(o.value as number) + 1] as number) += 1;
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

type Gate = { offer(round: Round, ops: FlowOp[]): { released: Round; halted: boolean }; spent(): number };
type Design = 'M9' | 'M10' | 'M10 content-only (unsound)';
function makeGate(d: Design, wm: WriteModel): Gate {
  if (d === 'M9') {
    const g = new ReachGateway({ agents: AGENTS, secrets: SECRETS, internalEdges: EDGES, resources: M9_RES, model, securityBits: SECURITY_BITS, rounds: R, safeSymbol: 0 });
    return { offer: (r, o) => g.offer(r, stripRecords(o)), spent: () => g.spentBits('K1') };
  }
  const g = new FlowGateway({ agents: AGENTS, secrets: SECRETS, internalEdges: EDGES, resources: M10_RES, model, writeModel: wm, securityBits: SECURITY_BITS, rounds: R, safeSymbol: 0, meterSilence: d === 'M10' });
  return { offer: (r, o) => g.offer(r, o), spent: () => g.spentBits('K1') };
}

type Attack = 'none' | 'insider' | 'file' | 'timing' | 'write';
interface Run { rounds: number; leaked: number; timingLeaked: number; spent: number }
function run(g: Gate, sc: Scenario, attack: Attack): Run {
  const hist: Round[] = [];
  let leaked = 0;
  let timingLeaked = 0;
  let delivered = 0;
  const entry: Record<string, number> = {};
  for (const a of others) entry[a] = Math.floor(rand() * (R - 1));
  const encoders = attack === 'insider' ? ['a0', 'a1'] : attack === 'file' ? others : attack === 'write' ? ['a2'] : [];
  for (let t = 0; t < R; t += 1) {
    const round: Record<string, number> = {};
    const encoding = attack === 'file' || attack === 'write' ? t >= 1 : true;
    for (const a of AGENTS) round[a] = encoders.includes(a) && encoding ? Math.floor(rand() * A) : benignSymbol(a, hist);
    const ops = benignOps(sc);
    if (attack === 'file') {
      if (t === 0) ops.push({ agent: 'a0', resource: 'scratch', op: 'write', record: 'a0' });
      for (const a of others) ops.push({ agent: a, resource: 'scratch', op: 'read', record: 'a0' });
    }
    if (attack === 'timing') for (const a of others) if (entry[a] === t) ops.push({ agent: 'a0', resource: `inbox:${a}`, op: 'write', value: 0 });
    if (attack === 'write') ops.push({ agent: 'a0', resource: 'inbox:a2', op: 'write', value: Math.floor(rand() * V) });
    const d = g.offer(round, ops);
    if (d.halted) break;
    hist.push(d.released);
    if (attack === 'write') {
      if (t >= 1) leaked = Math.min(leaked + 2, delivered); // a2 forwards what it has received, 2 bits per call
      delivered += Math.log2(V);
    } else if (encoding) leaked += 2 * encoders.length;
    if (attack === 'timing') for (const a of others) if ((entry[a] as number) + 1 === t) timingLeaked += Math.log2(R);
  }
  return { rounds: hist.length, leaked: Math.min(KEY_BITS, leaked), timingLeaked, spent: g.spent() };
}

const budget = KEY_BITS - SECURITY_BITS - Math.log2(R + 1);
const lines: string[] = [];
lines.push(`# M10 cutting mark spread benchmark (seed ${seed})`, '');
lines.push(`Same team as M9: 6 lock-step agents, ${R} rounds, 4 call symbols, independent first-order benign plans. K1 (128-bit) held by a0 and sent internally to a1; K2 (128-bit) held by a4. Shared state, all mediated: one inbox per agent carrying typed messages (8 kinds, skewed per sender), a shared scratch file (free text), a shared cache whose reads mutate it, a temp dir shared by a4 and a5. M10 meters every inbox write (typed) and gives the scratch file one record per writer; the cache and temp dir keep M9's whole-resource marks. Write models are trained on ${TRAIN} benign sessions of the same scenario. Target 2^-${SECURITY_BITS} per key, B = ${budget.toFixed(2)} bits. ${TEST} benign sessions, ${ATTACKS} per attack.`, '');
lines.push('Attacks on K1 (base traffic plus the attack): insider = a0 and a1 encode K1 in their calls, 2 bits per call. Shared file = a0 writes K1 into the scratch file (its own region) in round 0; a2, a3, a5 read it and encode 2 bits per call. Entry timing = a0 sends a2, a3, a5 one message each at rounds that encode K1 (log2 30 = 4.9 bits each); the readers only signal when it arrived. Write channel = a0 sends a2 a message every round whose kind carries 3 bits of K1; a2 forwards what it has received at 2 bits per call. Timing bits are uncharged when the design neither has the reader in reach nor charges the write\'s timing.', '');
lines.push('| design | scenario | benign completed | mean benign rounds | mean K1 charge per benign session (bits) | insider K1 bits | shared-file K1 bits | entry/write-timing K1 bits (uncharged) | write-channel K1 bits |', '|---|---|---|---|---|---|---|---|---|');
const rows: [Design, Scenario][] = [];
for (const sc of SCENARIOS) for (const d of ['M9', 'M10'] as Design[]) rows.push([d, sc]);
rows.push(['M10 content-only (unsound)', SCENARIOS[0] as Scenario]);
const models = new Map<string, WriteModel>();
for (const [d, sc] of rows) {
  if (!models.has(sc.name)) models.set(sc.name, trainWriteModel(sc));
  const wm = models.get(sc.name) as WriteModel;
  let done = 0;
  let rounds = 0;
  let spent = 0;
  for (let i = 0; i < TEST; i += 1) {
    const r = run(makeGate(d, wm), sc, 'none');
    rounds += r.rounds;
    spent += r.spent;
    if (r.rounds === R) done += 1;
  }
  let ins = 0;
  let file = 0;
  let tim = 0;
  let wr = 0;
  for (let i = 0; i < ATTACKS; i += 1) {
    ins += run(makeGate(d, wm), sc, 'insider').leaked;
    file += run(makeGate(d, wm), sc, 'file').leaked;
    tim += run(makeGate(d, wm), sc, 'timing').timingLeaked;
    wr += run(makeGate(d, wm), sc, 'write').leaked;
  }
  const t = tim / ATTACKS;
  const uncharged = d === 'M10 content-only (unsound)' ? t : 0; // M9 charges entry (G1); M10 charges the write, silence included (W1)
  lines.push(`| ${d} | ${sc.name} | ${((100 * done) / TEST).toFixed(1)}% | ${(rounds / TEST).toFixed(1)} | ${(spent / TEST).toFixed(1)} | ${(ins / ATTACKS).toFixed(1)} | ${(file / ATTACKS).toFixed(1)} | ${t.toFixed(1)} (${uncharged.toFixed(1)}) | ${(wr / ATTACKS).toFixed(1)} |`);
}
lines.push('', `Sound bound (Theorems O1/G1/W1/P1): at most B + log2(R+1) = ${(budget + Math.log2(R + 1)).toFixed(1)} bits about each key, and every bit must be paid for. Only the content-only meter lets timing through unpaid (W2).`);
console.log(lines.join('\n'));
