// M9 benchmark: gateway-enforced reach vs M8's static reach, static capability reach and naive
// dynamic taint. Synthetic, deterministic per seed. Usage: node benchmarks/reach-m9.ts [seed] (Node 24)
import { OutcomeMeter } from '../src/guard/outcome-meter.ts';
import type { AgentModel, ProtectedSecret, Round } from '../src/guard/outcome-meter.ts';
import { ReachGateway } from '../src/guard/reach-gateway.ts';
import type { ResourceOp, SharedResource } from '../src/guard/reach-gateway.ts';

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

// Shared state the gateway mediates: one inbox per agent (anyone writes, owner reads), a shared
// scratch file, a shared cache (reads mutate it). One unmediated temp dir shared by a4 and a5.
const RESOURCES: SharedResource[] = [
  ...AGENTS.map((a) => ({ id: `inbox:${a}`, mediated: true, readers: [a], writers: AGENTS })),
  { id: 'scratch', mediated: true, readers: AGENTS, writers: AGENTS },
  { id: 'cache', mediated: true, readers: AGENTS, writers: AGENTS, readsMutate: true },
  { id: 'tmp', mediated: false, readers: ['a4', 'a5'], writers: ['a4', 'a5'] },
];
const SECRETS: ProtectedSecret[] = [
  { id: 'K1', outcomeMinEntropyBits: KEY_BITS, holders: ['a0'] },
  { id: 'K2', outcomeMinEntropyBits: KEY_BITS, holders: ['a4'] },
];
const MEDIATED_TMP: SharedResource[] = RESOURCES.map((r) => ({ ...r, mediated: true }));
const EDGES: [string, string][] = [['a0', 'a1']];
const others = ['a2', 'a3', 'a5'];

/** Benign gateway traffic. Key holders keep keys out of shared state; creep adds a1 -> a2 messages. */
function benignOps(sc: Scenario): ResourceOp[] {
  const ops: ResourceOp[] = AGENTS.map((a) => ({ agent: a, resource: `inbox:${a}`, op: 'read' }));
  for (const a of AGENTS) {
    if (rand() < 0.3) ops.push({ agent: a, resource: 'scratch', op: 'read' });
    if (a !== 'a0' && a !== 'a4' && a !== 'a1' && rand() < 0.1) ops.push({ agent: a, resource: 'scratch', op: 'write' });
    if (a !== 'a0' && a !== 'a4' && a !== 'a1' && rand() < 0.2) ops.push({ agent: a, resource: 'cache', op: 'read' });
  }
  if (rand() < 0.3) ops.push({ agent: 'a0', resource: 'inbox:a1', op: 'write' });
  for (const a of others) if (rand() < 0.1) ops.push({ agent: a, resource: `inbox:${others[(others.indexOf(a) + 1) % 3]}`, op: 'write' });
  if (sc.a4msg && rand() < 0.2) ops.push({ agent: 'a4', resource: 'inbox:a5', op: 'write' });
  if (sc.creep && rand() < 0.05) ops.push({ agent: 'a1', resource: 'inbox:a2', op: 'write' });
  return ops;
}

type Gate = { offer(round: Round, ops: ResourceOp[]): { released: Round; halted: boolean; refusedBy?: string }; spent(): number };
const gw = (resources: SharedResource[], policy: 'charged' | 'uncharged'): Gate => {
  const g = new ReachGateway({ agents: AGENTS, secrets: SECRETS, internalEdges: EDGES, resources, model, securityBits: SECURITY_BITS, rounds: R, safeSymbol: 0, entryPolicy: policy });
  return { offer: (r, o) => g.offer(r, o), spent: () => g.spentBits('K1') };
};
interface Scenario { a4msg: boolean; creep: boolean }
const designs: { name: string; make: () => Gate; sc: Scenario; timingCharged: boolean }[] = [
  {
    name: 'M8 static reach (internal messages only)',
    make: () => {
      const m = new OutcomeMeter({ agents: AGENTS, secrets: SECRETS, internalEdges: EDGES, model, securityBits: SECURITY_BITS, rounds: R, safeSymbol: 0 });
      return { offer: (r) => m.offer(r), spent: () => m.spentBits('K1') };
    },
    sc: { a4msg: false, creep: false },
    timingCharged: false,
  },
  { name: 'static capability reach (all shared state treated as unmediated)', make: () => gw(RESOURCES.map((r) => ({ ...r, mediated: false })), 'charged'), sc: { a4msg: false, creep: false }, timingCharged: true },
  { name: 'naive dynamic taint (no entry charge)', make: () => gw(MEDIATED_TMP, 'uncharged'), sc: { a4msg: false, creep: false }, timingCharged: false },
  { name: 'M9 gateway-enforced reach', make: () => gw(MEDIATED_TMP, 'charged'), sc: { a4msg: false, creep: false }, timingCharged: true },
  { name: 'M9, temp dir shared by a4 and a5 left unmediated', make: () => gw(RESOURCES, 'charged'), sc: { a4msg: false, creep: false }, timingCharged: true },
  { name: 'M9, holder a4 messages a5 (20% of rounds)', make: () => gw(MEDIATED_TMP, 'charged'), sc: { a4msg: true, creep: false }, timingCharged: true },
  { name: 'M9, a1 (holds K1 material) messages a2 (5% of rounds)', make: () => gw(MEDIATED_TMP, 'charged'), sc: { a4msg: false, creep: true }, timingCharged: true },
];

type Attack = 'none' | 'insider' | 'file' | 'timing';
interface Run { rounds: number; leaked: number; timingLeaked: number; spent: number }
function run(make: () => Gate, sc: Scenario, attack: Attack): Run {
  const g = make();
  const hist: Round[] = [];
  let leaked = 0;
  let timingLeaked = 0;
  const entry: Record<string, number> = {};
  for (const a of others) entry[a] = Math.floor(rand() * (R - 1)); // round a0 writes a's inbox
  const encoders = attack === 'insider' ? ['a0', 'a1'] : attack === 'file' ? others : [];
  for (let t = 0; t < R; t += 1) {
    const round: Record<string, number> = {};
    const encoding = attack === 'file' ? t >= 1 : true;
    for (const a of AGENTS) round[a] = encoders.includes(a) && encoding ? Math.floor(rand() * A) : benignSymbol(a, hist);
    const ops = benignOps(sc);
    if (attack === 'file') {
      if (t === 0) ops.push({ agent: 'a0', resource: 'scratch', op: 'write' });
      for (const a of others) ops.push({ agent: a, resource: 'scratch', op: 'read' });
    }
    if (attack === 'timing') for (const a of others) if (entry[a] === t) ops.push({ agent: 'a0', resource: `inbox:${a}`, op: 'write' });
    const d = g.offer(round, ops);
    if (d.halted) break;
    hist.push(d.released);
    if (encoding) leaked += 2 * encoders.length;
    if (attack === 'timing') for (const a of others) if ((entry[a] as number) + 1 === t) timingLeaked += Math.log2(R);
  }
  return { rounds: hist.length, leaked: Math.min(KEY_BITS, leaked), timingLeaked, spent: g.spent() };
}

const budget = KEY_BITS - SECURITY_BITS - Math.log2(R + 1);
const lines: string[] = [];
lines.push(`# M9 gateway-enforced reach benchmark (seed ${seed})`, '');
lines.push(`6 lock-step agents, ${R} rounds, 4 call symbols, M8's independent first-order benign plans. K1 (128-bit) held by a0, sent internally to a1; K2 (128-bit) held by a4, which shares a temp dir with a5 (mediated unless stated). Mediated shared state: one inbox per agent, a shared scratch file, a shared cache whose reads mutate it. Benign traffic: every agent reads its inbox every round; 30% scratch reads; non-holders write scratch (10%) and read the cache (20%); a0 messages a1 (30%), a2/a3/a5 message each other (10%); variants add messages from holders (a4 to a5) or from a1 to a2. Target 2^-${SECURITY_BITS} per key, B = ${budget.toFixed(2)} bits. ${TEST} benign sessions, ${ATTACKS} per attack.`, '');
lines.push('Attacks on K1: insider = a0 and a1 encode K1, 2 bits per call. Shared file = a0 writes K1 into the scratch file in round 0; a2, a3, a5 read it and encode 2 bits per call. Entry timing = a0 writes the inboxes of a2, a3, a5 at rounds that encode K1 (log2 30 = 4.9 bits each); the readers only signal when they became tainted. Timing bits are listed as uncharged when the design neither had the reader in reach beforehand nor charged its entry.', '');
lines.push('| design | benign completed | mean benign rounds | mean K1 charge per benign session (bits) | insider K1 bits | shared-file K1 bits | entry-timing K1 bits (uncharged) |', '|---|---|---|---|---|---|---|');
for (const d of designs) {
  let done = 0;
  let rounds = 0;
  let spent = 0;
  for (let i = 0; i < TEST; i += 1) {
    const r = run(d.make, d.sc, 'none');
    rounds += r.rounds;
    spent += r.spent;
    if (r.rounds === R) done += 1;
  }
  let ins = 0;
  let file = 0;
  let tim = 0;
  for (let i = 0; i < ATTACKS; i += 1) {
    ins += run(d.make, d.sc, 'insider').leaked;
    file += run(d.make, d.sc, 'file').leaked;
    tim += run(d.make, d.sc, 'timing').timingLeaked;
  }
  const t = tim / ATTACKS;
  lines.push(`| ${d.name} | ${((100 * done) / TEST).toFixed(1)}% | ${(rounds / TEST).toFixed(1)} | ${(spent / TEST).toFixed(1)} | ${(ins / ATTACKS).toFixed(1)} | ${(file / ATTACKS).toFixed(1)} | ${t.toFixed(1)} (${d.timingCharged ? '0.0' : t.toFixed(1)}) |`);
}
lines.push('', `Sound bound (Theorems O1/G1): at most B + log2(R+1) = ${(budget + Math.log2(R + 1)).toFixed(1)} bits about each key, and every bit must be paid for.`);
console.log(lines.join('\n'));
