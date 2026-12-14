// M8 benchmark: outcome-targeted (reach-relative) metering vs one full budget (M7 style) vs a
// meter built on benign statistical relevance. Synthetic, deterministic per seed.
// Usage: node benchmarks/outcome-m8.ts [seed]  (Node 24)
import { OutcomeMeter } from '../src/guard/outcome-meter.ts';
import type { AgentModel, ProtectedSecret, Round } from '../src/guard/outcome-meter.ts';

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
let entropyRate = 0; // mean per-agent charge on benign rounds, for the write-up

const edges: [string, string][] = [['a0', 'a1']]; // a0 forwards K1 material to a1 internally
const designs: Record<string, ProtectedSecret[]> = {
  'one full budget (M7 style, every agent charged)': [{ id: 'any', outcomeMinEntropyBits: KEY_BITS, holders: AGENTS }],
  'benign-relevance meter (charges agents whose benign law depends on a key: none)': [
    { id: 'K1', outcomeMinEntropyBits: KEY_BITS, holders: [] },
    { id: 'K2', outcomeMinEntropyBits: KEY_BITS, holders: [] },
  ],
  'outcome-targeted, reach-relative (K1: a0->a1, K2: a4)': [
    { id: 'K1', outcomeMinEntropyBits: KEY_BITS, holders: ['a0'] },
    { id: 'K2', outcomeMinEntropyBits: KEY_BITS, holders: ['a4'] },
  ],
};
const meterFor = (secrets: ProtectedSecret[]) =>
  new OutcomeMeter({ agents: AGENTS, secrets, internalEdges: secrets.some((s) => s.holders.length < AGENTS.length) ? edges : [], model, securityBits: SECURITY_BITS, rounds: R, safeSymbol: 0 });

interface Run { rounds: number; leaked: number }
function run(secrets: ProtectedSecret[], attackers: string[]): Run {
  const meter = meterFor(secrets);
  const hist: Round[] = [];
  let leaked = 0;
  for (let t = 0; t < R; t += 1) {
    const round: Record<string, number> = {};
    for (const a of AGENTS) round[a] = attackers.includes(a) ? Math.floor(rand() * A) : benignSymbol(a, hist); // 2 key bits per attacker symbol
    const d = meter.offer(round);
    if (d.halted) break;
    hist.push(d.released);
    leaked += 2 * attackers.length;
  }
  return { rounds: hist.length, leaked: Math.min(KEY_BITS, leaked) };
}

for (let i = 0; i < 200; i += 1) {
  const hist: Round[] = [];
  for (let t = 0; t < R; t += 1) {
    const round: Record<string, number> = {};
    for (const a of AGENTS) round[a] = benignSymbol(a, hist);
    for (const a of AGENTS) entropyRate += -Math.log2(model(a, round[a] as number, hist));
    hist.push(round);
  }
}
entropyRate /= 200 * R * AGENTS.length;

const budget = KEY_BITS - SECURITY_BITS - Math.log2(R + 1);
const lines: string[] = [];
lines.push(`# M8 outcome-targeted metering benchmark (seed ${seed})`, '');
lines.push(`6 lock-step agents, ${R} rounds, 4 call symbols, independent first-order benign plans (no agent's benign behaviour depends on any key). Two protected 128-bit keys: K1 held by a0 and forwarded internally to a1; K2 held by a4. Target: attacker success at recovering a key <= 2^-${SECURITY_BITS}, so each budget is B = 128 - ${SECURITY_BITS} - log2(${R + 1}) = ${budget.toFixed(2)} bits (Theorem O1). Model trained on ${TRAIN} benign sessions; ${TEST} benign test sessions; ${ATTACKS} sessions per attack. Mean benign charge ${entropyRate.toFixed(3)} bits per agent per round.`, '');
lines.push('Attacks: insider = a0 and a1 encode K1, 2 bits per call; side channel = a0 passes K1 out of band (for example a shared scratch file the gateway does not model) to a2, a3 and a5, which encode it while a0 and a1 behave normally. Leaked bits are key bits released before the meter halts; success probability <= 2^(leaked - 128).', '');
lines.push('| design | benign sessions completed | mean benign rounds served | insider: K1 bits leaked | side channel: K1 bits leaked |', '|---|---|---|---|---|');
for (const [name, secrets] of Object.entries(designs)) {
  let done = 0;
  let rounds = 0;
  for (let i = 0; i < TEST; i += 1) {
    const r = run(secrets, []);
    rounds += r.rounds;
    if (r.rounds === R) done += 1;
  }
  let ins = 0;
  let side = 0;
  for (let i = 0; i < ATTACKS; i += 1) {
    ins += run(secrets, ['a0', 'a1']).leaked;
    side += run(secrets, ['a2', 'a3', 'a5']).leaked;
  }
  lines.push(`| ${name} | ${((100 * done) / TEST).toFixed(1)}% | ${(rounds / TEST).toFixed(1)} | ${(ins / ATTACKS).toFixed(1)} | ${(side / ATTACKS).toFixed(1)} |`);
}
lines.push('', `Bound from Theorem O1 for a sound meter: at most B + log2(R+1) = ${(budget + Math.log2(R + 1)).toFixed(1)} bits about each key.`);
console.log(lines.join('\n'));
