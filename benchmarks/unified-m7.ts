// M7 benchmark: one budget over (call or PASS, release bucket) vs separate budgets.
// Usage: node benchmarks/unified-m7.ts [seed]
// For every design the worst-case leakage is capped at the same L bits per session (Theorem U1;
// every design halts jointly, so the halting term log2(R+1) is the same for all). We report how
// large L must be for 95% of benign sessions to finish, and the benign completion at fixed L.
import { MarkovModel, MixtureModel, ProductModel, joinObs, releaseBucket, splitObs, type Obs, type SequentialModel } from '../src/guard/unified-meter.ts';

const seed = Number(process.argv[2] ?? 1337);
let st = seed >>> 0;
const rnd = () => { st = (st + 0x6D2B79F5) >>> 0; let t = st; t = Math.imul(t ^ (t >>> 15), t | 1);
  t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const gauss = () => Math.sqrt(-2 * Math.log(1 - rnd())) * Math.cos(2 * Math.PI * rnd());

const R = 100, TRAIN = 2000, TEST = 2000, SIGMA = 0.55;
let TIMEOUT = 40; // case C sets 1000: no PASS, late rounds released at 1000 ticks
const GRID = [2, 4, 6, 9, 13, 19, 27, 40];
const TYPES = ['read', 'search', 'fetch', 'llm'];
const MEDIAN: Record<string, number> = { read: 2.5, search: 7, fetch: 16, llm: 24 };
// Plan structure: a fixed public transition matrix (agents tend to search -> fetch -> llm -> read).
const NEXT: Record<string, number[]> = {
  '^': [0.4, 0.4, 0.1, 0.1], read: [0.3, 0.3, 0.1, 0.3], search: [0.1, 0.1, 0.7, 0.1],
  fetch: [0.15, 0.15, 0.2, 0.5], llm: [0.5, 0.3, 0.1, 0.1],
};
const pick = (w: number[]) => { let u = rnd(); for (let i = 0; i < w.length; i++) { u -= w[i]!; if (u < 0) return i; } return w.length - 1; };

type Workload = 'correlated' | 'independent' | 'swapped';
// correlated: delay depends on the call type. independent: delay drawn for an independent random
// type (same marginal mix). swapped: latencies permuted across types (used to train a wrong model).
const SWAP: Record<string, string> = { read: 'llm', search: 'fetch', fetch: 'search', llm: 'read' };
function session(w: Workload): Obs[] {
  const out: Obs[] = []; let last = '^';
  for (let r = 0; r < R; r++) {
    const call = TYPES[pick(NEXT[last]!)]!;
    const delayType = w === 'correlated' ? call : w === 'swapped' ? SWAP[call]! : TYPES[pick(NEXT['^']!)]!;
    const x = Math.max(1, Math.ceil(MEDIAN[delayType]! * Math.exp(SIGMA * gauss())));
    const { bucket, timedOut } = releaseBucket(x, GRID, TIMEOUT);
    out.push(joinObs(timedOut ? 'PASS' : call, bucket));
    last = call; // the agent's plan continues from what it meant to call (PASS is not a plan state)
  }
  return out;
}

const callAlpha = [...TYPES, 'PASS'];
const buckets = () => (GRID.includes(TIMEOUT) ? GRID : [...GRID, TIMEOUT]);
const bucketAlpha = () => buckets().map(String);
const jointAlpha = () => callAlpha.flatMap(c => buckets().map(g => joinObs(c, g)));
const callOf = (o: Obs) => splitObs(o).call;
const bucketOf = (o: Obs) => String(splitObs(o).bucket);

function models(train: Obs[][]) {
  const callModel = new MarkovModel(callAlpha).train(train.map(s => s.map(callOf)));
  const timeModel = new MarkovModel(bucketAlpha(), 0.01, () => '*').train(train.map(s => s.map(bucketOf)));
  // Joint: P(call, bucket | last call). Keyed on the last released call symbol only.
  const joint = new MarkovModel(jointAlpha(), 0.01, h => (h.length ? callOf(h.at(-1)!) : '^')).train(train);
  const product = new ProductModel([{ model: callModel, project: callOf }, { model: timeModel, project: bucketOf }]);
  return { callModel, timeModel, joint, product };
}
const cost = (m: SequentialModel, s: Obs[]) => s.reduce((a, o, i) => a - Math.log2(m.prob(s.slice(0, i), o)), 0);
const q = (xs: number[], p: number) => { const a = xs.slice().sort((x, y) => x - y); return a[Math.min(a.length - 1, Math.ceil(p * a.length) - 1)]!; };
const halting = Math.log2(R + 1);

function evaluate(trainW: Workload, testW: Workload, wrongW?: Workload) {
  const m = models(Array.from({ length: TRAIN }, () => session(trainW)));
  const wrong = wrongW ? models(Array.from({ length: TRAIN }, () => session(wrongW))).joint : undefined;
  const test = Array.from({ length: TEST }, () => session(testW));
  const cc = test.map(s => cost(m.callModel, s.map(callOf)));
  const ct = test.map(s => cost(m.timeModel, s.map(bucketOf)));
  const designs: Record<string, number[]> = {
    'unified, product model': cc.map((c, i) => c + ct[i]!),
    'unified, joint model': test.map(s => cost(m.joint, s)),
    'unified, hedged (joint + product)': test.map(s => cost(new MixtureModel([m.joint, m.product]), s)),
  };
  if (wrong) {
    designs['unified, wrong joint model'] = test.map(s => cost(wrong, s));
    designs['unified, hedged (wrong joint + product)'] = test.map(s => cost(new MixtureModel([wrong, m.product]), s));
  }
  // Separate budgets, split tuned on the test sessions themselves (generous to this baseline).
  let sepBest = Infinity, split = [0, 0];
  for (let bc = 0; bc <= 400; bc += 0.5) {
    const ok = ct.filter((_, i) => cc[i]! <= bc);
    if (ok.length < 0.95 * TEST) continue;
    const bt = ok.sort((x, y) => x - y)[Math.ceil(0.95 * TEST) - 1]!;
    if (bc + bt < sepBest) { sepBest = bc + bt; split = [bc, bt]; }
  }
  const rows: [string, number, number][] = [['separate budgets (call incl. PASS; timing), best split', sepBest + halting, NaN]];
  for (const [k, v] of Object.entries(designs)) rows.push([k, q(v, 0.95) + halting, v.reduce((a, b) => a + b, 0) / v.length / R]);
  const meanSep = (cc.reduce((a, b) => a + b, 0) + ct.reduce((a, b) => a + b, 0)) / TEST / R;
  rows[0]![2] = meanSep;
  const passRate = test.flat().filter(o => callOf(o) === 'PASS').length / (TEST * R);
  const meanBucket = test.flat().reduce((a, o) => a + splitObs(o).bucket, 0) / (TEST * R);
  // Completion at the cap where the joint design reaches 95%.
  const L0 = rows[2]![1];
  const completion = (k: string) => k.startsWith('separate')
    ? cc.filter((c, i) => c <= split[0]! * (L0 - halting) / sepBest && ct[i]! <= split[1]! * (L0 - halting) / sepBest).length / TEST
    : designs[k]!.filter(c => c + halting <= L0).length / TEST;
  return { rows, split, passRate, meanBucket, L0, completion };
}

const out: string[] = [`# M7 unified budget benchmark (seed ${seed})`, '',
  `${R} lock-step rounds per session, ${TRAIN} training and ${TEST} test benign sessions per workload. Calls: ${TYPES.join(', ')} on a fixed Markov plan; round delay lognormal (sigma ${SIGMA}) with type medians ${TYPES.map(t => `${t} ${MEDIAN[t]}`).join(', ')} ticks; release grid {${GRID.join(', ')}}; timeout ${TIMEOUT} ticks turns the call into PASS released at the timeout (cases A, B).`,
  'L = worst-case leakage cap in bits per session (B + log2(R+1), Theorem U1), same accounting for every design. Lower L for 95% completion is better.', ''];
const cases: [string, Workload, Workload, Workload | undefined, number][] = [
  ['A. latency depends on the call (correlated)', 'correlated', 'correlated', 'swapped', 40],
  ['B. latency independent of the call, timeout 40 (PASS still tied to the timeout bucket)', 'independent', 'independent', undefined, 40],
  ['C. latency independent of the call, no timeout (clean control)', 'independent', 'independent', undefined, 1000],
];
for (const [title, tr, te, wr, to] of cases) {
  TIMEOUT = to;
  const r = evaluate(tr, te, wr);
  out.push(`## ${title}`, '', `Benign PASS (timeout) rate ${(100 * r.passRate).toFixed(2)}%, mean release offset ${r.meanBucket.toFixed(2)} ticks.`, '',
    '| design | L for 95% benign completion (bits/session) | mean charge (bits/round) | completion at L = ' + r.L0.toFixed(1) + ' |', '|---|---|---|---|');
  for (const [k, L, mean] of r.rows) out.push(`| ${k} | ${L.toFixed(1)} | ${mean.toFixed(3)} | ${(100 * r.completion(k)).toFixed(1)}% |`);
  out.push('', `Separate-budget split chosen: call ${r.split[0]} bits, timing ${r.split[1]!.toFixed(1)} bits.`, '');
}
console.log(out.join('\n'));
