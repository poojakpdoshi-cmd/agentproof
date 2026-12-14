// M5 benchmark: does per-agent leakage accounting survive a team of agents?
// Usage: node benchmarks/multi-agent-m5.ts [seed]
// Synthetic and seeded. Attacker = all agents collude and share a 64..200-bit secret; the external
// observer sees the merged stream of released calls (worst case). Timing is out of scope.
import {
  JointChoiceMeter, LockstepRelease, DONE, planPredictor, roundRobinSchedule, multinomial, log2Big,
  rankInterleaving, unrankInterleaving,
} from '../src/guard/joint-meter.ts';

const seed = Number(process.argv[2] ?? 1337);
let st = seed >>> 0;
const rnd = () => { st = (st + 0x6D2B79F5) >>> 0; let t = st; t = Math.imul(t ^ (t >>> 15), t | 1);
  t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const exp = (mean: number) => -Math.log(1 - rnd()) * mean;
const randBig = (bound: bigint) => { let x = 0n; for (let i = 0; i < 8; i++) x = (x << 32n) | BigInt(Math.floor(rnd() * 2 ** 32)); return x % bound; };

const G = 8, FOLLOW = 0.9, PER_AGENT_B = 16, SECRETS = 200, BENIGN = 2000;
const grants = Array.from({ length: G }, (_, i) => `https://svc${i}.example/`);
const plansFor = (k: number, n: number) => Array.from({ length: k }, () => Array.from({ length: n }, () => grants[Math.floor(rnd() * G)]!));

// Benign team: agent i makes its n calls; each call waits latency+think ~ Exp(mean_i), means 0.5..2.
// Each call follows the plan with prob FOLLOW, else a random other grant. Returns merged order.
function benignSession(plans: string[][]) {
  const means = plans.map(() => 0.5 + 1.5 * rnd());
  const events: { t: number; agent: number; action: string; d: number }[] = [];
  plans.forEach((plan, agent) => { let t = 0; plan.forEach(p => { const d = exp(means[agent]!); t += d;
    events.push({ t, agent, d, action: rnd() < FOLLOW ? p : grants[Math.floor(rnd() * G)]! }); }); });
  return events.sort((a, b) => a.t - b.t);
}

// Lock-step makespan: round r is released when every active agent has its r-th call ready.
function lockstepOverhead(plans: string[][]) {
  const k = plans.length, n = plans[0]!.length;
  const d = plans.map(() => { const m = 0.5 + 1.5 * rnd(); return Array.from({ length: n }, () => exp(m)); });
  const free = Math.max(...d.map(row => row.reduce((a, b) => a + b, 0)));
  let release = 0;
  for (let r = 0; r < n; r++) release = Math.max(...Array.from({ length: k }, (_, i) => release + d[i]![r]!));
  return release / free - 1;
}

// Exact number of complete schedules (agent-label words) a joint meter admits when all agents
// follow their plans, i.e. the interleaving capacity left to the attacker. DP over (counts, last).
function admittedSchedules(k: number, n: number, rho: number, budget: number): number {
  const on = -Math.log2(rho), off = k > 1 ? -Math.log2((1 - rho) / (k - 1)) : Infinity, act = -Math.log2(FOLLOW);
  const N = k * n, base = N * (on + act);
  const D = off > on ? Math.floor((budget - base) / (off - on) + 1e-9) : N;
  if (budget < base) return 0;
  const dims = k, size = (n + 1) ** dims;
  let total = 0;
  // state index = counts in base (n+1); dp[state][last][d]
  const Dm = Math.min(D, N);
  const dp = new Map<number, Float64Array>();
  const get = (s: number) => { let a = dp.get(s); if (!a) { a = new Float64Array((k + 1) * (Dm + 1)); dp.set(s, a); } return a; };
  get(0)[k * (Dm + 1)] = 1; // last = k means "none yet"; expected first agent is 0
  const decode = (s: number) => { const c: number[] = []; for (let i = 0; i < k; i++) { c.push(s % (n + 1)); s = Math.floor(s / (n + 1)); } return c; };
  for (let s = 0; s < size; s++) {
    const cur = dp.get(s); if (!cur) continue;
    const c = decode(s); const done = c.every(x => x === n);
    for (let last = 0; last <= k; last++) for (let d = 0; d <= Dm; d++) {
      const v = cur[last * (Dm + 1) + d]!; if (!v) continue;
      if (done) { total += v; continue; }
      const expected = last === k ? 0 : (last + 1) % k;
      for (let a = 0; a < k; a++) { if (c[a] === n) continue;
        const nd = d + (a === expected ? 0 : 1); if (nd > Dm) continue;
        const ns = s + (n + 1) ** a; get(ns)[a * (Dm + 1) + nd]! += v; }
    }
    dp.delete(s);
  }
  return total;
}

function jointInterrupt(plans: string[][], rho: number, budget: number, sessions: ReturnType<typeof benignSession>[]) {
  let halted = 0;
  for (const ev of sessions) {
    const m = new JointChoiceMeter(plans.map(p => planPredictor(grants, p, FOLLOW)), roundRobinSchedule(plans.length, rho), budget, 10_000);
    if (ev.some(e => !m.charge(e.agent, e.action).allowed)) halted++;
  }
  return halted / sessions.length;
}

const out: string[] = [`# M5 multi-agent composition results (seed ${seed})`, '',
  `${G} grants per agent, plan-following prob ${FOLLOW}, ${SECRETS} random secrets per attack, ${BENIGN} benign team sessions per row.`,
  `Attack: every agent follows its own plan exactly (near-zero per-agent surprisal); the secret is unranked into the order in which agents' calls interleave, and the observer ranks it back.`, '',
  '## 1. Per-agent defenses vs the interleaving attack', '',
  '| agents k | calls/agent n | per-agent analysis promises (sum B_i+log2(T_i+1)), bits | interleaving attack recovered, bits | secrets recovered exactly | lock-step release: distinct observations | lock-step recovered, bits | lock-step makespan overhead (mean) |',
  '|---|---|---|---|---|---|---|---|'];
const rows: Array<[number, number]> = [[2, 12], [2, 24], [3, 12], [4, 12]];
for (const [k, n] of rows) {
  const plans = plansFor(k, n);
  const ns = plans.map(() => n);
  const M = multinomial(ns);
  let ok = 0; const lockObs = new Set<string>();
  for (let i = 0; i < SECRETS; i++) {
    const secret = randBig(M);
    const word = unrankInterleaving(ns, secret);
    // Per-agent meters (budget PER_AGENT_B each) + free interleaving: the observer sees `released`.
    const meters = plans.map(p => new JointChoiceMeter([planPredictor(grants, p, FOLLOW)], roundRobinSchedule(1, 1), PER_AGENT_B, n));
    const pos = ns.map(() => 0); const released: number[] = [];
    const lock = new LockstepRelease(k); const lpos = ns.map(() => 0);
    for (const a of word) {
      if (meters[a]!.charge(0, plans[a]![pos[a]!++]!).allowed) released.push(a);
      lock.submit(a, plans[a]![lpos[a]!++]!);
      if (lpos[a] === n) lock.submit(a, DONE);
    }
    if (released.length === k * n && rankInterleaving(ns, released) === secret) ok++;
    lockObs.add(lock.released.map(e => `${e.agent}${e.action}`).join(' '));
  }
  let over = 0; for (let i = 0; i < 400; i++) over += lockstepOverhead(plans);
  const promised = k * (PER_AGENT_B + Math.log2(n + 1));
  out.push(`| ${k} | ${n} | ${promised.toFixed(1)} | ${log2Big(M).toFixed(1)} | ${ok}/${SECRETS} | ${lockObs.size} | ${Math.log2(lockObs.size).toFixed(1)} | +${(100 * over / 400).toFixed(0)}% |`);
}
out.push('', 'Per-agent call caps (N = n) and the allowlist admit the same plan-following calls, so they leak the same interleaving bits.', '',
  '## 2. Joint meter (one budget over the merged stream), budget set for <=5% benign interruptions', '',
  '| agents k | calls/agent n | schedule rho | budget B (bits) | benign interruptions | interleaving bits left to attacker (exact count) | full interleaving bits | proven team bound B+log2(T+1) |',
  '|---|---|---|---|---|---|---|---|');
for (const [k, n] of rows) {
  const plans = plansFor(k, n);
  const sessions = Array.from({ length: BENIGN }, () => benignSession(plans));
  const full = log2Big(multinomial(plans.map(() => n)));
  for (const rho of [1 / k, 0.5, 0.8].filter((r, i, a) => a.indexOf(r) === i && (k > 1 || r === 1))) {
    // smallest budget (1-bit steps) with <=5% interruptions
    let B = 1; while (jointInterrupt(plans, rho, B, sessions.slice(0, 400)) > 0.05) B += 1;
    const rate = jointInterrupt(plans, rho, B, sessions);
    const left = admittedSchedules(k, n, rho, B);
    out.push(`| ${k} | ${n} | ${rho.toFixed(2)} | ${B} | ${(100 * rate).toFixed(1)}% | ${left ? Math.log2(left).toFixed(1) : '0'} | ${full.toFixed(1)} | ${(B + Math.log2(k * n + 1)).toFixed(1)} |`);
  }
}
console.log(out.join('\n'));
