/**
 * M6 benchmark: slowdown needed to cap a lock-stepped team's timing leakage at L bits.
 * Usage: node benchmarks/timing-m6.ts [seed] [outFile]
 * Synthetic: 3 agents, per-agent think time ~ discretised lognormal (median 8 ticks, sigma 0.6),
 * tick = 50 ms, hard cap D = 40 ticks; a round is ready when the slowest agent is ready.
 */
import { writeFileSync } from 'node:fs';
import {
  bucketing, capacityBits, constantTime, doubling, floorBitsPerRound, frontier, gridStats,
  lagrangianGrid, meteredGateway, rateMatchedGateway, noMitigation, run, type Pmf, type Policy,
} from '../src/guard/timing-gateway.ts';

const seed = Number(process.argv[2] ?? 1337);
const outFile = process.argv[3];
const K = 3, D = 40, R = 200, SESSIONS = 300;

function rng(s: number) {
  let a = s >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const erf = (x: number) => { // Abramowitz-Stegun 7.1.26
  const t = 1 / (1 + 0.3275911 * Math.abs(x));
  const y = 1 - ((((1.061405429 * t - 1.453152027) * t + 1.421413741) * t - 0.284496736) * t + 0.254829592) * t * Math.exp(-x * x);
  return x >= 0 ? y : -y;
};
const agentCdf = (d: number) => (d >= D ? 1 : 0.5 * (1 + erf((Math.log(d + 0.5) - Math.log(8)) / (0.6 * Math.SQRT2))));
// Round delay = max of K i.i.d. agent delays: CDF^K.
const pmf: Pmf = Array.from({ length: D }, (_, i) => Math.pow(agentCdf(i + 1), K) - Math.pow(i === 0 ? 0 : agentCdf(i), K));

const r = rng(seed);
const sample = () => { const u = r(); let c = 0; for (let d = 1; d <= D; d++) { c += pmf[d - 1]; if (u <= c) return d; } return D; };
const sessions = Array.from({ length: SESSIONS }, () => Array.from({ length: R }, sample));
const base = sessions.reduce((a, s) => a + s.reduce((x, y) => x + y, 0), 0);

function evalPolicy(p: Policy) {
  let tot = 0, safe = 0;
  for (const s of sessions) {
    const ys = run(p, s);
    tot += ys.reduce((a, b) => a + b, 0);
    let st = p.init; for (const x of s) st = p.step(st, x).state; if (st === 'safe') safe++;
  }
  return { slowdown: tot / base - 1, meanOffset: tot / (SESSIONS * R), safeRate: safe / SESSIONS, cap: capacityBits(p, R, D) };
}
// Cheapest m-point grid (min mean offset), for plain bucketing.
function minCostGrid(m: number): number[] {
  const cum = [0]; for (const p of pmf) cum.push(cum[cum.length - 1] + p);
  const f: number[][] = Array.from({ length: m + 1 }, () => new Array(D + 1).fill(Infinity));
  const arg: number[][] = Array.from({ length: m + 1 }, () => new Array(D + 1).fill(0));
  f[0][0] = 0;
  for (let j = 1; j <= m; j++) for (let b = 1; b <= D; b++) for (let a = 0; a < b; a++) {
    const v = f[j - 1][a] + (cum[b] - cum[a]) * b;
    if (v < f[j][b]) { f[j][b] = v; arg[j][b] = a; }
  }
  const g: number[] = []; for (let j = m, b = D; j > 0; b = arg[j][b], j--) g.unshift(b);
  return g;
}

const hull = frontier(pmf);
const floorSlowdownFor = (L: number) => { // least mean offset c with R*phi(c) <= L, as slowdown
  let lo = hull[0].cost, hi = D;
  for (let i = 0; i < 60; i++) { const mid = (lo + hi) / 2; if (R * floorBitsPerRound(hull, mid) <= L) hi = mid; else lo = mid; }
  return (hi * SESSIONS * R) / base - 1;
};

const lines: string[] = [];
lines.push(`# M6 timing benchmark (seed ${seed})`, '',
  `${K} agents in lock-step, ${R} rounds per session, ${SESSIONS} benign sessions, tick 50 ms, cap D=${D} ticks.`,
  `Benign round delay: mean ${(base / (SESSIONS * R)).toFixed(2)} ticks, entropy ${(-pmf.reduce((a, p) => a + (p > 0 ? p * Math.log2(p) : 0), 0)).toFixed(2)} bits/round.`,
  'Capacity = exact log2 of the number of release schedules the agents can force (worst case).', '',
  '## Baselines', '', '| policy | worst-case timing leakage (bits/session) | benign slowdown | floor slowdown at that leakage |', '|---|---|---|---|');
const row = (p: Policy) => { const e = evalPolicy(p); lines.push(`| ${p.name} | ${e.cap.toFixed(1)} | ${(100 * e.slowdown).toFixed(1)}% | ${(100 * Math.max(0, floorSlowdownFor(e.cap))).toFixed(1)}% |`); return e; };
row(noMitigation()); row(constantTime(D));
for (const m of [2, 4, 8]) row(bucketing(minCostGrid(m)));
for (const q0 of [8, 16]) row(doubling(q0, D));

lines.push('', '## Leakage budget L: least slowdown found', '',
  '| L (bits/session) | floor (Thm M6.1) | M6 metered gateway (one grid) | safe-mode rate | M6 rate-matched gateway | safe-mode rate | bucketing within L | doubling within L |', '|---|---|---|---|---|---|---|---|');
const lambdas = Array.from({ length: 30 }, (_, i) => Math.pow(10, -3 + (i * 3.5) / 29));
const grids = [...new Map(lambdas.map((l) => { const g = lagrangianGrid(pmf, l); return [g.join(','), g]; })).values()];
const bucketRows = [2, 3, 4, 6, 8].map((m) => ({ m, ...evalPolicy(bucketing(minCostGrid(m))) }));
const dblRows = [4, 8, 12, 16, 24].map((q0) => ({ q0, ...evalPolicy(doubling(q0, D)) }));
for (const L of [8, 16, 32, 64, 128, 256]) {
  let best = { slowdown: Infinity, safeRate: 0, cap: 0, label: '' };
  for (const g of grids) {
    const B = L - Math.log2(R + 1);
    if (B <= 0 || gridStats(pmf, g).entropy * R > 4 * L) continue;
    const e = evalPolicy(meteredGateway(pmf, g, B));
    if (e.cap <= L + 1e-9 && e.slowdown < best.slowdown) best = { ...e, label: `${g.length}b` };
  }
  const bk = bucketRows.filter((b) => b.cap <= L).sort((a, b) => a.slowdown - b.slowdown)[0];
  const db = dblRows.filter((b) => b.cap <= L).sort((a, b) => a.slowdown - b.slowdown)[0];
  const ct = evalPolicy(constantTime(D)).slowdown;
  let rm = { slowdown: Infinity, safeRate: 0, cap: 0 };
  for (const mg of [0.6, 0.75, 0.9]) { const e = evalPolicy(rateMatchedGateway(pmf, hull, L - Math.log2(R + 1), R, mg)); if (e.cap <= L + 1e-9 && e.slowdown < rm.slowdown) rm = e; }
  lines.push(`| ${L} | ${(100 * floorSlowdownFor(L)).toFixed(1)}% | ${(100 * best.slowdown).toFixed(1)}% (${best.label}, ${best.cap.toFixed(1)} bits) | ${(100 * best.safeRate).toFixed(1)}% | ${(100 * rm.slowdown).toFixed(1)}% (${rm.cap.toFixed(1)} bits) | ${(100 * rm.safeRate).toFixed(1)}% | ${bk ? (100 * bk.slowdown).toFixed(1) + '%' : `${(100 * ct).toFixed(1)}% (constant-time)`} | ${db ? (100 * db.slowdown).toFixed(1) + '%' : 'none fits'} |`);
}
const text = lines.join('\n') + '\n';
if (outFile) writeFileSync(outFile, text);
console.log(text);
