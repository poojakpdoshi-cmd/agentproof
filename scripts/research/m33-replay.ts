// M33 (from m32-replay.ts): d computed by the range analyzer for real derivations. M32: replay the BrowseComp-Plus traces (as m31-replay.ts) with g tasks where task 0 holds a root record and
// the others hold records derived from it: M30 full inheritance against M32 declared derives (S9). Usage: node scripts/research/m32-replay.ts tasks.json   (env: SEEDS=3, P=1,0.7)
// Rank model (synthetic, no real planner): the agent's real query is the planner's top candidate with
// probability p, otherwise one of ranks 1..3, drawn by a fixed hash of (task, search index). Uniform k = 4
// does not depend on the rank, so the M30 baseline is unchanged. Under k = 1 a real query that is not the top
// candidate cannot be sent: the picker is refused, publishes the anchor and ends.
import { readFileSync } from 'node:fs';
import { stepCode, type SearchProvider } from '../../src/guard/planner-split.ts';
import { RecordLedger, type RecordPolicy } from '../../src/guard/record-ledger.ts';
import { RecordSplit } from '../../src/guard/record-split.ts';
import { analyze, type Domain, type Spec } from '../../src/guard/range-analyzer.ts';

type Ev = [string, string, string[]];
const B = 103.05;
const CAP = 4;
const H = 16;
const KMAX = 4;
const tasks: { ev: Ev[]; qlen: number }[] = JSON.parse(readFileSync(process.argv[2] as string, 'utf8'));
const SEEDS = Number(process.env.SEEDS ?? 3);
const PS = (process.env.P ?? '1,0.7').split(',').map(Number);
const counts = tasks.map((t) => ({ s: t.ev.filter((e) => e[0] === 's').length, v: t.ev.filter((e) => e[0] === 'v').length }));
const tot = counts.reduce((a, c) => ({ s: a.s + c.s, v: a.v + c.v }), { s: 0, v: 0 });

function rng(seed: number): () => number {
  let x = seed;
  return () => ((x = (x * 1103515245 + 12345) % 2147483648) / 2147483648);
}
function rank(task: number, n: number, p: number): number {
  const u = rng(task * 7919 + n * 104729 + 17);
  u();
  const a = u();
  return a < p ? 0 : 1 + Math.floor(u() * (KMAX - 1));
}

type Codes = { k4: Record<string, number>; k1: Record<string, number>; skew: Record<string, number> };
type Design = { name: string; kind: Kind; policy: (c: Codes) => Partial<RecordPolicy> };
const W = 0.7; // skewed code: top candidate gets 0.7 of the search mass, ranks 1..3 share 0.3
// Each design says how the group's records are made: g = 1 is one task per record; otherwise task 0 holds the
// root r and every other task holds its own record, the same root (M30 sharing), a full-inheritance derive
// (M30 S5), or a declared derive with leak d (M32 S9, upfront or lazy + flag).
type Kind = { share: 'same' } | { share: 'S5' } | { share: 'S9'; mode: 'upfront' | 'lazy-flag'; d: number };
const designs: Design[] = [];
const kinds: [string, Kind][] = [
  ['M30 same record (base)', { share: 'same' }],
  ['HMAC/KDF (opaque): S5 fallback', { share: 'S5' }],
];
// d from the analyzer (scripts/research/m33-check.ts, Part D): each other task holds one of these derivations.
const REAL: [string, Spec, Domain][] = [
  ['Luhn ok', { op: 'predicate', test: { kind: 'luhn' } }, { alphabet: '0123456789', minLen: 16, maxLen: 16 }],
  ['amount bucket', { op: 'bucket', edges: [100, 1000, 10000, 100000] }, { alphabet: '0123456789', minLen: 1, maxLen: 7 }],
  ['year by decade', { op: 'bucket', edges: Array.from({ length: 13 }, (_, i) => 1900 + 10 * i) }, { alphabet: '0123456789', minLen: 4, maxLen: 4 }],
  ['key length', { op: 'length' }, { alphabet: 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789', minLen: 32, maxLen: 64 }],
  ['card last 4', { op: 'suffix', n: 4 }, { alphabet: '0123456789', minLen: 16, maxLen: 16 }],
  ['card masked', { op: 'mask', keepFirst: 0, keepLast: 4, char: '*' }, { alphabet: '0123456789', minLen: 13, maxLen: 19 }],
  ['card BIN', { op: 'prefix', n: 6 }, { alphabet: '0123456789', minLen: 16, maxLen: 16 }],
  ['key first 8', { op: 'prefix', n: 8 }, { alphabet: 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789', minLen: 32, maxLen: 64 }],
];
for (const [nm, sp, dom] of REAL) {
  const d = (analyze(sp, dom) as { d: number }).d;
  kinds.push([`${nm} d=${d.toFixed(2)} upfront`, { share: 'S9', mode: 'upfront', d }]);
  if (d < 20) kinds.push([`${nm} d=${d.toFixed(2)} lazy`, { share: 'S9', mode: 'lazy-flag', d }]);
}
for (const [name, kind] of kinds) {
  designs.push({ name: `${name}, k=4`, kind, policy: () => (kind.share === 'S9' ? { declared: kind.mode } : {}) });
  designs.push({ name: `${name}, skewed`, kind, policy: (c) => ({ codeFor: () => c.skew, ...(kind.share === 'S9' ? { declared: kind.mode } : {}) }) });
}

function runGroup(idx: number[], d: Design, p: number): boolean[] {
  const cs = idx.map((i) => counts[i] as { s: number; v: number });
  const ns = tot.s - cs.reduce((a, c) => a + c.s, 0) + 1;
  const nv = tot.v - cs.reduce((a, c) => a + c.v, 0) + 1;
  const nt = tasks.length - idx.length + 1;
  const z = ns + nv + nt;
  const pS = 1 / 64;
  const pr = { silent: pS, stop: ((1 - pS) * nt) / z, search: ((1 - pS) * ns) / z, visit: ((1 - pS) * nv) / z };
  const k4 = stepCode(KMAX, CAP, pr, H);
  const k1 = stepCode(1, CAP, pr, H);
  const skew = { ...k4 };
  for (let i = 0; i < KMAX; i += 1) skew[`search:${i}`] = pr.search * (i === 0 ? W : (1 - W) / (KMAX - 1));
  const names = idx.map((i) => `t${i}`);
  const led = new RecordLedger({ B, code: k4, ...d.policy({ k4, k1, skew }) });
  const root = led.create('r');
  const keys = names.map((_, g) => {
    if (g === 0 || d.kind.share === 'same') return root;
    if (d.kind.share === 'S5') return led.deriveFrom(`r${g}`, ['r']);
    try {
      return led.deriveDeclared(`r${g}`, ['r'], d.kind.d);
    } catch {
      return -1; // the root cannot pay the declared charge: the derive is refused (public) and the task cannot start
    }
  });
  const sp = new RecordSplit(led, { k: KMAX, resultCap: CAP, visitDepth: H });
  const evs = idx.map((i) => (tasks[i] as { ev: Ev[] }).ev);
  idx.forEach((ti, g) => {
    const searches = (evs[g] as Ev[]).filter((e) => e[0] === 's');
    let n = 0;
    const provider: SearchProvider = { personalised: false, search: () => (searches[n++]?.[2] ?? []).slice(), fetch: (id) => id };
    // The planner ranks the real next query at rank(task, n) among KMAX candidates.
    const planner = (v: { queries: readonly string[] }) => {
      const j = v.queries.length;
      const real = (searches[j]?.[1] ?? '') as string;
      const r = rank(ti, j, p);
      return Array.from({ length: KMAX }, (_, c) => (c === r ? real : `${real} (alt ${c})`));
    };
    sp.addPicker(names[g] as string, 'O1', provider, planner);
    if ((keys[g] as number) >= 0) sp.read(names[g] as string, keys[g] as number);
  });
  const pos = idx.map(() => 0);
  const nsr = idx.map(() => 0);
  const done = keys.map((k) => k < 0);
  const okv = idx.map(() => false);
  const act = (g: number): void => {
    const nm = names[g] as string;
    const ev = evs[g] as Ev[];
    const ps = pos[g] as number;
    let r;
    if (ps === ev.length) r = sp.step(nm, { kind: 'stop' });
    else {
      const e = ev[ps] as Ev;
      if (e[0] === 's') {
        const rk = rank(idx[g] as number, nsr[g] as number, p);
        r = rk >= sp.kNow(nm) ? { ok: false as const } : sp.step(nm, { kind: 'search', pick: rk });
        if (r.ok) nsr[g] = (nsr[g] as number) + 1;
      } else {
        const lists = sp.results(nm);
        let back = -1;
        let ref = -1;
        for (let h = 0; h < Math.min(H, lists.length); h += 1) {
          ref = (lists[lists.length - 1 - h] as readonly string[]).indexOf(e[1]);
          if (ref >= 0) {
            back = h;
            break;
          }
        }
        r = back < 0 ? { ok: false as const } : sp.step(nm, { kind: 'visit', ref, back });
      }
    }
    if (!r.ok) {
      sp.anchor(nm);
      done[g] = true;
      return;
    }
    if (ps === ev.length) {
      okv[g] = true;
      done[g] = true;
    } else pos[g] = ps + 1;
  };
  while (done.some((x) => !x)) for (let g = 0; g < idx.length; g += 1) if (!done[g]) act(g);
  return okv;
}

for (const p of PS) {
  console.log(`\n== p(real query is top candidate) = ${p}`);
  for (const d of designs) {
    const out: string[] = [];
    for (const g of (process.env.G ?? '1,2,3').split(',').map(Number)) {
      const seeds = g === 1 ? [0] : Array.from({ length: SEEDS }, (_, s) => s);
      let tAcc = 0;
      let gAll = 0;
      let gTot = 0;
      for (const seed of seeds) {
        const order = tasks.map((_, i) => i);
        if (seed > 0) {
          const r = rng(1000 + seed);
          for (let i = order.length - 1; i > 0; i -= 1) {
            const j = Math.floor(r() * (i + 1));
            [order[i], order[j]] = [order[j] as number, order[i] as number];
          }
        }
        for (let s = 0; s < order.length; s += g) {
          const res = runGroup(order.slice(s, s + g), d, p);
          tAcc += res.filter(Boolean).length;
          gAll += res.every(Boolean) ? 1 : 0;
          gTot += 1;
        }
      }
      out.push(`g=${g} ${((100 * tAcc) / (tasks.length * seeds.length)).toFixed(1)} / ${((100 * gAll) / gTot).toFixed(1)}`);
    }
    console.log(`${d.name.padEnd(40)} | ${out.join(' | ')}`);
  }
}
