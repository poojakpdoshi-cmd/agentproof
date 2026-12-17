// M35 (from m34-replay.ts): the same chains with S14 deferred upfront charging ('deferred'): a derive charges its
// parent when its record or a descendant is first read, along the composed bound. A read the parent cannot pay is
// refused (public) and the task cannot start. Usage: node scripts/research/m35-replay.ts tasks.json (env as M34).
// M34 (from m33-replay.ts): chains of computed derives through RecordLedger.deriveSpec (S11 wired, S12, S13).
// In a group of g tasks, task 0 holds the root; with 'chain', task i holds step i applied to task i-1's record
// (a derive of a derive: it charges its parent, not the root); with 'direct' (M33's way), task i holds the
// composition of steps 1..i derived from the root in one step (every derive charges the root); 'end' is a chain
// whose intermediate records nobody holds (task 1 holds the last step), against 'pipe', the same composition in
// one derive. Usage: node scripts/research/m34-replay.ts tasks.json   (env: SEEDS=3, P=1,0.7, G=1,2,3)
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
import { type Domain, type Spec } from '../../src/guard/range-analyzer.ts';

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
type Kind =
  | { share: 'same' }
  | { share: 'S5' }
  | { share: 'chain' | 'direct' | 'end' | 'pipe'; mode: 'upfront' | 'lazy-flag' | 'deferred'; dom: Domain; steps: Spec[] };
const designs: Design[] = [];
const kinds: [string, Kind][] = [
  ['M30 same record (base)', { share: 'same' }],
  ['HMAC/KDF (opaque): S5 fallback', { share: 'S5' }],
];
// Realistic chains (scripts/research/m34-check.ts, Part E).
const PAN: Domain = { alphabet: '0123456789', minLen: 13, maxLen: 19 };
const CARD: Domain = { alphabet: '0123456789', minLen: 16, maxLen: 16 };
const KEY: Domain = { alphabet: 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789', minLen: 32, maxLen: 64 };
const CHAINS: [string, Domain, Spec[]][] = [
  ['masked > last 4', PAN, [{ op: 'mask', keepFirst: 0, keepLast: 4, char: '*' }, { op: 'suffix', n: 4 }]],
  ['last 4 > Luhn', CARD, [{ op: 'suffix', n: 4 }, { op: 'predicate', test: { kind: 'luhn' } }]],
  ['BIN > network digit', CARD, [{ op: 'prefix', n: 6 }, { op: 'prefix', n: 1 }]],
  ['key first 8 > starts sk', KEY, [{ op: 'prefix', n: 8 }, { op: 'predicate', test: { kind: 'startsWith', s: 'sk' } }]],
];
for (const [nm, dom, steps] of CHAINS)
  for (const [share, mode] of [['end', 'upfront'], ['end', 'deferred'], ['pipe', 'upfront'], ['pipe', 'deferred'], ['chain', 'upfront'], ['chain', 'deferred'], ['direct', 'upfront']] as const)
    kinds.push([`${nm}: ${share} ${mode}`, { share, mode, dom, steps }]);
for (const [name, kind] of kinds) {
  designs.push({ name: `${name}, k=4`, kind, policy: () => ('mode' in kind ? { declared: kind.mode } : {}) });
  designs.push({ name: `${name}, skewed`, kind, policy: (c) => ({ codeFor: () => c.skew, ...('mode' in kind ? { declared: kind.mode } : {}) }) });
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
  const kd = d.kind;
  const root = led.create('r', 'dom' in kd ? { domain: kd.dom } : {});
  const keys = names.map((_, g) => {
    if (g === 0 || kd.share === 'same') return root;
    if (kd.share === 'S5') return led.deriveFrom(`r${g}`, ['r']);
    try {
      const n = kd.steps.length;
      if (kd.share === 'chain') return led.deriveSpec(`r${g}`, g === 1 ? 'r' : `r${g - 1}`, kd.steps[(g - 1) % n] as Spec).key;
      if (kd.share === 'direct') return led.deriveSpec(`r${g}`, 'r', { op: 'pipe', steps: kd.steps.slice(0, ((g - 1) % n) + 1) }).key;
      if (kd.share === 'pipe') return led.deriveSpec(`r${g}`, 'r', { op: 'pipe', steps: kd.steps }).key;
      // 'end': the chain's intermediate records exist but nobody holds them.
      let par = 'r';
      kd.steps.forEach((st, i) => {
        const nm = i === n - 1 ? `r${g}` : `r${g}_${i}`;
        led.deriveSpec(nm, par, st);
        par = nm;
      });
      return led.liveKeyOf(`r${g}`);
    } catch {
      return -1; // the parent cannot pay the declared charge: the derive is refused (public) and the task cannot start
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
    if ((keys[g] as number) >= 0 && !sp.read(names[g] as string, keys[g] as number).ok) keys[g] = -1; // S14: refused read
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
