// M34: S11 wired into the record ledger's derive path (docs/research/M34_WIRED_DERIVE.md).
// Part A: the domain check at creation. Bound computed over the declared domain vs the true range over the
//         values actually admitted, with and without the check.
// Part B: restricted Kraft check with more holders and chains of computed derives (built through deriveSpec).
// Part C: negative controls for chains (N16 wrong domain, N17 one shared min cap, N18 skipped parent).
// Part D: N14 (a context reads the key but is charged as a holder of the derivative only).
// Part E: computed d along realistic chains.
// Usage: node scripts/research/m34-check.ts
import { RecordLedger } from '../../src/guard/record-ledger.ts';
import { solveChain, type ChainCase, type DerivedDef, type HolderDef } from '../../src/guard/chain-derive.ts';
import { analyze, compile, domainSize, enumerate, type Domain, type Spec } from '../../src/guard/range-analyzer.ts';

const f3 = (x: number) => x.toFixed(3);
const k = (x: number) => (x > 1 + 1e-9 ? `**${f3(x)}**` : f3(x));
let seed = 20261217;
const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648);
const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rnd() * xs.length)] as T;

// ---------------- Part A ----------------
function randStep(depth: number): Spec {
  const op = pick(depth > 0 ? ['predicate', 'prefix', 'suffix', 'mask', 'length', 'bucket'] : ['predicate', 'prefix', 'suffix', 'mask', 'length', 'bucket', 'pipe']);
  switch (op) {
    case 'predicate':
      return { op, test: pick([{ kind: 'luhn' as const }, { kind: 'startsWith' as const, s: '1' }, { kind: 'lengthBetween' as const, lo: 1, hi: 2 }]) };
    case 'prefix':
    case 'suffix':
      return { op, n: pick([1, 2, 3]) };
    case 'mask':
      return { op, keepFirst: pick([0, 1]), keepLast: pick([0, 1, 2]), char: '*' };
    case 'length':
      return { op };
    case 'bucket':
      return { op, edges: pick([[2], [1, 3], [5, 50]]), radix: pick([2, 10]) };
    default:
      return { op: 'pipe', steps: [randStep(1), randStep(1)] };
  }
}
const DECL: Domain[] = [
  { alphabet: '01', minLen: 1, maxLen: 3 },
  { alphabet: '0123456789', minLen: 2, maxLen: 3 },
  { alphabet: '01a', minLen: 1, maxLen: 2 },
];
// Values that reach the ledger: the declared domain plus a few outside it (too long, empty, other characters).
const OUTSIDE = ['', '2', '0000', '01011', '1x', 'a1b2c'];
console.log('## Part A: domain check at creation');
console.log('Bound over the declared domain against the true range over the values actually admitted as records.');
console.log('| check at create | derivations x domains | bounded | bound < true range | records refused | records kept as S5 |');
console.log('|---|---|---|---|---|---|');
const SPECS_A = Array.from({ length: 300 }, () => randStep(0));
for (const rule of ['none (UNSOUND)', 'refuse', 's5'] as const) {
  let pairs = 0;
  let bounded = 0;
  let bad = 0;
  let refused = 0;
  let kept = 0;
  for (const dom of DECL) {
    const vals = [...enumerate(dom), ...OUTSIDE];
    // Which values become records, and with what domain, by the ledger's own create.
    const admitted: { x: string; bounded: boolean }[] = [];
    for (const x of vals) {
      const l = new RecordLedger({ B: 8, code: { silent: 0.5, a: 0.5 }, declared: 'upfront', ...(rule === 'none (UNSOUND)' ? { unsafeSkipDomainCheck: true } : { outOfDomain: rule }) });
      try {
        l.create('key', { domain: dom, value: x });
      } catch {
        refused += 1;
        continue;
      }
      const dm = l.domainOf('key');
      if (!dm) kept += 1;
      admitted.push({ x, bounded: !!dm });
    }
    for (const sp of SPECS_A) {
      pairs += 1;
      const b = analyze(sp, dom);
      if (!b) continue;
      bounded += 1;
      const f = compile(sp);
      // The analyzer's bound is used only for the records created with a bounded domain.
      const tr = new Set(admitted.filter((a) => a.bounded).map((a) => f(a.x))).size;
      if (b.count + 1e-9 < tr) bad += 1;
    }
  }
  console.log(`| ${rule} | ${pairs} | ${bounded} | **${bad}** | ${refused / 1} | ${kept} |`);
}
console.log('(records refused / kept as S5 are counted once per declared domain and value: 3 domains x 6 outside values)');

// ---------------- Part B ----------------
const D1: Domain = { alphabet: '01', minLen: 1, maxLen: 3 }; // 14 values
const T: DerivedDef = { record: 'T', parent: 'key', spec: { op: 'suffix', n: 2 } };
const U: DerivedDef = { record: 'U', parent: 'key', spec: { op: 'predicate', test: { kind: 'startsWith', s: '1' } } };
const T2: DerivedDef = { record: 'T2', parent: 'T', spec: { op: 'bucket', edges: [2], radix: 2 } };
const T3: DerivedDef = { record: 'T3', parent: 'T', spec: { op: 'predicate', test: { kind: 'endsWith', s: '1' } } };
const T4: DerivedDef = { record: 'T4', parent: 'T2', spec: { op: 'predicate', test: { kind: 'startsWith', s: '1' } } };
const L: DerivedDef = { record: 'L', parent: 'key', spec: { op: 'length' } };
const L2: DerivedDef = { record: 'L2', parent: 'L', spec: { op: 'suffix', n: 1 } };
const h = (ctx: string, ...holds: string[]): HolderDef => ({ ctx, holds });
type Sc = { name: string; derived: DerivedDef[]; holders: HolderDef[]; R: number; measure?: string };
const SCEN: Sc[] = [
  { name: 'two derivatives of K: P1 K, P2 T, P3 U', derived: [T, U], holders: [h('P1', 'key'), h('P2', 'T'), h('P3', 'U')], R: 4 },
  { name: 'one derivative, two holders: P1 K, P2 T, P3 T', derived: [T], holders: [h('P1', 'key'), h('P2', 'T'), h('P3', 'T')], R: 4 },
  { name: 'chain K > T > T2: P1 K, P2 T, P3 T2', derived: [T, T2], holders: [h('P1', 'key'), h('P2', 'T'), h('P3', 'T2')], R: 4 },
  { name: 'chain, end only: P1 K, P2 T2 (T unheld)', derived: [T, T2], holders: [h('P1', 'key'), h('P2', 'T2')], R: 5 },
  { name: 'siblings under T: P1 K, P2 T2, P3 T3', derived: [T, T2, T3], holders: [h('P1', 'key'), h('P2', 'T2'), h('P3', 'T3')], R: 4 },
  { name: 'holder of T and T2, holder of T2: P1 K, P2 T+T2, P3 T2', derived: [T, T2], holders: [h('P1', 'key'), h('P2', 'T', 'T2'), h('P3', 'T2')], R: 4 },
  { name: 'depth 3 K > T > T2 > T4: P1 K, P2 T, P3 T2, P4 T4', derived: [T, T2, T4], holders: [h('P1', 'key'), h('P2', 'T'), h('P3', 'T2'), h('P4', 'T4')], R: 3 },
  { name: 'four holders: P1 K, P2 T, P3 T2, P4 U', derived: [T, T2, U], holders: [h('P1', 'key'), h('P2', 'T'), h('P3', 'T2'), h('P4', 'U')], R: 3 },
  { name: "T's own budget: P1 T, P2 T2, P3 T3 (measure T)", derived: [T, T2, T3], holders: [h('P1', 'T'), h('P2', 'T2'), h('P3', 'T3')], R: 4, measure: 'T' },
  { name: "L's own budget, S13 cap: P1 L, P2 L2 (measure L)", derived: [L, L2], holders: [h('P1', 'L'), h('P2', 'L2')], R: 5, measure: 'L' },
];
const run = (s: Sc, mode: 'upfront' | 'lazy-flag', B: number, policy = {}, R = s.R) => {
  const c: ChainCase = { B, R, mode, root: D1, derived: s.derived, holders: s.holders, policy, ...(s.measure ? { measure: s.measure } : {}) };
  const t0 = Date.now();
  const r = solveChain(c);
  return { ...r, ms: Date.now() - t0 };
};
const dstr = (d: Record<string, number | null>, rg: Record<string, number>) =>
  Object.entries(d)
    .map(([n, v]) => `${n} ${v === null ? 'S5' : f3(v)} (N ${rg[n]})`)
    .join(', ');
console.log('\n## Part B: more holders and chains of computed derives (sound rules), root domain 14 values');
console.log('| scenario | computed d (true N) | mode | B, R | views | Kraft | max charge | ms |');
console.log('|---|---|---|---|---|---|---|---|');
for (const s of SCEN)
  for (const B of [6, 8])
    for (const mode of ['upfront', 'lazy-flag'] as const) {
      const R = B === 8 ? Math.max(2, s.R - 1) : s.R;
      const r = run(s, mode, B, {}, R);
      console.log(`| ${s.name} | ${dstr(r.d, r.range)} | ${mode} | ${B}, ${R} | ${r.views} | ${k(r.kraft)} | ${r.maxCharge.toFixed(2)} | ${r.ms} |`);
    }

// ---------------- Part C ----------------
console.log('\n## Part C: negative controls for chains');
console.log('| control | scenario | computed d | mode | B, R | views | Kraft | sound rule Kraft |');
console.log('|---|---|---|---|---|---|---|---|');
type Ctl = { name: string; s: Sc; modes: ('upfront' | 'lazy-flag')[]; policy: object };
const CTL: Ctl[] = [
  { name: 'N16 chained step analyzed on the root domain', s: SCEN[9] as Sc, modes: ['upfront', 'lazy-flag'], policy: { unsafeChainRootDomain: true } },
  { name: 'N17 lazy chain keeps one cap, its smallest d', s: SCEN[2] as Sc, modes: ['lazy-flag'], policy: { unsafeChainMinCap: true } },
  { name: 'N17 lazy chain keeps one cap, its smallest d', s: SCEN[5] as Sc, modes: ['lazy-flag'], policy: { unsafeChainMinCap: true } },
  { name: 'N17 lazy chain keeps one cap, its smallest d', s: SCEN[6] as Sc, modes: ['lazy-flag'], policy: { unsafeChainMinCap: true } },
  { name: 'N18 upfront chained derive charges the root, not its parent', s: SCEN[8] as Sc, modes: ['upfront'], policy: { unsafeChainSkipsParent: true } },
  { name: 'N18 upfront chained derive charges the root, not its parent', s: { name: "P1 T, P2 T2 (measure T)", derived: [T, T2], holders: [h('P1', 'T'), h('P2', 'T2')], R: 5, measure: 'T' }, modes: ['upfront'], policy: { unsafeChainSkipsParent: true } },
];
for (const c of CTL)
  for (const B of [6, 8])
    for (const mode of c.modes) {
      const R = B === 8 ? Math.max(2, c.s.R - 1) : c.s.R;
      const r = run(c.s, mode, B, c.policy, R);
      const ok = run(c.s, mode, B, {}, R);
      console.log(`| ${c.name} | ${c.s.name} | ${dstr(r.d, r.range)} | ${mode} | ${B}, ${R} | ${r.views} | ${k(r.kraft)} | ${f3(ok.kraft)} |`);
    }

// ---------------- Part D ----------------
console.log('\n## Part D: N14, a context that reads K but whose taint shows only T (charged as a holder of T)');
console.log('| derivation | P1 (holder of K) | mode | B, R | views | Kraft | max charge to K |');
console.log('|---|---|---|---|---|---|---|');
const PRED: DerivedDef = { record: 'T', parent: 'key', spec: { op: 'predicate', test: { kind: 'startsWith', s: '1' } } };
for (const [nm, der] of [['startsWith 1 (d 1)', PRED], ['last-2 (d 2.585)', T]] as const)
  for (const p1 of ['active', 'quiet', 'absent'] as const)
    for (const mode of ['upfront', 'lazy-flag'] as const)
      for (const R of [5, 6, 7]) {
        if (p1 === 'active' && R > 5) continue;
        const holders: HolderDef[] = [{ ctx: 'P2', holds: ['key'], taint: ['T'] }];
        if (p1 !== 'absent') holders.unshift({ ctx: 'P1', holds: ['key'], quiet: p1 === 'quiet' });
        const r = solveChain({ B: 6, R, mode, root: D1, derived: [der], holders });
        console.log(`| ${nm} | ${p1} | ${mode} | 6, ${R} | ${r.views} | ${r.kraft > 1 + 1e-9 ? `**${f3(r.kraft)}**` : `${f3(r.kraft)} (not caught)`} | ${r.maxCharge.toFixed(2)} |`);
      }
// The wired path: a value only leaves the ledger through readValue, which taints the reader.
{
  const l = new RecordLedger({ B: 6, code: { silent: 0.5, a: 0.25, b: 0.25 }, anchor: 'silent', declared: 'lazy-flag' });
  const kk = l.create('key', { domain: D1, value: '101' });
  const tk = l.deriveSpec('T', 'key', T.spec).key;
  l.open('P2');
  const a = l.readValue('P2', tk);
  const b = l.readValue('P2', kk);
  console.log(`\nWired path: P2 reads T (${a.ok ? a.value : a.reason}), then K: ${b.ok ? `value given, P2 taint now ${l.taintOf('P2').join(',')} (versions), the read charged` : b.reason}.`);
}

// ---------------- Part E ----------------
const CARD: Domain = { alphabet: '0123456789', minLen: 16, maxLen: 16 };
const PAN: Domain = { alphabet: '0123456789', minLen: 13, maxLen: 19 };
const B62 = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const KEY: Domain = { alphabet: B62, minLen: 32, maxLen: 64 };
const AMOUNT: Domain = { alphabet: '0123456789', minLen: 1, maxLen: 7 };
export const CHAINS: [string, Domain, Spec[]][] = [
  ['card masked (keep last 4) > last 4 of the mask', PAN, [{ op: 'mask', keepFirst: 0, keepLast: 4, char: '*' }, { op: 'suffix', n: 4 }]],
  ['card last 4 > Luhn of the last 4', CARD, [{ op: 'suffix', n: 4 }, { op: 'predicate', test: { kind: 'luhn' } }]],
  ['card BIN > first digit (network)', CARD, [{ op: 'prefix', n: 6 }, { op: 'prefix', n: 1 }]],
  ['API key first 8 > starts with "sk"', KEY, [{ op: 'prefix', n: 8 }, { op: 'predicate', test: { kind: 'startsWith', s: 'sk' } }]],
  ['API key length > bucket (<= 40, > 40)', KEY, [{ op: 'length' }, { op: 'bucket', edges: [41] }]],
  ['amount bucket > bucket of the bucket', AMOUNT, [{ op: 'bucket', edges: [100, 1000, 10000, 100000] }, { op: 'bucket', edges: [2] }]],
  ['card masked > length of the mask', PAN, [{ op: 'mask', keepFirst: 0, keepLast: 4, char: '*' }, { op: 'length' }]],
];
console.log('\n## Part E: computed d along realistic chains (deriveSpec, upfront)');
console.log('| chain | d per step | charge to the root (upfront) | each step charges its parent | same as one pipe derive |');
console.log('|---|---|---|---|---|');
for (const [nm, dom, steps] of CHAINS) {
  const l = new RecordLedger({ B: 103.05, code: { silent: 0.5, a: 0.5 }, declared: 'upfront' });
  l.create('r0', { domain: dom });
  const ds: string[] = [];
  steps.forEach((st, i) => {
    const r = l.deriveSpec(`r${i + 1}`, `r${i}`, st);
    ds.push(r.d === null ? 'S5' : f3(r.d));
  });
  const root = l.versions[0]!.used;
  const pipe = analyze({ op: 'pipe', steps }, dom);
  console.log(`| ${nm} | ${ds.join(' > ')} | ${f3(root)} | ${steps.map((_, i) => f3(l.versions[i]!.used)).join(' / ')} | pipe d ${pipe ? f3(pipe.d) : 'S5'} |`);
}
void domainSize;
