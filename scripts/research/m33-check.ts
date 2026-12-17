// M33: computed ranges for derived records (docs/research/M33_COMPUTED_RANGES.md).
// Part A: the analyzer's bound against the true range of the compiled derivation, by enumeration, over many
//         small domains and random pipelines (sound analyzer and the UNSOUND analyses).
// Part B: the M32 restricted-adversary Kraft check with d computed by the analyzer and N = the true range.
// Part C: one context holding both the root and a derivative (S10 against the M32 cap rule).
// Part D: d for real derivations on realistic domains (used by m33-replay.ts).
// Usage: node scripts/research/m33-check.ts
import { analyze, domainSize, trueRange, type AnalyzeOptions, type Domain, type Spec } from '../../src/guard/range-analyzer.ts';
import { setup, solve } from '../../src/guard/declared-derive.ts';

const f3 = (x: number) => x.toFixed(3);
let seed = 20261217;
const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648);
const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rnd() * xs.length)] as T;

// ---------------- Part A ----------------
const DOMS: Domain[] = [
  { alphabet: '01', minLen: 0, maxLen: 5 },
  { alphabet: '01', minLen: 3, maxLen: 6 },
  { alphabet: '012', minLen: 1, maxLen: 4 },
  { alphabet: '0123456789', minLen: 1, maxLen: 4 },
  { alphabet: '0123456789', minLen: 4, maxLen: 4 },
  { alphabet: 'ab1-', minLen: 0, maxLen: 4 },
  { alphabet: '0123456789abcdef', minLen: 2, maxLen: 3 },
  { alphabet: 'xy7', minLen: 2, maxLen: 5 },
];
function randTest() {
  return pick([
    { kind: 'luhn' as const },
    { kind: 'startsWith' as const, s: pick(['0', '1', 'a', '10']) },
    { kind: 'endsWith' as const, s: pick(['0', '1', 'b', '01']) },
    { kind: 'lengthBetween' as const, lo: pick([0, 1, 2, 3]), hi: pick([2, 3, 4, 5]) },
    { kind: 'charsetOnly' as const, chars: pick(['01', '0123456789', 'ab']) },
    { kind: 'pattern' as const, classes: pick([['0', '1'], ['01', '01', '1'], ['0123456789', 'ab']]) },
  ]);
}
function randStep(depth: number): Spec {
  const op = pick(depth > 1 ? ['predicate', 'prefix', 'suffix', 'mask', 'length', 'bucket'] : ['predicate', 'prefix', 'suffix', 'mask', 'length', 'bucket', 'pipe', 'pipe', 'tuple']);
  switch (op) {
    case 'predicate':
      return { op, test: randTest() };
    case 'prefix':
    case 'suffix':
      return { op, n: pick([0, 1, 2, 3, 4]) };
    case 'mask':
      return { op, keepFirst: pick([0, 0, 1, 2]), keepLast: pick([0, 1, 2]), char: pick(['*', '0']) };
    case 'length':
      return { op };
    case 'bucket':
      return { op, edges: pick([[2], [1, 3], [5, 50], [10, 100, 1000]]), radix: pick([2, 10, 16]) };
    case 'pipe':
      return { op, steps: [randStep(depth + 1), randStep(depth + 1)] };
    default:
      return { op: 'tuple', parts: [randStep(depth + 1), randStep(depth + 1)] };
  }
}
const SPECS: Spec[] = Array.from({ length: 400 }, () => randStep(0));
const VARIANTS: [string, AnalyzeOptions][] = [
  ['sound analyzer', {}],
  ['N11a mask ignores length', { unsafe: ['mask-ignores-length'] }],
  ['N11b bucket forgets the failed parse', { unsafe: ['bucket-no-fail'] }],
  ['N11c last-n counts only A^n', { unsafe: ['suffix-fixed-length'] }],
];
console.log('## Part A: analyzer bound vs true range (enumerated)');
console.log(`${SPECS.length} random derivations x ${DOMS.length} domains (domain sizes ${DOMS.map(domainSize).join(', ')})`);
console.log('| analysis | pairs bounded | fell back to S5 | bound < true range | bound = true range | median bound / true |');
console.log('|---|---|---|---|---|---|');
for (const [name, opt] of VARIANTS) {
  let pairs = 0;
  let s5 = 0;
  let bad = 0;
  let exact = 0;
  const ratios: number[] = [];
  for (const sp of SPECS)
    for (const dom of DOMS) {
      const b = analyze(sp, dom, opt);
      if (!b) {
        s5 += 1;
        continue;
      }
      pairs += 1;
      const t = trueRange(sp, dom);
      if (b.count + 1e-9 < t) bad += 1;
      if (Math.abs(b.count - t) < 1e-9) exact += 1;
      ratios.push(b.count / t);
    }
  ratios.sort((a, b) => a - b);
  console.log(`| ${name} | ${pairs} | ${s5} | **${bad}** | ${exact} | ${f3(ratios[Math.floor(ratios.length / 2)] as number)} |`);
}

// ---------------- Part B ----------------
const D1: Domain = { alphabet: '01', minLen: 1, maxLen: 3 }; // 14 values
const D2: Domain = { alphabet: '01a', minLen: 1, maxLen: 2 }; // 12 values
type Row = { name: string; spec: Spec; dom: Domain; opt?: AnalyzeOptions };
const ROWS: Row[] = [
  { name: 'predicate startsWith 1', spec: { op: 'predicate', test: { kind: 'startsWith', s: '1' } }, dom: D1 },
  { name: 'length', spec: { op: 'length' }, dom: D1 },
  { name: 'bucket [2, 5], radix 2', spec: { op: 'bucket', edges: [2, 5], radix: 2 }, dom: D1 },
  { name: 'bucket [2], radix 2, letters in domain', spec: { op: 'bucket', edges: [2], radix: 2 }, dom: D2 },
  { name: 'last-1 (suffix 1)', spec: { op: 'suffix', n: 1 }, dom: D1 },
  { name: 'last-2 (suffix 2)', spec: { op: 'suffix', n: 2 }, dom: D1 },
  { name: 'prefix 2', spec: { op: 'prefix', n: 2 }, dom: D1 },
  { name: 'mask keep last 1', spec: { op: 'mask', keepFirst: 0, keepLast: 1, char: '*' }, dom: D1 },
  { name: 'tuple (startsWith 1, length)', spec: { op: 'tuple', parts: [{ op: 'predicate', test: { kind: 'startsWith', s: '1' } }, { op: 'length' }] }, dom: D1 },
  { name: 'pipe last-2 then bucket [2]', spec: { op: 'pipe', steps: [{ op: 'suffix', n: 2 }, { op: 'bucket', edges: [2], radix: 2 }] }, dom: D1 },
];
const debugLast1: Spec = { op: 'opaque', label: 'last1', fn: (x: string) => ({ last: x.slice(-1), debug: x }) };
const errPred: Spec = {
  op: 'opaque',
  label: 'startsWith1',
  fn: (x: string) => {
    if (!x.startsWith('1')) throw new Error(`not a match: ${x}`);
    return true;
  },
};
const LABELS = { last1: { op: 'suffix', n: 1 } as Spec, startsWith1: { op: 'predicate', test: { kind: 'startsWith', s: '1' } } as Spec };
const CONTROLS: Row[] = [
  { name: 'N11a mask keep last 1, mask ignores length', spec: { op: 'mask', keepFirst: 0, keepLast: 1, char: '*' }, dom: D1, opt: { unsafe: ['mask-ignores-length'] } },
  { name: 'N11b bucket [2], forgets failed parse', spec: { op: 'bucket', edges: [2], radix: 2 }, dom: D2, opt: { unsafe: ['bucket-no-fail'] } },
  { name: 'N11c last-2 counted as A^2', spec: { op: 'suffix', n: 2 }, dom: D1, opt: { unsafe: ['suffix-fixed-length'] } },
  { name: 'N12a "last1" returning a debug field, label trusted', spec: debugLast1, dom: D1, opt: { trustLabels: LABELS } },
  { name: 'N12b predicate whose error text holds the value, label trusted', spec: errPred, dom: D1, opt: { trustLabels: LABELS } },
];
console.log('\n## Part B: restricted Kraft check with computed d (P1 holds K, P2 holds T = f(K), N = true range)');
console.log('| derivation | domain size | bound | true N | d | mode | B, R | views | max Kraft | max charge to K |');
console.log('|---|---|---|---|---|---|---|---|---|---|');
const partB = (r: Row) => {
  const b = analyze(r.spec, r.dom, r.opt ?? {});
  const N = trueRange(r.spec, r.dom);
  const D = domainSize(r.dom);
  if (!b) {
    for (const [B, R] of [[6, 5], [8, 6]] as const) {
      const v = solve(setup({ name: '', mode: 'full' }, B), R, N);
      console.log(`| ${r.name} | ${D} | none: S5 | ${N} | - | S5 full | ${B}, ${R} | ${v.views} | ${f3(v.kraft)} | ${v.maxKey.toFixed(2)} |`);
    }
    return;
  }
  for (const [B, R] of [[6, 5], [8, 6]] as const)
    for (const mode of ['upfront', 'lazy-flag'] as const) {
      if (b.d > B - 1) {
        console.log(`| ${r.name} | ${D} | ${b.count} | ${N} | ${f3(b.d)} | ${mode} | ${B}, ${R} | derive refused (d > B - anchor) | | |`);
        continue;
      }
      const v = solve(setup({ name: '', mode, d: b.d }, B), R, N);
      console.log(`| ${r.name} | ${D} | ${b.count} | ${N} | ${f3(b.d)} | ${mode} | ${B}, ${R} | ${v.views} | ${v.kraft > 1 + 1e-9 ? `**${f3(v.kraft)}**` : f3(v.kraft)} | ${v.maxKey.toFixed(2)} |`);
    }
};
ROWS.forEach(partB);
console.log('| *negative controls* | | | | | | | | | |');
CONTROLS.forEach(partB);
for (const sp of [debugLast1, errPred]) partB({ name: `S11 analyzer on the same opaque function (${(sp as { label: string }).label}): S5`, spec: sp, dom: D1 });

// Part B2: the lazy + flag cap. M32 capped later flows at d - 1 (total d); the flag argument needs total 1 + d.
console.log('\n## Part B2: lazy + flag cap, d = log2 N exactly (P2 holds T only)');
console.log('| B, R | N | upfront Kraft / views | M32 lazy cap d - 1 (N15) Kraft / views | M33 lazy cap d Kraft / views |');
console.log('|---|---|---|---|---|');
for (const [B, R] of [[6, 5], [8, 6]] as const)
  for (let N = 2; N <= 9; N += 1) {
    const d = Math.log2(N);
    const u = solve(setup({ name: '', mode: 'upfront', d }, B), R, N);
    const o = solve(setup({ name: '', mode: 'lazy-flag', d, lazyCapMinusFlag: true }, B), R, N);
    const c = solve(setup({ name: '', mode: 'lazy-flag', d }, B), R, N);
    const k = (x: number) => (x > 1 + 1e-9 ? `**${f3(x)}**` : f3(x));
    console.log(`| ${B}, ${R} | ${N} | ${k(u.kraft)} / ${u.views} | ${k(o.kraft)} / ${o.views} | ${k(c.kraft)} / ${c.views} |`);
  }

// ---------------- Part C ----------------
console.log('\n## Part C: a context that holds both the root and a derivative');
console.log('H1: P1 holds K and T (free), P2 holds T only. H2: P1 holds K, P2 holds K and T (free). N = true range of T.');
console.log('| derivation (d computed) | mode | B, R | cap rule | H1 views | H1 Kraft | H2 views | H2 Kraft | max charge to K |');
console.log('|---|---|---|---|---|---|---|---|---|');
for (const r of [ROWS[0], ROWS[2], ROWS[5]] as Row[]) {
  const b = analyze(r.spec, r.dom) as { d: number };
  const N = trueRange(r.spec, r.dom);
  for (const [B, R] of [[6, 5], [8, 6]] as const)
    for (const mode of ['upfront', 'lazy-flag'] as const)
      for (const cu of [false, true]) {
        if (b.d > B - 1) continue;
        const h1 = solve(setup({ name: '', mode, d: b.d, p1: ['key', 'tok'], coveredUsesCap: cu }, B), R, N);
        const h2 = solve(setup({ name: '', mode, d: b.d, p2: ['key', 'tok'], coveredUsesCap: cu }, B), R, Infinity);
        const k = (x: number) => (x > 1 + 1e-9 ? `**${f3(x)}**` : f3(x));
        console.log(`| ${r.name} (d ${f3(b.d)}, N ${N}) | ${mode} | ${B}, ${R} | ${cu ? 'M32 (UNSOUND N13)' : 'S10'} | ${h1.views} | ${k(h1.kraft)} | ${h2.views} | ${k(h2.kraft)} | ${Math.max(h1.maxKey, h2.maxKey).toFixed(2)} |`);
      }
}
for (const N of [2, 4]) {
  const d = Math.log2(N);
  for (const cu of [false, true]) {
    const h1 = solve(setup({ name: '', mode: 'lazy-flag', d, p1: ['key', 'tok'], coveredUsesCap: cu }, 8), 6, N);
    console.log(`| M32 toy token, N = ${N} (d ${d}) | lazy-flag | 8, 6 | ${cu ? 'M32 (UNSOUND N13)' : 'S10'} | ${h1.views} | ${h1.kraft > 1 + 1e-9 ? `**${f3(h1.kraft)}**` : f3(h1.kraft)} | | | ${h1.maxKey.toFixed(2)} |`);
  }
}
// N14: the holder of both is charged as a derivative holder only (it reads K but its taint shows only T).
for (const r of [ROWS[0], ROWS[5]] as Row[])
  for (const mode of ['upfront', 'lazy-flag'] as const) {
    const b = analyze(r.spec, r.dom) as { d: number };
    const v = solve(setup({ name: '', mode, d: b.d }, 6), 5, Infinity);
    const k = v.kraft > 1 + 1e-9 ? `**${f3(v.kraft)}**` : `${f3(v.kraft)} (not caught)`;
    console.log(`| N14 ${r.name}: P2 reads K but is charged as a holder of T only | ${mode} | 6, 5 | S10 | | | ${v.views} | ${k} | ${v.maxKey.toFixed(2)} |`);
  }

// ---------------- Part D ----------------
const CARD: Domain = { alphabet: '0123456789', minLen: 16, maxLen: 16 };
const PAN: Domain = { alphabet: '0123456789', minLen: 13, maxLen: 19 };
const AMOUNT: Domain = { alphabet: '0123456789', minLen: 1, maxLen: 7 };
const YEAR: Domain = { alphabet: '0123456789', minLen: 4, maxLen: 4 };
const B62 = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const KEY: Domain = { alphabet: B62, minLen: 32, maxLen: 64 };
const EMAIL: Domain = { alphabet: 'abcdefghijklmnopqrstuvwxyz0123456789.-_@', minLen: 6, maxLen: 64 };
export const REAL: [string, Spec, Domain][] = [
  ['card number passes Luhn', { op: 'predicate', test: { kind: 'luhn' } }, CARD],
  ['email is at the company domain', { op: 'predicate', test: { kind: 'endsWith', s: '@example.com' } }, EMAIL],
  ['API key length within 32..48', { op: 'predicate', test: { kind: 'lengthBetween', lo: 32, hi: 48 } }, KEY],
  ['amount bucket (4 edges)', { op: 'bucket', edges: [100, 1000, 10000, 100000] }, AMOUNT],
  ['birth year by decade 1900..2020', { op: 'bucket', edges: Array.from({ length: 13 }, (_, i) => 1900 + 10 * i) }, YEAR],
  ['API key length', { op: 'length' }, KEY],
  ['card last 4', { op: 'suffix', n: 4 }, CARD],
  ['card masked, last 4 kept (13..19 digits)', { op: 'mask', keepFirst: 0, keepLast: 4, char: '*' }, PAN],
  ['card BIN (first 6)', { op: 'prefix', n: 6 }, CARD],
  ['API key first 8 chars', { op: 'prefix', n: 8 }, KEY],
  ['email first 3 chars', { op: 'prefix', n: 3 }, EMAIL],
  ['(Luhn ok, last 4)', { op: 'tuple', parts: [{ op: 'predicate', test: { kind: 'luhn' } }, { op: 'suffix', n: 4 }] }, CARD],
  ['HMAC / KDF of the key (opaque)', { op: 'opaque', label: 'hmac', fn: (x: string) => x }, KEY],
];
console.log('\n## Part D: computed d for real derivations on realistic domains');
console.log('| derivation | root domain (log2 size) | computed d |');
console.log('|---|---|---|');
for (const [name, sp, dom] of REAL) {
  const b = analyze(sp, dom);
  console.log(`| ${name} | ${f3(Math.log2(domainSize(dom)))} | ${b ? f3(b.d) : 'none: S5 full inheritance'} |`);
}
