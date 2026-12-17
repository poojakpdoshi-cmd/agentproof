// M31: exhaustive checks for the two ways to make a shared record cheaper (docs/research/M31_CHEAPER_SHARING.md).
// S7 the code (here k) changes per step as a public function of accounted state; S8 public shares of B fixed
// before any release, optionally pooled on a published stop. Negative controls: N5 the tainted picker picks
// k privately (k from its own doubt); N6 the split of B is chosen privately before the first release.
import { stepCode } from '../../src/guard/planner-split.ts';
import { recordSplitViews, type PickerSpec } from '../../src/guard/record-split.ts';
import type { RecordPolicy } from '../../src/guard/record-ledger.ts';

const shape = { k: 2, resultCap: 2, visitDepth: 1 };
const p = { silent: 0.125, stop: 0.125, search: 0.5, visit: 0.25 };
const k2 = stepCode(2, 2, p);
const k1 = stepCode(1, 2, p);
const skew = { ...k2, 'search:0': 0.4, 'search:1': 0.1 };
const pk: PickerSpec[] = [
  { name: 'P1', observer: 'O1', reads: ['r'] },
  { name: 'P2', observer: 'O2', reads: ['r'] },
];
type Row = [string, (B: number) => Partial<RecordPolicy>, number?];
const rows: Row[] = [
  ['M30 sound: shared balance, k = 2', () => ({})],
  ['S7 k = 2, k = 1 once rem < 5', () => ({ codeFor: (rem: number) => (rem >= 5 ? k2 : k1) })],
  ['S7 uniform, skewed code once rem < 5', () => ({ codeFor: (rem: number) => (rem >= 5 ? k2 : skew) })],
  ['S8 equal public split', (B) => ({ shares: { P1: B / 2, P2: B / 2 } })],
  ['S8 equal split, pooled on stop', (B) => ({ shares: { P1: B / 2, P2: B / 2 }, poolOnStop: true })],
  ['S8 unequal public split (B-3, 3)', (B) => ({ shares: { P1: B - 3, P2: 3 } })],
  ['N5 picker picks k privately each step', () => ({ unsafeContextCodes: [k2, k1] }), 2],
  ['N1 per-picker budgets (shares sum to 2B)', () => ({ unsafePerContextBudget: true })],
];
console.log('Pickers P1 (to O1) and P2 (drains to O2) share record r; k <= 2, cap 2, depth 1');
console.log('| case | B | 2^B | R | joint views | O1 views | Kraft | max charge to r |');
console.log('|---|---|---|---|---|---|---|---|');
for (const [B, R] of [[7, 3], [9, 4], [11, 4]] as const) {
  for (const [name, pol, ch] of rows) {
    const v = recordSplitViews(R, { B, code: k2, ...pol(B) }, shape, pk, { records: ['r'], codeChoices: ch });
    console.log(`| ${name} | ${B} | ${2 ** B} | ${R} | ${v.joint} | ${v.o1} | ${v.kraft.toFixed(3)} | ${v.maxSecret.toFixed(2)} |`);
  }
  // N6: the split is a private choice among public-looking options; the union of transcripts is what leaks.
  const opts = [[B / 2, B / 2], [B - 3, 3], [3, B - 3]];
  const all = new Map<string, number>();
  const o1 = new Set<string>();
  let mx = 0;
  for (const [a, b] of opts) {
    const v = recordSplitViews(R, { B, code: k2, shares: { P1: a as number, P2: b as number } }, shape, pk, { records: ['r'] });
    for (const [t, c] of v.transcripts) all.set(t, Math.min(all.get(t) ?? Infinity, c));
    for (const t of v.o1set) o1.add(t);
    mx = Math.max(mx, v.maxSecret);
  }
  let kraft = 0;
  for (const c of all.values()) kraft += 2 ** -c;
  console.log(`| N6 split chosen privately among 3 options | ${B} | ${2 ** B} | ${R} | ${all.size} | ${o1.size} | ${kraft.toFixed(3)} | ${mx.toFixed(2)} |`);
}
