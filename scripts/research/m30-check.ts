// M30: exhaustive checks for several planner-split pickers sharing one record, and for derived records.
// Offline toy models. Prints the tables in docs/research/M30_SHARED_PICKERS.md.
import { stepCode } from '../../src/guard/planner-split.ts';
import { recordSplitViews, type PickerSpec } from '../../src/guard/record-split.ts';
import { sharedViews, type RecordPolicy, type SharedScenario } from '../../src/guard/record-ledger.ts';

const shape = { k: 2, resultCap: 2, visitDepth: 1 };
const code = stepCode(2, 2, { silent: 0.125, stop: 0.125, search: 0.5, visit: 0.25 });
const two = (o2: string): PickerSpec[] => [
  { name: 'P1', observer: 'O1', reads: ['r'] },
  { name: 'P2', observer: o2, reads: ['r'] },
];
const three: PickerSpec[] = [...two('O2'), { name: 'P3', observer: 'O1', reads: ['r'] }];
console.log('Part A: planner-split pickers sharing record r; k=2, cap 2, depth 1, code bits:', Object.entries(code).map(([s, p]) => `${s}=${(-Math.log2(p)).toFixed(0)}`).join(' '));
console.log('| case | B | 2^B | R | joint views | O1 views | Kraft | max charge to r |');
console.log('|---|---|---|---|---|---|---|---|');
const rowsA: [string, Partial<RecordPolicy>, PickerSpec[], number][] = [
  ['sound: 2 pickers, both to O1', {}, two('O1'), 3],
  ['sound: 2 pickers, P2 drains to O2', {}, two('O2'), 3],
  ['sound: 3 pickers (P2 to O2)', {}, three, 2],
  ['N1 per-picker budgets', { unsafePerContextBudget: true }, two('O2'), 3],
  ['N3 menus ignore the O2 drain', { unsafeMenuPublishedOnly: true }, two('O2'), 3],
];
for (const B of [7, 9]) {
  for (const [name, extra, pk, R0] of rowsA) {
    const R = R0 + (B === 9 ? 1 : 0);
    const v = recordSplitViews(R, { B, code, ...extra }, shape, pk);
    console.log(`| ${name} | ${B} | ${2 ** B} | ${R} | ${v.joint} | ${v.o1} | ${v.kraft.toFixed(3)} | ${v.maxSecret.toFixed(2)} |`);
  }
}

// Part B: derived, copied and rekeyed records keep the root balance; an independent record does not.
const c2 = { a: 0.25, b: 0.25, silent: 0.5 };
const R = 5;
const derived = (rekey: boolean): SharedScenario => ({
  records: ['key', 'other'],
  derive: [{ record: 'tok', from: ['key'] }, { record: 'tokcopy', from: ['tok'] }],
  rekeyAt: rekey ? [2] : undefined,
  readers: [
    { name: 'T', reads: ['key'], fromRound: 0, observer: 'O1' },
    { name: 'U', reads: ['tok'], fromRound: 0, observer: 'O2' },
    { name: 'V', reads: ['tokcopy'], fromRound: 1, observer: 'O1' },
  ],
});
// Independent control: the reader of the other record is fixed when the key is measured, and vice versa.
const indep = (measure: 'key' | 'other'): SharedScenario => ({
  records: ['key', 'other'],
  readers: [
    { name: 'T', reads: ['key'], fromRound: 0, observer: 'O1', fixed: measure === 'other' ? 'a' : undefined },
    { name: 'U', reads: ['other'], fromRound: 0, observer: 'O2', fixed: measure === 'key' ? 'a' : undefined },
  ],
});
console.log(`\nPart B: derived records; code a=b=2 bits, silent=1 bit; R=${R}; measured secret = key`);
console.log('| case | B | 2^B | joint views | O1 views | Kraft | max charge to key |');
console.log('|---|---|---|---|---|---|---|');
const rowsB: [string, Partial<RecordPolicy>, SharedScenario, number?][] = [
  ['sound: key + token minted from it + copy of token', {}, derived(false)],
  ['sound: same, key rekeyed at round 2', {}, derived(true)],
  ['control: independent record, measured = key (U fixed)', {}, indep('key')],
  ['control: independent record, measured = other (T fixed)', {}, indep('other'), 2],
  ['N4 derived record gets a fresh balance', { unsafeDerivedFresh: true }, derived(false)],
];
for (const B of [4, 6]) {
  for (const [name, extra, s, sec] of rowsB) {
    const v = sharedViews(R, { B, code: c2, ...extra }, { ...s, secret: sec ?? 1 });
    console.log(`| ${name} | ${B} | ${2 ** B} | ${v.joint} | ${v.o1} | ${v.kraft.toFixed(3)} | ${v.maxSecret.toFixed(2)} |`);
  }
}
