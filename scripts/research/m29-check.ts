// M29: prints the shared-record check table (sound design vs negative controls). Offline, toy models.
import { sharedViews, type SharedScenario, type RecordPolicy } from '../../src/guard/record-ledger.ts';

const code = { a: 0.25, b: 0.25, silent: 0.5 };
const R = 5;
const sc = (o2: string, drainFirst: boolean): SharedScenario => {
  const T = { name: 'T', reads: ['r'], fromRound: 0, observer: 'O1' };
  const C = { name: 'C', reads: ['r'], fromRound: drainFirst ? 0 : 1, observer: o2 };
  return { records: ['r'], readers: drainFirst ? [C, T] : [T, C] };
};
const rekeyed: SharedScenario = {
  records: ['r'],
  rekeyAt: [2],
  readers: [
    { name: 'T', reads: ['r'], fromRound: 0, observer: 'O1' },
    { name: 'D', reads: ['r'], fromRound: 2, observer: 'O1' },
  ],
};
const rows: [string, Partial<RecordPolicy>, SharedScenario][] = [
  ['sound: two readers, both to O1', {}, sc('O1', false)],
  ['sound: drain to O2 first (unpublished)', {}, sc('O2', true)],
  ['sound: rekey at round 2, new reader D', {}, rekeyed],
  ['N1 per-context budgets', { unsafePerContextBudget: true }, sc('O2', true)],
  ['N2 rekey resets budget', { unsafeRekeyResets: true }, rekeyed],
  ['N3 menu ignores unpublished drains', { unsafeMenuPublishedOnly: true }, sc('O2', true)],
];
console.log(`code a=b=2 bits, silent=1 bit; R=${R}`);
console.log('| case | B | 2^B | joint views | O1 views | Kraft | max charge to secret |');
console.log('|---|---|---|---|---|---|---|');
for (const B of [4, 6]) {
  for (const [name, extra, s] of rows) {
    const v = sharedViews(R, { B, code, ...extra }, s);
    console.log(`| ${name} | ${B} | ${2 ** B} | ${v.joint} | ${v.o1} | ${v.kraft.toFixed(3)} | ${v.maxSecret.toFixed(2)} |`);
  }
}
