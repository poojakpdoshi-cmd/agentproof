// M35: deferred upfront charging (S14), checked with the M34 restricted-adversary model
// (docs/research/M35_DEFERRED_DERIVE.md).
// Part A: sound rule. Every M34 scenario plus unheld-intermediate chains, upfront (M34) vs deferred: Kraft over
//         the token holders' best splits (sound: <= 1), the charge sum (largest total charge to the measured
//         secret on any reachable state, sound: <= B) and what the root pays before any release.
// Part B: negative controls N19 (charge stops at an unread intermediate), N20 (max not sum through one edge),
//         N21 (the charge fires at the holder's first non-anchor release, a private choice).
// Part C: unheld chain vs one pipe derive (root charge), late reads and refusal, on the ledger directly.
// Usage: node scripts/research/m35-check.ts
import { RecordLedger } from '../../src/guard/record-ledger.ts';
import { build, solveChain, type ChainCase, type DerivedDef, type HolderDef } from '../../src/guard/chain-derive.ts';
import type { Domain, Spec } from '../../src/guard/range-analyzer.ts';

const f3 = (x: number) => x.toFixed(3);
const k = (x: number) => (x > 1 + 1e-9 ? `**${f3(x)}**` : f3(x));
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
  { name: 'P1 K, P2 T, P3 U', derived: [T, U], holders: [h('P1', 'key'), h('P2', 'T'), h('P3', 'U')], R: 4 },
  { name: 'P1 K, P2 T, P3 T', derived: [T], holders: [h('P1', 'key'), h('P2', 'T'), h('P3', 'T')], R: 4 },
  { name: 'chain: P1 K, P2 T, P3 T2', derived: [T, T2], holders: [h('P1', 'key'), h('P2', 'T'), h('P3', 'T2')], R: 4 },
  { name: 'chain end only: P1 K, P2 T2 (T unheld)', derived: [T, T2], holders: [h('P1', 'key'), h('P2', 'T2')], R: 5 },
  { name: 'siblings, T unheld: P1 K, P2 T2, P3 T3', derived: [T, T2, T3], holders: [h('P1', 'key'), h('P2', 'T2'), h('P3', 'T3')], R: 4 },
  { name: 'P1 K, P2 T+T2, P3 T2', derived: [T, T2], holders: [h('P1', 'key'), h('P2', 'T', 'T2'), h('P3', 'T2')], R: 4 },
  { name: 'depth 3: P1 K, P2 T, P3 T2, P4 T4', derived: [T, T2, T4], holders: [h('P1', 'key'), h('P2', 'T'), h('P3', 'T2'), h('P4', 'T4')], R: 3 },
  { name: 'depth 3 end only: P1 K, P2 T4 (T, T2 unheld)', derived: [T, T2, T4], holders: [h('P1', 'key'), h('P2', 'T4')], R: 5 },
  { name: 'end and middle: P1 K, P2 T4, P3 T2 (T unheld)', derived: [T, T2, T4], holders: [h('P1', 'key'), h('P2', 'T4'), h('P3', 'T2')], R: 4 },
  { name: 'P1 K, P2 T, P3 T2, P4 U', derived: [T, T2, U], holders: [h('P1', 'key'), h('P2', 'T'), h('P3', 'T2'), h('P4', 'U')], R: 3 },
  { name: 'length chain end only: P1 K, P2 L2 (L unheld)', derived: [L, L2], holders: [h('P1', 'key'), h('P2', 'L2')], R: 5 },
  { name: "T's budget: P1 T, P2 T2, P3 T3 (measure T)", derived: [T, T2, T3], holders: [h('P1', 'T'), h('P2', 'T2'), h('P3', 'T3')], R: 4, measure: 'T' },
  { name: "L's budget: P1 L, P2 L2 (measure L)", derived: [L, L2], holders: [h('P1', 'L'), h('P2', 'L2')], R: 5, measure: 'L' },
];
type Mode = 'upfront' | 'deferred';
const caseOf = (s: Sc, mode: Mode, B: number, policy = {}, R = s.R): ChainCase => ({
  B, R, mode, root: D1, derived: s.derived, holders: s.holders, policy, ...(s.measure ? { measure: s.measure } : {}),
});
const run = (s: Sc, mode: Mode, B: number, policy = {}, R = s.R) => {
  const c = caseOf(s, mode, B, policy, R);
  const t0 = Date.now();
  const r = solveChain(c);
  const { led } = build(c);
  const start = led.secretCharge(led.secretOf(s.measure ?? 'key'));
  return { ...r, start, ms: Date.now() - t0 };
};

let fails = 0;
console.log('## Part A: sound rule, upfront (M34) vs deferred (S14)');
console.log('| scenario | B, R | upfront Kraft | deferred Kraft | measured secret paid at start (upfront / deferred) | charge sum <= B (upfront / deferred) | views (upfront / deferred) |');
console.log('|---|---|---|---|---|---|---|');
for (const s of SCEN)
  for (const B of [6, 8]) {
    const R = B === 8 ? Math.max(2, s.R - 1) : s.R;
    const u = run(s, 'upfront', B, {}, R);
    const d = run(s, 'deferred', B, {}, R);
    if (d.kraft > 1 + 1e-9 || d.maxCharge > B + 1e-9) fails += 1;
    console.log(`| ${s.name} | ${B}, ${R} | ${k(u.kraft)} | ${k(d.kraft)} | ${f3(u.start)} / ${f3(d.start)} | ${u.maxCharge.toFixed(2)} / ${d.maxCharge.toFixed(2)} | ${u.views} / ${d.views} |`);
  }
console.log(`sound deferred rows over Kraft 1 or charge sum over B: ${fails}`);

console.log('\n## Part B: negative controls (deferred)');
console.log('| control | scenario | B, R | Kraft | charge sum | sound deferred Kraft |');
console.log('|---|---|---|---|---|---|');
const byName = (n: string) => SCEN.find((s) => s.name.startsWith(n)) as Sc;
const CTL: { name: string; s: Sc; policy: object }[] = [
  { name: 'N19 charge stops at an unread intermediate', s: byName('chain end only'), policy: { unsafeDeferStopsAtUnread: true } },
  { name: 'N19 charge stops at an unread intermediate', s: byName('depth 3 end only'), policy: { unsafeDeferStopsAtUnread: true } },
  { name: 'N19 charge stops at an unread intermediate', s: byName('siblings, T unheld'), policy: { unsafeDeferStopsAtUnread: true } },
  { name: 'N20 max, not sum, through one edge', s: byName('siblings, T unheld'), policy: { unsafeDeferMaxNotSum: true } },
  { name: 'N20 max, not sum, through one edge', s: { name: 'siblings, depth 3: P1 K, P2 T4, P3 T3 (T, T2 unheld)', derived: [T, T2, T3, T4], holders: [h('P1', 'key'), h('P2', 'T4'), h('P3', 'T3')], R: 4 }, policy: { unsafeDeferMaxNotSum: true } },
  { name: 'N21 charge fires at the first non-anchor release', s: byName('chain end only'), policy: { unsafeDeferPrivateTrigger: true } },
  { name: 'N21 charge fires at the first non-anchor release', s: byName('P1 K, P2 T, P3 T'), policy: { unsafeDeferPrivateTrigger: true } },
  { name: 'N21 charge fires at the first non-anchor release', s: byName('P1 K, P2 T, P3 U'), policy: { unsafeDeferPrivateTrigger: true } },
];
for (const c of CTL)
  for (const B of [6, 8]) {
    const R = B === 8 ? Math.max(2, c.s.R - 1) : c.s.R;
    const r = run(c.s, 'deferred', B, c.policy, R);
    const ok = run(c.s, 'deferred', B, {}, R);
    const caught = r.kraft > 1 + 1e-9 ? 'Kraft' : r.maxCharge > B + 1e-9 ? 'charge sum' : 'NOT CAUGHT';
    console.log(`| ${c.name} | ${c.s.name} | ${B}, ${R} | ${k(r.kraft)} | ${r.maxCharge.toFixed(2)} | ${f3(ok.kraft)} (${caught}) |`);
  }

console.log('\n## Part C: ledger behaviour');
const POL = { B: 64, code: { silent: 0.5, a: 0.25, b: 0.25 }, anchor: 'silent' };
const KEYDOM: Domain = { alphabet: '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_', minLen: 20, maxLen: 40 };
const pre8: Spec = { op: 'prefix', n: 8 };
const sk: Spec = { op: 'predicate', test: { kind: 'startsWith', s: 'sk' } };
const pipe: Spec = { op: 'pipe', steps: [pre8, sk] };
const rootCharge = (l: RecordLedger) => l.secretCharge(l.secretOf('key'));
for (const mode of ['upfront', 'deferred'] as const) {
  const l = new RecordLedger({ ...POL, declared: mode });
  l.create('key', { domain: KEYDOM, value: 'skABCDEFGHIJKLMNOPQRSTUV' });
  const d1 = l.deriveSpec('P8', 'key', pre8).d as number;
  const d2 = l.deriveSpec('SK', 'P8', sk).d as number;
  const atDerive = rootCharge(l);
  l.open('A');
  const v = l.readValue('A', l.liveKeyOf('SK'));
  const afterEnd = rootCharge(l);
  l.open('B');
  l.readValue('B', l.liveKeyOf('SK'));
  const again = rootCharge(l);
  l.open('C');
  l.readValue('C', l.liveKeyOf('P8'));
  const afterMid = rootCharge(l);
  const p = new RecordLedger({ ...POL, declared: 'upfront' });
  p.create('key', { domain: KEYDOM, value: 'skABCDEFGHIJKLMNOPQRSTUV' });
  const dp = p.deriveSpec('SK', 'key', pipe).d as number;
  console.log(`- ${mode}: key first 8 (d ${f3(d1)}) > starts with sk (d ${f3(d2)}); root charged ${f3(atDerive)} at derive, ${f3(afterEnd)} after the end is read (value ${v.ok ? v.value : v.reason}), ${f3(again)} after a second read of the end, ${f3(afterMid)} after the middle is read. One pipe derive (upfront): ${f3(dp)}.`);
}
{
  // Siblings below an unread intermediate: charges add up, capped by the intermediate's d.
  const l = new RecordLedger({ B: 8, code: POL.code, anchor: 'silent', declared: 'deferred' });
  l.create('key', { domain: D1, value: '101' });
  l.deriveSpec('T', 'key', T.spec);
  for (const x of [T2, T3]) l.deriveSpec(x.record, x.parent, x.spec);
  const steps: string[] = [];
  for (const [ctx, rec] of [['A', 'T2'], ['B', 'T3'], ['C', 'T'], ['D', 'T2']] as const) {
    l.open(ctx);
    l.readValue(ctx, l.liveKeyOf(rec));
    steps.push(`${rec} ${f3(rootCharge(l))} (edge T paid ${f3(l.deferredPaid('T') as number)})`);
  }
  console.log(`- siblings under unread T (d 2.585), root charge after each first read: ${steps.join('; ')}`);
}
{
  // End first, then the middle: the middle's charge includes what the end already paid.
  const l = new RecordLedger({ B: 8, code: POL.code, anchor: 'silent', declared: 'deferred' });
  l.create('key', { domain: D1, value: '101' });
  for (const x of [T, T2, T4]) l.deriveSpec(x.record, x.parent, x.spec);
  const steps: string[] = [];
  for (const [ctx, rec] of [['A', 'T4'], ['B', 'T2'], ['C', 'T']] as const) {
    l.open(ctx);
    l.readValue(ctx, l.liveKeyOf(rec));
    steps.push(`${rec} ${f3(rootCharge(l))}`);
  }
  console.log(`- chain K > T > T2 > T4 read from the end up, root charge after each first read: ${steps.join('; ')} (upfront: 2.585 throughout)`);
}
{
  // A read whose deferred charge the root cannot pay is refused, and changes nothing.
  const l = new RecordLedger({ B: 4, code: POL.code, anchor: 'silent', declared: 'deferred' });
  l.create('key', { domain: D1, value: '101' });
  l.deriveSpec('T', 'key', T.spec);
  l.openWith('P1', [l.liveKeyOf('key')]);
  l.release('P1', 'a');
  l.release('P1', 'a'); // root used 4 of 4? (2 + 2)
  const before = rootCharge(l);
  l.open('P2');
  const r = l.readValue('P2', l.liveKeyOf('T'));
  console.log(`- refusal: root used ${f3(before)} of B 4 (anchor 1), read of T (d 2.585): ${r.ok ? 'ALLOWED (wrong)' : r.reason}, root after ${f3(rootCharge(l))}`);
}
