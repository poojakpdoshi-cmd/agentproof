// M31: cheaper sharing of one record. S7 per-step code from accounted state; S8 public shares of B (pooled on
// a published stop). Exhaustive toy checks against 2^B and Kraft, plus negative controls N5 and N6.
import test from 'node:test';
import assert from 'node:assert/strict';
import { stepCode } from '../src/guard/planner-split.ts';
import { RecordLedger, type RecordPolicy } from '../src/guard/record-ledger.ts';
import { RecordSplit, recordSplitViews, type PickerSpec } from '../src/guard/record-split.ts';

const shape = { k: 2, resultCap: 2, visitDepth: 1 };
const p = { silent: 0.125, stop: 0.125, search: 0.5, visit: 0.25 };
const k2 = stepCode(2, 2, p);
const k1 = stepCode(1, 2, p);
const skew = { ...k2, 'search:0': 0.4, 'search:1': 0.1 };
const pk: PickerSpec[] = [
  { name: 'P1', observer: 'O1', reads: ['r'] },
  { name: 'P2', observer: 'O2', reads: ['r'] },
];
const views = (B: number, R: number, pol: Partial<RecordPolicy>, codeChoices?: number) =>
  recordSplitViews(R, { B, code: k2, ...pol }, shape, pk, { records: ['r'], codeChoices });
const ok = (v: { joint: number; kraft: number; maxSecret: number }, B: number, msg: string) => {
  assert.ok(v.joint <= 2 ** B, `${msg}: joint ${v.joint} > ${2 ** B}`);
  assert.ok(v.kraft <= 1 + 1e-9, `${msg}: Kraft ${v.kraft}`);
  assert.ok(v.maxSecret <= B + 1e-9, `${msg}: charge ${v.maxSecret}`);
};

test('S7: a code chosen per step from accounted state stays within 2^B, Kraft <= 1', () => {
  for (const [B, R] of [[7, 3], [9, 4]] as const) {
    for (const T of [3, 5, 7]) {
      ok(views(B, R, { codeFor: (rem) => (rem >= T ? k2 : k1) }), B, `k by rem T ${T} B ${B}`);
      ok(views(B, R, { codeFor: (rem) => (rem >= T ? k2 : skew) }), B, `skew by rem T ${T} B ${B}`);
    }
  }
});

test('N5: a picker choosing k privately breaks the Kraft certificate', () => {
  const v = views(9, 4, { unsafeContextCodes: [k2, k1] }, 2);
  assert.ok(v.kraft > 1.5, `Kraft ${v.kraft}`);
});

test('S8: public shares (equal, unequal, pooled on stop) stay within 2^B, Kraft <= 1', () => {
  for (const [B, R] of [[7, 3], [9, 4], [11, 4]] as const) {
    ok(views(B, R, { shares: { P1: B / 2, P2: B / 2 } }), B, `equal B ${B}`);
    ok(views(B, R, { shares: { P1: B - 3, P2: 3 } }), B, `unequal B ${B}`);
    ok(views(B, R, { shares: { P1: B / 2, P2: B / 2 }, poolOnStop: true }), B, `pooled B ${B}`);
  }
});

test('N6: a split chosen privately among public-looking options breaks the Kraft certificate', () => {
  const B = 9;
  const all = new Map<string, number>();
  for (const [a, b] of [[4.5, 4.5], [6, 3], [3, 6]]) {
    for (const [t, c] of views(B, 4, { shares: { P1: a as number, P2: b as number } }).transcripts) all.set(t, Math.min(all.get(t) ?? Infinity, c));
  }
  let kraft = 0;
  for (const c of all.values()) kraft += 2 ** -c;
  assert.ok(kraft > 1.5, `Kraft ${kraft}`);
});

test('S8 unit: shares cap the menu, a published stop pools the unused share, k follows the code', () => {
  const led = new RecordLedger({ B: 12, code: k2, shares: { A: 6, C: 6 }, poolOnStop: true, codeFor: (rem) => (rem >= 5 ? k2 : k1) });
  const key = led.create('r');
  const sp = new RecordSplit(led, shape);
  const prov = { personalised: false, search: () => ['d0', 'd1'], fetch: (id: string) => id };
  const plan = () => ['x', 'y'];
  sp.addPicker('A', 'O1', prov, plan);
  sp.addPicker('C', 'O1', prov, plan);
  sp.read('A', key);
  sp.read('C', key);
  assert.equal(led.remaining('A'), 6);
  assert.equal(sp.kNow('A'), 2);
  assert.ok(sp.step('A', { kind: 'search', pick: 1 }).ok);
  assert.ok(led.remaining('A') < 5);
  assert.equal(sp.kNow('A'), 1, 'below the threshold the code in force has one candidate');
  assert.equal(sp.step('A', { kind: 'search', pick: 1 }).ok, false);
  const leftC = led.shareLeft('C') as number;
  assert.ok(sp.step('A', { kind: 'stop' }).ok);
  assert.ok((led.shareLeft('C') as number) > leftC, 'A stopped: its unused share went to C');
  assert.ok(led.versions[0]!.used <= 12);
});
