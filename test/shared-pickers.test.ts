// M30: planner-split pickers sharing one record (RecordSplit) and derived records (provenance groups).
// Exhaustive toy checks against 2^B over all observers, Kraft certificates, and negative controls.
import test from 'node:test';
import assert from 'node:assert/strict';
import { stepCode } from '../src/guard/planner-split.ts';
import { RecordLedger, sharedViews, type SharedScenario } from '../src/guard/record-ledger.ts';
import { RecordSplit, recordSplitViews, type PickerSpec } from '../src/guard/record-split.ts';

const shape = { k: 2, resultCap: 2, visitDepth: 1 };
const code = stepCode(2, 2, { silent: 0.125, stop: 0.125, search: 0.5, visit: 0.25 });
const two = (o2: string): PickerSpec[] => [
  { name: 'P1', observer: 'O1', reads: ['r'] },
  { name: 'P2', observer: o2, reads: ['r'] },
];
const ok = (v: { joint: number; kraft: number; maxSecret: number }, B: number, msg: string) => {
  assert.ok(v.joint <= 2 ** B, `${msg}: joint ${v.joint} > ${2 ** B}`);
  assert.ok(v.kraft <= 1 + 1e-9, `${msg}: Kraft ${v.kraft}`);
  assert.ok(v.maxSecret <= B + 1e-9, `${msg}: charge ${v.maxSecret}`);
};

test('A: pickers sharing a record stay within 2^B jointly (2 and 3 pickers, published or drained)', () => {
  for (const B of [5, 7, 9]) {
    const R = B === 9 ? 4 : 3;
    ok(recordSplitViews(R, { B, code }, shape, two('O1')), B, `both O1 B ${B}`);
    const d = recordSplitViews(R, { B, code }, shape, two('O2'));
    ok(d, B, `drain B ${B}`);
    assert.ok(d.o1 <= d.joint);
    ok(recordSplitViews(R - 1, { B, code }, shape, [...two('O2'), { name: 'P3', observer: 'O1', reads: ['r'] }]), B, `three B ${B}`);
  }
});

test('A negative controls: per-picker budgets and menus ignoring the O2 drain break 2^B', () => {
  const B = 9;
  const n1 = recordSplitViews(4, { B, code, unsafePerContextBudget: true }, shape, two('O2'));
  const n3 = recordSplitViews(4, { B, code, unsafeMenuPublishedOnly: true }, shape, two('O2'));
  assert.ok(n1.joint > 2 ** B && n1.maxSecret > B, `N1 ${n1.joint} ${n1.maxSecret}`);
  assert.ok(n3.joint > 2 ** B && n3.maxSecret > B, `N3 ${n3.joint} ${n3.maxSecret}`);
  assert.ok(n1.o1 <= 2 ** B && n3.o1 <= 2 ** B, 'the main observer alone does not see the break');
});

test('A: debit before effect; competing pickers cannot jointly pass the remaining balance', () => {
  const led = new RecordLedger({ B: 6, code });
  const key = led.create('r');
  const sp = new RecordSplit(led, shape);
  const prov = { personalised: false, search: (q: string) => [`${q}:a`, `${q}:b`], fetch: (id: string) => id };
  const plan = (v: { queries: readonly string[] }) => [`x${v.queries.length}`, `y${v.queries.length}`];
  sp.addPicker('P1', 'O1', prov, plan);
  sp.addPicker('P2', 'O2', prov, plan);
  assert.ok(sp.read('P1', key).ok && sp.read('P2', key).ok);
  let spent = 0;
  for (let i = 0; i < 20; i += 1) {
    for (const p of ['P1', 'P2']) {
      if (sp.stopped(p)) continue;
      const before = sp.results(p).length;
      const r = sp.step(p, { kind: 'search', pick: i % 2 });
      if (r.ok) spent += r.bits;
      else assert.equal(sp.results(p).length, before, 'a refused step has no effect');
    }
  }
  assert.ok(spent <= 6 + 1e-9 && (led.versions[0]?.used as number) <= 6 + 1e-9, `spent ${spent}`);
  assert.ok(led.menu('P1', sp.valid('P1')).members.every((m) => m === led.anchor), 'both menus closed to the anchor');
});

const c2 = { a: 0.25, b: 0.25, silent: 0.5 };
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

test('B: derived, copied and rekeyed records keep the root balance (exhaustive)', () => {
  for (const B of [2, 4, 6]) {
    ok(sharedViews(5, { B, code: c2 }, derived(false)), B, `derived B ${B}`);
    ok(sharedViews(5, { B, code: c2 }, derived(true)), B, `derived+rekey B ${B}`);
  }
});

test('B negative control N4: a derived record with a fresh balance leaks the root past 2^B', () => {
  const v = sharedViews(5, { B: 6, code: c2, unsafeDerivedFresh: true }, derived(false));
  assert.ok(v.joint > 64, `joint ${v.joint}`);
  assert.ok(v.kraft > 1, `Kraft ${v.kraft} (caught by the certificate, not by the charge sum)`);
});

test('B: provenance by stable id; independent record keeps its own balance; rotation of the root', () => {
  const led = new RecordLedger({ B: 6, code: { ...c2, a: 0.125, read: 0.125 } });
  const kKey = led.create('key');
  const kOther = led.create('other');
  led.open('M');
  led.read('M', kKey);
  const kTok = led.derive('tok', 'M');
  assert.deepEqual(led.versions[2]?.ancestors, [0], 'token keeps key as ancestor');
  const kCopy = led.deriveFrom('copy', ['tok']);
  assert.deepEqual(led.versions[3]?.ancestors, [0, 2], 'copy keeps the whole chain');
  led.open('U');
  led.read('U', kCopy);
  assert.ok(led.release('U', 'a').ok);
  const usedKey = led.versions[0]?.used as number;
  assert.ok(usedKey > 0, 'a release from the copy debits the key');
  assert.equal(led.versions[2]?.used, usedKey, 'and the token');
  led.open('W');
  led.read('W', kOther);
  assert.equal(led.remaining('W'), 6, 'independent record: full own balance');
  led.open('T');
  led.read('T', kKey);
  assert.equal(led.remaining('T'), 6 - usedKey, 'key reader sees the shared remainder');
  const kTok2 = led.rekey(kTok);
  led.open('X');
  assert.deepEqual(led.read('X', kTok), { ok: false, reason: 'revoked' });
  assert.ok(led.read('X', kTok2).ok);
  assert.equal(led.remaining('X'), 6 - usedKey, 'rekeyed token: same ancestors, same remainder');
  led.rotateSecret('key');
  led.open('Y');
  led.read('Y', kTok2);
  assert.equal(led.remaining('Y'), 6 - usedKey, 'rotating the key does not refund a token minted from the old value');
  const same = new RecordLedger({ B: 6, code: c2 });
  same.create('p');
  same.create('q');
  same.open('Z');
  assert.equal(same.remaining('Z'), Infinity);
  assert.notDeepEqual(same.versions[0]?.secret, same.versions[1]?.secret, 'equal contents are never merged: ids, not values');
});
