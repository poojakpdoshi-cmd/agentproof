// M29: shared records read by several contexts, unpublished drains, rekeying vs rotation.
// Exhaustive toy checks against 2^B (joint over all observers) with a Kraft certificate, and three
// negative controls (per-context budgets, rekey resets the budget, menus that ignore unpublished drains).
import test from 'node:test';
import assert from 'node:assert/strict';
import { RecordLedger, sharedViews, type RecordPolicy, type SharedScenario } from '../src/guard/record-ledger.ts';

function rng(seed: number): () => number {
  let x = seed;
  return () => ((x = (x * 1103515245 + 12345) % 2147483648) / 2147483648);
}

function randomCode(r: () => number, names: string[]): Record<string, number> {
  const w = names.map(() => r() + 0.05);
  const z = w.reduce((s, v) => s + v, 0);
  const code: Record<string, number> = {};
  names.forEach((nm, i) => { code[nm] = (w[i] as number) / z; });
  return code;
}

const cmaxOf = (code: Record<string, number>) => Math.max(...Object.values(code).map((p) => -Math.log2(p)));
const two = (o2: string): SharedScenario => ({
  records: ['r'],
  readers: [
    { name: 'T', reads: ['r'], fromRound: 0, observer: 'O1' },
    { name: 'C', reads: ['r'], fromRound: 1, observer: o2 },
  ],
});
const rekeyed: SharedScenario = {
  records: ['r'],
  rekeyAt: [2],
  readers: [
    { name: 'T', reads: ['r'], fromRound: 0, observer: 'O1' },
    { name: 'D', reads: ['r'], fromRound: 2, observer: 'O1' },
  ],
};

test('S1/S2 shared record, two readers, published or unpublished drain: joint views <= 2^B, Kraft <= 1', () => {
  const r = rng(29);
  let cases = 0;
  for (let k = 0; k < 8; k += 1) {
    const code = randomCode(r, ['silent', 'a', 'b', 'c'].slice(0, 2 + (k % 3)));
    for (const B of [0, 2].map((b) => b + Math.ceil(cmaxOf(code)))) {
      for (const o2 of ['O1', 'O2']) {
        const v = sharedViews(4, { B, code }, two(o2));
        assert.ok(v.joint <= 2 ** B, `code ${k} B ${B} ${o2}: ${v.joint}`);
        assert.ok(v.o1 <= v.joint);
        assert.ok(v.kraft <= 1 + 1e-9, `Kraft ${v.kraft}`);
        assert.ok(v.maxSecret <= B + 1e-9, `secret charged ${v.maxSecret}`);
        cases += 1;
      }
    }
  }
  assert.equal(cases, 32);
});

test('negative control N1: per-context budgets for a shared record pass 2^B', () => {
  const code = { a: 0.25, b: 0.25, silent: 0.5 };
  const sound = sharedViews(4, { B: 4, code }, two('O2'));
  const per = sharedViews(4, { B: 4, code, unsafePerContextBudget: true }, two('O2'));
  assert.ok(sound.joint <= 16 && sound.maxSecret <= 4 + 1e-9);
  assert.ok(per.joint > 16, `per-context: ${per.joint}`);
  assert.ok(per.maxSecret > 4, `secret charged ${per.maxSecret}`);
});

test('negative control N3: a menu that ignores unpublished drains overspends the record', () => {
  const code = { a: 0.25, b: 0.25, silent: 0.5 };
  const drainFirst: SharedScenario = {
    records: ['r'],
    readers: [
      { name: 'C', reads: ['r'], fromRound: 0, observer: 'O2' },
      { name: 'T', reads: ['r'], fromRound: 0, observer: 'O1' },
    ],
  };
  const sound = sharedViews(4, { B: 4, code }, drainFirst);
  const pub = sharedViews(4, { B: 4, code, unsafeMenuPublishedOnly: true }, drainFirst);
  assert.ok(sound.joint <= 16 && sound.kraft <= 1 + 1e-9);
  assert.ok(sound.maxSecret <= 4 + 1e-9);
  assert.ok(pub.maxSecret > 4, `secret charged ${pub.maxSecret}`);
  assert.ok(pub.joint > 16, `joint ${pub.joint}`);
});

test('S3 rekey keeps the budget: old key refused, taint and charge kept, new reader shares B', () => {
  const led = new RecordLedger({ B: 6, code: { a: 0.25, b: 0.25, silent: 0.5 } });
  const k1 = led.create('r');
  led.open('T');
  led.read('T', k1);
  assert.ok(led.release('T', 'a').ok);
  const used = led.versions[0]?.used as number;
  const k2 = led.rekey(k1);
  led.open('U');
  assert.deepEqual(led.read('U', k1), { ok: false, reason: 'revoked' });
  assert.ok(led.read('U', k2).ok);
  assert.deepEqual(led.taintOf('U'), [0], 'new key, same version');
  assert.equal(led.versions.length, 1);
  assert.equal(led.remaining('U'), 6 - used, 'the new reader inherits the remaining budget');
  assert.equal(led.remaining('T'), 6 - used, 'rekey does not untaint or refund T');
  for (const R of [3, 4, 5]) {
    for (const B of [2, 4, 6]) {
      const v = sharedViews(R, { B, code: { a: 0.25, b: 0.25, silent: 0.5 } }, rekeyed);
      assert.ok(v.joint <= 2 ** B && v.kraft <= 1 + 1e-9 && v.maxSecret <= B + 1e-9, `R ${R} B ${B}: ${v.joint}`);
    }
  }
});

test('negative control N2: a rekey that resets the budget leaks the same secret past 2^B', () => {
  const code = { a: 0.25, b: 0.25, silent: 0.5 };
  const sound = sharedViews(5, { B: 4, code }, rekeyed);
  const reset = sharedViews(5, { B: 4, code, unsafeRekeyResets: true }, rekeyed);
  assert.ok(sound.joint <= 16);
  assert.ok(reset.joint > 16, `rekey reset: ${reset.joint}`);
  assert.ok(reset.maxSecret > 4, `secret charged ${reset.maxSecret}`);
});

test('rotation vs rekey: only a new secret value starts a fresh budget, and only for new-only readers', () => {
  const led = new RecordLedger({ B: 6, code: { a: 0.25, b: 0.125, silent: 0.5, read: 0.125 } });
  const k1 = led.create('r');
  led.open('T');
  led.read('T', k1);
  led.release('T', 'a');
  led.release('T', 'a');
  const k2 = led.rotateSecret('r');
  assert.deepEqual(led.read('T', k1), { ok: false, reason: 'revoked' });
  led.open('F');
  led.read('F', k2);
  assert.equal(led.remaining('F'), 6, 'fresh reader of the new value: fresh budget');
  assert.equal(led.secretCharge(2), 0);
  assert.ok(led.remaining('T') < 6, 'T keeps its charge to the old value');
  const t2 = led.read('T', k2);
  assert.deepEqual(t2, { ok: false, reason: 'unaffordable' }, 'a tainted reader must pay for the new value');
});

test('two records: a context reading both is charged to both; reading the second is a charged choice', () => {
  const code = { a: 0.25, b: 0.125, silent: 0.5, read: 0.125 };
  // measure secret 1 (record r1): T varies (and may choose to read r2); C reads only r2 and is fixed
  const sc: SharedScenario = {
    records: ['r1', 'r2'],
    readers: [
      { name: 'T', reads: ['r1'], fromRound: 0, observer: 'O1', optionalRead: 'r2' },
      { name: 'C', reads: ['r2'], fromRound: 0, observer: 'O2', fixed: 'a' },
    ],
  };
  for (const B of [3, 5, 7]) {
    const v = sharedViews(5, { B, code }, sc);
    assert.ok(v.joint <= 2 ** B && v.kraft <= 1 + 1e-9 && v.maxSecret <= B + 1e-9, `B ${B}: ${v.joint} ${v.kraft}`);
  }
  // measure secret 2 (record r2): T holds r2 first (so r1 is the charged second read), C varies; both drain r2
  const sc2: SharedScenario = {
    records: ['r1', 'r2'],
    secret: 2,
    readers: [
      { name: 'T', reads: ['r2', 'r1'], fromRound: 0, observer: 'O1' },
      { name: 'C', reads: ['r2'], fromRound: 1, observer: 'O2' },
    ],
  };
  for (const B of [3, 5]) {
    const v = sharedViews(4, { B, code }, sc2);
    assert.ok(v.joint <= 2 ** B && v.kraft <= 1 + 1e-9 && v.maxSecret <= B + 1e-9, `secret 2, B ${B}: ${v.joint}`);
  }
  // the ledger check: T's read of r2 cost bits charged to r1
  const led = new RecordLedger({ B: 5, code });
  const k1 = led.create('r1');
  const k2 = led.create('r2');
  led.open('T');
  led.read('T', k1);
  const rr = led.read('T', k2);
  assert.ok(rr.ok && rr.bits > 0 && rr.charged.join() === '0');
  assert.equal(led.versions[1]?.used, 0, 'the read itself is charged to what T already held');
});

test('combined: three readers, an unpublished drain and a rekey, random codes: joint views <= 2^B, Kraft <= 1', () => {
  const r = rng(1729);
  const sc: SharedScenario = {
    records: ['r'],
    rekeyAt: [1],
    readers: [
      { name: 'C', reads: ['r'], fromRound: 0, observer: 'O2' },
      { name: 'T', reads: ['r'], fromRound: 0, observer: 'O1' },
      { name: 'D', reads: ['r'], fromRound: 1, observer: 'O1' },
    ],
  };
  for (let k = 0; k < 6; k += 1) {
    const code = randomCode(r, ['silent', 'a', 'b']);
    for (const B of [1, 3].map((b) => b + Math.ceil(cmaxOf(code)))) {
      const v = sharedViews(3, { B, code }, sc);
      assert.ok(v.joint <= 2 ** B && v.kraft <= 1 + 1e-9 && v.maxSecret <= B + 1e-9, `code ${k} B ${B}: ${v.joint} ${v.kraft}`);
    }
  }
});
