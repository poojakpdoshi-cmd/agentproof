// M28: the affordable-set schedule ('afford' mode) in the M22 epoch ledger and the M26 planner split.
// Exhaustive toy checks against 2^B with a Kraft certificate, three negative controls (per-symbol
// refusal, hidden dependency change, menu from one epoch only), the empty-menu outcome, and the text code.
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochLedger, affordViews, epochViews, type EpochPolicy } from '../src/guard/epoch-ledger.ts';
import { PlannerSplit, splitViews, stepCode, type Planner, type SearchProvider, type Signal } from '../src/guard/planner-split.ts';

const mixed = { a: 0.5, b: 0.125, c: 0.125, silent: 0.25 };

function rng(seed: number): () => number {
  let x = seed;
  return () => ((x = (x * 1103515245 + 12345) % 2147483648) / 2147483648);
}

test('afford mode, one epoch: views <= 2^B and the Kraft certificate <= 1 on random codes', () => {
  const r = rng(28);
  let cases = 0;
  for (let k = 0; k < 10; k += 1) {
    const names = ['silent', 'a', 'b', 'c', 'd'].slice(0, 2 + (k % 4));
    const w = names.map(() => r() + 0.05);
    const z = w.reduce((s, v) => s + v, 0);
    const code: Record<string, number> = {};
    names.forEach((nm, i) => { code[nm] = (w[i] as number) / z; });
    const cmax = Math.max(...Object.values(code).map((p) => -Math.log2(p)));
    for (const B of [0, 2, 4].map((b) => b + Math.ceil(cmax))) {
      const v = affordViews(5, { B, rotationCap: 0, code, mode: 'afford' }, { staleKey: true });
      assert.ok(v.views <= 2 ** B, `code ${k} B ${B}: ${v.views}`);
      assert.ok(v.kraft <= 1 + 1e-9, `code ${k} B ${B}: Kraft ${v.kraft}`);
      assert.ok(v.maxUsed <= B + 1e-9);
      cases += 1;
    }
  }
  assert.equal(cases, 30);
});

test('negative control: per-symbol refusal (try anything, refusal visible and free) passes 2^B', () => {
  for (const [B, R, want] of [[3, 8, 46], [4, 8, 89], [6, 8, 285]] as const) {
    const pd: EpochPolicy = { B, rotationCap: 0, code: mixed, mode: 'pending-deny' };
    assert.equal(epochViews(R, pd, { staleKey: false }).views, want);
    assert.ok(want > 2 ** B, `refusal: ${want} vs ${2 ** B}`);
    const af = affordViews(R, { B, rotationCap: 0, code: mixed, mode: 'afford' }, { staleKey: true });
    assert.ok(af.views <= 2 ** B && af.kraft <= 1 + 1e-9, `afford: ${af.views}`);
  }
});

test('afford mode, several epochs: agent rotation, charged reads of a new epoch, a fresh context draining it', () => {
  const r = rng(2028);
  for (let k = 0; k < 6; k += 1) {
    const names = ['silent', 'a', 'b', 'rotate', 'read'];
    const w = names.map(() => r() + 0.05);
    const z = w.reduce((s, v) => s + v, 0);
    const code: Record<string, number> = {};
    names.forEach((nm, i) => { code[nm] = (w[i] as number) / z; });
    const cmax = Math.max(...Object.values(code).map((p) => -Math.log2(p)));
    for (const B of [1, 4].map((b) => b + Math.ceil(cmax))) {
      for (const freshSymbol of ['a', 'silent']) {
        const v = affordViews(5, { B, rotationCap: 2, code, mode: 'afford' }, { staleKey: true, fresh: true, taintRead: true, freshSymbol });
        assert.ok(v.views <= 2 ** B, `code ${k} B ${B}: ${v.views}`);
        assert.ok(v.kraft <= 1 + 1e-9, `code ${k} B ${B}: Kraft ${v.kraft}`);
        assert.ok(v.maxUsed <= B + 1e-9, `code ${k} B ${B}: epoch charged ${v.maxUsed}`);
      }
    }
  }
});

test('negative control: a hidden read (dependency change) moves rotation for free and passes 2^B', () => {
  const code = { a: 0.3, b: 0.1, c: 0.1, silent: 0.2, rotate: 0.15, read: 0.15 };
  const opts = { staleKey: true, fresh: true, taintRead: true, freshSymbol: 'a' };
  const sound = affordViews(6, { B: 4, rotationCap: 3, code, mode: 'afford' }, opts);
  const free = affordViews(6, { B: 4, rotationCap: 3, code, mode: 'afford', unsafeFreeTaintReads: true }, opts);
  assert.deepEqual([sound.views, sound.kraft], [1, 1]);
  assert.equal(free.maxUsed, 0, 'no epoch is charged anything');
  assert.equal(free.views, 16);
  assert.ok(free.kraft > 1, `Kraft ${free.kraft}`);
  assert.ok(free.views >= 2 ** 4);
});

test('negative control: a menu from the oldest epoch only overspends the newer one', () => {
  const code = { a: 0.2, b: 0.01, silent: 0.3, rotate: 0.19, read: 0.3 };
  const opts = { fresh: true, taintRead: true, freshSymbol: 'a' };
  const sound = affordViews(5, { B: 14, rotationCap: 2, code, mode: 'afford' }, opts);
  const oldest = affordViews(5, { B: 14, rotationCap: 2, code, mode: 'afford', unsafeMenuOldestOnly: true }, opts);
  assert.ok(sound.maxUsed <= 14 + 1e-9);
  assert.ok(oldest.maxUsed > 14, `epoch charged ${oldest.maxUsed}`);
});

test('empty-menu outcome: only the anchor, at 0 bits, also after halt; non-members are unaffordable', () => {
  const led = new EpochLedger({ B: 3, rotationCap: 0, code: mixed, mode: 'afford' });
  assert.equal(led.anchor, 'silent');
  led.open('T');
  led.read('T', 1);
  const m = led.menu('T');
  assert.deepEqual([...m.members.keys()].sort(), ['a', 'silent'], 'b and c cost 3 bits > 3 - 2');
  assert.equal(m.mass, 0.75);
  const before = JSON.stringify(led.ledger());
  assert.deepEqual(led.release('T', 1, 'b'), { ok: false, reason: 'unaffordable' });
  assert.equal(JSON.stringify(led.ledger()), before, 'a non-member changes nothing');
  const r = led.release('T', 1, 'a');
  assert.ok(r.ok && Math.abs(r.bits - Math.log2(3 / 2)) < 1e-12, 'renormalised price');
  assert.equal(led.epochs[0]?.closed, true);
  assert.equal(led.halted, true, 'cap 0: closed live epoch halts');
  assert.deepEqual(led.release('T', 1, 'a'), { ok: false, reason: 'halted' });
  const s = led.release('T', 1, 'silent');
  assert.ok(s.ok && s.bits === 0 && s.charged.length === 0);
  assert.ok((led.epochs[0]?.used as number) <= 3);
});

test('afford mode: a tainted context reads a new epoch only as a charged release; without a read symbol it cannot', () => {
  const withRead = new EpochLedger({ B: 8, rotationCap: 2, code: { a: 0.25, silent: 0.25, rotate: 0.25, read: 0.25 }, mode: 'afford' });
  withRead.open('T');
  withRead.read('T', 1);
  assert.ok(withRead.release('T', 1, 'rotate').ok);
  const rr = withRead.readRelease('T', 2);
  assert.ok(rr.ok && rr.published === 'read' && rr.bits > 0);
  assert.deepEqual(rr.ok && rr.charged, [1], 'charged to the taint it had when it chose');
  assert.deepEqual(withRead.taintOf('T'), [1, 2]);
  const noRead = new EpochLedger({ B: 8, rotationCap: 2, code: { a: 0.25, silent: 0.5, rotate: 0.25 }, mode: 'afford' });
  noRead.open('T');
  noRead.read('T', 1);
  assert.ok(noRead.release('T', 1, 'rotate').ok);
  assert.equal(noRead.read('T', 2), false);
  assert.deepEqual(noRead.taintOf('T'), [1]);
  noRead.open('C');
  assert.equal(noRead.read('C', 2), true, 'a clean context reads for free');
});

test('afford mode text code: the menu mass equals a brute-force sum over affordable strings', () => {
  const policy: EpochPolicy = {
    B: 16, rotationCap: 0, mode: 'afford',
    code: { silent: 0.25, stop: 0.25, query: 0.5 },
    text: { alphabet: 'ab', maxLen: 4, copyWeight: 0.5 },
  };
  const led = new EpochLedger(policy);
  led.open('P');
  led.open('T');
  led.addPreSecret('abba');
  led.addPreSecret('b');
  led.addPreSecret('xyz');
  led.read('T', 1);
  const all: string[] = [];
  const grow = (s: string): void => { if (s.length) all.push(s); if (s.length < 4) for (const c of 'ab') grow(s + c); };
  grow('');
  for (const used of [0, 6, 9, 10.5, 11.5]) {
    (led.epochs[0] as { used: number }).used = used;
    const m = led.menu('T');
    const thr = m.rem - 2 - 1; // anchor stop 2 bits, query 1 bit
    let brute = 0.25 + (0.25 >= 0 && 2 <= m.rem - 2 + 1e-12 ? 0.25 : 0); // stop always; silent if affordable
    for (const s of all) {
      const b = led.textBits(s) as number;
      if (b <= thr + 1e-12) brute += 0.5 * 2 ** -b;
    }
    assert.ok(Math.abs(m.mass - brute) < 1e-12, `used ${used}: menu ${m.mass} vs brute ${brute}`);
  }
  (led.epochs[0] as { used: number }).used = 6;
  assert.ok(led.releaseText('T', 1, 'abba').ok, 'copied string affordable');
  (led.epochs[0] as { used: number }).used = 11.5;
  assert.deepEqual(led.releaseText('T', 1, 'aaaa'), { ok: false, reason: 'unaffordable' });
});

const provider: SearchProvider = { personalised: false, search: (q) => [`${q}#1`, `${q}#2`], fetch: (id) => `doc(${id})` };
const planner: Planner = (v) => {
  const base = v.results.at(-1)?.[0] ?? 'q';
  return [base, `${base}+`];
};

test('planner split in afford mode: canonical visit names, renormalised prices, exhaustive views <= 2^B', () => {
  const make = (B: number): PlannerSplit => new PlannerSplit({
    policy: { B, rotationCap: 0, mode: 'afford', code: stepCode(2, 2, { silent: 0.25, stop: 0.125, search: 0.375, visit: 0.25 }, 2) },
    k: 2, resultCap: 2, visitDepth: 2, provider, planner,
  });
  const s = make(10);
  s.readSecret(1);
  assert.equal(s.validSymbol('visit:0:0'), false, 'no list yet');
  assert.ok(s.step(1, { kind: 'search', pick: 0 }).ok); // q -> [q#1, q#2]
  assert.ok(s.step(1, { kind: 'search', pick: 0 }).ok); // q#1 -> [q#1#1, q#1#2]
  assert.equal(s.validSymbol('visit:0:1'), true);
  assert.equal(s.validSymbol('visit:1:0'), true, 'q#1 is not in the latest list');
  const before = s.stateKey();
  assert.deepEqual(s.step(1, { kind: 'visit', ref: 2, back: 0 }), { ok: false, reason: 'unknown-symbol' });
  assert.equal(s.stateKey(), before);
  const actions: Signal[] = [{ kind: 'search', pick: 0 }, { kind: 'search', pick: 1 }, { kind: 'visit', ref: 0 }, { kind: 'visit', ref: 1 }, { kind: 'visit', ref: 0, back: 1 }, { kind: 'silent' }, { kind: 'stop' }];
  for (const [B, R] of [[6, 6], [8, 6], [10, 5]] as const) {
    const v = splitViews([() => make(B)], R, actions.map((sig) => ({ sig })));
    assert.ok(v <= 2 ** B, `B ${B} R ${R}: ${v} vs ${2 ** B}`);
  }
});
