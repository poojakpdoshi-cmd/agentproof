// M32: declared leakage per derive (S9). A derived record with a public declared d charges its parents at most
// d bits (upfront, or lazily with a 1-bit flag), gets its own balance, and keeps the joint bound against an
// adversary whose token holder acts on the token alone. Negative controls: no flag bit, under-declared d,
// undeclared (fresh balance), holder menus that ignore caps.
import test from 'node:test';
import assert from 'node:assert/strict';
import { RecordLedger } from '../src/guard/record-ledger.ts';
import { setup, solve, C } from '../src/guard/declared-derive.ts';

const near = (a: number, b: number, msg: string) => assert.ok(Math.abs(a - b) < 1e-9, `${msg}: ${a} vs ${b}`);

test('S9 upfront: the parent pays d at derive time and nothing after', () => {
  const l = new RecordLedger({ B: 10, code: C, anchor: 'silent', declared: 'upfront' });
  l.create('key');
  const t = l.deriveDeclared('tok', ['key'], 3);
  near(l.secretCharge(1), 3, 'derive charge');
  l.open('P');
  l.read('P', t);
  for (let i = 0; i < 4; i += 1) assert.ok(l.release('P', 'a').ok);
  near(l.secretCharge(1), 3, 'no later charge to the key');
  near(l.secretCharge(2), 8, 'the token pays its own balance');
});

test('S9 lazy + flag: 1 bit now, then flows capped at d (M33 correction), cap shared down a chain', () => {
  const l = new RecordLedger({ B: 10, code: C, anchor: 'silent', declared: 'lazy-flag' });
  l.create('key');
  const t = l.deriveDeclared('tok', ['key'], 3);
  near(l.secretCharge(1), 1, 'flag bit');
  const t2 = l.deriveDeclared('tok2', ['tok'], 2);
  near(l.secretCharge(2), 1, 'flag bit on tok');
  near(l.secretCharge(1), 2, 'tok flag flows to the key');
  l.open('P');
  l.open('Q');
  l.read('P', t);
  l.read('Q', t2);
  assert.ok(l.release('Q', 'a').ok); // 2 bits: tok gets min(2, 2) = 2, key gets min(2, 2) = 2
  near(l.secretCharge(1), 4, 'key at 1 + d');
  assert.ok(l.release('P', 'a').ok);
  near(l.secretCharge(1), 4, 'cap used up: no more charge to the key');
});

test('S9: a derive the parent cannot pay is refused; holder menus respect the parent remainder', () => {
  const l = new RecordLedger({ B: 6, code: C, anchor: 'silent', declared: 'lazy-flag' });
  l.create('key');
  l.open('P');
  l.read('P', l.liveKeyOf('key'));
  assert.ok(l.release('P', 'a').ok && l.release('P', 'a').ok); // key at 4, remainder 2
  assert.throws(() => new RecordLedger({ B: 6, code: C, anchor: 'silent', declared: 'upfront' }).deriveDeclared('x', ['nope'], 1));
  const t = l.deriveDeclared('tok', ['key'], 4); // flag 1 -> key at 5, cap 3 left
  l.open('Q');
  l.read('Q', t);
  assert.deepEqual(l.menu('Q').members, ['silent'], 'only the anchor: a 2-bit release could push the key past B');
  assert.ok(l.release('Q', 'silent').ok);
  assert.ok(l.secretCharge(1) <= 6 + 1e-9);
  assert.throws(() => {
    const m = new RecordLedger({ B: 6, code: C, anchor: 'silent', declared: 'upfront' });
    m.create('key');
    m.deriveDeclared('tok', ['key'], 6);
  }, /cannot pay/);
});

test('S9 (and S9 + S7) keep Kraft <= 1 against a token holder that acts on the token alone', () => {
  for (const [B, R] of [[6, 5], [8, 6]] as const) {
    for (const N of [2, 4]) {
      const d = Math.log2(N);
      for (const mode of ['upfront', 'lazy-flag'] as const) {
        for (const s7 of [false, true]) {
          const v = solve(setup({ name: '', mode, d, s7 }, B), R, N);
          assert.ok(v.kraft <= 1 + 1e-9, `${mode} s7 ${s7} B ${B} N ${N}: Kraft ${v.kraft}`);
          assert.ok(v.views <= 2 ** B && v.maxKey <= B + 1e-9);
        }
      }
      const full = solve(setup({ name: '', mode: 'full' }, B), R, N);
      assert.ok(full.kraft <= 1 + 1e-9);
    }
  }
});

test('negative controls: no flag, under-declared, undeclared, caps ignored by holder menus', () => {
  assert.ok(solve(setup({ name: '', mode: 'lazy', d: 2 }, 6), 5, 4).kraft > 1, 'lazy without the flag bit');
  assert.ok(solve(setup({ name: '', mode: 'upfront', d: 1 }, 6), 5, 4).kraft > 1.5, 'upfront under-declared by 1 bit');
  // M33: lazy + flag charges up to 1 + d, so it absorbs one bit of under-declaration; two bits show.
  assert.ok(solve(setup({ name: '', mode: 'lazy-flag', d: 1 }, 6), 5, 8).kraft > 1.5, 'lazy-flag under-declared by 2 bits');
  assert.ok(solve(setup({ name: '', mode: 'fresh' }, 6), 5, 4).kraft > 3, 'undeclared, fresh balance');
  const n10 = solve(setup({ name: '', mode: 'lazy-flag', d: 4, s7: true, ignoreCaps: true }, 6), 5, 2);
  assert.ok(n10.maxKey > 6, `caps ignored: key charged ${n10.maxKey}`);
  assert.ok(n10.kraft <= 1, 'N10 passes the Kraft check: only the charge sum catches it');
});
