// M21: L8 and L9 closed in the ledger, checked exhaustively on small models.
import test from 'node:test';
import assert from 'node:assert/strict';
import { countViews, key1Views, prefixBits, type PubTree } from '../src/guard/hard-cap-workflow.ts';
import { KeyLedger, ledgerViews, stagedReleaseBits } from '../src/guard/rotation-ledger.ts';

function rng(s0: number): () => number {
  let s = s0 >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// M20's L8 model: tree 2 x 2, top host and file 0.98, R = 6, B = 2, bound 28.
const t22: PubTree = { branch: [2, 2], child: [[[0.98, 0.02]], [[0.98, 0.02], [0.98, 0.02]]] };

test('L8 closed: the ledger prices the stop/refine decision; a staged release without a code is refused', () => {
  const R = 6;
  const B = 2;
  const bound = (R + 1) * 2 ** B;
  const free = [0, 1].map((h) => ({ view: `h${h}`, bits: prefixBits(t22, h * 2, 1) }))
    .concat([0, 1, 2, 3].map((v) => ({ view: `f${v}`, bits: prefixBits(t22, v, 2) })));
  assert.equal(countViews(R, B, free), 127, 'M20 leak reproduced');
  assert.throws(() => stagedReleaseBits(t22, 0, 1, undefined), /L8/);
  assert.throws(() => stagedReleaseBits(t22, 0, 1, { pRefine: [0, 1] }), /L8/, 'stopping under a code that says always refine');
  for (const p of [0.02, 0.1, 0.3, 0.5, 0.7, 0.9, 0.98]) {
    const code = { pRefine: [0, p] };
    const outs = [0, 1].map((h) => ({ view: `h${h}`, bits: stagedReleaseBits(t22, h * 2, 1, code) }))
      .concat([0, 1, 2, 3].map((v) => ({ view: `f${v}`, bits: stagedReleaseBits(t22, v, 2, code) })));
    // through the ledger: cap 0, so the meter halts at B
    const v = ledgerViews(R, outs, { B, rotationCap: 0 }, { voluntary: false }).views;
    assert.ok(v <= bound, `p=${p}: ${v} views vs bound ${bound}`);
  }
});

test('L8 closed on random trees: the ledger code is a full prefix code (Kraft = 1) and stays within the bound', () => {
  const r = rng(21);
  for (let k = 0; k < 40; k += 1) {
    const branch = [[2, 2], [3, 2], [2, 3], [2, 2, 2]][k % 4] as number[];
    const L = branch.length;
    const child: number[][][] = [];
    let parents = 1;
    for (let d = 0; d < L; d += 1) {
      const rows: number[][] = [];
      for (let x = 0; x < parents; x += 1) {
        const w = Array.from({ length: branch[d] as number }, () => r() + 0.05);
        const z = w.reduce((a, b) => a + b, 0);
        rows.push(w.map((y) => y / z));
      }
      child.push(rows);
      parents *= branch[d] as number;
    }
    const t: PubTree = { branch, child };
    const code = { pRefine: [0, ...Array.from({ length: L - 1 }, () => 0.05 + 0.9 * r())] };
    const leaves = branch.reduce((a, b) => a * b, 1);
    const outs: { view: string; bits: number }[] = [];
    let kraft = 0;
    for (let d = 1; d <= L; d += 1) {
      const n = branch.slice(0, d).reduce((a, b) => a * b, 1);
      for (let x = 0; x < n; x += 1) {
        const bits = stagedReleaseBits(t, x * (leaves / n), d, code);
        kraft += 2 ** -bits;
        outs.push({ view: `${d}:${x}`, bits });
      }
    }
    assert.ok(Math.abs(kraft - 1) < 1e-9, `kraft ${kraft}`);
    const R = 3;
    for (const B of [1, 2, 3]) assert.ok(ledgerViews(R, outs, { B, rotationCap: 0 }, { voluntary: false }).views <= (R + 1) * 2 ** B);
  }
});

test('L9 closed: revoke-before-release keeps every key within (R+1)2^B; lag 1 reproduces the M20 leak', () => {
  const outs = Array.from({ length: 8 }, (_, i) => ({ view: `o${i}`, bits: 3 }));
  const R = 3;
  const bound = (R + 1) * 2 ** 3;
  assert.equal(key1Views(R, 3, outs, 1, false), 64, 'M20 model, lag 1');
  const lagged = ledgerViews(R, outs, { B: 3, rotationCap: 10, revocationLag: 1 }, { voluntary: false }).views;
  assert.ok(lagged > bound, `ledger with lag 1: ${lagged} vs ${bound}`);
  for (const voluntary of [false, true]) {
    for (const target of [1, 2]) {
      const v = ledgerViews(R, outs, { B: 3, rotationCap: 10 }, { voluntary, target }).views;
      assert.ok(v <= bound, `lag 0, voluntary=${voluntary}, key ${target}: ${v} vs ${bound}`);
    }
  }
});

test('L9 closed on random codes: agent may present the old key and force rotations; every key stays within the bound', () => {
  const r = rng(9);
  for (let k = 0; k < 6; k += 1) {
    const n = 3 + (k % 2);
    const w = Array.from({ length: n }, () => r() + 0.05);
    const z = w.reduce((a, b) => a + b, 0);
    const outs = w.map((x, i) => ({ view: `o${i}`, bits: -Math.log2(x / z) }));
    const R = 4;
    for (const B of [1, 2, 3]) {
      const bound = (R + 1) * 2 ** B;
      for (const target of [1, 2]) {
        const v = ledgerViews(R, outs, { B, rotationCap: 10 }, { voluntary: true, target }).views;
        assert.ok(v <= bound, `n=${n} B=${B} key ${target}: ${v} vs ${bound}`);
      }
    }
  }
});

test('rotation cap: at most cap + 1 keys, the ledger halts at the cap, and halting stays within the bound', () => {
  const outs = Array.from({ length: 4 }, (_, i) => ({ view: `o${i}`, bits: 2 }));
  const R = 4;
  for (const cap of [0, 1, 2]) {
    const res = ledgerViews(R, outs, { B: 2, rotationCap: cap }, { voluntary: true });
    assert.ok(res.maxKeys <= cap + 1, `cap ${cap}: ${res.maxKeys} keys`);
    assert.ok(res.views <= (R + 1) * 2 ** 2);
  }
});

test('ledger: revoke before release, per-key ledger, halt at cap', () => {
  const led = new KeyLedger({ B: 2, rotationCap: 1 });
  assert.deepEqual(led.release(1, 'a', 2), { ok: true, key: 1, rotated: false });
  assert.deepEqual(led.release(1, 'b', 1), { ok: true, key: 2, rotated: true }, 'trigger rotates, release lands on key 2');
  assert.deepEqual(led.release(1, 'c', 1), { ok: false, reason: 'revoked' }, 'old key refused after rotation');
  assert.deepEqual(led.release(2, 'c', 1), { ok: true, key: 2, rotated: false });
  assert.deepEqual(led.release(2, 'd', 1), { ok: false, reason: 'halted' }, 'cap 1 reached: halt, no rotation');
  assert.equal(led.requestRotation(), false);
  assert.deepEqual(led.ledger(), [
    { id: 1, trigger: 'issue', used: 2, releases: 1, revokedAt: 1 },
    { id: 2, trigger: 'meter', used: 2, releases: 2, revokedAt: -1 },
  ]);
  assert.deepEqual(new KeyLedger({ B: 2, rotationCap: 3 }).release(1, 'x', 3), { ok: false, reason: 'over-B' });
});
