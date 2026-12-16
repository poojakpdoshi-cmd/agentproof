// M22: review points D1-D4 on M21's KeyLedger, checked exhaustively, and the epoch ledger that fixes them.
import test from 'node:test';
import assert from 'node:assert/strict';
import { KeyLedger } from '../src/guard/rotation-ledger.ts';
import { EpochLedger, epochViews, priceCode, type EpochPolicy } from '../src/guard/epoch-ledger.ts';

const eight: Record<string, number> = { silent: 1 / 8 };
for (let i = 0; i < 7; i += 1) eight[`o${i}`] = 1 / 8;
const mixed = { a: 0.5, b: 0.125, c: 0.125, silent: 0.25 };

/** M21's KeyLedger driven by a context T that read key-1 data: every T release depends on key 1. */
function m21TaintedViews(R: number, n: number, bits: number, B: number, cap: number, inflightOnly: boolean): number {
  const seen = new Set<string>();
  for (let s = 0; s < n ** R; s += 1) {
    const led = new KeyLedger({ B, rotationCap: cap });
    let x = s;
    let rotated = false;
    const tr: string[] = [];
    for (let r = 0; r < R; r += 1) {
      const c = x % n;
      x = Math.floor(x / n);
      if (inflightOnly && rotated) {
        const res = led.release(led.live.id, 'clean', 0); // a fresh context's fixed output
        tr.push(res.ok ? 'clean' : 'X');
        continue;
      }
      const res = led.release(led.live.id, `o${c}`, bits);
      tr.push(res.ok ? `o${c}${res.rotated ? '*' : ''}` : 'X');
      if (res.ok && res.rotated) rotated = true;
    }
    seen.add(tr.join(','));
  }
  return seen.size;
}

/**
 * Independent count of distinct public transcripts for one tainted context in lock-step (no stale key,
 * no rotation): a DP over the accounted charge, since the transcript fixes the state.
 */
function dpViews(R: number, policy: EpochPolicy): number {
  const prices = priceCode(policy.code);
  const cmax = Math.max(...prices.values());
  const B = policy.B;
  let states = new Map<string, number>([['0|open', 1]]);
  let total = 0;
  for (let r = 0; r < R; r += 1) {
    const next = new Map<string, number>();
    for (const [key, cnt] of states) {
      const [usedS, st] = key.split('|') as [string, string];
      const used = Number(usedS);
      const outs = new Map<string, string>(); // published symbol -> next state
      if (st === 'closed') {
        outs.set('X', key);
      } else {
        for (const [sym, b] of prices) {
          if (policy.mode === 'pending-deny' && used + b > B + 1e-9) outs.set('denied', key);
          else {
            const u = used + b;
            const closed = policy.mode !== 'pending-deny' && B - u < cmax - 1e-9;
            outs.set(sym, `${u.toFixed(9)}|${closed ? 'closed' : 'open'}`);
          }
        }
      }
      for (const nk of outs.values()) next.set(nk, (next.get(nk) ?? 0) + cnt);
    }
    states = next;
  }
  for (const c of states.values()) total += c;
  return total;
}

test('D3 holds on M21: NaN, negative and -Infinity charges are accepted and break the budget', () => {
  let led = new KeyLedger({ B: 3, rotationCap: 0 });
  let acc = 0;
  for (let i = 0; i < 50; i += 1) if (led.release(1, 'n', NaN).ok) acc += 1;
  for (let i = 0; i < 50; i += 1) if (led.release(1, 'y', 3).ok) acc += 1;
  assert.equal(acc, 100, 'after one NaN, every 3-bit release is accepted under B = 3');
  led = new KeyLedger({ B: 3, rotationCap: 0 });
  acc = 0;
  for (let i = 0; i < 25; i += 1) acc += Number(led.release(1, 'a', 3).ok) + Number(led.release(1, 'm', -3).ok);
  assert.equal(acc, 50, 'negative charges refill the budget');
  led = new KeyLedger({ B: 3, rotationCap: 0 });
  led.release(1, 'i', -Infinity);
  acc = 0;
  for (let i = 0; i < 20; i += 1) acc += Number(led.release(1, 'z', 3).ok);
  assert.equal(acc, 20, '-Infinity makes the budget endless');
});

test('D3 fixed: the epoch ledger prices symbols itself from a validated code', () => {
  assert.throws(() => priceCode({ a: NaN, silent: 0.5 }), /D3/);
  assert.throws(() => priceCode({ a: -0.1, silent: 0.5 }), /D3/);
  assert.throws(() => priceCode({ a: 0, silent: 0.5 }), /D3/);
  assert.throws(() => priceCode({ a: 0.6, silent: 0.6 }), /Kraft/);
  assert.throws(() => priceCode({ a: 0.5 }), /silent/);
  assert.throws(() => new EpochLedger({ B: NaN, rotationCap: 0, code: mixed }), /D3/);
  assert.throws(() => new EpochLedger({ B: Infinity, rotationCap: 0, code: mixed }), /D3/);
  const led = new EpochLedger({ B: 4, rotationCap: 0, code: mixed });
  led.open('T');
  led.read('T', 1);
  assert.deepEqual(led.release('T', 1, 'free'), { ok: false, reason: 'unknown-symbol' });
  assert.equal(led.epochs[0]?.used, 0);
});

test('D4 holds on M21: an unknown key halts the ledger, and anyone can rotate', () => {
  const led = new KeyLedger({ B: 3, rotationCap: 2 });
  assert.deepEqual(led.release(99, 'q', 10), { ok: false, reason: 'over-B' });
  assert.equal(led.halted, true, 'state changed before the key was checked');
  const led2 = new KeyLedger({ B: 3, rotationCap: 2 });
  led2.requestRotation();
  led2.requestRotation();
  led2.requestRotation();
  assert.equal(led2.halted, true, 'requestRotation takes no key');
});

test('D4 fixed: every refused call (unknown context, stale or unknown key) changes no state', () => {
  const led = new EpochLedger({ B: 4, rotationCap: 2, code: { ...eight, silent: 1 / 16, rotate: 1 / 16 } });
  led.open('T');
  assert.equal(led.read('T', 1), true);
  const snap = JSON.stringify(led.ledger());
  assert.deepEqual(led.release('stranger', 1, 'o0'), { ok: false, reason: 'unauthorized' });
  assert.deepEqual(led.release('T', 99, 'o0'), { ok: false, reason: 'unauthorized' });
  assert.equal(led.read('stranger', 1), false);
  assert.equal(JSON.stringify(led.ledger()), snap);
  assert.equal(led.halted, false);
  const r = led.release('T', 1, 'rotate'); // the agent's rotation is a charged symbol
  assert.ok(r.ok && r.rotated && r.bits === 4);
  assert.deepEqual(led.release('T', 1, 'o0'), { ok: false, reason: 'unauthorized' }, 'old key revoked');
  assert.equal(led.read('T', 1), false, 'no new reads with the old key');
});

test('D2 holds on M21: results derived from key-1 data are accepted under later keys', () => {
  const bound = (3 + 1) * 2 ** 3;
  assert.equal(m21TaintedViews(3, 8, 3, 3, 2, true), 64, 'in-flight result at rotation only');
  assert.equal(m21TaintedViews(3, 8, 3, 3, 2, false), 512, 'context that read key 1 keeps releasing');
  assert.ok(64 > bound && 512 > bound);
});

test('D2 fixed: everything a key-1 context releases stays charged to epoch 1, whatever the rotations', () => {
  const R = 3;
  const bound = (R + 1) * 2 ** 3;
  for (const rotationCap of [0, 1, 2]) {
    for (const staleKey of [false, true]) {
      const v = epochViews(R, { B: 3, rotationCap, code: eight }, { staleKey, fresh: true });
      assert.ok(v.views <= bound, `cap ${rotationCap} stale ${staleKey}: ${v.views} vs ${bound}`);
      assert.equal(v.views, 8, 'one 3-bit release, then epoch 1 is closed for that context');
    }
  }
  // the agent may also rotate at will: rotation is a charged symbol
  const withRot = { o0: 0.25, o1: 0.25, silent: 0.25, rotate: 0.25 };
  for (const B of [2, 4]) {
    const v = epochViews(4, { B, rotationCap: 3, code: withRot }, { staleKey: true, fresh: true });
    assert.ok(v.views <= 5 * 2 ** B, `B ${B}: ${v.views}`);
    assert.ok(v.maxEpochs <= 4);
  }
  // a fresh context that read only epoch 2 gets epoch 2's budget, and only that
  const led = new EpochLedger({ B: 2, rotationCap: 1, code: { a: 0.25, b: 0.25, silent: 0.5 } });
  led.open('T');
  led.read('T', 1);
  assert.equal(led.release('T', 1, 'a').ok, true);
  assert.equal(led.epochs[0]?.closed, true, 'epoch 1 closed from accounted state');
  assert.equal(led.live.id, 2, 'scheduled rotation');
  assert.deepEqual(led.release('T', 2, 'silent'), { ok: false, reason: 'closed' }, 'old-epoch context refused under the new key');
  led.open('C');
  led.read('C', 2);
  assert.deepEqual(led.taintOf('C'), [2]);
  assert.equal(led.release('C', 2, 'b').ok, true);
  led.open('M');
  assert.equal(led.release('M', 1, 'a').ok, false, 'no context can present the revoked key');
});

test('D1: a pending-price deny that stays open grows past the bound; the accounted schedule does not', () => {
  const B = 3;
  const pd: EpochPolicy = { B, rotationCap: 0, code: mixed, mode: 'pending-deny' };
  const sc: EpochPolicy = { B, rotationCap: 0, code: mixed };
  for (const R of [6, 8]) {
    assert.equal(dpViews(R, pd), epochViews(R, pd, { staleKey: false }).views, `DP matches enumeration, R ${R}`);
    assert.equal(dpViews(R, sc), epochViews(R, sc, { staleKey: false }).views);
  }
  for (const R of [6, 8, 10, 14, 20, 40]) {
    const bound = (R + 1) * 2 ** B;
    const v = dpViews(R, pd);
    assert.equal(v, (R * R + 3 * R + 4) / 2, `pending-deny grows quadratically, R ${R}`);
    assert.equal(dpViews(R, sc), 4, 'schedule: 4 views at every R');
    if (R >= 14) assert.ok(v > bound, `R ${R}: ${v} vs ${bound}`);
  }
});

test('epoch ledger on random codes: stale keys, agent rotation and a fresh context stay within (R+1)2^B', () => {
  let seed = 22;
  const r = (): number => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648);
  for (let k = 0; k < 6; k += 1) {
    const names = ['o0', 'o1', 'silent', 'rotate'].slice(0, 3 + (k % 2));
    const w = names.map(() => r() + 0.1);
    const z = w.reduce((a, b) => a + b, 0);
    const code: Record<string, number> = {};
    names.forEach((nm, i) => { code[nm] = (w[i] as number) / z; });
    const cmax = Math.max(...Object.values(code).map((p) => -Math.log2(p)));
    for (const B of [1, 2, 3].map((b) => b + Math.ceil(cmax))) {
      const R = 4;
      const v = epochViews(R, { B, rotationCap: 2, code }, { staleKey: true, fresh: true });
      assert.ok(v.views <= (R + 1) * 2 ** B, `code ${k} B ${B}: ${v.views}`);
      assert.ok(v.maxEpochs <= 3);
    }
  }
});
