import assert from 'node:assert/strict';
import test from 'node:test';
import { OrbitIndex, alphabetFreeBits, constraintBits, prevEncode } from '../src/guard/orbit.ts';
import { TaintTracker } from '../src/guard/provenance.ts';

// Synthetic credentials built at run time from a seeded generator, so nothing secret-shaped is committed.
let s = 42;
const rnd = () => { s = (Math.imul(s, 1103515245) + 12345) >>> 0; return s / 2 ** 32; };
const B62 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const rstr = (n: number) => Array.from({ length: n }, () => B62[Math.floor(rnd() * 62)]).join('');
const perm = () => { const a = [...B62]; for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; };
const subst = (x: string, to: string[]) => Array.from(x, c => (B62.includes(c) ? to[B62.indexOf(c)] : c)).join('');

test('prev-encoding is invariant under consistent re-labelling', () => {
  assert.deepEqual(prevEncode([...'abcab']), [0, 0, 0, 3, 3]);
  assert.deepEqual(prevEncode([...'xyzxy']), prevEncode([...'abcab']));
  assert.equal(alphabetFreeBits(40, 40), 0, 'repeat-free patterns carry no evidence');
  assert.ok(constraintBits(prevEncode([...'0123456789abcdef'.repeat(3)])) > 40);
});

test('taint tracker flags a credential after substitution, reversal, XOR+hex and filler', () => {
  const token = 'ghp_' + rstr(36);
  const taint = new TaintTracker();
  taint.addSensitive(`config: ${token}`, 'file:secrets/env');
  const xorHex = Buffer.from(Array.from(Buffer.from(token), b => b ^ 0x5a)).toString('hex');
  for (const body of [subst(token, perm()), [...subst(token, perm())].reverse().join(''), xorHex, [...token].join('.')]) {
    assert.ok(taint.matchLabels(JSON.stringify({ note: 'weekly sync', body })).has('credential'), body.slice(0, 24));
  }
  assert.equal(taint.matchLabels(JSON.stringify({ body: 'ghp_' + rstr(36) })).size, 0, 'unrelated token of the same shape');
});

test('orbit index does not admit short low-evidence secrets', () => {
  const idx = new OrbitIndex();
  assert.equal(idx.add('Ab3dE6gH9jK2mN5p'), 0);
  assert.equal(idx.match('a quick brown fox jumps over the lazy dog QWERTYUIOPASDFGH').length, 0);
});
