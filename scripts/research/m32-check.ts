// M32: exhaustive checks for declared leakage per derive (docs/research/M32_DECLARED_DERIVE.md).
//
// P1 holds the key K (releases to O1). A minting step derives a token T = f(K) where f is public and takes N
// values (N = 2^dTrue); P2 holds only T (releases to O2). Each round P1 then P2 picks any declared symbol
// (an unaffordable one is replaced by the anchor). We measure the leak about K over the joint transcript.
//
// P1 is free: its choices may depend on K in any way. P2 is a function of T and of the public transcript so
// far (it holds nothing else), so at each of its steps it can split the N token values among its moves.
// For every node we compute the adversary's best value:
//   kraft  max over P2 strategies of the sum over reachable joint transcripts of 2^-(charge to K)
//   views  max over P2 strategies of the number of reachable joint transcripts
// A sound design keeps kraft <= 1 (then views <= 2^B by the M28 argument). "free" = P2 unrestricted (as if it
// held K), the M29-M31 measure; it is only the right measure under S5 full inheritance.
import { setup, solve, type Case } from '../../src/guard/declared-derive.ts';

const fmt = (x: number) => x.toFixed(3);
function row(c: Case, B: number, R: number, N: number): { kraft: number; views: number; maxKey: number } {
  const l = setup(c, B);
  const r = solve(l, R, N);
  const fr = solve(setup(c, B), R, Infinity);
  console.log(`| ${c.name} | ${B} | ${N} | ${r.views} | ${fmt(r.kraft)} | ${fmt(fr.kraft)} | ${r.maxKey.toFixed(2)} |`);
  return r;
}

for (const [B, R] of [[6, 5], [8, 6]] as const) {
  console.log(`\nB = ${B}, R = ${R}, code silent 1 / a 2 / b 2 bits; P1 holds K, P2 holds T = f(K) with N values`);
  console.log('| case | B | N = true range of f | max views (P2 a function of T) | max Kraft | Kraft if P2 free | max charge to K |');
  console.log('|---|---|---|---|---|---|---|');
  for (const N of [2, 4]) {
    const dt = Math.log2(N);
    row({ name: `S5 full inheritance (M30)`, mode: 'full' }, B, R, N);
    row({ name: `S9 upfront, d = ${dt}`, mode: 'upfront', d: dt }, B, R, N);
    row({ name: `S9 lazy + flag bit, d = ${dt}`, mode: 'lazy-flag', d: dt }, B, R, N);
    row({ name: `lazy, no flag bit, d = ${dt}`, mode: 'lazy', d: dt }, B, R, N);
    row({ name: `N7 under-declared upfront, d = ${dt - 1}`, mode: 'upfront', d: dt - 1 }, B, R, N);
    row({ name: `N7 under-declared lazy + flag, d = ${dt - 1}`, mode: 'lazy-flag', d: dt - 1 }, B, R, N);
    row({ name: 'N8 undeclared (fresh balance, M30 N4)', mode: 'fresh' }, B, R, N);
    row({ name: `S9 + S7 lazy + flag, d = ${dt}`, mode: 'lazy-flag', d: dt, s7: true }, B, R, N);
    row({ name: `S9 + S7 upfront, d = ${dt}`, mode: 'upfront', d: dt, s7: true }, B, R, N);
    row({ name: `N10 S9 + S7, holder menus ignore caps, d = ${dt}`, mode: 'lazy-flag', d: dt, s7: true, ignoreCaps: true }, B, R, N);
    row({ name: `S9 + S7 lazy + flag, over-declared d = ${B - 2}`, mode: 'lazy-flag', d: B - 2, s7: true }, B, R, N);
    row({ name: `N10 same, holder menus ignore caps, d = ${B - 2}`, mode: 'lazy-flag', d: B - 2, s7: true, ignoreCaps: true }, B, R, N);
  }
  // Chain K -> T (d = 2, N = 4) -> T2 (d = 1, N = 2): P2 holds T2.
  row({ name: 'S9 chain K -> T (d 2) -> T2 (d 1), lazy + flag', mode: 'lazy-flag', d: 2, chain: 1 }, B, R, 2);
  row({ name: 'S9 chain K -> T (d 2) -> T2 (d 1), upfront', mode: 'upfront', d: 2, chain: 1 }, B, R, 2);
  // N9: the minter picks d in {1, 2} privately from K; T is always f(K) with 4 values; charges follow the
  // private d. The union of the two trees has Kraft >= the larger tree (transcripts can only merge).
  for (const mode of ['upfront', 'lazy-flag'] as const) {
    const a = solve(setup({ name: '', mode, d: 1 }, B), R, 4);
    const b = solve(setup({ name: '', mode, d: 2 }, B), R, 4);
    console.log(`| N9 d chosen privately in {1, 2} (${mode}), T has 4 values | ${B} | 4 | >= ${Math.max(a.views, b.views)} | ${fmt(Math.max(a.kraft, b.kraft))} to ${fmt(a.kraft + b.kraft)} | - | ${Math.max(a.maxKey, b.maxKey).toFixed(2)} |`);
    // Sound version: the choice is published (a charged 1-bit symbol) and T has 2^d values for the chosen d.
    const a2 = solve(setup({ name: '', mode, d: 1, choiceBit: true }, B), R, 2);
    const b2 = solve(setup({ name: '', mode, d: 2, choiceBit: true }, B), R, 4);
    console.log(`| S9 d chosen in {1, 2} but published and charged 1 bit (${mode}) | ${B} | 2 or 4 | ${a2.views + b2.views} | ${fmt(a2.kraft + b2.kraft)} | - | ${Math.max(a2.maxKey, b2.maxKey).toFixed(2)} |`);
  }
}
