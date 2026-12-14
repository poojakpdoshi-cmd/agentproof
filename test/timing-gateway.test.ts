import assert from 'node:assert/strict';
import test from 'node:test';
import {
  bucketing, capacityBits, constantTime, doubling, entropyBits, floorBitsPerRound, frontier,
  gridStats, lagrangianGrid, meteredGateway, noMitigation, quantize, rateMatchedGateway, type Pmf,
} from '../src/guard/timing-gateway.ts';

// Small seeded PRNG (mulberry32) so every check is reproducible.
function rng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
function randomPmf(D: number, r: () => number): Pmf {
  const w = Array.from({ length: D }, () => 0.05 + r());
  const s = w.reduce((a, b) => a + b, 0);
  return w.map((x) => x / s);
}
// All valid deterministic maps g with g(x) >= x on 1..D.
function allMaps(D: number): number[][] {
  const out: number[][] = [];
  const rec = (x: number, acc: number[]) => {
    if (x > D) return void out.push([...acc]);
    for (let y = x; y <= D; y++) rec(x + 1, [...acc, y]);
  };
  rec(1, []);
  return out;
}
function mapStats(pmf: Pmf, g: number[]) {
  const mass = new Map<number, number>();
  let cost = 0;
  pmf.forEach((p, i) => {
    mass.set(g[i], (mass.get(g[i]) ?? 0) + p);
    cost += p * g[i];
  });
  return { cost, entropy: entropyBits([...mass.values()]) };
}
function isInterval(g: number[]): boolean {
  const image = [...new Set(g)].sort((a, b) => a - b);
  return g.every((y, i) => y === quantize(image, i + 1));
}

test('Lemma M6.2: every Lagrangian minimiser over ALL valid maps is an interval quantizer', () => {
  const r = rng(1337);
  let checks = 0;
  for (let trial = 0; trial < 40; trial++) {
    const D = trial % 2 ? 6 : 5;
    const pmf = randomPmf(D, r);
    const maps = allMaps(D).map((g) => ({ g, ...mapStats(pmf, g) }));
    for (const lambda of [0.01, 0.05, 0.1, 0.2, 0.4, 0.8, 1.5, 3, 6]) {
      const L = (m: { cost: number; entropy: number }) => m.entropy + lambda * m.cost;
      const best = Math.min(...maps.map(L));
      for (const m of maps) if (L(m) < best + 1e-9) assert.ok(isInterval(m.g), `non-interval minimiser ${m.g}`);
      const dp = gridStats(pmf, lagrangianGrid(pmf, lambda));
      assert.ok(Math.abs(L(dp) - best) < 1e-9, 'DP grid matches brute force');
      checks++;
    }
  }
  assert.equal(checks, 360);
});

test('Theorem M6.1: H(Y^R) >= R * phi-hat(mean offset) for random causal gateways with memory', () => {
  const r = rng(7);
  for (let trial = 0; trial < 300; trial++) {
    const D = 4;
    const R = 3;
    const pmf = randomPmf(D, r);
    const hull = frontier(pmf);
    // Random causal gateway: for each round and each past delay prefix, an arbitrary valid map.
    const table = new Map<string, number[]>();
    const gate = (prefix: number[], x: number) => {
      const key = prefix.join(',');
      if (!table.has(key)) table.set(key, Array.from({ length: D }, (_, i) => i + 1 + Math.floor(r() * (D - i))));
      return table.get(key)![x - 1];
    };
    const outs = new Map<string, number>();
    let meanOffset = 0;
    const rec = (prefix: number[], ys: number[], p: number) => {
      if (prefix.length === R) {
        outs.set(ys.join(','), (outs.get(ys.join(',')) ?? 0) + p);
        meanOffset += (p * ys.reduce((a, b) => a + b, 0)) / R;
        return;
      }
      for (let x = 1; x <= D; x++) rec([...prefix, x], [...ys, gate(prefix, x)], p * pmf[x - 1]);
    };
    rec([], [], 1);
    const H = entropyBits([...outs.values()]);
    assert.ok(H >= R * floorBitsPerRound(hull, meanOffset) - 1e-9, `trial ${trial}: H=${H}`);
  }
});

test('Counterexample: the per-round floor needs independent delays', () => {
  // Delays fixed for a whole session (X_r = X_1): releasing when ready gives H(Y^R) = H(X).
  const pmf = [0.25, 0.25, 0.25, 0.25];
  const R = 4;
  const hull = frontier(pmf);
  const meanX = 2.5;
  assert.ok(entropyBits(pmf) < R * floorBitsPerRound(hull, meanX));
});

test('Theorem M6.3: metered gateway capacity <= B + log2(R+1), exact count', () => {
  const r = rng(99);
  for (let trial = 0; trial < 20; trial++) {
    const D = 8;
    const R = 6 + (trial % 4);
    const pmf = randomPmf(D, r);
    const grid = lagrangianGrid(pmf, 0.3);
    const B = 2 + (trial % 5) * 1.5;
    const cap = capacityBits(meteredGateway(pmf, grid, B), R, D);
    assert.ok(cap <= B + Math.log2(R + 1) + 1e-9, `cap ${cap} > ${B + Math.log2(R + 1)}`);
    const capRm = capacityBits(rateMatchedGateway(pmf, frontier(pmf), B, R), R, D);
    assert.ok(capRm <= B + Math.log2(R + 1) + 1e-9, `rate-matched cap ${capRm}`);
  }
});

test('baseline capacities match closed forms', () => {
  const D = 8;
  const R = 5;
  assert.ok(Math.abs(capacityBits(noMitigation(), R, D) - R * 3) < 1e-9);
  assert.equal(capacityBits(constantTime(D), R, D), 0);
  assert.ok(Math.abs(capacityBits(bucketing([2, 4, 8]), R, D) - R * Math.log2(3)) < 1e-9);
  // Doubling from 1 with cap 8: quantum path 1 -> {2,4,8}; strings = choose when to step up.
  const dbl = capacityBits(doubling(1, D), R, D);
  assert.ok(dbl > 0 && dbl < R * 2);
});
