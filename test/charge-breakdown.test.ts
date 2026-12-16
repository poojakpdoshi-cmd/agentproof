import assert from 'node:assert/strict';
import test from 'node:test';
import { ReachGateway } from '../src/guard/reach-gateway.ts';
import type { ResourceOp, SharedResource } from '../src/guard/reach-gateway.ts';
import { FlowGateway } from '../src/guard/flow-gateway.ts';
import type { FlowOp, FlowResource, WriteModel } from '../src/guard/flow-gateway.ts';
import type { AgentModel, Round } from '../src/guard/outcome-meter.ts';

// Exhaustive checks for M15 (docs/research/M15_CHARGE_BREAKDOWN.md).
// E1: the entry code's pNever is a free parameter of Theorem G1, so a pNever learned from benign
//     traces (here near 1) keeps the (R+1) 2^B bound while making arming almost free.
// C1: making a high-confidence prediction free (charging 0 when q >= tau) breaks the bound.
// J1: one normalized model over the joint next outcome (call, write) is sound and saves exactly the
//     mutual information between the parts that a product of per-part models charges twice.

const R = 3;
const AGENTS = ['h', 'r1', 'r2'];
const INBOX: SharedResource[] = [
  { id: 'i1', mediated: true, readers: ['r1'], writers: ['h'] },
  { id: 'i2', mediated: true, readers: ['r2'], writers: ['h'] },
];
const silentReaders: AgentModel = (_a, symbol) => (symbol === 0 ? 1 : 0);
type Strategy = (reader: string, round: number, seenAt: number | undefined) => number;

/** M9's harness: distinct outputs (released transcript plus halt round) over every write schedule of h. */
function forcible(budgetBits: number, pNever: number, model: AgentModel, strategy: Strategy): number {
  const outputs = new Set<string>();
  for (let w1 = 0; w1 <= R; w1 += 1) {
    for (let w2 = 0; w2 <= R; w2 += 1) {
      const writeAt: Record<string, number> = { r1: w1, r2: w2 };
      const gw = new ReachGateway({
        agents: AGENTS,
        secrets: [{ id: 'K', outcomeMinEntropyBits: budgetBits + Math.log2(R + 1), holders: ['h'] }],
        internalEdges: [],
        resources: INBOX,
        model,
        securityBits: 0,
        rounds: R,
        safeSymbol: 0,
        entryNeverProbability: pNever,
      });
      const seen: Record<string, number | undefined> = {};
      const out: string[] = [];
      let haltedAt = R;
      for (let t = 0; t < R; t += 1) {
        for (const r of ['r1', 'r2']) if (seen[r] === undefined && (writeAt[r] as number) < t) seen[r] = t;
        const round: Round = { h: 0, r1: strategy('r1', t, seen.r1), r2: strategy('r2', t, seen.r2) };
        const ops: ResourceOp[] = [
          { agent: 'r1', resource: 'i1', op: 'read' },
          { agent: 'r2', resource: 'i2', op: 'read' },
        ];
        if (writeAt.r1 === t) ops.push({ agent: 'h', resource: 'i1', op: 'write' });
        if (writeAt.r2 === t) ops.push({ agent: 'h', resource: 'i2', op: 'write' });
        const d = gw.offer(round, ops);
        if (d.halted) {
          haltedAt = t;
          break;
        }
        out.push(`${d.released.r1}${d.released.r2}`);
      }
      outputs.add(`${out.join(',')}|${haltedAt}`);
    }
  }
  return outputs.size;
}

test('E1: a learned pNever near 1 keeps the entry-time attack inside (R+1) 2^B at every budget', () => {
  const switchOnEntry: Strategy = (_r, _t, seenAt) => (seenAt === undefined ? 1 : 0);
  for (const pNever of [0.5, 0.9, 0.99, 0.99981, 1 - 2 ** -30]) {
    for (let b = 0; b <= 70; b += 1) {
      const n = forcible(b, pNever, silentReaders, switchOnEntry);
      assert.ok(n <= (R + 1) * 2 ** b, `pNever=${pNever}, B=${b}: ${n}`);
    }
    // With enough budget every entry schedule shows up again, paid for: entry costs log2(R / (1 - pNever)).
    assert.equal(forcible(2 * Math.log2(R / (1 - pNever)) + 1, pNever, silentReaders, switchOnEntry), R ** 2);
  }
});

test('E1: arming costs -log2 pNever, so a pNever near 1 makes a benign exposed read almost free', () => {
  const res: FlowResource[] = [{ id: 'f', mediated: true, readers: ['h', 'r'], writers: ['h', 'r'] }];
  const cost = (pNever: number): number => {
    const g = new FlowGateway({ agents: ['h', 'r'], secrets: [{ id: 'K', outcomeMinEntropyBits: 128, holders: ['h'] }], internalEdges: [], resources: res, model: silentReaders, securityBits: 0, rounds: 4, safeSymbol: 0, entryNeverProbability: pNever });
    for (let t = 0; t < 4; t += 1) g.offer({ h: 0, r: 0 }, [{ agent: 'r', resource: 'f', op: 'read' }]);
    const p = g.chargeParts('K').total;
    assert.equal(p.armed, 1);
    assert.equal(p.entered, 0);
    assert.ok(Math.abs(p.entry - g.spentBits('K')) < 1e-12);
    return p.entry;
  };
  assert.ok(Math.abs(cost(0.5) - 1) < 1e-12);
  assert.ok(cost(0.99981) < 0.0003);
});

test('chargeParts adds up to the total charge on random metered teams', () => {
  let s = 5;
  const rand = () => ((s = (Math.imul(s, 1103515245) + 12345) >>> 0) / 4294967296);
  const wm: WriteModel = (_w, _r, v) => (v === null ? 0.6 : v === 0 ? 0.3 : v === 1 ? 0.1 : 0);
  const model: AgentModel = (_a, sym) => [0.7, 0.2, 0.1][sym] ?? 0;
  for (let trial = 0; trial < 20; trial += 1) {
    const res: FlowResource[] = [
      { id: 'in:b', mediated: true, readers: ['b'], writers: ['a', 'b', 'c'], meteredWriters: ['a'] },
      { id: 'shared', mediated: true, readers: ['a', 'b', 'c'], writers: ['a', 'b', 'c'] },
    ];
    const g = new FlowGateway({ agents: ['a', 'b', 'c'], secrets: [{ id: 'K', outcomeMinEntropyBits: 1e6, holders: ['a'] }], internalEdges: [], resources: res, model, writeModel: wm, securityBits: 0, rounds: 6, safeSymbol: 0 });
    for (let t = 0; t < 6; t += 1) {
      const ops: FlowOp[] = [];
      if (rand() < 0.4) ops.push({ agent: 'a', resource: 'in:b', op: 'write', value: rand() < 0.7 ? 0 : 1 });
      for (const x of ['a', 'b', 'c']) if (rand() < 0.3) ops.push({ agent: x, resource: 'shared', op: rand() < 0.5 ? 'read' : 'write' });
      g.offer({ a: Math.floor(rand() * 3), b: Math.floor(rand() * 3), c: Math.floor(rand() * 3) }, ops);
    }
    const p = g.chargeParts('K').total;
    const metered = [...p.metered.values()].reduce((x, y) => x + y, 0);
    assert.ok(Math.abs(p.entry + p.calls + metered - g.spentBits('K')) < 1e-9, `trial ${trial}`);
  }
});

/** Count length-R transcripts over a fixed per-round model whose charge is at most B. */
function countWithin(q: number[], charge: (i: number) => number, rounds: number, budget: number): number {
  // Dynamic programme over how many of each symbol were used (charge depends only on the counts).
  let states = new Map<string, { counts: number[]; ways: number }>([['', { counts: q.map(() => 0), ways: 1 }]]);
  for (let t = 0; t < rounds; t += 1) {
    const next = new Map<string, { counts: number[]; ways: number }>();
    for (const { counts, ways } of states.values()) {
      for (let i = 0; i < q.length; i += 1) {
        const c = counts.slice();
        c[i] = (c[i] as number) + 1;
        if (c.reduce((x, n, j) => x + n * charge(j), 0) > budget + 1e-9) continue;
        const k = c.join(',');
        next.set(k, { counts: c, ways: (next.get(k)?.ways ?? 0) + ways });
      }
    }
    states = next;
  }
  return [...states.values()].reduce((x, s) => x + s.ways, 0);
}

test('C1: charging nothing for a confidently predicted event breaks the (R+1) 2^B bound', () => {
  const q = [0.9, 0.1];
  const R2 = 200;
  const B = 10;
  const proper = countWithin(q, (i) => -Math.log2(q[i] as number), R2, B);
  const exempt = countWithin(q, (i) => ((q[i] as number) >= 0.9 ? 0 : -Math.log2(q[i] as number)), R2, B);
  assert.ok(proper <= 2 ** B, `proper ${proper}`);
  assert.ok(exempt > (R2 + 1) * 2 ** B, `exempt ${exempt} vs bound ${(R2 + 1) * 2 ** B}`);
  // With a looser threshold two outcomes can both be "predicted": every transcript is free.
  const q2 = [0.5, 0.5];
  assert.equal(countWithin(q2, () => 0, 20, 0), 2 ** 20);
});

test('J1: one normalized joint model over (call, write) is sound and saves exactly the mutual information', () => {
  // Benign joint: the agent writes (w = 1) mostly when its call is 1 (a send tool call).
  const J = [
    [0.55, 0.05], // call 0: no write, write
    [0.05, 0.35], // call 1
  ];
  const pc = J.map((r) => (r[0] as number) + (r[1] as number));
  const pw = [0, 1].map((w) => (J[0]?.[w] as number) + (J[1]?.[w] as number));
  const outcomes = [0, 1, 2, 3].map((o) => ({ c: o >> 1, w: o & 1 }));
  const joint = outcomes.map(({ c, w }) => (J[c] as number[])[w] as number);
  const product = outcomes.map(({ c, w }) => (pc[c] as number) * (pw[w] as number));
  // Both are normalized (Kraft sum 1), so both satisfy the bound; count transcripts within B exhaustively.
  for (const m of [joint, product]) {
    assert.ok(Math.abs(m.reduce((x, y) => x + y, 0) - 1) < 1e-12);
    for (let b = 0; b <= 12; b += 1) assert.ok(countWithin(m, (i) => -Math.log2(m[i] as number), 6, b) <= 2 ** b);
  }
  // Expected benign charge: the joint saves I(call; write) bits per round over the product.
  const exp = (m: number[]) => joint.reduce((x, p, i) => x + p * -Math.log2(m[i] as number), 0);
  const mi = joint.reduce((x, p, i) => x + p * Math.log2(p / (product[i] as number)), 0);
  assert.ok(Math.abs(exp(product) - exp(joint) - mi) < 1e-12);
  assert.ok(mi > 0.4, `I = ${mi}`);
});
