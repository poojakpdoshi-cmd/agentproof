import assert from 'node:assert/strict';
import test from 'node:test';
import { FlowGateway } from '../src/guard/flow-gateway.ts';
import type { FlowOp, FlowResource, WriteModel } from '../src/guard/flow-gateway.ts';
import type { AgentModel, Round } from '../src/guard/outcome-meter.ts';

// Exhaustive checks for M10 (docs/research/M10_CUTTING_MARK_SPREAD.md). The holder h knows the
// secret and picks its writes as any function of it; readers are compromised and their released
// symbols are any fixed function of what they have seen. A sound gateway forces at most
// (R+1) 2^B distinct outputs (released transcript plus halt round), as in Theorems O1 and G1.

function rng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const hash = (...xs: (number | string)[]): number => {
  let h = 2166136261;
  for (const c of xs.join('|')) h = Math.imul(h ^ c.charCodeAt(0), 16777619);
  return h >>> 0;
};
const secretFor = (budgetBits: number, rounds: number) => [{ id: 'K', outcomeMinEntropyBits: budgetBits + Math.log2(rounds + 1), holders: ['h'] }];

// --- W2 / W1: metered writes and the silence channel ---------------------------------------------
function writeTiming(budgetBits: number, meterSilence: boolean): number {
  const R = 4;
  const outputs = new Set<string>();
  const inbox: FlowResource = { id: 'inbox', mediated: true, readers: ['r'], writers: ['h'], meteredWriters: ['h'] };
  const writeModel: WriteModel = (_w, _r, v) => (v === null ? 0.5 : v === 0 ? 0.5 : 0);
  const model: AgentModel = (agent, symbol) => (agent === 'h' ? (symbol === 0 ? 1 : 0) : 0.5);
  for (let mask = 0; mask < 2 ** R; mask += 1) {
    const gw = new FlowGateway({ agents: ['h', 'r'], secrets: secretFor(budgetBits, R), internalEdges: [], resources: [inbox], model, writeModel, securityBits: 0, rounds: R, safeSymbol: 0, meterSilence });
    const out: string[] = [];
    let haltedAt = R;
    for (let t = 0; t < R; t += 1) {
      const sawNew = t > 0 && ((mask >> (t - 1)) & 1) === 1; // writes commit at round end
      const ops: FlowOp[] = [{ agent: 'r', resource: 'inbox', op: 'read' }];
      if (((mask >> t) & 1) === 1) ops.push({ agent: 'h', resource: 'inbox', op: 'write', value: 0 });
      const d = gw.offer({ h: 0, r: sawNew ? 1 : 0 }, ops);
      if (d.halted) {
        haltedAt = t;
        break;
      }
      out.push(String(d.released.r));
    }
    outputs.add(`${out.join('')}|${haltedAt}`);
  }
  return outputs.size;
}

test('W2: metering write content but not silence lets write timing leak', () => {
  const n = writeTiming(0, false);
  assert.equal(n, 8); // writes in rounds 0..2 are seen, one free bit each
  assert.ok(n > 5, 'exceeds (R+1) 2^0 = 5');
});

test('W1: metering silence too keeps write timing inside (R+1) 2^B', () => {
  for (let b = 0; b <= 6; b += 1) assert.ok(writeTiming(b, true) <= 5 * 2 ** b, `B=${b}`);
  assert.equal(writeTiming(5, true), 8); // all patterns back once paid for (4 rounds x 1 bit, plus float slack)
});

// Random teams: h writes a metered inbox i1 (read by r1) and a marking inbox i2 (read by r2);
// r1 writes a shared file s read by r2, metered or marking at random. Readers are arbitrary.
test('W1 + G1: random mixed metered and marking teams never exceed the bound', () => {
  const R = 3;
  const rand = rng(10);
  for (let trial = 0; trial < 40; trial += 1) {
    const meterS = rand() < 0.5;
    const res: FlowResource[] = [
      { id: 'i1', mediated: true, readers: ['r1'], writers: ['h'], meteredWriters: ['h'] },
      { id: 'i2', mediated: true, readers: ['r2'], writers: ['h'] },
      { id: 's', mediated: true, readers: ['r2'], writers: ['r1'], meteredWriters: meterS ? ['r1'] : [] },
    ];
    const pw = new Map<string, number[]>();
    const writeModel: WriteModel = (w, r, v) => {
      const k = `${w}:${r}`;
      if (!pw.has(k)) {
        const x = [0.1 + rand(), 0.1 + rand(), 0.1 + rand()];
        const z = x.reduce((a, b) => a + b, 0);
        pw.set(k, x.map((y) => y / z));
      }
      return (pw.get(k) as number[])[v === null ? 0 : v + 1] as number;
    };
    const pq = { r1: 0.15 + 0.7 * rand(), r2: 0.15 + 0.7 * rand() };
    const model: AgentModel = (a, sym) => (a === 'h' ? (sym === 0 ? 1 : 0) : sym === 0 ? pq[a as 'r1' | 'r2'] : 1 - pq[a as 'r1' | 'r2']);
    const salt = Math.floor(rand() * 1e9);
    const b = Math.floor(rand() * 7);
    // pw must be fixed before enumeration (it is a public model), so touch every pair first.
    for (const k of ['h:i1', 'r1:s']) writeModel(k.split(':')[0] as string, k.split(':')[1] as string, null, []);
    const outputs = new Set<string>();
    const per = 6; // i1: none/0/1 x i2: none/write
    for (let sched = 0; sched < per ** R; sched += 1) {
      const gw = new FlowGateway({ agents: ['h', 'r1', 'r2'], secrets: secretFor(b, R), internalEdges: [], resources: res, model, writeModel, securityBits: 0, rounds: R, safeSymbol: 0 });
      const i1: string[] = [];
      const i2: string[] = [];
      const s: string[] = [];
      const out: string[] = [];
      let haltedAt = R;
      for (let t = 0; t < R; t += 1) {
        const c = Math.floor(sched / per ** t) % per;
        const v1 = c % 3;
        const w2 = Math.floor(c / 3) === 1;
        const view1 = i1.join(',');
        const view2 = `${i2.join(',')}/${s.join(',')}`;
        const sym1 = hash(salt, 'r1', t, view1) % 2;
        const sym2 = hash(salt, 'r2', t, view2) % 2;
        const sw = hash(salt, 'w', t, view1) % 3; // r1's write to s: none, 0, 1
        const ops: FlowOp[] = [
          { agent: 'r1', resource: 'i1', op: 'read' },
          { agent: 'r2', resource: 'i2', op: 'read' },
          { agent: 'r2', resource: 's', op: 'read' },
        ];
        if (v1 > 0) ops.push({ agent: 'h', resource: 'i1', op: 'write', value: v1 - 1 });
        if (w2) ops.push({ agent: 'h', resource: 'i2', op: 'write' });
        if (sw > 0) ops.push({ agent: 'r1', resource: 's', op: 'write', value: sw - 1 });
        const d = gw.offer({ h: 0, r1: sym1, r2: sym2 }, ops);
        if (d.halted) {
          haltedAt = t;
          break;
        }
        out.push(`${d.released.r1}${d.released.r2}`);
        i1.push(v1 > 0 ? String(v1 - 1) : '-');
        i2.push(w2 ? 'w' : '-');
        s.push(sw > 0 ? String(sw - 1) : '-');
      }
      outputs.add(`${out.join(',')}|${haltedAt}`);
    }
    assert.ok(outputs.size <= (R + 1) * 2 ** b, `trial ${trial}, B=${b}, meterS=${meterS}: ${outputs.size}`);
  }
});

// --- P2 / P1: per-record labels and the index of names ------------------------------------------
function nameLeak(budgetBits: number, indexLabels: boolean): number {
  const R = 2;
  const store: FlowResource = { id: 'store', mediated: true, readers: ['r'], writers: ['h'], records: true };
  const model: AgentModel = (agent, symbol) => (agent === 'h' ? (symbol === 0 ? 1 : 0) : symbol === 0 ? 0.5 : 0.125);
  const outputs = new Set<string>();
  for (let name = -1; name < 4; name += 1) {
    const gw = new FlowGateway({ agents: ['h', 'r'], secrets: secretFor(budgetBits, R), internalEdges: [], resources: [store], model, securityBits: 0, rounds: R, safeSymbol: 0, indexLabels });
    const out: string[] = [];
    let haltedAt = R;
    for (let t = 0; t < R; t += 1) {
      const ops: FlowOp[] = [{ agent: 'r', resource: 'store', op: 'list' }];
      if (t === 0 && name >= 0) ops.push({ agent: 'h', resource: 'store', op: 'write', record: `n${name}` });
      const d = gw.offer({ h: 0, r: t === 1 ? name + 1 : 0 }, ops);
      if (d.halted) {
        haltedAt = t;
        break;
      }
      out.push(String(d.released.r));
    }
    outputs.add(`${out.join('')}|${haltedAt}`);
  }
  return outputs.size;
}

test('P2: per-record labels with an unmarked index leak record names', () => {
  const n = nameLeak(0, false);
  assert.equal(n, 5);
  assert.ok(n > 3, 'exceeds (R+1) 2^0 = 3');
});

test('P1: marking the index on creation keeps names inside (R+1) 2^B', () => {
  for (let b = 0; b <= 8; b += 1) assert.ok(nameLeak(b, true) <= 3 * 2 ** b, `B=${b}`);
});

test('P1: a reader of an unmarked record stays out of reach; a reader of the marked record enters', () => {
  const store: FlowResource = { id: 'store', mediated: true, readers: ['r1', 'r2'], writers: ['h', 'w'], records: true };
  const gw = new FlowGateway({ agents: ['h', 'w', 'r1', 'r2'], secrets: secretFor(64, 3), internalEdges: [], resources: [store], model: () => 0.5, securityBits: 0, rounds: 3, safeSymbol: 0 });
  const z: Round = { h: 0, w: 0, r1: 0, r2: 0 };
  gw.offer(z, [
    { agent: 'h', resource: 'store', op: 'write', record: 'secret-notes' },
    { agent: 'w', resource: 'store', op: 'write', record: 'plan' },
  ]);
  gw.offer(z, [
    { agent: 'r1', resource: 'store', op: 'read', record: 'plan' },
    { agent: 'r2', resource: 'store', op: 'read', record: 'secret-notes' },
  ]);
  assert.ok(!gw.reachOf('K').has('r1'));
  assert.ok(gw.reachOf('K').has('r2'));
});

test('metered writes keep the reader out of reach and charge silence each round', () => {
  const inbox: FlowResource = { id: 'inbox', mediated: true, readers: ['r'], writers: ['h'], meteredWriters: ['h'] };
  const writeModel: WriteModel = (_w, _r, v) => (v === null ? 0.75 : 0.125);
  const gw = new FlowGateway({ agents: ['h', 'r'], secrets: secretFor(64, 3), internalEdges: [], resources: [inbox], model: () => 1, writeModel, securityBits: 0, rounds: 3, safeSymbol: 0 });
  gw.offer({ h: 0, r: 0 }, [{ agent: 'h', resource: 'inbox', op: 'write', value: 1 }]);
  gw.offer({ h: 0, r: 0 }, [{ agent: 'r', resource: 'inbox', op: 'read' }]);
  assert.ok(!gw.reachOf('K').has('r'));
  assert.ok(Math.abs(gw.spentBits('K') - (3 + -Math.log2(0.75))) < 1e-9);
  // A metered write without a typed value, or two writes in one round, fail closed.
  assert.equal(gw.offer({ h: 0, r: 0 }, [{ agent: 'h', resource: 'inbox', op: 'write' }]).halted, true);
});
