import assert from 'node:assert/strict';
import test from 'node:test';
import { ReachGateway } from '../src/guard/reach-gateway.ts';
import type { ResourceOp, SharedResource } from '../src/guard/reach-gateway.ts';
import type { AgentModel, Round } from '../src/guard/outcome-meter.ts';

// Exhaustive checks for M9 (docs/research/M9_GATEWAY_REACH.md). The holder h knows the secret and
// chooses, as a function of it, the round at which it writes each reader's inbox (or never). The
// readers r1, r2 are compromised but do not hold the secret: each one's symbol is any fixed
// function of what it has seen. Theorem G1: a sound meter forces at most (R+1) 2^B distinct outputs.

const R = 3;
const AGENTS = ['h', 'r1', 'r2'];
const INBOX: SharedResource[] = [
  { id: 'i1', mediated: true, readers: ['r1'], writers: ['h'] },
  { id: 'i2', mediated: true, readers: ['r2'], writers: ['h'] },
];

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

type Strategy = (reader: string, round: number, seenAt: number | undefined) => number;

/** Count distinct outputs (released transcript plus halt round) over every write schedule of h. */
function forcible(opts: { budgetBits: number; model: AgentModel; strategy: Strategy; policy: 'charged' | 'uncharged'; resources?: SharedResource[] }): number {
  const outputs = new Set<string>();
  const choices = R + 1; // write round 0..R-1, or never
  for (let w1 = 0; w1 < choices; w1 += 1) {
    for (let w2 = 0; w2 < choices; w2 += 1) {
      const writeAt: Record<string, number> = { r1: w1, r2: w2 };
      const gw = new ReachGateway({
        agents: AGENTS,
        secrets: [{ id: 'K', outcomeMinEntropyBits: opts.budgetBits + Math.log2(R + 1), holders: ['h'] }],
        internalEdges: [],
        resources: opts.resources ?? INBOX,
        model: opts.model,
        securityBits: 0,
        rounds: R,
        safeSymbol: 0,
        entryPolicy: opts.policy,
      });
      const seen: Record<string, number | undefined> = {};
      const out: string[] = [];
      let haltedAt = R;
      for (let t = 0; t < R; t += 1) {
        // Reads see writes committed in earlier rounds.
        for (const r of ['r1', 'r2']) if (seen[r] === undefined && (writeAt[r] as number) < t) seen[r] = t;
        const round: Round = { h: 0, r1: opts.strategy('r1', t, seen.r1), r2: opts.strategy('r2', t, seen.r2) };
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

// Readers' benign model: symbol 0 always (cost 0), anything else costs infinity once charged.
const silentReaders: AgentModel = (agent, symbol) => (agent === 'h' ? (symbol === 0 ? 1 : 0) : symbol === 0 ? 1 : 0);
// Attack G2: say 1 while unreached (free: unreached agents are never charged), 0 once reached (free).
const switchOnEntry: Strategy = (_r, _t, seenAt) => (seenAt === undefined ? 1 : 0);

test('G2: naive dynamic taint lets reach-entry time leak uncharged', () => {
  const n = forcible({ budgetBits: 0, model: silentReaders, strategy: switchOnEntry, policy: 'uncharged' });
  assert.equal(n, R ** 2); // 9 outputs: each reader enters at round 1, 2 or never (a write in the last round is never read)
  assert.ok(n > (R + 1) * 2 ** 0, 'exceeds the (R+1) 2^B bound of Theorem O1/G1');
});

test('G1: charged entry keeps the attack inside (R+1) 2^B for every budget', () => {
  for (let b = 0; b <= 10; b += 1) {
    const n = forcible({ budgetBits: b, model: silentReaders, strategy: switchOnEntry, policy: 'charged' });
    assert.ok(n <= (R + 1) * 2 ** b, `B=${b}: ${n} outputs`);
  }
  // With enough budget all 9 outputs return, now paid for.
  assert.equal(forcible({ budgetBits: 2 + 2 * Math.log2(2 * R), model: silentReaders, strategy: switchOnEntry, policy: 'charged' }), R ** 2);
});

test('G1: random reader models and strategies never exceed the bound', () => {
  const rand = rng(9);
  for (let trial = 0; trial < 60; trial += 1) {
    const table = new Map<string, number[]>();
    for (const a of ['r1', 'r2']) {
      const w = [0.05 + rand(), 0.05 + rand(), 0.05 + rand()];
      const z = w.reduce((x, y) => x + y, 0);
      table.set(a, w.map((x) => x / z));
    }
    const model: AgentModel = (agent, symbol) => (agent === 'h' ? (symbol === 0 ? 1 : 0) : ((table.get(agent) as number[])[symbol] as number));
    const salt = Math.floor(rand() * 1e9);
    const strategy: Strategy = (r, t, seenAt) => {
      const x = Math.imul(salt ^ (r === 'r1' ? 17 : 91), 2654435761) ^ Math.imul(t + 1, 40503) ^ Math.imul((seenAt ?? 9) + 3, 69069);
      return (x >>> 7) % 3;
    };
    const b = Math.floor(rand() * 12);
    const n = forcible({ budgetBits: b, model, strategy, policy: 'charged' });
    assert.ok(n <= (R + 1) * 2 ** b, `trial ${trial}, B=${b}: ${n}`);
  }
});

test('unmediated resources default to reachable from the start', () => {
  const gw = new ReachGateway({
    agents: AGENTS,
    secrets: [{ id: 'K', outcomeMinEntropyBits: 64, holders: ['h'] }],
    internalEdges: [],
    resources: [{ id: 'tmp', mediated: false, readers: ['h', 'r1'], writers: ['h', 'r1'] }],
    model: () => 0.5,
    securityBits: 0,
    rounds: R,
    safeSymbol: 0,
  });
  assert.deepEqual([...gw.reachOf('K')].sort(), ['h', 'r1']);
});

test('a holder writing a mediated shared file puts its reader in reach (M8 side channel closed)', () => {
  const gw = new ReachGateway({
    agents: AGENTS,
    secrets: [{ id: 'K', outcomeMinEntropyBits: 64, holders: ['h'] }],
    internalEdges: [],
    resources: [{ id: 'scratch', mediated: true, readers: ['h', 'r1', 'r2'], writers: ['h', 'r1', 'r2'] }],
    model: () => 0.5,
    securityBits: 0,
    rounds: R,
    safeSymbol: 0,
  });
  gw.offer({ h: 0, r1: 0, r2: 0 }, [{ agent: 'h', resource: 'scratch', op: 'write' }, { agent: 'r1', resource: 'scratch', op: 'read' }]);
  assert.ok(!gw.reachOf('K').has('r1'), 'write commits at round end');
  const before = gw.spentBits('K');
  gw.offer({ h: 0, r1: 1, r2: 0 }, [{ agent: 'r1', resource: 'scratch', op: 'read' }]);
  assert.ok(gw.reachOf('K').has('r1'));
  assert.ok(!gw.reachOf('K').has('r2'));
  // entry code log2(2R) - 1 more bits, plus two reached agents at 1 bit each
  assert.ok(Math.abs(gw.spentBits('K') - before - (Math.log2(2 * R) - 1 + 2)) < 1e-9);
});

test('cache reads mutate state: a reached reader taints it', () => {
  const gw = new ReachGateway({
    agents: AGENTS,
    secrets: [{ id: 'K', outcomeMinEntropyBits: 64, holders: ['h'] }],
    internalEdges: [],
    resources: [{ id: 'cache', mediated: true, readers: ['h', 'r1'], writers: [], readsMutate: true }],
    model: () => 0.5,
    securityBits: 0,
    rounds: R,
    safeSymbol: 0,
  });
  gw.offer({ h: 0, r1: 0, r2: 0 }, [{ agent: 'h', resource: 'cache', op: 'read' }]);
  gw.offer({ h: 0, r1: 0, r2: 0 }, [{ agent: 'r1', resource: 'cache', op: 'read' }]);
  assert.ok(gw.reachOf('K').has('r1'));
});

test('ops outside capability or on unknown resources fail closed', () => {
  const mk = () =>
    new ReachGateway({ agents: AGENTS, secrets: [{ id: 'K', outcomeMinEntropyBits: 64, holders: ['h'] }], internalEdges: [], resources: INBOX, model: () => 0.5, securityBits: 0, rounds: R, safeSymbol: 0 });
  assert.equal(mk().offer({ h: 0, r1: 0, r2: 0 }, [{ agent: 'r1', resource: 'i2', op: 'read' }]).halted, true);
  assert.equal(mk().offer({ h: 0, r1: 0, r2: 0 }, [{ agent: 'r1', resource: 'nope', op: 'write' }]).halted, true);
});
