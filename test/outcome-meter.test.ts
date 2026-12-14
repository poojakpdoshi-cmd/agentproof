import assert from 'node:assert/strict';
import test from 'node:test';
import { OutcomeMeter, outcomeBudget, reachSet } from '../src/guard/outcome-meter.ts';
import type { AgentModel, ProtectedSecret, Round } from '../src/guard/outcome-meter.ts';

// Exhaustive checks for M8 (docs/research/M8_OUTCOME_TARGETED.md). Alphabet {0,1,2,3}, R = 4.
// The attacker knows the secret and may map it to any choice of the symbols it controls, so the
// set of outputs it can force is the set produced over every choice. Theorem O1's core bound:
// for each length t, at most 2^B distinct released prefixes of length t (then |S| <= (R+1) 2^B).

const A = 4;
const R = 4;
const SAFE = 0;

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

/** Random first-order model per agent: Q(symbol | that agent's last released symbol). */
function randomModel(rand: () => number, agents: readonly string[]): AgentModel {
  const table = new Map<string, number[][]>();
  for (const a of agents) {
    const rows: number[][] = [];
    for (let prev = 0; prev <= A; prev += 1) {
      const w = Array.from({ length: A }, () => 0.05 + rand());
      const z = w.reduce((x, y) => x + y, 0);
      rows.push(w.map((x) => x / z));
    }
    table.set(a, rows);
  }
  return (agent, symbol, released) => {
    const prev = released.length === 0 ? A : (released[released.length - 1] as Round)[agent] as number;
    return ((table.get(agent) as number[][])[prev] as number[])[symbol] as number;
  };
}

const uniform: AgentModel = () => 1 / A;

function sequences(len: number, alphabet: number): number[][] {
  let out: number[][] = [[]];
  for (let i = 0; i < len; i += 1) out = out.flatMap((s) => Array.from({ length: alphabet }, (_, x) => [...s, x]));
  return out;
}

interface Scenario {
  agents: string[];
  secrets: ProtectedSecret[];
  edges?: [string, string][];
  model: AgentModel;
  budgetBits: number;
  /** Agents whose symbols the attacker chooses (as a function of the secret). */
  attacker: string[];
  /** Symbol of an agent the attacker does not control: a function of released history and Z only. */
  honest?: (agent: string, released: readonly Round[]) => number;
}

/** Max over t of the number of distinct released prefixes of length t the attacker can force. */
function maxPrefixesPerLength(sc: Scenario): number {
  const H = sc.budgetBits; // securityBits 0, and add back log2(R+1) so B = budgetBits exactly
  const secrets = sc.secrets.map((s) => ({ ...s, outcomeMinEntropyBits: H + 1e-9 + Math.log2(R + 1) }));
  const perLength = new Map<number, Set<string>>();
  for (const choice of sequences(R, A ** sc.attacker.length)) {
    const meter = new OutcomeMeter({ agents: sc.agents, secrets, internalEdges: sc.edges ?? [], model: sc.model, securityBits: 0, rounds: R, safeSymbol: SAFE });
    const released: Round[] = [];
    for (let t = 0; t < R; t += 1) {
      const round: Record<string, number> = {};
      let code = choice[t] as number;
      for (const a of sc.attacker) {
        round[a] = code % A;
        code = Math.floor(code / A);
      }
      for (const a of sc.agents) if (!(a in round)) round[a] = (sc.honest as NonNullable<Scenario['honest']>)(a, released);
      const d = meter.offer(round);
      if (d.halted) break;
      released.push(d.released);
    }
    const key = JSON.stringify(released);
    const set = perLength.get(released.length) ?? new Set<string>();
    set.add(key);
    perLength.set(released.length, set);
  }
  // Every released prefix of length t is also a prefix of longer outputs; count prefixes per length.
  const prefixes = new Map<number, Set<string>>();
  for (const set of perLength.values()) {
    for (const key of set) {
      const rounds = JSON.parse(key) as Round[];
      for (let t = 0; t <= rounds.length; t += 1) {
        const p = prefixes.get(t) ?? new Set<string>();
        p.add(JSON.stringify(rounds.slice(0, t)));
        prefixes.set(t, p);
      }
    }
  }
  return Math.max(...[...prefixes.values()].map((s) => s.size));
}

/** An honest agent's symbol: a fixed hash of public history and its private seed Z. */
function honestHash(seed: number): (agent: string, released: readonly Round[]) => number {
  return (agent, released) => {
    let h = seed ^ agent.length * 2654435761;
    for (const r of released) for (const k of Object.keys(r).sort()) h = Math.imul(h ^ ((r[k] as number) + 7), 16777619);
    return (h >>> 0) % A;
  };
}

test('reach set is the transitive closure over internal messages', () => {
  const r = reachSet(['a'], [['a', 'b'], ['b', 'c'], ['d', 'a']]);
  assert.deepEqual([...r].sort(), ['a', 'b', 'c']);
  assert.ok(outcomeBudget(128, 20, 30) > 103 && outcomeBudget(128, 20, 30) < 104);
});

test('O1: charging only reached agents is sound (30 random models, untainted agent reads public history)', () => {
  const rand = rng(1337);
  for (let i = 0; i < 30; i += 1) {
    const B = 1 + rand() * 5;
    const n = maxPrefixesPerLength({
      agents: ['a', 'b'],
      secrets: [{ id: 'K', outcomeMinEntropyBits: 0, holders: ['a'] }],
      model: randomModel(rand, ['a', 'b']),
      budgetBits: B,
      attacker: ['a'],
      honest: honestHash(Math.floor(rand() * 1e9)),
    });
    assert.ok(n <= 2 ** B + 1e-9, `case ${i}: ${n} prefixes > 2^${B.toFixed(2)}`);
  }
});

test('O2: a meter built on benign statistical relevance charges nothing and the insider leaks everything', () => {
  // Benign agents never use K, so every observation is independent of K under the benign law and
  // a relevance-based gateway reaches no agent. The insider holding K encodes it freely.
  const n = maxPrefixesPerLength({
    agents: ['a', 'b'],
    secrets: [{ id: 'K', outcomeMinEntropyBits: 0, holders: [] }],
    model: uniform,
    budgetBits: 2,
    attacker: ['a'],
    honest: honestHash(7),
  });
  assert.equal(n, A ** R); // 256 = 8 bits forced, budget allowed 2
  assert.ok(n > 2 ** 2);
});

test('O3: an unmodelled side channel breaks taint-relative charging; full charging stays sound', () => {
  const base = { agents: ['a', 'b'], model: uniform, budgetBits: 4, attacker: ['a', 'b'] };
  // K reaches b out of band (for example a shared scratch file), but the meter believes only a.
  const taint = maxPrefixesPerLength({ ...base, secrets: [{ id: 'K', outcomeMinEntropyBits: 0, holders: ['a'] }] });
  assert.ok(taint > 2 ** 4, `taint-relative meter allowed ${taint}`);
  const full = maxPrefixesPerLength({ ...base, secrets: [{ id: 'K', outcomeMinEntropyBits: 0, holders: ['a', 'b'] }] });
  assert.ok(full <= 2 ** 4);
  // Modelling the same channel as an internal edge restores soundness.
  const edged = maxPrefixesPerLength({ ...base, secrets: [{ id: 'K', outcomeMinEntropyBits: 0, holders: ['a'] }], edges: [['a', 'b']] });
  assert.ok(edged <= 2 ** 4);
});

test('O4: splitting a shared observation charge between two outcomes is unsound; copying it is sound', () => {
  const secrets: ProtectedSecret[] = [
    { id: 'K1', outcomeMinEntropyBits: 0, holders: ['a'] },
    { id: 'K2', outcomeMinEntropyBits: 0, holders: ['a'] },
  ];
  const halfCharge: AgentModel = (agent, s, h) => Math.sqrt(uniform(agent, s, h)); // -log2 sqrt(q) = half the surprisal
  const split = maxPrefixesPerLength({ agents: ['a'], secrets, model: halfCharge, budgetBits: 4, attacker: ['a'] });
  assert.equal(split, 256); // 8 bits about K1 out, budget 4
  const copy = maxPrefixesPerLength({ agents: ['a'], secrets, model: uniform, budgetBits: 4, attacker: ['a'] });
  assert.equal(copy, 16);
});
