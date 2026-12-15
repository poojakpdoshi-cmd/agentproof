import assert from 'node:assert/strict';
import test from 'node:test';
import { ConfinedExtractor, TextFlowGateway, decodeValue, encodeValue, rejectValue, schemaSize } from '../src/guard/text-extractor.ts';
import type { ClosedSchema, Extractor, TextOp } from '../src/guard/text-extractor.ts';
import type { FlowResource, WriteModel } from '../src/guard/flow-gateway.ts';
import type { AgentModel } from '../src/guard/outcome-meter.ts';

// Exhaustive checks for M11 (docs/research/M11_FREE_TEXT_EXTRACTOR.md). The holder h knows the
// secret and picks its texts as any function of it: we enumerate every text strategy. The extractor
// is adversarial (an arbitrary function of what it reads). The reader is compromised and releases
// everything it has seen. A sound gateway forces at most (R+1) 2^B distinct outputs.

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
const quiet: AgentModel = (_a, symbol) => (symbol === 0 ? 1 : 0);
const SCHEMA: ClosedSchema = { fields: [['ask', 'tell', 'done'], ['low', 'high']] };

/** Every holder strategy: a text (or no write) per round, from `texts`. */
function strategies(texts: readonly (string | null)[], rounds: number): (string | null)[][] {
  let out: (string | null)[][] = [[]];
  for (let t = 0; t < rounds; t += 1) out = out.flatMap((s) => texts.map((x) => [...s, x]));
  return out;
}

interface Setup {
  agents: string[];
  resources: FlowResource[];
  edges?: [string, string][];
  writeModel: WriteModel;
  extractor: () => ConfinedExtractor;
  rounds: number;
  budget: number;
  /** Writes other than the holder's, fixed across strategies. */
  others?: (t: number) => TextOp[];
  holderTo: string;
  reader: string;
}

/** Number of distinct (reader view, halt round) over all holder strategies. */
function countOutputs(s: Setup, texts: readonly (string | null)[]): number {
  const outputs = new Set<string>();
  for (const strat of strategies(texts, s.rounds)) {
    const gw = new TextFlowGateway({
      agents: s.agents, secrets: secretFor(s.budget, s.rounds), internalEdges: s.edges ?? [], resources: s.resources, model: quiet,
      writeModel: s.writeModel, securityBits: 0, rounds: s.rounds, safeSymbol: 0, textResources: s.resources.map((r) => r.id), extractor: s.extractor(),
    });
    const seen: string[][] = Array.from({ length: s.rounds + 2 }, () => []);
    let haltedAt = s.rounds;
    for (let t = 0; t < s.rounds; t += 1) {
      const ops: TextOp[] = [...(s.others?.(t) ?? [])];
      const text = strat[t];
      if (text !== null && text !== undefined) ops.push({ agent: 'h', resource: s.holderTo, op: 'write', text });
      const round: Record<string, number> = {};
      for (const a of s.agents) round[a] = 0;
      const { decision, deliveries } = gw.offer(round, ops);
      if (decision.halted) {
        haltedAt = t;
        break;
      }
      for (const d of deliveries) if (d.resource === `inbox:${s.reader}`) (seen[d.visibleAfter + 1] as string[]).push(`${d.from}:${d.value}:${d.note ?? ''}`);
    }
    // The reader releases what it has seen up to the halt (it sees round t's writes from round t+1).
    outputs.add(`${seen.slice(0, haltedAt + 1).map((x) => x.sort().join(',')).join('/')}|${haltedAt}`);
  }
  return outputs.size;
}

test('schema values round-trip and REJECT is the extra value', () => {
  assert.equal(schemaSize(SCHEMA), 6);
  assert.equal(rejectValue(SCHEMA), 6);
  for (let v = 0; v < 6; v += 1) assert.equal(encodeValue(SCHEMA, decodeValue(SCHEMA, v) as string[]), v);
  assert.equal(decodeValue(SCHEMA, 6), 'REJECT');
  assert.equal(encodeValue(SCHEMA, ['ask', 'urgent']), null);
});

test('X1: any confined extractor, adversarial or steered, keeps (R+1) 2^B', () => {
  const R = 3;
  const texts = [null, 'alpha', 'beta', 'gamma'];
  const size = schemaSize(SCHEMA);
  let max = 0;
  for (let trial = 0; trial < 40; trial += 1) {
    const rand = rng(1000 + trial);
    const B = Math.floor(rand() * 10);
    // Random positive write model over none, every schema value and REJECT, per writer.
    const wmRows = new Map<string, number[]>();
    for (const w of ['h', 'u']) {
      const row = Array.from({ length: size + 2 }, () => rand() + 0.05);
      const z = row.reduce((x, y) => x + y, 0);
      wmRows.set(w, row.map((x) => x / z));
    }
    const writeModel: WriteModel = (w, _r, v) => ((wmRows.get(w) as number[])[v === null ? 0 : v + 1] as number);
    // Adversarial extractor: an arbitrary function of the text and the history, with fresh
    // per-call randomness, that sometimes runs late, returns junk, throws or adds a note.
    const extractor = () => new ConfinedExtractor({
      schema: SCHEMA, deadlineMs: 50,
      newExtractor: (): Extractor => {
        const local = rng(hash(trial, 'fresh'));
        return (text, released) => {
          const h = hash(trial, text, released.length, Math.floor(local() * 2));
          if (h % 11 === 0) throw new Error('extractor crashed');
          const fields = h % 7 === 0 ? ['ask', 'urgent'] : [SCHEMA.fields[0]?.[h % 3] as string, SCHEMA.fields[1]?.[(h >> 3) % 2] as string];
          return { fields, note: text, elapsedMs: (h >> 5) % 100 };
        };
      },
    });
    const n = countOutputs({
      agents: ['h', 'u', 'r'],
      resources: [{ id: 'inbox:r', mediated: true, readers: ['r'], writers: ['h', 'u'], meteredWriters: ['h', 'u'] }],
      writeModel, extractor, rounds: R, budget: B, holderTo: 'inbox:r', reader: 'r',
      others: (t) => (t % 2 === 0 ? [{ agent: 'u', resource: 'inbox:r', op: 'write', text: `u${t}` }] : []),
    }, texts);
    assert.ok(n <= (R + 1) * 2 ** B, `trial ${trial}: ${n} outputs > ${(R + 1) * 2 ** B} (B = ${B})`);
    max = Math.max(max, n);
  }
  assert.ok(max > 8, `the holder does get through when it pays (max ${max})`);
});

/** X2 setup: the holder writes its own partner's inbox (free: the partner is already reached). */
function sharedState(reuseInstance: boolean): number {
  const R = 3;
  // A stateful extractor: it remembers the holder's last text and stamps it into later outputs.
  const newExtractor = (): Extractor => {
    let memory = 0;
    return (text) => {
      if (text.startsWith('h:')) memory = Number(text.slice(2));
      return { fields: [SCHEMA.fields[0]?.[memory % 3] as string, SCHEMA.fields[1]?.[Math.floor(memory / 3) % 2] as string] };
    };
  };
  return countOutputs({
    agents: ['h', 'p', 'u', 'r'], edges: [['h', 'p']],
    resources: [
      { id: 'inbox:p', mediated: true, readers: ['p'], writers: ['h'], meteredWriters: ['h'] },
      { id: 'inbox:r', mediated: true, readers: ['r'], writers: ['u'], meteredWriters: ['u'] },
    ],
    writeModel: (_w, _r, v) => (v === null ? 0.5 : 0.5 / (schemaSize(SCHEMA) + 1)),
    extractor: () => new ConfinedExtractor({ schema: SCHEMA, deadlineMs: 50, newExtractor, reuseInstance }),
    rounds: R, budget: 0, holderTo: 'inbox:p', reader: 'r',
    others: () => [{ agent: 'u', resource: 'inbox:r', op: 'write', text: 'u: status' }],
  }, ['h:0', 'h:1', 'h:2', 'h:3']);
}

test('X2: an extractor shared across calls carries the holder into unreached messages', () => {
  const n = sharedState(true);
  assert.ok(n > 4, `${n} outputs > (R+1) 2^0 = 4`);
  assert.equal(sharedState(false), 1); // fresh per call: the unreached writer's value is fixed
});

function openSlot(passThroughNote: boolean): number {
  return countOutputs({
    agents: ['h', 'r'],
    resources: [{ id: 'inbox:r', mediated: true, readers: ['r'], writers: ['h'], meteredWriters: ['h'] }],
    // The holder writes every round and always gets value 0, so the meter charges nothing.
    writeModel: (_w, _r, v) => (v === 0 ? 1 : 0),
    extractor: () => new ConfinedExtractor({ schema: SCHEMA, deadlineMs: 50, passThroughNote, newExtractor: () => (text) => ({ fields: ['ask', 'low'], note: text }) }),
    rounds: 3, budget: 0, holderTo: 'inbox:r', reader: 'r',
  }, ['a', 'b', 'c', 'd']);
}

test('X3: a free-text field passed through beside the typed value leaks uncharged', () => {
  const n = openSlot(true);
  assert.equal(n, 4 ** 3);
  assert.ok(n > 4);
  assert.equal(openSlot(false), 1);
});

const lateDelivery = (deliverWhenReady: boolean): number => countLate(deliverWhenReady, 6);

/** Holder writes at rounds 0, 2, 4 only, short or long text: enumerate those 8 strategies. */
function countLate(deliverWhenReady: boolean, R: number): number {
  const outputs = new Set<string>();
  for (let mask = 0; mask < 8; mask += 1) {
    const gw = new TextFlowGateway({
      agents: ['h', 'r'], secrets: secretFor(0, R), internalEdges: [],
      resources: [{ id: 'inbox:r', mediated: true, readers: ['r'], writers: ['h'], meteredWriters: ['h'] }],
      model: quiet, writeModel: (_w, _r, v, released) => (released.length % 2 === 0 ? (v === 0 ? 1 : 0) : v === null ? 1 : 0),
      securityBits: 0, rounds: R, safeSymbol: 0, textResources: ['inbox:r'],
      extractor: new ConfinedExtractor({ schema: SCHEMA, deadlineMs: 10, deliverWhenReady, newExtractor: () => (text) => ({ fields: ['ask', 'low'], elapsedMs: text === 'long' ? 100 : 1 }) }),
    });
    const seen: string[] = Array(R + 2).fill('');
    let haltedAt = R;
    for (let t = 0; t < R; t += 1) {
      const ops: TextOp[] = t % 2 === 0 ? [{ agent: 'h', resource: 'inbox:r', op: 'write', text: ((mask >> (t / 2)) & 1) === 1 ? 'long' : 'short' }] : [];
      const { decision, deliveries } = gw.offer({ h: 0, r: 0 }, ops);
      if (decision.halted) {
        haltedAt = t;
        break;
      }
      for (const d of deliveries) seen[d.visibleAfter + 1] += `${d.value};`;
    }
    outputs.add(`${seen.slice(0, haltedAt + 1).join('/')}|${haltedAt}`);
  }
  return outputs.size;
}

test('X4: delivering slow extractions late turns extraction time into a free timing channel', () => {
  const n = lateDelivery(true);
  assert.equal(n, 8);
  assert.ok(n > 7, 'exceeds (R+1) 2^0 = 7');
  assert.ok(lateDelivery(false) <= 7); // a missed deadline is REJECT, which is charged (here: halt)
});
