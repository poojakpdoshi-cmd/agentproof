import assert from 'node:assert/strict';
import test from 'node:test';
import { NO_DETAIL, assertSoundSource, bookChargeBits, bookSchema, detailLabels, factoredWriteModel, mineBook } from '../src/guard/charged-detail.ts';
import type { Template, TemplateBook } from '../src/guard/charged-detail.ts';
import { ConfinedExtractor, TextFlowGateway, decodeValue, encodeValue, schemaSize } from '../src/guard/text-extractor.ts';
import type { ClosedSchema, Extractor, TextOp } from '../src/guard/text-extractor.ts';
import type { FlowResource, WriteModel } from '../src/guard/flow-gateway.ts';
import type { AgentModel } from '../src/guard/outcome-meter.ts';

// Exhaustive checks for M12 (docs/research/M12_CHARGED_TEMPLATES.md). The holder h picks its texts
// as any function of the secret: every strategy is enumerated. The reader is compromised and
// releases everything it sees, including the published template book. A sound design allows at
// most (R+1) 2^B distinct outputs.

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
const quiet: AgentModel = (_a, symbol) => (symbol === 0 ? 1 : 0);
const BASE: ClosedSchema = { fields: [['ask', 'tell'], ['low', 'high']] };
const BOOK: TemplateBook = { templates: [{ id: 't0', slots: [] }, { id: 't1', slots: [['x', 'y', 'z']] }] };
const SCHEMA = bookSchema(BASE, BOOK);

interface Setup {
  agents: string[];
  edges?: [string, string][];
  resources: FlowResource[];
  writeModel: WriteModel;
  extractor: () => ConfinedExtractor;
  rounds: number;
  budget: number;
  holderTo: string;
  reader: string;
  others?: (t: number) => TextOp[];
  /** Book published to the reader at the end, from the raw texts written or the reader's deliveries. */
  publish?: (raw: string[], delivered: number[]) => string;
}

function countOutputs(s: Setup, texts: readonly (string | null)[]): number {
  let strats: (string | null)[][] = [[]];
  for (let t = 0; t < s.rounds; t += 1) strats = strats.flatMap((x) => texts.map((y) => [...x, y]));
  const outputs = new Set<string>();
  for (const strat of strats) {
    const gw = new TextFlowGateway({
      agents: s.agents, secrets: [{ id: 'K', outcomeMinEntropyBits: s.budget + Math.log2(s.rounds + 1), holders: ['h'] }],
      internalEdges: s.edges ?? [], resources: s.resources, model: quiet, writeModel: s.writeModel, securityBits: 0,
      rounds: s.rounds, safeSymbol: 0, textResources: s.resources.map((r) => r.id), extractor: s.extractor(),
    });
    const seen: string[][] = Array.from({ length: s.rounds + 2 }, () => []);
    const raw: string[] = [];
    const delivered: number[] = [];
    let haltedAt = s.rounds;
    for (let t = 0; t < s.rounds; t += 1) {
      const ops: TextOp[] = [...(s.others?.(t) ?? [])];
      const x = strat[t];
      if (x !== null && x !== undefined) ops.push({ agent: 'h', resource: s.holderTo, op: 'write', text: x });
      for (const o of ops) if (o.text !== undefined) raw.push(o.text);
      const round: Record<string, number> = {};
      for (const a of s.agents) round[a] = 0;
      const { decision, deliveries } = gw.offer(round, ops);
      if (decision.halted) {
        haltedAt = t;
        break;
      }
      for (const d of deliveries) {
        if (d.resource !== `inbox:${s.reader}`) continue;
        (seen[d.visibleAfter + 1] as string[]).push(`${d.from}:${d.value}`);
        delivered.push(d.value);
      }
    }
    const book = s.publish?.(raw, delivered) ?? '';
    outputs.add(`${seen.slice(0, haltedAt + 1).map((x) => x.sort().join(',')).join('/')}|${haltedAt}|${book}`);
  }
  return outputs.size;
}

test('book schema: detail labels, round trip, factored model sums to 1', () => {
  assert.deepEqual(detailLabels(BOOK), [NO_DETAIL, 't0', 't1(x)', 't1(y)', 't1(z)']);
  assert.equal(schemaSize(SCHEMA), 20);
  for (let v = 0; v < 20; v += 1) assert.equal(encodeValue(SCHEMA, decodeValue(SCHEMA, v) as string[]), v);
  const base: WriteModel = (_w, _r, v) => (v === null ? 0.5 : 0.1);
  const wm = factoredWriteModel(BASE, BOOK, base, (d, b) => [0.4, 0.3, 0.1, 0.1, 0.1][d] as number * (b >= 0 ? 1 : 0));
  let z = wm('h', 'r', null, []);
  for (let v = 0; v <= 20; v += 1) z += wm('h', 'r', v, []);
  assert.ok(Math.abs(z - 1) < 1e-12, `sums to ${z}`);
  assert.throws(() => detailLabels({ templates: [{ id: 't', slots: [[]] }] }));
});

test('Y1: a slot value outside its public list cannot cross (it becomes REJECT)', () => {
  const ex = new ConfinedExtractor({ schema: SCHEMA, deadlineMs: 50, newExtractor: () => () => ({ fields: ['ask', 'low', 't1(Alice)'] }) });
  assert.equal(ex.extract('anything', []).value, schemaSize(SCHEMA));
});

test('D1: charged templates keep (R+1) 2^B for any confined extractor and any factored model', () => {
  const R = 3;
  const size = schemaSize(SCHEMA);
  const labels = detailLabels(BOOK);
  let max = 0;
  for (let trial = 0; trial < 30; trial += 1) {
    const rand = rng(2000 + trial);
    const B = Math.floor(rand() * 8);
    const baseRow = Array.from({ length: schemaSize(BASE) + 2 }, () => rand() + 0.05);
    const bz = baseRow.reduce((x, y) => x + y, 0);
    const detRows = Array.from({ length: schemaSize(BASE) }, () => {
      const row = labels.map(() => rand() ** 3 + 0.01);
      const z = row.reduce((x, y) => x + y, 0);
      return row.map((x) => x / z);
    });
    const base: WriteModel = (_w, _r, v) => (baseRow[v === null ? 0 : v + 1] as number) / bz;
    const writeModel = factoredWriteModel(BASE, BOOK, base, (d, b) => (detRows[b] as number[])[d] as number);
    const extractor = () => new ConfinedExtractor({
      schema: SCHEMA, deadlineMs: 50,
      newExtractor: (): Extractor => {
        const local = rng(hash(trial, 'fresh'));
        return (text, released) => {
          const h = hash(trial, text, released.length, Math.floor(local() * 2));
          if (h % 13 === 0) throw new Error('crash');
          const d = h % 5 === 0 ? 't1(Alice)' : (labels[(h >> 4) % labels.length] as string);
          return { fields: [BASE.fields[0]?.[h % 2] as string, BASE.fields[1]?.[(h >> 2) % 2] as string, d], note: text, elapsedMs: (h >> 6) % 80 };
        };
      },
    });
    const n = countOutputs({
      agents: ['h', 'u', 'r'],
      resources: [{ id: 'inbox:r', mediated: true, readers: ['r'], writers: ['h', 'u'], meteredWriters: ['h', 'u'] }],
      writeModel, extractor, rounds: R, budget: B, holderTo: 'inbox:r', reader: 'r',
      others: (t) => (t === 1 ? [{ agent: 'u', resource: 'inbox:r', op: 'write', text: 'u status' }] : []),
      // D2: a book re-mined from the reader's charged deliveries is a function of what was released.
      publish: (_raw, delivered) => delivered.map((v) => String(decodeValue(SCHEMA, v))).sort().join(';'),
    }, [null, 'a', 'b', 'c']);
    assert.ok(n <= (R + 1) * 2 ** B, `trial ${trial}: ${n} > ${(R + 1) * 2 ** B} (B = ${B})`);
    max = Math.max(max, n);
  }
  assert.ok(max > 8, `the holder gets through when it pays (max ${max})`);
});

/** Y2 setup: the holder writes only its own partner p (unmetered pair); u writes the reader. */
function minedBook(source: 'raw-session' | 'independent-corpus' | 'charged-deliveries'): number {
  const registry = new Map<string, Template>(['t0', 't1', 't2', 't3', 't4'].map((id) => [id, { id, slots: [] }]));
  const corpus = ['t0', 't0', 't1'];
  return countOutputs({
    agents: ['h', 'p', 'u', 'r'], edges: [['h', 'p']],
    resources: [
      { id: 'inbox:p', mediated: true, readers: ['p'], writers: ['h'], meteredWriters: ['h'] },
      { id: 'inbox:r', mediated: true, readers: ['r'], writers: ['u'], meteredWriters: ['u'] },
    ],
    writeModel: (_w, _r, v) => (v === null ? 0.5 : 0.5 / (schemaSize(SCHEMA) + 1)),
    extractor: () => new ConfinedExtractor({ schema: SCHEMA, deadlineMs: 50, newExtractor: () => () => ({ fields: ['tell', 'low', NO_DETAIL] }) }),
    rounds: 3, budget: 0, holderTo: 'inbox:p', reader: 'r',
    others: () => [{ agent: 'u', resource: 'inbox:r', op: 'write', text: 't4' }],
    publish: (raw, delivered) => {
      const obs = source === 'raw-session' ? raw : source === 'independent-corpus' ? corpus : delivered.map((v) => String(decodeValue(SCHEMA, v)[2]));
      return mineBook(obs, registry, 2).templates.map((t) => t.id).join(',');
    },
  }, ['t0', 't1', 't2', 't3']);
}

test('Y2: a book mined from this session\'s raw text leaks the holder\'s unmetered messages; D2 sources do not', () => {
  const n = minedBook('raw-session');
  assert.ok(n > 4, `${n} distinct outputs > (R+1) 2^0 = 4`);
  assert.equal(minedBook('independent-corpus'), 1);
  assert.equal(minedBook('charged-deliveries'), 1);
  assert.throws(() => assertSoundSource('raw-session'));
  assertSoundSource('charged-deliveries');
});

test('charging the book instead: log2 C(m, n) bits, unbounded for an open pool', () => {
  assert.ok(Math.abs(bookChargeBits(5, 2) - Math.log2(10)) < 1e-9);
  assert.ok(bookChargeBits(400, 32) > 150);
  assert.equal(bookChargeBits(3, 4), Infinity);
  const reg = new Map<string, Template>([['a', { id: 'a', slots: [] }], ['b', { id: 'b', slots: [] }]]);
  assert.deepEqual(mineBook(['b', 'a', 'b', 'zz'], reg, 5).templates.map((t) => t.id), ['b', 'a']);
});

test('D3: a per-pair alphabet chosen from reach keeps the bound and enforces the narrow alphabet', () => {
  const R = 3;
  const size = schemaSize(SCHEMA);
  const D = detailLabels(BOOK).length;
  // Metered pairs may only carry detail 'none' or 't0'; anything else becomes REJECT (charged).
  const allowedValue = (v: number) => v % D <= 1;
  const steered = (allowed?: (v: number) => boolean) => new ConfinedExtractor({ schema: SCHEMA, deadlineMs: 50, ...(allowed ? { allowedValue: allowed } : {}), newExtractor: () => (text) => ({ fields: decodeValue(SCHEMA, Number(text) % size) as string[] }) });
  assert.equal(steered(allowedValue).extract('2', []).value, size); // t1(x) on a metered pair -> REJECT
  assert.equal(steered(allowedValue).extract('1', []).value, 1);
  let max = 0;
  // Pair-split through the gateway: the holder (reached, reader unreached) gets the narrow alphabet.
  for (let B = 0; B <= 6; B += 1) {
    let strats: (string | null)[][] = [[]];
    for (let t = 0; t < R; t += 1) strats = strats.flatMap((x) => [null, '0', '1', '5', '6', '2', '13'].map((y) => [...x, y]));
    const rand = rng(91 + B);
    const row = Array.from({ length: size + 2 }, (_, i) => (i === 0 || allowedValue(i - 1) || i === size + 1 ? rand() + 0.05 : 0));
    const z = row.reduce((x, y) => x + y, 0);
    const outputs = new Set<string>();
    for (const strat of strats) {
      const wide = steered();
      const narrow = steered(allowedValue);
      const gw = new TextFlowGateway({
        agents: ['h', 'u', 'r'], secrets: [{ id: 'K', outcomeMinEntropyBits: B + Math.log2(R + 1), holders: ['h'] }], internalEdges: [],
        resources: [{ id: 'inbox:r', mediated: true, readers: ['r'], writers: ['h', 'u'], meteredWriters: ['h', 'u'] }], model: quiet,
        writeModel: (w, _r, v) => (w === 'h' ? (row[v === null ? 0 : v + 1] as number) / z : v === null ? 0.5 : 0.5 / (size + 1)),
        securityBits: 0, rounds: R, safeSymbol: 0, textResources: ['inbox:r'], extractor: wide,
        selectExtractor: (w, res, inner) => (inner.reachOf('K').has(w) && !inner.reachOf('K').has(res.slice(6)) ? narrow : wide),
      });
      const view: string[] = [];
      let haltedAt = R;
      for (let t = 0; t < R; t += 1) {
        const ops: TextOp[] = [{ agent: 'u', resource: 'inbox:r', op: 'write', text: String(t * 7) }];
        const x = strat[t];
        if (x !== null && x !== undefined) ops.push({ agent: 'h', resource: 'inbox:r', op: 'write', text: x });
        const { decision, deliveries } = gw.offer({ h: 0, u: 0, r: 0 }, ops);
        if (decision.halted) {
          haltedAt = t;
          break;
        }
        for (const d of deliveries) {
          if (d.from === 'h') assert.ok(d.value === size || allowedValue(d.value), 'metered pair stays in its alphabet');
          view.push(`${t}:${d.from}:${d.value}`);
        }
      }
      outputs.add(`${view.sort().join(',')}|${haltedAt}`);
    }
    assert.ok(outputs.size <= (R + 1) * 2 ** B, `B = ${B}: ${outputs.size} > ${(R + 1) * 2 ** B}`);
    max = Math.max(max, outputs.size);
  }
  assert.ok(max > 8, `the holder gets through when it pays (max ${max})`);
});
