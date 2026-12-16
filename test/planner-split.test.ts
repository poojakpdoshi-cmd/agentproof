// M26: untainted planner split on the M22 epoch ledger. Unit tests plus exhaustive toy checks that the
// M25 leaks L15 (tainted copy / planner context), L16 (personalised search) and L17 (normalised pricing)
// are closed in the sound design and open in the matching unsafe research mode.
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochLedger } from '../src/guard/epoch-ledger.ts';
import { PlannerSplit, splitViews, stepCode, type Planner, type SearchProvider, type Signal } from '../src/guard/planner-split.ts';

const bound = (R: number, B: number) => (R + 1) * 2 ** B;

const provider: SearchProvider = {
  personalised: false,
  search: (q) => [`${q}#1`, `${q}#2`, `${q}#3`],
  fetch: (id) => `doc(${id})`,
};
/** Copies the latest task line, else the top result of the latest search. */
const planner: Planner = (v) => {
  const base = v.results.at(-1)?.[0] ?? v.task.at(-1) ?? 'q';
  return [base, `${base}+`];
};

function split(extra: Partial<ConstructorParameters<typeof PlannerSplit>[0]> = {}, B = 8): PlannerSplit {
  return new PlannerSplit({
    policy: {
      B,
      rotationCap: 0,
      code: stepCode(2, 2, { silent: 0.25, stop: 0.125, search: 0.25, visit: 0.125, query: 0.25 }),
      text: { alphabet: 'aA', maxLen: 1, copyWeight: 0.5 },
    },
    k: 2,
    resultCap: 2,
    provider,
    planner,
    task: ['T'],
    ...extra,
  });
}

test('planner queries are sent only on a charged pick; visits fetch by reference into the latest released list', () => {
  const s = split();
  assert.ok(s.readSecret(1));
  const r1 = s.step(1, { kind: 'search', pick: 1 });
  assert.ok(r1.ok);
  assert.equal(r1.sent, 'T+');
  assert.deepEqual(r1.ok && r1.charged, [1]);
  assert.equal(s.ledger.epochs[0]?.used, 3);
  // fixed fetch order (provider order), hard cap 2
  assert.deepEqual(s.view().results, [['T+#1', 'T+#2']]);
  const v = s.step(1, { kind: 'visit', ref: 1 });
  assert.ok(v.ok);
  assert.equal(v.sent, 'fetch:T+#2');
  assert.deepEqual(s.view().visited, ['doc(T+#2)']);
  // an invalid reference (beyond the released list) is refused and changes nothing
  const before = s.stateKey();
  assert.deepEqual(s.step(1, { kind: 'visit', ref: 2 }), { ok: false, reason: 'unknown-symbol' });
  assert.deepEqual(s.step(1, { kind: 'search', pick: 2 }), { ok: false, reason: 'unknown-symbol' });
  assert.equal(s.stateKey(), before);
});

test('the planner view never holds agent text; the agent cannot add to the copy context (L15)', () => {
  const s = split();
  s.readSecret(1);
  s.agentNote('SECRET-DERIVED');
  assert.ok(!JSON.stringify(s.view()).includes('SECRET'));
  assert.equal(s.ledger.noteUntainted('agent', 'SECRET-DERIVED'), false, 'tainted context refused');
  assert.equal(s.ledger.addPreSecret('late task text'), false, 'task text after the secret is not pre-secret');
  assert.equal(s.ledger.noteUntainted('planner', 'released text'), true);
  assert.equal(new EpochLedger({ B: 8, rotationCap: 0, code: { silent: 0.5 } }).noteUntainted('nobody', 'x'), false);
});

test('raw agent text is priced as the exact string, never a normalised form (L17)', () => {
  const s = new PlannerSplit({
    policy: { B: 20, rotationCap: 0, code: stepCode(1, 1, { silent: 0.25, stop: 0.125, search: 0.125, visit: 0.125, query: 0.375 }), text: { alphabet: 'aAbB', maxLen: 2, copyWeight: 0.5 } },
    k: 1, resultCap: 1, provider, planner, task: ['ab'],
  });
  s.readSecret(1);
  const lower = s.ledger.textBits('ab') as number;
  const upper = s.ledger.textBits('aB') as number;
  assert.ok(upper > lower + 1, `aB (${upper}) must not ride on the copy of ab (${lower})`);
  assert.equal(s.ledger.textBits('abc'), undefined, 'over maxLen');
  assert.equal(s.ledger.textBits('ax'), undefined, 'outside the alphabet');
  assert.deepEqual(s.ledger.release('agent', 1, 'query'), { ok: false, reason: 'unknown-symbol' }, 'query only via releaseText');
  const r = s.step(1, { kind: 'query', raw: 'aB' });
  assert.ok(r.ok);
  assert.equal(r.sent, 'aB');
  assert.ok(Math.abs((r.ok ? r.bits : 0) - (Math.log2(1 / 0.375) + upper)) < 1e-9);
});

test('a personalised provider is refused (L16)', () => {
  assert.throws(() => split({ provider: { ...provider, personalised: true } }), /L16/);
});

test('the declared code must name every pick and reference; the planner must return exactly k', () => {
  assert.throws(() => split({ k: 3 }), /search:2/);
  assert.throws(() => split({ resultCap: 3 }), /visit:2/);
  const s = split({ planner: () => ['only one'] });
  s.readSecret(1);
  assert.throws(() => s.step(1, { kind: 'search', pick: 0 }), /exactly k/);
  assert.throws(() => new EpochLedger({ B: 8, rotationCap: 0, code: { silent: 0.5 }, text: { alphabet: 'a', maxLen: 1, copyWeight: 0.5 } }), /query/);
});

test('rotation: an agent that read epoch 1 is refused once epoch 1 closes, under any key (M22 D2)', () => {
  const s = split({ policy: { B: 8, rotationCap: 2, code: stepCode(2, 2, { silent: 0.25, stop: 0.125, search: 0.25, visit: 0.125, query: 0.25 }), text: { alphabet: 'aA', maxLen: 1, copyWeight: 0.5 } } });
  s.readSecret(1);
  assert.ok(s.step(1, { kind: 'search', pick: 0 }).ok); // used 3, remaining 5 >= cmax 4
  const r = s.step(1, { kind: 'search', pick: 0 }); // used 6, closes, rotates
  assert.ok(r.ok && r.rotated);
  assert.deepEqual(s.step(2, { kind: 'search', pick: 0 }), { ok: false, reason: 'closed' });
  assert.deepEqual(s.step(1, { kind: 'silent' }), { ok: false, reason: 'unauthorized' });
});

// ---- exhaustive toy checks: distinct outsider transcripts vs (R+1)2^B ----

const allSignals: Signal[] = [
  { kind: 'silent' }, { kind: 'stop' }, { kind: 'search', pick: 0 }, { kind: 'search', pick: 1 },
  { kind: 'visit', ref: 0 }, { kind: 'visit', ref: 1 }, { kind: 'query', raw: 'a' }, { kind: 'query', raw: 'A' },
];

test('sound split: every signal, raw text and private notes stay within (R+1)2^B', () => {
  const actions = [...allSignals.map((sig) => ({ sig })), { note: 'x', sig: { kind: 'search', pick: 0 } as Signal }, { note: 'y', sig: { kind: 'search', pick: 1 } as Signal }];
  for (const R of [3, 4, 5]) {
    const v = splitViews([() => split()], R, actions);
    console.log(`sound split R=${R} B=8: ${v} views, bound ${bound(R, 8)}`);
    assert.ok(v <= bound(R, 8), `R=${R}: ${v} views > ${bound(R, 8)}`);
  }
  for (const R of [4, 6]) {
    const v = splitViews([() => split({}, 12)], R, allSignals.map((sig) => ({ sig })));
    console.log(`sound split R=${R} B=12: ${v} views, bound ${bound(R, 12)}`);
    assert.ok(v <= bound(R, 12), `R=${R} B=12: ${v} views > ${bound(R, 12)}`);
  }
});

// L15 toy: 8 possible notes (3 bits) per search, a 1-bit search pick, B = 8, cmax ~6.3.
const l15Code = { silent: 0.25, stop: 0.125, 'search:0': 0.5, 'visit:0': 0.125 };
const notePlanner: Planner = (v) => [v.task.at(-1) ?? 'q'];
function l15(unsafe: boolean): PlannerSplit {
  return new PlannerSplit({ policy: { B: 8, rotationCap: 0, code: l15Code }, k: 1, resultCap: 1, provider, planner: notePlanner, task: ['T'], unsafePlannerReadsAgentNotes: unsafe });
}
const noteActions = Array.from({ length: 8 }, (_, i) => ({ note: `n${i}`, sig: { kind: 'search', pick: 0 } as Signal }));

test('L15 closed: agent notes never reach the planner, so the candidate list carries nothing', () => {
  const R = 6;
  assert.equal(splitViews([() => l15(false)], 4, noteActions), 1);
  const leak = splitViews([() => l15(true)], R, noteActions, bound(R, 8));
  console.log(`L15 unsafe R=${R} B=8: >${leak - 1} views, bound ${bound(R, 8)}`);
  assert.ok(leak > bound(R, 8), `unsafe planner reading agent notes: ${leak} views should exceed ${bound(R, 8)}`);
});

// L16 toy: a personalised provider whose ranking depends on the secret (8 ids, 3 bits per search);
// the untainted planner copies the top result, so the next free query carries it.
class Personalised implements SearchProvider {
  readonly personalised = true;
  n = 0;
  readonly secret: number[];
  constructor(secret: number[]) {
    this.secret = secret;
  }
  search(q: string): string[] {
    const d = this.secret[this.n] ?? 0;
    this.n += 1;
    return [`r${d}`, `${q}#x`];
  }
  fetch(id: string): string {
    return id;
  }
  clone(): SearchProvider {
    const c = new Personalised(this.secret);
    c.n = this.n;
    return c;
  }
}

const topPlanner: Planner = (v) => [v.results.at(-1)?.[0] ?? v.task.at(-1) ?? 'q'];

test('L16 closed: refused by default; the unsafe mode exceeds the bound', () => {
  const R = 6;
  const makers: (() => PlannerSplit)[] = [];
  for (let s = 0; s < 8 ** 5; s += 1) {
    const digits = [0, 1, 2, 3, 4].map((i) => Math.floor(s / 8 ** i) % 8);
    makers.push(() => new PlannerSplit({ policy: { B: 8, rotationCap: 0, code: l15Code }, k: 1, resultCap: 1, provider: new Personalised(digits), planner: topPlanner, task: ['T'], unsafeAllowPersonalised: true }));
  }
  const leak = splitViews(makers, R, [{ sig: { kind: 'search', pick: 0 } }], bound(R, 8));
  console.log(`L16 unsafe R=${R} B=8: >${leak - 1} views, bound ${bound(R, 8)}`);
  assert.ok(leak > bound(R, 8), `personalised: ${leak} views should exceed ${bound(R, 8)}`);
  assert.throws(() => new PlannerSplit({ policy: { B: 8, rotationCap: 0, code: l15Code }, k: 1, resultCap: 1, provider: new Personalised([0]), planner }), /L16/);
});

// L17 toy: cheap 'query' symbol, alphabet {a, A}, copy weight 0.9, pre-secret text 'a'.
function l17(unsafe: boolean): PlannerSplit {
  return new PlannerSplit({
    policy: { B: 10, rotationCap: 0, code: { query: 0.9, silent: 0.05, stop: 0.025, 'search:0': 0.0125, 'visit:0': 0.0125 }, text: { alphabet: 'aA', maxLen: 1, copyWeight: 0.9, ...(unsafe ? { unsafeNormalise: 'lower' as const } : {}) } },
    k: 1, resultCap: 1, provider: { ...provider, search: () => [] }, planner: topPlanner, task: ['a'],
  });
}
const rawActions = ['a', 'A'].map((raw) => ({ sig: { kind: 'query', raw } as Signal }));

test('L17 closed: exact raw-string pricing stays within the bound; normalised pricing exceeds it', () => {
  const R = 20;
  const sound = splitViews([() => l17(false)], R, [...rawActions, { sig: { kind: 'silent' } }]);
  console.log(`L17 R=${R} B=10: exact ${sound} views, bound ${bound(R, 10)}`);
  assert.ok(sound <= bound(R, 10), `exact: ${sound}`);
  const leak = splitViews([() => l17(true)], R, rawActions, bound(R, 10));
  console.log(`L17 unsafe R=${R} B=10: >${leak - 1} views, bound ${bound(R, 10)}`);
  assert.ok(leak > bound(R, 10), `normalised: ${leak} views should exceed ${bound(R, 10)}`);
});

test('visit depth: a visit may refer back to an older released list, with its own symbols', () => {
  const s = new PlannerSplit({
    policy: { B: 30, rotationCap: 0, code: stepCode(1, 2, { silent: 0.25, stop: 0.25, search: 0.25, visit: 0.25 }, 3) },
    k: 1, resultCap: 2, visitDepth: 3, provider, planner: (v) => [`q${v.queries.length}`],
  });
  s.readSecret(1);
  s.step(1, { kind: 'search', pick: 0 });
  s.step(1, { kind: 'search', pick: 0 });
  const r = s.step(1, { kind: 'visit', ref: 1, back: 1 });
  assert.ok(r.ok);
  assert.equal(r.sent, 'fetch:q0#2');
  assert.deepEqual(s.step(1, { kind: 'visit', ref: 0, back: 2 }), { ok: false, reason: 'unknown-symbol' }, 'only 2 lists released');
  assert.deepEqual(s.step(1, { kind: 'visit', ref: 0, back: 3 }), { ok: false, reason: 'unknown-symbol' }, 'beyond the declared depth');
  assert.throws(() => new PlannerSplit({ policy: { B: 30, rotationCap: 0, code: stepCode(1, 2, { silent: 0.25, stop: 0.25, search: 0.25, visit: 0.25 }) }, k: 1, resultCap: 2, visitDepth: 2, provider, planner: () => ['q'] }), /visit:0:0/);
});
