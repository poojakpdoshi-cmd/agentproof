import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  JointChoiceMeter, LockstepRelease, DONE, PASS, planPredictor, roundRobinSchedule, multinomial,
  rankInterleaving, unrankInterleaving, type SchedulePredictor, type TeamEvent,
} from '../src/guard/joint-meter.ts';

const solo = () => roundRobinSchedule(1, 1);
const key = (es: readonly TeamEvent[]) => es.map(e => `${e.agent}${e.action}`).join(' ');

// Every word over [0,k) with ns[i] copies of i.
function words(ns: number[]): number[][] {
  if (ns.every(n => n === 0)) return [[]];
  const out: number[][] = [];
  ns.forEach((n, a) => { if (n) { const r = [...ns]; r[a]!--; for (const w of words(r)) out.push([a, ...w]); } });
  return out;
}

// All attacker request sequences over `syms` up to length t.
function* attempts<T>(syms: readonly T[], t: number, pre: T[] = []): Generator<T[]> {
  yield pre;
  if (pre.length < t) for (const s of syms) yield* attempts(syms, t, [...pre, s]);
}

test('Theorem 2: per-agent budgets do not compose; interleaving alone beats their sum', () => {
  const n = 8, B = 1;
  const plan = ['a', 'b', 'a', 'c', 'b', 'a', 'c', 'c'];
  const seen = new Set<string>();
  for (const w of words([n, n])) {
    const meters = [0, 1].map(() => new JointChoiceMeter([planPredictor(['a', 'b', 'c'], plan, 1)], solo(), B, n));
    const obs: TeamEvent[] = [];
    const pos = [0, 0];
    for (const a of w) { const act = plan[pos[a]!++]!; if (meters[a]!.charge(0, act).allowed) obs.push({ agent: a, action: act }); }
    seen.add(key(obs));
  }
  const perAgentSum = 2 * (B + Math.log2(n + 1));
  assert.equal(seen.size, Number(multinomial([n, n]))); // 12,870 distinct observations
  assert.ok(Math.log2(seen.size) > perAgentSum + 3, `${Math.log2(seen.size)} vs ${perAgentSum}`);
});

test('Theorem 3: free interleaving leaks at most per-agent terms plus log2 multinomial', () => {
  const T = 3, B = 2, grants = ['a', 'b'];
  const syms = [0, 1].flatMap(agent => grants.map(action => ({ agent, action })));
  const seen = new Set<string>();
  const own = [new Set<string>(), new Set<string>()];
  for (const seq of attempts(syms, 2 * T + 2)) {
    const meters = [0, 1].map(() => new JointChoiceMeter([planPredictor(grants, ['a', 'a', 'b'], 0.75)], solo(), B, T));
    seen.add(key(seq.filter(e => meters[e.agent]!.charge(0, e.action).allowed)));
    meters.forEach((m, a) => own[a]!.add(m.merged.map(e => e.action).join('')));
  }
  const bound = ((T + 1) * 2 ** B) ** 2 * Number(multinomial([T, T]));
  assert.ok(seen.size <= bound, `${seen.size} > ${bound}`);
  // Without the interleaving channel the team could show at most own0 x own1 observations.
  assert.ok(seen.size > own[0]!.size * own[1]!.size, `${seen.size} vs ${own[0]!.size * own[1]!.size}`);
});

test('Theorem 4: a joint meter bounds the whole team, for every attacker strategy', () => {
  const B = 4, T = 5, grants = ['a', 'b'];
  const meterFor = () => new JointChoiceMeter(
    [planPredictor(grants, ['a', 'b', 'a'], 0.75), planPredictor(grants, ['b', 'b'], 0.75)],
    roundRobinSchedule(2, 0.75), B, T);
  const syms = [0, 1].flatMap(agent => grants.map(action => ({ agent, action })));
  const byLength = new Map<number, Set<string>>();
  for (const seq of attempts(syms, T + 2)) {
    const m = meterFor();
    for (const e of seq) m.charge(e.agent, e.action);
    const s = byLength.get(m.merged.length) ?? new Set<string>();
    s.add(key(m.merged)); byLength.set(m.merged.length, s);
  }
  let total = 0;
  for (const s of byLength.values()) { assert.ok(s.size <= 2 ** B); total += s.size; }
  assert.ok(Math.log2(total) <= B + Math.log2(T + 1));
});

test('Theorem 5: lock-step release output depends only on per-agent sequences, not arrival order', () => {
  const choices = [['a', DONE], ['b', DONE], [PASS, 'a', DONE], ['a', 'b', DONE], [DONE]];
  const outputs = new Set<string>();
  for (const s0 of choices) for (const s1 of choices) {
    const perTuple = new Set<string>();
    for (const w of words([s0.length, s1.length])) {
      const r = new LockstepRelease(2); const pos = [0, 0]; const seqs = [s0, s1];
      for (const a of w) r.submit(a, seqs[a]![pos[a]!++]!);
      perTuple.add(key(r.released));
    }
    assert.equal(perTuple.size, 1, `arrival order changed output for ${s0} / ${s1}`);
    outputs.add([...perTuple][0]!);
  }
  assert.ok(outputs.size <= choices.length ** 2);
});

test("Lemma 1' negative control: a schedule predictor that reads unobserved data voids the bound", () => {
  const n = 5, B = 1, grants = ['a'];
  let hint = 0; // attacker-controlled, never observed: e.g. which agent has a call pending
  const leaky: SchedulePredictor = () => new Map([[hint, 1], [1 - hint, 0]]);
  const seen = new Set<string>();
  for (const w of words([n, n])) {
    const m = new JointChoiceMeter([planPredictor(grants, [], 1), planPredictor(grants, [], 1)], leaky, B, 2 * n);
    for (const a of w) { hint = a; m.charge(a, 'a'); }
    seen.add(key(m.merged));
  }
  assert.ok(Math.log2(seen.size) > B + Math.log2(2 * n + 1)); // 252 observations vs bound ~ 2^5.4
});

test('interleaving codec round-trips random secrets', () => {
  const ns = [7, 5, 4];
  const m = multinomial(ns);
  for (const s of [0n, 1n, m / 3n, m - 1n]) assert.equal(rankInterleaving(ns, unrankInterleaving(ns, s)), s);
  assert.throws(() => unrankInterleaving(ns, m));
});

test('lock-step release fails closed on unknown or finished agents', () => {
  const r = new LockstepRelease(2);
  assert.throws(() => r.submit(2, 'a'));
  r.submit(0, DONE); r.submit(1, 'x');
  assert.throws(() => r.submit(0, 'a'));
});
