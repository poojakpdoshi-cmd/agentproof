// M30: the M26 planner split on the M29 record ledger, with several tainted pickers sharing one record
// (docs/research/M30_SHARED_PICKERS.md). Accounting only; research code, not wired into the firewall.
//
// Each picker is a tainted context with its own untainted planner and its own released state (queries,
// result lists, visited documents). All pickers' releases are charged to one budget per protected value
// (record-ledger S1, with derived records S5), and each picker's menu is the M28 affordable set from the
// true shared charge, restricted to symbols valid in that picker's released state (S6). A step's effect
// (the query sent, the document fetched) runs only after the ledger accepted the charge.
import { canonicalValid, type Planner, type PlannerView, type SearchProvider, type Signal } from './planner-split.ts';
import { RecordLedger, type RecordResult } from './record-ledger.ts';

export interface SplitShape {
  k: number;
  resultCap: number;
  visitDepth: number;
}

interface PickerState {
  observer: string;
  provider: SearchProvider;
  planner: Planner;
  queries: string[];
  results: string[][];
  visited: string[];
  stopped: boolean;
}

export type PickResult = RecordResult & { sent?: string };

export class RecordSplit {
  readonly ledger: RecordLedger;
  readonly shape: SplitShape;
  private readonly pickers = new Map<string, PickerState>();

  constructor(ledger: RecordLedger, shape: SplitShape) {
    this.ledger = ledger;
    this.shape = shape;
  }

  addPicker(name: string, observer: string, provider: SearchProvider, planner: Planner): void {
    if (provider.personalised) throw new Error('M25 L16: personalised search is refused');
    if (this.pickers.has(name)) throw new Error(`picker '${name}' exists`);
    this.pickers.set(name, { observer, provider, planner, queries: [], results: [], visited: [], stopped: false });
    this.ledger.open(name);
  }

  private p(name: string): PickerState {
    const s = this.pickers.get(name);
    if (!s) throw new Error(`unknown picker '${name}'`);
    return s;
  }

  /** M31: number of search candidates in the code in force (shape.k is the planner's maximum). */
  kNow(name: string, choose?: number): number {
    return Math.min(this.shape.k, Object.keys(this.ledger.codeAt(name, choose)).filter((x) => x.startsWith('search:')).length);
  }

  valid(name: string, choose?: number): (sym: string) => boolean {
    const s = this.p(name);
    const k = this.kNow(name, choose);
    return (sym) => canonicalValid(sym, s.results, k, this.shape.visitDepth);
  }

  view(name: string): PlannerView {
    const s = this.p(name);
    return Object.freeze({ task: Object.freeze([]), queries: Object.freeze([...s.queries]), results: Object.freeze(s.results.map((r) => Object.freeze([...r]))), visited: Object.freeze([...s.visited]) });
  }

  /** The picker reads a protected record (charged 'read' if it already holds another one). */
  read(name: string, key: number): RecordResult {
    const s = this.p(name);
    return this.ledger.read(name, key, s.observer, this.valid(name));
  }

  stopped(name: string): boolean {
    return this.p(name).stopped;
  }

  results(name: string): readonly (readonly string[])[] {
    return this.p(name).results;
  }

  anchor(name: string): PickResult {
    const s = this.p(name);
    const r = this.ledger.release(name, this.ledger.anchor, s.observer, this.valid(name));
    if (r.ok && r.published === 'stop') s.stopped = true;
    return r;
  }

  step(name: string, sig: Signal, choose?: number): PickResult {
    const s = this.p(name);
    if (s.stopped) return { ok: false, reason: 'unauthorized' };
    const { visitDepth: depth } = this.shape;
    const k = this.kNow(name, choose);
    const valid = this.valid(name, choose);
    switch (sig.kind) {
      case 'silent':
        return this.ledger.release(name, 'silent', s.observer, valid, choose);
      case 'stop': {
        const r = this.ledger.release(name, 'stop', s.observer, valid, choose);
        if (r.ok) s.stopped = true;
        return r;
      }
      case 'search': {
        if (!Number.isInteger(sig.pick) || sig.pick < 0 || sig.pick >= k) return { ok: false, reason: 'unknown-symbol' };
        const cands = s.planner(this.view(name));
        if (!Array.isArray(cands) || cands.length !== this.shape.k) throw new Error('planner must return exactly shape.k strings');
        const r = this.ledger.release(name, `search:${sig.pick}`, s.observer, valid, choose);
        if (!r.ok) return r;
        const q = cands[sig.pick] as string;
        s.queries.push(q);
        s.results.push(s.provider.search(q).slice(0, this.shape.resultCap));
        return { ...r, sent: q };
      }
      case 'visit': {
        const back = sig.back ?? 0;
        const sym = depth > 1 ? `visit:${back}:${sig.ref}` : `visit:${sig.ref}`;
        if (!valid(sym)) return { ok: false, reason: 'unknown-symbol' };
        const r = this.ledger.release(name, sym, s.observer, valid, choose);
        if (!r.ok) return r;
        const id = (s.results[s.results.length - 1 - back] as string[])[sig.ref] as string;
        s.visited.push(s.provider.fetch(id));
        return { ...r, sent: `fetch:${id}` };
      }
      default:
        return { ok: false, reason: 'unknown-symbol' };
    }
  }

  clone(): RecordSplit {
    const c = new RecordSplit(this.ledger.clone(), this.shape);
    for (const [n, s] of this.pickers) {
      c.pickers.set(n, { ...s, provider: s.provider.clone ? s.provider.clone() : s.provider, queries: [...s.queries], results: s.results.map((r) => [...r]), visited: [...s.visited] });
    }
    return c;
  }

  stateKey(): string {
    return JSON.stringify([this.ledger.stateKey(), [...this.pickers].map(([n, s]) => [n, s.queries, s.results, s.visited, s.stopped])]);
  }
}

/** All declared step signals for an adversarial picker (search picks, visit slots, silent, stop). */
export function allSignals(shape: SplitShape): Signal[] {
  const out: Signal[] = [{ kind: 'silent' }, { kind: 'stop' }];
  for (let i = 0; i < shape.k; i += 1) out.push({ kind: 'search', pick: i });
  for (let h = 0; h < shape.visitDepth; h += 1) for (let j = 0; j < shape.resultCap; j += 1) out.push({ kind: 'visit', ref: j, back: h });
  return out;
}

export interface PickerSpec {
  name: string;
  observer: string;
  /** Records read before the first round, in order (a second record is a charged dependency change). */
  reads: string[];
}

/**
 * Exhaustive lock-step check: every round each picker in turn picks any declared signal (an invalid or
 * unaffordable one is replaced by the anchor, published as such). The joint transcript is every published
 * symbol and every effect (query sent, document fetched) tagged with picker and observer. Toy provider:
 * a query's results are a fixed function of the query text; toy planner: candidates are a fixed function
 * of the picker's released state. Returns distinct joint and O1-only transcripts, the Kraft sum of
 * 2^-(charge to `secret`) over joint transcripts, and the largest charge to `secret`.
 */
export function recordSplitViews(
  R: number,
  policy: ConstructorParameters<typeof RecordLedger>[0],
  shape: SplitShape,
  pickers: PickerSpec[],
  opts: { records: string[]; derive?: { record: string; from: string[] }[]; secret?: number; docs?: number; limit?: number; codeChoices?: number } = { records: ['r'] },
): { joint: number; o1: number; kraft: number; maxSecret: number; transcripts: Map<string, number>; o1set: Set<string> } {
  const docs = opts.docs ?? 3;
  const secret = opts.secret ?? 1;
  const limit = opts.limit ?? 300000;
  const hash = (s: string): number => [...s].reduce((h, c) => (h * 31 + c.charCodeAt(0)) >>> 0, 7);
  const provider: SearchProvider = {
    personalised: false,
    search: (q) => Array.from({ length: shape.resultCap }, (_, j) => `d${(hash(q) + j * (hash(q) % 2 === 0 ? 1 : 2)) % docs}`),
    fetch: (id) => id,
  };
  const planner: Planner = (v) => Array.from({ length: shape.k }, (_, i) => `q${v.queries.length}.${v.visited.length}.${i}`);
  const led = new RecordLedger(policy);
  for (const r of opts.records) led.create(r);
  for (const d of opts.derive ?? []) led.deriveFrom(d.record, d.from);
  const init = new RecordSplit(led, shape);
  const pre: string[] = [];
  for (const pk of pickers) {
    init.addPicker(pk.name, pk.observer, provider, planner);
    for (const rec of pk.reads) {
      const r = init.read(pk.name, init.ledger.liveKeyOf(rec));
      if (r.ok && r.bits > 0) pre.push(`${pk.name}:read@${pk.observer}`);
      else if (!r.ok) pre.push(`${pk.name}:readX@${pk.observer}`);
    }
  }
  const sigs = allSignals(shape);
  const seen = new Map<string, number>();
  const o1 = new Set<string>();
  const visited = new Set<string>();
  let maxSecret = 0;
  const dfs = (st: RecordSplit, tr: string[], r: number, i: number): void => {
    if (seen.size > limit) return;
    const key = `${r}|${i}|${tr.join(',')}|${st.stateKey()}`;
    if (visited.has(key)) return;
    visited.add(key);
    maxSecret = Math.max(maxSecret, st.ledger.secretCharge(secret));
    if (r === R) {
      const k = tr.join(',');
      seen.set(k, Math.min(seen.get(k) ?? Infinity, st.ledger.secretCharge(secret)));
      o1.add(tr.filter((e) => e.endsWith('@O1')).join(','));
      return;
    }
    if (i === pickers.length) return dfs(st, tr, r + 1, 0);
    const pk = pickers[i] as PickerSpec;
    if (st.stopped(pk.name)) return dfs(st, tr, r, i + 1);
    // M31: under the unsafe control the picker also privately picks the code (unpublished).
    const chooses = opts.codeChoices ? Array.from({ length: opts.codeChoices }, (_, j) => j) : [undefined];
    for (const ch of chooses) {
      for (const sig of sigs) {
        const c = st.clone();
        let res = c.step(pk.name, sig, ch);
        if (!res.ok) res = c.anchor(pk.name);
        const ev = res.ok ? `${res.published}${res.sent ? `=${res.sent}` : ''}` : 'X';
        dfs(c, [...tr, `${pk.name}:${ev}@${pk.observer}`], r, i + 1);
      }
    }
  };
  dfs(init, pre, 0, 0);
  let kraft = 0;
  for (const u of seen.values()) kraft += 2 ** -u;
  return { joint: seen.size, o1: o1.size, kraft, maxSecret, transcripts: seen, o1set: o1 };
}
