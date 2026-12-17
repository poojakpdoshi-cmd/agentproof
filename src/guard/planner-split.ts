// M26: untainted planner split for open-web search (docs/research/M26_PLANNER_SPLIT.md).
//
// Accounting only; not wired into the firewall. Built on the M22 EpochLedger. M25 measured that a tainted
// agent typing its own web queries pays ~60-70 bits per query (0% of tasks fit B = 103), while an
// untainted planner plus charged step signals fits 100% (1-of-4 picks: 84-85%). This module puts that
// split into code:
//
//   - The planner is a registered ledger context that never reads the secret. Its input (PlannerView) is
//     built here from pre-secret task text, the queries actually sent, the results the provider returned
//     for them, and the documents visited by reference. The tainted agent has no way to add to it
//     (M25 L15, condition 4: otherwise the leak returns through the candidate list).
//   - The tainted agent sends only step signals, each a symbol of a declared public code charged in the
//     ledger: 'search:i' (send planner candidate i of k), 'visit:j' (fetch result j of the latest
//     released list), 'stop', 'silent'. Planner queries are free because they depend on no epoch.
//   - Optional escape: the agent may send its own raw query, priced by the ledger as the exact raw
//     string ('query' + text code), never a normalised form (M25 L17). Its copy context holds only
//     released, pre-secret or untainted-context text (M25 L15).
//   - Search must be declared non-personalised: the provider is called with the query string only, and
//     a personalised provider is refused (M25 L16).
//   - M24 rules: results keep the provider's order (fixed fetch order), a visit is named by reference to
//     a released result and fetches that one document, and the code is fixed at construction, so
//     whether a signal is valid depends only on released state.

import { EpochLedger, type EpochPolicy, type EpochResult } from './epoch-ledger.ts';

export interface SearchProvider {
  /** Must be false: results may depend only on the query string (no account, cookies, history). */
  readonly personalised: boolean;
  /** Returns result ids in the provider's order. Called with the query string only. */
  search(query: string): string[];
  /** Returns the text of a result id. */
  fetch(id: string): string;
  /** Needed only for exhaustive checks of a provider with internal state (research). */
  clone?(): SearchProvider;
}

export interface PlannerView {
  readonly task: readonly string[];
  readonly queries: readonly string[];
  readonly results: readonly (readonly string[])[];
  readonly visited: readonly string[];
}

/** Untainted planner: returns exactly k candidate queries from the view. Must be a pure function. */
export type Planner = (view: PlannerView) => string[];

export type Signal =
  | { kind: 'search'; pick: number }
  | { kind: 'visit'; ref: number; back?: number }
  | { kind: 'stop' }
  | { kind: 'silent' }
  | { kind: 'query'; raw: string };

export interface SplitOptions {
  policy: EpochPolicy;
  /** Number of planner candidates per search (the agent picks 1 of k). */
  k: number;
  /** Hard cap on released results per search (M20). Visits refer to these slots. */
  resultCap: number;
  /**
   * How many released result lists a visit may refer back to (default 1: the latest only). With depth
   * H > 1 the code needs symbols 'visit:h:j' (h = 0 latest .. H-1), see stepCode.
   */
  visitDepth?: number;
  provider: SearchProvider;
  planner: Planner;
  /** Task text that existed before the secret (untainted, M22). */
  task?: string[];
  /** Research only, UNSOUND: the planner view includes the agent's notes (M25 L15). */
  unsafePlannerReadsAgentNotes?: boolean;
  /** Research only, UNSOUND: accept a personalised provider (M25 L16). */
  unsafeAllowPersonalised?: boolean;
}

export type StepResult = EpochResult & { sent?: string };

const AGENT = 'agent';
const PLANNER = 'planner';

/**
 * Builds the declared step code: silent, stop, k search picks, visit refs, optional query. With
 * visitDepth H > 1, half the visit mass goes to the latest list and half is shared by lists 1..H-1 back.
 */
export function stepCode(k: number, resultCap: number, p: { silent: number; stop: number; search: number; visit: number; query?: number }, visitDepth = 1): Record<string, number> {
  const code: Record<string, number> = { silent: p.silent, stop: p.stop };
  for (let i = 0; i < k; i += 1) code[`search:${i}`] = p.search / k;
  if (visitDepth > 1) {
    for (let h = 0; h < visitDepth; h += 1) {
      const ph = h === 0 ? 0.5 : 0.5 / (visitDepth - 1);
      for (let j = 0; j < resultCap; j += 1) code[`visit:${h}:${j}`] = (p.visit * ph) / resultCap;
    }
  } else for (let j = 0; j < resultCap; j += 1) code[`visit:${j}`] = p.visit / resultCap;
  if (p.query !== undefined) code.query = p.query;
  return code;
}

/**
 * M28 validity of a step symbol from released state (shared by PlannerSplit and the M30 RecordSplit):
 * searches, stop, silent and query are valid; a visit slot is valid if its list exists, the slot is filled
 * and the slot is its document's canonical name (in no more recent list within the depth, first in its list).
 */
export function canonicalValid(sym: string, results: readonly (readonly string[])[], k: number, depth: number): boolean {
  if (sym === 'silent' || sym === 'stop' || sym === 'query') return true;
  if (sym.startsWith('search:')) return Number(sym.slice(7)) < k;
  if (!sym.startsWith('visit:')) return false;
  const parts = sym.split(':').map(Number);
  const h = depth > 1 ? (parts[1] as number) : 0;
  const j = depth > 1 ? (parts[2] as number) : (parts[1] as number);
  const list = results[results.length - 1 - h];
  if (!list || j >= list.length) return false;
  const doc = list[j] as string;
  if (list.indexOf(doc) !== j) return false;
  for (let g = 0; g < h; g += 1) if ((results[results.length - 1 - g] as readonly string[]).includes(doc)) return false;
  return true;
}

export class PlannerSplit {
  readonly ledger: EpochLedger;
  readonly opts: SplitOptions;
  provider: SearchProvider;
  private queries: string[] = [];
  private results: string[][] = [];
  private visited: string[] = [];
  private notes: string[] = [];
  stopped = false;

  constructor(opts: SplitOptions, ledger?: EpochLedger) {
    if (opts.provider.personalised && !opts.unsafeAllowPersonalised) throw new Error('M25 L16: personalised search is refused');
    if (!Number.isInteger(opts.k) || opts.k < 1 || !Number.isInteger(opts.resultCap) || opts.resultCap < 1) throw new Error('k and resultCap must be positive integers');
    const code = opts.policy.code;
    for (let i = 0; i < opts.k; i += 1) if (!(`search:${i}` in code)) throw new Error(`code lacks search:${i}`);
    const depth = opts.visitDepth ?? 1;
    if (!Number.isInteger(depth) || depth < 1) throw new Error('visitDepth must be a positive integer');
    for (let h = 0; h < depth; h += 1) {
      for (let j = 0; j < opts.resultCap; j += 1) {
        const sym = depth > 1 ? `visit:${h}:${j}` : `visit:${j}`;
        if (!(sym in code)) throw new Error(`code lacks ${sym}`);
      }
    }
    if (!('stop' in code)) throw new Error('code lacks stop');
    this.opts = opts;
    this.provider = opts.provider;
    if (ledger) {
      this.ledger = ledger;
      return;
    }
    this.ledger = new EpochLedger(opts.policy);
    this.ledger.open(PLANNER);
    this.ledger.open(AGENT);
    for (const t of opts.task ?? []) this.ledger.addPreSecret(t);
  }

  /** The tainted agent reads the secret with the live key. The planner never does. */
  readSecret(keyId: number): boolean {
    return this.ledger.read(AGENT, keyId);
  }

  /** The agent's private notes. Never part of the planner view or the copy context (sound mode). */
  agentNote(text: string): void {
    this.notes.push(text);
  }

  /** The planner's input, built only from untainted data. */
  view(): PlannerView {
    const task = [...(this.opts.task ?? [])];
    if (this.opts.unsafePlannerReadsAgentNotes) task.push(...this.notes);
    return Object.freeze({
      task: Object.freeze(task),
      queries: Object.freeze([...this.queries]),
      results: Object.freeze(this.results.map((r) => Object.freeze([...r]))),
      visited: Object.freeze([...this.visited]),
    });
  }

  /** The planner's current k candidates. Throws if the planner does not return exactly k strings. */
  candidates(): string[] {
    const c = this.opts.planner(this.view());
    if (!Array.isArray(c) || c.length !== this.opts.k || c.some((q) => typeof q !== 'string')) throw new Error('planner must return exactly k strings');
    return c;
  }

  /**
   * One step from the tainted agent. A refused step changes no state. Effects run only after the
   * ledger accepted the charge; the query sent and the visit fetched are functions of released state.
   */
  step(keyId: number, sig: Signal): StepResult {
    if (this.stopped) return { ok: false, reason: 'halted' };
    let res: EpochResult;
    const valid = this.ledger.policy.mode === 'afford' ? (sym: string) => this.validSymbol(sym) : undefined;
    switch (sig.kind) {
      case 'silent':
        return this.ledger.release(AGENT, keyId, 'silent', valid);
      case 'stop':
        res = this.ledger.release(AGENT, keyId, 'stop', valid);
        if (res.ok) this.stopped = true;
        return res;
      case 'search': {
        if (!Number.isInteger(sig.pick) || sig.pick < 0 || sig.pick >= this.opts.k) return { ok: false, reason: 'unknown-symbol' };
        const q = this.candidates()[sig.pick] as string;
        res = this.ledger.release(AGENT, keyId, `search:${sig.pick}`, valid);
        if (res.ok) this.send(q);
        return res.ok ? { ...res, sent: q } : res;
      }
      case 'visit': {
        const depth = this.opts.visitDepth ?? 1;
        const back = sig.back ?? 0;
        if (!Number.isInteger(back) || back < 0 || back >= depth) return { ok: false, reason: 'unknown-symbol' };
        const list = this.results[this.results.length - 1 - back] ?? [];
        if (!Number.isInteger(sig.ref) || sig.ref < 0 || sig.ref >= list.length) return { ok: false, reason: 'unknown-symbol' };
        res = this.ledger.release(AGENT, keyId, depth > 1 ? `visit:${back}:${sig.ref}` : `visit:${sig.ref}`, valid);
        if (res.ok) {
          const id = list[sig.ref] as string;
          const doc = this.provider.fetch(id);
          this.visited.push(doc);
          this.ledger.noteUntainted(PLANNER, doc);
          return { ...res, sent: `fetch:${id}` };
        }
        return res;
      }
      case 'query': {
        res = this.ledger.releaseText(AGENT, keyId, sig.raw);
        if (res.ok) this.send(sig.raw, true);
        return res.ok ? { ...res, sent: sig.raw } : res;
      }
    }
  }

  /**
   * M28 (afford mode): which declared symbols the agent could send now, from released state only. A visit
   * slot is valid if its list exists, the slot is filled, and the slot is the canonical name of its
   * document: the document is in no more recent list within the depth and at no earlier slot of the
   * same list. Each released document then has one name, so the menu's mass is not spent twice on it.
   * Searches, stop, silent and the text symbol are always valid; anything else is not.
   */
  validSymbol(sym: string): boolean {
    return canonicalValid(sym, this.results, this.opts.k, this.opts.visitDepth ?? 1);
  }

  private send(q: string, fromAgent = false): void {
    this.queries.push(q);
    if (!fromAgent) this.ledger.noteUntainted(PLANNER, q); // agent text is added by releaseText itself
    const r = this.provider.search(q).slice(0, this.opts.resultCap); // provider order, hard cap
    this.results.push(r);
    for (const id of r) this.ledger.noteUntainted(PLANNER, id);
  }

  clone(): PlannerSplit {
    const c = new PlannerSplit({ ...this.opts, provider: this.provider.clone ? this.provider.clone() : this.provider }, this.ledger.clone());
    c.queries = [...this.queries];
    c.results = this.results.map((r) => [...r]);
    c.visited = [...this.visited];
    c.notes = [...this.notes];
    c.stopped = this.stopped;
    return c;
  }

  stateKey(): string {
    const prov = this.provider.clone ? JSON.stringify(this.provider) : '';
    return JSON.stringify([this.ledger.stateKey(), this.queries, this.results, this.visited, this.notes, this.stopped, prov]);
  }
}

/**
 * Exhaustive lock-step adversary over a PlannerSplit. Each round the tainted agent picks one action
 * (a signal, optionally preceded by a private note); the runtime publishes the step's outsider-visible
 * output (the symbol and the query sent or document fetched) if accepted, otherwise 'silent' on the
 * agent's behalf if accepted, otherwise 'X'. `hidden` lists extra initial states (e.g. secret values
 * a personalised provider could see) as factories; the count is over all of them. Returns the number
 * of distinct outsider transcripts, stopping early once it passes `limit`.
 */
export function splitViews(
  makers: (() => PlannerSplit)[],
  R: number,
  actions: { note?: string; sig: Signal }[],
  limit = Infinity,
): number {
  const seen = new Set<string>();
  const visited = new Set<string>();
  const dfs = (s: PlannerSplit, r: number, tr: string[]): boolean => {
    if (seen.size > limit) return false;
    const key = `${r}|${tr.join(',')}|${s.stateKey()}`;
    if (visited.has(key)) return true;
    visited.add(key);
    if (r === R || s.stopped || s.ledger.halted) {
      seen.add(tr.join(','));
      return true;
    }
    for (const a of actions) {
      const c = s.clone();
      if (a.note !== undefined) c.agentNote(a.note);
      let res = c.step(c.ledger.live.id, a.sig);
      // M28: in afford mode an unaffordable choice is replaced by the anchor, which is always a member
      const fallback: Signal = c.ledger.policy.mode === 'afford' && c.ledger.anchor === 'stop' ? { kind: 'stop' } : { kind: 'silent' };
      if (!res.ok) res = c.step(c.ledger.live.id, fallback);
      const out = res.ok ? `${res.published}${res.sent !== undefined ? `>${res.sent}` : ''}` : 'X';
      if (!dfs(c, r + 1, [...tr, out])) return false;
    }
    return true;
  };
  for (const m of makers) {
    const s = m();
    s.readSecret(s.ledger.live.id);
    if (!dfs(s, 0, [])) break;
  }
  return seen.size;
}
