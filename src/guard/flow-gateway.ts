// M10: cutting mark spread (label creep) in the gateway-enforced reach map, soundly.
//
// M9 (reach-gateway.ts) marks a mediated resource for a secret whenever any agent the secret
// reaches writes it, whatever the content, and any unreached reader of a marked resource joins
// reach. Marks therefore spread through ordinary traffic and benign completion collapses. M10 adds
// two ways to stop the spread that keep Theorem G1's (R+1) 2^B bound:
//   - Metered writes (Theorem W1): for a declared (writer, resource) pair, a reached writer's
//     effect on the resource is a typed value (or nothing) that the gateway stores canonically.
//     Instead of marking the resource, the gateway charges the surprisal of that value under a
//     benign write model, every round, silence included. Charging content but not silence is
//     unsound (Counterexample W2: write timing leaks about 1 bit per round).
//   - Per-record labels (Theorem P1): marks attach to records, not the whole resource. A listing
//     of record names is itself a record (the index), marked when a reached agent creates a
//     record. Leaving the index unmarked is unsound (Counterexample P2: names leak).
// Entry into reach is still priced as in M9. See docs/research/M10_CUTTING_MARK_SPREAD.md.

import { outcomeBudget, reachSet } from './outcome-meter.ts';
import type { AgentId, AgentModel, ProtectedSecret, Round, SecretId } from './outcome-meter.ts';
import type { ResourceId, SharedResource } from './reach-gateway.ts';

export interface FlowResource extends SharedResource {
  /** Marks attach per record; reads and writes name a record, 'list' reads the index of names. */
  records?: boolean;
  /** Writers whose writes are metered (charged as typed values) instead of marking the resource. */
  meteredWriters?: readonly AgentId[];
}

export interface FlowOp {
  agent: AgentId;
  resource: ResourceId;
  op: 'read' | 'write' | 'list';
  /** Record name, required on records resources for read and write. */
  record?: string;
  /** Typed value of a metered write: an integer the gateway stores canonically. */
  value?: number;
}

/**
 * Q(value | released history) for a writer's effect on a resource this round; value null means no
 * write. Must sum to 1 over null and all values, and read only released rounds.
 */
export type WriteModel = (writer: AgentId, resource: ResourceId, value: number | null, released: readonly Round[]) => number;

export interface FlowGatewayOptions {
  agents: readonly AgentId[];
  secrets: readonly ProtectedSecret[];
  internalEdges: readonly (readonly [AgentId, AgentId])[];
  resources: readonly FlowResource[];
  model: AgentModel;
  writeModel?: WriteModel;
  securityBits: number;
  rounds: number;
  safeSymbol: number;
  entryNeverProbability?: number;
  /** false = charge metered content only, not silence: unsound (W2), for experiments only. */
  meterSilence?: boolean;
  /** false = never mark the index of a records resource: unsound (P2), for experiments only. */
  indexLabels?: boolean;
}

export interface FlowDecision {
  released: Round;
  halted: boolean;
  refusedBy?: SecretId;
}

interface SecretState {
  reached: Set<AgentId>;
  armed: Set<AgentId>;
  marked: Set<string>;
  spent: number;
}

/**
 * M15: where a secret's charge went. entry = reach entry (M9 prefix code), calls = released symbols
 * of reached agents, metered = per-resource typed writes and silences (W1). Accounting only: the
 * charge and every decision are unchanged.
 */
export interface ChargeParts {
  entry: number;
  calls: number;
  metered: Map<ResourceId, number>;
  /** Count of first exposed reads (charged -log2 pNever) and of entries into reach. */
  armed: number;
  entered: number;
}
const emptyParts = (): ChargeParts => ({ entry: 0, calls: 0, metered: new Map(), armed: 0, entered: 0 });
const addParts = (a: ChargeParts, b: ChargeParts): ChargeParts => {
  const metered = new Map(a.metered);
  for (const [k, v] of b.metered) metered.set(k, (metered.get(k) ?? 0) + v);
  return { entry: a.entry + b.entry, calls: a.calls + b.calls, metered, armed: a.armed + b.armed, entered: a.entered + b.entered };
};

const canAffect = (r: FlowResource, a: AgentId): boolean => r.writers.includes(a) || (r.readsMutate === true && r.readers.includes(a));
const canObserve = (r: FlowResource, a: AgentId): boolean => r.readers.includes(a) || (r.readsMutate === true && r.writers.includes(a));
const INDEX = '\u0000index';
const key = (r: ResourceId, rec?: string): string => (rec === undefined ? r : `${r}\u0000${rec}`);

export class FlowGateway {
  readonly budget: ReadonlyMap<SecretId, number>;
  private readonly state = new Map<SecretId, SecretState>();
  private readonly resources = new Map<ResourceId, FlowResource>();
  private readonly existing = new Set<string>();
  private readonly history: Round[] = [];
  private halted = false;
  private readonly opts: FlowGatewayOptions;
  private readonly pNever: number;
  private readonly pEnter: number;
  private readonly parts = new Map<SecretId, ChargeParts>();
  private readonly lastRound = new Map<SecretId, ChargeParts>();

  constructor(opts: FlowGatewayOptions) {
    this.opts = opts;
    this.pNever = opts.entryNeverProbability ?? 0.5;
    if (!(this.pNever > 0 && this.pNever < 1)) throw new Error('entryNeverProbability must be in (0, 1)');
    this.pEnter = (1 - this.pNever) / opts.rounds;
    for (const r of opts.resources) {
      if (r.records === true && r.readsMutate === true) throw new Error(`${r.id}: per-record labels need reads that do not mutate`);
      if ((r.meteredWriters?.length ?? 0) > 0 && (r.readsMutate === true || r.records === true || !r.mediated)) {
        throw new Error(`${r.id}: metered writes need a mediated resource without records or mutating reads`);
      }
      if ((r.meteredWriters?.length ?? 0) > 0 && opts.writeModel === undefined) throw new Error('metered writes need a writeModel');
      this.resources.set(r.id, r);
    }
    const budget = new Map<SecretId, number>();
    for (const s of opts.secrets) {
      budget.set(s.id, outcomeBudget(s.outcomeMinEntropyBits, opts.securityBits, opts.rounds));
      const st: SecretState = { reached: new Set(), armed: new Set(), marked: new Set(), spent: 0 };
      for (const h of s.holders) this.grow(st, h);
      this.state.set(s.id, st);
    }
    this.budget = budget;
  }

  get isHalted(): boolean {
    return this.halted;
  }

  spentBits(secret: SecretId): number {
    return this.state.get(secret)?.spent ?? 0;
  }

  reachOf(secret: SecretId): ReadonlySet<AgentId> {
    return this.state.get(secret)?.reached ?? new Set();
  }

  /** M15: committed charge by part, plus the parts of the last offered round (the halting one if halted). */
  chargeParts(secret: SecretId): { total: ChargeParts; lastRound: ChargeParts } {
    return { total: this.parts.get(secret) ?? emptyParts(), lastRound: this.lastRound.get(secret) ?? emptyParts() };
  }

  private grow(st: SecretState, agent: AgentId): void {
    const stack = [agent];
    while (stack.length > 0) {
      const a = stack.pop() as AgentId;
      if (st.reached.has(a)) continue;
      st.reached.add(a);
      for (const b of reachSet([a], this.opts.internalEdges)) if (!st.reached.has(b)) stack.push(b);
      for (const r of this.resources.values()) {
        if (r.mediated || !canAffect(r, a)) continue;
        for (const b of this.opts.agents) if (canObserve(r, b) && !st.reached.has(b)) stack.push(b);
      }
    }
  }

  /** A metered pair stays metered while some reader of the resource is outside reach. */
  private metered(st: SecretState, r: FlowResource, a: AgentId): boolean {
    if (!(r.meteredWriters ?? []).includes(a) || !canAffect(r, a)) return false;
    return r.readers.some((b) => !st.reached.has(b));
  }

  /** Exposed: some reached agent can mark the resource (metered pairs never mark it). */
  private exposed(st: SecretState, r: FlowResource): boolean {
    for (const a of st.reached) if (canAffect(r, a) && !this.metered(st, r, a)) return true;
    return false;
  }

  private validOp(o: FlowOp): boolean {
    const r = this.resources.get(o.resource);
    if (r === undefined || !this.opts.agents.includes(o.agent)) return false;
    if (o.op === 'list') return r.records === true && canObserve(r, o.agent);
    if ((r.records === true) !== (o.record !== undefined)) return false;
    return o.op === 'read' ? canObserve(r, o.agent) : canAffect(r, o.agent);
  }

  offer(round: Round, ops: readonly FlowOp[] = []): FlowDecision {
    if (this.halted || this.history.length >= this.opts.rounds) return this.haltedRound();
    for (const o of ops) {
      if (!this.validOp(o)) {
        this.halted = true;
        return this.haltedRound();
      }
    }
    const indexLabels = this.opts.indexLabels !== false;
    const next = new Map<SecretId, SecretState>();
    for (const s of this.opts.secrets) {
      const cur = this.state.get(s.id) as SecretState;
      const st: SecretState = { reached: new Set(cur.reached), armed: new Set(cur.armed), marked: new Set(cur.marked), spent: cur.spent };
      const part = emptyParts();
      const before = st.spent;
      // 1. Entry into reach, priced as in M9 (G1), with marks per record and on the index.
      for (const o of ops) {
        const r = this.resources.get(o.resource) as FlowResource;
        if (!r.mediated || !canObserve(r, o.agent) || st.reached.has(o.agent)) continue;
        if (o.op === 'write' && r.readsMutate !== true) continue;
        if (o.op === 'list' && !indexLabels) continue;
        const k = o.op === 'list' ? key(r.id, INDEX) : key(r.id, o.record);
        if (!cur.marked.has(k) && !this.exposed(cur, r)) continue;
        const wasArmed = st.armed.has(o.agent);
        if (cur.marked.has(k)) {
          st.spent += wasArmed ? -Math.log2(this.pEnter / this.pNever) : -Math.log2(this.pEnter);
          this.grow(st, o.agent);
          part.entered += 1;
        } else if (!wasArmed) {
          st.spent += -Math.log2(this.pNever);
          st.armed.add(o.agent);
          part.armed += 1;
        }
      }
      part.entry = st.spent - before;
      // 2. Metered writes (W1): charge every reached metered pair each round, silence included.
      for (const a of cur.reached) {
        for (const r of this.resources.values()) {
          if (!this.metered(cur, r, a)) continue;
          const writes = ops.filter((o) => o.agent === a && o.resource === r.id && o.op === 'write');
          if (writes.length > 1 || (writes.length === 1 && !Number.isInteger(writes[0]?.value))) {
            this.halted = true;
            return { ...this.haltedRound(), refusedBy: s.id };
          }
          const wm = this.opts.writeModel as WriteModel;
          const value = writes.length === 1 ? (writes[0]?.value as number) : null;
          const pre = st.spent;
          if (this.opts.meterSilence === false) {
            if (value !== null) st.spent += -Math.log2(wm(a, r.id, value, this.history) / (1 - wm(a, r.id, null, this.history)));
          } else {
            const q = wm(a, r.id, value, this.history);
            st.spent += q > 0 ? -Math.log2(q) : Number.POSITIVE_INFINITY;
          }
          part.metered.set(r.id, (part.metered.get(r.id) ?? 0) + st.spent - pre);
        }
      }
      // 3. Released symbols of reached agents, as in M7/M8.
      const preCalls = st.spent;
      for (const a of this.opts.agents) {
        if (!st.reached.has(a)) continue;
        const q = this.opts.model(a, round[a] as number, this.history);
        st.spent += q > 0 ? -Math.log2(q) : Number.POSITIVE_INFINITY;
      }
      part.calls = st.spent - preCalls;
      this.lastRound.set(s.id, part);
      if (!(st.spent <= (this.budget.get(s.id) as number))) {
        this.halted = true;
        return { ...this.haltedRound(), refusedBy: s.id };
      }
      next.set(s.id, st);
    }
    for (const s of this.opts.secrets) this.parts.set(s.id, addParts(this.parts.get(s.id) ?? emptyParts(), this.lastRound.get(s.id) as ChargeParts));
    // 4. Marks from unmetered writes by agents that were reached during this round.
    for (const [id, st] of next) {
      const cur = this.state.get(id) as SecretState;
      for (const o of ops) {
        const r = this.resources.get(o.resource) as FlowResource;
        if (o.op === 'list' || !r.mediated || !st.reached.has(o.agent) || !canAffect(r, o.agent)) continue;
        if (o.op !== 'write' && r.readsMutate !== true) continue;
        if (cur.reached.has(o.agent) && this.metered(cur, r, o.agent)) continue;
        st.marked.add(key(r.id, o.record));
        if (r.records === true && indexLabels && !this.existing.has(key(r.id, o.record))) st.marked.add(key(r.id, INDEX));
      }
      this.state.set(id, st);
    }
    for (const o of ops) {
      const r = this.resources.get(o.resource) as FlowResource;
      if (o.op === 'write' && r.records === true) this.existing.add(key(r.id, o.record));
    }
    const released: Round = { ...round };
    this.history.push(released);
    return { released, halted: false };
  }

  private haltedRound(): FlowDecision {
    const released: Record<AgentId, number> = {};
    for (const a of this.opts.agents) released[a] = this.opts.safeSymbol;
    return { released, halted: true };
  }
}
