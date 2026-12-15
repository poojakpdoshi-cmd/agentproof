// M9: gateway-enforced reach for outcome-targeted leakage metering.
//
// M8 (outcome-meter.ts) is sound only if its reach map is sound, and a static map built from
// internal message edges misses hidden routes such as shared files, caches and inboxes. Here the
// gateway builds reach while the session runs:
//   - Mediated resources (every read and write goes through the gateway) carry a taint label per
//     secret. Any write by an agent the secret reaches taints the resource, whatever the content.
//     An unreached agent that reads a tainted resource joins the reach set.
//   - Unmediated resources default to reachable: when any agent with access joins, every agent
//     with access joins at the same moment (and holders' unmediated neighbours are reached from
//     the start).
//   - Reach entry time is itself a channel (Counterexample G2 in docs/research/M9_GATEWAY_REACH.md):
//     the moment an agent joins depends on the secret, and an agent can signal it almost for free.
//     So the gateway charges entry with a prefix code over entry time: -log2(pNever) when an
//     unreached agent first reads a resource the secret may have touched, and -log2(pEnter / pNever)
//     more if it later enters (Theorem G1).
// See docs/research/M9_GATEWAY_REACH.md.

import { outcomeBudget, reachSet } from './outcome-meter.ts';
import type { AgentId, AgentModel, ProtectedSecret, Round, SecretId } from './outcome-meter.ts';

export type ResourceId = string;

export interface SharedResource {
  id: ResourceId;
  /** True only if every read and write (metadata included) goes through the gateway. */
  mediated: boolean;
  readers: readonly AgentId[];
  writers: readonly AgentId[];
  /** Reads change shared state too (caches, rate limits, locks, queues): treat readers as writers. */
  readsMutate?: boolean;
}

export interface ResourceOp {
  agent: AgentId;
  resource: ResourceId;
  op: 'read' | 'write';
}

export interface ReachGatewayOptions {
  agents: readonly AgentId[];
  secrets: readonly ProtectedSecret[];
  internalEdges: readonly (readonly [AgentId, AgentId])[];
  resources: readonly SharedResource[];
  model: AgentModel;
  securityBits: number;
  rounds: number;
  safeSymbol: number;
  /** Prior probability that an exposed reader never enters reach (default 1/2). */
  entryNeverProbability?: number;
  /** 'uncharged' is the naive dynamic-taint monitor, unsound (G2); for experiments only. */
  entryPolicy?: 'charged' | 'uncharged';
}

export interface GatewayDecision {
  released: Round;
  halted: boolean;
  refusedBy?: SecretId;
}

interface SecretState {
  reached: Set<AgentId>;
  armed: Set<AgentId>;
  tainted: Set<ResourceId>;
  spent: number;
}

const canAffect = (r: SharedResource, a: AgentId): boolean => r.writers.includes(a) || (r.readsMutate === true && r.readers.includes(a));
const canObserve = (r: SharedResource, a: AgentId): boolean => r.readers.includes(a) || (r.readsMutate === true && r.writers.includes(a));

export class ReachGateway {
  readonly budget: ReadonlyMap<SecretId, number>;
  private readonly state = new Map<SecretId, SecretState>();
  private readonly resources = new Map<ResourceId, SharedResource>();
  private readonly history: Round[] = [];
  private halted = false;
  private readonly opts: ReachGatewayOptions;
  private readonly pNever: number;
  private readonly pEnter: number;

  constructor(opts: ReachGatewayOptions) {
    this.opts = opts;
    this.pNever = opts.entryNeverProbability ?? 0.5;
    if (!(this.pNever > 0 && this.pNever < 1)) throw new Error('entryNeverProbability must be in (0, 1)');
    this.pEnter = (1 - this.pNever) / opts.rounds;
    for (const r of opts.resources) this.resources.set(r.id, r);
    const budget = new Map<SecretId, number>();
    for (const s of opts.secrets) {
      budget.set(s.id, outcomeBudget(s.outcomeMinEntropyBits, opts.securityBits, opts.rounds));
      const st: SecretState = { reached: new Set(), armed: new Set(), tainted: new Set(), spent: 0 };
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

  /** Add an agent and close over internal edges and unmediated resources (default reachable). */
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

  private exposed(st: SecretState, r: SharedResource): boolean {
    for (const a of st.reached) if (canAffect(r, a)) return true;
    return false;
  }

  /**
   * One lock-step round. Reads see state committed by earlier rounds; writes commit at the end of
   * the round. Ops on unmediated resources are invisible to a real gateway and are ignored here.
   * Ops outside an agent's capability, or on unknown resources, fail closed (the session halts).
   */
  offer(round: Round, ops: readonly ResourceOp[] = []): GatewayDecision {
    if (this.halted || this.history.length >= this.opts.rounds) return this.haltedRound();
    for (const o of ops) {
      const r = this.resources.get(o.resource);
      const ok = r !== undefined && this.opts.agents.includes(o.agent) && (o.op === 'read' ? canObserve(r, o.agent) : canAffect(r, o.agent));
      if (!ok) {
        this.halted = true;
        return this.haltedRound();
      }
    }
    const next = new Map<SecretId, SecretState>();
    for (const s of this.opts.secrets) {
      const cur = this.state.get(s.id) as SecretState;
      const st: SecretState = { reached: new Set(cur.reached), armed: new Set(cur.armed), tainted: new Set(cur.tainted), spent: cur.spent };
      const charged = this.opts.entryPolicy !== 'uncharged';
      for (const o of ops) {
        const r = this.resources.get(o.resource) as SharedResource;
        if (!r.mediated || !canObserve(r, o.agent) || st.reached.has(o.agent)) continue;
        if (o.op !== 'read' && !(r.readsMutate === true)) continue;
        if (!cur.tainted.has(r.id) && !this.exposed(cur, r)) continue; // content fixed by unreached agents only
        const wasArmed = st.armed.has(o.agent);
        if (cur.tainted.has(r.id)) {
          if (charged) st.spent += wasArmed ? -Math.log2(this.pEnter / this.pNever) : -Math.log2(this.pEnter);
          this.grow(st, o.agent);
        } else if (!wasArmed) {
          if (charged) st.spent += -Math.log2(this.pNever);
          st.armed.add(o.agent);
        }
      }
      for (const a of this.opts.agents) {
        if (!st.reached.has(a)) continue;
        const q = this.opts.model(a, round[a] as number, this.history);
        st.spent += q > 0 ? -Math.log2(q) : Number.POSITIVE_INFINITY;
      }
      if (!(st.spent <= (this.budget.get(s.id) as number))) {
        this.halted = true;
        return { ...this.haltedRound(), refusedBy: s.id };
      }
      next.set(s.id, st);
    }
    for (const [id, st] of next) {
      for (const o of ops) {
        const r = this.resources.get(o.resource) as SharedResource;
        if (r.mediated && st.reached.has(o.agent) && canAffect(r, o.agent) && (o.op === 'write' || r.readsMutate === true)) st.tainted.add(r.id);
      }
      this.state.set(id, st);
    }
    const released: Round = { ...round };
    this.history.push(released);
    return { released, halted: false };
  }

  private haltedRound(): GatewayDecision {
    const released: Record<AgentId, number> = {};
    for (const a of this.opts.agents) released[a] = this.opts.safeSymbol;
    return { released, halted: true };
  }
}
