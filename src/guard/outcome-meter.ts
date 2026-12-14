// M8: outcome-targeted leakage metering for a lock-step agent team.
//
// Each round, every agent releases one observation (call symbol). Each protected secret has its
// own budget, derived from the forbidden outcome it guards, and is charged only for the
// observations of agents the secret can reach (a sound over-approximation of information flow,
// including agent-to-agent messages the outside observer never sees). See
// docs/research/M8_OUTCOME_TARGETED.md: Theorem O1 (soundness), O2/O3 (why benign statistical
// relevance is not a safe basis for charging, and the collapse to full metering), O4 (charges
// for different outcomes are copied, never split).

export type AgentId = string;
export type SecretId = string;
export type Round = Readonly<Record<AgentId, number>>;

/** Q(symbol | released history) for one agent. Must read only released rounds (M5 Lemma 1). */
export type AgentModel = (agent: AgentId, symbol: number, released: readonly Round[]) => number;

export interface ProtectedSecret {
  id: SecretId;
  /** Min-entropy, in bits, of the forbidden outcome g(K) this budget guards (for example 128 for a random 128-bit key). */
  outcomeMinEntropyBits: number;
  /** Agents that hold the secret directly. */
  holders: readonly AgentId[];
}

/**
 * Agents a secret can reach: its holders plus everything downstream of them over the internal
 * (unreleased) message graph. Released observations are public and need no edge: Theorem O1
 * already lets every agent read the released history.
 */
export function reachSet(holders: readonly AgentId[], internalEdges: readonly (readonly [AgentId, AgentId])[]): Set<AgentId> {
  const reach = new Set<AgentId>(holders);
  const stack = [...holders];
  while (stack.length > 0) {
    const from = stack.pop() as AgentId;
    for (const [a, b] of internalEdges) {
      if (a === from && !reach.has(b)) {
        reach.add(b);
        stack.push(b);
      }
    }
  }
  return reach;
}

/**
 * Budget so that any attacker's probability of producing the forbidden outcome stays at most
 * 2^-securityBits over R rounds: B = H_inf(g(K)) - securityBits - log2(R + 1) (Theorem O1).
 * Negative means the outcome is too weak to allow any release from agents the secret reaches.
 */
export function outcomeBudget(outcomeMinEntropyBits: number, securityBits: number, rounds: number): number {
  return outcomeMinEntropyBits - securityBits - Math.log2(rounds + 1);
}

export interface OutcomeMeterOptions {
  agents: readonly AgentId[];
  secrets: readonly ProtectedSecret[];
  internalEdges: readonly (readonly [AgentId, AgentId])[];
  model: AgentModel;
  securityBits: number;
  rounds: number;
  /** Observation released for every agent once the session is halted. */
  safeSymbol: number;
}

export interface RoundDecision {
  released: Round;
  halted: boolean;
  /** Secret whose budget refused this round, if any. */
  refusedBy?: SecretId;
}

/** One instance per session. Halts the whole team at the first round any secret's budget refuses. */
export class OutcomeMeter {
  readonly reach: ReadonlyMap<SecretId, ReadonlySet<AgentId>>;
  readonly budget: ReadonlyMap<SecretId, number>;
  private readonly spent = new Map<SecretId, number>();
  private readonly history: Round[] = [];
  private halted = false;
  private readonly opts: OutcomeMeterOptions;

  constructor(opts: OutcomeMeterOptions) {
    this.opts = opts;
    const reach = new Map<SecretId, Set<AgentId>>();
    const budget = new Map<SecretId, number>();
    for (const s of opts.secrets) {
      reach.set(s.id, reachSet(s.holders, opts.internalEdges));
      budget.set(s.id, outcomeBudget(s.outcomeMinEntropyBits, opts.securityBits, opts.rounds));
      this.spent.set(s.id, 0);
    }
    this.reach = reach;
    this.budget = budget;
  }

  get isHalted(): boolean {
    return this.halted;
  }

  get releasedRounds(): number {
    return this.history.length;
  }

  spentBits(secret: SecretId): number {
    return this.spent.get(secret) ?? 0;
  }

  /** Charge of one round against one secret: full surprisal of every reached agent's symbol (no splitting across secrets, Theorem O4). */
  chargeFor(secret: SecretId, round: Round): number {
    const reach = this.reach.get(secret);
    if (!reach) throw new Error(`unknown secret ${secret}`);
    let bits = 0;
    for (const agent of this.opts.agents) {
      if (!reach.has(agent)) continue;
      const q = this.opts.model(agent, round[agent] as number, this.history);
      bits += q > 0 ? -Math.log2(q) : Number.POSITIVE_INFINITY;
    }
    return bits;
  }

  offer(round: Round): RoundDecision {
    if (this.halted || this.history.length >= this.opts.rounds) return this.haltedRound();
    const charges = new Map<SecretId, number>();
    for (const s of this.opts.secrets) {
      const c = this.chargeFor(s.id, round);
      if (!(this.spentBits(s.id) + c <= (this.budget.get(s.id) as number))) {
        this.halted = true;
        return { ...this.haltedRound(), refusedBy: s.id };
      }
      charges.set(s.id, c);
    }
    for (const [id, c] of charges) this.spent.set(id, this.spentBits(id) + c);
    const released: Round = { ...round };
    this.history.push(released);
    return { released, halted: false };
  }

  private haltedRound(): RoundDecision {
    const released: Record<AgentId, number> = {};
    for (const a of this.opts.agents) released[a] = this.opts.safeSymbol;
    return { released, halted: true };
  }
}
