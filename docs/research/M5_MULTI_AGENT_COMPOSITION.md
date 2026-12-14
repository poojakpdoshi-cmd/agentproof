# M5: Do per-agent leakage budgets compose across a team of agents?

Status: three theorems proved below, one conjecture refuted, one open question. All proofs are
counting arguments that can be checked by hand; small instances are also checked exhaustively in
`test/joint-meter.test.ts`. Benchmarks: `benchmarks/multi-agent-m5.ts`, results in
`docs/research/m5-results-seed1337.md` and `-seed7.md`.

## 1. Question

M4 (choice-capacity meter, draft PR #6) bounds what ONE agent can leak through which allowed calls
it makes: charge each executed call its surprisal under a trusted predictor, halt at B bits, and
the observer learns at most B + log2(T+1) bits. Real deployments run several agents (planner,
browser, coder) that share context and therefore share any secret. If each agent has its own
meter, is the team's leakage bounded by the sum of the per-agent bounds?

## 2. Model and definitions

- Agents 1..k. Agent i's executed call sequence is s_i over alphabet A, length at most T_i.
- Observation. The external observer (colluding servers, logs, a network vantage point) sees the
  merged released stream o = ((a_1, x_1), (a_2, x_2), ...): which agent made each call, and the
  call, in global order. Timing is out of scope (stated assumption A1).
- Attacker. All agents may collude and know the secret S (worst case). A strategy is any
  (possibly randomized, adaptive) choice of requests. The monitor is deterministic given requests.
- O = set of observations the monitored system can produce over all strategies.
- Leakage. Min-entropy leakage and Shannon mutual information I(S; o). For any channel with
  output set O, both are at most log2 |O| (for deterministic channels: Smith 2009; in general:
  min-capacity <= log2 of the number of outputs, Braun, Chatzikokolakis, Palamidessi 2009). So
  every bound below is a bound on |O|.
- Prefix-measurable predictor. A family q(. | o_<t) of probability distributions that depends only
  on the observation prefix and on constants fixed before the session (trusted plan, grants).

## 3. Competing hypotheses

- H-add (composition): leakage <= sum_i (B_i + log2(T_i+1)) for per-agent meters.
- H-order (non-composition): the interleaving order is an extra channel no per-agent meter sees.
- H-dest (partial composition): composition holds if no single observer sees more than one
  agent's calls. (True under A1 by the argument of Theorem 5, since each observer then sees a
  function of one s_i; it fails as soon as two agents share a destination or logs are merged.)

## 4. Results

**Lemma 1 (prefix-measurable metering).** Let a meter charge -log2 q(o_t | o_<t) for each released
event and halt before total charge exceeds B, with at most T events. If q is prefix-measurable,
then for each length n at most 2^B observations of length n are possible, so |O| <= (T+1) 2^B.

Proof. For fixed n, sum over all length-n sequences of prod_t q(o_t | o_<t) = 1 (chain rule).
Every admitted sequence has product >= 2^-B, so there are at most 2^B of them. Sum over n = 0..T. []

This is M4's argument; the new point is the exact admissible-information condition. The predictor
may read the released history (it is part of the observation) but nothing else the attacker
influences.

**Counterexample to dropping the condition (Lemma 1').** Let q put mass 1 on an unobserved
attacker-controlled value z_t (for instance "which agent has a call pending"). The attacker sets
z_t to the symbol it wants next, every sequence costs 0, and |O| = |A|^n. Checked exhaustively
(test "Lemma 1' negative control": 252 observations vs a bound of ~2^5.5). M4's poisoned-predictor
control is a special case. Consequence for implementations: a scheduler or meter must not use
pending-queue state, tool output or inter-agent messages as predictor input.

**Theorem 2 (per-agent budgets do not compose; refutes H-add).** Give each agent a per-agent meter
whose predictor puts probability 1 on a fixed plan of length n. Each agent's own leakage bound is
B_i + log2(n+1) for any B_i >= 0, yet the team can produce every interleaving of the k plans, so

  |O| >= multinomial(kn; n, ..., n),  i.e. leakage >= log2 (kn)! / (n!)^k  ~  kn log2 k - O(k log n).

For k = 2 this is log2 C(2n, n) >= 2n - log2(2n+1), which grows linearly in n while the sum of
per-agent bounds grows like 2 log2 n. The gap is unbounded.

Proof. Each agent's executed sequence is its plan, with probability 1 under its own predictor, so
no per-agent meter ever charges or halts. Distinct interleavings give distinct observations
because the observation records which agent made each call. []

Checked exhaustively for k = 2, n = 8 (12,870 observations, 13.7 bits, vs 8.3 bits promised).

**Theorem 3 (exact price of free interleaving).** With per-agent meters (prefix-measurable in
the agent's own history) and free interleaving,

  |O| <= prod_i (T_i+1) 2^{B_i}  *  multinomial(T_1 + ... + T_k; T_1, ..., T_k).

Proof. An observation is in bijection with (s_1, ..., s_k, w) where w is the agent-label word.
Each s_i ranges over at most (T_i+1) 2^{B_i} values (Lemma 1 per agent). Given the lengths n_i,
w ranges over multinomial(n; n_1..n_k) words, and the multinomial is monotone in each n_i
(raising n_i by one multiplies it by (n+1)/(n_i+1) >= 1), so it is at most the value at n_i = T_i. []

Theorem 2 shows the multinomial factor is attained, so the bound is tight up to the length factors.

**Theorem 4 (joint meter).** One meter over the merged alphabet [k] x A, charging
-log2 q_sched(a_t | o_<t) - log2 p_{a_t}(x_t | own history), with prefix-measurable q_sched,
gives |O| <= (T+1) 2^B for the whole team. Proof: Lemma 1 on the merged alphabet; the product of
the two conditionals is a prefix-measurable distribution over [k] x A. []

**Theorem 5 (lock-step release restores additive composition).** Release calls in rounds: round r
goes out once every still-active agent has submitted its r-th item (a call, PASS, or DONE), in
fixed agent order; PASS is never released. Then the released stream is a deterministic function of
(s_1, ..., s_k) (PASS/DONE included), independent of arrival order, so

  leakage <= sum_i (B_i + log2(T_i+1))     (PASS and DONE counted as actions in each agent's meter).

Proof. By induction on rounds, the content and order of round r depend only on the r-th items of
the agents active at round r, and activity depends only on where DONE occurs in each s_i. []
Checked exhaustively on all arrival orders for 25 sequence pairs.

**Proposition 6 (metering the schedule is the wrong tool).** If benign teams interleave with
entropy h bits per event under every trusted schedule predictor, the expected charge of a benign
session is at least h per event (cross-entropy >= entropy), so a joint meter that rarely
interrupts benign sessions needs B >= roughly h * kn, which on our benign model is already larger
than log2 multinomial: it admits every interleaving and provides no protection. Lock-step removes
the channel instead of pricing it. Principle: **canonicalize observables that carry no task
meaning; meter only observables that do.** (Close to traffic shaping and deterministic scheduling;
see section 6.)

## 5. Experiments (synthetic, seeded; seeds 1337 and 7 gave the same leakage numbers)

Attack: every agent follows its plan exactly; the secret is unranked into the interleaving and
ranked back by the observer (200/200 secrets recovered exactly in every row).

| k | n | per-agent analysis promises (B_i=16) | interleaving attack (bits) | lock-step (bits) | lock-step makespan cost |
|---|---|---|---|---|---|
| 2 | 12 | 39.4 | 21.4 | 0 | +24% |
| 2 | 24 | 41.3 | 44.9 | 0 | +25-26% |
| 3 | 12 | 59.1 | 51.6 | 0 | +37-39% |
| 4 | 12 | 78.8 | 87.6 | 0 | +46-48% |

The interleaving channel alone exceeds the per-agent promise at k=4, n=12 and k=2, n=24, before the
attacker uses any per-agent channel at all. Call caps and the allowlist leak the same.

Joint meter calibrated to about 5% benign interruptions (budget searched on 400 sessions, measured
on 2,000; some rows land at 5.4-6.9%): budgets of 58-208 bits were needed and in every row the
attacker kept the FULL interleaving capacity (exact DP count), for every schedule predictor tried
(rho = 1/k, 0.5, 0.8). This is Proposition 6 observed.

## 6. Novelty and closest prior art (light search only; treat "new" as "not found yet")

- Non-composition of secure components is classic: McCullough 1987 (hook-up property), Mantel
  2002 (composition of secure systems). Scheduler/interleaving as a covert channel and
  determinism as the fix: Smith and Volpano 1998 (multi-threaded information flow), Zdancewic and
  Myers 2003 (observational determinism), Aviram et al. 2010 (Determinator), Li, Gao and Reiter
  (StopWatch). Leakage <= log2 #observations: Koepf and Basin 2007, Smith 2009, Braun et al. 2009.
  Predictive mitigation with a budget: Askarov, Zhang and Myers 2010.
- Agent side: SNOOP (arXiv 2611.27046, verified) shows the single-agent choice channel with an
  empirical defense; Rippin et al. (NeurIPS 2026) show multi-agent tool-use steganography with no
  defense or bound.
- What appears new here: the quantitative statement for metered multi-agent tool calls (exact
  multinomial gap, tightness), the admissible-information condition for predictors as a single
  rule covering M4's poisoned predictor and scheduler state, the measured failure of joint
  metering on benign interleavings, and lock-step release as a proven composition fix for
  AgentProof. None of the theorems is deep mathematics; the value is the precise statement and the
  engineering consequence.

## 7. Limits

- A1: timing is out of scope. Lock-step release times still reveal the slowest agent per round.
- Lock-step costs 24-48% makespan in our benign model and can deadlock if agent A's r-th call needs
  agent B's r-th result; agents must PASS a round instead (charged as an action).
- Benign model is synthetic (exponential latencies, heterogeneous means).
- Bounds are per session; across sessions they add up, and session start order is again an
  interleaving channel unless sessions are also released canonically.
- Not wired into the firewall or the MCP proxy yet; M4's meter is not on main, so this module
  carries its own minimal predictor types.

## 8. Next deeper question

Leakage-latency frontier with timing in scope: for k agents and a release policy that never
interrupts benign sessions, what is the minimum makespan overhead needed to keep total leakage
(order plus timing) under L bits? Conjecture: bucketed lock-step (Askarov-style epochs per round)
is within a constant factor of optimal.
