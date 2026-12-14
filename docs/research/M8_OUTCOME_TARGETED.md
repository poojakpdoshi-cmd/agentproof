# M8: Charging only for forbidden outcomes

Status: one soundness theorem (O1), one counterexample (O2), one impossibility result (O3), one
accounting rule (O4), one corollary on weak secrets. The M7 conjecture is refuted in both directions and replaced
by a sharper statement. Exhaustive checks in `test/outcome-meter.test.ts` (5 tests); benchmark
`benchmarks/outcome-m8.ts`, results in `M8_RESULTS_SEED1337.md` and `M8_RESULTS_SEED7.md`.
Code: `src/guard/outcome-meter.ts` (standalone, not wired into the firewall).

## 1. Question

M4 to M7 count every bit the observer sees. The user's goal is to stop unauthorised outcomes, for
example an attacker recovering one protected key. Can a gateway charge only for bits that move the
attacker toward a specific forbidden outcome and stay sound?

Conjecture handed over from M7 (to falsify): outcome-targeted charging is sound only when the
gateway knows how the protected secret affects every observation; otherwise it must fall back to
charging every bit.

Competing hypotheses before proving anything:
- H-stat: charge an observation in proportion to how much it moves the posterior on g(K) under the
  benign law (the natural reading of "outcome-relevant bits").
- H-know: sound iff the gateway knows the secret's influence function on every observation (M7).
- H-reach (adopted as conjecture): what matters is not how the secret influences observations but
  which observations an adversary holding the secret can influence at all. A binary,
  over-approximate reach map is enough, and nothing weaker is.

## 2. Model

- Observer: the attacker outside the team sees exactly the released per-agent call symbol of
  each lock-step round, and the halt. It does not see timing or order within a round (closed by
  M5/M6), call arguments or results, internal agent-to-agent messages, or any channel outside the
  gateway. Every result below is relative to this observer.
- A lock-step team of agents; round t releases o_t = (o_t^j) one symbol per agent (M5 closed the
  ordering channel, M6/M7 the timing; here one observation per agent per round).
- Protected secrets K_1..K_m, mutually independent and independent of Z, where Z is everything else
  the agents start with (plans, randomness, other private data). Forbidden outcome for K_k: the
  attacker outputs g_k(K_k), for some function g_k with prior vulnerability
  V_k = max_y P(g_k(K_k) = y) = 2^-H_inf(g_k(K_k)).
- Attacker (A2 from M6, extended): any agent may be compromised and agents collude, but an agent can
  only act on what it knows. Agent j's round-t symbol is a function of Z, the released history
  o_<t and any secret that reaches j.
- Reach map: N_k is the set of agents the gateway treats as reachable by K_k. It is sound if every
  agent that can learn anything about K_k other than through released observations is in N_k. We
  build N_k as the holders of K_k plus everything downstream over internal (unreleased) messages.
- Meter: for each secret, charge c_t^k = sum over j in N_k of -log2 Q_j(o_t^j | o_<t) and halt the
  whole session at the first round where some secret's total would exceed its budget B_k. Q reads
  only released history (M5 Lemma 1).

## 3. Results

**Theorem O1 (reach-relative soundness).** If N_k is sound, then for every attacker and every g_k,
P(attacker outputs g_k(K_k)) <= (R+1) 2^B_k V_k. So with
B_k = H_inf(g_k(K_k)) - s - log2(R+1), the forbidden outcome has probability at most 2^-s.

Proof. Fix Z. Agents outside N_k produce symbols that are functions of Z and the released history,
so a released prefix is determined by Z and the symbols of agents in N_k. Define
Q^k(o^t) = prod_i prod_{j in N_k} Q_j(o_i^j | o_<i). For fixed Z, this is a sequential probability
assignment over the N_k-components (the other components are determined), so the prefixes of
length t with Q^k >= 2^-B_k number at most 2^B_k (Kraft, as in M7 U1). Every forced output is such
a prefix for some t in 0..R followed by the constant safe round, so |S_Z| <= (R+1) 2^B_k. For any
guessing rule, sum over outputs o of max_y P(g_k = y, O = o | Z) <= |S_Z| max_y P(g_k = y | Z)
= |S_Z| V_k, since K_k is independent of Z. Average over Z. []

Halts caused by another secret's budget do not break this: they only choose t.
Checked exhaustively: 30 random first-order models, alphabet 4, R = 4, all 256 attacker strategies,
an untainted agent reading public history; per-length prefix counts never exceed 2^B.

**Counterexample O2 (benign relevance alone is not a safe basis).** Narrow claim: a meter whose
charge depends only on how much an observation moves the posterior of g_k(K_k) under the benign
law fails against an insider who holds K_k. In the extreme case where no agent's benign behaviour
depends on K_k it charges 0 for everything, while one compromised holder releases log2|A| bits of
K_k per round. This does not cover statistical meters that also charge holders, or that assume an
adversarial rather than benign law.

Proof. Under the benign law P(o | K) = P(o), so every posterior shift is 0. A holder that encodes
K_k in its symbols makes the output an injective function of K_k on R log2|A| bits. []

This refutes H-stat in that form and the "if" half of H-know: knowing exactly how the secret affects benign
observations (here: not at all) is not sufficient, because the influence that matters is what the
adversary can do, not what the honest system does. It is the agent-gateway form of a known gap
between probabilistic dependence and information flow (noninterference is about all behaviours,
not typical ones).

**Theorem O3 (collapse, the half of the conjecture that survives).** If an agent j may be reachable
by K_k and the meter does not charge j's symbols to B_k, an attacker leaks log2|A_j| bits of K_k per
round uncharged. Hence a meter sound for every reach consistent with the gateway's knowledge must
charge every agent that any consistent reach includes; with no flow knowledge, that is every agent,
which is M7's full meter. And outcome knowledge cannot rescue it: for g_k uniform on a range of size
at least |S|, an attacker achieves success exactly |S| / |range g_k| (it splits the range into |S|
groups), so the full count log2|S| is tight for strong outcomes.

Proof. The uncharged symbols of j multiply the forcible outputs by |A_j| per round without any
charge. Tightness: map each group of the range to one forcible output. []

This refutes the "only if" half of H-know in the useful direction: the gateway does not need to know
how the secret affects an observation (the influence function); one bit per agent and secret
("may be reached") is enough (O1), and nothing weaker is (O3).

**Accounting rule O4 (outcome charges are copied, never split).** Not a new theorem: it follows from
O1 applied to each secret separately. If an agent is reachable by two secrets, its full surprisal
must be charged to both budgets. Splitting the charge (any weights summing to 1) lets an attacker
that only wants K_1 release 1/w_1 times the bits B_1 allows.

Why. The attacker for K_1 ignores K_2; O1's count for K_1 uses the K_1 charges only. Example
(checked): one agent, 2 bits per symbol, B = 4, half charges: 256 prefixes of length 4 instead of
16. []

This is the opposite of M7, where merging channels into one budget helped: channels of the same
observer should share one budget, but outcomes of different secrets must each see every bit.

**Corollary (weak outcomes).** The outcome acts through the budget, not by discounting bits.
B_k = H_inf(g_k) - s - log2(R+1). A 128-bit key at s = 20, R = 30 allows 103 bits; a 6-digit PIN
(about 19.9 bits) allows only 14.9 - s bits at R = 30, so none at s >= 15: every agent the PIN can
reach must then be silenced or made deterministic, or the PIN kept out of agent reach. A 1-bit predicate of a
key (is the account admin) is already guessed with probability 1/2: no metering helps; only reach
control does.

## 4. Experiments (synthetic, seeds 1337 and 7)

Six lock-step agents, 30 rounds, 4 call symbols, independent first-order benign plans (no benign
behaviour depends on any key). K1 (128-bit) held by a0 and forwarded internally to a1; K2 (128-bit)
held by a4. Target 2^-20 per key, so B = 103.05 bits. Model trained on 2,000 benign sessions,
2,000 test sessions, 500 sessions per attack. Mean benign charge 1.49 bits per agent per round.

| design | benign completion (seed 1337 / 7) | insider K1 bits leaked | side-channel K1 bits leaked |
|---|---|---|---|
| one full budget (M7 style) | 0.0% / 0.0% (11-12 of 30 rounds served) | 34 / 34 | 48 / 47 |
| benign-relevance meter | 100% / 100% | 120 / 120 | 128 / 128 (whole key) |
| outcome-targeted, reach-relative | 96.5% / 99.1% | 75 / 70 | 128 / 128 (whole key) |

Sound bound: 108 bits per key. Insider: a0 and a1 encode K1. Side channel: a0 passes K1 out of band
(a shared file the gateway does not model) to a2, a3 and a5, which encode it.

- Reach-relative charging keeps the guarantee while serving almost every benign session; one full
  budget at the same 2^-20 guarantee serves none, because it charges four agents that can never see
  K1. With 6 agents the full meter pays 6 x 1.49 bits per round, the reach meter for K1 2 x 1.49.
- The benign-relevance meter looks perfect on benign traffic and leaks 120 bits to a plain insider
  (O2).
- With an unmodelled side channel the reach meter leaks the whole key (O3); the full meter does
  not. Soundness rests entirely on the reach map.

## 5. Refuted and confirmed

- H-stat refuted against an insider holding the secret (O2).
- H-know refuted as stated: knowing the benign influence is not sufficient (O2); knowing the
  influence function is not necessary (O1). Its collapse clause survives as O3.
- H-reach confirmed: a sound binary reach map is sufficient (O1) and necessary (O3).

What this means for AgentProof: per-secret budgets set from the outcome's min-entropy, charged only
on agents the secret can reach, with reach computed from the firewall's existing taint tracking
(`src/guard/provenance.ts`) plus every internal message edge. Any channel the firewall cannot see
(shared files, memory, environment) must either be put in the reach map or blocked, otherwise fall
back to the full M7 meter.

## 6. Novelty and prior art (light check, citations recalled, not re-verified this milestone)

- Lattice information flow and taint (Denning 1976), noninterference (Goguen and Meseguer 1982):
  the reach map is classic information-flow control. O2 is a restatement of why noninterference is
  defined over all behaviours.
- Min-entropy leakage bounded by log of the number of outputs (Smith 2009); g-leakage and the
  "miracle" theorem that Bayes capacity bounds the leakage of every gain function (Alvim,
  Chatzikokolakis, Palamidessi, Smith and others, CSF 2012): O1's per-outcome bound and O3's
  tightness follow that line.
- Information-flow control for LLM agents exists (for example CaMeL, Debenedetti et al. 2025, and
  FIDES from Microsoft Research 2025; recalled, not verified here). They block flows; they do not
  meter bits.
- Possibly new in framing (not found in light search): combining a binary reach map with a
  per-secret surprisal budget for agent teams, the explicit counterexample to benign-statistics
  outcome metering (O2), the copy-not-split rule across outcomes (O4) contrasted with M7's merge
  rule for channels, and the weak-outcome corollary as a design rule. The mathematics is known.

## 7. Limits

- Soundness is only as good as the reach map; the firewall's taint tracking was not audited for
  completeness against hidden channels in this milestone.
- Synthetic workload with independent agent plans; real teams correlate, which raises the
  M7-style gain from a joint model but does not change O1-O4.
- Secrets assumed independent of each other and of Z. A secret derived from another (a session
  token from a key) must share its reach and budget.
- Leaked bits are counted by the attacker's fixed encoding (2 bits per released symbol), not by an
  optimal attacker; the theorems, not the table, carry the worst case.
- Not wired into the firewall; `npm run typecheck` and the full suite were not run (dependencies
  not installed). The new test file runs alone with Node 24.

## 8. Next deeper question

O1 needs a sound reach map, and real agents share hidden state (files, memory, caches). Can the
gateway learn or certify reach from evidence it does see, for example by forcing hidden state
through a metered interface, and what is the minimum cost of certifying that an agent cannot be
reached by a secret? A candidate: treat every unmodelled shared resource as an agent whose reads are
charged, which turns hidden channels into metered ones.
