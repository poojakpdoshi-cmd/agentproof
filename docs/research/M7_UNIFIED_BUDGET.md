# M7: One leakage budget for call choice, PASS and release timing

Status: one soundness theorem (U1), one approximate optimality theorem (U2: optimal up to
2^-a in completion and a + log2(R+1) bits), one asymptotic cost result for separate budgets with a
structural lemma (U3, U5), one robustness theorem (U4), one counterexample
(timeouts double-charged) and two refuted hypotheses. Exhaustive checks in
`test/unified-meter.test.ts` (7 tests); benchmark `benchmarks/unified-m7.ts`, results in
`m7-results-seed1337.md` and `-seed7.md` (seeds agree within 1.2 bits, except the wrong-model row, 9 bits). Code:
`src/guard/unified-meter.ts` (standalone, not yet wired into the firewall).

## 1. Question

M4 priced which call an agent makes, M5 the order of a team's calls (closed by lock-step), M6 the
release time of each lock-step round, and M6.5 showed that unbounded delays need timeouts, whose
PASS must then be charged to the choice meter. Each was given its own budget. Is one budget over the
joint observation (call or PASS, release bucket) better, by how much, and is it ever worse?

## 2. Model

- A session is R rounds. Round t releases one observation o_t = (call or PASS, release bucket)
  from a finite alphabet. The release bucket comes from a public grid; a round not ready by the
  timeout becomes PASS, released at the timeout. The observation map (grid, timeout) is fixed in
  this milestone; M6 chose it.
- Benign law P over full sessions o^R (any process, not necessarily i.i.d.).
- Attacker (A2 from M6): the colluding agents can force any observation sequence, including
  every benign one. Worst-case leakage = log2 |S|, S = set of output sequences the attacker can
  force. This upper bounds Shannon and min-entropy capacity of a deterministic channel.
- A meter uses a sequential model Q(o_t | o_<t), charges c_t = -log2 Q(o_t | o_<t) (real valued,
  no rounding), refuses the first observation that would take the total above B, and from then on
  the gateway emits a constant safe observation (PASS at the timeout) for the rest of the session.
- Rule from M5 (Lemma 1): Q may read only already released observations.

Competing hypotheses before proving anything:
- H-sep: separate budgets are as good as one; just add them up.
- H-strict: one joint budget is always strictly better.
- H-hedge (adopted as conjecture): a unified meter whose model hedges between "dimensions are
  independent" and a learned joint model gets the correlation gain when it exists and loses at most
  a constant number of bits when it does not.

## 3. Results

**Theorem U1 (soundness).** Any such meter has log2 |S| <= B + log2(R+1).

Proof. A prefix o^t is released only if sum of charges <= B, that is Q(o^t) >= 2^-B, where
Q(o^t) = prod_i Q(o_i | o_<i). For each fixed t, sum over o^t of Q(o^t) <= 1, so at most 2^B
prefixes of length t are released. Every output is a released prefix of some length t in 0..R
followed by the constant safe observation, so |S| <= (R+1) 2^B. If Q reads anything but the
released prefix, Q(o^t) is no longer a fixed function of o^t and the sum bound fails (M5 Lemma 1). []

Remark: the ceiling rounding used in M4 and M6 is not needed; it only made those meters charge more.
Checked: 30 random first-order models over 3 symbols, R = 5, all 243 attacker sequences each.

**Theorem U2 (the true-law meter is approximately optimal for a fixed observation map).** Let A be the set of
benign sessions some gateway lets finish without interruption, and suppose its worst-case leakage
is at most L bits. Then for every a >= 0 the meter with Q = P and B = L + a finishes benign sessions
with probability >= P(A) - 2^-a, with worst-case leakage <= L + a + log2(R+1).

Proof. Prefix probabilities only shrink, so with Q = P a benign session finishes iff
P(o^R) >= 2^-B. Every finished benign output can be forced by the attacker (A2), so |A| <= |S| <= 2^L.
Split A by whether P(o^R) >= 2^-(L+a): the heavy part has mass at most the meter's completion at
B = L + a, and the light part has at most 2^L elements of mass < 2^-(L+a) each, total < 2^-a. []

So U2 is an approximation, not exact optimality: no design with the same observation map beats one
budget over the true joint law by more than 2^-a in completion and a + log2(R+1) bits, and it needs
the true law P, which a deployed meter never has. A trained model Q != P pays the cross-entropy gap
(mean charge = entropy + KL per round). Checked: completion sets match {P >= 2^-B} exactly in 20
random cases; the 2^-a bound in 16 (L, a) pairs.

**Lemma U5 (separate budgets are no better than one budget with a product model).** Separate meters with models Q_i
on their own dimension and budgets B_i, halting together, finish only sessions that the unified
meter with the product model prod Q_i and budget sum B_i also finishes, and have the same worst-case
bound. (Each per-dimension constraint implies their sum.) Checked exhaustively on a 4-symbol case.
This says only that separate budgets never beat that one budget; it does not say by how much.

**Theorem U3 (what separate budgets cost, asymptotically).** Under a stationary ergodic benign process, a product
of per-dimension models has mean charge per round >= sum_i h(O_i), the sum of per-dimension entropy
rates, while the joint law needs only h(O). The gap is the total-correlation rate (Watanabe's total
correlation, per round), which is >= 0 and is 0 only when the dimensions are independent processes.
By U2 and the asymptotic equipartition property, for any L between R h(O) and R sum_i h(O_i),
benign completion tends to 1 for the joint meter and to 0 for separate budgets as R grows. This is
a limit statement with the true law; at finite R and with trained models the gap is measured, not
proved (section 4).

Proof sketch. -1/R log2 prod_i Q_i(o_i^R) tends to sum_i (h(O_i) + D_i) with D_i >= 0 the KL rates
(Shannon-McMillan-Breiman plus the cross-entropy identity); h(O) <= sum_i h(O_i) by subadditivity.
Combine with U2. []

**Counterexample (timeouts are charged twice).** With a timeout, PASS and the timeout bucket carry
the same event. A choice meter that charges PASS and a timing meter that charges the timeout bucket
both pay for it, so separate budgets waste I(call; bucket) bits per round, which is the full PASS
entropy H(PASS) when the timeout has its own release slot. One round with delay 1 or 3 (prob 1/2)
and timeout 2: joint charge 1 bit, separate charge 2 bits (checked in the tests). This qualifies
M6.5: charging PASS to the choice meter is sound but, done separately, overcharges.

**Theorem U4 (hedging).** Let M be the mixture sum_j w_j Q_j with weights updated by Bayes' rule
from the released history only. Then M(o^t) = sum_j w_j Q_j(o^t), so
-log2 M(o^R) <= min_j ( -log2 Q_j(o^R) + log2(1/w_j) ). With two models and equal weights the hedged
meter is never more than 1 bit per session worse than the better model, on every sequence, and U1
still holds because the weights read only released history.

Checked: 200 sequences across 10 random model pairs. This is the standard Bayesian mixture code
(universal coding); the use here is to make the unified meter safe against a wrong joint model.

## 4. Experiments (synthetic, seeds 1337 and 7)

100 rounds per session; calls read/search/fetch/llm on a fixed Markov plan; lognormal round delay
with per-call medians 2.5/7/16/24 ticks; release grid {2,4,6,9,13,19,27,40}; timeout 40 ticks.
Models trained on 2,000 benign sessions, tested on 2,000 others. Every design is held to the same
worst-case accounting, L = B + log2(R+1). The separate-budget split is tuned on the test sessions
themselves, which favours that baseline.

L needed for 95% of benign sessions to finish (bits/session, seed 1337; seed 7 within 1.2 bits except the wrong-model row):

| design | A: latency depends on call | B: independent latency, timeout 40 | C: independent, no timeout |
|---|---|---|---|
| separate budgets, best split | 520.0 | 508.0 | 500.1 |
| one budget, product model | 512.9 | 495.9 | 486.9 |
| one budget, joint model | **423.9** | **482.6** | 487.1 |
| one budget, hedged (joint + product) | 424.9 | 483.5 | 486.9 |
| one budget, wrong joint model | 1126.6 | - | - |
| one budget, hedged (wrong joint + product) | 513.9 | - | - |

- A: one hedged budget needs 18% fewer leaked bits than separate budgets for the same benign
  completion (0.93 bits per round saved). Of the 96-bit gap (seed 1337), pooling into one budget
  accounts for about 7 bits (separate 520.0 vs one budget with the product model 512.9) and
  modelling the dependence between call and latency for about 89 (512.9 vs 423.9). At L = 424, separate budgets finish 0% of benign sessions;
  the joint meter finishes 95%.
- B: even with latency independent of the call, the timeout ties PASS to the timeout bucket; the
  joint model saves 0.1 bits per round (I(call; bucket), less than H(PASS) because the 40-tick slot
  also holds on-time rounds).
- C: with no correlation at all, the joint model gains nothing (H-strict refuted), yet one budget
  still beats a split by 13-15 bits (about 3%): a split needs a safety margin in each budget, while one
  budget pools the fluctuations of both dimensions.
- A wrong joint model (latencies permuted across call types) needs 1,127 bits, more than twice the
  separate design (why H-strict without hedging is dangerous). Hedged, it costs 513.9, within 1 bit
  of the product model, as U4 promises.

## 5. Refuted and confirmed

- H-sep refuted on these workloads: separate budgets lose the dependence (about 88-89 bits in A,
  asymptotically the total correlation, U3) plus a pooling margin (about 7 bits in A, 13-15 in C).
- H-strict refuted: no gain when dimensions are independent (C), and a large loss with a wrong
  joint model.
- H-hedge confirmed in theory (U4, every sequence) and in all three workloads (within 1 bit).

What this means for AgentProof: run one meter for everything the observer sees, with a hedged
model, instead of one budget per channel. On correlated agent traffic it buys back most of the
availability that M4-M6 spent, at the same worst-case bound.

## 6. Novelty and prior art (light check, citations recalled, not re-verified this milestone)

- U1 is the Kraft counting argument already used in M4-M6. U2 is a most-likely-set argument in the
  style of Neyman-Pearson and typical sets (Cover and Thomas). U3 uses total correlation (Watanabe
  1960) and the AEP. U4 is a Bayesian mixture code from universal coding. None is new mathematics.
- Quantitative information flow already shows that leakage of composed channels is bounded by the
  sum (for example Kawamoto, Chatzikokolakis and Palamidessi, "Compositionality results for
  quantitative information flow", QEST 2014; not re-verified). That is the soundness half of
  separate budgets.
- Possibly new in framing (not found in light search): the availability side of composition for
  metered agent gateways, namely that per-channel budgets are sound but give up exactly the total
  correlation plus a pooling margin in benign completion; the approximate optimality of one true-law
  budget for a fixed observation map (U2); the double charge of timeouts as PASS; and hedging as the
  fix for a wrong joint model.

## 7. Limits

- Synthetic workload; models are trained on the same generator they are tested on (apart from the
  wrong-model row). Real agent traffic drifts; drift costs KL bits per round until the model adapts.
- One observation per round: the team's order channel is assumed closed by M5 lock-step, and the
  grid and timeout are fixed (latency was optimised in M6, not jointly here).
- The separate-budget baseline split was tuned on test data, which favours it.
- `MixtureModel` keeps weights per session; it must be reset per session (new instance).
- Not wired into the firewall. `npm run typecheck` and the full test suite were not run in this
  milestone because dependencies were not installed; the new test file runs on its own with Node 24.

## 8. Next deeper question

All seven milestones count bits about anything. The user's goal is to stop unauthorised outcomes.
Can a gateway charge only for bits that move the attacker toward a specific forbidden outcome (for
example recovering one protected key) and stay sound, or can the attacker always smuggle
outcome-relevant bits through observations the meter deems irrelevant? Conjecture to try to
falsify: outcome-relative metering is sound only when the protected secret's influence on every
observation is known to the gateway; otherwise it collapses to full-bit metering.
