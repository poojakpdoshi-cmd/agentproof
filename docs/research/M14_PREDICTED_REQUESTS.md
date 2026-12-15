# M14: Ask only when a match is likely

Status: one soundness result (P1, a corollary of M13's R1 with a sharper condition), one
counterexample (P2), and a measured comparison with M13 on seeds 7 and 1337. Exhaustive checks in
`test/predicted-requests.test.ts` (4 tests; 39 pass with M9-M13's tests on Node 24); benchmark
`benchmarks/text-m14.ts`, results in `M14_RESULTS_SEED7.md` and `M14_RESULTS_SEED1337.md`. Code:
`src/guard/predicted-requests.ts` (ask policy, `PredictedRequester`) and a small change to
`src/guard/requested-detail.ts` (optional request label, optional per-label slot rates). No real LLM
or paid API is called; everything is simulated.

## 1. Question

In M13 a quarter of answer slots were declines (a request the writer cannot answer: a wrong guess,
or one-off detail that no template expresses), each charged about 2 bits for nothing. Can the reader
ask only when a match is likely, or say how sure it is so that an unsure decline is cheap, without
reopening M13's Q2 (a reached agent influencing whether or what is requested)?

Hypotheses before proving anything:
- H-skip: skipping unlikely requests cuts the charge and raises completion.
- H-public: the predictor must be public and secret-independent.
- H-label: letting the slot model depend on the reader's stated confidence is safe.

## 2. Model

M13's model, plus:
- Reader belief: a probability that some book template expresses the needed detail, and a
  posterior over templates. Here: with probability 0.9 the reader knows the template (pMatch = 1);
  otherwise its belief is the public prior P(T | kind), learned from the independent corpus, where
  the kind is the released base value of the message it got. The top prior template matches only
  14-19% of the time.
- Ask policy: request the posterior's top template iff pMatch = P(expressible) x P(top) >= threshold,
  and attach a label (here c1 if pMatch >= 0.5, else c0).
- Slot model: M13's, but the silence, decline and REJECT rates may depend on the request's label,
  learned on the corpus under the same policy.

## 3. Results

**Theorem P1 (predicted requests are sound).** Suppose
- P-a: whether to ask, which template, and the label are a function of the reader's view: what the
  gateway released to it, public parameters, and its own state, which is independent of the secret
  given released history (the reader is outside every reach, as in R1's Q-a); and
- P-b: the slot model is fixed by the request (template, label) and released history, with
  parameters learned from secret-independent data or from released history only;
and R1's Q-b and Q-c hold. Then P(attacker outputs g(K)) <= (R+1) 2^B for every attacker and every
confined extractor.
Proof. R1's proof uses only that at each round the set of open slots and each slot's alphabet and
model are functions of released history (after conditioning on the reader's randomness). Under P-a
the request, now a pair (template, label) or nothing, is such a function; under P-b so is the slot
model, and it is normalized over the slot alphabet plus silence for every label. R1's argument then
applies unchanged. []
Checked: 16 random trials, B = 0..5, random per-label rates, random reader beliefs (including no
request), a crash/late/steering extractor, every holder answer over 3 rounds: at most 25% of
(R+1) 2^B outputs.

So H-public is refuted as stated, in the useful direction: the predictor need not be
secret-independent. Anything the reader already received may feed it, including released values that
depend on the secret, because those were already charged and the bound conditions on released
history. What must not feed it is anything the reader did not receive.

**Counterexample P2 (request laundering).** An obvious engineering shortcut: when the reader is
unsure, a gateway-side helper fills the request from the writer's draft ("it is about to say T,
ask for T"). The request is still filed in the reader's name, so M13's check (requester = reader)
passes, but its template is now a function of the holder's unreleased state: Q2 again, log2 |book|
bits per request, uncharged. Checked: 4 zero-slot templates, R = 4, B = 1: 85 outputs > 10 (reader
view only: 4). Benchmark: the whole 128-bit key reaches a colluding reader for about 9 charged bits,
on both seeds. The same holds for any helper that reads reach-internal traffic (the writer's
outbox, its unmetered messages); that variant was not run separately. Consequence: Q-a is a
condition on where the request's content comes from, not on who files it. An identity check is not
enough.

**Observation L1 (labels make unsure declines cheap).** With a label, an unsure request (c0) declines
88% of the time, so its decline costs -log2 0.88, about 0.2 bits instead of 2. Labelling alone,
asking always, cuts slot bits per session by 17-23%; skipping unsure requests as well cuts them by
26-34%. H-label holds under P1.

## 4. Experiments (synthetic, seeds 7 and 1337)

M13's team, traffic, corpus and attacks; 1000 benign sessions per row, 200 per attack row. Holder a4
messages a5 (20% of rounds):

| design | completion (7 / 1337) | needed detail kept | declines among charged slots | slot bits per session |
|---|---|---|---|---|
| M12 pair-split, none metered | 77.8% / 78.0% | 61.4% / 61.1% | - | 0 |
| M13: always ask, random guess if unsure | 72.8% / 70.5% | 78.2% / 78.9% | 26.4% / 25.3% | 3.54 / 3.83 |
| M14: always ask, prior guess, labelled model | 70.9% / 70.1% | 78.4% / 79.5% | 26.1% / 25.0% | 2.93 / 2.96 |
| M14: ask if pMatch >= 0.5, M13 slot model | 72.3% / 72.6% | 78.2% / 78.7% | 5.1% / 4.9% | 3.01 / 3.01 |
| M14: ask if pMatch >= 0.5, policy-learned model | 73.5% / 72.1% | 79.2% / 78.5% | 4.8% / 5.3% | 2.62 / 2.52 |

a1 (holds K1 material) messages a2: slot bits per session 0.77 / 0.75 (M13) against 0.50 / 0.57
(best M14), detail kept about 81-83% in every request design, completion 55.5% / 40.4% (M13) against
55.5% / 40.1% (best M14).

Attacks under the best M14 design: Q1 sound 16.5 / 15.9 bits carried for 47.1 / 46.4 charged; Q2
refused (0 / 0); Q3 sound 17.6 / 17.3 carried for 44.0 / 41.9; P2 sound 0 carried; P2 with the draft
helper 128 carried (whole key) for 9.2 / 9.1 charged.

Findings:
- Skipping unlikely requests works as intended on the slots: declines fall from about a quarter of
  charged slots to about 5%, slot bits per session fall by about a third, and needed detail kept does
  not drop (the skipped requests almost never matched).
- H-skip is only half confirmed: completion moves by +0.7 to +1.6 points on the holder pair and not
  at all on the a1 pair, which is within run-to-run noise (about 1.4 points at 1000 sessions; designs
  are not paired on the same random draws). The reason is scale: slot bits are under 5% of a session's
  charge (86-98 bits); calls and reach entry use the rest. Declines were the biggest waste inside the
  request channel, not a big part of the budget.
- The slot model should be learned for the policy actually used: running the M14 policy with M13's
  model is still sound but charges confident answers -log2 0.69 instead of -log2 0.90.

## 5. Refuted and confirmed

- H-public refuted as stated (P1): the predictor must be a function of the reader's view, not
  secret-independent.
- H-label confirmed (P1, L1).
- H-skip confirmed for the request channel's own cost, not for completion (within noise).
- New negative result (P2): an identity check on who files a request does not enforce Q-a.

## 6. Prior art and what may be new (light check, citations recalled, not re-verified)

- Asking only when confident is selective prediction and abstention (Chow 1970; El-Yaniv and Wiener
  2010) and cost-aware active querying; nothing new there.
- Conditioning on released outputs is the standard adaptive-composition argument (as in M10's W1 and
  DP's adaptive query model).
- Influence over requests through a trusted intermediary is a confused-deputy pattern (Hardy 1988);
  "who" versus "where from" in declassification is discussed by Sabelfeld and Sands (2005).
- Possibly new, in this setting: stating the predictor condition as "function of the reader's view"
  (strictly weaker than secret-independent) with a proof inside the per-secret outcome budget; the
  request-laundering counterexample P2 against an identity-based Q-a check, with a measured
  whole-key leak; and the measured result that declines are a small share of the budget, so cutting
  them does not move completion. The mathematics is known.

## 7. Limits

- Synthetic beliefs: the reader either knows the template exactly or falls back to the public prior;
  real readers have graded confidence.
- Completion differences are within noise; a paired design (same random draws per design) would
  measure them better.
- P2 was run only with a draft-reading helper, not with a helper reading unmetered traffic.
- Not wired into the firewall. Typecheck not run (no node_modules installed). The new tests and
  M9-M13's tests (39) pass on Node 24.

## 8. Next deeper question

Since slot bits are only a few percent of the budget, the limit on completion is calls and reach
entry. Which of those is avoidable? A budget-optimal policy would ask when pMatch x (value of the
detail) exceeds the shadow price of a bit times the expected charge, but that only matters once the
budget is shared with something cheaper to cut. The higher-value next step is probably to measure,
per secret, how a session's charge splits across calls, entry, typed messages and slots, and attack
the largest share.
