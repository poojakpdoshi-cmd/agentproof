# M16: Reach versus release

Status: two levers measured per secret on common random draws (every row uses the same 1000
sessions). Releasing a reached agent's calls coarser, charged by a filtered class code, is sound
(Theorem K1) and is the strong lever. Cutting the fixed a0-a1 link into metered typed messages,
which M15 proposed, is sound (W2) but loses at this traffic's message rate; it only pays when the
holder rarely messages the cut agent. Two ways to coarsen unsoundly are shown to leak (C2, C3).
Exhaustive checks in `test/reach-release.test.ts` (6 tests; 50 pass with M9-M15's tests, Node 24).
Benchmark `benchmarks/text-m16.ts`, results in `M16_RESULTS_SEED7.md` and `M16_RESULTS_SEED1337.md`.
Code: `src/guard/reach-release.ts` (accounting only; gateways unchanged). Simulated: no real LLM,
no paid API.

## 1. Question and hypotheses

After M15, K1 pays about 85 bits for the calls of a0 and a1, K2 about 45 for a4's, and both are at
their entropy floor. Only changing what outsiders see can cut them. Two options, stated before
measuring:

- H-cut (from M15): replacing the fixed a0-a1 link with metered typed messages takes a1 out of K1's
  reach, saving a1's ~43 bits of calls for less than that in message charge.
- H-coarse: releasing each reached agent's call as a class (partition fixed in advance from benign
  traces) cuts the charge by about H(call | class) per round, with the bound intact, if the class
  code conditions on released classes only.
- H-adaptive (expected to fail): a reached agent may pick, per round, how coarsely to release.

## 2. Theorems and counterexamples (exhaustive, small)

**K1 (filtered class code is sound).** Charge -log2 P(c_t | c_1..c_{t-1}), where P filters the
trained fine call kernel over the unreleased fine symbol. It is a normalized distribution over the
next class and depends on released classes only, so Kraft holds and at most (R+1) 2^B halt-annotated
outputs fit in B bits. Checked for every partition of 4 symbols (15 partitions), R = 6, B = 0..12:
Kraft sum = 1 to 1e-9, outputs never above the bound. The partition is picked per agent from 300
secret-independent benign traces (the D2 condition), before any session.

**C2 (conditioning on the hidden fine symbol leaks).** If the class code is priced from the agent's
actual previous fine call, which outsiders do not see, the agent steers: inside each class it picks
the symbol that makes its next class likely. Kernel with 0.95 "steer" mass, R = 8, B = 2: all 256
class sequences fit (bound 36). The filtered code on the same kernel stays within the bound.

**C3 (per-round choice of granularity leaks).** If the agent chooses each round between "a call
happened" (0 bits) and its fine symbol (0.15 bits for a likely one), uncharged, the choice is a free
bit per round: R = 8, B = 2 gives 256 outputs (bound 36). Charging the choice with a fixed normalized
model restores the bound. So granularity is fixed per agent before the session, or charged.

**W2 (the cut is sound only with the meter).** With the link replaced by metered typed messages, the
cut agent's released calls are a fixed function of charged values plus its own secret-independent
state, so they add no outputs: R = 5, B = 0..8, three different functions, never above the bound.
Without the meter (messages free, cut agent uncharged), 3^5 = 243 outputs at B = 0.

## 3. Results (seed 7 / seed 1337, completion = both secrets within B = 103.05)

Partitions chosen (seed 7): a0 3 classes 0012, 2 classes 0001; a1 0121 and 0111; a4 0012 and 0100.
Of each call's 1.7-2.0 bits (marginal), outsiders lose 0.4-0.7 bits at 3 classes and about 1.3 at 2 classes.

holder a4 messages a5:

| design | seed 7 | seed 1337 |
|---|---|---|
| keep link, fine calls (M15, re-run on these draws) | 83.8% | 85.2% |
| keep link, 3 classes for every reached agent | 95.3% | 97.3% |
| keep link, 2 classes | 99.9% | 99.9% |
| per-secret: coarsen only the secret that needs it (K2 to 3 classes) | 94.4% | 94.1% |
| cut link, fine calls | 45.0% | 41.0% |
| cut link, 3 classes | 74.7% | 70.7% |

a1 messages a2:

| design | seed 7 | seed 1337 |
|---|---|---|
| keep link, fine calls (M15) | 67.4% | 53.6% |
| keep link, 3 classes | 98.8% | 95.5% |
| per-secret (K1 to 3 classes, K2 fine) | 98.8% | 95.5% |
| cut link, fine calls | 51.8% | 46.3% |
| cut link, 3 classes | 77.6% | 70.5% |

Paired cut - keep (fine calls): -38.8 / -44.2 points (holder a4), -15.6 / -7.3 points (a1 -> a2),
standard errors 1.6-2.1. Detail kept also falls with the cut (77.7% -> 71.4%, seed 7), because
a0 -> a1 becomes a metered pair, which gets M12's narrow book.

**Why H-cut fails here.** Cutting removes a1's calls (43.6 bits) but adds a0's messages to a1 and
their answer slots: 56.9 + 3.7 = 60.6 bits (about 6.7 bits per send including the charged silent
rounds, at 30% of rounds). In the a1 -> a2 scenario it also frees a1's own messages (12.6 bits),
which narrows the loss but does not close it.

**When the cut pays (rate sweep, unpaired, 400 sessions).** K1 mean charge, keep vs cut:

| a0 -> a1 rate | keep (7 / 1337) | cut (7 / 1337) |
|---|---|---|
| 0.02 | 84.7 / 87.5 | 48.5 / 51.2 |
| 0.05 | 84.9 / 87.4 | 56.0 / 58.6 |
| 0.1 | 85.0 / 87.9 | 66.0 / 70.4 |
| 0.2 | 84.9 / 88.1 | 85.5 / 89.3 |
| 0.3 | 85.5 / 87.9 | 102.3 / 104.4 |

Break-even is near a 20% message rate. Rule per secret and per linked agent x: cut iff the expected
charge of the holder's metered messages to x (sends, silences, answer slots) is below x's call
charge plus x's own metered writes. Both sides are computable from benign traces before deploying.

## 4. Verdict on the hypotheses

- H-cut: **fails at this traffic** (30% message rate); holds below about 20%.
- H-coarse: **holds.** 3 classes lift completion to 95-99% in every scenario and seed; saving per
  agent over 30 rounds is 10-15 bits at 3 classes and 26-32 bits at 2 classes (seed 7).
- H-adaptive: **fails** (C3); the granularity must be fixed in advance or charged.
- A hidden-context coarse code is unsound (C2); the filter over released classes is required.

## 5. Prior art (light check, citations recalled, not re-verified)

- Coarsening an observable to reduce leakage is standard quantitative information flow (leakage of
  a deterministic coarsening can only fall); bucketing in timing-channel mitigation is the same idea.
- Pricing by a filtered hidden-Markov predictive is ordinary sequential coding of a function of a
  Markov chain.
- Possibly new in this setting: the per-secret reach-versus-release comparison inside an outcome
  budget, the measured break-even message rate, and the two small counterexamples (C2, C3) for
  coarsening inside a charged gateway.

## 6. Limits

- The utility cost of coarsening is only measured as bits withheld from outsiders. Whether a real
  tool call can be served when the outside only sees its class (for example, the fine choice resolved
  by an in-reach executor) is a deployment question this benchmark does not model.
- Synthetic first-order call traffic, independent parts, one fixed message mix; the break-even rate
  depends on the book and slot design.
- The rate sweep is not paired with the main tables. Typecheck not run (no node_modules installed).
  Not wired into the firewall.

## 7. Next deeper question

Coarsening is cheap in bits but its real cost is service: which calls still work when the outside
sees only a class? M17 should model call utility explicitly (each call has a fine part the outside
service needs with some probability), pick the partition per agent by bits saved per unit of utility
lost, and test whether an in-reach executor that resolves the fine part keeps the bound (it must not
release anything the class code did not charge).
