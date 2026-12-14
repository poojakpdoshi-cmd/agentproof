# M6: How much slowdown does it cost to cap a team's timing leakage?

Status: one lower bound proved (Theorem M6.1), one structural lemma proved (M6.2), one upper bound
proved (M6.3), one asymptotic match (Corollary M6.4), two counterexamples (M6.5, M6.6). Small
cases checked exhaustively in `test/timing-gateway.test.ts`; benchmark in
`benchmarks/timing-m6.ts`, results in `m6-results-seed1337.md` and `-seed7.md`.

## 1. Question

M5 (draft PR #7) closed the call-ORDER channel of an agent team with lock-step release, but left
timing out of scope. Lock-step still releases each round when the slowest agent is ready, so the
colluding agents can encode a secret in how long each round takes. Question: for a timing budget
of L bits per session, what is the least slowdown any release policy can achieve, and how close
can a buildable gateway get?

## 2. Model

- Rounds r = 1..R (M5 lock-step). X_r = ticks from round start until every agent's item is ready,
  X_r in {1..D}. The gateway releases the round at offset Y_r >= X_r (no timeouts; see M6.5).
- Benign delays: X_1..X_R i.i.d. with pmf p (assumption A1, independence; see M6.6).
- Observer: sees every release time at tick resolution, so it sees Y^R = (Y_1..Y_R).
- Attacker: colluding agents choose any X_r in {1..D} (A2: they can stall, and can be as fast as
  benign). The secret may be fully known to them.
- Gateway: deterministic and causal, Y_r = g_r(X_1..X_r) (may remember past delays, not only
  past releases). Cost = benign mean offset c = E[sum Y_r]/R; slowdown = c / E[X] - 1.
- Leakage: worst case log2 |S|, S = set of release vectors the attacker can force; this upper
  bounds Shannon and min-entropy capacity of a deterministic channel (as in M4/M5).
- phi(c) = min H(g(X)) over deterministic g with g(x) >= x and E g(X) <= c; phi-hat its lower
  convex envelope (non-increasing, convex).

Competing hypotheses before proving anything:
- T-lin: a fixed slowdown per bit (bucketing-style, cost linear in log m per round).
- T-log: predictive (doubling) mitigation makes leakage O(log^2) at small slowdown, so the price
  is negligible.
- T-ent (adopted conjecture): the least slowdown at L bits is set by an entropy-cost frontier of
  one round, R * phi-hat(c) ~ L, and a metered gateway can reach it worst case, not only on average.

## 3. Results

**Theorem M6.1 (floor).** Under A1, A2, every deterministic causal no-timeout gateway with benign
mean offset c satisfies log2 |S| >= H(Y^R) >= R * phi-hat(c).

Proof. H(Y^R) = sum_r H(Y_r | Y^{r-1}). Y^{r-1} is a function of X^{r-1}, so conditioning on
X^{r-1} as well can only lower entropy: H(Y_r | Y^{r-1}) >= H(Y_r | X^{r-1}). For a fixed past
x^{r-1}, Y_r = g_r(x^{r-1}, X_r) is a valid map of X_r, which is independent of the past (A1), so
H(Y_r | X^{r-1} = x^{r-1}) >= phi(c_r(x^{r-1})) >= phi-hat(c_r(x^{r-1})), with c_r the conditional
mean offset. Jensen (phi-hat convex) gives H(Y_r | X^{r-1}) >= phi-hat(E c_r), and once more over r
gives H(Y^R) >= R phi-hat(c). Under A2 the attacker can feed benign-distributed delays, so the set
of forceable outputs contains the support of Y^R, and log2|S| >= H(Y^R). []

Checked: 300 random causal gateways with arbitrary memory (D=4, R=3), exact enumeration.

**Lemma M6.2 (interval quantizers suffice).** For every lambda >= 0, every minimiser of
H(g(X)) + lambda E g(X) over valid deterministic maps is an interval quantizer
q_G(x) = min{g in G : g >= x} (on points of positive mass). Hence phi-hat equals the convex hull of
interval quantizers, which a dynamic programme computes exactly in O(D^2) per lambda.

Proof. Suppose a minimiser g has image points a < b, a point x of positive mass mapped to b with
x <= a, and a point x'' of positive mass mapped to a. (Every inversion u < v, g(u) > g(v), is such
a case.) Consider
moving the mass of x from b to a (valid since x <= a) or the mass of x'' from a to b (valid since
x'' <= a < b). The original distribution lies strictly between these two on a line in the
probability simplex; entropy is strictly concave on that line and the cost is linear, so the
Lagrangian at the original point is strictly larger than at one of the two endpoints, which
contradicts minimality. So in a minimiser every x is mapped to the smallest image point >= x. []

Checked: all valid maps for 40 random pmfs with D = 5 and 6, nine values of lambda each (360
checks): every brute-force minimiser is an interval quantizer and the DP matches the brute force.

**Theorem M6.3 (metered gateway, worst case).** Quantize with grid G, charge each release
ceil-rounded -log2 P(q_G(X) = y) under the public benign law (or, rate-matched, under a grid
chosen from the released prefix only), and once a release would push the total over B, release
at D for the rest of the session (safe mode). Then log2 |S| <= B + log2(R+1).

Proof. M5 Lemma 1 (Kraft count): the charges come from a prefix-measurable distribution, rounding
up keeps the Kraft sum <= 1, so at most 2^B prefixes stay within budget for each halting length;
after the halt the output is the constant D. Strings with a within-budget prefix of length t
followed by D^(R-t): at most (R+1) 2^B. []

Checked: exact distinct-schedule counts for 20 random cases, both gateway variants.

**Corollary M6.4 (frontier).** With B = R(H(q_G(X)) + eps), the charge per round has finite
variance, so by Chebyshev benign sessions hit safe mode with probability O(1/(R eps^2)); time
sharing two frontier grids in a fixed public pattern reaches any hull point. So under A1, A2 the
least worst-case timing leakage at mean offset c is R phi-hat(c) + o(R): the conjecture T-ent holds
asymptotically, and the metered gateway is asymptotically optimal among no-timeout gateways.

**Counterexample M6.5 (timeouts are mandatory with unbounded delays).** If the benign delay has
unbounded support and A2 holds, every no-timeout gateway has infinite capacity: a finite S has a
largest offset M, and the attacker can make X_r > M, which forces Y_r > M. A timeout turns the late
item into a PASS, which moves the leak from timing into call choice; it is then safe only if the
PASS is charged by the M4/M5 choice meter (M5 Lemma 1': an uncharged PASS is a free channel).

**Counterexample M6.6 (the floor needs independence).** If delays are fixed for a whole session
(X_r = X_1), releasing when ready gives H(Y^R) = H(X) = 2 bits for uniform X on {1..4}, below
R phi-hat(E X) for R = 4 (checked in the tests). Correlated benign delays let a gateway beat the
per-round floor; the bound then needs conditional entropies (open).

## 4. Experiments (synthetic, seeds 1337 and 7 agree to within 2.6 points)

3 agents in lock-step, 200 rounds, per-agent think time lognormal (median 8 ticks), tick 50 ms,
cap 40 ticks; benign round delay entropy 4.57 bits. Leakage = exact count of forceable schedules.

| budget L (bits/session) | floor (Thm M6.1) | best M6 gateway | bucketing | doubling (simplified) |
|---|---|---|---|---|
| 8 | 162% | 173% | 174% (constant-time) | 168% |
| 32 | 128% | 136-138% | 174% (constant-time) | 163% |
| 64 | 90% | 104-106% | 174% (constant-time) | 163% |
| 128 | 59% | 65% | 174% (constant-time) | 163% |
| 256 | 31% | 34% | 56% | 163% |

Release-when-ready leaks 1,064 bits per session. Slowdowns are relative to lock-step release when
ready (M5's +24-48% for order is a separate cost). The simplified doubling policy never lowers its
quantum, so it locks at the cap early; the full Askarov-Zhang-Myers scheme with epochs would do
better, and this row should not be read as a verdict on it.

What this means for AgentProof: on this workload, capping timing leakage below about 1 bit per
round costs at least 59% extra latency whatever the design. Tight caps are only affordable when
coupled with timeouts charged to the choice meter, or when the observer's clock is coarse.

## 5. Novelty and prior art (light check, citations recalled, not re-verified this milestone)

- The floor is an instance of causal (zero-delay) source coding: Neuhoff and Gilbert, "Causal
  source codes", IEEE Trans. Inf. Theory 1982, show time-sharing of scalar quantizers is optimal
  for memoryless sources. M6.1-M6.2 are that result with a one-sided cost (release never before
  ready). Not new as mathematics.
- Bucketing: Koepf and Duermuth, CSF 2009. Predictive mitigation and the O(log^2) leakage bound:
  Askarov, Zhang and Myers, CCS 2010. Timing channels through queues with delay-capacity
  trade-offs: Giles and Hajek, IEEE Trans. IT 2002.
- What may be new in framing (not found in light search): treating release timing of a
  lock-stepped AI-agent team as causal one-sided quantization; reaching the average-case frontier
  in the WORST case by metering surprisal and halting into a constant-time safe mode (M6.3/M6.4);
  and one budget that adds up choice (M4), order (M5) and timing (M6).

## 6. Limits

- Synthetic delays; real agent latency is correlated (M6.6) and drifts.
- No timeouts in the model; their quantitative trade-off with the choice meter is open.
- Gateway has a tick clock; the observer is assumed to see ticks exactly.
- Finite-R gap to the floor is 3-14 points; safe-mode rates are high at small budgets.
- Not wired into the firewall; standalone module and benchmark.

## 7. Next deeper question

With timeouts allowed and PASS charged to the choice meter, what is the joint frontier between
latency, timing leakage and benign interruption rate, and does one combined meter over
(call, PASS, release bucket) dominate separate budgets?
