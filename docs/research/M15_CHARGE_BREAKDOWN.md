# M15: Where each secret's charge goes, and the cheap cut

Status: a per-part breakdown of the charge on M14's best design, one sound cut (E1: price reach
entry with a pNever learned from benign traces), one counterexample (C1: free high-confidence
predictions), one soundness note (J1: a single joint model), and a test of each claim from the
reviewer (Dot). Exhaustive checks in `test/charge-breakdown.test.ts` (5 tests; 44 pass with
M9-M14's tests on Node 22). Benchmark `benchmarks/text-m15.ts`, results in `M15_RESULTS_SEED7.md`
and `M15_RESULTS_SEED1337.md`. Code: `FlowGateway.chargeParts()` in `src/guard/flow-gateway.ts`,
accounting only (every charge and decision is unchanged; M14's benchmark output is identical).
No real LLM or paid API is called; everything is simulated.

## 1. Question

M14 found that answer slots are under 5% of a session's charge. Which part blocks completions:
released calls of reached agents, reach entry, typed messages, or answer slots? Can it be cut without
breaking the (R+1) 2^B bound?

Hypotheses and reviewer claims, before measuring:
- H-calls (Dot's first bet): reprice calls using already-accounted history; that recovers the most.
- H-first-stop (Dot): attributing each halt to the first action that exhausts the budget ranks parts
  better than average spend.
- H-determined (Dot): an event the observer can already determine from its accounted history needs
  no extra charge; this can include an entry or call fixed by the gateway from that history.
- H-confident (Dot): a model that merely predicts an event with high confidence does not make it free.
- H-joint (Dot): charge -log2 W(transcript) with one normalized conditional model over the next
  observer-visible outcome, stopping included.

## 2. Breakdown (seed 7; seed 1337 agrees)

Mean bits per session, best M14 design, B = 103.05 per secret:

| scenario | secret | total | entry | calls | typed messages | answer slots |
|---|---|---|---|---|---|---|
| holder a4 messages a5 | K1 (a0, a1) | 89.0 | 4.0 | 84.9 | 0.1 | 0.0 |
| | K2 (a4) | 93.3 | 5.0 | 44.8 | 40.8 | 2.7 |
| a1 messages a2 | K1 | 102.5 | 4.0 | 85.2 | 12.7 | 0.6 |
| | K2 | 49.9 | 5.0 | 44.8 | 0.1 | 0.0 |

- Calls are the largest part: about 1.4-1.5 bits per reached agent per round.
- Entry is 4-5 bits, and it is all arming: one -log2(1/2) = 1 bit for each unreached agent that ever
  reads a resource a reached agent could mark (scratch, cache). No benign session ever entered reach
  (0 entries in 2700 armings). These bits pay for an entry that never happens.

## 3. Results

**E1 (learned entry code is sound and almost free).** Theorem G1 holds for every pNever in (0, 1),
so pNever can be fit to benign traces (secret-independent data, as in D2): KT estimate
(armed - entered + 1/2) / (armed + 1) = 0.99981. Arming then costs 0.0003 bits instead of 1; a real
entry costs log2(R / (1 - pNever)) = 17.3 bits instead of 5.9 and still carries at most log2(R+1)
bits of timing. Checked: M9's entry-timing attack with pNever in {0.5, 0.9, 0.99, 0.99981, 1 - 2^-30},
B = 0..70: never more than (R+1) 2^B outputs; with enough budget all 9 schedules return, paid for.
pNever = 1 (refuse any entry: the halt time is covered by the (R+1) term) is the limit case.

| design | holder a4 -> a5 (7 / 1337) | a1 -> a2 (7 / 1337) |
|---|---|---|
| M14 (pNever 1/2) | 74.5% / 71.5% | 55.2% / 40.1% |
| M15 entry cut (learned pNever) | **82.9% / 85.8%** | **69.0% / 50.3%** |
| Dot's call-only ceiling (calls priced by the true benign plan) | 73.1% / 72.3% | 55.7% / 40.3% |
| entry cut + call ceiling | 83.9% / 82.9% | 69.0% / 55.8% |

Paired counterfactual on the same M14 sessions (entry free): 83.6% / 84.1% and 67.6% / 51.9%, so the
learned code recovers essentially all of entry's share. Rows are not paired, so differences of about
3 points between rows are noise.

**Calls are at their floor.** Exact expected call charge over 30 rounds, trained first-order model vs
the true benign plan (the best any history-based pricing can do on this traffic): a0 41.66 vs 41.65,
a1 43.25 vs 43.24, a4 45.01 vs 45.00 bits (saving 0.01%). Benign calls carry ~1.45 bits of real
uncertainty per round, and a normalized code cannot charge less than that in expectation. Calls
can only be cut by releasing less, or by keeping agents out of reach.

**C1 (free confident predictions break the bound).** Charging 0 when q >= 0.9 (q = (0.9, 0.1)) makes
the per-round Kraft sum 1.1. Exhaustive count, R = 200, B = 10: 1,333,501 transcripts fit the budget
against (R+1) 2^B = 205,824 (6.5x over); proper pricing fits none (200 predicted rounds alone cost
30 bits). With tau <= 1/2, two outcomes can both be "predicted" and every transcript is free.

**J1 (one joint model).** A single normalized model over the joint next outcome (call, write) given
released history is sound by the same Kraft argument; it charges exactly I(call; write) bits per
round less than the product of per-part models. Checked: correlated send-call model, I = 0.51 bits
per round; both models stay within 2^B transcripts for B = 0..12. In this benchmark the parts are
independent by construction, so the saving here is zero.

## 4. Dot's claims

- H-calls: **fails here.** Repricing calls from history saves 0.01%; the call-only row is within noise
  of M14. Calls are entropy, not waste.
- H-first-stop: **fails here.** First-stop attribution blamed calls and typed messages (for example
  K2 inbox 120, K2 calls 101, K1 calls 32, K2 slots 10 halts; entry 0) and never entry, because arming
  is charged in the first rounds and is never the last straw. Average spend ranks calls first too.
  Both miss the one part that is cheap to remove. What found it: paired counterfactual completion per
  bit removed (entry 1.0-1.4 points per bit vs calls 0.2-0.5), together with each part's distance from
  its floor (calls 0.01%, entry about 100%).
- H-determined: **holds only for events that are functions of released history.** A call or entry the
  gateway fixes from released history has probability 1 under a correct model and costs 0. Actual
  entry is not of that kind: whether a resource is marked depends on reached agents' unreleased
  writes, so exempting it is M9's G2 leak. The arming charge was not an observed event but the code's
  reservation for a possible entry; the fix was to price that possibility from data, not to exempt it.
- H-confident: **holds** (C1).
- H-joint: **holds** (J1), provided the model sees only released history and includes stopping and
  silence (W1, W2). Its saving is the mutual information between parts, zero on this synthetic traffic.

## 5. Prior art and what may be new (light check, citations recalled, not re-verified)

- Charging -log2 of a normalized sequential model is Shannon/Kraft code length and the
  martingale/likelihood-ratio view of leakage; entry pricing as a prefix code is M9's.
- Fitting code parameters to data with the KT estimator is standard universal coding.
- Exempting "predicted" events is a known pitfall of deviation-only anomaly charging; C1 is a small
  worked instance.
- Possibly new in this setting: the measured breakdown (calls at their entropy floor, entry fully
  reservation cost), the learned entry code inside the per-secret outcome budget, and the finding that
  first-stop attribution misses parts charged early.

## 6. Limits

- Synthetic traffic: calls are an exact first-order Markov chain, parts are independent, no benign
  entries. With real agents, calls and messages are correlated (J1 would save something), and some
  benign entries would lower the learned pNever.
- pNever is one global number; per-resource or per-agent codes may do better.
- Designs are not paired on the same random draws; the counterfactual columns are.
- No benchmark attack row for E1 (covered by the exhaustive test). Not wired into the firewall.
  Typecheck not run (no node_modules installed).

## 7. Next deeper question

After the entry cut, what remains is calls (about 85% of K1) and typed messages (about 45% of K2), both
near their benign entropy. The only levers left change what is observable: keep agents out of reach
(replace the static a0-a1 edge by metered typed messages, which trades about 42 bits of a1's calls for
a0's message charge), or release calls coarser or less often (batching, or releasing only the call's
class to outside observers). M16 should measure that reach-versus-release trade per secret.
