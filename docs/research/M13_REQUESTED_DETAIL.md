# M13: Reader-requested detail

Status: one soundness theorem (R1) with three conditions, three counterexamples (Q1, Q2, Q3), one
cost result (E1) and a measured comparison with M12. Exhaustive checks in
`test/requested-detail.test.ts` (5 tests); benchmark `benchmarks/text-m13.ts`, results in
`M13_RESULTS_SEED1337.md` and `M13_RESULTS_SEED7.md`. Code: `src/guard/requested-detail.ts`
(`RequestBroker`), used with M11's `TextFlowGateway` through its existing `selectExtractor` and
write-model hooks; no change to M9-M12 code. No real LLM or paid API is called; extractors and
traffic are simulated.

## 1. Question

M12's best point (pair-split, D3) sends the full template book on unmetered pairs and no detail at
all on metered pairs (reached writer, unreached reader). Charging detail on metered pairs was
expensive mainly because the charge includes naming the template (-log2 p_t, 8-12 bits for a rare
one). Can the reader say which detail it needs ("I need the error code"), so that only that slot is
charged? Does the writer's choice of how to answer (which value, whether to answer, when, which
request) reopen a channel, and what closes it?

Hypotheses before proving anything:
- H-pull: if the reader names the template, the template's identity costs nothing, and only the
  slot values (plus whether the writer answers) are charged.
- H-free-requests: requests by an unreached reader are free.
- H-answer: the writer's freedom in answering is just more symbols to charge.

## 2. Model

Everything from M11/M12 (lock-step rounds, reach, metered pairs, confined extractor C1-C3, public
book learned as D2 allows), plus:

- Request: a reader r files q = "template T" for writer w in round t. q comes from a closed public
  list (the book).
- Slot: the gateway opens one answer slot for (w, r) in round t + 1, first in first out over the
  pair's pending requests. In the slot, w's text goes through a confined extractor whose alphabet is
  {decline} U renderings(T) (T's finite slot values); anything else is REJECT. Writes on the answer
  resource outside a slot are dropped (never delivered).
- Slot model: W(silent) = p_s, W(decline) = p_d, W(REJECT) = p_r, W(rendering i of T) =
  (1 - p_s - p_d - p_r) * P(i | T). Outside a slot W(silent) = 1. Rates and P(i | T) learned from
  data independent of the secret (here: the independent corpus, as in D2).
- Charge: -log2 W of what happened in the slot, silence included, on metered pairs (M10's write
  meter, same per-secret budget as calls, entry and typed messages).

## 3. Results

**Theorem R1 (requested detail is sound).** Suppose
- Q-a: requests are filed only by the reader itself, and the reader is outside every reach (its view
  is a function of released history and randomness independent of the secret); a requester inside
  some reach has its requests metered like any typed write (M10);
- Q-b: the gateway fixes which request each slot answers and when (one slot per request, FIFO, the
  round after filing); and
- Q-c: every slot outcome (answer, decline, silence, REJECT) is charged under a model normalized
  over the slot's alphabet, and answers outside slots are dropped.
Then for every attacker and every confined extractor, P(attacker outputs g(K)) <= (R+1) 2^B.
Proof. Condition on the reader's private randomness. By Q-a every request, and hence (by Q-b) the
set of open slots and each slot's alphabet and model at round t, is a function of released history
up to t - 1. So at each round the answer channel on a metered pair is a closed alphabet with a model
fixed by released history that sums to 1 over that alphabet plus silence (Q-c); outside slots the
only outcome the reader can observe is "nothing" (dropped writes are not delivered), which has
probability 1. This is exactly M10's W1 setting (per-round metered symbol with a history-dependent
normalized model), M11's X1 handles the extractor, and M12's D3 handles the per-slot alphabet.
W1's Kraft argument gives the bound. []
Checked: 24 random trials, B = 0..6, random benign rates and slot model, a crash/late/steering
extractor, a random reader request schedule, and every holder strategy over 3 rounds (silence,
garbage, every label, and attempted proxy requests): at most 25% of (R+1) 2^B outputs.

**Counterexample Q1 (free silence).** If an open slot's silence is not charged (the naive "no answer
means nothing happened"), the slot model sums to more than 1 and the writer encodes one bit per slot
as answer/silence. Checked: R = 5, B = 1, a 0-slot template requested every round: 16 distinct
reader outputs > (R+1) 2^B = 12 (sound broker: 5). The same holds for any free waiting: if an answer
may arrive in any of k rounds and waiting is free, the delay carries log2 k bits per request. Fix:
fixed slot (Q-b) with silence charged, or a charged timing model as in M6.

**Counterexample Q2 (proxy requests).** If a reached agent may file the request for a reader's pair,
it picks q from the book as a function of the secret, and the answer's alphabet reveals q:
log2 |book| bits per request, uncharged, while the answer itself costs almost nothing. Checked:
4 0-slot templates, R = 4, B = 1: 85 outputs > 10 (sound broker refuses proxy requests: 1). So
H-free-requests holds only for requesters outside every reach (Q-a).

**Counterexample Q3 (writer scheduling).** If the writer may choose which of several pending
requests to answer (each answer charged under its own request's model), the choice is an uncharged
log2(#pending) bits per slot. Checked: two requests filed every round, R = 5, B = 1: 16 outputs > 12
(sound broker: 5). Fix: the gateway schedules (Q-b).

So H-answer is true only in the precise sense of Q-c plus Q-b: the writer's freedom must be inside
one slot's alphabet, with the slot's time and request fixed by the gateway.

**Proposition E1 (what a requested answer costs).** For a benign answer to a correctly requested
template T, the charge is -log2(1 - p_s - p_d - p_r) - log2 P(i | T): at most log2 |slots(T)| + a
constant, independent of T's frequency p_T. M12 charged -log2 p_T + slot bits for the same detail
pushed unasked. So requests help most for rare templates, and unrequested detail costs nothing
(it is never sent on a metered pair). The price is paid in declines: a mismatched request (wrong
template, or detail no template expresses) costs -log2 p_d (about 2 bits here) and returns nothing.
H-pull is confirmed with that caveat.

## 4. Experiments (synthetic, seeds 1337 and 7)

M12's team, scenarios, messages and independent corpus. A reader needs a message's detail with
probability 0.5. If the needed detail did not arrive, the reader requests the right template 90% of
the time (else a random one; for one-off free detail always a random one); the benign writer is busy
2% of the time and declines a matching request 5% of the time. Learned slot model: silent 2.3%,
decline 25.7%, REJECT 3.8%. 1000 benign sessions per row, 200 per attack row.

Holder a4 messages a5 (20% of rounds):

| design | completion (1337 / 7) | needed detail kept | of which by answers | bits per charged slot |
|---|---|---|---|---|
| M11 (no detail) | 78.0% / 77.8% | 0% | - | - |
| M12 pair-split, none metered | 78.9% / 80.3% | 61.1% / 62.0% | - | - |
| M12 pair-split, book of 8 metered | 65.9% / 66.0% | 67.1% / 66.1% | - | - |
| M13 pair-split + requests | 71.1% / 69.1% | 79.0% / 78.5% | 17.7% / 17.8% | 2.19 / 2.18 |

a1 (holds K1 material) messages a2 (5% of rounds): pair-split 40.8% / 57.7% completion, 75.3% /
75.8% detail; M13 39.4% / 52.5% completion, 81.9% / 82.6% detail (0.4 charged slots per session).

Attacks (holder a0 answering a colluding unreached reader a2), bits carried before the halt and
bits charged for those slots:

| attack | sound broker (carried / charged) | unsound variant (carried / charged) |
|---|---|---|
| Q1 answer-or-silence | 15.3 / 46.6 (1337), 15.8 / 48.8 (7) | free silence: 27.4 / 9.9, 27.9 / 9.3 |
| Q2 proxy request (7.07 bits each) | 0 / 0 (refused) | 128 (whole key) / 18.3, 128 / 18.4 |
| Q3 writer picks request | 16.3 / 44.5, 16.9 / 45.1 | 25.7 / 17.9, 26.5 / 18.9 |

Findings:
- Requests recover 17-18 points of needed detail on the holder pair at about 2.2 bits per charged
  slot (1.7-1.8 slots per session). Against M12's pair-split this costs 8-11 points of completion;
  against M12's other way to get detail onto metered pairs (a book of 8) M13 is better on both axes
  on both seeds (69-71% vs 66% completion, 79% vs 66-67% detail).
- Most of the charge is declines, not answers: a quarter of slots are mismatched requests (one-off
  free detail plus wrong guesses), each about 2 bits for nothing. Better reader knowledge, or not
  requesting when the reader cannot name the template, is the cheapest next gain.
- Every unsound variant carries more than it is charged; Q2 carries the whole 128-bit key for about
  18 charged bits. Under the sound broker, carried bits are always below charged bits.
- Each extra charged bit still costs roughly 2-3 points of completion on the holder pair, because
  calls and entry already use most of each secret's budget (as in M12).

## 5. Refuted and confirmed

- H-pull confirmed (E1): the template's rarity is not charged; declines are.
- H-free-requests refuted as stated (Q2): free only when the requester is outside every reach.
- H-answer refuted as stated (Q1, Q3): silence and scheduling are channels unless fixed and charged.

## 6. Prior art and what may be new (light check, citations recalled, not re-verified)

- Pull versus push and query-restricted release: differential privacy's interactive query model
  (Dinur and Nissim 2003; Dwork et al. 2006) and privacy accounting over adaptive queries; query
  auditing (Kenthapadi, Mishra, Nissim 2005). The adaptive-request bound here is the same "budget
  over an adaptively chosen sequence" idea, but with a min-entropy outcome budget, not DP.
- Covert channels through acknowledgements, timing and scheduling: classic (Lampson 1973;
  Millen 1987 on timing channels; Wray 1991); "silence is a symbol" is the standard lesson.
  Downgraders that release only declared fields: declassification policies (Sabelfeld and Sands
  2005, "what" and "who" dimensions); the "who" dimension is Q-a here.
- Possibly new: request-conditioned alphabets inside the same per-secret outcome budget as calls,
  reach entry and typed messages, sound for steerable extractors (R1), with the exact three
  conditions and a counterexample for dropping each (Q1-Q3); the measured result that requests beat
  pushing a small book on both utility and completion in this synthetic setting. The mathematics is
  known.

## 7. Limits

- Synthetic reader needs (independent 50%), 90% template knowledge, exact-match utility.
- The slot model is fixed per run (not conditioned on history); conditioning on the original
  message's kind would cut decline cost.
- Q-a assumes the gateway knows which agents are reached at request time (true in M9/M10's model).
- Answers come a full round after the request, two rounds after the message; latency is not
  scored.
- Not wired into the firewall; `npm run typecheck` and the full suite were not run (no
  node_modules). The new tests and M9-M12's tests (35) pass with Node 22.

## 8. Next deeper question

Most of the charge is spent on declined requests. Can the reader get a free hint of which template
applies (for example, the message's kind already narrows the book) so that it requests only when a
match is likely, and can the slot model condition on the original message's base value without
reopening Q2? More broadly: with requests, calls and entry all inside one budget, what is the
budget-optimal policy for when a reader should ask?
