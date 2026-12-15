# M12: Letting detail cross at a charged cost (template books)

Status: three soundness results (D1, D2, D3), two counterexamples (Y1, Y2), one choice rule (D4)
with a measured trade-off curve. Exhaustive checks in `test/charged-detail.test.ts` (6 tests);
benchmark `benchmarks/text-m12.ts`, results in `M12_RESULTS_SEED1337.md` and
`M12_RESULTS_SEED7.md`. Code: `src/guard/charged-detail.ts`, plus two small options in M11's
`src/guard/text-extractor.ts` (`allowedValue`, `selectExtractor`). No real LLM or paid API is
called; extractors and traffic are simulated.

## 1. Question

M11 (X1) meters free text soundly by extracting a closed value (kind x priority), but all free
detail is lost. Can some detail cross at a charged cost, for example a small public book of
template sentences with slots, priced by a model of benign messages (cost = -log2 of the benign
probability)? How should the book be chosen so benign messages cost few bits while readers still
get what they need, and does choosing it from data leak anything?

Hypotheses before proving anything:
- H-book: a template book is just a bigger closed schema, so X1 already covers it.
- H-data: choosing the book from traffic is safe as long as it is "benign traffic".
- H-cheap: frequent templates add few bits, so a mid-size book keeps most detail at little cost.

## 2. Model

Everything from M11 (lock-step rounds, reach, metered pairs, confined extractor C1-C3), plus:

- Template book: a public list of templates; each template has 0 or more slots, each slot a finite
  public list of values. The detail field is `none` plus every rendered template (template x slot
  values). The delivered symbol is (kind, priority, detail) or REJECT.
- Factored write model: W(b, d | history) = W_base(b | history) * W_detail(d | b), with W_detail
  summing to 1 for each base value b. W_base is M11's model; W_detail is learned from benign
  messages mapped through the book.
- Book source: where the book and W_detail are learned from: an independent corpus, this
  session's charged deliveries, or this session's raw text.
- Per-pair alphabet (optional): the gateway may pick a narrower alphabet (a sub-book) for a write,
  as a function of public gateway state, for example whether the pair is metered (reached writer,
  reader outside that reach). Values outside the chosen alphabet become REJECT.

## 3. Results

**Theorem D1 (charged templates are sound).** If every slot is a finite public list and W is a
probability model fixed before the secret (or a function of released history), then for every
attacker and every confined extractor, P(attacker outputs g(K)) <= (R+1) 2^B.
Proof. The book makes the delivered alphabet {none} x (base values x detail labels) U {REJECT},
which is finite and closed, so C1 holds and X1 applies verbatim; the factored W sums to 1 over
that alphabet (sum over b of W_base(b) * sum over d of W_detail(d | b) = 1 - W_base(none) -
W_base(REJECT)), so W1's Kraft argument goes through. []
Checked: 30 random adversarial extractors (crash, late, out-of-book slot values, notes), random
factored models, B = 0..7, every holder text strategy over 3 rounds: never above (R+1) 2^B.

**Counterexample Y1 (a free slot is an open field).** A slot that takes any string (a name, an
unbounded number, a path) is M11's X3: the slot carries the secret while the template is charged as
usual. Under confinement the gateway turns an out-of-list slot value into REJECT (checked: a
`t1(Alice)` output for a slot listed as {x, y, z} is REJECT). Numbers must be bucketed into a list.

**Theorem D2 (choosing the book from data).** Let the book L and W_detail be computed by any
procedure from data S. If S is independent of the secret K given the released history (another
corpus, past sessions in which no agent held K, or this session's charged deliveries), D1's bound
holds with L treated as public.
Proof. Case 1: S independent of K. Then (L, W) is independent of K and can be fixed before K is
drawn, as D1 requires. Case 2: S is this session's charged deliveries. They are part of the
released history, so L and W at round t are functions of released history, which W1 allows
(W may condition on released history). Publishing L reveals nothing beyond what was released. []
Note: mining charged deliveries can only reweight templates already in the book (deliveries are
book values); it cannot add new ones.

**Counterexample Y2 (mining this session's raw text is a free channel).** An online miner that
adds to the published book any sentence seen twice in this session's raw text sees the holder's
messages to its own partner, which are unmetered (the partner is already reached). The holder
writes crafted sentences twice each; they enter the book, and the book is public. Checked: R = 3,
B = 0, a top-2 book mined from raw text gives more than (R+1) 2^0 = 4 distinct reader outputs; the
same miner on an independent corpus or on charged deliveries gives exactly 1. Benchmark: 55.8 /
56.2 uncharged bits about K1 per session (4 crafted 16-bit sentences, about 3.5 make it in).
So H-data is false as stated: "benign traffic" is not enough; it must be independent of the
secret given what is released. The same holds for any adaptive part learned in-session (W_detail
re-estimated from raw text, a retrieval index of past messages). The alternative fix is to charge
the book itself: from a closed pool of m candidates under a uniform prior, publishing an n-template
book costs log2 C(m, n) bits (about 170 bits for 32 of 400, far over the budget); with an open pool
(any sentence can become a template) the price is unbounded.

**Proposition D3 (per-pair alphabets).** The gateway may choose, for each write, a sub-alphabet as
a function of reach state at the start of the round (in particular: full book on unmetered pairs,
a small book or none on metered pairs). D1's bound holds.
Proof. Reach state at the start of round t is a function of released history and entry events,
both counted by W1 (entry is priced as in M9). Conditioned on them the choice is fixed, so the
delivered symbol on a metered pair is drawn from a fixed closed alphabet and charged under a
model normalized over it; unmetered pairs are either unreached writers (output is a function of
(Z, E), M11 X1 step (b)) or reached readers (already in reach). []
Checked: steering to an out-of-alphabet value on a metered pair gives REJECT; B = 0..6, every
holder strategy: within (R+1) 2^B.

**Proposition D4 (which templates to include).** With W_detail equal to the benign frequency of
book outputs, a template t with benign probability p_t (given its kind) adds coverage p_t and
costs about p_t log2(1/p_t) expected bits per metered message, plus a renormalization term that
shrinks as p_t does. Coverage per bit is about 1 / log2(1/p_t), so for a fixed reader value per
template, adding templates in decreasing frequency is the greedy optimum, and the book should stop
when the expected session charge on metered pairs reaches the budget left after calls and entry
(rate-distortion under a leakage budget, with distortion = detail the reader does not get). With
reader values u_t, rank by u_t / log2(1/p_t).

## 4. Experiments (synthetic, seeds 1337 and 7)

M11's team and scenarios. Each benign message: kind (8), priority (2), and detail: 35% none, 10%
one-off free detail (never in any book; so at most 84.6% of detail can be kept), the rest one of
400 templates (Zipf s = 1.1, rotated per kind, 0-2 slots of 2-4 values). Book and W_detail learned
from an independent corpus of 20,000 benign messages. 1000 benign sessions and 200 per attack per
row. "Bits" is the mean charge on benign messages that were actually metered.

Holder a4 messages a5 (20% of rounds; the case M11 rescued):

| design | completion (1337 / 7) | detail kept | bits per metered message |
|---|---|---|---|
| M11 (no detail) | 76.9% / 79.7% | 0% | 5.5 / 5.4 |
| book of 8, mined by frequency | 63.9% / 65.0% | 20.7% / 19.4% | 6.6 / 6.4 |
| book of 32, mined | 46.5% / 48.0% | 45.7% / 46.0% | 8.0 / 7.7 |
| book of 128, mined | 29.4% / 30.4% | 69.2% / 68.8% | 9.6 / 9.4 |
| all 400 templates | 25.4% / 23.6% | 81.8% / 80.8% | 10.7 / 10.5 |
| book of 32, random pick | 72.0% / 73.0% | 6.1% / 6.4% | 6.1 / 5.9 |
| pair-split: all 400 unmetered, none metered | 75.4% / 79.3% | 61.0% / 60.9% | 5.5 / 5.5 |
| pair-split: all 400 unmetered, 8 metered | 66.5% / 65.2% | 66.6% / 65.9% | 6.6 / 6.3 |

a1 (holds K1 material) messages a2 (5% of rounds): M11 41.1% / 61.1% with no detail; book of 32
37.6% / 47.5% keeping 45%; pair-split (none metered) 38.9% / 57.5% keeping 74.6% / 76.2%.
Base traffic: no benign message is ever metered, so every book costs nothing: completion stays
at M11's (89.6-91.9% / 95.0-96.4%) while all 400 templates keep 81% of detail.
Unchanged across designs: base value delivered as meant 95.7-96.4%, REJECT 3.6-4.3%.
Steer (a0 drives the extractor to uniform values on its metered pair): 19-46 bits carried before
the halt, all charged, under the 108-bit bound. Y2: 55.8 / 56.2 uncharged bits.

Findings:
- H-cheap is false on metered pairs. Each extra bit per metered message costs about 12-16 points of
  completion when the holder sends about 6 metered messages per session, because calls and entry
  already use most of the budget (mean K1 charge 87-91 of 103 bits). A book of 8 keeps a fifth of
  the detail for 13-15 points; a book of 32 keeps half for about 30 points.
- Frequency matters: a mined book of 32 keeps 46% of detail; a random 32 keeps 6%. Per bit, small
  frequent books are the most efficient (about 20% of detail per extra bit for 8 templates, 16%
  for all 400), as D4 predicts.
- The cost of detail is concentrated on metered pairs. Pair-split keeps M11's completion (within
  0.4-1.5 points; 2.2-3.6 points in the 5% scenario) and keeps 61-76% of detail, because only
  reached-to-outside messages lose it. This is the best point found.

## 5. Refuted and confirmed

- H-book confirmed (D1), with the slot condition (Y1).
- H-data refuted (Y2): the data must be independent of the secret given what is released; this
  session's raw text is not. D2 gives the sound sources.
- H-cheap refuted on metered pairs (measured), true off them (base traffic, pair-split).

## 6. Prior art and what may be new (light check, citations recalled, not re-verified)

- Charging -log2 W of a symbol and Kraft-type counting: textbook source coding and quantitative
  information flow (Shannon; Smith 2009). Choosing a codebook to trade rate against distortion:
  rate-distortion theory (Shannon 1959); privacy-utility versions: information bottleneck (Tishby,
  Pereira, Bialek 1999), privacy funnel (Makhdoumi, Salamatian, Fawaz, Medard 2014).
- A fixed response set mined from data so that a model only picks from it: Smart Reply (Kannan et
  al. 2016). Releasing a vocabulary or set of queries mined from user data leaks unless made
  private: Korolova et al. 2009 (search logs), differentially private set union (Gopi et al. 2020).
  Y2 is the same lesson in this setting.
- Possibly new: a public template book charged inside the same per-secret outcome budget as calls,
  reach entry and typed messages, sound for any steerable extractor (D1); the exact condition on
  where the book may be learned (D2: independent of the secret given released history, with charged
  deliveries allowed and this session's raw text not) and its measured failure (Y2); spending detail
  only on unmetered pairs (D3) and the measured curve showing that this, not book size, is what
  keeps completion. The mathematics is known.

## 7. Limits

- Synthetic: Zipf detail, simulated 97% extraction, "detail kept" as exact match; a real reader
  may need only part of a template.
- W_detail is per kind only; a model conditioned on history would charge less.
- D3 assumes reach at the start of the round is public to the meter; that holds in M9/M10's model,
  not checked for every firewall path.
- D4 is an approximation (first-order cost); not an optimal solver.
- Not wired into the firewall; `npm run typecheck` and the full suite were not run (no
  node_modules in this environment). The new tests and M9-M11's tests (30) pass with Node 22.

## 8. Next deeper question

Pair-split shows the budget is lost only where a reached writer talks to an unreached reader. Can
the reader declare what it needs (a typed request: "I need the error code"), so the gateway
charges only the requested detail and the book is chosen per request? And does making requests
themselves (by an unreached reader) stay free, or does a reached writer's choice of what to answer
reopen a channel?
