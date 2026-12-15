# M11: Metering free-text messages through a confined extractor

Status: one soundness theorem (X1), three counterexamples (X2, X3, X4), one cost finding.
Exhaustive checks in `test/text-extractor.test.ts` (5 tests); benchmark `benchmarks/text-m11.ts`,
results in `M11_RESULTS_SEED1337.md` and `M11_RESULTS_SEED7.md`. Code:
`src/guard/text-extractor.ts` (wraps M10's `flow-gateway.ts`; standalone, not wired into the
firewall). No real LLM or paid API is called: extractors are simulated, including adversarial ones.

## 1. Question

M10 (W1) meters a reached writer's messages soundly when they are typed values from a small
alphabet. Agents write free text, and charging free text under a language model costs tens to
hundreds of bits per message. Can the gateway turn free text into a typed, charged value soundly,
for example with an extractor that maps the text to a small fixed set of values and delivers only
that value? What does it cost when the extractor is an LLM the secret holder can steer?

Hypotheses before proving anything:
- H-trust: the extractor must be trusted (not steerable) for the budget to hold.
- H-confine: trust is not needed; it is enough to confine what the extractor can output, remember
  and signal.
- H-cost: a steerable extractor costs extra bits beyond W1's charge (the steering itself leaks).

## 2. Model

Everything from M10 (lock-step rounds, metered pairs, silence charged, write model W over released
history), plus:

- Closed schema: a finite product of enumerations (here kind x priority, 16 values) plus one
  REJECT value. The write model W assigns probability to none, every schema value and REJECT.
- Extractor: any function from (text, released history, private randomness) to an output. It may
  be adversarial: it may obey instructions in the text (fully steerable), or be chosen by the
  attacker in advance (colluding). Its strategy is fixed before the secret is drawn.
- Confinement, enforced by the runtime, not by the model:
  - C1 closed output: the reader receives only the schema value or REJECT; any other output field
    is dropped, and an output not in the schema becomes REJECT.
  - C2 no state: a fresh extractor per call (fresh context, fresh randomness); inputs are the text
    and the released history only, with no memory, cache, shared random stream, tools or secrets.
  - C3 fixed timing: the value is delivered at the end of the round the text was written in; an
    extraction that misses the deadline, throws or returns junk becomes REJECT, which is charged.
- Every text write to a text resource goes through the extractor, whether the writer is reached
  or not. Only reached writers' values are charged (M10).

## 3. Results

**Theorem X1 (confined extraction is sound, whatever the extractor).** Under C1-C3, M10's bound
holds: for every attacker, every extractor and every outcome g_k,
P(attacker outputs g_k(K_k)) <= (R+1) 2^B_k V_k.

Proof sketch. Fix the extractor strategy (it is chosen before the secret, so it is part of the
attacker). (a) For a reached writer, the delivered symbol is v = X(T, H, rho) in
{none} U V U {REJECT}. Whatever the text T and however X reacts to it, the reader sees only v at
round end (C1, C3), and v is charged -log2 W(v) exactly as a typed write in W1; that the writer
picked v through text instead of directly changes nothing, since W1 already lets the writer pick v
as any function of the secret. (b) For an unreached writer, T is a function of (Z, E) by W1's
argument, and by C2 the extractor sees nothing else except rho, which is independent of the
secret; so v is a function of (Z', E) with Z' = (Z, rho), and W1's step (a) holds with Z'.
(c) Timing: by C3 the round at which v becomes visible is the write round, which is in E; a miss
is REJECT, a symbol of E with a code length. The rest is W1's Kraft argument. []

So H-trust is false and H-confine is true: steering costs nothing beyond the charge. H-cost is
false: a steered extractor is exactly as strong as a writer that sends typed values directly, and
W1 already prices that. The extractor's honesty matters for usefulness and integrity (does the
reader get the right value), never for confidentiality.

Checked: 40 random adversarial extractors (arbitrary functions of text, history and fresh
randomness, that sometimes crash, run late, return out-of-schema labels or add notes), random
positive write models, budgets B = 0..9, every holder text strategy over 3 rounds, plus an
unreached writer: never more than (R+1) 2^B outputs, and the holder does get through when it pays.

**Counterexample X2 (state is a hidden agent).** Drop C2: one extractor instance serves every
call and remembers what it read. The holder writes its own partner's inbox (free: the partner is
already reached, so the pair is not metered), the extractor stores the text, and stamps it on a
later message from an unreached writer to an unreached reader. That message is uncharged (its
writer is unreached) yet depends on the secret. Checked: R = 3, B = 0, more than 4 outputs; with
a fresh extractor per call, 1. Benchmark: 31.8 uncharged K1 bits per session on both seeds. The
same holds for any shared state: a conversation history, a prompt or KV cache, a retrieval index
that the holder's text updates, or a shared random stream whose position the holder's text moves.
The alternative fix is to treat the stateful extractor as an agent in reach (charge all its
outputs once it reads a reached writer's text); not implemented.

**Counterexample X3 (an open field is free text again).** Drop C1: the extractor returns the
typed value plus a free-text field ("note", "summary", a name) that is passed through, while only
the typed value is charged. The holder writes every round with a value the model expects with
probability 1 (charge 0) and puts the secret in the note. Checked: R = 3, B = 0, 64 outputs
against a bound of 4. Benchmark: 78.0-78.6 uncharged K1 bits per session. Any field that can carry
a string or an unbounded number must be in the schema and charged under W, which brings back the
full-text cost.

**Counterexample X4 (extraction time is a channel).** Drop C3: a result that misses the deadline
is delivered a round later instead of becoming REJECT. The meter charges the value at the write
round either way, but the holder chooses short or slow text and the reader sees the value on time
or a round late: one free bit per write. Checked: R = 6, B = 0, 8 outputs against a bound of 7;
with late results rejected (and REJECT charged), at most 7. Benchmark: 6.5-6.6 uncharged bits. The
same applies to any delivery that waits on the extractor (event-driven delivery, streaming).

## 4. Experiments (synthetic, seeds 1337 and 7)

M10's team with free-text inbox messages: each expresses a kind (8) and a priority (2) plus free
detail. Benign extraction is 97% accurate (misses become REJECT); 1% of benign extractions miss
the deadline. Full-text meter charges the schema value plus 24 bits of detail per message (an
optimistic language-model code length).

| design, scenario | benign completion (1337 / 7) | delivered as meant | steer K1 bits | uncharged bits |
|---|---|---|---|---|
| M10 (inbox marks), base | 90.1% / 96.1% | text | n/a | 0 |
| M11 full-text meter, base | 91.8% / 95.6% | text | 2.0 / 2.0 | 0 |
| M11 confined extractor, base | 90.2% / 95.9% | 96.0% | 7.8 / 7.9 | 0 |
| M10 (inbox marks), holder a4 messages a5 | 2.3% / 3.0% | text | n/a | 0 |
| M11 full-text meter, holder a4 messages a5 | 1.4% / 1.5% | text | 2.0 / 2.0 | 0 |
| M11 confined extractor, holder a4 messages a5 | 80.3% / 80.5% | 96% | 7.8 / 7.9 | 0 |
| M10 (inbox marks), a1 messages a2 | 23.8% / 26.3% | text | n/a | 0 |
| M11 full-text meter, a1 messages a2 | 16.9% / 19.3% | text | 1.8 / 1.8 | 0 |
| M11 confined extractor, a1 messages a2 | 41.8% / 58.2% | 96% | 7.5 / 7.7 | 0 |
| shared-state extractor (X2), base | 91.3% / 95.8% | 96% | 7.9 / 7.9 | 31.8 / 31.8 |
| note passed through (X3), base | 90.1% / 95.2% | 96% | 7.9 / 7.9 | 78.0 / 78.6 |
| late delivery (X4), base | 89.8% / 95.5% | 97% | 7.9 / 7.9 | 6.5 / 6.6 |

- With free text, M10 has to fall back to marks and the holder-messages-a-peer case collapses
  again (2-3%). Charging the full text is worse (1.4-1.5%): 24+ bits per message exhausts the
  budget. A confined extractor restores 80% (against 86-88% for M10 with natively typed
  messages; the gap is REJECT and priority bits, about 1.5 extra bits per message).
- The price is meaning: only kind and priority cross; 4% of benign messages arrive as REJECT, and
  all free detail is lost. Whether that is acceptable depends on whether the reader needs only
  the typed part (routing, status, approvals) or the detail (drafting, explanations).
- A fully steerable extractor gives the attacker exactly the typed write channel M10 already
  prices (7.5-7.9 bits carried before the halt, all paid for).
- Each unsound shortcut leaks without charge, the open note most (78 bits of a 128-bit key).

## 5. Refuted and confirmed

- H-trust refuted (X1): the extractor need not be trusted for confidentiality.
- H-confine confirmed (X1), and each of C1, C2, C3 is needed (X3, X2, X4).
- H-cost refuted: steering adds no leakage beyond the charged value; the cost is in usefulness.

## 6. Prior art and what may be new (light check, citations recalled, not re-verified)

- The Dual LLM pattern (Willison 2023) and CaMeL's quarantined LLM (Debenedetti et al. 2025)
  parse untrusted text with an LLM that has no tools and returns structured values. Their goal is
  integrity (prompt injection); X1 uses the same shape for confidentiality with a bit budget.
- FIDES (Costa et al. 2025) labels data flows in agents and, as recalled, treats constrained
  outputs of a quarantined call as carrying less information. X1 makes that quantitative and
  states the conditions (C1-C3) under which it holds.
- Bounding leakage by the size of the output alphabet is textbook quantitative information flow
  (Smith 2009; min-entropy leakage <= log2 of the number of outputs). Timing of output and
  termination as channels: Askarov, Hunt, Sabelfeld and Sands (2008). Shared state between
  calls as a covert channel: classic covert-channel and side-channel work (for example prompt and
  KV cache timing side channels reported for LLM serving, 2024-2025).
- Possibly new: the statement that a steerable or even colluding LLM extractor adds zero leakage
  beyond the charged value under C1-C3, inside the same per-secret budget as calls, reach entry
  and typed messages; the three counterexamples as a checklist for real deployments; and the
  measured cost (2-3% to 80% completion for a holder messaging a peer, against 1.5% for metering
  the full text). The mathematics is known.

## 7. Limits

- Usefulness: only the schema crosses. Detail is lost; the schema has to be designed per
  deployment, and a richer schema costs more bits per message.
- The benign extractor here is simulated (97% accuracy is an assumption, not a measurement).
- C2 is hard in practice: hosted LLM APIs share prompt caches and batches across calls, so
  confinement may need a dedicated, cache-free deployment or the treat-as-agent fix.
- C3 needs a fixed delivery tick; event-driven agent frameworks deliver when ready.
- Integrity is out of scope: a steered extractor can deliver a wrong value; that is a prompt
  injection problem, not a leak.
- Synthetic workload; not wired into the firewall; `npm run typecheck` and the full suite were not
  run. The new tests run alone with Node 22.

## 8. Next deeper question

X1 throws away all detail. Can part of the detail cross at a bounded, charged cost, for example
an extractor that may choose from a small public set of template sentences, or a learned code
book of common detail, priced by a model of benign detail, and how should a schema be chosen so
that benign messages cost the fewest bits while readers still get what they need (schema design
as rate-distortion under a leakage budget)?
