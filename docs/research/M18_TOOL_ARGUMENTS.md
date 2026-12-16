# M18: Calls as tool + arguments, hierarchical release, predicted escalation

Status: M17 treated each call as one of 4 symbols. M18 gives every call an argument (16 values per
tool, public Zipf mix), always releases the tool name, and releases the argument hierarchically per
tool: its group, the exact value only when the outside needs it (escalation), or a group-wide read
(over-fetch). Escalation is predicted from released history. The bound holds for every such design
(Theorem U2), the four M17 resolver leaks still close, and two new leaks appear (L5, L6). The
benchmark disproves the main design goal at this budget: with the tool name always released and
realistic arguments, almost no session fits B = 103 bits (0-3.4% completion). M17's 96-99.9% rested on
calls having no arguments.

Exhaustive checks in `test/tool-arguments.test.ts` (8 tests; 59 pass with the M9-M17 research tests,
Node 24). Benchmark `benchmarks/text-m18.ts`, results in `M18_RESULTS_SEED7.md` and
`M18_RESULTS_SEED1337.md`. Code: `src/guard/tool-arguments.ts` (accounting only; gateways unchanged).
Simulated: no real LLM, no paid API.

## 1. Model

- A call is (tool t, argument v). Tools are M15-M17's 4 call symbols per agent, so the sessions and tool
  sequences are exactly M17's. Each tool has 16 arguments with a public Zipf (s = 1.1) mix, permuted
  per tool, and M17's public "resolvable group-wide" flag.
- A call needs its exact argument at the outside with M17's per-tool rate q. Need flags are **sticky**
  per tool (P(need | last need) = q + 0.7(1 - q), P(need | last not) = 0.3q, same mean q), and
  independent in a control world.
- Tool names are always released and charged by M15's fine tool code.
- Argument mode, fixed per tool and chosen on 300 secret-independent training traces:
  `exact`; `group G + escalate` (release the group, plus the exact value when needed); `read group G`
  (release the group, the outside returns all G results, the in-reach resolver picks the right one;
  only for resolvable tools). G = 16 hides the argument.
- Over-fetch cap: mean results returned per call at most 4 (or 2); the mode search is exact (every
  combination of modes over 4 tools), since each tool's charge depends on its own history only.

## 2. Hypotheses (stated before measuring)

- H-U2: the hierarchical code with escalation predicted from released history keeps (R+1)·2^B.
- H-pred: predicting escalation from released history makes the escalation flag cheaper when need is
  sticky, and costs nothing when it is not.
- H-cap: a cap of about 4 results per call keeps most of the uncapped saving.
- H-tool: with the tool name always released, the argument design keeps completion near M17's.

## 3. Theorem and counterexamples (exhaustive, small)

**U2 (hierarchical release with predicted escalation is sound).** Per round the outside sees the tool
t, the argument group g, and the exact value v when escalated. Price

- tool: -log2 K(t | previous released tool);
- argument: P(g, none) = P(g | t)(1 - e), P(g, v) = p(v | t)·e, with e = predict(t, last released
  escalation state of t) in an escalate mode with G > 1, else 0.

Each round's outcome distribution is normalized and depends on released outcomes only, so Kraft holds
and at most (R+1)·2^B transcripts fit in B bits, whatever the agent and resolver do. Checked
exhaustively for 2 tools x 4 arguments, 15 mode mixes (exact, group 2/4 with escalation, group 2/4
read), random predictor tables, R = 4: Kraft sum 1 to 1e-9, outputs never above the bound at
B = 0, 3, 6, 10. With a constant predictor the argument code equals M17's U1 code (40 random cases,
groups 2/4/8); `exact` equals the plain argument code; `read all` costs 0 bits and returns 16 results.

Leaks (one tool, 98% of argument mass on {0, 1}, groups of 2, R = 6, B = 2, bound 28):

| | leak | outputs within B | fix | outputs |
|---|---|---|---|---|
| L1 (recheck) | request key from the exact argument | 127 | key fixed by the group | 7 |
| L2 (recheck) | stop-early paging through the argument group | 127 | fetch every page | 7 |
| L3 (recheck) | exact argument released, priced as its group | 127 | price with U2 | 2 |
| L4 (recheck) | resolver outside the reach map calls f(argument) | 127 | in reach, charged | 3 |
| L5 (new) | escalation predictor reads reached data (parity of an unreleased argument; hot tool, argument hidden) | 33 | predictor reads released escalation history only | 4 |
| L6 (new) | group size chosen per call from the exact argument (exact when hot, whole read otherwise) | 64 | one fixed mode per tool | 1 / 3 |

L5 is the cost-saving trap of this milestone: a predictor that "knows" a call will need its exact
argument because it read the argument (or an unreleased need flag) lets the agent make whichever
outcome it wants cheap. L6 is M16's C3 (free per-round granularity) again, arriving as a well-meant
per-call over-fetch cap.

## 4. Results (seed 7 / seed 1337, keep link, same 1000 sessions, arguments and need draws in every row)

Sticky world, holder a4 messages a5. "Budget for 50%" = the larger secret charge that half the
sessions stay under; B = 103.05.

| design | completed | budget for 50% | K1 calls + arguments (bits) | results per call |
|---|---|---|---|---|
| reference: M17 X, arguments not modelled | 99.7% / 100.0% | 70 / 57 | 67 / 48 | 2.27 / 2.34 |
| tool + exact argument (plain log) | 0.0% / 0.0% | 281 / 285 | 281 / 285 | 1.00 |
| tool + argument group of 4, no resolver | 0.0% / 0.0% (22-23% of calls fail) | 172 / 175 | 172 / 175 | 1.00 |
| M17 resolver scaled to 64 tool x argument symbols (tool hidden) | 23.5% / 69.5% | 126 / 86 | 127 / 83 | **27.8 / 29.1** |
| hierarchical, static escalation, no cap | 0.0% / 0.9% | 176 / 154 | 178 / 155 | 7.37 / 7.70 |
| hierarchical, predicted escalation, no cap | 0.1% / 3.4% | 166 / 143 | 166 / 143 | 7.37 / 7.70 |
| hierarchical, static, at most 4 results per call | 0.0% / 0.1% | 193 / 166 | 194 / 167 | 3.51 / 3.75 |
| **hierarchical, predicted, at most 4 results per call (M18)** | 0.0% / 0.3% | 180 / 156 | 181 / 155 | 3.07 / 3.75 |
| hierarchical, predicted, at most 2 results per call | 0.0% / 0.0% | 188 / 176 | 189 / 176 | 1.75 / 1.88 |

a1 -> a2 gives the same picture (M18: 0.0% / 0.2%, budget for 50% 193 / 168). Every hierarchical
design serves 100% of calls.

Paired differences in the larger secret charge per session (standard errors 0.1-0.8):

- predicted minus static escalation: **-11.5 to -13.5 bits** (sticky world, both seeds, capped and
  uncapped); **0.0 bits** in the independent-need control world.
- cap 4 minus no cap (predicted): +11.6 to +16.8 bits.
- M18 minus exact arguments: -87 to -130 bits.
- M18 minus the M17 resolver scaled to 64 symbols: +53 to +83 bits (that design hides the tool name,
  at 28-29 results per call).

Where the bits go (M18, seed 7, K1): about 85 bits are tool names (the M15 fine code, unchanged), about
95 bits are arguments: the exact values on escalation (12-22 escalations per session across the three callers, about 3-4 bits each plus the
flag) and the group index on capped reads.

## 5. Verdicts

- H-U2: **holds.** Proof plus exhaustive check; L5 and L6 show the two conditions (predictor reads
  released history only; mode fixed per tool) are needed.
- H-pred: **holds.** 11.5-13.5 bits saved per session when need is sticky, nothing when it is not
  (the predictor learns flat rows, so it never hurts on this traffic).
- H-cap: **holds partly.** A cap of 4 halves over-fetch (7.4-7.7 -> 3.1-3.8 results per call) and
  costs 12-17 bits; a cap of 2 costs 20-33 bits.
- H-tool: **fails.** Releasing the tool name on every call and the argument whenever it is needed puts
  the larger charge at 143-207 bits for half the sessions, far over B = 103. The only design near the
  budget hides the tool name, and it needs 28-29 results per call, which no real service would serve.

What M18 disproves: M17's completion figures do not survive realistic calls. The information the
outside genuinely needs (which tool, and the exact argument whenever it matters) is larger than a
128-bit secret's budget on this traffic; better coding of the escalation flag only trims it.

## 6. Prior art (light check, citations recalled, not re-verified)

- Two-stage disclosure (category always, detail on demand) is ordinary hierarchical or
  variable-length coding; predicting the second stage from released context is sequential prediction
  with a causal model, as in arithmetic coding with adaptive contexts.
- Fetching a whole bucket and choosing locally is the k-anonymity / private-information-retrieval
  over-fetch trade-off; its cost growing with alphabet size is well known.
- Possibly new in this setting: U2 inside an outcome budget, the L5 trap (a need predictor that reads
  reached data), the L6 per-call cap trap, and the measured finding that tool names plus needed
  arguments exceed a 128-bit secret's budget on this traffic.

## 7. Limits

- Synthetic: 16 arguments per tool with a fixed Zipf mix, need flags from a two-state chain, need
  independent of the argument value. Real arguments are larger (paths, queries), so the gap to the
  budget is probably wider, not narrower.
- "Needs its exact argument" is all-or-nothing; real services often need only part of an argument
  (a directory, a host, a table name).
- The mode search minimises training bits under a mean cap; it does not bound the worst call.
- Typecheck not run (no node_modules installed). Not wired into the firewall.

## 8. Next deeper question

Two levers remain, and M19 should measure which closes the gap: (1) partial need, where an argument is
released only down to the level the outside needs (host, then path, then file), with each level priced
by U2's construction; (2) hiding the tool name with a bounded read, by putting tools into groups whose
group-wide reads stay under a cap and escalating the tool only when it matters. If neither brings half
the sessions under B, the honest conclusion is that a session this busy needs a larger budget per
secret, or fewer outside calls, and the firewall should say so rather than promise a bound it cannot
keep at usable completion.
