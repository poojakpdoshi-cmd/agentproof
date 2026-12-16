# M17: Usefulness of coarse calls and an in-reach resolver

Status: M16 measured coarse release only as bits withheld from outsiders. M17 models what each call
needs from the outside service, picks groups with that cost in view, and adds an in-reach resolver
that fills in the exact call locally and escalates the exact symbol only when the outside must see
it. The resolver keeps the (R+1)·2^B bound when escalation is charged by a joint code over released
outcomes (Theorem U1), serves every call, and lifts completion to 96-99.9%. Four resolver behaviours
that look harmless leak (L1-L4). Adding a resolver on top of M16's bits-only groups is a trap: it
drops completion by 6-85 points.
Exhaustive checks in `test/usefulness-resolver.test.ts` (6 tests; 56 pass with M9-M16's tests, Node 24). Benchmark
`benchmarks/text-m17.ts`, results in `M17_RESULTS_SEED7.md` and `M17_RESULTS_SEED1337.md`.
Code: `src/guard/usefulness-resolver.ts` (accounting only; gateways unchanged). Simulated: no real
LLM, no paid API.

## 1. Usefulness model

Each fine call symbol s (4 per agent, as in M9-M16) has two public tool properties, fixed before any
session and independent of secrets:

- `needProb[s]`: the chance that serving this call depends on its exact symbol, not only its group;
- `resolvable[s]`: whether the outside service can answer the whole group at once (a read that
  returns every member's result), so an agent inside the reach can pick the exact one locally.

Per call, a need flag is drawn from `needProb[s]` (its own random stream, shared by every design).

- **No resolver (M16).** The outside serves each group by a fixed default member (the member most
  often needed exactly on training traces). A call fails iff it needed its exact symbol and is not
  the default.
- **In-reach resolver.** A resolvable call gets the group-wide reply and the resolver picks the exact
  result locally (cost: the outside returns several results, "over-fetch"). A non-resolvable call that
  needs its exact symbol is escalated: the exact symbol is released as well. Calls never fail.

## 2. Hypotheses (stated before measuring)

- H-use: choosing groups by service cost (most bits saved with at most 5% of calls failing) keeps
  most of M16's completion gain while failing fewer calls.
- H-ratio: choosing groups by "bits saved per failed call" is a good rule.
- H-res: an in-reach resolver keeps the bound if, and only if, everything it makes visible outside is
  charged, and with it coarse release no longer costs service.
- H-stack: the resolver can simply be added on top of M16's groups.

## 3. Theorem and counterexamples (exhaustive, small)

**U1 (charged escalation is sound).** Per round the outside sees an outcome (c, r): the group c, plus
the exact symbol r when the call is escalated. Charge -log2 P(c, r | released outcomes so far) under
the joint model "s from the fine kernel filtered over released outcomes, escalate ~ Bernoulli(e_s)
given s", with e_s a public constant per symbol. This is a normalized distribution over the round's
outcome alphabet and depends on released outcomes only, so Kraft holds and at most (R+1)·2^B
halt-annotated transcripts fit in B bits. The bound counts every transcript, so it holds whatever the
reached agent and the resolver choose, including escalating whenever they like. The resolver's local
choice of the exact result is free because nobody outside sees it. Checked for all 15 partitions of 4
symbols with random escalation probabilities, R = 5, B = 0..12: Kraft sum 1 to 1e-9, outputs never
above the bound. With e = 0 the code equals M16's K1 code; at the fine partition it equals the fine code.

The resolver may only make visible what U1 charges. Each of these makes an outside-visible quantity
depend on the hidden exact symbol without a charge. Kernel with 98% of the mass in group {0,1},
partition 0011, R = 6, B = 2, bound 28:

| | leak | outputs within B | fix | outputs |
|---|---|---|---|---|
| L1 | request key from the exact symbol (page, offset, cache key) | 127 | key fixed by the group ("whole group") | 7 |
| L2 | stop-early pagination: fetch pages until the needed member appears (page count = rank) | 127 | always fetch every page of the group | 7 |
| L3 | escalation released but priced as its group (free escalation, M16's C3 again) | 127 | price with the U1 code | 2 |
| L4 | resolver left out of the reach map makes its own outside call from the exact symbol | 127 | resolver counted in reach, its calls charged | 3 |

L4 is M14's request laundering in a new place: the resolver reads reached data, so it is in the reach
by definition, and its own outside requests are charged like any reached agent's.

## 4. Results (seed 7 / seed 1337, keep link, same 1000 sessions and need flags in every row)

Completion = both secrets within B = 103.05 bits. "Served" = calls the outside could serve.

holder a4 messages a5:

| design | completed (7 / 1337) | calls served | results returned per call |
|---|---|---|---|
| fine calls (M15) | 83.8% / 85.2% | 100% | 1.00 |
| M16: 3 groups by bits only, default member | 95.3% / 97.3% | 92.9% / 94.6% | 1.00 |
| usefulness-aware: most bits saved, at most 5% failing (U) | 95.3% / 94.5% | 97.1% / 95.5% | 1.00 |
| ratio rule: most bits saved per failed call (Q) | 100.0% / 99.7% | 92.5% / 93.5% | 1.00 |
| resolver on M16's groups | 89.0% / 36.7% | 100% | 1.29 / 1.09 |
| resolver on its own best groups (X) | **99.9% / 99.8%** | **100%** | 2.27 / 2.34 |
| resolver, best groups with at most 1.5 results per call (Xc) | 93.1% / 94.5% | 100% | 1.41 / 1.36 |

a1 messages a2:

| design | completed (7 / 1337) | calls served |
|---|---|---|
| fine calls (M15) | 67.4% / 53.6% | 100% |
| M16: 3 groups by bits only | 98.8% / 95.5% | 92.9% / 94.7% |
| usefulness-aware (U) | 95.3% / 95.5% | 97.1% / 95.6% |
| resolver on M16's groups | 68.8% / 11.0% | 100% |
| resolver on its own best groups (X) | **96.0% / 99.9%** | **100%** |
| resolver with over-fetch cap (Xc) | 81.9% / 87.0% | 100% |

Paired completion differences, X minus M16 3 groups: +4.6 / +2.5 points (holder a4), -2.8 / +4.4
points (a1 -> a2), standard errors 0.5-0.7. X minus fine: +14.6 to +46.3 points. The resolver pick
was one group for every agent on both seeds: release "a call happened", plus the exact symbol only when
a non-resolvable call needs it (12-20 escalations per session over 3 agents and 30 rounds).

**Why the resolver on M16's groups fails (H-stack).** The outside also learns whether each call in a
merged, non-resolvable group was escalated, and that flag carries the need draw's randomness, up to
1 bit per call. A U1 charge per round is about H(group) + H(escalated | group) + P(escalated)·H(symbol |
group, escalated), so it beats the fine charge only when the detail withheld on non-escalated calls
exceeds the escalation flag's entropy. On M16's bits-only groups the flag costs more than it hides:
a0 at seed 1337 goes from 45.6 bits (fine) to 54.5 bits per session. With one group, the non-escalated
outcome merges every resolvable call, which hides far more than the flag costs.

## 5. Verdicts

- H-use: **holds partly.** Failed calls drop from 7.1% to 2.9% (seed 7) and 5.4% to 4.5% (1337);
  completion changes by 0 to -3.5 points.
- H-ratio: **fails.** It favours the coarsest groups, because big savings dominate the ratio: 92-94% of
  calls served, worse than M16.
- H-res: **holds.** U1 proves the bound for charged escalation; L1-L4 show that anything else the
  resolver makes visible must be fixed by released outcomes or charged. With its own groups the
  resolver serves 100% of calls and completes 96.0-99.9%.
- H-stack: **fails.** The resolver needs its own grouping; on M16's groups it loses 6-85 points.

## 6. Prior art (light check, citations recalled, not re-verified)

- Disclosing only what a request needs and resolving the rest locally is the idea behind private
  information retrieval-style over-fetching and k-anonymous query batching; here the over-fetch is a
  group-wide read.
- Charging a refinement with a normalized code is ordinary variable-length coding of a two-stage
  disclosure (group, then exact symbol on demand).
- Possibly new in this setting: the U1 statement inside an outcome budget, the finding that the
  escalation flag's entropy makes "resolver on bits-only groups" worse than fine release, and the four
  small resolver leaks (L1-L4).

## 7. Limits

- Synthetic usefulness: need and resolvable are drawn per symbol, need flags independent per call.
  Real tools may have need flags that correlate across rounds; the resolver's cost then moves.
- Over-fetch is counted as results per call only; with real tool alphabets (tens of tools times
  arguments) a single group-wide read may be impractical, which is why the capped row matters.
- The default member and the partitions are chosen from 300 secret-independent training traces; the
  usefulness parameters are taken as known public tool metadata.
- Typecheck not run (no node_modules installed). Not wired into the firewall.

## 8. Next deeper question

The resolver's cost is over-fetch and the escalation flag. M18 should model a larger, structured call
alphabet (tool times argument), release hierarchically (tool always, argument bits only on
escalation), and predict need flags from released history so that the escalation flag costs less.
The test is whether hierarchical escalation keeps U1's bound and keeps over-fetch under a cap that a
real service could afford.
