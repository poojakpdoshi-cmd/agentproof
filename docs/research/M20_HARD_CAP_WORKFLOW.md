# M20: one read-only workflow under a hard result cap

Status: M20 tests the review from Dot (independent reviewer) on M18/M19 and runs the experiment Dot
proposed: a single read-only workflow with a hard per-call result cap, an explicit utility target,
paired held-out tasks, the charge split into other outputs / tool / refinement decision / argument,
median and 90th-percentile budget needs, a fewer-outside-calls baseline, and the two fallbacks
(declared quota, meter-triggered rotation), including whether rotation can be used as a channel.

**Result.** With a hard cap of 4 results per call, reading under the path (4 leaves) is the best fixed
mode for every tool, and in a workflow where needs reuse earlier leaves it fits one secret's budget:
96.8-98.6% of held-out tasks meet the utility target at B = 103, with a median budget for the target of
72-76 bits and a 90th percentile of 89-94 bits (seeds 7 / 1337). Without reuse (stress world) the same
design needs 105 / 123 bits (median / p90) and only 44-46% of tasks meet the target, so a fallback is
still needed there; meter-triggered rotation serves 100% with at most 1 rotation per task. Staging the
argument (host, then path, then file) never helps: it costs exactly the leaf price plus the decision and
the extra calls. Fewer, merged outside calls also do not help (+1.2 to +2.6 bits) and break the
per-interaction cap.

Code: `src/guard/hard-cap-workflow.ts` (accounting only, not in the firewall), `benchmarks/text-m20.ts`,
`test/hard-cap-workflow.test.ts` (6 tests; 73 pass with the M9-M19 research tests, Node 22). M18 and M19
benchmarks fixed (hard cap). Simulated only: no real LLM, no paid API, no Adaption.

## 1. Fixing "cap 4" (M18, M19)

Dot's point holds for M18: `pickModes` capped the **training mean** results per call, so under "cap 4"
it chose modes that return 8 or 16 results on some calls (`read group 8`, `read all 16`). M20 enforces
a hard cap: a mode is allowed only if its worst case is within the cap (`modeMaxResults`), and the old
rule is kept as a separately labelled row ("mean <= 4, not a hard cap"). The mode table now shows the
max results per call (4 for every hard-capped pick). M19's main designs already used worst-case caps per
mode (`stageResults`, `classReadResults`); its unused copy of `pickModes` got the same fix.

Effect on M18 (rerun, `M18_RESULTS_SEED*_HARDCAP.md`): the hard cap costs **+10 to +17 bits** per
session versus the old mean cap; M18's budget for 50% completion at cap 4 becomes 172-219 bits (was
156-207). Completion stays 0.0-0.3%. M18's conclusion is unchanged; its cap-4 figures were optimistic.

## 2. Workflow and designs

A read-only lookup agent with 4 tools (sticky public tool chain). Each argument is a leaf of a public
4x4x4 tree (host, path, file; Zipf s = 1.1, permuted per node). A task has 30 rounds; a need arrives with
p = 0.8 per round: (tool, leaf, level). Worlds: mixed levels (host 40 / path 30 / file 30) with reuse
(30% repeat an earlier leaf, 25% a sibling file); deep levels (10 / 20 / 70) with reuse; stress: deep,
no reuse. The agent keeps what it reads; a need is served if a known node at or below its level lies on
the leaf's path within 3 rounds. **Utility target: at least 90% of a task's needs served.**

Charge parts, each a normalized code over released outcomes, learned on 300 secret-independent training
tasks and charged on 1000 held-out test tasks (same tasks for every design):

- other: outside interactions this round, P(count | previous count) (whether the agent needed to call at
  all is its own choice and is charged here);
- tool: P(tool | previous released tool);
- decision: depth chosen per call P(depth | tool), or stop/refine P(refine | tool, depth) in a chain;
- argument: -log2 P(prefix) from the public tree, level by level (matched pricing).

Designs (one fixed mode per tool, L6): exact leaf; one call at the needed level; staged chain
host -> path -> file; read under path (4 leaves, hard cap 4); host node for host-level needs else read
under path; best mode per tool under the hard cap (exact search over 625 mixes on training tasks);
fewer outside calls (best modes, needs batched every 3 rounds, one merged call per tool); reference that
breaks the cap (read under host, 16 results).

## 3. Hypotheses (stated before measuring)

- H-chain (Dot): matched hierarchical pricing of a full reveal equals the direct price; staging saves only
  by stopping early, by fewer interactions, or by better conditioning; the stop/refine decision must be
  charged.
- H-cap: with a hard cap of 4, some fixed design meets the utility target for most held-out tasks at B.
- H-fewer: fewer, merged outside calls lower the charge.
- H-rot: rotation cannot be used as a channel about a live key if the trigger reads released charges and
  the old key is revoked before the next release; voluntary (agent-forced) rotation is inside the per-key
  bound but costs rotations.

## 4. Exhaustive checks

- **C1 (chain rule).** For 80 random trees (2x2, 3x2x2, 4x4x4, 2x3x4) and every leaf, the level-by-level
  price equals -log2 P(leaf) to 1e-9 (Kraft 1). With a charged stop/refine decision the staged code over
  "stop at depth d with prefix x" sums to exactly 1 (60 random trees and refine rates).
- **L8 (new): uncharged stop/refine decision.** One tool, tree 2x2, top host and file 0.98, R = 6, B = 2,
  bound (R+1)2^B = 28: free decision 127 views; charged (any refine rate 0.1-0.9) within 28 (3 views at
  rate 0.5).
- **Rotation, sound cases.** Random outcome codes (3-5 outcomes), R = 4, B = 1-3: views of key 1 with
  meter-triggered rotation and with voluntary rotation before any round stay within (R+1)2^B. A voluntary
  rotation is a stop time, and the bound already counts every prefix.
- **L9 (new): revocation lag.** 8 outcomes of 3 bits, B = 3, R = 3, bound 32: lag 0 gives 8 views of key
  1; if the old key stays valid for one more release after rotation, 64 views (the agent spends the new
  key's budget on the old key).
- L1-L7: their M17-M19 tests still pass (73 research tests). In the M20 workflow they hold by
  construction: request key = released prefix (L1), reads return all 4 leaves (L2, L7), priced at the
  released depth (L3), codes read released history only (L5), one fixed mode per tool (L6); no resolver
  outside the reach map (L4).

## 5. Results (seed 7 / seed 1337; B = 103.05; budgets in bits)

Mixed levels, reuse on:

| design | target met at B | budget for target, median / p90 | other / tool / decision / argument | interactions | results / interaction (max) |
|---|---|---|---|---|---|
| exact leaf | 58.4 / 56.2% | 99 / 122 ; 100 / 122 | 28 / 19 / 0 / 60 | 11.1 | 1 |
| needed level, one call | 27.7 / 27.6% | 113 / 138 ; 114 / 138 | 29 / 21 / 20 / 53 | 12.9 | 1 |
| staged chain | 9.1 / 8.4% | 132 / 161 ; 132 / 159 | 49 / 21 / 20 / 53 | 29.0 | 1 |
| **read under path, hard cap 4 (best per tool)** | **98.3 / 98.6%** | **72 / 90 ; 73 / 89** | 26 / 17 / 0 / 35 | 9.4 | 4 |
| fewer calls (batched, merged) | 96.3 / 97.1% | 76 / 95 ; 76 / 95 | 25 / 21 / 0 / 33 | 8.0 | 12 |
| read under host (breaks cap) | 100% | 48 / 60 ; 48 / 61 | 23 / 14 / 0 / 14 | 7.4 | 16 |

Deep levels, reuse on: read under path 97.2 / 96.8% at B, 76 / 94 (both seeds); exact 23.2 / 23.0%,
staged chain 5.1 / 5.2%. Stress (deep, no reuse): read under path **44.3 / 45.7%**, 105 / 123 (both
seeds); exact 0.8 / 0.6%; staged chain 0.0%.

Paired differences in total charge per task (se 0.0-0.4): needed level - exact +10.9 to +15.6; staged
chain - exact +25.6 to +35.1; read under path - exact -29.7 to -44.7; fewer calls - best +1.2 to +2.6.

Fallbacks on the best hard-capped design:

| world | meter only | declared quota (N calls) | rotation |
|---|---|---|---|
| mixed, reuse | 98.3 / 98.6% met | N = 15: 98.3 / 98.6% met | 100%; 0.04 rotations per task, max 1 |
| deep, reuse | 97.2 / 96.8% | N = 16 / 17: 97.2 / 96.8% | 100%; 0.07, max 1 |
| stress | 44.3 / 45.7% | N = 13: 29.0 / 31.8% (quota refuses calls the meter would allow) | 100%; 0.73-0.75, p90 1, max 1 |

No single round exceeds 12 bits, so rotation always works here.

## 6. Verdicts, and Dot's review

- "143-207 bits are median total session budgets, not argument-only costs or a lower bound": **holds**.
  They are M18's budgets for 50% completion (total charge, all parts) across configurations, measured
  with the old mean cap; with the hard cap they are 172-219.
- "Matched hierarchical pricing of a full reveal sums to the direct price; savings need a useful
  prefix, fewer interactions or better conditioning; the decision must be charged": **holds** (C1, L8).
  In the workflow the staged chain's argument and decision bits equal the one-call-at-level design's to
  0.1 bit; it costs 13-20 more bits in interaction counts alone.
- "Cap 4 capped the training average": **holds for M18** (fixed; +10 to +17 bits). M19's main tables
  were already worst-case per mode.
- "A better predictor cannot reclaim the cost of independent choices it still reveals": **holds**. The
  fewer-calls baseline cuts interactions by 15-30% and order bits, but the same arguments are still
  revealed and the set sizes must be charged: net +1.2 to +2.6 bits, and merged reads return up to 12
  results per interaction.
- "Treat a larger budget as a weaker guarantee": **agreed**; M20 uses none.
- H-cap: **holds for a reuse-heavy read-only workflow, fails under no reuse.** The win is the capped
  read plus the agent keeping what it read: siblings and repeats cost only the call-count bit.
- H-fewer: **fails.** H-rot: **holds** with two conditions (trigger from released charges, revoke before
  the next release; L9 shows lag breaks it). Agent-forced rotation is not a channel about a live key but
  is a cost: declare a rotation cap.

What M20 disproves: that the budget gap of M18/M19 applies to every read-only workflow. It came from
team traffic with fresh arguments on every call; a single capped workflow with reuse fits B at the 90th
percentile.

## 7. Limits

- Synthetic tree, needs and reuse rates; the result depends on reuse, which real traces must confirm.
- One workflow and one secret in reach; the M19 team setting is not rerun here.
- The call-count code conditions only on the previous count; whether the agent calls at all can depend
  on its cache, which a richer code could price lower.
- Rotation assumes secrets that can be rotated and revoked at once and keys not in reach before issue.
- Not wired into the firewall; full CI not run (39 pre-existing failures in the full suite are
  environment-related and unchanged by this branch).

## 8. Next

Measure reuse and need levels on real read-only agent traces (offline, no paid API), then validate the
boundary (which tool results count as reads under a prefix) before anything enters the firewall; add a
declared rotation cap and the revoke-before-release rule to a rotation design note.
