# M30: several pickers on one record, and derived records

Status: accounting only, research code (`src/guard/record-split.ts`, `src/guard/record-ledger.ts` S5/S6,
`test/shared-pickers.test.ts`, `scripts/research/m30-check.ts`, `scripts/research/m30-replay.ts`).
Fictional offline ledger, not wired into the firewall. No paid API, no hosted inference, no Adaption.
Stacked on M29 (#27).

**Result.** The M29 record ledger now runs under the planner split with several tainted pickers on one
record, and exhaustive toy checks keep the joint transcript within 2^B with Kraft <= 1; per-picker budgets
and menus that ignore a drain to another observer break it. On the BrowseComp-Plus traces, sharing one
budget is expensive at k = 4: with two tasks per record, completion falls from 69.6 / 56.1 / 71.2% (one
task per record, M28) to 44.0 / 16.7 / 54.0% (Qwen3.5 / gpt-oss-120b / GLM-5.1), and with three tasks to
30.0 / 12.2 / 36.4%. At k = 1 the cost is small (at most 4 points). Derived and copied records keep the
root's balance through stable provenance ids, also across a rekey; a derived record with a fresh balance
leaks the root past 2^B, and this control is caught by the Kraft certificate, not by the charge sum.

## 1. Design

- **S5 Provenance follows data flow (Dot's M29 review).** A record written from what a context holds
  (a token minted from a key, a copy) keeps those versions as ancestors, by stable version id, never by
  comparing contents. A release by a context holding it is charged to the record and to every ancestor;
  its menu uses the smallest remainder among them. Rekeying a derived record keeps its ancestors. Rotating
  the root to a new value does not refund a token minted from the old value. Only an independent record
  (`create`) gets its own balance. In the checks a derive is a scheduled, public event; a derive a tainted
  context can choose to make is a choice and must be a charged symbol.
- **S6 Validity from each picker's released state.** `RecordSplit` gives each picker its own untainted
  planner and released state (queries, result lists, visits). Its menu is the M28 affordable set from the
  shared charge, restricted to symbols valid in that picker's released state (the M28 canonical visit
  names, now a shared function `canonicalValid`). A step's effect runs only after the ledger accepted the
  debit; a refused step has no effect. Releases are serialised, so competing pickers cannot jointly pass the
  remaining balance.
- Credential id (key), context id (picker) and protected record id (version) are three separate things,
  as in M29.

## 2. Exhaustive checks (`scripts/research/m30-check.ts`)

Part A, pickers on one record (k = 2, cap 2, depth 1; adversary picks any declared signal each round, an
invalid or unaffordable one is replaced by the anchor; the joint transcript includes queries sent and
documents fetched):

| case | B | 2^B | R | joint views | O1 views | Kraft | max charge to r |
|---|---|---|---|---|---|---|---|
| sound: 2 pickers, both to O1 | 9 | 512 | 4 | 24 | 24 | 1.000 | 5.49 |
| sound: 2 pickers, P2 drains to O2 | 9 | 512 | 4 | 24 | 8 | 1.000 | 5.49 |
| sound: 3 pickers (P2 to O2) | 9 | 512 | 3 | 24 | 8 | 1.000 | 5.49 |
| N1 per-picker budgets | 9 | 512 | 4 | 625 | 25 | 1.000 | 11.81 |
| N3 menus ignore the O2 drain | 9 | 512 | 4 | 561 | 25 | 1.000 | 13.17 |

At B = 7, R = 3 the sound rows give 8 views (128 allowed) and N1 reaches 64 views with 7.81 bits charged
(> B); N3 needs the larger case to show. The main observer alone never sees either break.

Part B, derived records (code a = b = 2 bits, silent = 1 bit, R = 5; T reads the key, U a token minted
from it and drains to O2, V a copy of the token; measured secret: the key):

| case | B | 2^B | joint views | O1 views | Kraft | max charge to key |
|---|---|---|---|---|---|---|
| sound: key + token + copy | 6 | 64 | 21 | 9 | 1.000 | 5.00 |
| sound: same, key rekeyed at round 2 | 6 | 64 | 21 | 9 | 1.000 | 5.00 |
| control: independent record, key measured (its reader fixed) | 6 | 64 | 21 | 21 | 1.000 | 5.00 |
| control: independent record, other measured (key reader fixed) | 6 | 64 | 21 | 1 | 1.000 | 5.00 |
| N4 derived record gets a fresh balance | 6 | 64 | 9261 | 441 | 441.000 | 5.00 |

Tests: 6 new (`test/shared-pickers.test.ts`), including a unit test for debit-before-effect and for
competing pickers at the last bits, and one for provenance chains, rekeying a derived record, rotation of
the root and the independent control. Full suite (Node 22): 250 pass, 39 fail; the 39 failures are the
same by name as #27 (244 / 39) and #26 (236 / 39) on this checkout. The 43 reported for #26 came from
another container; rerun here, #26 also fails 39, the same set (MCP integration, SDK, dashboard and other
environment-dependent files).

## 3. Real-trace replay (`scripts/research/m30-replay.ts`)

Same traces and code as M28 (BrowseComp-Plus: Qwen3.5-35B 69 tasks, gpt-oss-120b 82, GLM-5.1 66; fixed
depth 16; B = 103.05; rates left out over the group). g tasks share one record; their steps are
interleaved round-robin. A refused picker publishes the anchor and ends. g = 2, 3 averaged over 3
groupings (consecutive and two shuffles). g = 1 reproduces M28 exactly. Budget accounting only; no answer
was checked.

| model | k | g = 1 (M28) | g = 2 tasks / groups complete | g = 3 tasks / groups complete |
|---|---|---|---|---|
| Qwen3.5 | 1 | 88.4 | 87.9 / 76.2 | 87.0 / 62.3 |
| | 4 | 69.6 | 44.0 / 24.8 | 30.0 / 1.4 |
| gpt-oss-120b | 1 | 89.0 | 89.0 / 80.5 | 85.4 / 67.9 |
| | 4 | 56.1 | 16.7 / 2.4 | 12.2 / 2.4 |
| GLM-5.1 | 1 | 86.4 | 86.4 / 74.7 | 86.4 / 60.6 |
| | 4 | 71.2 | 54.0 / 33.3 | 36.4 / 4.5 |

Running the group's tasks one after another instead of interleaved gives slightly more tasks (k = 4,
g = 2: 47.3 / 27.6 / 57.1%) and the same group completion: the first task spends what the second needed.
At k = 1 most of the group loss is the per-task visit-reference failures multiplying, not the budget.

## 4. Failed hypotheses

- "A shared hot record costs little because most tasks are cheap": false at k = 4. Median accepted tasks
  already use about half of B (47-75 bits), so two of them rarely fit one budget.
- "A per-secret charge sum catches every wrong design" (the M29 lesson, inverted): N4 keeps every charge
  within B because releases from the derived record are never charged to the key; only the Kraft sum
  (441) and the view count show it. Both checks are needed.

## 5. Prior art

- Data provenance and lineage (why/where-provenance, Buneman, Khanna and Tan 2001) and taint tracking
  through derived values (information-flow control, e.g. Myers and Liskov 1997 decentralized labels):
  labels follow derivation. S5 is the same rule applied to a disclosure budget.
- Shared budgets per data source (PINQ, McSherry 2009); as Dot notes, PINQ enforces differential privacy,
  not this transcript-count bound.
- New here: the planner-split pickers on one shared budget with exhaustive joint checks, the measured cost
  of sharing on real traces, and the finding that the two checks (Kraft and the per-secret sum) catch
  disjoint wrong designs.

## 6. Limits

- Toy models only (k = 2, cap 2, R <= 5, two or three pickers). No proof beyond M28/M29's argument.
- The ledger must see every derive, copy and drain. A copy made outside the ledger carries no ancestors,
  and nothing here detects that (the N4 failure in practice).
- Treating every derived record as fully revealing its ancestors is conservative (a token from a KDF may
  reveal little about the key); a tighter rule would need a declared leakage per derivation.
- Replay groups are arbitrary task sets, not tasks that truly share a secret; the cost is an upper-level
  estimate of what one hot record does to completion.

## 7. Next

1. Make sharing cheaper: per-group k (k = 1 for most steps, k = 4 only where the planner is unsure), or a
   reserved per-task share of B decided in public before tasks start (a fixed split of the record's
   budget, checked against the same joint bound).
2. Declared derivation leakage (a derive that publishes at most d bits of its ancestor), with checks.
3. Stronger planner (hosted inference) stays queued; needs the user's approval.
