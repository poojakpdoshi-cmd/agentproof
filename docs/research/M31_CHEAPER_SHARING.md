# M31: making a shared record cheaper

Status: accounting only, research code (`src/guard/record-ledger.ts` S7/S8, `src/guard/record-split.ts`,
`test/cheaper-sharing.test.ts`, `scripts/research/m31-check.ts`, `scripts/research/m31-replay.ts`).
Fictional offline ledger, not wired into the firewall. No paid API, no hosted inference, no Adaption.
Stacked on M30 (#28).

**Result.** Both designs are sound, and only one of them saves bits. A code chosen per step from accounted
state (S7) keeps the joint bound (Kraft = 1, views within 2^B) and is what makes sharing cheaper, because the
cost of a shared record is mostly the price of naming the query among k candidates. A public split of B per
task (S8) is also sound but does not recover completion: an equal split loses 4 to 16 points against the M30
shared balance, pooling unused shares on a published stop gets back to about the shared number, and a split
from a public task feature (question length) moves it by at most two points. Two findings change the plan: under a
planner that is not always right, a fixed skewed code beats switching codes as the balance drains, and a k
picked privately by the tainted picker (k from its own doubt) is the leak (Kraft 7 to 10).

## 1. Design

- **S7 Code per step from accounted state.** `codeFor(rem)` picks the declared code in force for a release
  from the releasing context's accounted remainder only (shared balance, its share, all drains). Every input
  is a function of the joint transcript, so each step is still a prefix code over the menu and the M28
  affordable set applies unchanged. `RecordSplit.kNow` is the number of search candidates in the code in
  force; the planner still returns its maximum k, ranked. The same argument covers a code from the untainted
  planner's released-state view (e.g. its own confidence), but not from anything the tainted picker holds.
- **S8 Public shares.** `shares` fixes each context's share of B before any release. A context's menu uses
  the smaller of the record's remainder and its share's remainder; with the shares summing to B, the record
  can never pass B. `poolOnStop`: when a context publishes stop, its unused share is split equally among the
  other active share holders (the stop is published, so the move is accounted). Every share holder reserves
  its own anchor price, so a split pays one anchor per task.
- Negative controls. N5 (`unsafeContextCodes`): the picker privately picks the code each step. N6: the
  split is a private choice among three public-looking options. N1 from M30 (per-picker budgets, shares
  summing to 2B).

## 2. Exhaustive checks (`scripts/research/m31-check.ts`)

Pickers P1 (to O1) and P2 (drains to O2) share record r; k <= 2, cap 2, depth 1. B = 9, R = 4:

| case | joint views (2^B = 512) | O1 views | Kraft | max charge to r |
|---|---|---|---|---|
| M30 sound: shared balance, k = 2 | 24 | 8 | 1.000 | 5.49 |
| S7 k = 2, k = 1 once rem < 5 | 64 | 16 | 1.000 | 7.14 |
| S7 uniform, skewed code once rem < 5 | 48 | 11 | 1.000 | 6.63 |
| S8 equal public split | 1 | 1 | 1.000 | 0.00 |
| S8 equal split, pooled on stop | 25 | 1 | 1.000 | 5.91 |
| S8 unequal public split (B-3, 3) | 4 | 4 | 1.000 | 2.58 |
| N5 picker picks k privately each step | 279 | 42 | 10.389 | 7.14 |
| N1 per-picker budgets (shares sum to 2B) | 625 | 25 | 1.000 | 11.81 |
| N6 split chosen privately among 3 options | 7 | 4 | 2.667 | 2.58 |

B = 7 and B = 11 rows are in `M31_CHECK_OUTPUT.txt` (same pattern; at B = 11 the equal split reaches 9
views, pooled 133, shared 102). S7 rows let more transcripts through than M30 (the cheaper code buys more
steps) and keep Kraft = 1 and charge <= B. N5 and N6 keep every charge within B and are caught only by the
Kraft sum; N1 is caught by the charge sum. At small B an equal split does nothing at all: half of B does not
cover a search plus the reserved anchor.

Tests: 5 new (`test/cheaper-sharing.test.ts`). Full suite (Node 22): 255 pass, 39 fail; the 39 is the same
count as #28 (250 / 39) on this checkout; the new file passes.

## 3. Real-trace replay (`scripts/research/m31-replay.ts`)

Same traces, code and grouping as M30 (Qwen3.5 69 tasks, gpt-oss-120b 82, GLM-5.1 66; B = 103.05, depth 16,
3 groupings for g = 2, 3); the uniform k = 4 baseline reproduces M30 exactly. Budget accounting only; no
answer was checked. Rank model, synthetic: the real next query is the planner's top candidate with
probability p, otherwise rank 1 to 3 (fixed hash per task and step); under k = 1 a query that is not the top
candidate cannot be sent and the task ends. Skewed code: top candidate 0.7 of the search mass. Thresholds
at B/2. Tasks accepted, g = 2 (Qwen3.5 / gpt-oss-120b / GLM-5.1):

| design | p = 1 | p = 0.7 |
|---|---|---|
| base: shared, uniform k = 4 (M30) | 44.0 / 16.7 / 54.0 | 44.0 / 16.7 / 54.0 |
| static k = 1 | 87.9 / 89.0 / 86.4 | 2.9 / 0.0 / 0.0 |
| static skewed code | 87.0 / 84.6 / 86.4 | **60.4 / 32.1 / 66.2** |
| S7 k = 4, k = 1 once rem < B/2 | 82.1 / 80.5 / 85.4 | 27.1 / 12.2 / 31.8 |
| S7 uniform, skewed once rem < B/2 | 73.9 / 60.6 / 78.3 | 50.2 / 20.7 / 56.6 |
| S8 equal split | 34.8 / 12.2 / 37.9 | same |
| S8 equal split + pool on stop | 43.0 / 14.2 / 49.5 | same |
| S8 question-length split + pool | 44.9 / 15.9 / 48.0 | same |
| S7 skew + S8 equal split + pool | 85.0 / 81.7 / 84.3 | 55.6 / 28.0 / 61.1 |

g = 3 (p = 0.7): base 30.0 / 12.2 / 36.4; static skew 38.6 / 15.9 / 48.0; S8 pooled 23.2 / 6.9 / 33.3. One
task per record (p = 0.7) also gains from the skewed code: 84.1 / 84.1 / 84.8 against 69.6 / 56.1 / 71.2.

## 4. Failed hypotheses

- "Reserving each task a public share stops one task from starving the other, so more groups finish":
  false. Group completion never rose (Qwen3.5 g = 2: 24.8% shared, 11.4% equal split, 24.8% pooled). A task
  that needs more than its share fails, the partner rarely needs less than half, and each share reserves its
  own anchor.
- "Shrink k only when the balance runs low" is not better than choosing the right code from the start. Under
  p = 0.7 switching to k = 1 refuses every lower-ranked query (27.1% vs 44.0% for Qwen3.5), and switching to
  the skewed code late gains less than using it throughout (50.2% vs 60.4%): early steps pay the uniform
  price. Adaptivity only helps when the planner is nearly always right, and then a fixed k = 1 is better
  still.
- Question length is a weak public predictor of cost (-1.5 to +1.9 points against the pooled equal split).

## 5. Prior art

- Shannon/Huffman: the expected code length is minimised by matching the code to the source distribution;
  the gain here is exactly that, applied to the planner's rank distribution. Adaptive arithmetic coding
  (Witten, Neal and Cleary 1987) updates the model from the decoded history only, which is the S7 condition.
- Budget splitting across queries in differential privacy (e.g. PINQ, McSherry 2009; privacy filters and
  odometers, Rogers et al. 2016, which allow budgets chosen adaptively from past outputs): the same rule that
  an adaptive choice may depend only on released history. Those enforce DP, not this transcript-count bound.
- New here: the measured comparison on real traces showing the split does not pay and the code does, and
  the N5/N6 controls that pass every per-secret charge check and fail only the Kraft sum.

## 6. Limits

- The rank model is synthetic (p = 1, 0.7). M27's real 0.5B planner put the real query nowhere near top-1;
  the skewed-code gain depends on a planner whose top candidate is right most of the time, and on the code
  matching it. With a weak planner the uniform code is the safe choice.
- Toy models only (k <= 2, cap 2, R <= 4, two pickers). No proof beyond M28 to M30's argument.
- Replay groups are arbitrary task sets, not tasks that truly share a secret.
- Declared leakage per derive (part B of the plan) was not built in this milestone.

## 7. Next

1. Per-step code from the untainted planner's own ranked confidence (released state only, sound by S7),
   measured with a real planner's ranks; this needs a stronger planner (hosted inference, queued for the
   user's approval) or a calibration set.
2. Declared derivation leakage: a derived record charges its root at most a declared d bits in total, with
   a check that the derived value's range is at most 2^d and an under-declared negative control.
