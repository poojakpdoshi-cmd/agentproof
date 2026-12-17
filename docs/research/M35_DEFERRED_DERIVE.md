# M35: deferred upfront charging for computed derives (S14)

Status: accounting only, research code (`src/guard/record-ledger.ts` S14 and the N19-N21 controls,
`src/guard/chain-derive.ts` mode, `test/deferred-derive.test.ts`, `scripts/research/m35-check.ts`,
`scripts/research/m35-replay.ts`). Fictional offline ledger, not wired into the firewall. No paid API, no
hosted inference, no Adaption, no packages installed. Stacked on M34 (#32).

**Result.** An upfront derive no longer charges its parent when the record is made. It charges when the record,
or anything below it, is first read, along the composed bound. A chain whose middle record nobody holds now costs
the root exactly what one pipe derive costs (key first 8 > starts with sk: 1 bit instead of 47.8). The trigger is
a read (a scheduled `openWith`, or a `read`/`readValue`, which is itself a charged 'read' when the reader is
already tainted), so the charge depends only on what the ledger has already counted (the S7 principle). In the
restricted check every sound row stays at Kraft <= 1 with the charge sum <= B (26 rows, B = 6 and 8), and the
unheld-chain rows rise from 0.333 (upfront overcharge) to exactly 1.000. Three wrong deferral rules break it:
stopping at an unread intermediate (N19, 2.000 to 4.000), max instead of sum through one edge (N20, 2.000), and
firing at the holder's first non-anchor release (N21, 1.500 to 2.583). On BrowseComp-Plus the unheld chain
equals the pipe derive in all 24 chain / trace / group cases, up to 22 points above M34; held chains are
unchanged.

## 1. Design

- **S14 Deferred upfront** (`declared: 'deferred'`). `deriveDeclared` charges nothing and marks the edge
  pending (paid 0). On the first read of a version v (`openWith`, `read`, `readValue`), every pending edge e
  above v (child c -> parent p, bound d_e) charges p (and its S5 closure):
  - need = min(d_e, the smallest d on the path from v up to e) (with S13 this is v's own d);
  - nothing if an earlier read version below e is v or an ancestor of v (v is a function of it);
  - if earlier reads below e are functions of v, v's charge is credited with what they paid (they are replaced
    by v), so reading the end and then the middle costs the middle's d, not the sum;
  - charges through one edge add up (sibling reads reveal their joint values) and stop at d_e.
  So each parent pays at most what upfront pays (d_e per edge), and an unread intermediate costs only what its
  read descendants reveal. If a parent cannot pay while keeping the anchor reserve, the read is refused
  (`openWith` throws, `read` returns unaffordable) and changes nothing.
- **Why it is sound.** What leaves the ledger about p through c is a function of the read versions below c. Their
  joint range is at most the product of their counts and at most c's count, so log2 of it is at most the sum of
  their needs, capped at d_e. The trigger is a read, which is public (scheduled) or itself charged, so whether and
  when a deferred charge happens is a function of the counted transcript, never of a secret the reader holds.
- **Negative controls** (research-only policy flags): `unsafeDeferStopsAtUnread` (N19), `unsafeDeferMaxNotSum`
  (N20), `unsafeDeferPrivateTrigger` (N21: charges fire at the holder's first non-anchor release, a choice it
  makes from its value).

## 2. Checks (`scripts/research/m35-check.ts`, output `M35_CHECK_OUTPUT.txt`)

Root '01', length 1..3 (14 values); T = last-2 (d 2.585), T2 = bucket of T (d 1), T3 = T ends with 1 (d 1),
T4 = T2 starts with 1 (d 1), U = starts with 1, L = length (d 1.585), L2 = last digit of L. Restricted
adversary as M34 (holders split the universe only along their own values; holders of the measured record free).

**Part A, sound rule, B = 6 (B = 8 agrees):**

| scenario | upfront Kraft | deferred Kraft | root paid at start (up / def) |
|---|---|---|---|
| P1 K, P2 T, P3 U | 0.833 | 0.833 | 3.585 / 3.585 |
| P1 K, P2 T, P3 T | 1.000 | 1.000 | 2.585 / 2.585 |
| chain held: P1 K, P2 T, P3 T2 | 1.000 | 1.000 | 2.585 / 2.585 |
| chain end only: P1 K, P2 T2 | 0.333 | **1.000** | 2.585 / 1.000 |
| siblings, T unheld: P1 K, P2 T2, P3 T3 | 0.667 | **1.000** | 2.585 / 2.000 |
| P1 K, P2 T+T2, P3 T2 | 1.000 | 1.000 | 2.585 / 2.585 |
| depth 3 held | 1.000 | 1.000 | 2.585 / 2.585 |
| depth 3 end only: P1 K, P2 T4 | 0.333 | **1.000** | 2.585 / 1.000 |
| end and middle, T unheld: P1 K, P2 T4, P3 T2 | 0.333 | **1.000** | 2.585 / 1.000 |
| four holders | 0.833 | 0.833 | 3.585 / 3.585 |
| length chain end only: P1 K, P2 L2 | 1.000 | 1.000 | 1.585 / 1.585 |
| T's own budget (measure T) | 1.000 | 1.000 | 2.000 / 2.000 |
| L's own budget (measure L) | 1.000 | 1.000 | 1.585 / 1.585 |

Charge sum (largest total charge to the measured secret on any reachable state) <= B in every row. 0 of 26
deferred rows over Kraft 1 or B.

**Part B, controls (deferred, sound 1.000):**

| control | scenario | Kraft B = 6 / 8 |
|---|---|---|
| N19 stop at an unread intermediate | chain end only; depth 3 end only; siblings | 2.000; 2.000; 4.000 |
| N20 max, not sum, through one edge | siblings; siblings at depth 3 | 2.000; 2.000 |
| N21 fire at first non-anchor release | chain end only; P1 K, P2 T, P3 T; P1 K, P2 T, P3 U | 1.500; 1.833; 2.583 (sound 0.833) |

All caught by Kraft; the charge sum alone misses N19 and N20 (5.0 and 7.0, within B) and catches N21 only at
some rows (6.58 > 6, 8.58 > 8). Both checks stay necessary.

**Part C, ledger:** key first 8 (d 47.8) > starts with sk (d 1): upfront charges the root 47.8 at derive;
deferred 0 at derive, 1 after the end is read, 1 after a second read, 47.8 after the middle is read (the same as
upfront, never more). Siblings under unread T: 1, 2, then 2.585 when T is read, 2.585 after another read.
End then middle (T4 then T2): 1, 1, then 2.585 at T. A read the root cannot pay is refused and changes nothing.

Tests: 4 new in `test/deferred-derive.test.ts`. Full suite on Node 22 with no packages installed: 278 pass, 39
fail (#32: 274 / 39, the same 39, all needing dependencies). `npm run typecheck` not run.

## 3. Real-trace replay (`scripts/research/m35-replay.ts`, outputs `M35_REPLAY_*.txt`)

As M34 (BrowseComp-Plus: Qwen3.5 69 tasks, gpt-oss-120b 82, GLM-5.1 66; B = 103.05; k = 4, p = 1). end = the
chain's intermediate exists, nobody holds it; pipe = the same composition in one derive; chain = every step
held. Tasks accepted, Qwen3.5 / gpt-oss-120b / GLM-5.1:

| chain | g | end upfront (M34) | end deferred | pipe upfront |
|---|---|---|---|---|
| masked > last 4 | 2 | 66.2 / 49.2 / 67.7 | 66.2 / 49.2 / 70.2 | 66.2 / 49.2 / 70.2 |
| masked > last 4 | 3 | 63.3 / 44.7 / 65.7 | 63.3 / 47.2 / 66.7 | 63.3 / 47.2 / 66.7 |
| last 4 > Luhn | 2 | 66.2 / 49.6 / 70.2 | 69.6 / 55.3 / 71.2 | 69.6 / 55.3 / 71.2 |
| last 4 > Luhn | 3 | 63.3 / 47.2 / 67.7 | 69.6 / 54.5 / 71.2 | 69.6 / 54.5 / 71.2 |
| BIN > network digit | 2 | 62.8 / 45.5 / 65.7 | 69.1 / 53.3 / 71.2 | 69.1 / 53.3 / 71.2 |
| BIN > network digit | 3 | 61.8 / 43.5 / 62.1 | 69.1 / 52.4 / 70.7 | 69.1 / 52.4 / 70.7 |
| key first 8 > starts sk | 2 | 54.6 / 39.8 / 56.6 | 69.6 / 55.3 / 71.2 | 69.6 / 55.3 / 71.2 |
| key first 8 > starts sk | 3 | 47.8 / 37.8 / 47.0 | 69.6 / 54.5 / 71.2 | 69.6 / 54.5 / 71.2 |

End deferred equals pipe in all 24 cases. Held chains are identical under upfront and deferred (every record is
read at the start, so the same charges land at the same time). Baseline (same record / S5): g = 2 44.0 / 16.7 /
54.0. The skewed-code rows follow the same pattern (`M35_REPLAY_*.txt`). Derivations are assigned to tasks, not
taken from the traces.

## 4. Failed hypotheses

- "Sum the charges of every read below an edge." Sound but loose: reading the chain's end and then its middle
  charged the root 2 instead of 1 (Kraft 0.500 in the end-and-middle row). Fixed by crediting a read with what
  its earlier-read descendants paid.
- "Max through one edge is enough, since each read is bounded by its own d" (N20). False for siblings: two 1-bit
  views of T reveal 2 bits (Kraft 2.000).
- "Charging the read record's own parent is enough; the root will be charged when the parent is read" (N19). The
  parent may never be read; the root then pays nothing (Kraft 2.000 to 4.000).
- "Defer to the first real use (a non-anchor release)." The holder picks that moment from its value (N21, Kraft
  up to 2.583). The read is the latest safe trigger.
- "Deferral helps held chains." No: identical numbers; it only helps records nobody reads.

## 5. Prior art

- Data processing inequality and channel cascades (Cover and Thomas; Alvim et al. 2020; Espinoza and Smith 2013)
  give need = smallest d along the path; the sum rule for siblings is the subadditivity of joint entropy /
  max-leakage of a product of observations.
- Lazy evaluation of charges is the familiar "charge on first use" of capability systems and copy-on-read
  taint; privacy accounting does the same in "pay-as-you-go" or privacy filters/odometers (Rogers, Roth,
  Ullman and Vadhan 2016), which also require the decision to continue to depend only on past charges, the
  analogue of S7 here.
- New here: deferred charging over a derivation tree with composed bounds, ancestor credit and per-edge caps,
  the trigger restricted to counted reads, the restricted multi-holder check of it, the N19-N21 controls, and
  the replay showing unheld chains reach the pipe derive.

## 6. Limits

- Toy checks only (14-value root, B <= 8, up to 4 holders, R <= 5). Single-parent derives only.
- A context that holds T and later reads T2 pays T2's charge to T again (sound, slightly loose; not measured).
- A refused read is public and blocks the task; the replay counts it as not started.
- Not called from the firewall yet; replay derivations are assigned to tasks. `npm run typecheck` not run.

## 7. Next

1. Make deferred the default upfront mode (keep 'upfront' as the reference) and drop the reader-already-holds
   overcharge (credit a read by what its reader already holds).
2. Per-position output domains for mask and prefix/suffix (the masked chain is still loose).
3. Multi-parent derives with a product bound.
4. First firewall integration of deriveSpec / readValue.
