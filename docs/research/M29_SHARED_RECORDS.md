# M29: shared records, several readers, and rekeying

Status: accounting only, research code (`src/guard/record-ledger.ts`, `test/shared-records.test.ts`,
`scripts/research/m29-check.ts`). Fictional offline ledger, not wired into the firewall. No paid API, no
Adaption. Stacked on M28 (#26). `src/guard/epoch-ledger.ts` is unchanged.

**Result.** The sound rule for a record read by several contexts is one budget per secret value, charged
by every release of every context that holds it, with menus computed from the true charge (including
drains delivered to other observers). Rekeying gives new access to the same value and keeps its budget;
only a new secret value starts a fresh budget. Exhaustive toy checks keep the joint transcript (all
observers together) within 2^B with a Kraft certificate <= 1. Three wrong designs break the budget:
per-context budgets, a rekey that resets the budget, and menus that ignore unpublished drains.

## 1. Rules

- **S1 One budget per secret value.** A record holds a version (a secret value). Each release by a context
  is charged to every version in that context's taint, whichever context released and whichever observer
  received it. Budgets are not per context and not per key.
- **S2 Menus from the true charge.** Each context's menu is the M28 affordable set with
  rem = min over its taint of (B - used), where `used` includes every charged release, also those sent to
  another observer. The bound is a joint bound over all observers (worst case: they collude). Any single
  observer sees a coarsening of the joint transcript, so it is bounded too.
- **S3 Rekey is not rotation.** `rekey` revokes the old key (no new reads with it) and issues a new key for
  the same version. The version's charge and every context's taint are kept. `rotateSecret` (a new value)
  starts a fresh version; only contexts that read just that value get a fresh budget (as M22). A tainted
  context reading the new value pays a charged `read`.
- **S4 Dependency changes are releases (M28).** A tainted context that reads another version or record
  publishes a charged `read`, charged to what it already held. An untainted context reads for free.
- **Scheduled events are public.** A rekey here is an administrator event at a fixed round. A rekey that a
  tainted agent can trigger is a choice and must be a charged symbol (as M22's `rotate`).

## 2. Exhaustive checks (`test/shared-records.test.ts`, 8 tests)

Adversary `sharedViews`: every non-fixed reader picks any declared symbol each round (non-members are
replaced by the anchor). The transcript is every event to every observer. Counts distinct joint and
O1-only transcripts, the Kraft sum of 2^-(charge to the measured secret), and the largest charge.

Table (`scripts/research/m29-check.ts`, code a = b = 2 bits, silent = 1 bit, R = 5):

| case | B | 2^B | joint views | O1 views | Kraft | max charge |
|---|---|---|---|---|---|---|
| sound: two readers, both to O1 | 4 | 16 | 5 | 5 | 1.000 | 3.00 |
| sound: drain to O2 first (unpublished) | 4 | 16 | 5 | 3 | 1.000 | 3.00 |
| sound: rekey at round 2, new reader D | 4 | 16 | 5 | 5 | 1.000 | 3.00 |
| N1 per-context budgets | 4 | 16 | 25 | 5 | 1.000 | 6.00 |
| N2 rekey resets budget | 4 | 16 | 25 | 25 | 1.000 | 6.00 |
| N3 menu ignores unpublished drains | 4 | 16 | 33 | 5 | 1.000 | 7.00 |
| sound: two readers, both to O1 | 6 | 64 | 21 | 21 | 1.000 | 5.00 |
| sound: drain to O2 first (unpublished) | 6 | 64 | 21 | 5 | 1.000 | 5.00 |
| sound: rekey at round 2, new reader D | 6 | 64 | 21 | 21 | 1.000 | 5.00 |
| N1 per-context budgets | 6 | 64 | 441 | 21 | 1.000 | 10.00 |
| N2 rekey resets budget | 6 | 64 | 399 | 399 | 1.000 | 10.00 |
| N3 menu ignores unpublished drains | 6 | 64 | 657 | 21 | 1.000 | 13.00 |

Other tests: 32 random-code cases (two readers, published or unpublished drain); rekey unit checks (old
key refused, taint and charge kept, new reader inherits the remainder); rotation vs rekey; two records
(secret 1 with a charged optional read of r2 and a fixed reader on r2; secret 2 with two readers draining
it); a combined case (three readers, an unpublished drain and a rekey, 12 random cases). All within 2^B,
Kraft <= 1, charge <= B. Full suite (Node 22): 244 pass, 39 fail; the failures are environment ones in
other files (none in the new file; 4 fewer than M28's run).

## 3. What the controls show

- All three wrong designs keep Kraft at 1: each release is honestly priced under its menu. What breaks is
  the budget (charge to the secret reaches 2B or more). So a Kraft certificate alone cannot catch them; the
  check must sum charges per secret value.
- N1 and N3 keep the main observer's own views within 2^B (5 and 21). Only the joint view exceeds it.
  A per-observer test would pass these designs; the bound has to be stated over all observers together.
- N2 breaks even the single observer: one observer gets 2^B more views of the same secret from a fresh
  reader after a rekey.
- A measurement pitfall found on the way: if a tainted context's charged read is unaffordable, it stays
  outside the second record, and its later events carry only the first secret. Checks for the second
  secret must then fix that context's choices (the test orders reads so the measured record comes first).

## 4. Prior art

- Shared privacy budget per data source, not per analyst: PINQ (McSherry, SIGMOD 2009) and the
  differential-privacy budget accounting that followed. Our S1 is the same idea for disclosure bits.
- Leakage bounded by the log of the number of distinct observations: Köpf and Basin (CCS 2007),
  min-entropy leakage (Smith 2009). Our 2^B view count is this bound.
- New here: the rule set for agent contexts (charged dependency reads, affordable-set menus from the true
  joint charge) and the rekey vs rotation distinction with checks.

## 5. Limits

- Toy models (one or two records, two or three readers, R <= 5, small codes). No proof beyond the M28
  argument (menus fixed from accounted state; conditional probabilities multiply along the joint
  transcript).
- The ledger must see every drain of a shared record, even to other observers. A drain it cannot see is
  uncharged, and no rule here fixes that.
- One context holding many records gets the smallest remaining budget, so shared hot records shrink every
  reader's menu (a usability cost, not measured on real traces).
- The M28 real-trace replay was not rerun: the epoch ledger it uses is unchanged.

## 6. Next

1. Map the record ledger onto the M26 planner split (planner untainted, pickers sharing a record) and
   replay BrowseComp-Plus with several pickers on one record.
2. A key-derivation case: two records whose secrets are related (one derived from the other) must share a
   budget; test how to declare such groups.
