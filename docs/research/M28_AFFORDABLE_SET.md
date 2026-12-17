# M28: the affordable-set schedule in the epoch ledger

Status: accounting only, in the research code (`src/guard/epoch-ledger.ts` mode `'afford'`,
`src/guard/planner-split.ts`), not wired into the firewall. No paid API, no Adaption. Stacked on M26 (#25).

**Result.** M27's affordable-set schedule is now a ledger mode that works with several epochs and
rotation. Exhaustive toy checks keep every sound case within 2^B with a Kraft certificate <= 1, and three
negative controls break it (per-symbol refusal, a hidden dependency change, a menu taken from one epoch
only). The TypeScript replay of the BrowseComp-Plus traces matches M27's Python numbers exactly on all
three models. Part B (mixed candidate lists, edit-script deltas for queries) does not close the open-web
gap: 0% of tasks fit B = 103 on all three models.

## 1. Design (mode 'afford')

- **Menu.** Before each release by context c, the public menu is: the anchor (always), plus every declared
  symbol valid in released state whose full price is at most rem - anchor price, where
  rem = min over c's taint of (B - used). Price of a member = full price + log2(menu mass). The text symbol
  is a member if some string is affordable; its mass counts exactly the affordable strings (computed by
  length; brute-force checked). A non-member is answered `unaffordable` and changes no state; the runtime
  then publishes the anchor (always a member), so a refusal is never a visible event.
- **Anchor and the empty-menu outcome (Dot's point).** The anchor is `stop` if declared, else `silent`.
  Its full price is reserved, so every charge is <= rem. When the menu holds only the anchor, the anchor
  is published at 0 bits; after a halt (rotation cap reached) the anchor alone is still accepted at 0 bits.
  With `stop` as anchor the terminal event is priced (or forced at 0 from history), so variable-length
  transcripts keep the bound.
- **Closing and rotation.** An epoch closes when B - used - anchor < cheapest non-anchor declared price
  (a function of accounted state); a closed live epoch rotates as in M22 (revoke first, cap, halt).
- **Dependency changes are releases (Dot's point).** In this mode, a context that is already tainted and
  reads a new epoch changes its own future menu, and that choice was made with tainted data. So the read
  is the symbol `read`, priced under the menu, charged to the current taint and published. Without `read`
  in the code such reads are refused. A context with empty taint reads for free.
- **Planner split.** `validSymbol` gives the menu its validity from released state: searches, stop,
  silent, query; a visit slot only if filled and canonical (the document is in no more recent list within
  the depth and at no earlier slot of its list), so each released document has one name.
- **Rekeying.** In the M22 ledger an epoch is a new secret value with a fresh budget. Re-issuing a key for
  the same protected record must not reset its budget; that is not a rotation and is not modelled here.

## 2. Exhaustive checks (`test/affordable-set.test.ts`, 9 tests)

Adversary `affordViews`: T reads epoch 1; each round optionally reads the live epoch, picks any symbol,
optionally presents a stale key; a clean context C drains the newest epoch in public. Counts distinct
transcripts and the Kraft sum of 2^-(epoch-1 charge) over them.

| case | result |
|---|---|
| one epoch, 30 random codes x B, R = 5, stale keys | views <= 2^B, Kraft <= 1, used <= B |
| several epochs: agent rotation, charged reads, fresh drain, 6 random codes x 2 B x 2 drains | views <= 2^B, Kraft <= 1, every epoch <= B |
| negative: per-symbol refusal (M22 `pending-deny`), B = 3 / 4 / 6, R = 8 | 46 / 89 / 285 views vs 8 / 16 / 64 |
| negative: hidden read (`unsafeFreeTaintReads`), B = 4, R = 6 | 16 views (= 2^B) with 0 bits charged; Kraft 16; sound: 1 view |
| negative: menu from the oldest epoch only (`unsafeMenuOldestOnly`), B = 14 | newer epoch charged 14.72 > 14 |
| empty menu, halt, non-member, renormalised price | as designed |
| text code mass vs brute force over all strings (alphabet 2, length <= 4) | equal to 1e-12 |
| planner split in afford mode, R = 5-6, B = 6 / 8 / 10 | views <= 2^B |

Full suite (Node 22): 236 pass, 43 fail; the 43 failures are the same environment-related set as before
this change (compared by name).

## 3. Real-trace replay (`scripts/research/m28-replay.ts`)

Same traces as M27 (BrowseComp-Plus: Qwen3.5-35B 69 tasks, gpt-oss-120b 82, GLM-5.1 66), fixed:16 visit
code, B = 103.05, no rotation, share of all tasks accepted:

| model | k | M22 schedule TS / M27 Py | afford TS / M27 Py |
|---|---|---|---|
| Qwen3.5 | 1 | 88.4 / 88.4 | 88.4 / 88.4 |
| | 4 | 66.7 / 66.7 | 69.6 / 69.6 |
| gpt-oss-120b | 1 | 89.0 / 89.0 | 89.0 / 89.0 |
| | 4 | 43.9 / 43.9 | 56.1 / 56.1 |
| GLM-5.1 | 1 | 86.4 / 86.4 | 86.4 / 86.4 |
| | 4 | 69.7 / 69.7 | 71.2 / 71.2 |

These are schedule gains (budget accounting), not answer quality: no task's answer was checked.

## 4. Part B: mixed candidates and edit deltas (offline Python, project files m28/)

Per search the agent sends the cheapest of: pick one of its last 4 released queries; one of them plus a
token edit script (length 2^-d, op type, position, new token under the M25 token code); or the raw query.
Copy context: task question, released queries, returned results.

| model | raw only | + recent-query picks | + 1-term edit | + <= 3-term edits | searches using an edit (<= 3) |
|---|---|---|---|---|---|
| Qwen3.5 | 0% fit | 0% | 0% | 0% | 4.2% |
| gpt-oss-120b | 0% | 0% | 0% | 0% | 37.1% |
| GLM-5.1 | 0% | 0% | 0% | 0% | 4.9% |

Exact repeats are rare (0-3% of searches); one-term edits apply to 0.1-9% of searches. Agents write new
queries, so text deltas do not replace an untainted planner. Leak check (toy, Kraft over descriptions):
sound 0.50-0.72; free positions 1.90, case-folded pricing 1.08, free script length 1.89 (all > 1).

## 5. Limits

- Toy models; the general argument is Dot's: a menu fixed before selection from the observer's history,
  q(a) = p(a)/p(A) >= p(a), conditional probabilities multiply along a fixed-length transcript.
- The observer is the ledger's public log, which here includes charged reads; a deployment must make
  reads, rotations and every drain of a shared epoch visible to that observer, or the menu leaks.
- The anchor's full price is reserved in every epoch (a cost when the anchor is expensive).
- Rekeying the same record is not modelled. Part B token weights are M25's untuned ones.

## 6. Next

1. A stronger planner (Dot: queued for later approval; needs hosted inference or multi-sample traces).
2. Shared records and private budgets: two persistent records read by several contexts, with the observer
   fixed in the code (Dot's fictional offline ledger), before any firewall wiring.
