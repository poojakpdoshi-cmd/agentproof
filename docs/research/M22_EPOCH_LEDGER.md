# M22: epoch ledger, review of M21's rotation (Dot), and what rotation resets

Status: replaces M21's `KeyLedger` for rotation in the research code. Accounting only, not in the
firewall. Simulated only: no real LLM, no paid API, no Adaption. Part 2 (real traces) did not run: the
download host was blocked (section 6).

**Result.** All four points of Dot's review of M21 hold when checked exhaustively, and the central one is
larger than M21's tests could show: M21 charged results by key, not by where their data came from, so a
context that read key-1 data kept releasing it under keys 2 and 3. The new `EpochLedger` charges every
release to every epoch whose data reached the releasing context, schedules rotation from accounted state
only, prices symbols itself from a validated public code, and authorizes every call before touching
state. Every model checked stays within (R+1)2^B.

**What rotation resets, and what it does not.** Rotation gives a fresh budget only to contexts that have
read nothing but the new epoch. It does not reset anything for data read under an old key, for a context
that saw such data, or for a result that was in flight when the key changed: those stay charged to the old
epoch for good, and once that epoch is closed they are refused. Revoking a key makes the old credential
useless; it does not make data read with it public.

Code: `src/guard/epoch-ledger.ts` (`EpochLedger`, `priceCode`, `epochViews`), `test/epoch-ledger.test.ts`
(8 tests).

## 1. Dot's points, checked

| point | claim | check on M21's KeyLedger | verdict |
|---|---|---|---|
| D1 | trigger uses the pending release's price | trigger alone is a stop time and stays in M21's per-key bound; but a deny that depends on the pending price and keeps the epoch open grows without bound (below) | holds as a design rule |
| D2 | in-flight / old-epoch results accepted under the new key | context T read key-1 data, B = 3, R = 3, 8 outcomes of 3 bits, cap 2: in-flight result only 64 views, T keeps releasing 512 views; bound 32 | holds, and wider than stated |
| D3 | validate trusted, finite, nonnegative charges | one NaN charge: every later 3-bit release accepted (100 of 100 under B = 3); -3 charges refill the budget; -Infinity makes it endless | holds |
| D4 | check authorization before state changes | `release(99, ..., 10)` with an unknown key halts the ledger; `requestRotation()` takes no key, so anyone can spend the cap and halt it | holds |
| D5 | the M21 checks do not prove safe rotation across epochs | M21 counted views per key; data derived from key 1 but released under key 2 was not in key 1's view | holds |

M21's per-key result stays true as stated (each key's own view is within its bound). The mistake was the
threat model: it treated each key as the protected thing, so data read with key 1 left key 1's ledger
when the key changed.

## 2. The fix: `EpochLedger`

Per call, in this order (a refused call changes no state):

1. **Authorize.** The context must be registered and present the live key. Stale, revoked and unknown
   keys, and unknown contexts, are refused before anything else (D4).
2. **Price.** The ledger prices the symbol from a declared public code: `symbol -> probability`, checked
   at construction (finite, in (0, 1], Kraft sum <= 1, a `silent` symbol, every price within B). The
   caller never supplies bits (D3).
3. **Dependencies.** The release depends on every epoch in the context's taint (the epochs it has read
   from, as the M9 reach map would record). If any is closed, refuse. This reads accounted state only.
4. **Charge** every epoch in the taint. Rotation never lowers an epoch's charge (D2).
5. **Schedule.** After the charge, close any epoch left with less than the code's largest price. If the
   live epoch closed, rotate (revoke first, then issue) or halt at the cap. So whether the next release
   fits is known before it is chosen; no pending release is denied or rotated on its own price (D1).
6. **Agent rotation** is the symbol `rotate` in the code, charged like any other release, so the choice
   to rotate is never free.

## 3. Checks (exhaustive, small models)

- **D2 fixed.** Same model as above (8 outcomes, B = 3, R = 3), the agent may present the stale key and
  a fresh context publishes after rotation: 8 views for caps 0, 1, 2 (bound 32). T gets one 3-bit
  release, then epoch 1 closes and T is refused under every later key.
- **Agent rotation.** Code {o0, o1, silent, rotate} at 1/4 each, R = 4, cap 3, stale keys: 4 views at
  B = 2 (bound 20), 16 at B = 4 (bound 80); at most 4 epochs.
- **D1.** Code {a 1/2, b 1/8, c 1/8, silent 1/4}, B = 3, one tainted context. With an M21-style
  pending-price deny that publishes `denied` and keeps the epoch open, the number of transcripts is
  exactly (R^2 + 3R + 4)/2: 29, 46, 67 at R = 6, 8, 10 (enumeration and an independent DP agree), and
  it passes the bound (R+1)2^B from R = 14 (121 vs 120; 862 vs 328 at R = 40). With the accounted
  schedule it is 4 at every R. A deny that halts instead would be a stop time and stay bounded; the
  schedule avoids the question.
- **Random codes.** 6 random codes (3-4 symbols, with and without `rotate`), R = 4, B = cmax + 1..3, cap
  2, stale keys and a fresh context: all within (R+1)2^B, at most 3 epochs.
- **Fresh context.** After the scheduled rotation, a context that read only epoch 2 releases on epoch 2's
  budget; the context that read epoch 1 is refused (`closed`) under key 2.

Tests: `test/epoch-ledger.test.ts` 8 pass; `test/rotation-ledger.test.ts` 6 pass (M21's L8 and per-key
L9 checks still hold). Full suite (Node 22): 216 pass, 39 fail, the same 39 environment-related failures
as before. Typecheck not run (no local TypeScript install).

## 4. What this changes in M20 and M21

- M20's stress result "rotation serves 100% with at most 1 rotation per task" is only valid if each
  rotation comes with a fresh context that carries no results read under the old key. An agent that keeps
  its context across rotation gets no new budget for anything that depends on what it already read. That
  is the realistic case for a single agent loop, so rotation is mostly a way to protect the credential,
  not a way to extend a session's disclosure budget.
- M21's rule 1 ("trigger from released charges only") is replaced by the accounted schedule; rule 2
  (revoke first) and rule 3 (declared cap) stay; rule 4 (halt at the cap) stays; rule 5 (per-key ledger)
  becomes a per-epoch ledger with charges by data dependency, not by key.
- The taint is only as good as the reach map that supplies it (M9-M17). A wrong or incomplete taint
  reopens D2.

## 5. Limits

- Small exhaustive models only (R <= 10 enumerated, DP to R = 40, up to 8 symbols). The general argument
  is that every symbol a context publishes is charged under a Kraft-complete code to each epoch it
  depends on, and each epoch's total is capped at B, but it is not proved here for every size.
- Lock-step: each round publishes exactly one symbol. Refusals on the agent's behalf show as `silent`
  (charged) or a stop; timing outside lock-step is M6's problem.
- Assumes trusted dependency tracking per context. Contexts never shed taint; a design that clears
  context on rotation would need to show nothing old survives in it (memory, files, tool caches).

## 6. Part 2: real traces (not run)

Planned: a small offline sample of one model's search trajectories from the BrowseComp-Plus release
(Hugging Face dataset `liuqi6777/bcp_search_agent_trajectory`) to measure repeated document visits,
overlapping results, result sizes and how often a 4-result cap would bind. The download host
`huggingface.co` is not allowed by this session's network settings (HTTP 403 from the proxy), so Part 2
stopped there, as planned. Adding `huggingface.co` to the session's network allowlist would let the next
milestone run it. No live URLs from inside traces were fetched and nothing was paid for.

## 7. Next

Run the real-trace measurement once `huggingface.co` is reachable; then measure, on those traces, how
often an agent would need results across a rotation (which the epoch ledger now charges to the old
epoch), and set B and the rotation cap from that.
