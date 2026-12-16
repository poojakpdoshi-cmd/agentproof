# M26: untainted planner split in code (part 1)

Status: design in the research code, on top of the M22 epoch ledger. Accounting only, not in the
firewall. Simulated only: no real LLM, no paid API, no Adaption. The third-model test (gpt-oss-120b) is
not part of this piece.

**Result.** M25's best open-web design is now code: an untainted planner writes k candidate queries, and
the tainted agent can only send charged step signals (`search:i`, `visit:j`, `stop`, `silent`) or, as an
escape, its own raw query priced as the exact string. Exhaustive toy checks show the sound split stays
within (R+1)2^B, and that each of M25's leaks L15, L16 and L17 comes back, past the bound, as soon as the
matching rule is switched off.

Code: `src/guard/planner-split.ts` (`PlannerSplit`, `stepCode`, `splitViews`), text channel added to
`src/guard/epoch-ledger.ts` (`TextPolicy`, `releaseText`, `textBits`, `addPreSecret`, `noteUntainted`,
`clone`, `stateKey`), `test/planner-split.test.ts` (10 tests).

## 1. Design

- **Planner.** A ledger context that never reads the secret. Its input (`PlannerView`) is built by the
  split from four things only: task text that existed before the secret, the queries actually sent, the
  results the provider returned for them (provider order, hard cap), and documents visited by reference.
  The agent has no field in it. Planner queries are charged to no epoch, because they depend on none.
- **Tainted agent.** Sends one signal per step, each a symbol of a declared public code (`stepCode(k,
  resultCap, probabilities)`), priced and charged by the ledger to every epoch in the agent's taint.
  `search:i` sends planner candidate i of k; `visit:j` fetches result j of the latest released list.
  Effects run only after the charge is accepted; a refused step changes no state.
- **Raw-query escape (optional).** `{kind: 'query', raw}` is the symbol `query` plus the exact raw string
  under a public text code the ledger owns: P(raw) = w [raw in ctx] / |ctx| + (1 - w) U(raw), U uniform
  over lengths 1..maxLen and over the alphabet. The code sums to at most 1 and its largest price counts
  in cmax, so the M22 schedule still closes epochs from accounted state only (D1).

## 2. M25 and M24 rules, and where they are enforced

| rule | enforcement |
|---|---|
| M25-1 price the exact raw string (L17) | `textBits` prices `raw` itself; `release('query')` is refused, text only via `releaseText` |
| M25-2 code context only released or pre-secret (L15) | ledger copy context = pre-secret text (`addPreSecret`, refused after any read), strings the ledger released, and text noted by an untainted context (`noteUntainted` refuses tainted contexts) |
| M25-3 non-personalised search (L16) | provider must declare `personalised: false`; it is called with the query string only |
| M25-4 planner never sees tainted output; candidates from untainted data | `PlannerView` has no agent field; agent notes stay private |
| M24 fixed fetch order | results kept in provider order, cut to `resultCap` |
| M24 visits by reference to released results | `visit:j` valid only for j < length of the latest released list |
| M24 code not dependent on unreleased choices | code fixed at construction; validity of a signal depends only on released state |

## 3. Exhaustive toy checks (bound (R+1)2^B)

| case | setting | views | bound | verdict |
|---|---|---|---|---|
| sound split, all 8 signals + notes | k = 2, cap 2, B = 8, R = 3-5 | 44 | 1,024-1,536 | within |
| sound split, all 8 signals | B = 12, R = 4 / 6 | 441 / 446 | 20,480 / 28,672 | within |
| L15 sound: agent notes (8 values) + search | B = 8, R = 4 | 1 | 1,280 | closed |
| L15 unsafe: planner reads agent notes | B = 8, R = 6 | > 1,792 | 1,792 | EXCEEDS |
| L16 unsafe: personalised ranking (3 secret bits per search), planner copies top result | B = 8, R = 6 | > 1,792 | 1,792 | EXCEEDS; refused by default |
| L17 sound: exact raw string, alphabet {a, A}, copy weight 0.9 | B = 10, R = 20 | 35 | 21,504 | within |
| L17 unsafe: priced lower-cased, raw sent | B = 10, R = 20 | > 21,504 | 21,504 | EXCEEDS |

Full suite (Node 22): 226 pass, 39 fail, the same 39 environment-related failures as before M26.
Typecheck not run (no local TypeScript install).

## 4. Limits

- Toy models only; the general argument is the M22 one (every published symbol or string is charged
  under a code with Kraft sum <= 1 to every epoch it depends on), not proved for every size.
- The planner is trusted to be a pure function of its view. Nothing here checks that a real LLM planner
  has no hidden channel to the tainted agent (shared memory, tool state, timing).
- `personalised: false` is a declaration. The split cannot tell whether a real search API ranks by
  account, cookies or location; that has to be configured at the provider.
- Visits refer only to the latest result list (as M24's reference code); older lists need a wider code.
- Large raw-query escapes raise cmax and close epochs early; in practice a raw query costs ~60-70 bits
  (M25), about one per secret.

## 5. Next

Test the split on real traces: replay BrowseComp-Plus tasks with a planner model and a tainted picker,
including a third model (gpt-oss-120b), and measure completion with 1-of-4 picks against free search.

## 6. Part 2 slice: real-trace replay (BrowseComp-Plus, Qwen3.5)

Offline replay of the same 69 Qwen3.5-35B-A3B tasks as M23-M25 (first ~25 MB of the trace file, re-fetched
because the earlier copy did not outlive its session; data stays outside the repo and project files)
through the actual `PlannerSplit` and `EpochLedger`. Script: `scripts/research/m26-replay.ts`.
There is no secret in BrowseComp, so the planner stands in for an untainted planner that writes the real
queries (candidate 0 = the recorded query, k - 1 fillers; the agent picks 0). The provider replays each
recorded result list (provider order, cap 4). Step code: public, leave-one-task-out search / visit / stop
rates (Laplace), silent 1/64, picks uniform over k, visits by reference (half the visit mass on the latest
list, half shared by older lists back to depth H). B = 103.05, one epoch, no rotation.

Check: with the code M25 used (visits to any released result), the replay reproduces M25's numbers
exactly: median 18 / 66 / 115 bits and 100% / 84.1% / 47.8% under B for k = 1 / 4 / 16.

The split itself, with its fixed code and the M22 schedule:

| k (picks) | depth H | accepted (task completes) | refused by budget schedule | stopped by a visit the split cannot name | median charge, accepted |
|---|---|---|---|---|---|
| 1 | 16 | 88.4% | 0 | 8 | 21 |
| 4 | 16 | **66.7%** | 16 | 7 | 53 |
| 16 | 16 | 39.1% | 39 | 3 | 49 |
| 1 | 64 | 92.8% | 0 | 5 | 24 |
| 4 | 64 | 65.2% | 19 | 5 | 55 |

Visit references: 60% of visits are not to the latest result list (47 of 117 are; 25 one list back,
then a long tail to 34 back). Latest-list-only references (part 1's default) stop 43 of 69 tasks, so
`visitDepth` was added. Five tasks open a document that never appeared in any released top-4 list; the
split correctly refuses those (the hard cap of M20 binds).

What costs the gap from M25's 84% to 67% at k = 4: (1) the fixed public code must price old-list references
for every visit (~3 bits more than a reference into exactly the released set); (2) the M22 schedule closes
an epoch once the remaining budget is below the largest symbol price, so a task stops a few bits before B;
(3) 7 tasks need references the split cannot name. Among tasks the split can name, 46 of 62 (74%) fit.

Limits: one model, 69 tasks, no secret in the tasks; filler candidates mean the 1-of-k price is only the
uniform pick cost, not a test of whether a real planner's 4 candidates include a good query.

Next: a planner model that writes 4 real candidates and a picker, on a second and third model
(gpt-oss-120b), and a visit-reference code that adapts to released state (priced by the ledger like the
text channel) instead of a fixed depth.
