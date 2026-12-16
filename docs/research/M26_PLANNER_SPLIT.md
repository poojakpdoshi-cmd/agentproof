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
