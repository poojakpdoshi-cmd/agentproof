# M33: computed ranges for derived records

Status: accounting only, research code (`src/guard/range-analyzer.ts`, `src/guard/record-ledger.ts` S10 and
the lazy-cap correction, `src/guard/declared-derive.ts`, `test/computed-ranges.test.ts`,
`scripts/research/m33-check.ts`, `scripts/research/m33-replay.ts`). Fictional offline ledger, not wired into
the firewall. No paid API, no hosted inference, no Adaption, no packages installed. Stacked on M32 (#30).

**Result.** d no longer has to be declared. A small closed language covers the derivations agents apply to
secrets (predicates, bucketing, prefix and suffix truncation, last-4, masking, a length value, pipes and
tuples of these); the analyzer bounds the number of outputs over a public description of the root's domain,
and d = log2 of that bound. Anything it cannot bound (an opaque function, an HMAC or KDF) falls back to S5
full inheritance. Against enumeration the sound analyzer never under-counts (0 of 3,104 random derivation /
domain pairs; exact in 2,301), and the M32 restricted-adversary check stays at Kraft <= 1 with computed d.
Three wrong analyses and two side-output functions trusted by their labels push Kraft to 1.5 to 7.0.

Two soundness bugs in M32 were found and fixed on the way:
- **N13 (M32 cap rule with one context holding both).** When a context holds the root and a derivative, its
  releases used up the derive's cap although the root already paid them in full. The cap ran out unpaid and
  later derivative-only holders leaked for free: Kraft 1.25 to 2.38 (lazy + flag). **S10** fixes it: a
  release that already charges every parent in full does not touch the cap. Kraft <= 1 in every both-holder
  case checked.
- **N15 (M32 lazy cap of d - 1).** Lazy + flag charged at most d in total (flag 1 + cap d - 1). The flag
  argument needs 1 + min(c, d): at B = 6, N = 5 to 8 it reaches Kraft 1.013 to 1.031 (M32 only checked N = 2
  and 4, where it happens to sit at 1.000). The cap now starts at d (total 1 + d). This makes lazy + flag
  sound but costly in the toys (Kraft about 0.5, fewer views), so **upfront is the recommended mode**; it is
  tight at 1.000 for every N from 2 to 9.

On the BrowseComp-Plus traces with d computed for real derivations, two tasks per record at k = 4 go from
44.0 / 16.7 / 54.0% (M30, and the S5 fallback) to 69.6 / 55.3 / 71.2% for a Luhn check (d = 1), close to the
one-task-per-record ceiling 69.6 / 56.1 / 71.2%; card last-4 (d = 13.3) gives 66.2 / 49.6 / 70.2%, a card BIN
(d = 19.9) 62.8 / 45.5 / 65.7%, an API key's first 8 characters (d = 47.6) 54.6 / 39.8 / 56.6%.

## 1. Design

- **S11 Computed d.** `analyze(spec, domain)` returns an upper bound on the outputs of `spec` over the root's
  public domain (alphabet, length range), or null. `deriveWithSpec` calls `deriveDeclared(record, parents, d)`
  with d = log2(bound), or `deriveFrom` (S5) on null. The derived value must be produced by `compile(spec)`,
  the definition the analyzer read; its output is one canonical string (no extra fields, no error text).
  Bounds per step (A = alphabet size, L over the length range):
  - predicate (Luhn, startsWith, endsWith, length between, charset only, per-position pattern): 2.
  - prefix n / suffix n (last-4 is suffix 4): sum over L < n of A^L, plus A^n if a length >= n occurs.
  - mask keeping f first and l last characters (same length; values of length <= f + l fully masked): sum over
    L of (L <= f + l ? 1 : A^(f + l)). The length is part of the output and is counted.
  - length: number of possible lengths.
  - bucket (strict integer parse in a radix, k edges): k + 1, plus 1 for the failed-parse bucket unless every
    domain character is a digit of the radix and the length is at least 1.
  - pipe: the smallest bound along the steps, each step analyzed on the previous step's output domain.
  - tuple: product of the parts' bounds.
  - everything capped by the domain size. Unknown input domain (after a tuple) or an opaque step: null (S5).
- **S10 Holders of both.** In `flow`, if every parent of a declared edge is already charged at least the full
  amount of the release (because the releasing context holds it, or another path reached it in full), the
  edge's cap is not used. Old rule kept as `unsafeCoveredUsesCap` (N13).
- **Lazy cap correction.** `lazy-flag` charges 1 bit at derive time and then flows capped at d (was d - 1).
  Old rule kept as `unsafeLazyCapMinusFlag` (N15).
- `openWith(ctx, keys)`: a scheduled, public start that hands a context several records before it releases
  anything (needed for the both-holder checks without a charged 'read').
- Negative controls: `mask-ignores-length`, `bucket-no-fail`, `suffix-fixed-length` (N11a-c, wrong range
  bounds); `trustLabels` (N12, an opaque function analyzed as the spec its label names): a "last1" that also
  returns the full value in a debug field (N12a) and a predicate whose error text holds the value (N12b);
  N13; N14 (a context reads the root but is charged as a holder of the derivative only); N15.

## 2. Checks (`scripts/research/m33-check.ts`, output `M33_CHECK_OUTPUT.txt`)

**Part A: analyzer bound against enumeration.** 400 random derivations (seeded) x 8 small domains (63 to
11,110 values: binary, ternary, decimal, hex, mixed letters and signs).

| analysis | pairs bounded | fell back to S5 | bound < true range | bound = true range |
|---|---|---|---|---|
| sound analyzer | 3,104 | 96 | **0** | 2,301 |
| N11a mask ignores length | 3,104 | 96 | **296** | 1,997 |
| N11b bucket forgets the failed parse | 3,104 | 96 | **135** | 2,240 |
| N11c last-n counts only A^n | 3,104 | 96 | **150** | 2,154 |

**Part B: restricted Kraft check (M32's token-holder adversary) with computed d**, N = the true range of
the compiled function on a 14-value domain, B = 6 / R = 5 and B = 8 / R = 6. Upfront: Kraft 1.000 for every
derivation (predicate, length, bucket with and without a failure bucket, last-1, last-2, prefix 2, mask,
tuple, pipe); lazy + flag (corrected) 0.50 to 0.58. Controls (upfront / lazy, both B): N11a 2.500 / 1.250,
N11b 1.500 / 0.750, N11c 1.500 / 0.781, N12a 7.000 / 3.500, N12b 4.000 / 2.000. The analyzer itself returns
null for both N12 functions, so they fall back to S5 (Kraft 1.000 / 0.938). Lazy + flag absorbs one bit of
under-counting (total 1 + d), so N11b and N11c pass Kraft there; upfront catches all five.

**Part B2: lazy cap sweep**, d = log2 N exactly:

| B, R | N | upfront | M32 lazy (cap d - 1, N15) | M33 lazy (cap d) |
|---|---|---|---|---|
| 6, 5 | 2 / 4 | 1.000 / 1.000 | 1.000 / 1.000 | 0.500 / 0.531 |
| 6, 5 | 5 / 6 / 7 / 8 | 1.000 each | **1.013 / 1.021 / 1.027 / 1.031** | 0.575 / 0.583 / 0.589 / 0.594 |
| 8, 6 | 2 to 9 | 1.000 each | 0.877 to 1.000 | 0.500 to 0.521 |

**Part C: one context holding both** (d computed: predicate, bucket of 3, last-2). H1: P1 holds K and T, P2
holds T only. H2: P1 holds K, P2 holds K and T (free). With S10, Kraft <= 1 everywhere (upfront 0.917 to 1.000,
lazy 0.50 to 0.58; H2 0.17 to 0.50) and K is never charged past B. N13 (M32 cap rule, lazy): 1.250 (bucket),
1.375 / 1.542 (last-2, B = 6 / 8), 1.500 (M32 toy N = 4); with the M32 lazy cap as well it was 1.625 / 2.000
on the M32 toy. Upfront has no cap and is not affected. N14 (reads K, charged as a T holder): 10.5 / 3.5
upfront; with lazy + flag 5.25 for the predicate but 0.79 for last-2 at B = 6, which neither check catches at
this size.

**Part D: computed d for real derivations** (realistic domains): Luhn check on a 16-digit card 1; email at the
company domain 1; API key length within a range 1; amount bucket with 4 edges 2.32; birth year by decade
3.81; API key length (32 to 64) 5.04; card last 4 13.29; card masked keeping last 4 (13 to 19 digits) 16.10;
(Luhn ok, last 4) 14.29; email first 3 characters 15.97; card BIN (first 6) 19.93; API key first 8 characters
47.63; HMAC or KDF: none, S5.

Tests: 7 new in `test/computed-ranges.test.ts`; 2 M32 tests updated for the lazy cap (chain charges, and the
under-declared lazy control now uses 2 bits of under-declaration). Full suite on Node 24 with no packages
installed: 267 pass, 39 fail; #30 on this checkout is 260 / 39 (the same 39, all needing dependencies).

## 3. Real-trace replay (`scripts/research/m33-replay.ts`, outputs `M33_REPLAY_*.txt`)

As M32 (BrowseComp-Plus: Qwen3.5 69 tasks, gpt-oss-120b 82, GLM-5.1 66; B = 103.05; depth 16; 3 groupings),
with each other task of a group holding a derivation of the root whose d the analyzer computed. Which task
holds which derivation is an assignment, not something read from the traces; the traces supply the spend.
Budget accounting only; no answer was checked. Tasks accepted (Qwen3.5 / gpt-oss-120b / GLM-5.1):

| derivation (computed d) | g = 2, k = 4 | g = 3, k = 4 | g = 2, skewed code, p = 0.7 |
|---|---|---|---|
| one task per record (g = 1) | 69.6 / 56.1 / 71.2 | | 84.1 / 84.1 / 84.8 |
| M30 shared record, or HMAC/KDF (S5 fallback) | 44.0 / 16.7 / 54.0 | 30.0 / 12.2 / 36.4 | 60.4 / 32.1 / 66.2 |
| Luhn ok (1.00), upfront | **69.6 / 55.3 / 71.2** | 69.6 / 54.5 / 71.2 | 84.1 / 84.1 / 84.8 |
| amount bucket (2.32), upfront | 69.1 / 54.5 / 71.2 | 69.6 / 53.7 / 71.2 | 84.1 / 84.1 / 84.8 |
| year by decade (3.81), upfront | 69.1 / 53.3 / 71.2 | 69.1 / 52.0 / 70.7 | 84.1 / 84.1 / 84.8 |
| key length (5.04), upfront | 68.6 / 53.3 / 70.2 | 68.1 / 51.2 / 70.7 | 83.6 / 84.1 / 84.8 |
| card last 4 (13.29), upfront | 66.2 / 49.6 / 70.2 | 63.3 / 47.2 / 67.7 | 81.6 / 81.3 / 81.8 |
| card masked (16.10), upfront | 66.2 / 49.2 / 67.7 | 63.3 / 44.7 / 65.7 | 80.7 / 80.1 / 81.8 |
| card BIN (19.93), upfront | 62.8 / 45.5 / 65.7 | 61.8 / 43.5 / 62.1 | 79.7 / 77.6 / 81.3 |
| key first 8 (47.63), upfront | 54.6 / 39.8 / 56.6 | 47.8 / 37.8 / 47.0 | 70.0 / 56.9 / 69.2 |

Lazy + flag (corrected) is within about 1 point of upfront in the replay (the toys' cost does not show at
B = 103). M32's points line up: d = 4 there gave 69.1 / 53.3 / 71.2, d = 16 gave 66.2 / 49.2 / 68.7.

## 4. Failed hypotheses

- "M32's lazy + flag is sound for any declared d." False: the cap of d - 1 after the flag bit reaches Kraft
  1.031 at B = 6, N = 8. M32's sweep (N = 2, 4) missed it.
- "A context may hold both the root and a derivative as long as it takes the root's full taint" (M32 §6).
  Not enough under the M32 cap rule: its releases spent the derive's cap without charging it. Needs S10.
- "Lazy beats upfront when holders spend little." With the corrected cap, lazy is never better than upfront
  in the toys, and within about a point in the replay. Upfront is the mode to use.
- "Counting the kept characters bounds a mask." The masked length is an output too (N11a: 296 under-counts).
- "Checks on N alone validate an analyzer." Only with the derivation run as compiled: a function whose label
  is right but which returns a debug field or puts the value in its error text has N = the whole domain.

## 5. Prior art

- Quantitative information flow: leakage of a deterministic program bounded by log2 of its output range
  (Smith 2009; Köpf and Basin 2007); counting outputs by abstract interpretation or model counting (Backes,
  Köpf and Rybalchenko 2009; Klebanov et al. 2013, #SAT for QIF; Phan, Malacaria et al. 2012, symbolic QIF).
  S11 is a deliberately tiny case of this: a closed language where the count is closed form.
- Declassification policies ("what" may be released: Sabelfeld and Sands 2009; delimited release, Sabelfeld and
  Myers 2004) and data masking standards (PCI DSS display of at most the first 6 and last 4 card digits).
- Channels outside the declared output (termination, Askarov et al. 2008; exceptions and extra fields) are why
  QIF tools analyze the program, not its interface.
- New here: computed d feeding a per-derive cap in a shared disclosure ledger, the both-holder cap rule (S10),
  the corrected lazy cap, enumeration plus restricted-adversary checks on the same derivations, and the
  replay on real traces.

## 6. Limits

- The bound is over the public domain description. If the real secret falls outside it (a longer key, other
  characters), the bound can be wrong; the domain must be enforced when the record is created.
- Only the closed language is bounded. Real code paths must be rewritten into it; anything else is S5.
- d is information-theoretic: a full-length KDF or HMAC output gains nothing (as in M32).
- Toy models only (3 symbols, B <= 8, two holders, N <= 14). N14 with lazy + flag at B = 6 is not caught by
  either check; upfront catches it.
- Replay derivations are assigned to tasks, not taken from the traces; no task in BrowseComp-Plus actually
  handles a card or key.

## 7. Next

1. Wire S11 into the record ledger's derive path so a firewall can only derive through `compile(spec)`.
2. A domain check at record creation (reject values outside the declared domain).
3. More than two holders and chains of computed derives in the restricted check.
4. Per-step code from a real planner's confidence (still waiting for hosted inference approval).
