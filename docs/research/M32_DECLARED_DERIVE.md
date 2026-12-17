# M32: declared leakage per derived record

Status: accounting only, research code (`src/guard/record-ledger.ts` S9, `src/guard/declared-derive.ts`,
`test/declared-derive.test.ts`, `scripts/research/m32-check.ts`, `scripts/research/m32-replay.ts`).
Fictional offline ledger, not wired into the firewall. No paid API, no hosted inference, no Adaption.
Stacked on M31 (#29).

**Result.** A derive can publish a declared leak d instead of inheriting its root in full (M30 S5), and the
joint bound still holds: against a token holder that acts on the token alone, the best adversary reaches a
Kraft sum of exactly 1.000 for both sound variants, with and without M31's per-step code (S7). The derived
record gets its own balance, so tasks that hold only a low-range derivative stop draining the root. On the
BrowseComp-Plus traces, two tasks per record at k = 4 go from 44.0 / 16.7 / 54.0% (M30) to 69.1 / 53.3 /
71.2% with d = 4 and 66.2 / 49.2 / 68.7% with d = 16 (one task per record: 69.6 / 56.1 / 71.2%). The gain
vanishes as d approaches B/2. The rule only applies to derivations with a small range (a predicate, a
bucket, a truncation); a full-length token from a KDF or HMAC has d equal to its length and gains nothing.

## 1. Design

- **S9 Declared derive.** A scheduled, public derive `deriveDeclared(record, parents, d)` declares that the
  derived value takes at most 2^d values as the parents vary: a fixed public function of the parents, checked
  against its range, never chosen by a tainted context. The new record has its own balance B and no full
  ancestors. Its parents (and their S5 ancestors) are charged at most d bits in total through that derive:
  - `upfront`: d bits charged to the parents at derive time, nothing later. Refused if a parent cannot pay
    while keeping its anchor reserve (the refusal is public).
  - `lazy-flag`: 1 bit at derive time, then every charge to the derived record (or anything derived from it)
    flows to the parents as min(bits, cap left); the cap starts at d - 1 and is shared by everything
    downstream. The flag bit is the 1 + min(c, d) description length: either the token's own code or its
    value, plus one bit to say which.
  - Menus of contexts holding the derived record respect every parent a release can reach: a parent
    constrains the menu unless the cap left on the path stays below its remainder minus the anchor price. S7
    codes take that same remainder.
- A derive whose d is chosen by a context (e.g. from the secret) must publish the choice as a charged
  symbol; the checks use 1 bit for a choice between two values of d.
- Negative controls: `lazy` without the flag bit; under-declared d (below log2 of the true range); undeclared
  (fresh balance, M30 N4); d chosen privately (N9); holder menus and S7 codes that ignore capped parents
  (`unsafeIgnoreCaps`, N10).

## 2. Exhaustive checks (`scripts/research/m32-check.ts`, output `M32_CHECK_OUTPUT.txt`)

The M29 to M31 check lets every context choose freely. That is the wrong measure here: a token holder
that chose freely would be holding the key. The new check (`src/guard/declared-derive.ts`) lets P1 (holds K)
choose freely and lets P2 (holds T = f(K), N values) act on T and the public transcript only, so at each of
its steps P2 splits the N token values among its moves. A dynamic program gives the adversary's best Kraft
sum and view count. Code silent 1 / a 2 / b 2 bits, anchor silent; P1 releases to O1, P2 to O2.
B = 6, R = 5 (views / max Kraft / Kraft if P2 were free / max charge to K):

| case | N = 2 | N = 4 |
|---|---|---|
| S5 full inheritance (M30) | 14 / 0.688 / 1.000 / 5.00 | 20 / 0.969 / 1.000 / 5.00 |
| S9 upfront, d = log2 N | 22 / **1.000** / 10.5 / 5.00 | 20 / **1.000** / 5.25 / 5.00 |
| S9 lazy + flag, d = log2 N | 22 / **1.000** / 10.5 / 5.00 | 20 / **1.000** / 5.25 / 5.00 |
| lazy, no flag bit | 22 / 1.000 / 10.5 / 5.00 | 24 / **1.063** / 4.69 / 5.00 |
| N7 under-declared (d one less), upfront or lazy + flag | 42 / **2.000** | 44 / **2.000** |
| N8 undeclared, fresh balance | 42 / **2.000** | 84 / **4.000** |
| S9 + S7 (code by remainder), both variants | 22 / 1.000 | 20 / 1.000 |
| S9 + S7 lazy + flag, over-declared d = 4 | 8 / 0.344 / 0.688 / 5.00 | 12 / 0.469 / 0.688 / 5.00 |
| N10 same, holder menus ignore caps | 10 / 0.125 / 1.313 / **7.00** | 20 / 0.250 / 1.313 / **7.00** |
| chain K -> T (d 2) -> T2 (d 1), P2 holds T2 | 10 / 0.500 | |
| N9 d chosen privately in {1, 2}, T has 4 values | | >= 44 / **2.0 to 3.0** |
| d chosen in {1, 2}, published and charged 1 bit | 22 / 1.000 (both trees) | |

B = 8, R = 6 shows the same pattern (S9 1.000 with 86 / 84 views against S5's 30 / 52; N7 2.000; N8 2.000 /
4.000; N10 charges K 10.00 bits at B = 8; lazy without flag exactly 1.000 there).

Reading the table:
- Both sound variants hit Kraft 1.000 exactly: the bound is tight, and S9 lets more transcripts through
  than S5 (22 vs 14 at N = 2, 86 vs 30 at B = 8), which is the point: S5 overcharges a low-range derive.
- The "Kraft if P2 free" column is above 1 for every S9 row. S9 is only sound if the holder of T holds nothing
  else derived from K. A holder that also reads K must take K's full taint (the S4 charged read covers that).
- Without the flag bit the lazy variant passed 1 at B = 6, N = 4 (1.063). The theoretical worst case is 2.
- N7, N8 and N9 keep every charge within B and are caught only by Kraft. N10 is the reverse: Kraft stays
  low (the holder is refused less often but the transcripts are few), but K is charged past B; only the
  charge sum catches it. Both checks stay necessary (the M30 lesson).
- Over-declaring is sound but costs: with d = 4 the holder's menu is tied to K's remainder until the cap is
  used, so views fall to 8 (below S5's 14 at N = 2).

Tests: 5 new (`test/declared-derive.test.ts`): upfront and lazy + flag charges, a cap shared down a chain,
refused derives, holder menus at a low parent remainder, the Kraft bound with and without S7, and every
negative control. Full suite (Node 22, no dependencies installed): 260 pass, 39 fail; #29 on this checkout
is 255 / 39, and the new file passes.

## 3. Real-trace replay (`scripts/research/m32-replay.ts`, output `M32_REPLAY_OUTPUT.txt`)

Same traces, code, groupings and synthetic rank model as M30 and M31 (BrowseComp-Plus: Qwen3.5 69 tasks,
gpt-oss-120b 82, GLM-5.1 66; B = 103.05; depth 16; 3 groupings for g = 2, 3). Task 0 of each group holds the
root; each other task holds its own record, either the same root (M30), a full-inheritance derive (S5) or a
declared derive. M30's base and M31's skewed code reproduce exactly (S5 equals the shared record, as it
should). Budget accounting only; no answer was checked. Tasks accepted, g = 2 (Qwen3.5 / gpt-oss-120b /
GLM-5.1):

| design | k = 4 | skewed code, p = 0.7 |
|---|---|---|
| one task per record (g = 1) | 69.6 / 56.1 / 71.2 | 84.1 / 84.1 / 84.8 |
| M30 shared or S5 derived | 44.0 / 16.7 / 54.0 | 60.4 / 32.1 / 66.2 |
| S9 d = 4 (both variants) | **69.1 / 53.3 / 71.2** | **84.1 / 84.1 / 84.8** |
| S9 d = 16 upfront | 66.2 / 49.2 / 68.7 | 80.7 / 80.1 / 81.8 |
| S9 d = 32 upfront | 59.9 / 43.1 / 61.1 | 77.3 / 65.0 / 78.3 |
| S9 d = 32 lazy + flag | 60.4 / 43.1 / 62.6 | 78.7 / 65.4 / 78.8 |
| S9 d = 64 upfront | 51.2 / 34.6 / 51.5 | 62.3 / 50.0 / 63.1 |
| S9 d = 64 lazy + flag | 45.9 / 16.7 / 53.5 | 62.3 / 34.6 / 66.7 |

g = 3, k = 4: base 30.0 / 12.2 / 36.4; d = 4 68.1 / 52.0 / 70.7; d = 16 63.3 / 44.7 / 65.7. With g = 3 and
d = 64 upfront, the second derive cannot be paid (2 x 64 > B), so no group completes.

## 4. Failed hypotheses

- "Lazy charging is always at least as good as upfront, since it never charges more." False for large d.
  While the cap is large, the holder's menu is tied to the root's remainder, so the lazy holder is refused
  when the root runs low; upfront frees the holder at once. At d = 64, k = 4, gpt-oss-120b: 16.7% lazy
  against 34.6% upfront. Lazy wins only when holders spend little (d = 32, g = 3, skewed code at p = 1: 82.6 vs 80.7 for Qwen3.5).
- "Charge min(bits, d) and nothing else." Unsound in principle (Kraft up to 2) and seen once in the toy
  (1.063); the flag bit fixes it.
- "The free-adversary check of M29 to M31 validates declared derives." It cannot: it flags every sound S9
  design (Kraft 5 to 42), because it lets the token holder act as if it held the key. The check has to model
  what the holder actually holds.

## 5. Prior art

- Quantitative information flow: leakage of a deterministic function bounded by log2 of its range (Smith
  2009, min-entropy leakage; Köpf and Basin 2007), and the chain rule for composing channels. S9's d is that
  bound, declared and enforced per derive.
- Declassification policies that say how much may be released (Sabelfeld and Sands 2009, the "what"
  dimension; delimited release, Sabelfeld and Myers 2004) and quantitative declassification budgets.
- Escape codes in data compression (a flag bit choosing between two descriptions) give the 1 + min(c, d) form.
- New here: per-derive caps inside a shared disclosure ledger, the shared downstream cap, the
  restricted-adversary check that the free check cannot replace, and the measured completion on real traces.

## 6. Limits

- d is information-theoretic: it is the log of the derivation's range. A 256-bit token from a KDF or HMAC has
  d = 256 and gets nothing from S9; a computational argument would be needed and is out of scope.
- d must come from the derivation's public definition, checked against its range. Nothing here verifies a
  real function's range; the toy checks enumerate it.
- The holder of a derived record must hold nothing else derived from the root; any read of the root goes
  through the S4 charged read and full taint.
- Toy models only (3 symbols, R <= 6, two holders, N <= 4). The restricted check assumes P2's strategy
  depends on T and the public transcript only.
- Replay pairs are arbitrary task sets, and d is a parameter, not measured from a real derivation.

## 7. Next

1. Range checks for real derivations (predicates, buckets, truncations) so d is computed, not asserted, with
   an under-declared control on a real function.
2. A holder that reads both the root and a derivative, with the restricted check extended to it.
3. Per-step code from the untainted planner's own ranked confidence (M31 next 1), still waiting for a
   stronger planner (hosted inference, queued for approval).
