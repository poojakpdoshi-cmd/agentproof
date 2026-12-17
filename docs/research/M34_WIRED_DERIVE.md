# M34: computed derives wired into the record ledger

Status: accounting only, research code (`src/guard/record-ledger.ts` S12/S13 and the N16-N18 controls,
`src/guard/range-analyzer.ts` `inDomain`, `src/guard/chain-derive.ts`, `test/wired-derive.test.ts`,
`scripts/research/m34-check.ts`, `scripts/research/m34-replay.ts`). Fictional offline ledger, not wired into
the firewall. No paid API, no hosted inference, no Adaption, no packages installed. Stacked on M33 (#31).

**Result.** S11 now runs inside the ledger. `create(record, { domain, value })` checks the value against its
public domain; `deriveSpec(record, parent, spec)` computes d with the analyzer over the parent's own output
domain, charges it as a declared derive (upfront recommended), produces the derived value only through
`compile(spec)`, and falls back to S5 when it cannot bound the spec or the parent. Values leave the ledger only
through `readValue`, which is a read and taints the reader. Without the domain check, 627 of 900 derivation /
domain pairs under-count once out-of-domain values are admitted; with it (refuse, or keep the record unbounded
so derives fall back to S5), 0. The restricted check now handles any number of holders and chains of computed
derives: two to four holders, a derive of a derive, siblings, depth-3 chains and holders of both a record and
its derivative all stay at Kraft <= 1 (upfront 0.33 to 1.000, lazy 0.13 to 0.52). Three wrong chain rules
break it: analyzing a chained step on the root's domain (N16, 1.500 upfront), one shared cap equal to the
smallest d along a lazy chain (N17, 1.500), and an upfront chained derive that charges the root instead of its
parent (N18, 2.000 to 4.000). The lazy-mode control M33 missed at B = 6 (N14) is caught (Kraft 1.750 for
last-2) once the key's own holder is absent; the wired path makes it impossible to build anyway. On
BrowseComp-Plus the wired path reproduces M33 exactly; chains whose intermediates are held cost about what
M33's direct derives cost (they move the charge from the root to the intermediate), while a chain whose
intermediate nobody holds costs up to 24 points against one pipe derive of the same composition.

## 1. Design

- **S12 Wired derive.**
  - `create(record, { domain, value })`: with a domain and a value outside it, the record is refused (default,
    `outOfDomain: 'refuse'`) or created with an unbounded domain (`outOfDomain: 's5'`), so every derive from it
    falls back to S5. The ledger keeps the value; `domainOf(record)` exposes only the public domain.
  - `deriveSpec(record, parents, spec)`: one parent with a bounded domain and a declared mode: d =
    log2(analyzer bound over that parent's domain), charged by `deriveDeclared`. Otherwise S5 (`deriveFrom`)
    with a reason: `unbounded-spec` (opaque, HMAC, KDF), `unbounded-parent` (no domain, out-of-domain value, or
    a parent after a tuple or an S5 fallback), `no-declared-mode`, `several-parents`. The new record's domain
    is the analyzer's output domain, so a derive of a derive is analyzed over what its parent can actually
    hold. The derived value is `compile(spec)(parent value)`; if it ever falls outside the output domain the
    bound is dropped (domain null), never trusted.
  - `readValue(ctx, key)`: the only way a value leaves the ledger. It is `read` (S4): an untainted context is
    tainted; a tainted context pays a charged 'read', and is refused when the code prices no 'read'. A context
    cannot hold the key's value while its taint shows only a token (N14) unless code outside the ledger copies
    values around.
- **S13 Chain cap.** A function of a record takes no more values than the record: a chained bound is capped by
  the parent's count (`count` on each version: domain size at creation, the analyzer's bound after a derive).
  Example: the last digit of a length of a 1..3 character string takes 3 values, not 10.
- **Chains under each mode.** Upfront: a derive of T charges T (and T's S5 ancestors) d2 at derive time; the
  root already paid d1 for all of T, which covers every function of T, so it is not charged again. Lazy +
  flag: a release by a holder of T2 flows to T capped by T2's edge (d2), and on to the root capped by T's edge
  (d1), which is shared with T's own holders.
- **Negative controls** (all research-only policy flags): `unsafeSkipDomainCheck` (no check at creation),
  `unsafeChainRootDomain` (N16), `unsafeChainMinCap` (N17), `unsafeChainSkipsParent` (N18).
- **Check model** (`chain-derive.ts`): the ledger is built through `create` and `deriveSpec`; the root domain is
  enumerated and every derived value computed through `compile`; the universe is the set of distinct joint
  derived values. Each round each context moves once. A holder of the measured record is free (M32's
  convention); a quiet holder always sends the anchor; any other holder can only split the consistent universe
  along the classes of the values it holds (one group per distinct published move). Kraft and views are
  maximised over those splits by enumeration with memoisation.

## 2. Checks (`scripts/research/m34-check.ts`, output `M34_CHECK_OUTPUT.txt`)

**Part A: domain check at creation.** 300 random derivations x 3 declared domains; the records admitted are
the declared domain plus 6 values outside it (empty, other characters, too long). Bound over the declared
domain against the true range over the records whose bound is used:

| check at create | pairs | bound < true range | outside values refused | kept as S5 |
|---|---|---|---|---|
| none (UNSOUND) | 900 | **627** | 0 | 0 |
| refuse | 900 | **0** | 18 | 0 |
| s5 | 900 | **0** | 0 | 18 |

**Part B: several holders and chains** (root '01', length 1..3, 14 values; T = last-2, N 6, d 2.585; U =
starts with 1; T2 = bucket of T, N 2, d 1; T3 = T ends with 1; T4 = T2 starts with 1; L = length, N 3; L2 =
last digit of L; B = 6 and B = 8). Kraft, upfront / lazy + flag, B = 6 (B = 8 rows in the output agree):

| scenario | upfront | lazy + flag |
|---|---|---|
| P1 K, P2 T, P3 U (two derivatives) | 0.833 | 0.250 |
| P1 K, P2 T, P3 T (one derivative, two holders) | 1.000 | 0.500 |
| P1 K, P2 T, P3 T2 (chain) | 1.000 | 0.375 |
| P1 K, P2 T2, T unheld (chain end only) | 0.333 | 0.250 |
| P1 K, P2 T2, P3 T3 (siblings under T) | 0.667 | 0.229 |
| P1 K, P2 T+T2, P3 T2 (holder of both) | 1.000 | 0.375 |
| P1 K, P2 T, P3 T2, P4 T4 (depth 3) | 1.000 | 0.375 |
| P1 K, P2 T, P3 T2, P4 U (four holders) | 0.833 | 0.125 |
| P1 T, P2 T2, P3 T3, measure T (the intermediate's own budget) | 1.000 | 0.250 |
| P1 L, P2 L2, measure L (S13 cap, d 1.585 not 3.32) | 1.000 | 0.521 |

**Part C: chain controls** (sound-rule Kraft in brackets):

| control | scenario | upfront | lazy + flag |
|---|---|---|---|
| N16 chained step on the root domain (d 1 for N 3) | P1 L, P2 L2, measure L | **1.500** (1.000) | 0.750 (0.521) |
| N17 one lazy cap, the chain's smallest d | chain; holder of both; depth 3 | | **1.500** each (0.375 / 0.500) |
| N18 upfront chained derive charges the root | P1 T, P2 T2 / P1 T, P2 T2, P3 T3, measure T | **2.000** / **4.000** (1.000) | |

As in M33, lazy + flag absorbs one bit of under-counting (N16 0.75 there); upfront catches it.

**Part D: N14** (P2 knows the key, its taint shows only T; B = 6). M33 reported it uncaught with lazy + flag
for last-2 (0.792). That was the key holder P1 using up K's remainder, which then limits P2's menu. With P1
quiet the check still misses it (0.479), since P1's anchor costs drain K too; with P1 absent it is caught:
lazy 1.750 (last-2), 5.250 (predicate); upfront 3.500 / 10.500. In the wired ledger the case cannot arise:
`readValue` is the only way to the key's value, and it taints the reader (refused for a token holder when the
code prices no 'read'; a charged read otherwise).

**Part E: realistic chains** (upfront; d per step, root charged only for the first):

| chain | d per step | one pipe derive |
|---|---|---|
| card masked (last 4 kept) > last 4 of the mask | 16.10 > 13.84 | 13.84 |
| card last 4 > Luhn of the last 4 | 13.29 > 1.00 | 1.00 |
| card BIN > first digit | 19.93 > 3.32 | 3.32 |
| API key first 8 > starts with "sk" | 47.63 > 1.00 | 1.00 |
| API key length > bucket at 41 | 5.04 > 1.00 | 1.00 |
| amount bucket > bucket of the bucket | 2.32 > 1.58 | 1.58 |
| card masked > length of the mask | 16.10 > 2.81 | 2.81 |

The mask's output domain (11 symbols) loosens the next step: last 4 of the mask is bounded at 11^4 (13.84),
though only 10^4 (13.29) occur.

Tests: 7 new in `test/wired-derive.test.ts`. Full suite on Node 24 with no packages installed: 274 pass, 39
fail; #31 on this checkout is 267 / 39 (the same 39, all needing dependencies). `npm run typecheck` not run
(needs the dev dependencies; not installed).

## 3. Real-trace replay (`scripts/research/m34-replay.ts`, outputs `M34_REPLAY_*.txt`)

As M33 (BrowseComp-Plus: Qwen3.5 69 tasks, gpt-oss-120b 82, GLM-5.1 66; B = 103.05; depth 16; 3 groupings), all
records created and derived through `create` / `deriveSpec`. With g = 3, task 0 holds the root; **chain**:
task 1 holds step 1 of the root, task 2 holds step 2 of task 1's record; **direct** (M33's way): task 2 holds
steps 1 and 2 as one derive from the root. **end**: the chain's intermediate exists but nobody holds it (task 1
and 2 hold the last step); **pipe**: the same composition in one derive. Tasks accepted, k = 4, p = 1 (Qwen3.5
/ gpt-oss-120b / GLM-5.1):

| chain | g = 2 end | g = 2 pipe | g = 3 chain | g = 3 direct |
|---|---|---|---|---|
| card masked > last 4 | 66.2 / 49.2 / 67.7 | 66.2 / 49.2 / 70.2 | 64.3 / 43.1 / 69.2 | 63.3 / 46.3 / 65.7 |
| card last 4 > Luhn | 66.2 / 49.6 / 70.2 | **69.6 / 55.3 / 71.2** | 67.6 / 50.4 / 70.7 | 67.6 / 50.0 / 70.2 |
| card BIN > first digit | 62.8 / 45.5 / 65.7 | 69.1 / 53.3 / 71.2 | 64.7 / 43.5 / 68.7 | 64.3 / 47.2 / 68.7 |
| API key first 8 > starts with sk | 54.6 / 39.8 / 56.6 | **69.6 / 55.3 / 71.2** | 59.4 / 42.7 / 59.6 | 59.4 / 43.1 / 58.6 |
| baseline: same record / S5 | 44.0 / 16.7 / 54.0 | | 30.0 / 12.2 / 36.4 | |

g = 2 with one held step reproduces M33's rows exactly (last 4 66.2 / 49.6 / 70.2, BIN 62.8 / 45.5 / 65.7,
key first 8 54.6 / 39.8 / 56.6, card masked 66.2 / 49.2 / 67.7). With the skewed code at p = 0.7 the same
pattern holds (key first 8 > sk, g = 3: end 57.0 / 56.5 / 56.1, pipe 84.1 / 84.1 / 84.8). Lazy + flag on the
masked chain is within 1.2 points of upfront. Budget accounting only; derivations are assigned to tasks.

## 4. Failed hypotheses

- "Chaining is cheaper than deriving each record from the root." Only for the root: with every intermediate
  held, the chain moves the charge to the intermediate, whose holder then pays it from its own budget. Tasks
  accepted move by -3.7 to +3.5 points; neither way wins.
- "An unheld intermediate is free." Upfront charges the root for the intermediate's full range at derive time,
  whether anyone ever holds it: key first 8 > starts with sk costs the root 47.6 bits instead of 1 (about 15
  points at g = 2, up to 24 at g = 3). When the intermediate has no holder, derive the composition with one pipe spec.
- "A lazy chain leaks at most its narrowest step, so one cap of min d suffices" (N17). True for a holder of the
  chain's end, false for holders in the middle: Kraft 1.500.
- "The analyzer's output domain is as tight as its count." Not for length or bucket steps (digits) or a mask
  (adds a symbol); S13 caps by the parent's count, the mask case is still loose.
- "The M33 check cannot see N14 in lazy mode." It could not with an active key holder; dropping that holder
  exposes it (1.750).

## 5. Prior art

- Data processing inequality (Cover and Thomas, ch. 2): a function of T reveals no more about K than T, which
  is why an upfront chain charges the root once. Cascades of channels in quantitative information flow (Alvim,
  Chatzikokolakis, McIver, Morgan, Palamidessi and Smith, The Science of Quantitative Information Flow, 2020;
  Espinoza and Smith 2013 on min-entropy leakage of channel composition) give the same bound for the end of a
  chain; they do not cover a shared per-secret budget with lazy caps, where N17 fails.
- Output bounds by counting over an input domain, and the need for the input to stay inside that domain:
  Backes, Köpf and Rybalchenko 2009; Klebanov et al. 2013. Enforcing the domain at creation is input
  validation in the sense of refinement types and parse-don't-validate designs.
- Capability-style access to secret values (values only through an authorised read): object-capability
  discipline (Miller 2006) and taint tracking in information-flow systems (e.g. Jif, Myers 1999).
- New here: the derive path that computes, charges and produces the value from one spec; the domain check at
  creation with an S5 fallback; the chain cap S13; the multi-holder, chain-aware restricted check over a real
  ledger; the N16-N18 controls; and the replay of chained derivations on real traces.

## 6. Limits

- Toy checks only: one 14-value root domain, three symbols, B <= 8, up to four holders, R <= 5. Larger domains
  and more rounds are slower (the split search is exponential in the classes a holder can tell apart).
- Single-parent derives only; several parents fall back to S5.
- The ledger now holds values for records created with one, but nothing in the firewall calls it yet: the
  guarantee that values move only through `readValue` holds inside the ledger, not across the codebase.
- Output domains are coarse (mask, length, bucket); a tighter description (per-position alphabets) would
  remove the mask looseness.
- Replay derivations are assigned to tasks, not taken from the traces; no BrowseComp-Plus task handles a card
  or key. `npm run typecheck` was not run.

## 7. Next

1. Fold unheld intermediates: charge an upfront derive when its record (or a descendant) is first read, along
   the composed bound, so an unheld chain costs what one pipe derive costs.
2. Per-position output domains for mask and prefix/suffix so a chain after a mask is exact.
3. Multi-parent derives (a tuple of two records) with a product bound.
4. Call `deriveSpec` / `readValue` from the firewall's record handling (first real integration).
5. Per-step code from a real planner's confidence (still waiting for hosted inference approval).
