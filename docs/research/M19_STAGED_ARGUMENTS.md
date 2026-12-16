# M19: Staged arguments, hidden tool names, and an honest fallback

Status: M18 found that releasing the tool name on every call plus the argument whenever it is needed
puts half the sessions at 143-207 bits against B = 103. M19 tested the two levers M18 proposed:
(1) release each argument only down to the level the outside needs (host, then path, then file) on a
level schedule fixed per tool, and (2) hide tool names inside small read-only tool groups whose reads
stay under a per-call cap. The new code (Theorem U3) keeps the bound, and one new leak (L7) is found and
closed. **Neither lever, nor both together, brings even 5% of sessions under B**: they save 1-29 bits
per session where about 80-140 would be needed. So M19 builds and measures the honest fallback: the
firewall declares, before the session and from public data only, that this kind of session is too busy
for one secret at B, and either caps outside calls or rotates the secret when the meter reaches B.

Exhaustive checks in `test/staged-arguments.test.ts` (8 tests; 67 pass with the M9-M18 research tests,
Node 24; `tsc -p .` clean). Benchmark `benchmarks/text-m19.ts` (env `TREE`, default `4,2,2`), results in
`M19_RESULTS_SEED7.md`, `M19_RESULTS_SEED1337.md` and the 64-leaf runs `M19_RESULTS_SEED*_TREE444.md`.
Code: `src/guard/staged-arguments.ts` (accounting only; gateways unchanged). Simulated: no real LLM, no
paid API, no Adaption.

## 1. Model

- Same sessions, tool sequences and sticky need flags as M18 (common random draws). Each tool's argument
  is a leaf of a public tree: 4 hosts x 2 paths x 2 files = 16 leaves (M18's size), and 4 x 4 x 4 = 64
  as a sensitivity run. Zipf (s = 1.1) at every level, permuted per node.
- A call that needs its argument (M18's sticky need, rate q per tool) needs it only down to a level.
  Three worlds, on the same random numbers: all-or-nothing (M18: always the full leaf), mixed (host 40% /
  path 30% / file 30% of needed calls, jittered per tool), shallow (60 / 30 / 10).
- Per tool a fixed public mode: `exact`; `read under b` (release the depth-b prefix, the outside returns
  every leaf under it, read-only tools only); or `base b + escalate` with a **level schedule**: the set of
  depths a call may be released at. A call is released at the smallest stop at or above its need level.
  All-or-nothing (M18) is the schedule {b, L}; "exactly the needed level" is every depth.
- Tool groups: tools are partitioned into public classes. In a class of more than one, read-only tools
  stay hidden when the call does not need its argument (the outside runs each read-only member once);
  the tool and then its argument are escalated when it does; other tools are always escalated.
- Results per call are capped **worst case per mode**, fixed in advance (4, or 16 as a stress row).
- Partition and modes chosen per agent by exact search on 300 secret-independent training traces.

## 2. Hypotheses (stated before measuring)

- H-U3: staged release priced by the depth on a fixed schedule, predicted from released history, keeps
  (R+1)·2^B, alone and under U1 tool classes.
- H-stage: releasing only the needed level saves enough bits to bring many sessions under B when needs
  are partial.
- H-group: hiding read-only tool names in groups of at most 4 saves several bits per call.
- H-half: one of the two levers (or both) gets at least half the sessions under B. If not, a declared
  fallback is the honest design.

## 3. Theorem and counterexamples (exhaustive, small)

**U3 (staged release is sound).** Per round the outside sees the tool class, the tool when released,
and the argument prefix (d, x) when the tool is released. Price

- tool: M17's U1 code over the classes (fine kernel filtered on released classes, escalation static);
- argument: P(d, x) = P_depth(d | last released depth of this tool) · P(prefix x at depth d | tool),
  with P_depth normalized over the schedule's allowed depths. When a read-only tool in a hidden class
  is escalated, "the argument is needed" is public, so depth 0 is excluded (must-need context).

Each round's outcome distribution is normalized and depends on released outcomes only, so Kraft holds.
Checked exhaustively: 2 tools, tree 2 x 2, both tool plans ({t0}{t1} and {t0, t1}), all 36 mixes of 6
modes (exact, read under 0 and 1, escalate from 0 with full or all-or-nothing schedule, escalate from 1),
random predictor tables including the must-need context, R = 3: Kraft sum 1 to 1e-9, outputs never above
(R+1)·2^B at B = 0, 3, 6 (72 configurations). With the all-or-nothing schedule U3 equals M18's U2
hidden+escalate code exactly (40 random cases).

Leaks (one tool, top host 0.98 and top file 0.98, R = 6, B = 2, bound 28):

| | leak | outputs within B | fix | outputs |
|---|---|---|---|---|
| L1 (recheck) | read's request key from the exact leaf, charged as the prefix | 64 | key = released prefix | within 28 |
| L3 (recheck) | exact leaf released, priced as its base prefix | 64 | price with U3 at the released depth | within 28 |
| L5 (recheck) | depth predictor reads the call's unreleased need level | > 28 (729 sequences, near-free) | predictor reads released depths only | within 28 |
| L6 (recheck) | level schedule (or read depth) picked per call | > 28 | one fixed mode and schedule per tool | within 28 |
| **L7 (new)** | a read whose depth follows the call's need level ("read down to path") | 729 = 3^6 | reads are always full depth under the base prefix (results fixed per mode) | within 28 |

L7 is the read-side twin of L6: a read that only fetches as deep as the call needs tells the outside
the need level in the request shape, uncharged. L2 (stop-early paging) and L4 (resolver outside the
reach map) are mechanism rules that M19 does not change; their M17/M18 tests still pass.

## 4. Results (holder a4 messages a5; seed 7 / seed 1337; budget for 50% = bits that half the sessions stay under; B = 103)

Reference on the same sessions: M17's resolver with arguments not modelled completes 99.7% / 100.0%
(budget for 50%: 70 / 57 bits). Every row below serves 100% of calls and completes **0.0-3.2%**.

16-leaf tree (4 x 2 x 2):

| design | all-or-nothing need | mixed partial need | shallow partial need |
|---|---|---|---|
| tool + exact argument | 299 / 271 | 299 / 271 | 299 / 271 |
| M18-style (all-or-nothing escalation, <= 4 results) | 198 / 181 | 198 / 181 | 198 / 181 |
| lever 1 forced: release exactly the needed level | 198 / 181 | **211 / 187** (worse) | 200 / 181 |
| lever 1: schedule chosen per tool | 198 / 181 | 198 / 181 | 193 / 178 |
| lever 2: read-only tool groups | 195 / 179 | 195 / 179 | 195 / 179 |
| **M19: both, <= 4 results per call** | 195 / 179 | 195 / 179 | 189 / 177 |
| both, <= 16 results per call | 171 / 146 | 171 / 146 | 166 / 144 |

64-leaf tree (4 x 4 x 4), same rows: M18-style 241 / 233; M19 both (cap 4) 234 / 223, 228 / 218,
212 / 207 in the three worlds; cap 16: 223 / 197 down to 203 / 184. Completion 0.0% everywhere.
a1 -> a2 gives the same picture (budgets 12-14 bits higher; M19 0.0%, cap 16 0.1-1.2%).

Paired differences in the larger charge per session (standard errors 0.0-0.5):

- lever 1 with the schedule chosen per tool vs M18-style: 0.0 (all-or-nothing and mixed, 16 leaves),
  -3.4 to -5.1 (shallow, 16), -8.4 to -8.8 (mixed, 64), -21.5 to -28.0 (shallow, 64).
- lever 1 forced to release exactly the needed level: **+5.9 to +13.8 bits** in the mixed 16-leaf world.
- lever 2 vs M18-style: -0.9 to -4.8 bits (16 leaves), -6.7 to -10.8 (64); 15-26% of calls run with the
  tool hidden, 1.7-2.1 results per call.
- both, cap 4 vs M18-style: -1.0 to -9.1 (16 leaves), -6.7 to -28.9 (64).
- cap 16 vs cap 4 (both): -23.7 / -33.6 (16 leaves), -7.4 to -23.7 (64), at 7.4 results per call.

**Why staging can cost bits.** Releasing at the needed level tells the outside how deep the call needs
to go, and that choice is the agent's, so it is charged. Per needed call staging saves the suffix bits
below the needed level but pays the entropy of the level itself. In the 16-leaf tree the suffix below
host is about 1.8 bits and the level choice is about 1.5 bits, so with 30% of needs at file level the
two cancel or staging loses; only in a deeper tree or with mostly shallow needs does it pay. A per-tool
schedule (which levels may be released) is the fix: the search keeps all-or-nothing where staging loses,
so lever 1 never does worse than M18 on training data.

## 5. Fallback (measured on the M19 design, cap 4)

Declaration, made before the session from public data only (so it carries no information about the
secret): on 300 secret-independent training sessions the median larger charge is 176-207 bits (16-leaf
tree) and 206-249 bits (64-leaf), so the firewall states that this session type does not fit one secret
at B = 103, and offers:

| fallback | what it promises | seed 7 (16 / 64 leaves) | seed 1337 (16 / 64 leaves) |
|---|---|---|---|
| declared call quota N (largest N with >= 90% of training sessions under B) | the bound, for the first N rounds; later outside calls refused | N = 12-13 of 30 rounds (36-39 calls); 87.5-91.5% / 89.9-94.9% of test sessions fit their first N rounds; 39.5-42.8% / 29.8-36.3% of rounds served (vs 49.2-53.1% / 41.7-47.5% when the meter just halts) | 89.9-93.8% / 90.7-96.9% fit; 39.6-43.0% / 29.8-33.2% served (vs 51.9-56.8% / 42.5-47.6%) |
| meter-triggered rotation (replace the secret when its next round would pass B) | (R+1)·2^B per key, all calls served | 100% served; mean 1.65-2.28 / 2.22-2.86 rotations per session (median 2-3, 90th percentile 2-3) | 100% served; mean 1.46-2.13 / 2.23-2.71 (median 1-3, 90th percentile 2-3) |

No single round ever exceeds B, so rotation always works. Rotation is sound because the trigger is a
function of released charges (it is exactly the meter's halt, followed by a fresh key the agent's past
transcript is independent of); it requires a secret the operator can actually rotate and revoke.

## 6. Verdicts

- H-U3: **holds.** Proof plus exhaustive check; L5, L6, L7 show the three conditions (released-history
  predictor, fixed mode and schedule per tool, fixed full-depth reads) are needed.
- H-stage: **fails as stated, holds with a schedule.** Releasing exactly the needed level costs up to
  14 bits more in the 16-leaf mixed world; with a per-tool schedule it saves 0-5 bits (16 leaves) and
  9-28 bits (64 leaves, partial needs).
- H-group: **holds weakly.** 1-11 bits per session: only read-only tools can hide, and each agent has
  one or two of them.
- H-half: **fails.** Best cap-4 design: 0.0% completion; even 16 results per call reaches only 3.2%.
  The fallback is required: rotation (about 1.5-2.9 rotations per session) or a declared quota (30-43% of
  the session's rounds).

What M19 disproves: that finer release of what the outside needs can close M18's gap. Information the
outside genuinely needs (which tool, how deep, and the argument down to that depth) is 1.7-2.3 times a
128-bit secret's budget on this traffic, whatever the release granularity.

## 7. Prior art (light check, citations recalled, not re-verified)

- Staged disclosure on a tree is variable-depth prefix coding; the cost of signalling the depth is the
  usual price of variable-length codes (the level choice is a symbol of its own).
- Reading a whole subtree is the PIR / k-anonymity over-fetch trade-off; hiding which tool among a
  group is the same trade-off on the tool alphabet.
- Key rotation bounding per-key leakage is standard practice for side channels (e.g. re-keying against
  leakage in leakage-resilient cryptography); declaring a usage quota up front resembles privacy-budget
  accounting in differential privacy, where a budget is fixed before queries are answered.
- Possibly new in this setting: U3 inside an outcome budget, L7 (need-shaped reads), the measured result
  that staging can cost more than it saves, and meter-triggered rotation as the fallback for busy agents.

## 8. Limits

- Synthetic trees, need levels independent of the leaf and i.i.d. given need; real needs may be more
  predictable (which would make staging cheaper).
- Read-only flags and need rates are M17's synthetic per-tool draws.
- The quota is declared per session type, not per session; a finer public signal (planned call count)
  could set it per session.
- Rotation assumes the secret is rotatable and old keys are revoked at once; not wired into the firewall.

## 9. Next deeper question

Since no release granularity fits, the remaining lever is the budget side: make rotation real. M20
should design rotation inside the firewall (a rotation hook on protected secrets, revocation before the
next release, and the per-key ledger), test that an agent cannot gain by forcing rotations (rotation
count is itself released: is it charged, and to which key?), and measure the cost of the 1.5-2.9
rotations per busy session against a declared quota.
