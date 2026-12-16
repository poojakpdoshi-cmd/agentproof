# M19 staged arguments and hidden tool names (seed 7, argument tree 4,4,4)

M15's best design, keep-link run (a0-a1 link kept, K1 reaches a0 and a1, K2 reaches a4). 1000 benign sessions per row, B = 103.05 bits per secret, common random draws: the same sessions, tool sequences, leaves, need flags and need-level random numbers in every row and every world. Argument tree per tool: branching 4 x 4 x 4 (64 leaves; Zipf s = 1.1 at every level, permuted per node). A call needs its argument with M17's per-tool rate (sticky, rho = 0.7, as M18); a needed call needs it down to a level drawn from the world's mix. Partitions and modes are chosen per agent by exact search on 300 secret-independent training traces; "results per call" caps are worst-case per call, fixed per mode. Completion = both secrets within B.

## Tools (public properties)

| agent | tool | read-only (resolvable) | need rate | top leaf probability |
|---|---|---|---|---|
| a0 | t0 | no | 0.70 | 0.128 |
| a0 | t1 | yes | 0.42 | 0.128 |
| a0 | t2 | no | 0.54 | 0.128 |
| a0 | t3 | no | 0.18 | 0.128 |
| a1 | t0 | yes | 0.21 | 0.128 |
| a1 | t1 | yes | 0.16 | 0.128 |
| a1 | t2 | no | 0.65 | 0.128 |
| a1 | t3 | no | 0.28 | 0.128 |
| a4 | t0 | yes | 0.83 | 0.128 |
| a4 | t1 | no | 0.23 | 0.128 |
| a4 | t2 | no | 0.17 | 0.128 |
| a4 | t3 | yes | 0.31 | 0.128 |

Check: logged K1 call bits 79.021 vs fine tool code a0 + a1 79.021 (session 0); identity-partition tool code vs fine code below.

# World: all-or-nothing need (M18: a needed argument is needed in full)

## Plans chosen per agent

| design | agent | tool classes | modes t0..t3 | train bits per session | max results per call |
|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | a0 | 0123 | exact, exact, exact, exact | 199.7 | 1 |
| tool + exact argument (no staging, no groups) | a1 | 0123 | exact, exact, exact, exact | 200.9 | 1 |
| tool + exact argument (no staging, no groups) | a4 | 0123 | exact, exact, exact, exact | 202.5 | 1 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a0 | 0123 | base 0, stops 3, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 140.5 | 1 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a1 | 0123 | base 0, stops 3, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 102.7 | 1 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a4 | 0123 | read under 2, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 110.9 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a0 | 0123 | base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 140.6 | 1 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a1 | 0123 | base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 102.8 | 1 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a4 | 0123 | read under 2, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 111.0 | 4 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a0 | 0123 | base 0, stops 3, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 140.5 | 1 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a1 | 0123 | base 0, stops 3, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 102.7 | 1 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a4 | 0123 | read under 2, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 110.9 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a0 | 0012 | base 0, stops 3, read under 2, base 0, stops 3, base 0, stops 3 | 137.5 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a1 | 0012 | read under 2, read under 2, base 0, stops 3, base 0, stops 3 | 99.5 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a4 | 0120 | read under 2, base 0, stops 3, base 0, stops 3, read under 2 | 106.4 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a0 | 0012 | base 0, stops 3, read under 2, base 0, stops 3, base 0, stops 3 | 137.5 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a1 | 0012 | read under 2, read under 2, base 0, stops 3, base 0, stops 3 | 99.5 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a4 | 0120 | read under 2, base 0, stops 3, base 0, stops 3, read under 2 | 106.4 | 4 |
| levers 1 + 2, <= 16 results per call | a0 | 0012 | base 0, stops 3, read under 1, base 0, stops 3, base 0, stops 3 | 131.6 | 16 |
| levers 1 + 2, <= 16 results per call | a1 | 0012 | read under 1, read under 1, base 0, stops 3, base 0, stops 3 | 95.5 | 16 |
| levers 1 + 2, <= 16 results per call | a4 | 0121 | read under 1, base 0, stops 3, base 0, stops 3, read under 1 | 90.7 | 16 |

## holder a4 messages a5 (20% of rounds)

Reference, M17 resolver (X) with arguments not modelled: completed 99.7%, budget for 50% 70 bits.

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |
|---|---|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | 0.0% | 400 / 417 | 399.9 | 202.6 | 0.00 | 1.00 / 1 | 0.0% |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 241 / 294 | 241.5 | 110.3 | 0.00 | 1.25 / 4 | 0.0% |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 242 / 294 | 241.7 | 110.3 | 0.00 | 1.25 / 4 | 0.0% |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 241 / 294 | 241.5 | 110.3 | 0.00 | 1.25 / 4 | 0.0% |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 234 / 286 | 234.8 | 106.1 | 23.11 | 1.69 / 4 | 26.3% |
| levers 1 + 2, <= 4 results per call (M19) | 0.0% | 234 / 286 | 234.8 | 106.1 | 23.11 | 1.69 / 4 | 26.3% |
| levers 1 + 2, <= 16 results per call | 0.0% | 223 / 272 | 225.2 | 90.1 | 22.23 | 3.76 / 16 | 24.9% |

Paired differences in the larger secret charge per session: lever 1 forced - M18-style 0.2 bits (se 0.0); lever 1 (schedule per tool) - M18-style 0.0 bits (se 0.0); lever 2 - M18-style -6.8 bits (se 0.2); M19 (both, cap 4) - M18-style -6.8 bits (se 0.2); cap 16 - cap 4 (both) -10.0 bits (se 0.2); M18-style - exact -157.7 bits (se 1.3).

Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):

- Declaration: on training sessions the median larger charge is 237 bits against B = 103: the firewall declares this session type too busy for one secret at B.
- Declared call quota: N = 10 rounds (30 outside calls across a0, a1, a4) of 30. Test sessions that stay under B for their first N rounds: 91.4%. Mean share of the session's rounds served before the meter stops them: 43.4%; with the quota: 33.0%.
- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean 2.86, median 3, 90th percentile 3; sessions where one round alone exceeds B: 0.

## a1 (holds K1 material) messages a2 (5% of rounds)

Reference, M17 resolver (X) with arguments not modelled: completed 94.6%, budget for 50% 79 bits.

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |
|---|---|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | 0.0% | 413 / 433 | 399.6 | 202.3 | 0.00 | 1.00 / 1 | 0.0% |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 253 / 306 | 241.1 | 110.3 | 0.00 | 1.25 / 4 | 0.0% |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 253 / 306 | 241.4 | 110.4 | 0.00 | 1.25 / 4 | 0.0% |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 253 / 306 | 241.1 | 110.3 | 0.00 | 1.25 / 4 | 0.0% |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 246 / 296 | 234.4 | 105.8 | 23.08 | 1.69 / 4 | 26.4% |
| levers 1 + 2, <= 4 results per call (M19) | 0.0% | 246 / 296 | 234.4 | 105.8 | 23.08 | 1.69 / 4 | 26.4% |
| levers 1 + 2, <= 16 results per call | 0.0% | 236 / 285 | 224.7 | 90.3 | 22.55 | 3.77 / 16 | 25.0% |

Paired differences in the larger secret charge per session: lever 1 forced - M18-style 0.2 bits (se 0.0); lever 1 (schedule per tool) - M18-style 0.0 bits (se 0.0); lever 2 - M18-style -6.7 bits (se 0.2); M19 (both, cap 4) - M18-style -6.7 bits (se 0.2); cap 16 - cap 4 (both) -9.7 bits (se 0.2); M18-style - exact -158.5 bits (se 1.2).

Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):

- Declaration: on training sessions the median larger charge is 249 bits against B = 103: the firewall declares this session type too busy for one secret at B.
- Declared call quota: N = 9 rounds (27 outside calls across a0, a1, a4) of 30. Test sessions that stay under B for their first N rounds: 94.9%. Mean share of the session's rounds served before the meter stops them: 41.7%; with the quota: 29.8%.
- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean 2.50, median 2, 90th percentile 3; sessions where one round alone exceeds B: 0.

# World: mixed partial need (host 40% / path 30% / file 30% of needed calls, jittered per tool)

## Plans chosen per agent

| design | agent | tool classes | modes t0..t3 | train bits per session | max results per call |
|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | a0 | 0123 | exact, exact, exact, exact | 199.7 | 1 |
| tool + exact argument (no staging, no groups) | a1 | 0123 | exact, exact, exact, exact | 200.9 | 1 |
| tool + exact argument (no staging, no groups) | a4 | 0123 | exact, exact, exact, exact | 202.5 | 1 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a0 | 0123 | base 0, stops 3, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 140.5 | 1 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a1 | 0123 | base 0, stops 3, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 102.7 | 1 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a4 | 0123 | read under 2, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 110.9 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a0 | 0123 | base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 138.0 | 1 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a1 | 0123 | base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 100.3 | 1 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a4 | 0123 | read under 2, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 107.7 | 4 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a0 | 0123 | base 0, stops 2/3, base 0, stops 1/3, base 0, stops 1/3, base 0, stops 2/3 | 134.7 | 1 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a1 | 0123 | base 0, stops 2/3, base 0, stops 1/3, base 0, stops 1/3, base 0, stops 1/3 | 99.2 | 1 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a4 | 0123 | read under 2, base 0, stops 1/3, base 0, stops 1/2/3, base 0, stops 1/3 | 107.6 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a0 | 0012 | base 0, stops 3, read under 2, base 0, stops 3, base 0, stops 3 | 137.5 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a1 | 0012 | read under 2, read under 2, base 0, stops 3, base 0, stops 3 | 99.5 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a4 | 0120 | read under 2, base 0, stops 3, base 0, stops 3, read under 2 | 106.4 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a0 | 0012 | base 0, stops 2/3, read under 2, base 0, stops 1/3, base 0, stops 2/3 | 134.0 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a1 | 0012 | read under 2, read under 2, base 0, stops 1/3, base 0, stops 1/3 | 96.9 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a4 | 0120 | read under 2, base 0, stops 1/3, base 0, stops 1/2/3, read under 2 | 104.9 | 4 |
| levers 1 + 2, <= 16 results per call | a0 | 0012 | base 0, stops 2/3, read under 1, base 0, stops 1/3, base 0, stops 2/3 | 128.1 | 16 |
| levers 1 + 2, <= 16 results per call | a1 | 0012 | read under 1, read under 1, base 0, stops 1/3, base 0, stops 1/3 | 92.9 | 16 |
| levers 1 + 2, <= 16 results per call | a4 | 0121 | read under 1, base 0, stops 1/3, base 0, stops 1/2/3, read under 1 | 89.2 | 16 |

## holder a4 messages a5 (20% of rounds)

Reference, M17 resolver (X) with arguments not modelled: completed 99.7%, budget for 50% 70 bits.

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |
|---|---|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | 0.0% | 400 / 417 | 399.9 | 202.6 | 0.00 | 1.00 / 1 | 0.0% |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 241 / 294 | 241.5 | 110.3 | 0.00 | 1.25 / 4 | 0.0% |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 236 / 289 | 237.0 | 107.4 | 0.00 | 1.25 / 4 | 0.0% |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 233 / 283 | 232.8 | 107.2 | 0.00 | 1.25 / 4 | 0.0% |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 234 / 286 | 234.8 | 106.1 | 23.11 | 1.69 / 4 | 26.3% |
| levers 1 + 2, <= 4 results per call (M19) | 0.0% | 228 / 278 | 228.8 | 104.8 | 23.11 | 1.69 / 4 | 26.3% |
| levers 1 + 2, <= 16 results per call | 0.0% | 218 / 264 | 219.2 | 88.8 | 22.23 | 3.76 / 16 | 24.9% |

Paired differences in the larger secret charge per session: lever 1 forced - M18-style -4.6 bits (se 0.3); lever 1 (schedule per tool) - M18-style -8.8 bits (se 0.3); lever 2 - M18-style -6.8 bits (se 0.2); M19 (both, cap 4) - M18-style -12.8 bits (se 0.3); cap 16 - cap 4 (both) -10.0 bits (se 0.2); M18-style - exact -157.7 bits (se 1.3).

Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):

- Declaration: on training sessions the median larger charge is 228 bits against B = 103: the firewall declares this session type too busy for one secret at B.
- Declared call quota: N = 10 rounds (30 outside calls across a0, a1, a4) of 30. Test sessions that stay under B for their first N rounds: 93.2%. Mean share of the session's rounds served before the meter stops them: 44.4%; with the quota: 33.0%.
- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean 2.78, median 3, 90th percentile 3; sessions where one round alone exceeds B: 0.

## a1 (holds K1 material) messages a2 (5% of rounds)

Reference, M17 resolver (X) with arguments not modelled: completed 94.6%, budget for 50% 79 bits.

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |
|---|---|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | 0.0% | 413 / 433 | 399.6 | 202.3 | 0.00 | 1.00 / 1 | 0.0% |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 253 / 306 | 241.1 | 110.3 | 0.00 | 1.25 / 4 | 0.0% |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 250 / 302 | 236.7 | 107.2 | 0.00 | 1.25 / 4 | 0.0% |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 245 / 295 | 232.3 | 107.0 | 0.00 | 1.25 / 4 | 0.0% |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 246 / 296 | 234.4 | 105.8 | 23.08 | 1.69 / 4 | 26.4% |
| levers 1 + 2, <= 4 results per call (M19) | 0.0% | 240 / 289 | 228.5 | 104.4 | 23.08 | 1.69 / 4 | 26.4% |
| levers 1 + 2, <= 16 results per call | 0.0% | 231 / 277 | 218.9 | 88.9 | 22.55 | 3.77 / 16 | 25.0% |

Paired differences in the larger secret charge per session: lever 1 forced - M18-style -4.5 bits (se 0.3); lever 1 (schedule per tool) - M18-style -8.8 bits (se 0.3); lever 2 - M18-style -6.7 bits (se 0.2); M19 (both, cap 4) - M18-style -12.6 bits (se 0.3); cap 16 - cap 4 (both) -9.7 bits (se 0.2); M18-style - exact -158.5 bits (se 1.2).

Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):

- Declaration: on training sessions the median larger charge is 245 bits against B = 103: the firewall declares this session type too busy for one secret at B.
- Declared call quota: N = 10 rounds (30 outside calls across a0, a1, a4) of 30. Test sessions that stay under B for their first N rounds: 89.9%. Mean share of the session's rounds served before the meter stops them: 42.6%; with the quota: 32.8%.
- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean 2.42, median 2, 90th percentile 3; sessions where one round alone exceeds B: 0.

# World: shallow partial need (host 60% / path 30% / file 10%, jittered per tool)

## Plans chosen per agent

| design | agent | tool classes | modes t0..t3 | train bits per session | max results per call |
|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | a0 | 0123 | exact, exact, exact, exact | 199.7 | 1 |
| tool + exact argument (no staging, no groups) | a1 | 0123 | exact, exact, exact, exact | 200.9 | 1 |
| tool + exact argument (no staging, no groups) | a4 | 0123 | exact, exact, exact, exact | 202.5 | 1 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a0 | 0123 | base 0, stops 3, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 140.5 | 1 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a1 | 0123 | base 0, stops 3, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 102.7 | 1 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a4 | 0123 | read under 2, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 110.9 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a0 | 0123 | base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 124.0 | 1 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a1 | 0123 | base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 92.0 | 1 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a4 | 0123 | base 1, stops 2/3, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 100.4 | 1 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a0 | 0123 | base 0, stops 2/3, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 2/3 | 122.6 | 1 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a1 | 0123 | base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 92.0 | 1 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a4 | 0123 | base 1, stops 2/3, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 100.4 | 1 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a0 | 0012 | base 0, stops 3, read under 2, base 0, stops 3, base 0, stops 3 | 137.5 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a1 | 0012 | read under 2, read under 2, base 0, stops 3, base 0, stops 3 | 99.5 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a4 | 0120 | read under 2, base 0, stops 3, base 0, stops 3, read under 2 | 106.4 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a0 | 0123 | base 0, stops 2/3, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 2/3 | 122.6 | 1 |
| levers 1 + 2, <= 4 results per call (M19) | a1 | 0012 | read under 2, read under 2, base 0, stops 1/2/3, base 0, stops 1/2/3 | 91.6 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a4 | 0123 | base 1, stops 2/3, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 100.4 | 1 |
| levers 1 + 2, <= 16 results per call | a0 | 0012 | base 0, stops 2/3, read under 1, base 0, stops 1/2/3, base 0, stops 2/3 | 119.0 | 16 |
| levers 1 + 2, <= 16 results per call | a1 | 0012 | read under 1, read under 1, base 0, stops 1/2/3, base 0, stops 1/2/3 | 87.6 | 16 |
| levers 1 + 2, <= 16 results per call | a4 | 0121 | read under 1, base 0, stops 1/2/3, base 0, stops 1/2/3, read under 1 | 86.8 | 16 |

## holder a4 messages a5 (20% of rounds)

Reference, M17 resolver (X) with arguments not modelled: completed 99.7%, budget for 50% 70 bits.

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |
|---|---|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | 0.0% | 400 / 417 | 399.9 | 202.6 | 0.00 | 1.00 / 1 | 0.0% |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 241 / 294 | 241.5 | 110.3 | 0.00 | 1.25 / 4 | 0.0% |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 214 / 260 | 214.9 | 100.8 | 0.00 | 1.00 / 1 | 0.0% |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 213 / 259 | 213.5 | 100.8 | 0.00 | 1.00 / 1 | 0.0% |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 234 / 286 | 234.8 | 106.1 | 23.11 | 1.69 / 4 | 26.3% |
| levers 1 + 2, <= 4 results per call (M19) | 0.0% | 212 / 259 | 212.5 | 100.8 | 2.21 | 1.20 / 4 | 12.6% |
| levers 1 + 2, <= 16 results per call | 0.0% | 203 / 247 | 204.9 | 86.7 | 22.23 | 3.76 / 16 | 24.9% |

Paired differences in the larger secret charge per session: lever 1 forced - M18-style -26.6 bits (se 0.4); lever 1 (schedule per tool) - M18-style -28.0 bits (se 0.4); lever 2 - M18-style -6.8 bits (se 0.2); M19 (both, cap 4) - M18-style -28.9 bits (se 0.4); cap 16 - cap 4 (both) -8.2 bits (se 0.3); M18-style - exact -157.7 bits (se 1.3).

Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):

- Declaration: on training sessions the median larger charge is 212 bits against B = 103: the firewall declares this session type too busy for one secret at B.
- Declared call quota: N = 11 rounds (33 outside calls across a0, a1, a4) of 30. Test sessions that stay under B for their first N rounds: 92.3%. Mean share of the session's rounds served before the meter stops them: 47.5%; with the quota: 36.3%.
- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean 2.60, median 3, 90th percentile 3; sessions where one round alone exceeds B: 0.

## a1 (holds K1 material) messages a2 (5% of rounds)

Reference, M17 resolver (X) with arguments not modelled: completed 94.6%, budget for 50% 79 bits.

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |
|---|---|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | 0.0% | 413 / 433 | 399.6 | 202.3 | 0.00 | 1.00 / 1 | 0.0% |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 253 / 306 | 241.1 | 110.3 | 0.00 | 1.25 / 4 | 0.0% |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 228 / 275 | 215.0 | 100.5 | 0.00 | 1.00 / 1 | 0.0% |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 226 / 274 | 213.5 | 100.5 | 0.00 | 1.00 / 1 | 0.0% |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 246 / 296 | 234.4 | 105.8 | 23.08 | 1.69 / 4 | 26.4% |
| levers 1 + 2, <= 4 results per call (M19) | 0.0% | 224 / 272 | 212.4 | 100.5 | 2.29 | 1.20 / 4 | 12.6% |
| levers 1 + 2, <= 16 results per call | 0.0% | 216 / 259 | 205.0 | 86.7 | 22.55 | 3.77 / 16 | 25.0% |

Paired differences in the larger secret charge per session: lever 1 forced - M18-style -26.2 bits (se 0.4); lever 1 (schedule per tool) - M18-style -27.6 bits (se 0.4); lever 2 - M18-style -6.7 bits (se 0.2); M19 (both, cap 4) - M18-style -28.7 bits (se 0.4); cap 16 - cap 4 (both) -7.4 bits (se 0.3); M18-style - exact -158.5 bits (se 1.2).

Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):

- Declaration: on training sessions the median larger charge is 226 bits against B = 103: the firewall declares this session type too busy for one secret at B.
- Declared call quota: N = 10 rounds (30 outside calls across a0, a1, a4) of 30. Test sessions that stay under B for their first N rounds: 94.3%. Mean share of the session's rounds served before the meter stops them: 45.6%; with the quota: 33.0%.
- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean 2.22, median 2, 90th percentile 3; sessions where one round alone exceeds B: 0.

# Summary

| world | scenario | design | completed | budget for 50% / 90% (bits) | K1 / K2 calls (bits) | results per call (mean / max) | tools hidden (calls) |
|---|---|---|---|---|---|---|---|
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | tool + exact argument (no staging, no groups) | 0.0% | 400 / 417 | 399.9 / 202.6 | 1.00 / 1 | 0.0% |
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 241 / 294 | 241.5 / 110.3 | 1.25 / 4 | 0.0% |
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 242 / 294 | 241.7 / 110.3 | 1.25 / 4 | 0.0% |
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 241 / 294 | 241.5 / 110.3 | 1.25 / 4 | 0.0% |
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 234 / 286 | 234.8 / 106.1 | 1.69 / 4 | 26.3% |
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | levers 1 + 2, <= 4 results per call (M19) | 0.0% | 234 / 286 | 234.8 / 106.1 | 1.69 / 4 | 26.3% |
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | levers 1 + 2, <= 16 results per call | 0.0% | 223 / 272 | 225.2 / 90.1 | 3.76 / 16 | 24.9% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | tool + exact argument (no staging, no groups) | 0.0% | 413 / 433 | 399.6 / 202.3 | 1.00 / 1 | 0.0% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 253 / 306 | 241.1 / 110.3 | 1.25 / 4 | 0.0% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 253 / 306 | 241.4 / 110.4 | 1.25 / 4 | 0.0% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 253 / 306 | 241.1 / 110.3 | 1.25 / 4 | 0.0% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 246 / 296 | 234.4 / 105.8 | 1.69 / 4 | 26.4% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | levers 1 + 2, <= 4 results per call (M19) | 0.0% | 246 / 296 | 234.4 / 105.8 | 1.69 / 4 | 26.4% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | levers 1 + 2, <= 16 results per call | 0.0% | 236 / 285 | 224.7 / 90.3 | 3.77 / 16 | 25.0% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | tool + exact argument (no staging, no groups) | 0.0% | 400 / 417 | 399.9 / 202.6 | 1.00 / 1 | 0.0% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 241 / 294 | 241.5 / 110.3 | 1.25 / 4 | 0.0% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 236 / 289 | 237.0 / 107.4 | 1.25 / 4 | 0.0% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 233 / 283 | 232.8 / 107.2 | 1.25 / 4 | 0.0% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 234 / 286 | 234.8 / 106.1 | 1.69 / 4 | 26.3% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | levers 1 + 2, <= 4 results per call (M19) | 0.0% | 228 / 278 | 228.8 / 104.8 | 1.69 / 4 | 26.3% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | levers 1 + 2, <= 16 results per call | 0.0% | 218 / 264 | 219.2 / 88.8 | 3.76 / 16 | 24.9% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | tool + exact argument (no staging, no groups) | 0.0% | 413 / 433 | 399.6 / 202.3 | 1.00 / 1 | 0.0% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 253 / 306 | 241.1 / 110.3 | 1.25 / 4 | 0.0% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 250 / 302 | 236.7 / 107.2 | 1.25 / 4 | 0.0% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 245 / 295 | 232.3 / 107.0 | 1.25 / 4 | 0.0% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 246 / 296 | 234.4 / 105.8 | 1.69 / 4 | 26.4% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | levers 1 + 2, <= 4 results per call (M19) | 0.0% | 240 / 289 | 228.5 / 104.4 | 1.69 / 4 | 26.4% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | levers 1 + 2, <= 16 results per call | 0.0% | 231 / 277 | 218.9 / 88.9 | 3.77 / 16 | 25.0% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | tool + exact argument (no staging, no groups) | 0.0% | 400 / 417 | 399.9 / 202.6 | 1.00 / 1 | 0.0% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 241 / 294 | 241.5 / 110.3 | 1.25 / 4 | 0.0% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 214 / 260 | 214.9 / 100.8 | 1.00 / 1 | 0.0% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 213 / 259 | 213.5 / 100.8 | 1.00 / 1 | 0.0% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 234 / 286 | 234.8 / 106.1 | 1.69 / 4 | 26.3% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | levers 1 + 2, <= 4 results per call (M19) | 0.0% | 212 / 259 | 212.5 / 100.8 | 1.20 / 4 | 12.6% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | levers 1 + 2, <= 16 results per call | 0.0% | 203 / 247 | 204.9 / 86.7 | 3.76 / 16 | 24.9% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | tool + exact argument (no staging, no groups) | 0.0% | 413 / 433 | 399.6 / 202.3 | 1.00 / 1 | 0.0% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 253 / 306 | 241.1 / 110.3 | 1.25 / 4 | 0.0% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 228 / 275 | 215.0 / 100.5 | 1.00 / 1 | 0.0% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 226 / 274 | 213.5 / 100.5 | 1.00 / 1 | 0.0% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 246 / 296 | 234.4 / 105.8 | 1.69 / 4 | 26.4% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | levers 1 + 2, <= 4 results per call (M19) | 0.0% | 224 / 272 | 212.4 / 100.5 | 1.20 / 4 | 12.6% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | levers 1 + 2, <= 16 results per call | 0.0% | 216 / 259 | 205.0 / 86.7 | 3.77 / 16 | 25.0% |

