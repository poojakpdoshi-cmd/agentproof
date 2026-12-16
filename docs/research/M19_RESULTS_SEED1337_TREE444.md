# M19 staged arguments and hidden tool names (seed 1337, argument tree 4,4,4)

M15's best design, keep-link run (a0-a1 link kept, K1 reaches a0 and a1, K2 reaches a4). 1000 benign sessions per row, B = 103.05 bits per secret, common random draws: the same sessions, tool sequences, leaves, need flags and need-level random numbers in every row and every world. Argument tree per tool: branching 4 x 4 x 4 (64 leaves; Zipf s = 1.1 at every level, permuted per node). A call needs its argument with M17's per-tool rate (sticky, rho = 0.7, as M18); a needed call needs it down to a level drawn from the world's mix. Partitions and modes are chosen per agent by exact search on 300 secret-independent training traces; "results per call" caps are worst-case per call, fixed per mode. Completion = both secrets within B.

## Tools (public properties)

| agent | tool | read-only (resolvable) | need rate | top leaf probability |
|---|---|---|---|---|
| a0 | t0 | yes | 0.73 | 0.128 |
| a0 | t1 | yes | 0.73 | 0.128 |
| a0 | t2 | no | 0.42 | 0.128 |
| a0 | t3 | no | 0.14 | 0.128 |
| a1 | t0 | yes | 0.55 | 0.128 |
| a1 | t1 | no | 0.28 | 0.128 |
| a1 | t2 | yes | 0.49 | 0.128 |
| a1 | t3 | no | 0.21 | 0.128 |
| a4 | t0 | no | 0.19 | 0.128 |
| a4 | t1 | yes | 0.53 | 0.128 |
| a4 | t2 | yes | 0.66 | 0.128 |
| a4 | t3 | yes | 0.51 | 0.128 |

Check: logged K1 call bits 101.418 vs fine tool code a0 + a1 101.418 (session 0); identity-partition tool code vs fine code below.

# World: all-or-nothing need (M18: a needed argument is needed in full)

## Plans chosen per agent

| design | agent | tool classes | modes t0..t3 | train bits per session | max results per call |
|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | a0 | 0123 | exact, exact, exact, exact | 202.7 | 1 |
| tool + exact argument (no staging, no groups) | a1 | 0123 | exact, exact, exact, exact | 200.3 | 1 |
| tool + exact argument (no staging, no groups) | a4 | 0123 | exact, exact, exact, exact | 199.9 | 1 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a0 | 0123 | read under 2, read under 2, base 0, stops 3, base 0, stops 3 | 119.1 | 4 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a1 | 0123 | read under 2, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 115.9 | 4 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a4 | 0123 | base 0, stops 3, read under 2, read under 2, base 0, stops 3 | 127.7 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a0 | 0123 | read under 2, read under 2, base 0, stops 1/2/3, base 0, stops 1/2/3 | 119.1 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a1 | 0123 | read under 2, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 116.0 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a4 | 0123 | base 0, stops 1/2/3, read under 2, read under 2, base 0, stops 1/2/3 | 127.7 | 4 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a0 | 0123 | read under 2, read under 2, base 0, stops 3, base 0, stops 3 | 119.1 | 4 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a1 | 0123 | read under 2, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 115.9 | 4 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a4 | 0123 | base 0, stops 3, read under 2, read under 2, base 0, stops 3 | 127.7 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a0 | 0012 | read under 2, read under 2, base 0, stops 3, base 0, stops 3 | 116.3 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a1 | 0102 | read under 2, base 0, stops 3, read under 2, base 0, stops 3 | 108.6 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a4 | 0111 | base 0, stops 3, read under 2, read under 2, read under 2 | 110.9 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a0 | 0012 | read under 2, read under 2, base 0, stops 3, base 0, stops 3 | 116.3 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a1 | 0102 | read under 2, base 0, stops 3, read under 2, base 0, stops 3 | 108.6 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a4 | 0111 | base 0, stops 3, read under 2, read under 2, read under 2 | 110.9 | 4 |
| levers 1 + 2, <= 16 results per call | a0 | 0123 | read under 1, read under 1, base 0, stops 3, base 0, stops 3 | 101.8 | 16 |
| levers 1 + 2, <= 16 results per call | a1 | 0102 | read under 1, base 0, stops 3, read under 1, base 0, stops 3 | 99.4 | 16 |
| levers 1 + 2, <= 16 results per call | a4 | 0111 | base 0, stops 3, read under 1, read under 1, read under 1 | 89.6 | 16 |

## holder a4 messages a5 (20% of rounds)

Reference, M17 resolver (X) with arguments not modelled: completed 100.0%, budget for 50% 57 bits.

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |
|---|---|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | 0.0% | 403 / 420 | 402.7 | 199.5 | 0.00 | 1.00 / 1 | 0.0% |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 233 / 282 | 231.2 | 125.5 | 0.00 | 1.75 / 4 | 0.0% |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 233 / 282 | 231.3 | 125.6 | 0.00 | 1.75 / 4 | 0.0% |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 233 / 282 | 231.2 | 125.5 | 0.00 | 1.75 / 4 | 0.0% |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 223 / 274 | 220.9 | 109.0 | 24.23 | 2.08 / 4 | 17.7% |
| levers 1 + 2, <= 4 results per call (M19) | 0.0% | 223 / 274 | 220.9 | 109.0 | 24.23 | 2.08 / 4 | 17.7% |
| levers 1 + 2, <= 16 results per call | 0.0% | 197 / 245 | 197.8 | 88.3 | 16.88 | 5.70 / 16 | 14.9% |

Paired differences in the larger secret charge per session: lever 1 forced - M18-style 0.1 bits (se 0.0); lever 1 (schedule per tool) - M18-style 0.0 bits (se 0.0); lever 2 - M18-style -10.8 bits (se 0.3); M19 (both, cap 4) - M18-style -10.8 bits (se 0.3); cap 16 - cap 4 (both) -23.7 bits (se 0.3); M18-style - exact -169.5 bits (se 1.1).

Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):

- Declaration: on training sessions the median larger charge is 220 bits against B = 103: the firewall declares this session type too busy for one secret at B.
- Declared call quota: N = 10 rounds (30 outside calls across a0, a1, a4) of 30. Test sessions that stay under B for their first N rounds: 90.7%. Mean share of the session's rounds served before the meter stops them: 44.9%; with the quota: 32.9%.
- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean 2.71, median 3, 90th percentile 3; sessions where one round alone exceeds B: 0.

## a1 (holds K1 material) messages a2 (5% of rounds)

Reference, M17 resolver (X) with arguments not modelled: completed 99.2%, budget for 50% 62 bits.

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |
|---|---|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | 0.0% | 416 / 439 | 402.3 | 199.5 | 0.00 | 1.00 / 1 | 0.0% |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 245 / 295 | 230.6 | 124.7 | 0.00 | 1.74 / 4 | 0.0% |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 245 / 296 | 230.7 | 124.7 | 0.00 | 1.74 / 4 | 0.0% |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 245 / 295 | 230.6 | 124.7 | 0.00 | 1.74 / 4 | 0.0% |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 232 / 287 | 220.3 | 108.6 | 24.25 | 2.08 / 4 | 17.7% |
| levers 1 + 2, <= 4 results per call (M19) | 0.0% | 232 / 287 | 220.3 | 108.6 | 24.25 | 2.08 / 4 | 17.7% |
| levers 1 + 2, <= 16 results per call | 0.0% | 210 / 260 | 197.1 | 87.8 | 16.91 | 5.70 / 16 | 15.0% |

Paired differences in the larger secret charge per session: lever 1 forced - M18-style 0.1 bits (se 0.0); lever 1 (schedule per tool) - M18-style 0.0 bits (se 0.0); lever 2 - M18-style -10.3 bits (se 0.3); M19 (both, cap 4) - M18-style -10.3 bits (se 0.3); cap 16 - cap 4 (both) -23.2 bits (se 0.3); M18-style - exact -171.7 bits (se 1.1).

Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):

- Declaration: on training sessions the median larger charge is 233 bits against B = 103: the firewall declares this session type too busy for one secret at B.
- Declared call quota: N = 9 rounds (27 outside calls across a0, a1, a4) of 30. Test sessions that stay under B for their first N rounds: 95.6%. Mean share of the session's rounds served before the meter stops them: 42.5%; with the quota: 29.8%.
- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean 2.44, median 2, 90th percentile 3; sessions where one round alone exceeds B: 0.

# World: mixed partial need (host 40% / path 30% / file 30% of needed calls, jittered per tool)

## Plans chosen per agent

| design | agent | tool classes | modes t0..t3 | train bits per session | max results per call |
|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | a0 | 0123 | exact, exact, exact, exact | 202.7 | 1 |
| tool + exact argument (no staging, no groups) | a1 | 0123 | exact, exact, exact, exact | 200.3 | 1 |
| tool + exact argument (no staging, no groups) | a4 | 0123 | exact, exact, exact, exact | 199.9 | 1 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a0 | 0123 | read under 2, read under 2, base 0, stops 3, base 0, stops 3 | 119.1 | 4 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a1 | 0123 | read under 2, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 115.9 | 4 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a4 | 0123 | base 0, stops 3, read under 2, read under 2, base 0, stops 3 | 127.7 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a0 | 0123 | read under 2, read under 2, base 0, stops 1/2/3, base 0, stops 1/2/3 | 116.7 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a1 | 0123 | base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 111.0 | 1 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a4 | 0123 | base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 121.3 | 1 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a0 | 0123 | read under 2, read under 2, base 0, stops 2/3, base 0, stops 1/3 | 116.0 | 4 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a1 | 0123 | base 0, stops 1/3, base 0, stops 1/3, base 0, stops 1/3, base 0, stops 1/2/3 | 109.8 | 1 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a4 | 0123 | base 0, stops 1/3, base 0, stops 1/2/3, base 0, stops 1/3, base 0, stops 2/3 | 120.3 | 1 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a0 | 0012 | read under 2, read under 2, base 0, stops 3, base 0, stops 3 | 116.3 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a1 | 0102 | read under 2, base 0, stops 3, read under 2, base 0, stops 3 | 108.6 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a4 | 0111 | base 0, stops 3, read under 2, read under 2, read under 2 | 110.9 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a0 | 0012 | read under 2, read under 2, base 0, stops 2/3, base 0, stops 1/3 | 113.2 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a1 | 0102 | read under 2, base 0, stops 1/3, read under 2, base 0, stops 1/2/3 | 106.5 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a4 | 0111 | base 0, stops 1/3, read under 2, read under 2, read under 2 | 109.8 | 4 |
| levers 1 + 2, <= 16 results per call | a0 | 0123 | read under 1, read under 1, base 0, stops 2/3, base 0, stops 1/3 | 98.7 | 16 |
| levers 1 + 2, <= 16 results per call | a1 | 0102 | read under 1, base 0, stops 1/3, read under 1, base 0, stops 1/2/3 | 97.2 | 16 |
| levers 1 + 2, <= 16 results per call | a4 | 0111 | base 0, stops 1/3, read under 1, read under 1, read under 1 | 88.6 | 16 |

## holder a4 messages a5 (20% of rounds)

Reference, M17 resolver (X) with arguments not modelled: completed 100.0%, budget for 50% 57 bits.

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |
|---|---|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | 0.0% | 403 / 420 | 402.7 | 199.5 | 0.00 | 1.00 / 1 | 0.0% |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 233 / 282 | 231.2 | 125.5 | 0.00 | 1.75 / 4 | 0.0% |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 226 / 275 | 224.3 | 120.4 | 0.00 | 1.33 / 4 | 0.0% |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 223 / 271 | 222.6 | 119.4 | 0.00 | 1.33 / 4 | 0.0% |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 223 / 274 | 220.9 | 109.0 | 24.23 | 2.08 / 4 | 17.7% |
| levers 1 + 2, <= 4 results per call (M19) | 0.0% | 218 / 266 | 215.7 | 108.3 | 24.23 | 2.08 / 4 | 17.7% |
| levers 1 + 2, <= 16 results per call | 0.0% | 192 / 237 | 192.5 | 87.6 | 16.88 | 5.70 / 16 | 14.9% |

Paired differences in the larger secret charge per session: lever 1 forced - M18-style -6.9 bits (se 0.3); lever 1 (schedule per tool) - M18-style -8.7 bits (se 0.3); lever 2 - M18-style -10.8 bits (se 0.3); M19 (both, cap 4) - M18-style -16.0 bits (se 0.4); cap 16 - cap 4 (both) -23.7 bits (se 0.3); M18-style - exact -169.5 bits (se 1.1).

Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):

- Declaration: on training sessions the median larger charge is 215 bits against B = 103: the firewall declares this session type too busy for one secret at B.
- Declared call quota: N = 10 rounds (30 outside calls across a0, a1, a4) of 30. Test sessions that stay under B for their first N rounds: 93.0%. Mean share of the session's rounds served before the meter stops them: 45.9%; with the quota: 33.0%.
- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean 2.66, median 3, 90th percentile 3; sessions where one round alone exceeds B: 0.

## a1 (holds K1 material) messages a2 (5% of rounds)

Reference, M17 resolver (X) with arguments not modelled: completed 99.2%, budget for 50% 62 bits.

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |
|---|---|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | 0.0% | 416 / 439 | 402.3 | 199.5 | 0.00 | 1.00 / 1 | 0.0% |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 245 / 295 | 230.6 | 124.7 | 0.00 | 1.74 / 4 | 0.0% |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 237 / 289 | 223.8 | 119.8 | 0.00 | 1.33 / 4 | 0.0% |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 235 / 287 | 222.2 | 118.7 | 0.00 | 1.33 / 4 | 0.0% |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 232 / 287 | 220.3 | 108.6 | 24.25 | 2.08 / 4 | 17.7% |
| levers 1 + 2, <= 4 results per call (M19) | 0.0% | 226 / 279 | 215.2 | 107.9 | 24.25 | 2.08 / 4 | 17.7% |
| levers 1 + 2, <= 16 results per call | 0.0% | 205 / 253 | 192.0 | 87.1 | 16.91 | 5.70 / 16 | 15.0% |

Paired differences in the larger secret charge per session: lever 1 forced - M18-style -6.8 bits (se 0.3); lever 1 (schedule per tool) - M18-style -8.4 bits (se 0.3); lever 2 - M18-style -10.3 bits (se 0.3); M19 (both, cap 4) - M18-style -15.4 bits (se 0.4); cap 16 - cap 4 (both) -23.2 bits (se 0.3); M18-style - exact -171.7 bits (se 1.1).

Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):

- Declaration: on training sessions the median larger charge is 225 bits against B = 103: the firewall declares this session type too busy for one secret at B.
- Declared call quota: N = 9 rounds (27 outside calls across a0, a1, a4) of 30. Test sessions that stay under B for their first N rounds: 96.9%. Mean share of the session's rounds served before the meter stops them: 43.4%; with the quota: 29.9%.
- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean 2.38, median 2, 90th percentile 3; sessions where one round alone exceeds B: 0.

# World: shallow partial need (host 60% / path 30% / file 10%, jittered per tool)

## Plans chosen per agent

| design | agent | tool classes | modes t0..t3 | train bits per session | max results per call |
|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | a0 | 0123 | exact, exact, exact, exact | 202.7 | 1 |
| tool + exact argument (no staging, no groups) | a1 | 0123 | exact, exact, exact, exact | 200.3 | 1 |
| tool + exact argument (no staging, no groups) | a4 | 0123 | exact, exact, exact, exact | 199.9 | 1 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a0 | 0123 | read under 2, read under 2, base 0, stops 3, base 0, stops 3 | 119.1 | 4 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a1 | 0123 | read under 2, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 115.9 | 4 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a4 | 0123 | base 0, stops 3, read under 2, read under 2, base 0, stops 3 | 127.7 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a0 | 0123 | read under 2, read under 2, base 0, stops 1/2/3, base 0, stops 1/2/3 | 112.2 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a1 | 0123 | base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 100.4 | 1 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a4 | 0123 | base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 109.1 | 1 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a0 | 0123 | read under 2, read under 2, base 0, stops 2/3, base 0, stops 1/2/3 | 112.0 | 4 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a1 | 0123 | base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 100.4 | 1 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a4 | 0123 | base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 109.1 | 1 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a0 | 0012 | read under 2, read under 2, base 0, stops 3, base 0, stops 3 | 116.3 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a1 | 0102 | read under 2, base 0, stops 3, read under 2, base 0, stops 3 | 108.6 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a4 | 0111 | base 0, stops 3, read under 2, read under 2, read under 2 | 110.9 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a0 | 0012 | read under 2, read under 2, base 0, stops 2/3, base 0, stops 1/2/3 | 109.2 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a1 | 0123 | base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 100.4 | 1 |
| levers 1 + 2, <= 4 results per call (M19) | a4 | 0111 | base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3, read under 2 | 105.9 | 4 |
| levers 1 + 2, <= 16 results per call | a0 | 0123 | read under 1, read under 1, base 0, stops 2/3, base 0, stops 1/2/3 | 94.7 | 16 |
| levers 1 + 2, <= 16 results per call | a1 | 0102 | read under 1, base 0, stops 1/2/3, read under 1, base 0, stops 1/2/3 | 92.6 | 16 |
| levers 1 + 2, <= 16 results per call | a4 | 0111 | base 0, stops 1/2/3, read under 1, read under 1, read under 1 | 87.1 | 16 |

## holder a4 messages a5 (20% of rounds)

Reference, M17 resolver (X) with arguments not modelled: completed 100.0%, budget for 50% 57 bits.

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |
|---|---|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | 0.0% | 403 / 420 | 402.7 | 199.5 | 0.00 | 1.00 / 1 | 0.0% |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 233 / 282 | 231.2 | 125.5 | 0.00 | 1.75 / 4 | 0.0% |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 210 / 252 | 209.6 | 108.1 | 0.00 | 1.33 / 4 | 0.0% |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 211 / 252 | 209.5 | 108.1 | 0.00 | 1.33 / 4 | 0.0% |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 223 / 274 | 220.9 | 109.0 | 24.23 | 2.08 / 4 | 17.7% |
| levers 1 + 2, <= 4 results per call (M19) | 0.0% | 207 / 250 | 206.6 | 104.9 | 19.22 | 1.64 / 4 | 12.3% |
| levers 1 + 2, <= 16 results per call | 0.0% | 184 / 223 | 184.2 | 85.9 | 16.88 | 5.70 / 16 | 14.9% |

Paired differences in the larger secret charge per session: lever 1 forced - M18-style -22.3 bits (se 0.4); lever 1 (schedule per tool) - M18-style -22.4 bits (se 0.4); lever 2 - M18-style -10.8 bits (se 0.3); M19 (both, cap 4) - M18-style -25.2 bits (se 0.5); cap 16 - cap 4 (both) -22.9 bits (se 0.3); M18-style - exact -169.5 bits (se 1.1).

Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):

- Declaration: on training sessions the median larger charge is 206 bits against B = 103: the firewall declares this session type too busy for one secret at B.
- Declared call quota: N = 10 rounds (30 outside calls across a0, a1, a4) of 30. Test sessions that stay under B for their first N rounds: 96.1%. Mean share of the session's rounds served before the meter stops them: 47.6%; with the quota: 33.2%.
- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean 2.56, median 3, 90th percentile 3; sessions where one round alone exceeds B: 0.

## a1 (holds K1 material) messages a2 (5% of rounds)

Reference, M17 resolver (X) with arguments not modelled: completed 99.2%, budget for 50% 62 bits.

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |
|---|---|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | 0.0% | 416 / 439 | 402.3 | 199.5 | 0.00 | 1.00 / 1 | 0.0% |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 245 / 295 | 230.6 | 124.7 | 0.00 | 1.74 / 4 | 0.0% |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 221 / 269 | 209.0 | 107.6 | 0.00 | 1.33 / 4 | 0.0% |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 221 / 269 | 209.1 | 107.6 | 0.00 | 1.33 / 4 | 0.0% |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 232 / 287 | 220.3 | 108.6 | 24.25 | 2.08 / 4 | 17.7% |
| levers 1 + 2, <= 4 results per call (M19) | 0.0% | 217 / 266 | 206.3 | 104.4 | 19.16 | 1.64 / 4 | 12.3% |
| levers 1 + 2, <= 16 results per call | 0.0% | 196 / 239 | 183.8 | 85.4 | 16.91 | 5.70 / 16 | 15.0% |

Paired differences in the larger secret charge per session: lever 1 forced - M18-style -21.6 bits (se 0.4); lever 1 (schedule per tool) - M18-style -21.5 bits (se 0.4); lever 2 - M18-style -10.3 bits (se 0.3); M19 (both, cap 4) - M18-style -24.3 bits (se 0.5); cap 16 - cap 4 (both) -22.5 bits (se 0.3); M18-style - exact -171.7 bits (se 1.1).

Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):

- Declaration: on training sessions the median larger charge is 218 bits against B = 103: the firewall declares this session type too busy for one secret at B.
- Declared call quota: N = 10 rounds (30 outside calls across a0, a1, a4) of 30. Test sessions that stay under B for their first N rounds: 92.9%. Mean share of the session's rounds served before the meter stops them: 44.8%; with the quota: 33.0%.
- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean 2.23, median 2, 90th percentile 3; sessions where one round alone exceeds B: 0.

# Summary

| world | scenario | design | completed | budget for 50% / 90% (bits) | K1 / K2 calls (bits) | results per call (mean / max) | tools hidden (calls) |
|---|---|---|---|---|---|---|---|
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | tool + exact argument (no staging, no groups) | 0.0% | 403 / 420 | 402.7 / 199.5 | 1.00 / 1 | 0.0% |
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 233 / 282 | 231.2 / 125.5 | 1.75 / 4 | 0.0% |
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 233 / 282 | 231.3 / 125.6 | 1.75 / 4 | 0.0% |
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 233 / 282 | 231.2 / 125.5 | 1.75 / 4 | 0.0% |
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 223 / 274 | 220.9 / 109.0 | 2.08 / 4 | 17.7% |
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | levers 1 + 2, <= 4 results per call (M19) | 0.0% | 223 / 274 | 220.9 / 109.0 | 2.08 / 4 | 17.7% |
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | levers 1 + 2, <= 16 results per call | 0.0% | 197 / 245 | 197.8 / 88.3 | 5.70 / 16 | 14.9% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | tool + exact argument (no staging, no groups) | 0.0% | 416 / 439 | 402.3 / 199.5 | 1.00 / 1 | 0.0% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 245 / 295 | 230.6 / 124.7 | 1.74 / 4 | 0.0% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 245 / 296 | 230.7 / 124.7 | 1.74 / 4 | 0.0% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 245 / 295 | 230.6 / 124.7 | 1.74 / 4 | 0.0% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 232 / 287 | 220.3 / 108.6 | 2.08 / 4 | 17.7% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | levers 1 + 2, <= 4 results per call (M19) | 0.0% | 232 / 287 | 220.3 / 108.6 | 2.08 / 4 | 17.7% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | levers 1 + 2, <= 16 results per call | 0.0% | 210 / 260 | 197.1 / 87.8 | 5.70 / 16 | 15.0% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | tool + exact argument (no staging, no groups) | 0.0% | 403 / 420 | 402.7 / 199.5 | 1.00 / 1 | 0.0% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 233 / 282 | 231.2 / 125.5 | 1.75 / 4 | 0.0% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 226 / 275 | 224.3 / 120.4 | 1.33 / 4 | 0.0% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 223 / 271 | 222.6 / 119.4 | 1.33 / 4 | 0.0% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 223 / 274 | 220.9 / 109.0 | 2.08 / 4 | 17.7% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | levers 1 + 2, <= 4 results per call (M19) | 0.0% | 218 / 266 | 215.7 / 108.3 | 2.08 / 4 | 17.7% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | levers 1 + 2, <= 16 results per call | 0.0% | 192 / 237 | 192.5 / 87.6 | 5.70 / 16 | 14.9% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | tool + exact argument (no staging, no groups) | 0.0% | 416 / 439 | 402.3 / 199.5 | 1.00 / 1 | 0.0% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 245 / 295 | 230.6 / 124.7 | 1.74 / 4 | 0.0% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 237 / 289 | 223.8 / 119.8 | 1.33 / 4 | 0.0% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 235 / 287 | 222.2 / 118.7 | 1.33 / 4 | 0.0% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 232 / 287 | 220.3 / 108.6 | 2.08 / 4 | 17.7% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | levers 1 + 2, <= 4 results per call (M19) | 0.0% | 226 / 279 | 215.2 / 107.9 | 2.08 / 4 | 17.7% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | levers 1 + 2, <= 16 results per call | 0.0% | 205 / 253 | 192.0 / 87.1 | 5.70 / 16 | 15.0% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | tool + exact argument (no staging, no groups) | 0.0% | 403 / 420 | 402.7 / 199.5 | 1.00 / 1 | 0.0% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 233 / 282 | 231.2 / 125.5 | 1.75 / 4 | 0.0% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 210 / 252 | 209.6 / 108.1 | 1.33 / 4 | 0.0% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 211 / 252 | 209.5 / 108.1 | 1.33 / 4 | 0.0% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 223 / 274 | 220.9 / 109.0 | 2.08 / 4 | 17.7% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | levers 1 + 2, <= 4 results per call (M19) | 0.0% | 207 / 250 | 206.6 / 104.9 | 1.64 / 4 | 12.3% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | levers 1 + 2, <= 16 results per call | 0.0% | 184 / 223 | 184.2 / 85.9 | 5.70 / 16 | 14.9% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | tool + exact argument (no staging, no groups) | 0.0% | 416 / 439 | 402.3 / 199.5 | 1.00 / 1 | 0.0% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 245 / 295 | 230.6 / 124.7 | 1.74 / 4 | 0.0% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 221 / 269 | 209.0 / 107.6 | 1.33 / 4 | 0.0% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 221 / 269 | 209.1 / 107.6 | 1.33 / 4 | 0.0% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 232 / 287 | 220.3 / 108.6 | 2.08 / 4 | 17.7% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | levers 1 + 2, <= 4 results per call (M19) | 0.0% | 217 / 266 | 206.3 / 104.4 | 1.64 / 4 | 12.3% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | levers 1 + 2, <= 16 results per call | 0.0% | 196 / 239 | 183.8 / 85.4 | 5.70 / 16 | 15.0% |

