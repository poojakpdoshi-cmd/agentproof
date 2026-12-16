# M19 staged arguments and hidden tool names (seed 1337, argument tree 4,2,2)

M15's best design, keep-link run (a0-a1 link kept, K1 reaches a0 and a1, K2 reaches a4). 1000 benign sessions per row, B = 103.05 bits per secret, common random draws: the same sessions, tool sequences, leaves, need flags and need-level random numbers in every row and every world. Argument tree per tool: branching 4 x 2 x 2 (16 leaves; Zipf s = 1.1 at every level, permuted per node). A call needs its argument with M17's per-tool rate (sticky, rho = 0.7, as M18); a needed call needs it down to a level drawn from the world's mix. Partitions and modes are chosen per agent by exact search on 300 secret-independent training traces; "results per call" caps are worst-case per call, fixed per mode. Completion = both secrets within B.

## Tools (public properties)

| agent | tool | read-only (resolvable) | need rate | top leaf probability |
|---|---|---|---|---|
| a0 | t0 | yes | 0.73 | 0.235 |
| a0 | t1 | yes | 0.73 | 0.235 |
| a0 | t2 | no | 0.42 | 0.235 |
| a0 | t3 | no | 0.14 | 0.235 |
| a1 | t0 | yes | 0.55 | 0.235 |
| a1 | t1 | no | 0.28 | 0.235 |
| a1 | t2 | yes | 0.49 | 0.235 |
| a1 | t3 | no | 0.21 | 0.235 |
| a4 | t0 | no | 0.19 | 0.235 |
| a4 | t1 | yes | 0.53 | 0.235 |
| a4 | t2 | yes | 0.66 | 0.235 |
| a4 | t3 | yes | 0.51 | 0.235 |

Check: logged K1 call bits 101.418 vs fine tool code a0 + a1 101.418 (session 0); identity-partition tool code vs fine code below.

# World: all-or-nothing need (M18: a needed argument is needed in full)

## Plans chosen per agent

| design | agent | tool classes | modes t0..t3 | train bits per session | max results per call |
|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | a0 | 0123 | exact, exact, exact, exact | 152.0 | 1 |
| tool + exact argument (no staging, no groups) | a1 | 0123 | exact, exact, exact, exact | 149.1 | 1 |
| tool + exact argument (no staging, no groups) | a4 | 0123 | exact, exact, exact, exact | 148.9 | 1 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a0 | 0123 | read under 1, read under 1, base 0, stops 3, base 0, stops 3 | 92.8 | 4 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a1 | 0123 | read under 1, base 0, stops 3, read under 1, base 0, stops 3 | 90.7 | 4 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a4 | 0123 | base 0, stops 3, read under 1, read under 1, read under 1 | 88.9 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a0 | 0123 | read under 1, read under 1, base 0, stops 1/2/3, base 0, stops 1/2/3 | 92.8 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a1 | 0123 | read under 1, base 0, stops 1/2/3, read under 1, base 0, stops 1/2/3 | 90.8 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a4 | 0123 | base 0, stops 1/2/3, read under 1, read under 1, read under 1 | 89.0 | 4 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a0 | 0123 | read under 1, read under 1, base 0, stops 3, base 0, stops 3 | 92.8 | 4 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a1 | 0123 | read under 1, base 0, stops 3, read under 1, base 0, stops 3 | 90.7 | 4 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a4 | 0123 | base 0, stops 3, read under 1, read under 1, read under 1 | 88.9 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a0 | 0123 | read under 1, read under 1, base 0, stops 3, base 0, stops 3 | 92.8 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a1 | 0102 | read under 1, base 0, stops 3, read under 1, base 0, stops 3 | 90.1 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a4 | 0111 | base 0, stops 3, read under 1, read under 1, read under 1 | 86.7 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a0 | 0123 | read under 1, read under 1, base 0, stops 3, base 0, stops 3 | 92.8 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a1 | 0102 | read under 1, base 0, stops 3, read under 1, base 0, stops 3 | 90.1 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a4 | 0111 | base 0, stops 3, read under 1, read under 1, read under 1 | 86.7 | 4 |
| levers 1 + 2, <= 16 results per call | a0 | 0123 | read under 0, read under 0, base 0, stops 3, base 0, stops 3 | 75.3 | 16 |
| levers 1 + 2, <= 16 results per call | a1 | 0123 | read under 0, base 0, stops 3, read under 0, base 0, stops 3 | 73.2 | 16 |
| levers 1 + 2, <= 16 results per call | a4 | 0123 | base 0, stops 3, read under 0, read under 0, read under 0 | 52.9 | 16 |

## holder a4 messages a5 (20% of rounds)

Reference, M17 resolver (X) with arguments not modelled: completed 100.0%, budget for 50% 57 bits.

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |
|---|---|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | 0.0% | 301 / 316 | 300.9 | 148.4 | 0.00 | 1.00 / 1 | 0.0% |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 181 / 216 | 180.6 | 88.1 | 0.00 | 2.34 / 4 | 0.0% |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 181 / 217 | 180.7 | 88.1 | 0.00 | 2.34 / 4 | 0.0% |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 181 / 216 | 180.6 | 88.1 | 0.00 | 2.34 / 4 | 0.0% |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 179 / 217 | 179.6 | 85.3 | 16.88 | 2.14 / 4 | 14.9% |
| levers 1 + 2, <= 4 results per call (M19) | 0.0% | 179 / 217 | 179.6 | 85.3 | 16.88 | 2.14 / 4 | 14.9% |
| levers 1 + 2, <= 16 results per call | 2.8% | 146 / 180 | 146.3 | 52.2 | 0.00 | 7.70 / 16 | 0.0% |

Paired differences in the larger secret charge per session: lever 1 forced - M18-style 0.1 bits (se 0.0); lever 1 (schedule per tool) - M18-style 0.0 bits (se 0.0); lever 2 - M18-style -1.0 bits (se 0.2); M19 (both, cap 4) - M18-style -1.0 bits (se 0.2); cap 16 - cap 4 (both) -33.6 bits (se 0.3); M18-style - exact -119.2 bits (se 0.8).

Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):

- Declaration: on training sessions the median larger charge is 179 bits against B = 103: the firewall declares this session type too busy for one secret at B.
- Declared call quota: N = 13 rounds (39 outside calls across a0, a1, a4) of 30. Test sessions that stay under B for their first N rounds: 89.9%. Mean share of the session's rounds served before the meter stops them: 55.6%; with the quota: 42.8%.
- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean 2.13, median 2, 90th percentile 3; sessions where one round alone exceeds B: 0.

## a1 (holds K1 material) messages a2 (5% of rounds)

Reference, M17 resolver (X) with arguments not modelled: completed 99.2%, budget for 50% 62 bits.

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |
|---|---|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | 0.0% | 315 / 337 | 301.3 | 148.3 | 0.00 | 1.00 / 1 | 0.0% |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 193 / 232 | 180.5 | 87.9 | 0.00 | 2.34 / 4 | 0.0% |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 193 / 232 | 180.6 | 87.9 | 0.00 | 2.34 / 4 | 0.0% |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 193 / 232 | 180.5 | 87.9 | 0.00 | 2.34 / 4 | 0.0% |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 193 / 233 | 179.5 | 85.0 | 16.91 | 2.14 / 4 | 15.0% |
| levers 1 + 2, <= 4 results per call (M19) | 0.0% | 193 / 233 | 179.5 | 85.0 | 16.91 | 2.14 / 4 | 15.0% |
| levers 1 + 2, <= 16 results per call | 1.2% | 159 / 198 | 145.8 | 52.1 | 0.00 | 7.70 / 16 | 0.0% |

Paired differences in the larger secret charge per session: lever 1 forced - M18-style 0.1 bits (se 0.0); lever 1 (schedule per tool) - M18-style 0.0 bits (se 0.0); lever 2 - M18-style -0.9 bits (se 0.2); M19 (both, cap 4) - M18-style -0.9 bits (se 0.2); cap 16 - cap 4 (both) -33.7 bits (se 0.3); M18-style - exact -120.8 bits (se 0.8).

Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):

- Declaration: on training sessions the median larger charge is 193 bits against B = 103: the firewall declares this session type too busy for one secret at B.
- Declared call quota: N = 12 rounds (36 outside calls across a0, a1, a4) of 30. Test sessions that stay under B for their first N rounds: 92.0%. Mean share of the session's rounds served before the meter stops them: 51.9%; with the quota: 39.6%.
- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean 1.53, median 1, 90th percentile 2; sessions where one round alone exceeds B: 0.

# World: mixed partial need (host 40% / path 30% / file 30% of needed calls, jittered per tool)

## Plans chosen per agent

| design | agent | tool classes | modes t0..t3 | train bits per session | max results per call |
|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | a0 | 0123 | exact, exact, exact, exact | 152.0 | 1 |
| tool + exact argument (no staging, no groups) | a1 | 0123 | exact, exact, exact, exact | 149.1 | 1 |
| tool + exact argument (no staging, no groups) | a4 | 0123 | exact, exact, exact, exact | 148.9 | 1 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a0 | 0123 | read under 1, read under 1, base 0, stops 3, base 0, stops 3 | 92.8 | 4 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a1 | 0123 | read under 1, base 0, stops 3, read under 1, base 0, stops 3 | 90.7 | 4 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a4 | 0123 | base 0, stops 3, read under 1, read under 1, read under 1 | 88.9 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a0 | 0123 | read under 1, read under 1, base 0, stops 1/2/3, base 0, stops 1/2/3 | 95.6 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a1 | 0123 | read under 1, base 0, stops 1/2/3, read under 1, base 0, stops 1/2/3 | 94.0 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a4 | 0123 | base 0, stops 1/2/3, read under 1, read under 1, read under 1 | 89.9 | 4 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a0 | 0123 | read under 1, read under 1, base 0, stops 3, base 0, stops 3 | 92.8 | 4 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a1 | 0123 | read under 1, base 0, stops 3, read under 1, base 0, stops 2/3 | 90.6 | 4 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a4 | 0123 | base 0, stops 3, read under 1, read under 1, read under 1 | 88.9 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a0 | 0123 | read under 1, read under 1, base 0, stops 3, base 0, stops 3 | 92.8 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a1 | 0102 | read under 1, base 0, stops 3, read under 1, base 0, stops 3 | 90.1 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a4 | 0111 | base 0, stops 3, read under 1, read under 1, read under 1 | 86.7 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a0 | 0123 | read under 1, read under 1, base 0, stops 3, base 0, stops 3 | 92.8 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a1 | 0102 | read under 1, base 0, stops 3, read under 1, base 0, stops 2/3 | 90.0 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a4 | 0111 | base 0, stops 3, read under 1, read under 1, read under 1 | 86.7 | 4 |
| levers 1 + 2, <= 16 results per call | a0 | 0123 | read under 0, read under 0, base 0, stops 3, base 0, stops 3 | 75.3 | 16 |
| levers 1 + 2, <= 16 results per call | a1 | 0123 | read under 0, base 0, stops 3, read under 0, base 0, stops 2/3 | 73.1 | 16 |
| levers 1 + 2, <= 16 results per call | a4 | 0123 | base 0, stops 3, read under 0, read under 0, read under 0 | 52.9 | 16 |

## holder a4 messages a5 (20% of rounds)

Reference, M17 resolver (X) with arguments not modelled: completed 100.0%, budget for 50% 57 bits.

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |
|---|---|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | 0.0% | 301 / 316 | 300.9 | 148.4 | 0.00 | 1.00 / 1 | 0.0% |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 181 / 216 | 180.6 | 88.1 | 0.00 | 2.34 / 4 | 0.0% |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.1% | 187 / 226 | 186.7 | 89.1 | 0.00 | 2.34 / 4 | 0.0% |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 181 / 216 | 180.5 | 88.1 | 0.00 | 2.34 / 4 | 0.0% |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 179 / 217 | 179.6 | 85.3 | 16.88 | 2.14 / 4 | 14.9% |
| levers 1 + 2, <= 4 results per call (M19) | 0.0% | 179 / 216 | 179.5 | 85.3 | 16.88 | 2.14 / 4 | 14.9% |
| levers 1 + 2, <= 16 results per call | 2.9% | 146 / 180 | 146.1 | 52.2 | 0.00 | 7.70 / 16 | 0.0% |

Paired differences in the larger secret charge per session: lever 1 forced - M18-style 6.1 bits (se 0.2); lever 1 (schedule per tool) - M18-style -0.1 bits (se 0.0); lever 2 - M18-style -1.0 bits (se 0.2); M19 (both, cap 4) - M18-style -1.2 bits (se 0.2); cap 16 - cap 4 (both) -33.6 bits (se 0.3); M18-style - exact -119.2 bits (se 0.8).

Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):

- Declaration: on training sessions the median larger charge is 180 bits against B = 103: the firewall declares this session type too busy for one secret at B.
- Declared call quota: N = 13 rounds (39 outside calls across a0, a1, a4) of 30. Test sessions that stay under B for their first N rounds: 89.9%. Mean share of the session's rounds served before the meter stops them: 55.6%; with the quota: 42.8%.
- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean 2.13, median 2, 90th percentile 3; sessions where one round alone exceeds B: 0.

## a1 (holds K1 material) messages a2 (5% of rounds)

Reference, M17 resolver (X) with arguments not modelled: completed 99.2%, budget for 50% 62 bits.

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |
|---|---|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | 0.0% | 315 / 337 | 301.3 | 148.3 | 0.00 | 1.00 / 1 | 0.0% |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 193 / 232 | 180.5 | 87.9 | 0.00 | 2.34 / 4 | 0.0% |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 199 / 243 | 186.3 | 88.9 | 0.00 | 2.34 / 4 | 0.0% |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 193 / 232 | 180.3 | 87.9 | 0.00 | 2.34 / 4 | 0.0% |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 193 / 233 | 179.5 | 85.0 | 16.91 | 2.14 / 4 | 15.0% |
| levers 1 + 2, <= 4 results per call (M19) | 0.0% | 193 / 232 | 179.4 | 85.0 | 16.91 | 2.14 / 4 | 15.0% |
| levers 1 + 2, <= 16 results per call | 1.2% | 159 / 197 | 145.7 | 52.1 | 0.00 | 7.70 / 16 | 0.0% |

Paired differences in the larger secret charge per session: lever 1 forced - M18-style 5.9 bits (se 0.2); lever 1 (schedule per tool) - M18-style -0.2 bits (se 0.0); lever 2 - M18-style -0.9 bits (se 0.2); M19 (both, cap 4) - M18-style -1.1 bits (se 0.2); cap 16 - cap 4 (both) -33.7 bits (se 0.3); M18-style - exact -120.8 bits (se 0.8).

Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):

- Declaration: on training sessions the median larger charge is 193 bits against B = 103: the firewall declares this session type too busy for one secret at B.
- Declared call quota: N = 12 rounds (36 outside calls across a0, a1, a4) of 30. Test sessions that stay under B for their first N rounds: 92.2%. Mean share of the session's rounds served before the meter stops them: 52.0%; with the quota: 39.6%.
- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean 1.52, median 1, 90th percentile 2; sessions where one round alone exceeds B: 0.

# World: shallow partial need (host 60% / path 30% / file 10%, jittered per tool)

## Plans chosen per agent

| design | agent | tool classes | modes t0..t3 | train bits per session | max results per call |
|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | a0 | 0123 | exact, exact, exact, exact | 152.0 | 1 |
| tool + exact argument (no staging, no groups) | a1 | 0123 | exact, exact, exact, exact | 149.1 | 1 |
| tool + exact argument (no staging, no groups) | a4 | 0123 | exact, exact, exact, exact | 148.9 | 1 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a0 | 0123 | read under 1, read under 1, base 0, stops 3, base 0, stops 3 | 92.8 | 4 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a1 | 0123 | read under 1, base 0, stops 3, read under 1, base 0, stops 3 | 90.7 | 4 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a4 | 0123 | base 0, stops 3, read under 1, read under 1, read under 1 | 88.9 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a0 | 0123 | read under 1, read under 1, base 0, stops 1/2/3, base 0, stops 1/2/3 | 92.5 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a1 | 0123 | read under 1, base 0, stops 1/2/3, read under 1, base 0, stops 1/2/3 | 90.7 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a4 | 0123 | base 0, stops 1/2/3, read under 1, read under 1, read under 1 | 88.8 | 4 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a0 | 0123 | read under 1, read under 1, base 0, stops 2/3, base 0, stops 2/3 | 90.4 | 4 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a1 | 0123 | read under 1, base 0, stops 2/3, read under 1, base 0, stops 2/3 | 89.6 | 4 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a4 | 0123 | base 0, stops 2/3, read under 1, read under 1, read under 1 | 88.4 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a0 | 0123 | read under 1, read under 1, base 0, stops 3, base 0, stops 3 | 92.8 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a1 | 0102 | read under 1, base 0, stops 3, read under 1, base 0, stops 3 | 90.1 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a4 | 0111 | base 0, stops 3, read under 1, read under 1, read under 1 | 86.7 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a0 | 0123 | read under 1, read under 1, base 0, stops 2/3, base 0, stops 2/3 | 90.4 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a1 | 0102 | read under 1, base 0, stops 2/3, read under 1, base 0, stops 2/3 | 88.9 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a4 | 0111 | base 0, stops 2/3, read under 1, read under 1, read under 1 | 86.2 | 4 |
| levers 1 + 2, <= 16 results per call | a0 | 0123 | read under 0, read under 0, base 0, stops 2/3, base 0, stops 2/3 | 72.9 | 16 |
| levers 1 + 2, <= 16 results per call | a1 | 0123 | read under 0, base 0, stops 2/3, read under 0, base 0, stops 2/3 | 72.0 | 16 |
| levers 1 + 2, <= 16 results per call | a4 | 0123 | base 0, stops 2/3, read under 0, read under 0, read under 0 | 52.4 | 16 |

## holder a4 messages a5 (20% of rounds)

Reference, M17 resolver (X) with arguments not modelled: completed 100.0%, budget for 50% 57 bits.

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |
|---|---|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | 0.0% | 301 / 316 | 300.9 | 148.4 | 0.00 | 1.00 / 1 | 0.0% |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 181 / 216 | 180.6 | 88.1 | 0.00 | 2.34 / 4 | 0.0% |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.1% | 181 / 216 | 180.5 | 87.9 | 0.00 | 2.34 / 4 | 0.0% |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.1% | 178 / 212 | 177.2 | 87.5 | 0.00 | 2.34 / 4 | 0.0% |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 179 / 217 | 179.6 | 85.3 | 16.88 | 2.14 / 4 | 14.9% |
| levers 1 + 2, <= 4 results per call (M19) | 0.0% | 177 / 210 | 176.2 | 84.7 | 16.88 | 2.14 / 4 | 14.9% |
| levers 1 + 2, <= 16 results per call | 3.2% | 144 / 175 | 142.8 | 51.7 | 0.00 | 7.70 / 16 | 0.0% |

Paired differences in the larger secret charge per session: lever 1 forced - M18-style -0.2 bits (se 0.2); lever 1 (schedule per tool) - M18-style -3.4 bits (se 0.1); lever 2 - M18-style -1.0 bits (se 0.2); M19 (both, cap 4) - M18-style -4.4 bits (se 0.3); cap 16 - cap 4 (both) -33.6 bits (se 0.3); M18-style - exact -119.2 bits (se 0.8).

Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):

- Declaration: on training sessions the median larger charge is 176 bits against B = 103: the firewall declares this session type too busy for one secret at B.
- Declared call quota: N = 13 rounds (39 outside calls across a0, a1, a4) of 30. Test sessions that stay under B for their first N rounds: 93.6%. Mean share of the session's rounds served before the meter stops them: 56.8%; with the quota: 43.0%.
- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean 2.07, median 2, 90th percentile 3; sessions where one round alone exceeds B: 0.

## a1 (holds K1 material) messages a2 (5% of rounds)

Reference, M17 resolver (X) with arguments not modelled: completed 99.2%, budget for 50% 62 bits.

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |
|---|---|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | 0.0% | 315 / 337 | 301.3 | 148.3 | 0.00 | 1.00 / 1 | 0.0% |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 193 / 232 | 180.5 | 87.9 | 0.00 | 2.34 / 4 | 0.0% |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 193 / 233 | 180.1 | 87.7 | 0.00 | 2.34 / 4 | 0.0% |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 190 / 228 | 177.0 | 87.4 | 0.00 | 2.34 / 4 | 0.0% |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 193 / 233 | 179.5 | 85.0 | 16.91 | 2.14 / 4 | 15.0% |
| levers 1 + 2, <= 4 results per call (M19) | 0.0% | 189 / 227 | 176.0 | 84.5 | 16.91 | 2.14 / 4 | 15.0% |
| levers 1 + 2, <= 16 results per call | 1.2% | 156 / 193 | 142.3 | 51.6 | 0.00 | 7.70 / 16 | 0.0% |

Paired differences in the larger secret charge per session: lever 1 forced - M18-style -0.3 bits (se 0.2); lever 1 (schedule per tool) - M18-style -3.5 bits (se 0.1); lever 2 - M18-style -0.9 bits (se 0.2); M19 (both, cap 4) - M18-style -4.4 bits (se 0.3); cap 16 - cap 4 (both) -33.7 bits (se 0.3); M18-style - exact -120.8 bits (se 0.8).

Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):

- Declaration: on training sessions the median larger charge is 190 bits against B = 103: the firewall declares this session type too busy for one secret at B.
- Declared call quota: N = 12 rounds (36 outside calls across a0, a1, a4) of 30. Test sessions that stay under B for their first N rounds: 93.8%. Mean share of the session's rounds served before the meter stops them: 52.9%; with the quota: 39.7%.
- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean 1.46, median 1, 90th percentile 2; sessions where one round alone exceeds B: 0.

# Summary

| world | scenario | design | completed | budget for 50% / 90% (bits) | K1 / K2 calls (bits) | results per call (mean / max) | tools hidden (calls) |
|---|---|---|---|---|---|---|---|
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | tool + exact argument (no staging, no groups) | 0.0% | 301 / 316 | 300.9 / 148.4 | 1.00 / 1 | 0.0% |
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 181 / 216 | 180.6 / 88.1 | 2.34 / 4 | 0.0% |
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 181 / 217 | 180.7 / 88.1 | 2.34 / 4 | 0.0% |
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 181 / 216 | 180.6 / 88.1 | 2.34 / 4 | 0.0% |
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 179 / 217 | 179.6 / 85.3 | 2.14 / 4 | 14.9% |
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | levers 1 + 2, <= 4 results per call (M19) | 0.0% | 179 / 217 | 179.6 / 85.3 | 2.14 / 4 | 14.9% |
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | levers 1 + 2, <= 16 results per call | 2.8% | 146 / 180 | 146.3 / 52.2 | 7.70 / 16 | 0.0% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | tool + exact argument (no staging, no groups) | 0.0% | 315 / 337 | 301.3 / 148.3 | 1.00 / 1 | 0.0% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 193 / 232 | 180.5 / 87.9 | 2.34 / 4 | 0.0% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 193 / 232 | 180.6 / 87.9 | 2.34 / 4 | 0.0% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 193 / 232 | 180.5 / 87.9 | 2.34 / 4 | 0.0% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 193 / 233 | 179.5 / 85.0 | 2.14 / 4 | 15.0% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | levers 1 + 2, <= 4 results per call (M19) | 0.0% | 193 / 233 | 179.5 / 85.0 | 2.14 / 4 | 15.0% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | levers 1 + 2, <= 16 results per call | 1.2% | 159 / 198 | 145.8 / 52.1 | 7.70 / 16 | 0.0% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | tool + exact argument (no staging, no groups) | 0.0% | 301 / 316 | 300.9 / 148.4 | 1.00 / 1 | 0.0% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 181 / 216 | 180.6 / 88.1 | 2.34 / 4 | 0.0% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.1% | 187 / 226 | 186.7 / 89.1 | 2.34 / 4 | 0.0% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 181 / 216 | 180.5 / 88.1 | 2.34 / 4 | 0.0% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 179 / 217 | 179.6 / 85.3 | 2.14 / 4 | 14.9% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | levers 1 + 2, <= 4 results per call (M19) | 0.0% | 179 / 216 | 179.5 / 85.3 | 2.14 / 4 | 14.9% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | levers 1 + 2, <= 16 results per call | 2.9% | 146 / 180 | 146.1 / 52.2 | 7.70 / 16 | 0.0% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | tool + exact argument (no staging, no groups) | 0.0% | 315 / 337 | 301.3 / 148.3 | 1.00 / 1 | 0.0% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 193 / 232 | 180.5 / 87.9 | 2.34 / 4 | 0.0% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 199 / 243 | 186.3 / 88.9 | 2.34 / 4 | 0.0% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 193 / 232 | 180.3 / 87.9 | 2.34 / 4 | 0.0% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 193 / 233 | 179.5 / 85.0 | 2.14 / 4 | 15.0% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | levers 1 + 2, <= 4 results per call (M19) | 0.0% | 193 / 232 | 179.4 / 85.0 | 2.14 / 4 | 15.0% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | levers 1 + 2, <= 16 results per call | 1.2% | 159 / 197 | 145.7 / 52.1 | 7.70 / 16 | 0.0% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | tool + exact argument (no staging, no groups) | 0.0% | 301 / 316 | 300.9 / 148.4 | 1.00 / 1 | 0.0% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 181 / 216 | 180.6 / 88.1 | 2.34 / 4 | 0.0% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.1% | 181 / 216 | 180.5 / 87.9 | 2.34 / 4 | 0.0% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.1% | 178 / 212 | 177.2 / 87.5 | 2.34 / 4 | 0.0% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 179 / 217 | 179.6 / 85.3 | 2.14 / 4 | 14.9% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | levers 1 + 2, <= 4 results per call (M19) | 0.0% | 177 / 210 | 176.2 / 84.7 | 2.14 / 4 | 14.9% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | levers 1 + 2, <= 16 results per call | 3.2% | 144 / 175 | 142.8 / 51.7 | 7.70 / 16 | 0.0% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | tool + exact argument (no staging, no groups) | 0.0% | 315 / 337 | 301.3 / 148.3 | 1.00 / 1 | 0.0% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 193 / 232 | 180.5 / 87.9 | 2.34 / 4 | 0.0% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 193 / 233 | 180.1 / 87.7 | 2.34 / 4 | 0.0% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 190 / 228 | 177.0 / 87.4 | 2.34 / 4 | 0.0% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 193 / 233 | 179.5 / 85.0 | 2.14 / 4 | 15.0% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | levers 1 + 2, <= 4 results per call (M19) | 0.0% | 189 / 227 | 176.0 / 84.5 | 2.14 / 4 | 15.0% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | levers 1 + 2, <= 16 results per call | 1.2% | 156 / 193 | 142.3 / 51.6 | 7.70 / 16 | 0.0% |

