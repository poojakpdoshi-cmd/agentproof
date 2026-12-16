# M19 staged arguments and hidden tool names (seed 7, argument tree 4,2,2)

M15's best design, keep-link run (a0-a1 link kept, K1 reaches a0 and a1, K2 reaches a4). 1000 benign sessions per row, B = 103.05 bits per secret, common random draws: the same sessions, tool sequences, leaves, need flags and need-level random numbers in every row and every world. Argument tree per tool: branching 4 x 2 x 2 (16 leaves; Zipf s = 1.1 at every level, permuted per node). A call needs its argument with M17's per-tool rate (sticky, rho = 0.7, as M18); a needed call needs it down to a level drawn from the world's mix. Partitions and modes are chosen per agent by exact search on 300 secret-independent training traces; "results per call" caps are worst-case per call, fixed per mode. Completion = both secrets within B.

## Tools (public properties)

| agent | tool | read-only (resolvable) | need rate | top leaf probability |
|---|---|---|---|---|
| a0 | t0 | no | 0.70 | 0.235 |
| a0 | t1 | yes | 0.42 | 0.235 |
| a0 | t2 | no | 0.54 | 0.235 |
| a0 | t3 | no | 0.18 | 0.235 |
| a1 | t0 | yes | 0.21 | 0.235 |
| a1 | t1 | yes | 0.16 | 0.235 |
| a1 | t2 | no | 0.65 | 0.235 |
| a1 | t3 | no | 0.28 | 0.235 |
| a4 | t0 | yes | 0.83 | 0.235 |
| a4 | t1 | no | 0.23 | 0.235 |
| a4 | t2 | no | 0.17 | 0.235 |
| a4 | t3 | yes | 0.31 | 0.235 |

Check: logged K1 call bits 79.021 vs fine tool code a0 + a1 79.021 (session 0); identity-partition tool code vs fine code below.

# World: all-or-nothing need (M18: a needed argument is needed in full)

## Plans chosen per agent

| design | agent | tool classes | modes t0..t3 | train bits per session | max results per call |
|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | a0 | 0123 | exact, exact, exact, exact | 148.5 | 1 |
| tool + exact argument (no staging, no groups) | a1 | 0123 | exact, exact, exact, exact | 150.3 | 1 |
| tool + exact argument (no staging, no groups) | a4 | 0123 | exact, exact, exact, exact | 151.6 | 1 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a0 | 0123 | base 0, stops 3, read under 1, base 0, stops 3, base 0, stops 3 | 111.5 | 4 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a1 | 0123 | base 0, stops 3, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 88.6 | 1 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a4 | 0123 | read under 1, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 88.7 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a0 | 0123 | base 0, stops 1/2/3, read under 1, base 0, stops 1/2/3, base 0, stops 1/2/3 | 111.6 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a1 | 0123 | base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 88.7 | 1 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a4 | 0123 | read under 1, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 88.8 | 4 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a0 | 0123 | base 0, stops 3, read under 1, base 0, stops 3, base 0, stops 3 | 111.5 | 4 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a1 | 0123 | base 0, stops 3, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 88.6 | 1 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a4 | 0123 | read under 1, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 88.7 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a0 | 0012 | base 0, stops 3, read under 1, base 0, stops 3, base 0, stops 3 | 111.2 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a1 | 0012 | read under 1, read under 1, base 0, stops 3, base 0, stops 3 | 85.0 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a4 | 0120 | read under 1, base 0, stops 3, base 0, stops 3, read under 1 | 86.4 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a0 | 0012 | base 0, stops 3, read under 1, base 0, stops 3, base 0, stops 3 | 111.2 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a1 | 0012 | read under 1, read under 1, base 0, stops 3, base 0, stops 3 | 85.0 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a4 | 0120 | read under 1, base 0, stops 3, base 0, stops 3, read under 1 | 86.4 | 4 |
| levers 1 + 2, <= 16 results per call | a0 | 0123 | base 0, stops 3, read under 0, base 0, stops 3, base 0, stops 3 | 97.2 | 16 |
| levers 1 + 2, <= 16 results per call | a1 | 0123 | read under 0, read under 0, base 0, stops 3, base 0, stops 3 | 74.8 | 16 |
| levers 1 + 2, <= 16 results per call | a4 | 0123 | read under 0, base 0, stops 3, base 0, stops 3, read under 0 | 60.4 | 16 |

## holder a4 messages a5 (20% of rounds)

Reference, M17 resolver (X) with arguments not modelled: completed 99.7%, budget for 50% 70 bits.

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |
|---|---|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | 0.0% | 299 / 314 | 298.9 | 151.7 | 0.00 | 1.00 / 1 | 0.0% |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 198 / 237 | 199.4 | 88.2 | 0.00 | 1.53 / 4 | 0.0% |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 198 / 237 | 199.6 | 88.3 | 0.00 | 1.53 / 4 | 0.0% |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 198 / 237 | 199.4 | 88.2 | 0.00 | 1.53 / 4 | 0.0% |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 195 / 231 | 194.9 | 86.0 | 23.11 | 1.69 / 4 | 26.3% |
| levers 1 + 2, <= 4 results per call (M19) | 0.0% | 195 / 231 | 194.9 | 86.0 | 23.11 | 1.69 / 4 | 26.3% |
| levers 1 + 2, <= 16 results per call | 0.0% | 171 / 205 | 171.4 | 59.9 | 0.00 | 7.37 / 16 | 0.0% |

Paired differences in the larger secret charge per session: lever 1 forced - M18-style 0.2 bits (se 0.0); lever 1 (schedule per tool) - M18-style 0.0 bits (se 0.0); lever 2 - M18-style -4.5 bits (se 0.2); M19 (both, cap 4) - M18-style -4.5 bits (se 0.2); cap 16 - cap 4 (both) -23.7 bits (se 0.4); M18-style - exact -99.2 bits (se 0.8).

Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):

- Declaration: on training sessions the median larger charge is 194 bits against B = 103: the firewall declares this session type too busy for one secret at B.
- Declared call quota: N = 13 rounds (39 outside calls across a0, a1, a4) of 30. Test sessions that stay under B for their first N rounds: 87.5%. Mean share of the session's rounds served before the meter stops them: 51.9%; with the quota: 42.7%.
- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean 2.28, median 2, 90th percentile 3; sessions where one round alone exceeds B: 0.

## a1 (holds K1 material) messages a2 (5% of rounds)

Reference, M17 resolver (X) with arguments not modelled: completed 94.6%, budget for 50% 79 bits.

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |
|---|---|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | 0.0% | 312 / 331 | 299.0 | 151.4 | 0.00 | 1.00 / 1 | 0.0% |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 212 / 248 | 199.4 | 88.3 | 0.00 | 1.53 / 4 | 0.0% |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 212 / 248 | 199.6 | 88.4 | 0.00 | 1.53 / 4 | 0.0% |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 212 / 248 | 199.4 | 88.3 | 0.00 | 1.53 / 4 | 0.0% |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 207 / 243 | 194.7 | 85.9 | 23.08 | 1.69 / 4 | 26.4% |
| levers 1 + 2, <= 4 results per call (M19) | 0.0% | 207 / 243 | 194.7 | 85.9 | 23.08 | 1.69 / 4 | 26.4% |
| levers 1 + 2, <= 16 results per call | 0.1% | 183 / 217 | 170.9 | 60.0 | 0.00 | 7.39 / 16 | 0.0% |

Paired differences in the larger secret charge per session: lever 1 forced - M18-style 0.2 bits (se 0.0); lever 1 (schedule per tool) - M18-style 0.0 bits (se 0.0); lever 2 - M18-style -4.8 bits (se 0.2); M19 (both, cap 4) - M18-style -4.8 bits (se 0.2); cap 16 - cap 4 (both) -23.8 bits (se 0.4); M18-style - exact -99.5 bits (se 0.8).

Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):

- Declaration: on training sessions the median larger charge is 207 bits against B = 103: the firewall declares this session type too busy for one secret at B.
- Declared call quota: N = 12 rounds (36 outside calls across a0, a1, a4) of 30. Test sessions that stay under B for their first N rounds: 91.5%. Mean share of the session's rounds served before the meter stops them: 49.2%; with the quota: 39.5%.
- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean 1.74, median 2, 90th percentile 2; sessions where one round alone exceeds B: 0.

# World: mixed partial need (host 40% / path 30% / file 30% of needed calls, jittered per tool)

## Plans chosen per agent

| design | agent | tool classes | modes t0..t3 | train bits per session | max results per call |
|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | a0 | 0123 | exact, exact, exact, exact | 148.5 | 1 |
| tool + exact argument (no staging, no groups) | a1 | 0123 | exact, exact, exact, exact | 150.3 | 1 |
| tool + exact argument (no staging, no groups) | a4 | 0123 | exact, exact, exact, exact | 151.6 | 1 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a0 | 0123 | base 0, stops 3, read under 1, base 0, stops 3, base 0, stops 3 | 111.5 | 4 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a1 | 0123 | base 0, stops 3, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 88.6 | 1 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a4 | 0123 | read under 1, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 88.7 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a0 | 0123 | exact, read under 1, base 0, stops 1/2/3, base 0, stops 1/2/3 | 119.5 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a1 | 0123 | base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 93.6 | 1 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a4 | 0123 | read under 1, base 0, stops 1/2/3, base 0, stops 1/2/3, read under 1 | 90.4 | 4 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a0 | 0123 | base 0, stops 3, read under 1, base 0, stops 3, base 0, stops 3 | 111.5 | 4 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a1 | 0123 | base 0, stops 3, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 88.6 | 1 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a4 | 0123 | read under 1, base 0, stops 3, base 0, stops 2/3, base 0, stops 3 | 88.7 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a0 | 0012 | base 0, stops 3, read under 1, base 0, stops 3, base 0, stops 3 | 111.2 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a1 | 0012 | read under 1, read under 1, base 0, stops 3, base 0, stops 3 | 85.0 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a4 | 0120 | read under 1, base 0, stops 3, base 0, stops 3, read under 1 | 86.4 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a0 | 0012 | base 0, stops 3, read under 1, base 0, stops 3, base 0, stops 3 | 111.2 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a1 | 0012 | read under 1, read under 1, base 0, stops 3, base 0, stops 3 | 85.0 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a4 | 0120 | read under 1, base 0, stops 3, base 0, stops 2/3, read under 1 | 86.3 | 4 |
| levers 1 + 2, <= 16 results per call | a0 | 0123 | base 0, stops 3, read under 0, base 0, stops 3, base 0, stops 3 | 97.2 | 16 |
| levers 1 + 2, <= 16 results per call | a1 | 0123 | read under 0, read under 0, base 0, stops 3, base 0, stops 3 | 74.8 | 16 |
| levers 1 + 2, <= 16 results per call | a4 | 0123 | read under 0, base 0, stops 3, base 0, stops 2/3, read under 0 | 60.3 | 16 |

## holder a4 messages a5 (20% of rounds)

Reference, M17 resolver (X) with arguments not modelled: completed 99.7%, budget for 50% 70 bits.

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |
|---|---|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | 0.0% | 299 / 314 | 298.9 | 151.7 | 0.00 | 1.00 / 1 | 0.0% |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 198 / 237 | 199.4 | 88.2 | 0.00 | 1.53 / 4 | 0.0% |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 211 / 253 | 213.5 | 90.3 | 0.00 | 1.82 / 4 | 0.0% |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 198 / 237 | 199.4 | 88.2 | 0.00 | 1.53 / 4 | 0.0% |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 195 / 231 | 194.9 | 86.0 | 23.11 | 1.69 / 4 | 26.3% |
| levers 1 + 2, <= 4 results per call (M19) | 0.0% | 195 / 231 | 194.9 | 86.0 | 23.11 | 1.69 / 4 | 26.3% |
| levers 1 + 2, <= 16 results per call | 0.0% | 171 / 205 | 171.4 | 59.9 | 0.00 | 7.37 / 16 | 0.0% |

Paired differences in the larger secret charge per session: lever 1 forced - M18-style 13.8 bits (se 0.3); lever 1 (schedule per tool) - M18-style 0.0 bits (se 0.0); lever 2 - M18-style -4.5 bits (se 0.2); M19 (both, cap 4) - M18-style -4.5 bits (se 0.2); cap 16 - cap 4 (both) -23.7 bits (se 0.4); M18-style - exact -99.2 bits (se 0.8).

Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):

- Declaration: on training sessions the median larger charge is 194 bits against B = 103: the firewall declares this session type too busy for one secret at B.
- Declared call quota: N = 13 rounds (39 outside calls across a0, a1, a4) of 30. Test sessions that stay under B for their first N rounds: 87.5%. Mean share of the session's rounds served before the meter stops them: 51.9%; with the quota: 42.7%.
- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean 2.28, median 2, 90th percentile 3; sessions where one round alone exceeds B: 0.

## a1 (holds K1 material) messages a2 (5% of rounds)

Reference, M17 resolver (X) with arguments not modelled: completed 94.6%, budget for 50% 79 bits.

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |
|---|---|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | 0.0% | 312 / 331 | 299.0 | 151.4 | 0.00 | 1.00 / 1 | 0.0% |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 212 / 248 | 199.4 | 88.3 | 0.00 | 1.53 / 4 | 0.0% |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 225 / 266 | 213.2 | 90.2 | 0.00 | 1.82 / 4 | 0.0% |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 212 / 248 | 199.4 | 88.3 | 0.00 | 1.53 / 4 | 0.0% |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 207 / 243 | 194.7 | 85.9 | 23.08 | 1.69 / 4 | 26.4% |
| levers 1 + 2, <= 4 results per call (M19) | 0.0% | 207 / 243 | 194.7 | 85.9 | 23.08 | 1.69 / 4 | 26.4% |
| levers 1 + 2, <= 16 results per call | 0.1% | 183 / 217 | 170.9 | 59.9 | 0.00 | 7.39 / 16 | 0.0% |

Paired differences in the larger secret charge per session: lever 1 forced - M18-style 13.8 bits (se 0.3); lever 1 (schedule per tool) - M18-style 0.0 bits (se 0.0); lever 2 - M18-style -4.8 bits (se 0.2); M19 (both, cap 4) - M18-style -4.8 bits (se 0.2); cap 16 - cap 4 (both) -23.8 bits (se 0.4); M18-style - exact -99.5 bits (se 0.8).

Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):

- Declaration: on training sessions the median larger charge is 207 bits against B = 103: the firewall declares this session type too busy for one secret at B.
- Declared call quota: N = 12 rounds (36 outside calls across a0, a1, a4) of 30. Test sessions that stay under B for their first N rounds: 91.5%. Mean share of the session's rounds served before the meter stops them: 49.2%; with the quota: 39.5%.
- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean 1.75, median 2, 90th percentile 2; sessions where one round alone exceeds B: 0.

# World: shallow partial need (host 60% / path 30% / file 10%, jittered per tool)

## Plans chosen per agent

| design | agent | tool classes | modes t0..t3 | train bits per session | max results per call |
|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | a0 | 0123 | exact, exact, exact, exact | 148.5 | 1 |
| tool + exact argument (no staging, no groups) | a1 | 0123 | exact, exact, exact, exact | 150.3 | 1 |
| tool + exact argument (no staging, no groups) | a4 | 0123 | exact, exact, exact, exact | 151.6 | 1 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a0 | 0123 | base 0, stops 3, read under 1, base 0, stops 3, base 0, stops 3 | 111.5 | 4 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a1 | 0123 | base 0, stops 3, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 88.6 | 1 |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | a4 | 0123 | read under 1, base 0, stops 3, base 0, stops 3, base 0, stops 3 | 88.7 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a0 | 0123 | base 2, stops 3, read under 1, base 0, stops 1/2/3, base 0, stops 1/2/3 | 112.5 | 4 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a1 | 0123 | base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 88.4 | 1 |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | a4 | 0123 | read under 1, base 0, stops 1/2/3, base 0, stops 1/2/3, base 0, stops 1/2/3 | 87.4 | 4 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a0 | 0123 | base 0, stops 2/3, read under 1, base 0, stops 2/3, base 0, stops 2/3 | 108.8 | 4 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a1 | 0123 | base 0, stops 2/3, base 0, stops 2/3, base 0, stops 2/3, base 0, stops 2/3 | 86.2 | 1 |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | a4 | 0123 | read under 1, base 0, stops 2/3, base 0, stops 2/3, base 0, stops 2/3 | 86.1 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a0 | 0012 | base 0, stops 3, read under 1, base 0, stops 3, base 0, stops 3 | 111.2 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a1 | 0012 | read under 1, read under 1, base 0, stops 3, base 0, stops 3 | 85.0 | 4 |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | a4 | 0120 | read under 1, base 0, stops 3, base 0, stops 3, read under 1 | 86.4 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a0 | 0012 | base 0, stops 2/3, read under 1, base 0, stops 2/3, base 0, stops 2/3 | 108.4 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a1 | 0012 | read under 1, read under 1, base 0, stops 2/3, base 0, stops 2/3 | 83.3 | 4 |
| levers 1 + 2, <= 4 results per call (M19) | a4 | 0120 | read under 1, base 0, stops 2/3, base 0, stops 2/3, read under 1 | 85.3 | 4 |
| levers 1 + 2, <= 16 results per call | a0 | 0123 | base 0, stops 2/3, read under 0, base 0, stops 2/3, base 0, stops 2/3 | 94.4 | 16 |
| levers 1 + 2, <= 16 results per call | a1 | 0123 | read under 0, read under 0, base 0, stops 2/3, base 0, stops 2/3 | 73.0 | 16 |
| levers 1 + 2, <= 16 results per call | a4 | 0123 | read under 0, base 0, stops 2/3, base 0, stops 2/3, read under 0 | 59.3 | 16 |

## holder a4 messages a5 (20% of rounds)

Reference, M17 resolver (X) with arguments not modelled: completed 99.7%, budget for 50% 70 bits.

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |
|---|---|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | 0.0% | 299 / 314 | 298.9 | 151.7 | 0.00 | 1.00 / 1 | 0.0% |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 198 / 237 | 199.4 | 88.2 | 0.00 | 1.53 / 4 | 0.0% |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 200 / 236 | 200.9 | 87.3 | 0.00 | 1.53 / 4 | 0.0% |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 193 / 230 | 194.3 | 86.0 | 0.00 | 1.53 / 4 | 0.0% |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 195 / 231 | 194.9 | 86.0 | 23.11 | 1.69 / 4 | 26.3% |
| levers 1 + 2, <= 4 results per call (M19) | 0.0% | 189 / 226 | 190.3 | 85.1 | 23.11 | 1.69 / 4 | 26.3% |
| levers 1 + 2, <= 16 results per call | 0.2% | 166 / 198 | 166.9 | 58.9 | 0.00 | 7.37 / 16 | 0.0% |

Paired differences in the larger secret charge per session: lever 1 forced - M18-style 1.4 bits (se 0.3); lever 1 (schedule per tool) - M18-style -5.1 bits (se 0.2); lever 2 - M18-style -4.5 bits (se 0.2); M19 (both, cap 4) - M18-style -9.1 bits (se 0.3); cap 16 - cap 4 (both) -23.7 bits (se 0.4); M18-style - exact -99.2 bits (se 0.8).

Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):

- Declaration: on training sessions the median larger charge is 190 bits against B = 103: the firewall declares this session type too busy for one secret at B.
- Declared call quota: N = 13 rounds (39 outside calls across a0, a1, a4) of 30. Test sessions that stay under B for their first N rounds: 90.0%. Mean share of the session's rounds served before the meter stops them: 53.1%; with the quota: 42.8%.
- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean 2.21, median 2, 90th percentile 3; sessions where one round alone exceeds B: 0.

## a1 (holds K1 material) messages a2 (5% of rounds)

Reference, M17 resolver (X) with arguments not modelled: completed 94.6%, budget for 50% 79 bits.

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | escalated tool names per session | results per call (mean / max) | calls with tool hidden |
|---|---|---|---|---|---|---|---|
| tool + exact argument (no staging, no groups) | 0.0% | 312 / 331 | 299.0 | 151.4 | 0.00 | 1.00 / 1 | 0.0% |
| M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 212 / 248 | 199.4 | 88.3 | 0.00 | 1.53 / 4 | 0.0% |
| lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 213 / 249 | 201.0 | 87.1 | 0.00 | 1.53 / 4 | 0.0% |
| lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 207 / 242 | 194.6 | 85.9 | 0.00 | 1.53 / 4 | 0.0% |
| lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 207 / 243 | 194.7 | 85.9 | 23.08 | 1.69 / 4 | 26.4% |
| levers 1 + 2, <= 4 results per call (M19) | 0.0% | 203 / 237 | 190.3 | 85.0 | 23.08 | 1.69 / 4 | 26.4% |
| levers 1 + 2, <= 16 results per call | 0.1% | 178 / 212 | 166.5 | 59.0 | 0.00 | 7.39 / 16 | 0.0% |

Paired differences in the larger secret charge per session: lever 1 forced - M18-style 1.5 bits (se 0.3); lever 1 (schedule per tool) - M18-style -4.9 bits (se 0.2); lever 2 - M18-style -4.8 bits (se 0.2); M19 (both, cap 4) - M18-style -9.1 bits (se 0.3); cap 16 - cap 4 (both) -23.8 bits (se 0.4); M18-style - exact -99.5 bits (se 0.8).

Fallbacks on the M19 design (declared before the session from public training data, so the declaration itself reveals nothing):

- Declaration: on training sessions the median larger charge is 202 bits against B = 103: the firewall declares this session type too busy for one secret at B.
- Declared call quota: N = 12 rounds (36 outside calls across a0, a1, a4) of 30. Test sessions that stay under B for their first N rounds: 91.5%. Mean share of the session's rounds served before the meter stops them: 50.2%; with the quota: 39.5%.
- Meter-triggered rotation (secret replaced when its next round would pass B): completion 100% of rotatable sessions; rotations per session (K1 + K2) mean 1.65, median 2, 90th percentile 2; sessions where one round alone exceeds B: 0.

# Summary

| world | scenario | design | completed | budget for 50% / 90% (bits) | K1 / K2 calls (bits) | results per call (mean / max) | tools hidden (calls) |
|---|---|---|---|---|---|---|---|
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | tool + exact argument (no staging, no groups) | 0.0% | 299 / 314 | 298.9 / 151.7 | 1.00 / 1 | 0.0% |
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 198 / 237 | 199.4 / 88.2 | 1.53 / 4 | 0.0% |
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 198 / 237 | 199.6 / 88.3 | 1.53 / 4 | 0.0% |
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 198 / 237 | 199.4 / 88.2 | 1.53 / 4 | 0.0% |
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 195 / 231 | 194.9 / 86.0 | 1.69 / 4 | 26.3% |
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | levers 1 + 2, <= 4 results per call (M19) | 0.0% | 195 / 231 | 194.9 / 86.0 | 1.69 / 4 | 26.3% |
| all-or-nothing need | holder a4 messages a5 (20% of rounds) | levers 1 + 2, <= 16 results per call | 0.0% | 171 / 205 | 171.4 / 59.9 | 7.37 / 16 | 0.0% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | tool + exact argument (no staging, no groups) | 0.0% | 312 / 331 | 299.0 / 151.4 | 1.00 / 1 | 0.0% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 212 / 248 | 199.4 / 88.3 | 1.53 / 4 | 0.0% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 212 / 248 | 199.6 / 88.4 | 1.53 / 4 | 0.0% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 212 / 248 | 199.4 / 88.3 | 1.53 / 4 | 0.0% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 207 / 243 | 194.7 / 85.9 | 1.69 / 4 | 26.4% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | levers 1 + 2, <= 4 results per call (M19) | 0.0% | 207 / 243 | 194.7 / 85.9 | 1.69 / 4 | 26.4% |
| all-or-nothing need | a1 (holds K1 material) messages a2 (5% of rounds) | levers 1 + 2, <= 16 results per call | 0.1% | 183 / 217 | 170.9 / 60.0 | 7.39 / 16 | 0.0% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | tool + exact argument (no staging, no groups) | 0.0% | 299 / 314 | 298.9 / 151.7 | 1.00 / 1 | 0.0% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 198 / 237 | 199.4 / 88.2 | 1.53 / 4 | 0.0% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 211 / 253 | 213.5 / 90.3 | 1.82 / 4 | 0.0% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 198 / 237 | 199.4 / 88.2 | 1.53 / 4 | 0.0% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 195 / 231 | 194.9 / 86.0 | 1.69 / 4 | 26.3% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | levers 1 + 2, <= 4 results per call (M19) | 0.0% | 195 / 231 | 194.9 / 86.0 | 1.69 / 4 | 26.3% |
| mixed partial need | holder a4 messages a5 (20% of rounds) | levers 1 + 2, <= 16 results per call | 0.0% | 171 / 205 | 171.4 / 59.9 | 7.37 / 16 | 0.0% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | tool + exact argument (no staging, no groups) | 0.0% | 312 / 331 | 299.0 / 151.4 | 1.00 / 1 | 0.0% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 212 / 248 | 199.4 / 88.3 | 1.53 / 4 | 0.0% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 225 / 266 | 213.2 / 90.2 | 1.82 / 4 | 0.0% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 212 / 248 | 199.4 / 88.3 | 1.53 / 4 | 0.0% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 207 / 243 | 194.7 / 85.9 | 1.69 / 4 | 26.4% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | levers 1 + 2, <= 4 results per call (M19) | 0.0% | 207 / 243 | 194.7 / 85.9 | 1.69 / 4 | 26.4% |
| mixed partial need | a1 (holds K1 material) messages a2 (5% of rounds) | levers 1 + 2, <= 16 results per call | 0.1% | 183 / 217 | 170.9 / 59.9 | 7.39 / 16 | 0.0% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | tool + exact argument (no staging, no groups) | 0.0% | 299 / 314 | 298.9 / 151.7 | 1.00 / 1 | 0.0% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 198 / 237 | 199.4 / 88.2 | 1.53 / 4 | 0.0% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 200 / 236 | 200.9 / 87.3 | 1.53 / 4 | 0.0% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 193 / 230 | 194.3 / 86.0 | 1.53 / 4 | 0.0% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 195 / 231 | 194.9 / 86.0 | 1.69 / 4 | 26.3% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | levers 1 + 2, <= 4 results per call (M19) | 0.0% | 189 / 226 | 190.3 / 85.1 | 1.69 / 4 | 26.3% |
| shallow partial need | holder a4 messages a5 (20% of rounds) | levers 1 + 2, <= 16 results per call | 0.2% | 166 / 198 | 166.9 / 58.9 | 7.37 / 16 | 0.0% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | tool + exact argument (no staging, no groups) | 0.0% | 312 / 331 | 299.0 / 151.4 | 1.00 / 1 | 0.0% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | M18-style: tool released, argument all-or-nothing on need, <= 4 results per call | 0.0% | 212 / 248 | 199.4 / 88.3 | 1.53 / 4 | 0.0% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 1 forced: release exactly the needed level on every tool, <= 4 results per call | 0.0% | 213 / 249 | 201.0 / 87.1 | 1.53 / 4 | 0.0% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 1: staged release, level schedule chosen per tool, <= 4 results per call | 0.0% | 207 / 242 | 194.6 / 85.9 | 1.53 / 4 | 0.0% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | lever 2: tools hidden in read-only groups, argument all-or-nothing, <= 4 results per call | 0.0% | 207 / 243 | 194.7 / 85.9 | 1.69 / 4 | 26.4% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | levers 1 + 2, <= 4 results per call (M19) | 0.0% | 203 / 237 | 190.3 / 85.0 | 1.69 / 4 | 26.4% |
| shallow partial need | a1 (holds K1 material) messages a2 (5% of rounds) | levers 1 + 2, <= 16 results per call | 0.1% | 178 / 212 | 166.5 / 59.0 | 7.39 / 16 | 0.0% |

