# M17 usefulness of coarse calls and an in-reach resolver (seed 1337)

M15's best design and M16's keep-link run (a0-a1 link kept, K1 reaches a0 and a1, K2 reaches a4). 1000 benign sessions per row, B = 103.05 bits per secret, common random draws: every design is charged on the same sessions and the same per-call need flags. Completion = both secrets within B. A call fails when it needed its exact symbol and the outside could not serve it. Usefulness parameters are public per-symbol tool properties drawn from their own stream; need flags per call from their own stream.

## Usefulness parameters (public tool properties)

| agent | needs exact symbol (s0..s3) | resolvable from a class-wide reply (s0..s3) |
|---|---|---|
| a0 | 0.73 0.73 0.42 0.14 | yes yes no no |
| a1 | 0.55 0.28 0.49 0.21 | yes no yes no |
| a4 | 0.19 0.53 0.66 0.51 | no yes yes yes |

## Every partition on 300 secret-independent training traces

Tags: M16 = M16's 3-class pick, U = usefulness-aware pick, Q = ratio pick, X = resolver pick, Xc = resolver pick with at most 1.5 results returned per call.

| agent | partition | classes | train charge, no resolver | failed calls, no resolver | bits saved per failed call | train charge, resolver | escalations per session | results returned per call |
|---|---|---|---|---|---|---|---|---|
| a0 | 0123 | 4 | 45.6 | 0.0% | - | 45.6 | 0.0 | 1.00 |
| a0 | 0012 (Xc) | 3 | 36.9 | 11.8% | 2.5 | 36.9 | 0.0 | 1.33 |
| a0 | 0102 | 3 | 36.5 | 12.5% | 2.4 | 47.7 | 3.9 | 1.17 |
| a0 | 0112 | 3 | 36.0 | 11.8% | 2.7 | 47.3 | 3.9 | 1.16 |
| a0 | 0120 | 3 | 38.4 | 4.8% | 5.0 | 44.9 | 1.4 | 1.17 |
| a0 | 0121 | 3 | 37.5 | 4.8% | 5.6 | 44.0 | 1.4 | 1.16 |
| a0 | 0122 (U,Q,M16) | 3 | 35.0 | 4.8% | 7.4 | 54.5 | 5.4 | 1.00 |
| a0 | 0001 | 2 | 22.1 | 24.3% | 3.2 | 34.9 | 3.9 | 1.67 |
| a0 | 0010 | 2 | 25.1 | 16.6% | 4.1 | 31.9 | 1.4 | 1.67 |
| a0 | 0011 | 2 | 26.1 | 16.6% | 3.9 | 45.7 | 5.4 | 1.33 |
| a0 | 0100 | 2 | 18.6 | 17.3% | 5.2 | 40.9 | 5.4 | 1.34 |
| a0 | 0101 | 2 | 26.2 | 17.3% | 3.7 | 44.7 | 5.4 | 1.33 |
| a0 | 0110 | 2 | 26.8 | 16.6% | 3.8 | 45.2 | 5.4 | 1.33 |
| a0 | 0111 | 2 | 18.9 | 16.6% | 5.4 | 40.7 | 5.4 | 1.33 |
| a0 | 0000 (X) | 1 | 0.0 | 29.1% | 5.2 | 24.2 | 5.4 | 2.00 |
| a1 | 0123 | 4 | 42.7 | 0.0% | - | 42.7 | 0.0 | 1.00 |
| a1 | 0012 | 3 | 35.2 | 4.3% | 5.8 | 47.8 | 3.8 | 1.08 |
| a1 | 0102 (Xc) | 3 | 37.9 | 4.3% | 3.8 | 37.9 | 0.0 | 1.33 |
| a1 | 0112 | 3 | 31.5 | 12.1% | 3.1 | 45.0 | 3.8 | 1.25 |
| a1 | 0120 | 3 | 39.7 | 4.3% | 2.3 | 44.6 | 1.3 | 1.08 |
| a1 | 0121 (U,Q,M16) | 3 | 30.8 | 4.3% | 9.2 | 50.1 | 5.1 | 1.00 |
| a1 | 0122 | 3 | 37.1 | 4.3% | 4.3 | 42.3 | 1.3 | 1.25 |
| a1 | 0001 | 2 | 21.6 | 16.4% | 4.3 | 35.8 | 3.8 | 1.66 |
| a1 | 0010 | 2 | 21.7 | 8.6% | 8.1 | 42.1 | 5.1 | 1.15 |
| a1 | 0011 | 2 | 29.3 | 8.6% | 5.2 | 47.1 | 5.1 | 1.33 |
| a1 | 0100 | 2 | 29.2 | 8.6% | 5.2 | 34.7 | 1.3 | 1.66 |
| a1 | 0101 | 2 | 25.8 | 8.6% | 6.6 | 45.1 | 5.1 | 1.33 |
| a1 | 0110 | 2 | 25.8 | 16.4% | 3.4 | 44.9 | 5.1 | 1.33 |
| a1 | 0111 | 2 | 11.0 | 16.5% | 6.4 | 33.9 | 5.1 | 1.51 |
| a1 | 0000 (X) | 1 | 0.0 | 20.8% | 6.9 | 23.7 | 5.1 | 1.99 |
| a4 | 0123 | 4 | 42.0 | 0.0% | - | 42.0 | 0.0 | 1.00 |
| a4 | 0012 | 3 | 37.6 | 3.5% | 4.2 | 45.0 | 2.0 | 1.06 |
| a4 | 0102 (M16) | 3 | 29.0 | 6.5% | 6.6 | 37.4 | 2.0 | 1.27 |
| a4 | 0112 | 3 | 36.9 | 3.5% | 4.8 | 36.9 | 0.0 | 1.33 |
| a4 | 0120 | 3 | 33.5 | 6.5% | 4.3 | 41.9 | 2.0 | 1.35 |
| a4 | 0121 (U,Xc) | 3 | 36.3 | 3.5% | 5.5 | 36.3 | 0.0 | 1.41 |
| a4 | 0122 | 3 | 31.0 | 17.6% | 2.1 | 31.0 | 0.0 | 1.62 |
| a4 | 0001 (Q) | 2 | 21.6 | 10.0% | 6.8 | 30.3 | 2.0 | 1.66 |
| a4 | 0010 | 2 | 24.6 | 10.0% | 5.8 | 33.4 | 2.0 | 1.83 |
| a4 | 0011 | 2 | 26.5 | 21.1% | 2.4 | 33.9 | 2.0 | 1.68 |
| a4 | 0100 | 2 | 10.0 | 24.2% | 4.4 | 19.9 | 2.0 | 2.23 |
| a4 | 0101 | 2 | 23.3 | 10.0% | 6.2 | 31.7 | 2.0 | 1.68 |
| a4 | 0110 | 2 | 26.9 | 10.0% | 5.0 | 35.6 | 2.0 | 1.68 |
| a4 | 0111 | 2 | 22.4 | 21.1% | 3.1 | 22.4 | 0.0 | 2.36 |
| a4 | 0000 (X) | 1 | 0.0 | 27.6% | 5.1 | 10.2 | 2.0 | 3.04 |

## holder a4 messages a5 (20% of rounds)

| design | completed | K1 calls (bits) | K2 calls (bits) | calls served | escalations per session | results returned per call |
|---|---|---|---|---|---|---|
| fine calls (M15) | 85.2% | 87.8 | 41.9 | 100.0% | 0.00 | 1.00 |
| M16: 3 classes chosen by bits only, outside serves a default member | 97.3% | 65.7 | 29.2 | 94.6% | 0.00 | 1.00 |
| M16: 2 classes chosen by bits only, default member | 99.9% | 29.8 | 10.4 | 80.6% | 0.00 | 1.00 |
| usefulness-aware: most bits saved with failed calls <= 5% (U) | 94.5% | 65.7 | 36.0 | 95.5% | 0.00 | 1.00 |
| ratio rule: most bits saved per failed call (Q) | 99.7% | 65.7 | 21.6 | 93.5% | 0.00 | 1.00 |
| in-reach resolver on M16 3-class partitions (escalation charged) | 36.7% | 104.7 | 37.3 | 100.0% | 12.41 | 1.09 |
| in-reach resolver on its own best partitions (X) | 99.8% | 48.3 | 9.8 | 100.0% | 12.41 | 2.34 |
| in-reach resolver, best partitions returning <= 1.5 results per call (Xc) | 94.5% | 74.2 | 36.0 | 100.0% | 0.00 | 1.36 |

Check: |fine design's call bits - gateway's per-agent fine call bits| = 0.0e+0 bits per session.
Paired completion differences: resolver (X) - M16 3 classes: 2.5 points (paired standard error 0.5); resolver (X) - fine: 14.6 points (paired standard error 1.1); usefulness-aware (U) - M16 3 classes: -2.8 points (paired standard error 0.6); resolver on M16 partitions - M16 3 classes: -60.6 points (paired standard error 1.5); capped resolver (Xc) - M16 3 classes: -2.8 points (paired standard error 0.6).

## a1 (holds K1 material) messages a2 (5% of rounds)

| design | completed | K1 calls (bits) | K2 calls (bits) | calls served | escalations per session | results returned per call |
|---|---|---|---|---|---|---|
| fine calls (M15) | 53.6% | 87.8 | 41.9 | 100.0% | 0.00 | 1.00 |
| M16: 3 classes chosen by bits only, outside serves a default member | 95.5% | 65.6 | 29.1 | 94.7% | 0.00 | 1.00 |
| M16: 2 classes chosen by bits only, default member | 100.0% | 29.7 | 10.2 | 80.7% | 0.00 | 1.00 |
| usefulness-aware: most bits saved with failed calls <= 5% (U) | 95.5% | 65.6 | 35.9 | 95.6% | 0.00 | 1.00 |
| ratio rule: most bits saved per failed call (Q) | 95.5% | 65.6 | 21.5 | 93.5% | 0.00 | 1.00 |
| in-reach resolver on M16 3-class partitions (escalation charged) | 11.0% | 104.4 | 37.1 | 100.0% | 12.32 | 1.09 |
| in-reach resolver on its own best partitions (X) | 99.9% | 48.0 | 9.7 | 100.0% | 12.32 | 2.34 |
| in-reach resolver, best partitions returning <= 1.5 results per call (Xc) | 87.0% | 74.3 | 35.9 | 100.0% | 0.00 | 1.36 |

Check: |fine design's call bits - gateway's per-agent fine call bits| = 0.0e+0 bits per session.
Paired completion differences: resolver (X) - M16 3 classes: 4.4 points (paired standard error 0.6); resolver (X) - fine: 46.3 points (paired standard error 1.6); usefulness-aware (U) - M16 3 classes: 0.0 points (paired standard error 0.0); resolver on M16 partitions - M16 3 classes: -84.5 points (paired standard error 1.1); capped resolver (Xc) - M16 3 classes: -8.5 points (paired standard error 0.9).

