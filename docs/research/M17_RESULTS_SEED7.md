# M17 usefulness of coarse calls and an in-reach resolver (seed 7)

M15's best design and M16's keep-link run (a0-a1 link kept, K1 reaches a0 and a1, K2 reaches a4). 1000 benign sessions per row, B = 103.05 bits per secret, common random draws: every design is charged on the same sessions and the same per-call need flags. Completion = both secrets within B. A call fails when it needed its exact symbol and the outside could not serve it. Usefulness parameters are public per-symbol tool properties drawn from their own stream; need flags per call from their own stream.

## Usefulness parameters (public tool properties)

| agent | needs exact symbol (s0..s3) | resolvable from a class-wide reply (s0..s3) |
|---|---|---|
| a0 | 0.70 0.42 0.54 0.18 | no yes no no |
| a1 | 0.21 0.16 0.65 0.28 | yes yes no no |
| a4 | 0.83 0.23 0.17 0.31 | yes no no yes |

## Every partition on 300 secret-independent training traces

Tags: M16 = M16's 3-class pick, U = usefulness-aware pick, Q = ratio pick, X = resolver pick, Xc = resolver pick with at most 1.5 results returned per call.

| agent | partition | classes | train charge, no resolver | failed calls, no resolver | bits saved per failed call | train charge, resolver | escalations per session | results returned per call |
|---|---|---|---|---|---|---|---|---|
| a0 | 0123 | 4 | 42.2 | 0.0% | - | 42.2 | 0.0 | 1.00 |
| a0 | 0012 (M16) | 3 | 31.6 | 11.5% | 3.0 | 44.0 | 5.9 | 1.28 |
| a0 | 0102 | 3 | 37.4 | 15.6% | 1.0 | 57.1 | 10.6 | 1.00 |
| a0 | 0112 | 3 | 34.2 | 11.5% | 2.3 | 45.9 | 4.7 | 1.28 |
| a0 | 0120 | 3 | 38.8 | 2.3% | 5.0 | 50.9 | 6.6 | 1.00 |
| a0 | 0121 (Xc) | 3 | 36.5 | 2.3% | 8.3 | 39.8 | 0.7 | 1.28 |
| a0 | 0122 (U,Q) | 3 | 32.6 | 2.3% | 14.2 | 47.6 | 5.4 | 1.00 |
| a0 | 0001 | 2 | 16.4 | 27.2% | 3.2 | 46.3 | 10.6 | 1.55 |
| a0 | 0010 | 2 | 22.8 | 13.8% | 4.7 | 40.5 | 6.6 | 1.55 |
| a0 | 0011 | 2 | 21.4 | 13.8% | 5.0 | 49.1 | 11.3 | 1.28 |
| a0 | 0100 | 2 | 25.0 | 17.9% | 3.2 | 52.7 | 11.3 | 1.00 |
| a0 | 0101 | 2 | 27.8 | 17.9% | 2.7 | 53.6 | 11.3 | 1.28 |
| a0 | 0110 | 2 | 28.5 | 13.8% | 3.3 | 53.9 | 11.3 | 1.28 |
| a0 | 0111 | 2 | 21.4 | 13.8% | 5.0 | 39.3 | 5.4 | 1.55 |
| a0 | 0000 (X) | 1 | 0.0 | 29.4% | 4.8 | 38.6 | 11.3 | 1.83 |
| a1 | 0123 | 4 | 43.4 | 0.0% | - | 43.4 | 0.0 | 1.00 |
| a1 | 0012 (Xc) | 3 | 39.9 | 1.8% | 6.2 | 39.9 | 0.0 | 1.45 |
| a1 | 0102 | 3 | 38.5 | 1.8% | 8.7 | 44.9 | 3.0 | 1.10 |
| a1 | 0112 | 3 | 35.0 | 5.9% | 4.7 | 43.5 | 3.0 | 1.35 |
| a1 | 0120 (U,Q) | 3 | 36.7 | 1.8% | 12.1 | 47.6 | 3.3 | 1.10 |
| a1 | 0121 (M16) | 3 | 28.7 | 5.9% | 8.4 | 41.4 | 3.3 | 1.35 |
| a1 | 0122 | 3 | 30.0 | 10.0% | 4.5 | 51.7 | 6.3 | 1.00 |
| a1 | 0001 | 2 | 27.9 | 7.7% | 6.7 | 38.1 | 3.0 | 1.90 |
| a1 | 0010 | 2 | 18.5 | 7.7% | 10.8 | 32.3 | 3.3 | 1.90 |
| a1 | 0011 | 2 | 26.3 | 11.8% | 4.8 | 48.1 | 6.3 | 1.45 |
| a1 | 0100 | 2 | 22.0 | 11.8% | 6.0 | 45.2 | 6.3 | 1.20 |
| a1 | 0101 | 2 | 22.8 | 7.7% | 8.9 | 42.4 | 6.3 | 1.45 |
| a1 | 0110 | 2 | 28.1 | 7.7% | 6.6 | 47.6 | 6.3 | 1.45 |
| a1 | 0111 | 2 | 11.5 | 15.8% | 6.7 | 37.8 | 6.3 | 1.71 |
| a1 | 0000 (X) | 1 | 0.0 | 17.7% | 8.2 | 28.1 | 6.3 | 2.35 |
| a4 | 0123 | 4 | 44.8 | 0.0% | - | 44.8 | 0.0 | 1.00 |
| a4 | 0012 (U,M16) | 3 | 34.7 | 4.4% | 7.7 | 40.4 | 1.3 | 1.25 |
| a4 | 0102 | 3 | 38.2 | 4.8% | 4.6 | 44.2 | 1.4 | 1.25 |
| a4 | 0112 | 3 | 39.1 | 4.4% | 4.4 | 50.0 | 2.7 | 1.00 |
| a4 | 0120 | 3 | 35.8 | 9.0% | 3.3 | 35.8 | 0.0 | 1.55 |
| a4 | 0121 | 3 | 38.5 | 4.4% | 4.8 | 43.8 | 1.3 | 1.30 |
| a4 | 0122 | 3 | 38.8 | 4.8% | 4.2 | 44.8 | 1.4 | 1.30 |
| a4 | 0001 (Xc) | 2 | 24.8 | 9.1% | 7.3 | 37.5 | 2.7 | 1.50 |
| a4 | 0010 | 2 | 22.4 | 13.4% | 5.6 | 28.9 | 1.3 | 2.10 |
| a4 | 0011 | 2 | 28.7 | 9.1% | 5.9 | 40.4 | 2.7 | 1.55 |
| a4 | 0100 | 2 | 18.2 | 13.8% | 6.4 | 25.8 | 1.4 | 2.10 |
| a4 | 0101 | 2 | 29.4 | 9.1% | 5.6 | 41.5 | 2.7 | 1.55 |
| a4 | 0110 | 2 | 29.1 | 13.4% | 3.9 | 40.2 | 2.7 | 1.55 |
| a4 | 0111 | 2 | 24.0 | 9.1% | 7.6 | 37.7 | 2.7 | 1.60 |
| a4 | 0000 (Q,X) | 1 | 0.0 | 18.2% | 8.2 | 15.7 | 2.7 | 2.65 |

## holder a4 messages a5 (20% of rounds)

| design | completed | K1 calls (bits) | K2 calls (bits) | calls served | escalations per session | results returned per call |
|---|---|---|---|---|---|---|
| fine calls (M15) | 83.8% | 85.1 | 45.0 | 100.0% | 0.00 | 1.00 |
| M16: 3 classes chosen by bits only, outside serves a default member | 95.3% | 60.3 | 34.9 | 92.9% | 0.00 | 1.00 |
| M16: 2 classes chosen by bits only, default member | 99.9% | 27.6 | 18.0 | 80.8% | 0.00 | 1.00 |
| usefulness-aware: most bits saved with failed calls <= 5% (U) | 95.3% | 69.3 | 34.9 | 97.1% | 0.00 | 1.00 |
| ratio rule: most bits saved per failed call (Q) | 100.0% | 69.3 | 0.0 | 92.5% | 0.00 | 1.00 |
| in-reach resolver on M16 3-class partitions (escalation charged) | 89.0% | 84.8 | 40.5 | 100.0% | 10.40 | 1.29 |
| in-reach resolver on its own best partitions (X) | 99.9% | 67.2 | 15.1 | 100.0% | 20.46 | 2.27 |
| in-reach resolver, best partitions returning <= 1.5 results per call (Xc) | 93.1% | 79.5 | 37.1 | 100.0% | 3.32 | 1.41 |

Check: |fine design's call bits - gateway's per-agent fine call bits| = 0.0e+0 bits per session.
Paired completion differences: resolver (X) - M16 3 classes: 4.6 points (paired standard error 0.7); resolver (X) - fine: 16.1 points (paired standard error 1.2); usefulness-aware (U) - M16 3 classes: 0.0 points (paired standard error 0.0); resolver on M16 partitions - M16 3 classes: -6.3 points (paired standard error 0.8); capped resolver (Xc) - M16 3 classes: -2.2 points (paired standard error 0.7).

## a1 (holds K1 material) messages a2 (5% of rounds)

| design | completed | K1 calls (bits) | K2 calls (bits) | calls served | escalations per session | results returned per call |
|---|---|---|---|---|---|---|
| fine calls (M15) | 67.4% | 85.1 | 44.8 | 100.0% | 0.00 | 1.00 |
| M16: 3 classes chosen by bits only, outside serves a default member | 98.8% | 60.2 | 34.8 | 92.9% | 0.00 | 1.00 |
| M16: 2 classes chosen by bits only, default member | 100.0% | 27.7 | 18.1 | 80.9% | 0.00 | 1.00 |
| usefulness-aware: most bits saved with failed calls <= 5% (U) | 95.3% | 69.2 | 34.8 | 97.1% | 0.00 | 1.00 |
| ratio rule: most bits saved per failed call (Q) | 95.3% | 69.2 | 0.0 | 92.4% | 0.00 | 1.00 |
| in-reach resolver on M16 3-class partitions (escalation charged) | 68.8% | 84.6 | 40.5 | 100.0% | 10.47 | 1.29 |
| in-reach resolver on its own best partitions (X) | 96.0% | 67.0 | 15.1 | 100.0% | 20.43 | 2.28 |
| in-reach resolver, best partitions returning <= 1.5 results per call (Xc) | 81.9% | 79.4 | 37.1 | 100.0% | 3.31 | 1.41 |

Check: |fine design's call bits - gateway's per-agent fine call bits| = 0.0e+0 bits per session.
Paired completion differences: resolver (X) - M16 3 classes: -2.8 points (paired standard error 0.6); resolver (X) - fine: 28.6 points (paired standard error 1.4); usefulness-aware (U) - M16 3 classes: -3.5 points (paired standard error 0.7); resolver on M16 partitions - M16 3 classes: -30.0 points (paired standard error 1.4); capped resolver (Xc) - M16 3 classes: -16.9 points (paired standard error 1.2).

