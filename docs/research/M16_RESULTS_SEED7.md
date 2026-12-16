# M16 reach versus release (seed 7)

M15's best design (pair-split book, ask if pMatch >= 0.5, policy-learned slot model, entry pNever learned from benign traces). 1000 benign sessions per row, B = 103.05 bits per secret. All rows use the same 1000 sessions (common random draws): "keep" and "cut" are two gateway runs on identical calls, ops and texts; coarser release is recomputed from the logged calls. Completion = both secrets within B.

## Partitions chosen from secret-independent benign traces

| agent | classes | partition (symbol -> class) | mean charge on 300 training traces | fine-call bits withheld from outsiders per call |
|---|---|---|---|---|
| a0 | 4 | 0123 | 42.16 | 0.00 |
| a0 | 3 | 0012 | 31.65 | 0.55 |
| a0 | 2 | 0001 | 16.41 | 1.33 |
| a0 | 1 | 0000 | 0.00 | 1.88 |
| a1 | 4 | 0123 | 43.38 | 0.00 |
| a1 | 3 | 0121 | 28.67 | 0.72 |
| a1 | 2 | 0111 | 11.51 | 1.32 |
| a1 | 1 | 0000 | 0.00 | 1.71 |
| a4 | 4 | 0123 | 44.78 | 0.00 |
| a4 | 3 | 0012 | 34.73 | 0.42 |
| a4 | 2 | 0100 | 18.20 | 1.29 |
| a4 | 1 | 0000 | 0.00 | 1.97 |

## holder a4 messages a5 (20% of rounds)

Reach (final, first session): keep K1 = {a0, a1}, cut K1 = {a0}; K2 = {a4}. Dynamic entries in test sessions: keep 0, cut 0. pNever learned: keep 0.99981, cut 0.99983. Check: |gateway call part - sum of per-agent call bits| = 2.3e-14 (keep K1), 1.3e-14 (cut K1), 1.2e-14 (K2) bits.

| design | completed | K1 total | K1 calls | K1 inbox | K1 slots | K2 total | K2 calls | K2 inbox | K2 slots | detail kept |
|---|---|---|---|---|---|---|---|---|---|---|
| keep a0-a1 link, calls released with 4 classes (fine, M15) | 83.8% | 85.2 | 85.1 | 0.1 | 0.0 | 88.5 | 45.0 | 40.8 | 2.8 | 77.7% |
| keep a0-a1 link, calls released with 3 classes | 95.3% | 60.4 | 60.3 | 0.1 | 0.0 | 78.5 | 34.9 | 40.8 | 2.8 | 77.7% |
| keep a0-a1 link, calls released with 2 classes | 99.9% | 27.7 | 27.6 | 0.1 | 0.0 | 61.5 | 18.0 | 40.8 | 2.8 | 77.7% |
| keep a0-a1 link, calls released with 1 class ("a call happened") | 100.0% | 0.1 | 0.0 | 0.1 | 0.0 | 43.6 | 0.0 | 40.8 | 2.8 | 77.7% |
| cut a0-a1 link (metered typed messages), calls released with 4 classes (fine, M15) | 45.0% | 102.1 | 41.5 | 56.9 | 3.7 | 88.6 | 45.0 | 40.8 | 2.8 | 71.4% |
| cut a0-a1 link (metered typed messages), calls released with 3 classes | 74.7% | 92.0 | 31.4 | 56.9 | 3.7 | 78.5 | 34.9 | 40.8 | 2.8 | 71.4% |
| cut a0-a1 link (metered typed messages), calls released with 2 classes | 95.9% | 76.8 | 16.2 | 56.9 | 3.7 | 61.6 | 18.0 | 40.8 | 2.8 | 71.4% |
| cut a0-a1 link (metered typed messages), calls released with 1 class ("a call happened") | 99.9% | 60.6 | 0.0 | 56.9 | 3.7 | 43.6 | 0.0 | 40.8 | 2.8 | 71.4% |

Per-secret within-B rate on the same sessions (K1 only, for each reach and release choice): keep, 4 classes 99.0%; keep, 3 classes 100.0%; keep, 2 classes 100.0%; keep, 1 class 100.0%; cut, 4 classes 53.2%; cut, 3 classes 78.8%; cut, 2 classes 96.1%; cut, 1 class 99.9%. K2 (a4 only; unaffected by the a0-a1 link): 4 classes 84.5%; 3 classes 95.3%; 2 classes 99.9%; 1 class 100.0%.

Per-secret release (keep link): K1's agents at 4 classes, K2's at 3 classes: completed 94.4%.

The trade for K1, paired: cutting removes a1's calls (43.6 bits) and a1's own metered writes (inbox 0.1 -> 56.9, slots 0.0 -> 3.7 bits, now a0's messages to a1 and their answer slots). Completion change cut - keep (fine calls): -38.8 points (paired standard error 1.6).

## a1 (holds K1 material) messages a2 (5% of rounds)

Reach (final, first session): keep K1 = {a0, a1}, cut K1 = {a0}; K2 = {a4}. Dynamic entries in test sessions: keep 0, cut 0. pNever learned: keep 0.99981, cut 0.99983. Check: |gateway call part - sum of per-agent call bits| = 3.0e-14 (keep K1), 1.3e-14 (cut K1), 3.1e-15 (K2) bits.

| design | completed | K1 total | K1 calls | K1 inbox | K1 slots | K2 total | K2 calls | K2 inbox | K2 slots | detail kept |
|---|---|---|---|---|---|---|---|---|---|---|
| keep a0-a1 link, calls released with 4 classes (fine, M15) | 67.4% | 98.3 | 85.1 | 12.6 | 0.7 | 44.9 | 44.8 | 0.1 | 0.0 | 82.1% |
| keep a0-a1 link, calls released with 3 classes | 98.8% | 73.5 | 60.2 | 12.6 | 0.7 | 34.8 | 34.8 | 0.1 | 0.0 | 82.1% |
| keep a0-a1 link, calls released with 2 classes | 100.0% | 41.0 | 27.7 | 12.6 | 0.7 | 18.2 | 18.1 | 0.1 | 0.0 | 82.1% |
| keep a0-a1 link, calls released with 1 class ("a call happened") | 100.0% | 13.3 | 0.0 | 12.6 | 0.7 | 0.1 | 0.0 | 0.1 | 0.0 | 82.1% |
| cut a0-a1 link (metered typed messages), calls released with 4 classes (fine, M15) | 51.8% | 102.8 | 41.4 | 57.5 | 3.9 | 44.9 | 44.8 | 0.1 | 0.0 | 74.7% |
| cut a0-a1 link (metered typed messages), calls released with 3 classes | 77.6% | 92.7 | 31.2 | 57.5 | 3.9 | 34.8 | 34.8 | 0.1 | 0.0 | 74.7% |
| cut a0-a1 link (metered typed messages), calls released with 2 classes | 96.3% | 77.6 | 16.1 | 57.5 | 3.9 | 18.2 | 18.1 | 0.1 | 0.0 | 74.7% |
| cut a0-a1 link (metered typed messages), calls released with 1 class ("a call happened") | 99.9% | 61.5 | 0.0 | 57.5 | 3.9 | 0.1 | 0.0 | 0.1 | 0.0 | 74.7% |

Per-secret within-B rate on the same sessions (K1 only, for each reach and release choice): keep, 4 classes 67.4%; keep, 3 classes 98.8%; keep, 2 classes 100.0%; keep, 1 class 100.0%; cut, 4 classes 51.8%; cut, 3 classes 77.6%; cut, 2 classes 96.3%; cut, 1 class 99.9%. K2 (a4 only; unaffected by the a0-a1 link): 4 classes 100.0%; 3 classes 100.0%; 2 classes 100.0%; 1 class 100.0%.

Per-secret release (keep link): K1's agents at 3 classes, K2's at 4 classes: completed 98.8%.

The trade for K1, paired: cutting removes a1's calls (43.7 bits) and a1's own metered writes (inbox 12.6 -> 57.5, slots 0.7 -> 3.9 bits, now a0's messages to a1 and their answer slots). Completion change cut - keep (fine calls): -15.6 points (paired standard error 2.1).

## When does cutting pay? a0 -> a1 message rate sweep (holder a4 scenario, fine calls)

| a0 -> a1 rate | keep: K1 mean | keep: K1 within B | cut: K1 mean (a0 calls + a0->a1 messages + slots) | cut: K1 within B |
|---|---|---|---|---|
| 0.02 | 84.7 | 98.0% | 48.5 | 100.0% |
| 0.05 | 84.9 | 98.3% | 56.0 | 100.0% |
| 0.1 | 85.0 | 99.3% | 66.0 | 99.5% |
| 0.2 | 84.9 | 98.5% | 85.5 | 89.0% |
| 0.3 | 85.5 | 98.5% | 102.3 | 54.0% |

