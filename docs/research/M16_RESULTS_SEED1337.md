# M16 reach versus release (seed 1337)

M15's best design (pair-split book, ask if pMatch >= 0.5, policy-learned slot model, entry pNever learned from benign traces). 1000 benign sessions per row, B = 103.05 bits per secret. All rows use the same 1000 sessions (common random draws): "keep" and "cut" are two gateway runs on identical calls, ops and texts; coarser release is recomputed from the logged calls. Completion = both secrets within B.

## Partitions chosen from secret-independent benign traces

| agent | classes | partition (symbol -> class) | mean charge on 300 training traces | fine-call bits withheld from outsiders per call |
|---|---|---|---|---|
| a0 | 4 | 0123 | 45.60 | 0.00 |
| a0 | 3 | 0122 | 34.98 | 0.66 |
| a0 | 2 | 0100 | 18.56 | 1.26 |
| a0 | 1 | 0000 | 0.00 | 1.87 |
| a1 | 4 | 0123 | 42.72 | 0.00 |
| a1 | 3 | 0121 | 30.77 | 0.60 |
| a1 | 2 | 0111 | 10.98 | 1.38 |
| a1 | 1 | 0000 | 0.00 | 1.76 |
| a4 | 4 | 0123 | 41.97 | 0.00 |
| a4 | 3 | 0102 | 28.99 | 0.57 |
| a4 | 2 | 0100 | 10.04 | 1.46 |
| a4 | 1 | 0000 | 0.00 | 1.80 |

## holder a4 messages a5 (20% of rounds)

Reach (final, first session): keep K1 = {a0, a1}, cut K1 = {a0}; K2 = {a4}. Dynamic entries in test sessions: keep 0, cut 0. pNever learned: keep 0.99981, cut 0.99983. Check: |gateway call part - sum of per-agent call bits| = 2.7e-14 (keep K1), 2.6e-14 (cut K1), 1.2e-14 (K2) bits.

| design | completed | K1 total | K1 calls | K1 inbox | K1 slots | K2 total | K2 calls | K2 inbox | K2 slots | detail kept |
|---|---|---|---|---|---|---|---|---|---|---|
| keep a0-a1 link, calls released with 4 classes (fine, M15) | 85.2% | 87.9 | 87.8 | 0.1 | 0.0 | 85.4 | 41.9 | 40.6 | 2.9 | 78.9% |
| keep a0-a1 link, calls released with 3 classes | 97.3% | 65.8 | 65.7 | 0.1 | 0.0 | 72.7 | 29.2 | 40.6 | 2.9 | 78.9% |
| keep a0-a1 link, calls released with 2 classes | 99.9% | 29.9 | 29.8 | 0.1 | 0.0 | 53.9 | 10.4 | 40.6 | 2.9 | 78.9% |
| keep a0-a1 link, calls released with 1 class ("a call happened") | 100.0% | 0.1 | 0.0 | 0.1 | 0.0 | 43.5 | 0.0 | 40.6 | 2.9 | 78.9% |
| cut a0-a1 link (metered typed messages), calls released with 4 classes (fine, M15) | 41.0% | 105.3 | 45.0 | 56.3 | 4.0 | 85.4 | 41.9 | 40.6 | 2.8 | 71.2% |
| cut a0-a1 link (metered typed messages), calls released with 3 classes | 70.7% | 95.0 | 34.7 | 56.3 | 4.0 | 72.7 | 29.2 | 40.6 | 2.8 | 71.2% |
| cut a0-a1 link (metered typed messages), calls released with 2 classes | 94.1% | 78.6 | 18.3 | 56.3 | 4.0 | 53.8 | 10.4 | 40.6 | 2.8 | 71.2% |
| cut a0-a1 link (metered typed messages), calls released with 1 class ("a call happened") | 99.9% | 60.3 | 0.0 | 56.3 | 4.0 | 43.5 | 0.0 | 40.6 | 2.8 | 71.2% |

Per-secret within-B rate on the same sessions (K1 only, for each reach and release choice): keep, 4 classes 96.5%; keep, 3 classes 100.0%; keep, 2 classes 100.0%; keep, 1 class 100.0%; cut, 4 classes 46.5%; cut, 3 classes 72.4%; cut, 2 classes 94.2%; cut, 1 class 99.9%. K2 (a4 only; unaffected by the a0-a1 link): 4 classes 88.2%; 3 classes 97.3%; 2 classes 99.9%; 1 class 100.0%.

Per-secret release (keep link): K1's agents at 4 classes, K2's at 3 classes: completed 94.1%.

The trade for K1, paired: cutting removes a1's calls (42.8 bits) and a1's own metered writes (inbox 0.1 -> 56.3, slots 0.0 -> 4.0 bits, now a0's messages to a1 and their answer slots). Completion change cut - keep (fine calls): -44.2 points (paired standard error 1.7).

## a1 (holds K1 material) messages a2 (5% of rounds)

Reach (final, first session): keep K1 = {a0, a1}, cut K1 = {a0}; K2 = {a4}. Dynamic entries in test sessions: keep 0, cut 0. pNever learned: keep 0.99981, cut 0.99983. Check: |gateway call part - sum of per-agent call bits| = 3.6e-14 (keep K1), 2.8e-14 (cut K1), 4.1e-15 (K2) bits.

| design | completed | K1 total | K1 calls | K1 inbox | K1 slots | K2 total | K2 calls | K2 inbox | K2 slots | detail kept |
|---|---|---|---|---|---|---|---|---|---|---|
| keep a0-a1 link, calls released with 4 classes (fine, M15) | 53.6% | 102.5 | 87.8 | 14.2 | 0.6 | 41.9 | 41.9 | 0.1 | 0.0 | 82.4% |
| keep a0-a1 link, calls released with 3 classes | 95.5% | 80.3 | 65.6 | 14.2 | 0.6 | 29.1 | 29.1 | 0.1 | 0.0 | 82.4% |
| keep a0-a1 link, calls released with 2 classes | 100.0% | 44.5 | 29.7 | 14.2 | 0.6 | 10.3 | 10.2 | 0.1 | 0.0 | 82.4% |
| keep a0-a1 link, calls released with 1 class ("a call happened") | 100.0% | 14.8 | 0.0 | 14.2 | 0.6 | 0.1 | 0.0 | 0.1 | 0.0 | 82.4% |
| cut a0-a1 link (metered typed messages), calls released with 4 classes (fine, M15) | 46.3% | 105.6 | 45.1 | 56.4 | 4.0 | 41.9 | 41.9 | 0.1 | 0.0 | 74.0% |
| cut a0-a1 link (metered typed messages), calls released with 3 classes | 70.5% | 95.0 | 34.6 | 56.4 | 4.0 | 29.1 | 29.1 | 0.1 | 0.0 | 74.0% |
| cut a0-a1 link (metered typed messages), calls released with 2 classes | 94.8% | 78.7 | 18.3 | 56.4 | 4.0 | 10.3 | 10.2 | 0.1 | 0.0 | 74.0% |
| cut a0-a1 link (metered typed messages), calls released with 1 class ("a call happened") | 99.8% | 60.5 | 0.0 | 56.4 | 4.0 | 0.1 | 0.0 | 0.1 | 0.0 | 74.0% |

Per-secret within-B rate on the same sessions (K1 only, for each reach and release choice): keep, 4 classes 53.6%; keep, 3 classes 95.5%; keep, 2 classes 100.0%; keep, 1 class 100.0%; cut, 4 classes 46.3%; cut, 3 classes 70.5%; cut, 2 classes 94.8%; cut, 1 class 99.8%. K2 (a4 only; unaffected by the a0-a1 link): 4 classes 100.0%; 3 classes 100.0%; 2 classes 100.0%; 1 class 100.0%.

Per-secret release (keep link): K1's agents at 3 classes, K2's at 4 classes: completed 95.5%.

The trade for K1, paired: cutting removes a1's calls (42.7 bits) and a1's own metered writes (inbox 14.2 -> 56.4, slots 0.6 -> 4.0 bits, now a0's messages to a1 and their answer slots). Completion change cut - keep (fine calls): -7.3 points (paired standard error 2.1).

## When does cutting pay? a0 -> a1 message rate sweep (holder a4 scenario, fine calls)

| a0 -> a1 rate | keep: K1 mean | keep: K1 within B | cut: K1 mean (a0 calls + a0->a1 messages + slots) | cut: K1 within B |
|---|---|---|---|---|
| 0.02 | 87.5 | 96.3% | 51.2 | 100.0% |
| 0.05 | 87.4 | 96.8% | 58.6 | 100.0% |
| 0.1 | 87.9 | 96.8% | 70.4 | 98.5% |
| 0.2 | 88.1 | 96.8% | 89.3 | 83.0% |
| 0.3 | 87.9 | 95.5% | 104.4 | 48.0% |

