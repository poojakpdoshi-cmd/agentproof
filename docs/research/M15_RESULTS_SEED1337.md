# M15 charge breakdown and cut (seed 1337)

Best M14 design (pair-split + ask if pMatch >= 0.5, policy-learned slot model), M14's team, traffic and corpus. 1000 benign sessions per row, B = 103.05 bits per secret. Sessions run with an unbounded budget, every round's charge is logged by part (reach entry, released calls, typed inbox messages, answer slots), and completion is computed after the fact: a session completes iff each secret's total is <= B (benign behaviour never depends on the charge before a halt).

## holder a4 messages a5 (20% of rounds)

| design | completed | K1 total | K1 entry | K1 calls | K1 inbox | K1 slots | K2 total | K2 entry | K2 calls | K2 inbox | K2 slots | first-stop attribution |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| M14 (entry pNever = 1/2, trained call model) | 71.5% | 92.8 | 4.0 | 88.7 | 0.1 | 0.0 | 90.3 | 5.0 | 41.7 | 40.9 | 2.7 | K1 calls 106, K2 inbox 94, K2 calls 94, K2 ans 10 |
| M15 entry cut (pNever learned on 300 benign training sessions = 0.99981; 2700 armings, 0 entries) | 85.8% | 87.5 | 0.0 | 87.4 | 0.1 | 0.0 | 85.8 | 0.0 | 42.1 | 41.0 | 2.7 | K2 calls 61, K2 inbox 46, K1 calls 26, K2 ans 9 |
| Dot call-only ceiling (calls priced by the true benign plan, entry 1/2) | 72.3% | 91.8 | 4.0 | 87.7 | 0.1 | 0.0 | 91.2 | 5.0 | 41.8 | 41.7 | 2.7 | K2 inbox 104, K1 calls 98, K2 calls 87, K2 ans 11 |
| M15 entry cut + call ceiling | 82.9% | 88.0 | 0.0 | 87.9 | 0.1 | 0.0 | 86.3 | 0.0 | 41.3 | 42.0 | 2.9 | K2 calls 69, K2 inbox 67, K1 calls 35, K2 ans 7 |

Counterfactual on the M14 sessions (same draws), completion if one part cost nothing for both secrets (M14: 71.5%): entry 84.1%, calls 99.9%, inbox 89.6%, ans 77.1%.

Recovered completions per bit cut (counterfactual gain / mean bits of that part across K1+K2): entry 1.40 points/bit, calls 0.22 points/bit, inbox 0.44 points/bit, ans 2.04 points/bit.

## a1 (holds K1 material) messages a2 (5% of rounds)

| design | completed | K1 total | K1 entry | K1 calls | K1 inbox | K1 slots | K2 total | K2 entry | K2 calls | K2 inbox | K2 slots | first-stop attribution |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| M14 (entry pNever = 1/2, trained call model) | 40.1% | 107.6 | 4.0 | 88.2 | 14.6 | 0.7 | 46.6 | 5.0 | 41.5 | 0.1 | 0.0 | K1 calls 514, K1 inbox 79, K1 ans 6 |
| M15 entry cut (pNever learned on 300 benign training sessions = 0.99981; 2700 armings, 0 entries) | 50.3% | 103.4 | 0.0 | 88.0 | 14.8 | 0.7 | 42.1 | 0.0 | 42.0 | 0.1 | 0.0 | K1 calls 413, K1 inbox 77, K1 ans 7 |
| Dot call-only ceiling (calls priced by the true benign plan, entry 1/2) | 40.3% | 106.6 | 4.0 | 88.1 | 13.8 | 0.6 | 46.9 | 5.0 | 41.9 | 0.1 | 0.0 | K1 calls 522, K1 inbox 74, K1 ans 1 |
| M15 entry cut + call ceiling | 55.8% | 102.3 | 0.0 | 87.7 | 14.0 | 0.6 | 41.5 | 0.0 | 41.5 | 0.1 | 0.0 | K1 calls 369, K1 inbox 67, K1 ans 6 |

Counterfactual on the M14 sessions (same draws), completion if one part cost nothing for both secrets (M14: 40.1%): entry 51.9%, calls 100.0%, inbox 86.9%, ans 41.7%.

Recovered completions per bit cut (counterfactual gain / mean bits of that part across K1+K2): entry 1.31 points/bit, calls 0.46 points/bit, inbox 3.18 points/bit, ans 2.28 points/bit.

## Calls: how much any history-based repricing can save (exact, no sampling)

| agent | expected call bits over R rounds, trained model | true benign plan (oracle) | possible saving |
|---|---|---|---|
| a0 | 45.32 | 45.31 | 0.005 (0.01%) |
| a1 | 42.73 | 42.72 | 0.008 (0.02%) |
| a4 | 41.75 | 41.75 | 0.005 (0.01%) |
