# M15 charge breakdown and cut (seed 7)

Best M14 design (pair-split + ask if pMatch >= 0.5, policy-learned slot model), M14's team, traffic and corpus. 1000 benign sessions per row, B = 103.05 bits per secret. Sessions run with an unbounded budget, every round's charge is logged by part (reach entry, released calls, typed inbox messages, answer slots), and completion is computed after the fact: a session completes iff each secret's total is <= B (benign behaviour never depends on the charge before a halt).

## holder a4 messages a5 (20% of rounds)

| design | completed | K1 total | K1 entry | K1 calls | K1 inbox | K1 slots | K2 total | K2 entry | K2 calls | K2 inbox | K2 slots | first-stop attribution |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| M14 (entry pNever = 1/2, trained call model) | 74.5% | 89.0 | 4.0 | 84.9 | 0.1 | 0.0 | 93.3 | 5.0 | 44.8 | 40.8 | 2.7 | K2 inbox 120, K2 calls 101, K1 calls 32, K2 ans 10 |
| M15 entry cut (pNever learned on 300 benign training sessions = 0.99981; 2699 armings, 0 entries) | 82.9% | 84.7 | 0.0 | 84.6 | 0.1 | 0.0 | 88.5 | 0.0 | 45.1 | 40.8 | 2.6 | K2 calls 78, K2 inbox 74, K1 calls 14, K2 ans 8 |
| Dot call-only ceiling (calls priced by the true benign plan, entry 1/2) | 73.1% | 88.9 | 4.0 | 84.8 | 0.1 | 0.0 | 93.6 | 5.0 | 44.9 | 41.0 | 2.7 | K2 calls 113, K2 inbox 107, K1 calls 46, K2 ans 11 |
| M15 entry cut + call ceiling | 83.9% | 84.6 | 0.0 | 84.5 | 0.1 | 0.0 | 88.6 | 0.0 | 45.2 | 40.5 | 2.8 | K2 calls 84, K2 inbox 59, K1 calls 15, K2 ans 5 |

Counterfactual on the M14 sessions (same draws), completion if one part cost nothing for both secrets (M14: 74.5%): entry 83.6%, calls 100.0%, inbox 97.0%, ans 80.3%.

Recovered completions per bit cut (counterfactual gain / mean bits of that part across K1+K2): entry 1.01 points/bit, calls 0.20 points/bit, inbox 0.55 points/bit, ans 2.15 points/bit.

## a1 (holds K1 material) messages a2 (5% of rounds)

| design | completed | K1 total | K1 entry | K1 calls | K1 inbox | K1 slots | K2 total | K2 entry | K2 calls | K2 inbox | K2 slots | first-stop attribution |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| M14 (entry pNever = 1/2, trained call model) | 55.2% | 102.5 | 4.0 | 85.2 | 12.7 | 0.6 | 49.9 | 5.0 | 44.8 | 0.1 | 0.0 | K1 calls 383, K1 inbox 61, K1 ans 4 |
| M15 entry cut (pNever learned on 300 benign training sessions = 0.99981; 2700 armings, 0 entries) | 69.0% | 98.1 | 0.0 | 85.0 | 12.4 | 0.6 | 45.3 | 0.0 | 45.3 | 0.1 | 0.0 | K1 calls 265, K1 inbox 45 |
| Dot call-only ceiling (calls priced by the true benign plan, entry 1/2) | 55.7% | 102.3 | 4.0 | 84.8 | 12.9 | 0.6 | 50.2 | 5.0 | 45.1 | 0.1 | 0.0 | K1 calls 373, K1 inbox 65, K1 ans 5 |
| M15 entry cut + call ceiling | 69.0% | 98.5 | 0.0 | 85.0 | 12.9 | 0.7 | 45.2 | 0.0 | 45.1 | 0.1 | 0.0 | K1 calls 255, K1 inbox 51, K1 ans 4 |

Counterfactual on the M14 sessions (same draws), completion if one part cost nothing for both secrets (M14: 55.2%): entry 67.6%, calls 100.0%, inbox 94.1%, ans 56.9%.

Recovered completions per bit cut (counterfactual gain / mean bits of that part across K1+K2): entry 1.38 points/bit, calls 0.34 points/bit, inbox 3.06 points/bit, ans 2.70 points/bit.

## Calls: how much any history-based repricing can save (exact, no sampling)

| agent | expected call bits over R rounds, trained model | true benign plan (oracle) | possible saving |
|---|---|---|---|
| a0 | 41.66 | 41.65 | 0.003 (0.01%) |
| a1 | 43.25 | 43.24 | 0.005 (0.01%) |
| a4 | 45.01 | 45.00 | 0.006 (0.01%) |
