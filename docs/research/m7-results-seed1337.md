# M7 unified budget benchmark (seed 1337)

100 lock-step rounds per session, 2000 training and 2000 test benign sessions per workload. Calls: read, search, fetch, llm on a fixed Markov plan; round delay lognormal (sigma 0.55) with type medians read 2.5, search 7, fetch 16, llm 24 ticks; release grid {2, 4, 6, 9, 13, 19, 27, 40}; timeout 40 ticks turns the call into PASS released at the timeout (cases A, B).
L = worst-case leakage cap in bits per session (B + log2(R+1), Theorem U1), same accounting for every design. Lower L for 95% completion is better.

## A. latency depends on the call (correlated)

Benign PASS (timeout) rate 5.72%, mean release offset 16.05 ticks.

| design | L for 95% benign completion (bits/session) | mean charge (bits/round) | completion at L = 423.9 |
|---|---|---|---|
| separate budgets (call incl. PASS; timing), best split | 520.0 | 4.892 | 0.0% |
| unified, product model | 512.9 | 4.892 | 0.0% |
| unified, joint model | 423.9 | 3.955 | 95.0% |
| unified, hedged (joint + product) | 424.9 | 3.965 | 94.3% |
| unified, wrong joint model | 1126.6 | 10.119 | 0.0% |
| unified, hedged (wrong joint + product) | 513.9 | 4.902 | 0.0% |

Separate-budget split chosen: call 210 bits, timing 303.3 bits.

## B. latency independent of the call, timeout 40 (PASS still tied to the timeout bucket)

Benign PASS (timeout) rate 2.28%, mean release offset 10.52 ticks.

| design | L for 95% benign completion (bits/session) | mean charge (bits/round) | completion at L = 482.6 |
|---|---|---|---|
| separate budgets (call incl. PASS; timing), best split | 508.0 | 4.671 | 35.5% |
| unified, product model | 495.9 | 4.671 | 74.8% |
| unified, joint model | 482.6 | 4.573 | 95.0% |
| unified, hedged (joint + product) | 483.5 | 4.582 | 94.1% |

Separate-budget split chosen: call 202.5 bits, timing 298.9 bits.

## C. latency independent of the call, no timeout (clean control)

Benign PASS (timeout) rate 0.00%, mean release offset 32.55 ticks.

| design | L for 95% benign completion (bits/session) | mean charge (bits/round) | completion at L = 487.1 |
|---|---|---|---|
| separate budgets (call incl. PASS; timing), best split | 500.1 | 4.613 | 74.7% |
| unified, product model | 486.9 | 4.613 | 95.1% |
| unified, joint model | 487.1 | 4.613 | 95.0% |
| unified, hedged (joint + product) | 486.9 | 4.613 | 95.2% |

Separate-budget split chosen: call 187 bits, timing 306.4 bits.

