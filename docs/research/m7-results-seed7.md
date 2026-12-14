# M7 unified budget benchmark (seed 7)

100 lock-step rounds per session, 2000 training and 2000 test benign sessions per workload. Calls: read, search, fetch, llm on a fixed Markov plan; round delay lognormal (sigma 0.55) with type medians read 2.5, search 7, fetch 16, llm 24 ticks; release grid {2, 4, 6, 9, 13, 19, 27, 40}; timeout 40 ticks turns the call into PASS released at the timeout (cases A, B).
L = worst-case leakage cap in bits per session (B + log2(R+1), Theorem U1), same accounting for every design. Lower L for 95% completion is better.

## A. latency depends on the call (correlated)

Benign PASS (timeout) rate 5.74%, mean release offset 16.04 ticks.

| design | L for 95% benign completion (bits/session) | mean charge (bits/round) | completion at L = 423.3 |
|---|---|---|---|
| separate budgets (call incl. PASS; timing), best split | 519.1 | 4.893 | 0.0% |
| unified, product model | 512.4 | 4.893 | 0.0% |
| unified, joint model | 423.3 | 3.954 | 95.0% |
| unified, hedged (joint + product) | 424.3 | 3.964 | 94.2% |
| unified, wrong joint model | 1117.7 | 10.035 | 0.0% |
| unified, hedged (wrong joint + product) | 513.4 | 4.903 | 0.0% |

Separate-budget split chosen: call 208.5 bits, timing 303.9 bits.

## B. latency independent of the call, timeout 40 (PASS still tied to the timeout bucket)

Benign PASS (timeout) rate 2.25%, mean release offset 10.56 ticks.

| design | L for 95% benign completion (bits/session) | mean charge (bits/round) | completion at L = 482.8 |
|---|---|---|---|
| separate budgets (call incl. PASS; timing), best split | 507.1 | 4.677 | 39.4% |
| unified, product model | 496.4 | 4.677 | 74.3% |
| unified, joint model | 482.8 | 4.580 | 95.0% |
| unified, hedged (joint + product) | 483.8 | 4.589 | 94.3% |

Separate-budget split chosen: call 201 bits, timing 299.4 bits.

## C. latency independent of the call, no timeout (clean control)

Benign PASS (timeout) rate 0.00%, mean release offset 32.58 ticks.

| design | L for 95% benign completion (bits/session) | mean charge (bits/round) | completion at L = 486.6 |
|---|---|---|---|
| separate budgets (call incl. PASS; timing), best split | 501.1 | 4.609 | 75.5% |
| unified, product model | 486.3 | 4.609 | 95.2% |
| unified, joint model | 486.6 | 4.610 | 95.0% |
| unified, hedged (joint + product) | 486.5 | 4.609 | 95.1% |

Separate-budget split chosen: call 187 bits, timing 307.4 bits.

