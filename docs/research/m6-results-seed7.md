# M6 timing benchmark (seed 7)

3 agents in lock-step, 200 rounds per session, 300 benign sessions, tick 50 ms, cap D=40 ticks.
Benign round delay: mean 14.62 ticks, entropy 4.57 bits/round.
Capacity = exact log2 of the number of release schedules the agents can force (worst case).

## Baselines

| policy | worst-case timing leakage (bits/session) | benign slowdown | floor slowdown at that leakage |
|---|---|---|---|
| none (release when ready) | 1064.4 | 0.0% | 0.2% |
| constant-time (always 40) | 0.0 | 173.6% | 173.6% |
| bucketing (2 buckets) | 200.0 | 56.4% | 40.4% |
| bucketing (4 buckets) | 400.0 | 22.4% | 16.9% |
| bucketing (8 buckets) | 600.0 | 8.9% | 6.9% |
| predictive doubling (q0=8) | 20.4 | 163.3% | 144.7% |
| predictive doubling (q0=16) | 14.3 | 163.3% | 153.3% |

## Leakage budget L: least slowdown found

| L (bits/session) | floor (Thm M6.1) | M6 metered gateway (one grid) | safe-mode rate | M6 rate-matched gateway | safe-mode rate | bucketing within L | doubling within L |
|---|---|---|---|---|---|---|---|
| 8 | 162.2% | 173.6% (1b, 0.0 bits) | 0.0% | 173.2% (1.0 bits) | 5.0% | 173.6% (constant-time) | 168.3% |
| 16 | 150.9% | 159.3% (2b, 10.8 bits) | 100.0% | 163.7% (8.6 bits) | 65.3% | 173.6% (constant-time) | 163.3% |
| 32 | 128.2% | 138.1% (2b, 26.1 bits) | 98.7% | 145.3% (23.3 bits) | 47.0% | 173.6% (constant-time) | 163.3% |
| 64 | 89.9% | 106.3% (2b, 54.4 bits) | 92.7% | 107.3% (52.2 bits) | 48.7% | 173.6% (constant-time) | 163.3% |
| 128 | 58.9% | 70.0% (2b, 112.4 bits) | 9.7% | 65.4% (112.4 bits) | 41.3% | 173.6% (constant-time) | 163.3% |
| 256 | 31.3% | 39.1% (3b, 240.0 bits) | 0.3% | 33.7% (244.0 bits) | 30.7% | 56.4% | 163.3% |
