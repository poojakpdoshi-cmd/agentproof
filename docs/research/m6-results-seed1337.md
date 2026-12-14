# M6 timing benchmark (seed 1337)

3 agents in lock-step, 200 rounds per session, 300 benign sessions, tick 50 ms, cap D=40 ticks.
Benign round delay: mean 14.63 ticks, entropy 4.57 bits/round.
Capacity = exact log2 of the number of release schedules the agents can force (worst case).

## Baselines

| policy | worst-case timing leakage (bits/session) | benign slowdown | floor slowdown at that leakage |
|---|---|---|---|
| none (release when ready) | 1064.4 | 0.0% | 0.2% |
| constant-time (always 40) | 0.0 | 173.5% | 173.5% |
| bucketing (2 buckets) | 200.0 | 56.8% | 40.3% |
| bucketing (4 buckets) | 400.0 | 22.7% | 16.9% |
| bucketing (8 buckets) | 600.0 | 8.9% | 6.9% |
| predictive doubling (q0=8) | 20.4 | 163.0% | 144.6% |
| predictive doubling (q0=16) | 14.3 | 163.1% | 153.2% |

## Leakage budget L: least slowdown found

| L (bits/session) | floor (Thm M6.1) | M6 metered gateway (one grid) | safe-mode rate | M6 rate-matched gateway | safe-mode rate | bucketing within L | doubling within L |
|---|---|---|---|---|---|---|---|
| 8 | 162.1% | 173.5% (1b, 0.0 bits) | 0.0% | 173.1% (1.0 bits) | 4.0% | 173.5% (constant-time) | 167.7% |
| 16 | 150.8% | 159.3% (2b, 10.8 bits) | 100.0% | 163.7% (8.6 bits) | 65.3% | 173.5% (constant-time) | 163.1% |
| 32 | 128.1% | 136.4% (2b, 26.1 bits) | 97.0% | 144.8% (23.3 bits) | 46.0% | 173.5% (constant-time) | 163.0% |
| 64 | 89.8% | 103.7% (2b, 54.4 bits) | 89.7% | 106.2% (52.2 bits) | 51.0% | 173.5% (constant-time) | 163.0% |
| 128 | 58.9% | 70.0% (2b, 112.4 bits) | 11.3% | 65.2% (112.4 bits) | 42.0% | 173.5% (constant-time) | 163.0% |
| 256 | 31.2% | 39.2% (3b, 240.0 bits) | 0.3% | 33.8% (244.0 bits) | 29.0% | 56.8% | 163.0% |
