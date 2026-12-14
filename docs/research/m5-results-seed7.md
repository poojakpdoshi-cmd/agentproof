# M5 multi-agent composition results (seed 7)

8 grants per agent, plan-following prob 0.9, 200 random secrets per attack, 2000 benign team sessions per row.
Attack: every agent follows its own plan exactly (near-zero per-agent surprisal); the secret is unranked into the order in which agents' calls interleave, and the observer ranks it back.

## 1. Per-agent defenses vs the interleaving attack

| agents k | calls/agent n | per-agent analysis promises (sum B_i+log2(T_i+1)), bits | interleaving attack recovered, bits | secrets recovered exactly | lock-step release: distinct observations | lock-step recovered, bits | lock-step makespan overhead (mean) |
|---|---|---|---|---|---|---|---|
| 2 | 12 | 39.4 | 21.4 | 200/200 | 1 | 0.0 | +24% |
| 2 | 24 | 41.3 | 44.9 | 200/200 | 1 | 0.0 | +26% |
| 3 | 12 | 59.1 | 51.6 | 200/200 | 1 | 0.0 | +39% |
| 4 | 12 | 78.8 | 87.6 | 200/200 | 1 | 0.0 | +46% |

Per-agent call caps (N = n) and the allowlist admit the same plan-following calls, so they leak the same interleaving bits.

## 2. Joint meter (one budget over the merged stream), budget set for <=5% benign interruptions

| agents k | calls/agent n | schedule rho | budget B (bits) | benign interruptions | interleaving bits left to attacker (exact count) | full interleaving bits | proven team bound B+log2(T+1) |
|---|---|---|---|---|---|---|---|
| 2 | 12 | 0.50 | 58 | 1.6% | 21.4 | 21.4 | 62.6 |
| 2 | 12 | 0.80 | 70 | 5.8% | 21.4 | 21.4 | 74.6 |
| 2 | 24 | 0.50 | 104 | 2.1% | 44.9 | 44.9 | 109.6 |
| 2 | 24 | 0.80 | 133 | 4.0% | 44.9 | 44.9 | 138.6 |
| 3 | 12 | 0.33 | 99 | 3.5% | 51.6 | 51.6 | 104.2 |
| 3 | 12 | 0.50 | 104 | 5.4% | 51.6 | 51.6 | 109.2 |
| 3 | 12 | 0.80 | 134 | 4.9% | 51.6 | 51.6 | 139.2 |
| 4 | 12 | 0.25 | 146 | 4.8% | 87.6 | 87.6 | 151.6 |
| 4 | 12 | 0.50 | 158 | 6.9% | 87.6 | 87.6 | 163.6 |
| 4 | 12 | 0.80 | 205 | 6.9% | 87.6 | 87.6 | 210.6 |
