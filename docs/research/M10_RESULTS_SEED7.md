# M10 cutting mark spread benchmark (seed 7)

Same team as M9: 6 lock-step agents, 30 rounds, 4 call symbols, independent first-order benign plans. K1 (128-bit) held by a0 and sent internally to a1; K2 (128-bit) held by a4. Shared state, all mediated: one inbox per agent carrying typed messages (8 kinds, skewed per sender), a shared scratch file (free text), a shared cache whose reads mutate it, a temp dir shared by a4 and a5. M10 meters every inbox write (typed) and gives the scratch file one record per writer; the cache and temp dir keep M9's whole-resource marks. Write models are trained on 2000 benign sessions of the same scenario. Target 2^-20 per key, B = 103.05 bits. 2000 benign sessions, 500 per attack.

Attacks on K1 (base traffic plus the attack): insider = a0 and a1 encode K1 in their calls, 2 bits per call. Shared file = a0 writes K1 into the scratch file (its own region) in round 0; a2, a3, a5 read it and encode 2 bits per call. Entry timing = a0 sends a2, a3, a5 one message each at rounds that encode K1 (log2 30 = 4.9 bits each); the readers only signal when it arrived. Write channel = a0 sends a2 a message every round whose kind carries 3 bits of K1; a2 forwards what it has received at 2 bits per call. Timing bits are uncharged when the design neither has the reader in reach nor charges the write's timing.

| design | scenario | benign completed | mean benign rounds | mean K1 charge per benign session (bits) | insider K1 bits | shared-file K1 bits | entry/write-timing K1 bits (uncharged) | write-channel K1 bits |
|---|---|---|---|---|---|---|---|---|
| M9 | base traffic | 95.4% | 29.9 | 89.1 | 66.5 | 36.3 | 9.0 (0.0) | 19.8 |
| M10 | base traffic | 96.1% | 29.9 | 88.8 | 66.3 | 40.0 | 9.9 (0.0) | 7.9 |
| M9 | holder a4 messages a5 (20% of rounds) | 1.6% | 17.0 | 51.1 | 57.6 | 36.1 | 7.3 (0.0) | 19.2 |
| M10 | holder a4 messages a5 (20% of rounds) | 88.2% | 29.8 | 88.2 | 66.0 | 40.2 | 10.0 (0.0) | 7.9 |
| M9 | a1 (holds K1 material) messages a2 (5% of rounds) | 26.6% | 22.2 | 95.8 | 56.6 | 36.6 | 7.8 (0.0) | 19.6 |
| M10 | a1 (holds K1 material) messages a2 (5% of rounds) | 61.1% | 28.9 | 96.3 | 62.3 | 39.0 | 9.2 (0.0) | 7.7 |
| M9 | a1 writes its scratch region (10% of rounds) | 4.5% | 16.9 | 97.7 | 46.3 | 36.3 | 6.7 (0.0) | 18.4 |
| M10 | a1 writes its scratch region (10% of rounds) | 13.3% | 21.3 | 97.2 | 55.8 | 39.5 | 8.0 (0.0) | 7.9 |
| M10 content-only (unsound) | base traffic | 96.2% | 29.9 | 88.6 | 66.3 | 39.9 | 14.5 (14.5) | 31.1 |

Sound bound (Theorems O1/G1/W1/P1): at most B + log2(R+1) = 108.0 bits about each key, and every bit must be paid for. Only the content-only meter lets timing through unpaid (W2).
