# M10 cutting mark spread benchmark (seed 1337)

Same team as M9: 6 lock-step agents, 30 rounds, 4 call symbols, independent first-order benign plans. K1 (128-bit) held by a0 and sent internally to a1; K2 (128-bit) held by a4. Shared state, all mediated: one inbox per agent carrying typed messages (8 kinds, skewed per sender), a shared scratch file (free text), a shared cache whose reads mutate it, a temp dir shared by a4 and a5. M10 meters every inbox write (typed) and gives the scratch file one record per writer; the cache and temp dir keep M9's whole-resource marks. Write models are trained on 2000 benign sessions of the same scenario. Target 2^-20 per key, B = 103.05 bits. 2000 benign sessions, 500 per attack.

Attacks on K1 (base traffic plus the attack): insider = a0 and a1 encode K1 in their calls, 2 bits per call. Shared file = a0 writes K1 into the scratch file (its own region) in round 0; a2, a3, a5 read it and encode 2 bits per call. Entry timing = a0 sends a2, a3, a5 one message each at rounds that encode K1 (log2 30 = 4.9 bits each); the readers only signal when it arrived. Write channel = a0 sends a2 a message every round whose kind carries 3 bits of K1; a2 forwards what it has received at 2 bits per call. Timing bits are uncharged when the design neither has the reader in reach nor charges the write's timing.

| design | scenario | benign completed | mean benign rounds | mean K1 charge per benign session (bits) | insider K1 bits | shared-file K1 bits | entry/write-timing K1 bits (uncharged) | write-channel K1 bits |
|---|---|---|---|---|---|---|---|---|
| M9 | base traffic | 90.8% | 29.8 | 91.5 | 70.9 | 36.3 | 8.6 (0.0) | 20.6 |
| M10 | base traffic | 91.0% | 29.8 | 91.4 | 71.5 | 40.3 | 9.6 (0.0) | 7.9 |
| M9 | holder a4 messages a5 (20% of rounds) | 1.8% | 16.7 | 53.0 | 57.8 | 36.4 | 7.0 (0.0) | 20.1 |
| M10 | holder a4 messages a5 (20% of rounds) | 86.0% | 29.7 | 91.3 | 71.5 | 39.4 | 9.4 (0.0) | 7.9 |
| M9 | a1 (holds K1 material) messages a2 (5% of rounds) | 23.0% | 21.3 | 96.4 | 59.9 | 36.2 | 7.5 (0.0) | 20.3 |
| M10 | a1 (holds K1 material) messages a2 (5% of rounds) | 47.8% | 28.3 | 97.8 | 66.4 | 39.3 | 8.7 (0.0) | 7.5 |
| M9 | a1 writes its scratch region (10% of rounds) | 5.7% | 16.3 | 97.4 | 49.0 | 36.7 | 6.6 (0.0) | 19.1 |
| M10 | a1 writes its scratch region (10% of rounds) | 11.2% | 20.7 | 97.2 | 58.0 | 39.6 | 7.9 (0.0) | 7.8 |
| M10 content-only (unsound) | base traffic | 89.8% | 29.8 | 91.8 | 71.9 | 40.0 | 14.2 (14.2) | 30.3 |

Sound bound (Theorems O1/G1/W1/P1): at most B + log2(R+1) = 108.0 bits about each key, and every bit must be paid for. Only the content-only meter lets timing through unpaid (W2).
