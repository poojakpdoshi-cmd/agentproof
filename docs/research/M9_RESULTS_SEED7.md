# M9 gateway-enforced reach benchmark (seed 7)

6 lock-step agents, 30 rounds, 4 call symbols, M8's independent first-order benign plans. K1 (128-bit) held by a0, sent internally to a1; K2 (128-bit) held by a4, which shares a temp dir with a5 (mediated unless stated). Mediated shared state: one inbox per agent, a shared scratch file, a shared cache whose reads mutate it. Benign traffic: every agent reads its inbox every round; 30% scratch reads; non-holders write scratch (10%) and read the cache (20%); a0 messages a1 (30%), a2/a3/a5 message each other (10%); variants add messages from holders (a4 to a5) or from a1 to a2. Target 2^-20 per key, B = 103.05 bits. 2000 benign sessions, 500 per attack.

Attacks on K1: insider = a0 and a1 encode K1, 2 bits per call. Shared file = a0 writes K1 into the scratch file in round 0; a2, a3, a5 read it and encode 2 bits per call. Entry timing = a0 writes the inboxes of a2, a3, a5 at rounds that encode K1 (log2 30 = 4.9 bits each); the readers only signal when they became tainted. Timing bits are listed as uncharged when the design neither had the reader in reach beforehand nor charged its entry.

| design | benign completed | mean benign rounds | mean K1 charge per benign session (bits) | insider K1 bits | shared-file K1 bits | entry-timing K1 bits (uncharged) |
|---|---|---|---|---|---|---|
| M8 static reach (internal messages only) | 98.7% | 30.0 | 84.9 | 69.3 | 128.0 | 14.7 (14.7) |
| static capability reach (all shared state treated as unmediated) | 0.0% | 12.0 | 98.4 | 34.1 | 42.9 | 5.4 (0.0) |
| naive dynamic taint (no entry charge) | 98.7% | 30.0 | 84.8 | 69.5 | 48.1 | 10.7 (10.7) |
| M9 gateway-enforced reach | 96.2% | 29.9 | 88.7 | 67.0 | 36.5 | 8.9 (0.0) |
| M9, temp dir shared by a4 and a5 left unmediated | 0.0% | 13.7 | 41.6 | 46.9 | 36.9 | 6.3 (0.0) |
| M9, holder a4 messages a5 (20% of rounds) | 1.7% | 17.0 | 51.5 | 57.1 | 36.2 | 7.6 (0.0) |
| M9, a1 (holds K1 material) messages a2 (5% of rounds) | 24.8% | 22.2 | 96.0 | 55.6 | 36.6 | 8.0 (0.0) |

Sound bound (Theorems O1/G1): at most B + log2(R+1) = 108.0 bits about each key, and every bit must be paid for.
