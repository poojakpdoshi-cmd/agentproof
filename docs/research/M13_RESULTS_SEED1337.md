# M13 reader-requested detail benchmark (seed 1337)

M11/M12's team and free-text inboxes (6 lock-step agents, 30 rounds, K1 held by a0 with partner a1, K2 held by a4; B = 103.05 bits, target 2^-20). Messages as in M12 (8 kinds x 2 priorities; detail 35% none, 10% one-off free, else one of 400 Zipf templates). A reader needs a message's detail with probability 0.5. If the needed detail did not arrive, an M13 reader files a request in the next round for the template it needs (right template 90% of the time, else a random one; for one-off free detail always a random one); the writer answers in the round after that (busy 2%, declines a matching request 5%, declines a mismatched one). Slot model from the independent corpus: silent 2.3%, decline 25.7%, REJECT 3.8%, renderings by corpus frequency. 1000 benign sessions per row, 200 per attack row.

| design | scenario | benign completed | needed detail kept | kept through answers | charged slots per session (metered) | bits per charged slot | mean K1 charge per session |
|---|---|---|---|---|---|---|---|
| M11 confined extractor (no detail) | holder a4 messages a5 (20% of rounds) | 78.0% | 0.0% | 0.0% | 0.00 | - | 90.8 |
| M12 pair-split: all 400 unmetered, none metered | holder a4 messages a5 (20% of rounds) | 78.9% | 61.1% | 0.0% | 0.00 | - | 90.2 |
| M12 pair-split: all 400 unmetered, book of 8 metered | holder a4 messages a5 (20% of rounds) | 65.9% | 67.1% | 0.0% | 0.00 | - | 88.6 |
| M13 pair-split + requests (any of 400 templates) | holder a4 messages a5 (20% of rounds) | 71.1% | 79.0% | 17.7% | 1.67 | 2.19 | 89.0 |
| M11 confined extractor (no detail) | a1 (holds K1 material) messages a2 (5% of rounds) | 39.6% | 0.0% | 0.0% | 0.00 | - | 98.3 |
| M12 pair-split: all 400 unmetered, none metered | a1 (holds K1 material) messages a2 (5% of rounds) | 40.8% | 75.3% | 0.0% | 0.00 | - | 98.4 |
| M12 pair-split: all 400 unmetered, book of 8 metered | a1 (holds K1 material) messages a2 (5% of rounds) | 39.8% | 76.6% | 0.0% | 0.00 | - | 97.9 |
| M13 pair-split + requests (any of 400 templates) | a1 (holds K1 material) messages a2 (5% of rounds) | 39.4% | 81.9% | 7.0% | 0.40 | 2.03 | 98.2 |

Attacks: holder a0 writes answers to a colluding unreached reader a2 (scenario: holder a4 messages a5). Q1: a2 requests a 0-slot template every round; a0 answers or stays silent (1 bit per slot). Q2: a0 files the request itself, picking one of 134 0-slot templates (log2 134 = 7.07 bits per answered slot), then answers it. Q3: a2 files two requests every round; a0 picks which one to answer (1 bit per answered slot). Carried = attacker bits that reached a2 before the halt (capped at 128); charged = what the meter charged for those slots.

| attack | broker | rounds before halt | bits carried | bits charged for those slots | carried minus charged |
|---|---|---|---|---|---|
| Q1 | sound (R1) | 16.3 | 15.3 | 46.6 | -31.3 |
| Q1 | freeSilence (unsound) | 28.4 | 27.4 | 9.9 | 17.5 |
| Q2 | sound (R1) | 29.4 | 0.0 | 0.0 | 0.0 |
| Q2 | proxyRequests (unsound) | 26.5 | 128.0 | 18.3 | 109.7 |
| Q3 | sound (R1) | 17.3 | 16.3 | 44.5 | -28.2 |
| Q3 | writerScheduling (unsound) | 26.7 | 25.7 | 17.9 | 7.8 |

Sound designs: at most B + log2(R+1) = 108.0 bits about each key, every bit paid for.
