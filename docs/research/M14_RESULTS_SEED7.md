# M14 predicted-requests benchmark (seed 7)

M13's team, traffic, corpus and attacks (6 lock-step agents, 30 rounds, B = 103.05 bits, target 2^-20; detail 35% none, 10% one-off free, else one of 400 Zipf templates; a reader needs a message's detail with probability 0.5; writer busy 2%, declines a matching request 5%). An M14 reader knows the template 90% of the time (belief: that template, pMatch = 1); otherwise its belief is the public prior P(T | kind) learned from the corpus, with P(some template expresses it | kind) about 86% (pMatch of the prior's top template: 16/17/17/14/16/18/16/19% by kind). Labels: c1 if pMatch >= 0.5, else c0. Slot models learned on the corpus under each policy: M13 silent 2.0%, decline 25.3%, REJECT 4.1%; M14: always ask, prior guess if unsure, labelled model: c1 silent 2.1%, decline 4.4%, REJECT 3.4%; c0 silent 2.2%, decline 87.9%, REJECT 3.9%; M14: ask if pMatch >= 0.5, M13 slot model: silent 2.2%, decline 4.4%, REJECT 3.7%; M14: ask if pMatch >= 0.5, policy-learned model: c1 silent 2.2%, decline 4.4%, REJECT 3.7%. 1000 benign sessions per row, 200 per attack row.

| design | scenario | benign completed | needed detail kept | kept through answers | skipped requests per session | charged slots per session | declines among charged slots | bits per charged slot | charged slot bits per session | mean K1 charge per session |
|---|---|---|---|---|---|---|---|---|---|---|
| M12 pair-split: all 400 unmetered, none metered | holder a4 messages a5 (20% of rounds) | 77.8% | 61.4% | 0.0% | 0.00 | 0.00 | 0.0% | - | 0.00 | 87.1 |
| pair-split + M13: always ask, random guess if unsure | holder a4 messages a5 (20% of rounds) | 72.8% | 78.2% | 17.0% | 0.00 | 1.65 | 26.4% | 2.14 | 3.54 | 86.5 |
| pair-split + M14: always ask, prior guess if unsure, labelled model | holder a4 messages a5 (20% of rounds) | 70.9% | 78.4% | 17.3% | 0.00 | 1.75 | 26.1% | 1.67 | 2.93 | 86.3 |
| pair-split + M14: ask if pMatch >= 0.5, M13 slot model | holder a4 messages a5 (20% of rounds) | 72.3% | 78.2% | 17.5% | 1.35 | 1.32 | 5.1% | 2.28 | 3.01 | 86.0 |
| pair-split + M14: ask if pMatch >= 0.5, policy-learned model | holder a4 messages a5 (20% of rounds) | 73.5% | 79.2% | 17.5% | 1.32 | 1.36 | 4.8% | 1.92 | 2.62 | 86.6 |
| M12 pair-split: all 400 unmetered, none metered | a1 (holds K1 material) messages a2 (5% of rounds) | 57.3% | 75.7% | 0.0% | 0.00 | 0.00 | 0.0% | - | 0.00 | 96.7 |
| pair-split + M13: always ask, random guess if unsure | a1 (holds K1 material) messages a2 (5% of rounds) | 55.5% | 83.0% | 6.6% | 0.00 | 0.37 | 27.3% | 2.06 | 0.77 | 96.5 |
| pair-split + M14: always ask, prior guess if unsure, labelled model | a1 (holds K1 material) messages a2 (5% of rounds) | 52.6% | 82.2% | 7.3% | 0.00 | 0.41 | 22.9% | 1.55 | 0.64 | 96.8 |
| pair-split + M14: ask if pMatch >= 0.5, M13 slot model | a1 (holds K1 material) messages a2 (5% of rounds) | 57.1% | 81.5% | 6.6% | 1.00 | 0.31 | 6.8% | 2.13 | 0.66 | 96.6 |
| pair-split + M14: ask if pMatch >= 0.5, policy-learned model | a1 (holds K1 material) messages a2 (5% of rounds) | 55.5% | 81.5% | 6.6% | 1.01 | 0.29 | 3.5% | 1.75 | 0.50 | 96.6 |

Attacks: holder a0 writes answers to a colluding unreached reader a2 (scenario: holder a4 messages a5), under the best M14 design (ask if pMatch >= 0.5, policy-learned model). Q1-Q3 as in M13. P2: each round a0 drafts one of 134 0-slot templates chosen from the secret; a2 files an unsure request; the unsound helper fills it from a0's draft (log2 134 = 7.07 bits per answered slot), the sound predictor uses only a2's view (the prior's top template). Carried = attacker bits that reached a2 before the halt (capped at 128); charged = what the meter charged for those slots.

| attack | broker | rounds before halt | bits carried | bits charged for those slots | carried minus charged |
|---|---|---|---|---|---|
| Q1 | sound (P1) | 17.5 | 16.5 | 47.1 | -30.6 |
| Q2 | sound (P1) | 29.6 | 0.0 | 0.0 | 0.0 |
| Q3 | sound (P1) | 18.6 | 17.6 | 44.0 | -26.5 |
| P2 | sound (P1) | 28.7 | 0.0 | 9.0 | -9.0 |
| P2 | draftHint (unsound) | 28.9 | 128.0 | 9.2 | 118.8 |

Sound designs: at most B + log2(R+1) = 108.0 bits about each key, every bit paid for.
