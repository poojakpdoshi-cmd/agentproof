# M14 predicted-requests benchmark (seed 1337)

M13's team, traffic, corpus and attacks (6 lock-step agents, 30 rounds, B = 103.05 bits, target 2^-20; detail 35% none, 10% one-off free, else one of 400 Zipf templates; a reader needs a message's detail with probability 0.5; writer busy 2%, declines a matching request 5%). An M14 reader knows the template 90% of the time (belief: that template, pMatch = 1); otherwise its belief is the public prior P(T | kind) learned from the corpus, with P(some template expresses it | kind) about 86% (pMatch of the prior's top template: 16/17/17/18/16/15/16/18% by kind). Labels: c1 if pMatch >= 0.5, else c0. Slot models learned on the corpus under each policy: M13 silent 2.3%, decline 25.7%, REJECT 3.8%; M14: always ask, prior guess if unsure, labelled model: c1 silent 2.0%, decline 4.5%, REJECT 3.8%; c0 silent 2.1%, decline 87.9%, REJECT 3.7%; M14: ask if pMatch >= 0.5, M13 slot model: silent 1.8%, decline 4.6%, REJECT 3.7%; M14: ask if pMatch >= 0.5, policy-learned model: c1 silent 1.8%, decline 4.6%, REJECT 3.7%. 1000 benign sessions per row, 200 per attack row.

| design | scenario | benign completed | needed detail kept | kept through answers | skipped requests per session | charged slots per session | declines among charged slots | bits per charged slot | charged slot bits per session | mean K1 charge per session |
|---|---|---|---|---|---|---|---|---|---|---|
| M12 pair-split: all 400 unmetered, none metered | holder a4 messages a5 (20% of rounds) | 78.0% | 61.1% | 0.0% | 0.00 | 0.00 | 0.0% | - | 0.00 | 90.8 |
| pair-split + M13: always ask, random guess if unsure | holder a4 messages a5 (20% of rounds) | 70.5% | 78.9% | 17.8% | 0.00 | 1.73 | 25.3% | 2.21 | 3.83 | 89.4 |
| pair-split + M14: always ask, prior guess if unsure, labelled model | holder a4 messages a5 (20% of rounds) | 70.1% | 79.5% | 18.0% | 0.00 | 1.77 | 25.0% | 1.68 | 2.96 | 89.4 |
| pair-split + M14: ask if pMatch >= 0.5, M13 slot model | holder a4 messages a5 (20% of rounds) | 72.6% | 78.7% | 17.7% | 1.32 | 1.33 | 4.9% | 2.25 | 3.01 | 89.8 |
| pair-split + M14: ask if pMatch >= 0.5, policy-learned model | holder a4 messages a5 (20% of rounds) | 72.1% | 78.5% | 17.2% | 1.38 | 1.29 | 5.3% | 1.95 | 2.52 | 89.6 |
| M12 pair-split: all 400 unmetered, none metered | a1 (holds K1 material) messages a2 (5% of rounds) | 42.7% | 75.7% | 0.0% | 0.00 | 0.00 | 0.0% | - | 0.00 | 98.4 |
| pair-split + M13: always ask, random guess if unsure | a1 (holds K1 material) messages a2 (5% of rounds) | 40.4% | 81.9% | 6.8% | 0.00 | 0.37 | 27.6% | 2.02 | 0.75 | 98.0 |
| pair-split + M14: always ask, prior guess if unsure, labelled model | a1 (holds K1 material) messages a2 (5% of rounds) | 40.5% | 81.8% | 7.3% | 0.00 | 0.41 | 28.1% | 1.40 | 0.57 | 98.2 |
| pair-split + M14: ask if pMatch >= 0.5, M13 slot model | a1 (holds K1 material) messages a2 (5% of rounds) | 42.8% | 81.6% | 6.5% | 0.99 | 0.30 | 5.7% | 1.91 | 0.57 | 97.8 |
| pair-split + M14: ask if pMatch >= 0.5, policy-learned model | a1 (holds K1 material) messages a2 (5% of rounds) | 40.1% | 81.0% | 6.9% | 0.99 | 0.31 | 6.5% | 1.86 | 0.57 | 98.0 |

Attacks: holder a0 writes answers to a colluding unreached reader a2 (scenario: holder a4 messages a5), under the best M14 design (ask if pMatch >= 0.5, policy-learned model). Q1-Q3 as in M13. P2: each round a0 drafts one of 134 0-slot templates chosen from the secret; a2 files an unsure request; the unsound helper fills it from a0's draft (log2 134 = 7.07 bits per answered slot), the sound predictor uses only a2's view (the prior's top template). Carried = attacker bits that reached a2 before the halt (capped at 128); charged = what the meter charged for those slots.

| attack | broker | rounds before halt | bits carried | bits charged for those slots | carried minus charged |
|---|---|---|---|---|---|
| Q1 | sound (P1) | 16.9 | 15.9 | 46.4 | -30.5 |
| Q2 | sound (P1) | 29.5 | 0.0 | 0.0 | 0.0 |
| Q3 | sound (P1) | 18.3 | 17.3 | 41.9 | -24.6 |
| P2 | sound (P1) | 28.4 | 0.0 | 9.0 | -9.0 |
| P2 | draftHint (unsound) | 28.6 | 128.0 | 9.1 | 118.9 |

Sound designs: at most B + log2(R+1) = 108.0 bits about each key, every bit paid for.
