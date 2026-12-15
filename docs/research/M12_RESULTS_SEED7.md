# M12 charged template detail benchmark (seed 7)

M11's team and free-text inboxes (6 lock-step agents, 30 rounds, K1 held by a0 with partner a1, K2 held by a4; B = 103.05 bits, target 2^-20). Each benign message has a kind (8), a priority (2) and detail: 35% none, 10% one-off free detail, the rest one of 400 template sentences (Zipf s = 1.1, rotated per kind; 0-2 slots of 2-4 values). The extractor adds one book template to the typed value, or 'none' if the detail is not in the book. Charge = -log2 W_base(kind, priority) - log2 W_detail(detail | kind); W_base trained on 2000 benign sessions, the book and W_detail on an independent corpus of 20000 benign messages. 1000 benign sessions, 200 per attack.

Steer: a0 steers the extractor to a uniformly chosen value of the whole book schema every round in its message to a2; carried = bits a2 received before the halt. Y2: an online miner adds to the book any sentence seen twice in this session's raw text (up to 4); a0 writes 4 crafted 16-bit sentences twice each to its partner a1 (an unmetered pair); uncharged = crafted bits published in the book.

| design | scenario | detail labels | benign completed | base delivered as meant | REJECT | detail kept (of messages with detail) | bits per metered benign message | mean K1 charge per benign session | steer K1 bits carried | Y2 uncharged bits |
|---|---|---|---|---|---|---|---|---|---|---|
| M11 confined extractor (no detail) | base traffic | 1 | 96.2% | 96.1% | 3.9% | 0.0% | none metered | 89.1 | 20.3 | 0.0 |
| M12 book of 8 (mined) | base traffic | 36 | 95.0% | 95.9% | 4.1% | 18.9% | none metered | 89.0 | 27.9 | 0.0 |
| M12 book of 32 (mined) | base traffic | 132 | 96.2% | 96.0% | 4.0% | 47.3% | none metered | 88.7 | 33.4 | 0.0 |
| M12 book of 128 (mined) | base traffic | 502 | 95.9% | 96.0% | 4.0% | 69.5% | none metered | 88.7 | 38.9 | 0.0 |
| M12 book of all 400 | base traffic | 1598 | 96.1% | 95.9% | 4.1% | 81.1% | none metered | 88.9 | 43.9 | 0.0 |
| M12 book of 32 (random pick) | base traffic | 146 | 96.1% | 95.9% | 4.1% | 6.3% | none metered | 88.6 | 33.5 | 0.0 |
| M12 pair-split: all 400 if unmetered, no detail if metered | base traffic | 1598 | 96.4% | 96.0% | 4.0% | 81.2% | none metered | 88.8 | 20.3 | 0.0 |
| M12 pair-split: all 400 if unmetered, book of 8 if metered | base traffic | 1598 | 96.4% | 96.1% | 3.9% | 81.6% | none metered | 88.9 | 45.1 | 0.0 |
| M11 confined extractor (no detail) | holder a4 messages a5 (20% of rounds) | 1 | 79.7% | 96.0% | 4.0% | 0.0% | 5.44 | 87.1 | 20.3 | 0.0 |
| M12 book of 8 (mined) | holder a4 messages a5 (20% of rounds) | 36 | 65.0% | 96.1% | 3.9% | 19.4% | 6.37 | 85.5 | 28.2 | 0.0 |
| M12 book of 32 (mined) | holder a4 messages a5 (20% of rounds) | 132 | 48.0% | 96.0% | 4.0% | 46.0% | 7.67 | 81.6 | 33.2 | 0.0 |
| M12 book of 128 (mined) | holder a4 messages a5 (20% of rounds) | 502 | 30.4% | 96.0% | 4.0% | 68.8% | 9.36 | 76.4 | 38.9 | 0.0 |
| M12 book of all 400 | holder a4 messages a5 (20% of rounds) | 1598 | 23.6% | 96.1% | 3.9% | 80.8% | 10.46 | 72.9 | 43.7 | 0.0 |
| M12 book of 32 (random pick) | holder a4 messages a5 (20% of rounds) | 146 | 73.0% | 95.8% | 4.2% | 6.4% | 5.88 | 86.2 | 33.6 | 0.0 |
| M12 pair-split: all 400 if unmetered, no detail if metered | holder a4 messages a5 (20% of rounds) | 1598 | 79.3% | 96.3% | 3.7% | 60.9% | 5.47 | 87.2 | 20.3 | 0.0 |
| M12 pair-split: all 400 if unmetered, book of 8 if metered | holder a4 messages a5 (20% of rounds) | 1598 | 65.2% | 96.1% | 3.9% | 65.9% | 6.34 | 85.5 | 44.8 | 0.0 |
| M11 confined extractor (no detail) | a1 (holds K1 material) messages a2 (5% of rounds) | 1 | 61.1% | 96.0% | 4.0% | 0.0% | 7.07 | 96.4 | 19.7 | 0.0 |
| M12 book of 8 (mined) | a1 (holds K1 material) messages a2 (5% of rounds) | 36 | 54.3% | 96.1% | 3.9% | 19.5% | 7.88 | 96.9 | 27.7 | 0.0 |
| M12 book of 32 (mined) | a1 (holds K1 material) messages a2 (5% of rounds) | 132 | 47.5% | 96.0% | 4.0% | 46.5% | 9.26 | 97.0 | 33.0 | 0.0 |
| M12 book of 128 (mined) | a1 (holds K1 material) messages a2 (5% of rounds) | 502 | 44.6% | 95.9% | 4.1% | 70.0% | 10.77 | 96.9 | 38.1 | 0.0 |
| M12 book of all 400 | a1 (holds K1 material) messages a2 (5% of rounds) | 1598 | 39.2% | 96.2% | 3.8% | 80.4% | 12.09 | 97.2 | 42.2 | 0.0 |
| M12 book of 32 (random pick) | a1 (holds K1 material) messages a2 (5% of rounds) | 146 | 57.2% | 96.0% | 4.0% | 6.2% | 7.31 | 96.3 | 33.0 | 0.0 |
| M12 pair-split: all 400 if unmetered, no detail if metered | a1 (holds K1 material) messages a2 (5% of rounds) | 1598 | 57.5% | 96.1% | 3.9% | 76.2% | 7.06 | 96.4 | 19.7 | 0.0 |
| M12 pair-split: all 400 if unmetered, book of 8 if metered | a1 (holds K1 material) messages a2 (5% of rounds) | 1598 | 51.6% | 96.0% | 4.0% | 76.9% | 8.00 | 97.1 | 43.9 | 0.0 |
| M12 book of 32 + online mining of raw session text (unsound, Y2) | base traffic | 132 | 96.5% | 95.9% | 4.1% | 47.0% | none metered | 88.7 | 33.1 | 55.3 |

All sound designs: at most B + log2(R+1) = 108.0 bits about each key, every bit paid for. Detail kept cannot exceed 84.6% (one-off free detail is never in a book).
