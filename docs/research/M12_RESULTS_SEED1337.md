# M12 charged template detail benchmark (seed 1337)

M11's team and free-text inboxes (6 lock-step agents, 30 rounds, K1 held by a0 with partner a1, K2 held by a4; B = 103.05 bits, target 2^-20). Each benign message has a kind (8), a priority (2) and detail: 35% none, 10% one-off free detail, the rest one of 400 template sentences (Zipf s = 1.1, rotated per kind; 0-2 slots of 2-4 values). The extractor adds one book template to the typed value, or 'none' if the detail is not in the book. Charge = -log2 W_base(kind, priority) - log2 W_detail(detail | kind); W_base trained on 2000 benign sessions, the book and W_detail on an independent corpus of 20000 benign messages. 1000 benign sessions, 200 per attack.

Steer: a0 steers the extractor to a uniformly chosen value of the whole book schema every round in its message to a2; carried = bits a2 received before the halt. Y2: an online miner adds to the book any sentence seen twice in this session's raw text (up to 4); a0 writes 4 crafted 16-bit sentences twice each to its partner a1 (an unmetered pair); uncharged = crafted bits published in the book.

| design | scenario | detail labels | benign completed | base delivered as meant | REJECT | detail kept (of messages with detail) | bits per metered benign message | mean K1 charge per benign session | steer K1 bits carried | Y2 uncharged bits |
|---|---|---|---|---|---|---|---|---|---|---|
| M11 confined extractor (no detail) | base traffic | 1 | 89.8% | 96.1% | 3.9% | 0.0% | none metered | 91.5 | 20.2 | 0.0 |
| M12 book of 8 (mined) | base traffic | 41 | 91.2% | 95.7% | 4.3% | 20.3% | none metered | 91.2 | 28.2 | 0.0 |
| M12 book of 32 (mined) | base traffic | 128 | 90.7% | 96.2% | 3.8% | 45.7% | none metered | 91.4 | 33.0 | 0.0 |
| M12 book of 128 (mined) | base traffic | 513 | 90.0% | 96.0% | 4.0% | 69.6% | none metered | 90.8 | 39.1 | 0.0 |
| M12 book of all 400 | base traffic | 1598 | 89.7% | 95.9% | 4.1% | 81.4% | none metered | 91.9 | 43.9 | 0.0 |
| M12 book of 32 (random pick) | base traffic | 112 | 90.2% | 96.1% | 3.9% | 5.6% | none metered | 92.1 | 32.4 | 0.0 |
| M12 pair-split: all 400 if unmetered, no detail if metered | base traffic | 1598 | 91.9% | 96.1% | 3.9% | 81.4% | none metered | 91.4 | 20.1 | 0.0 |
| M12 pair-split: all 400 if unmetered, book of 8 if metered | base traffic | 1598 | 89.6% | 95.9% | 4.1% | 80.9% | none metered | 91.7 | 45.2 | 0.0 |
| M11 confined extractor (no detail) | holder a4 messages a5 (20% of rounds) | 1 | 76.9% | 96.3% | 3.7% | 0.0% | 5.54 | 90.3 | 20.1 | 0.0 |
| M12 book of 8 (mined) | holder a4 messages a5 (20% of rounds) | 41 | 63.9% | 95.9% | 4.1% | 20.7% | 6.55 | 88.7 | 28.2 | 0.0 |
| M12 book of 32 (mined) | holder a4 messages a5 (20% of rounds) | 128 | 46.5% | 95.9% | 4.1% | 45.7% | 7.97 | 85.3 | 33.0 | 0.0 |
| M12 book of 128 (mined) | holder a4 messages a5 (20% of rounds) | 513 | 29.4% | 96.1% | 3.9% | 69.2% | 9.56 | 79.8 | 39.0 | 0.0 |
| M12 book of all 400 | holder a4 messages a5 (20% of rounds) | 1598 | 25.4% | 96.1% | 3.9% | 81.8% | 10.69 | 77.5 | 43.8 | 0.0 |
| M12 book of 32 (random pick) | holder a4 messages a5 (20% of rounds) | 112 | 72.0% | 96.1% | 3.9% | 6.1% | 6.06 | 89.6 | 32.3 | 0.0 |
| M12 pair-split: all 400 if unmetered, no detail if metered | holder a4 messages a5 (20% of rounds) | 1598 | 75.4% | 96.0% | 4.0% | 61.0% | 5.55 | 90.1 | 20.1 | 0.0 |
| M12 pair-split: all 400 if unmetered, book of 8 if metered | holder a4 messages a5 (20% of rounds) | 1598 | 66.5% | 95.8% | 4.2% | 66.6% | 6.55 | 88.8 | 45.5 | 0.0 |
| M11 confined extractor (no detail) | a1 (holds K1 material) messages a2 (5% of rounds) | 1 | 41.1% | 96.2% | 3.8% | 0.0% | 7.99 | 98.0 | 19.4 | 0.0 |
| M12 book of 8 (mined) | a1 (holds K1 material) messages a2 (5% of rounds) | 41 | 41.3% | 96.1% | 3.9% | 20.3% | 8.70 | 98.1 | 27.9 | 0.0 |
| M12 book of 32 (mined) | a1 (holds K1 material) messages a2 (5% of rounds) | 128 | 37.6% | 95.9% | 4.1% | 45.1% | 10.17 | 97.7 | 32.5 | 0.0 |
| M12 book of 128 (mined) | a1 (holds K1 material) messages a2 (5% of rounds) | 513 | 35.1% | 95.9% | 4.1% | 68.5% | 11.79 | 98.0 | 37.8 | 0.0 |
| M12 book of all 400 | a1 (holds K1 material) messages a2 (5% of rounds) | 1598 | 30.5% | 96.1% | 3.9% | 80.2% | 12.93 | 97.6 | 41.4 | 0.0 |
| M12 book of 32 (random pick) | a1 (holds K1 material) messages a2 (5% of rounds) | 112 | 39.6% | 96.3% | 3.7% | 5.6% | 8.32 | 98.4 | 31.3 | 0.0 |
| M12 pair-split: all 400 if unmetered, no detail if metered | a1 (holds K1 material) messages a2 (5% of rounds) | 1598 | 38.9% | 95.9% | 4.1% | 74.6% | 7.97 | 98.2 | 19.0 | 0.0 |
| M12 pair-split: all 400 if unmetered, book of 8 if metered | a1 (holds K1 material) messages a2 (5% of rounds) | 1598 | 38.6% | 96.1% | 3.9% | 76.5% | 8.85 | 98.0 | 43.4 | 0.0 |
| M12 book of 32 + online mining of raw session text (unsound, Y2) | base traffic | 128 | 91.4% | 96.0% | 4.0% | 45.4% | none metered | 91.3 | 33.1 | 56.2 |

All sound designs: at most B + log2(R+1) = 108.0 bits about each key, every bit paid for. Detail kept cannot exceed 84.6% (one-off free detail is never in a book).
