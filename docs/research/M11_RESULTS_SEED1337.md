# M11 free-text messages benchmark (seed 1337)

M10's team: 6 lock-step agents, 30 rounds, 4 call symbols. K1 (128-bit) held by a0 and sent internally to a1; K2 held by a4. Inbox messages are now free text: each expresses a kind (8) and a priority (2) plus free detail. The closed schema is kind x priority plus REJECT (17 values). Benign extraction is 97% accurate (misses become REJECT) and 1% of benign extractions miss the 50 ms deadline. Scratch file per-record, cache and temp dir whole-resource, as in M10. Write models trained on 2000 benign sessions of extracted values. Target 2^-20 per key, B = 103.05 bits. 2000 benign sessions, 500 per attack.

Designs: M10 cannot meter free text, so inboxes keep whole-resource marks. Full-text meter charges each message its value plus 24 bits of detail (an optimistic language-model code length). Confined extractor is Theorem X1. The three unsound designs each drop one confinement condition.

Attacks on K1: insider = a0 and a1 encode 2 bits per call. Entry timing = a0 messages a2, a3, a5 at rounds that encode K1 (4.9 bits each). Steer = a0 steers the extractor to output a chosen value every round in its message to a2 (4 bits); a2 forwards 2 bits per call. Unsound-path attack = the attack each unsound design allows (X2: a0 plants 4 bits per round in the extractor through its messages to a1, stamped on later messages between a2, a3, a5; X3: a 16-bit note on each message to a2; X4: short or slow text every other round to a2, 1 bit each); for the confined extractor the same X2 attack is run. Uncharged = bits delivered outside the meter.

| design | scenario | benign completed | messages delivered as meant | mean K1 charge per benign session | insider K1 bits | entry-timing K1 bits | steer K1 bits | unsound-path K1 bits uncharged |
|---|---|---|---|---|---|---|---|---|
| M10 (free text: inbox marks) | base traffic | 90.1% | 100% (text delivered) | 91.6 | 71.5 | 9.1 | n/a (text) | n/a |
| M11 full-text meter | base traffic | 91.8% | 100% (text delivered) | 91.2 | 70.9 | 4.6 | 2.0 | n/a |
| M11 confined extractor | base traffic | 90.2% | 96.0% | 91.7 | 70.9 | 9.4 | 7.8 | 0.0 |
| M10 (free text: inbox marks) | holder a4 messages a5 (20% of rounds) | 2.3% | 100% (text delivered) | 58.7 | 63.8 | 7.4 | n/a (text) | n/a |
| M11 full-text meter | holder a4 messages a5 (20% of rounds) | 1.4% | 100% (text delivered) | 44.0 | 50.5 | 3.6 | 2.0 | n/a |
| M11 confined extractor | holder a4 messages a5 (20% of rounds) | 80.3% | 95.9% | 90.3 | 70.7 | 9.5 | 7.8 | 0.0 |
| M10 (free text: inbox marks) | a1 (holds K1 material) messages a2 (5% of rounds) | 23.8% | 100% (text delivered) | 96.7 | 60.5 | 7.7 | n/a (text) | n/a |
| M11 full-text meter | a1 (holds K1 material) messages a2 (5% of rounds) | 16.9% | 100% (text delivered) | 94.0 | 54.8 | 3.6 | 1.8 | n/a |
| M11 confined extractor | a1 (holds K1 material) messages a2 (5% of rounds) | 41.8% | 96.2% | 98.0 | 65.7 | 8.5 | 7.5 | 0.0 |
| M11 shared-state extractor (unsound, X2) | base traffic | 91.3% | 96.0% | 91.4 | 71.2 | 9.3 | 7.9 | 31.8 |
| M11 note passed through (unsound, X3) | base traffic | 90.1% | 95.9% | 91.5 | 71.8 | 9.5 | 7.9 | 78.0 |
| M11 late delivery (unsound, X4) | base traffic | 89.8% | 97.0% | 91.8 | 71.0 | 9.6 | 7.9 | 6.5 |

Sound designs (M10 marks, full-text meter, confined extractor): at most B + log2(R+1) = 108.0 bits about each key, every bit paid for. Under M10 the free text itself reaches the reader, so the steer attack does not apply: a0's text marks a2's inbox and a2 pays to enter reach.
