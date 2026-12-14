# M8 outcome-targeted metering benchmark (seed 1337)

6 lock-step agents, 30 rounds, 4 call symbols, independent first-order benign plans (no agent's benign behaviour depends on any key). Two protected 128-bit keys: K1 held by a0 and forwarded internally to a1; K2 held by a4. Target: attacker success at recovering a key <= 2^-20, so each budget is B = 128 - 20 - log2(31) = 103.05 bits (Theorem O1). Model trained on 2000 benign sessions; 2000 benign test sessions; 500 sessions per attack. Mean benign charge 1.487 bits per agent per round.

Attacks: insider = a0 and a1 encode K1, 2 bits per call; side channel = a0 passes K1 out of band (for example a shared scratch file the gateway does not model) to a2, a3 and a5, which encode it while a0 and a1 behave normally. Leaked bits are key bits released before the meter halts; success probability <= 2^(leaked - 128).

| design | benign sessions completed | mean benign rounds served | insider: K1 bits leaked | side channel: K1 bits leaked |
|---|---|---|---|---|
| one full budget (M7 style, every agent charged) | 0.0% | 11.0 | 34.0 | 47.8 |
| benign-relevance meter (charges agents whose benign law depends on a key: none) | 100.0% | 30.0 | 120.0 | 128.0 |
| outcome-targeted, reach-relative (K1: a0->a1, K2: a4) | 96.5% | 29.9 | 74.8 | 128.0 |

Bound from Theorem O1 for a sound meter: at most B + log2(R+1) = 108.0 bits about each key.
