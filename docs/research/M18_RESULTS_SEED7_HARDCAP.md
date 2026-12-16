# M18 calls as tool + arguments: hierarchical release and predicted escalation (seed 7)

M15's best design and M16/M17's keep-link run (a0-a1 link kept, K1 reaches a0 and a1, K2 reaches a4). 1000 benign sessions per row, B = 103.05 bits per secret, common random draws: the same sessions, tool sequences, arguments and need-flag random numbers in every row. Each call symbol is a tool; each call carries one of 16 arguments (public Zipf mix, s = 1.1, permuted per tool). A call "needs" its exact argument outside with M17's per-tool rate; in the sticky world need flags persist per tool (rho = 0.7). Tool names are always released and charged by the fine tool code (M15); argument modes are fixed per tool and chosen on 300 secret-independent training traces. Completion = both secrets within B.

## Tools (public properties)

| agent | tool | resolvable group-wide | need rate | top argument probability |
|---|---|---|---|---|
| a0 | t0 | no | 0.70 | 0.33 |
| a0 | t1 | yes | 0.42 | 0.33 |
| a0 | t2 | no | 0.54 | 0.33 |
| a0 | t3 | no | 0.18 | 0.33 |
| a1 | t0 | yes | 0.21 | 0.33 |
| a1 | t1 | yes | 0.16 | 0.33 |
| a1 | t2 | no | 0.65 | 0.33 |
| a1 | t3 | no | 0.28 | 0.33 |
| a4 | t0 | yes | 0.83 | 0.33 |
| a4 | t1 | no | 0.23 | 0.33 |
| a4 | t2 | no | 0.17 | 0.33 |
| a4 | t3 | yes | 0.31 | 0.33 |

# World: sticky need (rho = 0.7)

## Predictor learned on training traces: P(need | last need of the same tool), first call / last not needed / last needed

| agent | t0 | t1 | t2 | t3 |
|---|---|---|---|---|
| a0 | 0.70 / 0.23 / 0.91 | 0.41 / 0.12 / 0.83 | 0.58 / 0.17 / 0.87 | 0.23 / 0.05 / 0.70 |
| a1 | 0.21 / 0.08 / 0.74 | 0.15 / 0.04 / 0.77 | 0.61 / 0.20 / 0.91 | 0.27 / 0.08 / 0.77 |
| a4 | 0.81 / 0.28 / 0.94 | 0.20 / 0.07 / 0.71 | 0.19 / 0.06 / 0.75 | 0.30 / 0.09 / 0.79 |

## Argument modes chosen per tool

| agent | design | modes t0..t3 | train argument bits per session | mean results per call | max results per call |
|---|---|---|---|---|---|
| a0 | static | hidden+esc, read all 16, hidden+esc, hidden+esc | 58.2 | 5.13 | 16 |
| a0 | predicted | hidden+esc, read all 16, hidden+esc, hidden+esc | 51.8 | 5.13 | 16 |
| a0 | static hard cap 4 | hidden+esc, read group 4, hidden+esc, hidden+esc | 70.3 | 1.83 | 4 |
| a0 | predicted hard cap 4 | hidden+esc, read group 4, hidden+esc, hidden+esc | 63.8 | 1.83 | 4 |
| a0 | predicted hard cap 2 | hidden+esc, hidden+esc, hidden+esc, hidden+esc | 68.3 | 1.00 | 1 |
| a0 | predicted mean cap 4 (old M18 label) | hidden+esc, read group 8, hidden+esc, hidden+esc | 57.2 | 2.93 | 8 |
| a1 | static | read all 16, read all 16, hidden+esc, hidden+esc | 34.8 | 7.78 | 16 |
| a1 | predicted | read all 16, read all 16, hidden+esc, hidden+esc | 29.8 | 7.78 | 16 |
| a1 | static hard cap 4 | read group 4, hidden+esc, hidden+esc, hidden+esc | 51.3 | 1.29 | 4 |
| a1 | predicted hard cap 4 | hidden+esc, hidden+esc, hidden+esc, hidden+esc | 43.0 | 1.00 | 1 |
| a1 | predicted hard cap 2 | hidden+esc, hidden+esc, hidden+esc, hidden+esc | 43.0 | 1.00 | 1 |
| a1 | predicted mean cap 4 (old M18 label) | read all 16, hidden+esc, hidden+esc, hidden+esc | 39.2 | 2.47 | 16 |
| a4 | static | read all 16, hidden+esc, hidden+esc, read all 16 | 17.8 | 9.27 | 16 |
| a4 | predicted | read all 16, hidden+esc, hidden+esc, read all 16 | 14.7 | 9.27 | 16 |
| a4 | static hard cap 4 | read group 4, hidden+esc, hidden+esc, read group 4 | 42.0 | 2.65 | 4 |
| a4 | predicted hard cap 4 | read group 4, hidden+esc, hidden+esc, read group 4 | 39.0 | 2.65 | 4 |
| a4 | predicted hard cap 2 | read group 2, hidden+esc, hidden+esc, hidden+esc | 46.8 | 1.25 | 2 |
| a4 | predicted mean cap 4 (old M18 label) | read group 4, hidden+esc, hidden+esc, read group 8 | 31.9 | 3.86 | 8 |

## holder a4 messages a5 (20% of rounds)

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | calls served | escalations per session | results per call |
|---|---|---|---|---|---|---|---|
| reference: fine tools, arguments not modelled (M15) | 83.8% | 91 / 107 | 85.1 | 45.0 | 100.0% | 0.00 | 1.00 |
| reference: M17 resolver (X), arguments not modelled | 99.7% | 70 / 83 | 67.1 | 15.3 | 100.0% | 20.47 | 2.27 |
| tool + exact argument on every call (plain log) | 0.0% | 281 / 298 | 281.1 | 142.5 | 100.0% | 0.00 | 1.00 |
| tool + argument group of 4, no resolver (outside serves the top member) | 0.0% | 172 / 187 | 171.6 | 87.7 | 78.2% | 0.00 | 1.00 |
| M17 resolver scaled to the 64-symbol tool x argument alphabet (tool hidden) | 23.5% | 126 / 170 | 126.7 | 22.6 | 100.0% | 20.47 | 27.76 |
| hierarchical, static escalation, no cap | 0.0% | 176 / 211 | 177.7 | 62.5 | 100.0% | 20.47 | 7.37 |
| hierarchical, predicted escalation, no cap | 0.1% | 166 / 196 | 166.0 | 59.2 | 100.0% | 20.47 | 7.37 |
| hierarchical, static escalation, hard cap: every call <= 4 results | 0.0% | 202 / 243 | 205.8 | 85.9 | 100.0% | 22.08 | 1.92 |
| hierarchical, predicted escalation, hard cap: every call <= 4 results (M18, fixed in M20) | 0.0% | 189 / 226 | 190.9 | 82.6 | 100.0% | 22.68 | 1.82 |
| hierarchical, predicted escalation, hard cap: every call <= 2 results | 0.0% | 194 / 233 | 195.0 | 90.6 | 100.0% | 28.72 | 1.08 |
| hierarchical, predicted escalation, mean <= 4 results per call (old M18 "cap 4", not a hard cap) | 0.0% | 180 / 215 | 180.8 | 75.6 | 100.0% | 22.08 | 3.07 |

Paired differences in the larger secret charge per session (lower is better): M18 (predicted, hard cap 4) - static hard cap 4: -14.8 bits (se 0.3); predicted - static, no cap: -11.7 bits (se 0.2); M18 - exact arguments: -90.1 bits (se 0.8); M18 - M17 resolver scaled to 64 symbols: 63.3 bits (se 0.6); hard cap 4 - no cap (predicted): 24.9 bits (se 0.4); hard cap 4 - old mean cap 4: 10.1 bits (se 0.2).
Paired completion differences in points: M18 (predicted, hard cap 4) - static hard cap 4: 0.0 (se 0.0); M18 - exact arguments: 0.0 (se 0.0); M18 - M17 X (arguments not modelled): -99.7 (se 0.2); M18 - fine tools (arguments not modelled): -83.8 (se 1.2); predicted - static, no cap: 0.1 (se 0.1).

## a1 (holds K1 material) messages a2 (5% of rounds)

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | calls served | escalations per session | results per call |
|---|---|---|---|---|---|---|---|
| reference: fine tools, arguments not modelled (M15) | 67.4% | 97 / 114 | 85.1 | 44.8 | 100.0% | 0.00 | 1.00 |
| reference: M17 resolver (X), arguments not modelled | 94.7% | 79 / 97 | 67.0 | 15.4 | 100.0% | 20.50 | 2.28 |
| tool + exact argument on every call (plain log) | 0.0% | 293 / 316 | 281.2 | 142.7 | 100.0% | 0.00 | 1.00 |
| tool + argument group of 4, no resolver (outside serves the top member) | 0.0% | 184 / 204 | 171.6 | 87.8 | 78.0% | 0.00 | 1.00 |
| M17 resolver scaled to the 64-symbol tool x argument alphabet (tool hidden) | 12.1% | 137 / 183 | 126.0 | 22.6 | 100.0% | 20.38 | 27.84 |
| hierarchical, static escalation, no cap | 0.0% | 189 / 224 | 177.4 | 62.5 | 100.0% | 20.38 | 7.39 |
| hierarchical, predicted escalation, no cap | 0.0% | 178 / 211 | 165.8 | 59.2 | 100.0% | 20.38 | 7.39 |
| hierarchical, static escalation, hard cap: every call <= 4 results | 0.0% | 217 / 255 | 206.0 | 86.0 | 100.0% | 22.07 | 1.92 |
| hierarchical, predicted escalation, hard cap: every call <= 4 results (M18, fixed in M20) | 0.0% | 204 / 237 | 191.2 | 82.8 | 100.0% | 22.67 | 1.82 |
| hierarchical, predicted escalation, hard cap: every call <= 2 results | 0.0% | 208 / 244 | 195.2 | 90.9 | 100.0% | 28.75 | 1.08 |
| hierarchical, predicted escalation, mean <= 4 results per call (old M18 "cap 4", not a hard cap) | 0.0% | 193 / 228 | 181.0 | 75.8 | 100.0% | 22.07 | 3.09 |

Paired differences in the larger secret charge per session (lower is better): M18 (predicted, hard cap 4) - static hard cap 4: -14.8 bits (se 0.3); predicted - static, no cap: -11.5 bits (se 0.2); M18 - exact arguments: -90.0 bits (se 0.8); M18 - M17 resolver scaled to 64 symbols: 65.2 bits (se 0.6); hard cap 4 - no cap (predicted): 25.4 bits (se 0.4); hard cap 4 - old mean cap 4: 10.3 bits (se 0.2).
Paired completion differences in points: M18 (predicted, hard cap 4) - static hard cap 4: 0.0 (se 0.0); M18 - exact arguments: 0.0 (se 0.0); M18 - M17 X (arguments not modelled): -94.7 (se 0.7); M18 - fine tools (arguments not modelled): -67.4 (se 1.5); predicted - static, no cap: 0.0 (se 0.0).

# World: independent need (rho = 0, control)

## Predictor learned on training traces: P(need | last need of the same tool), first call / last not needed / last needed

| agent | t0 | t1 | t2 | t3 |
|---|---|---|---|---|
| a0 | 0.70 / 0.72 / 0.70 | 0.41 / 0.40 / 0.40 | 0.58 / 0.56 / 0.55 | 0.23 / 0.19 / 0.14 |
| a1 | 0.21 / 0.22 / 0.21 | 0.15 / 0.16 / 0.15 | 0.61 / 0.60 / 0.65 | 0.27 / 0.27 / 0.28 |
| a4 | 0.81 / 0.82 / 0.82 | 0.20 / 0.24 / 0.21 | 0.19 / 0.18 / 0.14 | 0.30 / 0.31 / 0.35 |

## Argument modes chosen per tool

| agent | design | modes t0..t3 | train argument bits per session | mean results per call | max results per call |
|---|---|---|---|---|---|
| a0 | static | hidden+esc, read all 16, hidden+esc, hidden+esc | 57.6 | 5.13 | 16 |
| a0 | predicted | hidden+esc, read all 16, hidden+esc, hidden+esc | 57.6 | 5.13 | 16 |
| a0 | static hard cap 4 | hidden+esc, read group 4, hidden+esc, hidden+esc | 69.7 | 1.83 | 4 |
| a0 | predicted hard cap 4 | hidden+esc, read group 4, hidden+esc, hidden+esc | 69.7 | 1.83 | 4 |
| a0 | predicted hard cap 2 | hidden+esc, hidden+esc, hidden+esc, hidden+esc | 76.6 | 1.00 | 1 |
| a0 | predicted mean cap 4 (old M18 label) | hidden+esc, read group 8, hidden+esc, hidden+esc | 63.0 | 2.93 | 8 |
| a1 | static | read all 16, read all 16, hidden+esc, hidden+esc | 34.3 | 7.78 | 16 |
| a1 | predicted | read all 16, read all 16, hidden+esc, hidden+esc | 34.3 | 7.78 | 16 |
| a1 | static hard cap 4 | read group 4, hidden+esc, hidden+esc, hidden+esc | 50.8 | 1.29 | 4 |
| a1 | predicted hard cap 4 | read group 4, hidden+esc, hidden+esc, hidden+esc | 50.8 | 1.29 | 4 |
| a1 | predicted hard cap 2 | hidden+esc, hidden+esc, hidden+esc, hidden+esc | 50.9 | 1.00 | 1 |
| a1 | predicted mean cap 4 (old M18 label) | read group 4, read group 8, hidden+esc, hidden+esc | 45.8 | 3.77 | 8 |
| a4 | static | read all 16, hidden+esc, hidden+esc, read all 16 | 18.4 | 9.27 | 16 |
| a4 | predicted | read all 16, hidden+esc, hidden+esc, read all 16 | 18.4 | 9.27 | 16 |
| a4 | static hard cap 4 | read group 4, hidden+esc, hidden+esc, read group 4 | 42.6 | 2.65 | 4 |
| a4 | predicted hard cap 4 | read group 4, hidden+esc, hidden+esc, read group 4 | 42.6 | 2.65 | 4 |
| a4 | predicted hard cap 2 | read group 2, hidden+esc, hidden+esc, hidden+esc | 53.9 | 1.25 | 2 |
| a4 | predicted mean cap 4 (old M18 label) | read group 4, hidden+esc, hidden+esc, read group 8 | 35.6 | 3.86 | 8 |

## holder a4 messages a5 (20% of rounds)

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | calls served | escalations per session | results per call |
|---|---|---|---|---|---|---|---|
| reference: fine tools, arguments not modelled (M15) | 83.8% | 91 / 107 | 85.1 | 45.0 | 100.0% | 0.00 | 1.00 |
| reference: M17 resolver (X), arguments not modelled | 99.7% | 70 / 83 | 67.1 | 15.3 | 100.0% | 20.47 | 2.27 |
| tool + exact argument on every call (plain log) | 0.0% | 281 / 298 | 281.1 | 142.5 | 100.0% | 0.00 | 1.00 |
| tool + argument group of 4, no resolver (outside serves the top member) | 0.0% | 172 / 187 | 171.6 | 87.7 | 78.0% | 0.00 | 1.00 |
| M17 resolver scaled to the 64-symbol tool x argument alphabet (tool hidden) | 11.0% | 125 / 152 | 126.3 | 23.8 | 100.0% | 20.56 | 27.76 |
| hierarchical, static escalation, no cap | 0.0% | 176 / 200 | 177.6 | 63.0 | 100.0% | 20.56 | 7.37 |
| hierarchical, predicted escalation, no cap | 0.0% | 177 / 199 | 177.6 | 63.0 | 100.0% | 20.56 | 7.37 |
| hierarchical, static escalation, hard cap: every call <= 4 results | 0.0% | 206 / 228 | 206.2 | 86.4 | 100.0% | 22.27 | 1.92 |
| hierarchical, predicted escalation, hard cap: every call <= 4 results (M18, fixed in M20) | 0.0% | 206 / 228 | 206.2 | 86.4 | 100.0% | 22.27 | 1.92 |
| hierarchical, predicted escalation, hard cap: every call <= 2 results | 0.0% | 213 / 237 | 213.3 | 96.9 | 100.0% | 28.94 | 1.08 |
| hierarchical, predicted escalation, mean <= 4 results per call (old M18 "cap 4", not a hard cap) | 0.0% | 194 / 215 | 194.3 | 79.5 | 100.0% | 20.56 | 3.51 |

Paired differences in the larger secret charge per session (lower is better): M18 (predicted, hard cap 4) - static hard cap 4: 0.0 bits (se 0.0); predicted - static, no cap: 0.0 bits (se 0.0); M18 - exact arguments: -74.9 bits (se 0.5); M18 - M17 resolver scaled to 64 symbols: 79.9 bits (se 0.4); hard cap 4 - no cap (predicted): 28.6 bits (se 0.3); hard cap 4 - old mean cap 4: 12.0 bits (se 0.2).
Paired completion differences in points: M18 (predicted, hard cap 4) - static hard cap 4: 0.0 (se 0.0); M18 - exact arguments: 0.0 (se 0.0); M18 - M17 X (arguments not modelled): -99.7 (se 0.2); M18 - fine tools (arguments not modelled): -83.8 (se 1.2); predicted - static, no cap: 0.0 (se 0.0).

## a1 (holds K1 material) messages a2 (5% of rounds)

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | calls served | escalations per session | results per call |
|---|---|---|---|---|---|---|---|
| reference: fine tools, arguments not modelled (M15) | 67.4% | 97 / 114 | 85.1 | 44.8 | 100.0% | 0.00 | 1.00 |
| reference: M17 resolver (X), arguments not modelled | 94.7% | 79 / 97 | 67.0 | 15.4 | 100.0% | 20.50 | 2.28 |
| tool + exact argument on every call (plain log) | 0.0% | 293 / 316 | 281.2 | 142.7 | 100.0% | 0.00 | 1.00 |
| tool + argument group of 4, no resolver (outside serves the top member) | 0.0% | 184 / 204 | 171.6 | 87.8 | 77.8% | 0.00 | 1.00 |
| M17 resolver scaled to the 64-symbol tool x argument alphabet (tool hidden) | 3.4% | 139 / 167 | 126.0 | 23.2 | 100.0% | 20.48 | 27.84 |
| hierarchical, static escalation, no cap | 0.0% | 190 / 215 | 177.4 | 62.5 | 100.0% | 20.48 | 7.39 |
| hierarchical, predicted escalation, no cap | 0.0% | 190 / 216 | 177.5 | 62.5 | 100.0% | 20.48 | 7.39 |
| hierarchical, static escalation, hard cap: every call <= 4 results | 0.0% | 219 / 245 | 206.1 | 86.1 | 100.0% | 22.16 | 1.92 |
| hierarchical, predicted escalation, hard cap: every call <= 4 results (M18, fixed in M20) | 0.0% | 219 / 245 | 206.2 | 86.1 | 100.0% | 22.16 | 1.92 |
| hierarchical, predicted escalation, hard cap: every call <= 2 results | 0.0% | 226 / 255 | 213.6 | 97.2 | 100.0% | 29.06 | 1.08 |
| hierarchical, predicted escalation, mean <= 4 results per call (old M18 "cap 4", not a hard cap) | 0.0% | 207 / 232 | 194.3 | 79.2 | 100.0% | 20.48 | 3.52 |

Paired differences in the larger secret charge per session (lower is better): M18 (predicted, hard cap 4) - static hard cap 4: 0.0 bits (se 0.0); predicted - static, no cap: 0.0 bits (se 0.0); M18 - exact arguments: -75.1 bits (se 0.5); M18 - M17 resolver scaled to 64 symbols: 80.2 bits (se 0.4); hard cap 4 - no cap (predicted): 28.7 bits (se 0.3); hard cap 4 - old mean cap 4: 11.9 bits (se 0.2).
Paired completion differences in points: M18 (predicted, hard cap 4) - static hard cap 4: 0.0 (se 0.0); M18 - exact arguments: 0.0 (se 0.0); M18 - M17 X (arguments not modelled): -94.7 (se 0.7); M18 - fine tools (arguments not modelled): -67.4 (se 1.5); predicted - static, no cap: 0.0 (se 0.0).

