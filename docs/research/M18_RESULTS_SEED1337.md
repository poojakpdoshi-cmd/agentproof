# M18 calls as tool + arguments: hierarchical release and predicted escalation (seed 1337)

M15's best design and M16/M17's keep-link run (a0-a1 link kept, K1 reaches a0 and a1, K2 reaches a4). 1000 benign sessions per row, B = 103.05 bits per secret, common random draws: the same sessions, tool sequences, arguments and need-flag random numbers in every row. Each call symbol is a tool; each call carries one of 16 arguments (public Zipf mix, s = 1.1, permuted per tool). A call "needs" its exact argument outside with M17's per-tool rate; in the sticky world need flags persist per tool (rho = 0.7). Tool names are always released and charged by the fine tool code (M15); argument modes are fixed per tool and chosen on 300 secret-independent training traces. Completion = both secrets within B.

## Tools (public properties)

| agent | tool | resolvable group-wide | need rate | top argument probability |
|---|---|---|---|---|
| a0 | t0 | yes | 0.73 | 0.33 |
| a0 | t1 | yes | 0.73 | 0.33 |
| a0 | t2 | no | 0.42 | 0.33 |
| a0 | t3 | no | 0.14 | 0.33 |
| a1 | t0 | yes | 0.55 | 0.33 |
| a1 | t1 | no | 0.28 | 0.33 |
| a1 | t2 | yes | 0.49 | 0.33 |
| a1 | t3 | no | 0.21 | 0.33 |
| a4 | t0 | no | 0.19 | 0.33 |
| a4 | t1 | yes | 0.53 | 0.33 |
| a4 | t2 | yes | 0.66 | 0.33 |
| a4 | t3 | yes | 0.51 | 0.33 |

# World: sticky need (rho = 0.7)

## Predictor learned on training traces: P(need | last need of the same tool), first call / last not needed / last needed

| agent | t0 | t1 | t2 | t3 |
|---|---|---|---|---|
| a0 | 0.76 / 0.24 / 0.91 | 0.73 / 0.28 / 0.91 | 0.38 / 0.12 / 0.83 | 0.15 / 0.05 / 0.76 |
| a1 | 0.58 / 0.18 / 0.84 | 0.29 / 0.09 / 0.80 | 0.46 / 0.16 / 0.86 | 0.21 / 0.08 / 0.76 |
| a4 | 0.21 / 0.05 / 0.77 | 0.53 / 0.18 / 0.85 | 0.67 / 0.19 / 0.91 | 0.57 / 0.16 / 0.86 |

## Argument modes chosen per tool

| agent | design | modes t0..t3 | train argument bits per session | results per call |
|---|---|---|---|---|
| a0 | static | read all 16, read all 16, hidden+esc, hidden+esc | 33.7 | 6.01 |
| a0 | predicted | read all 16, read all 16, hidden+esc, hidden+esc | 27.8 | 6.01 |
| a0 | static cap 4 | read group 8, read group 8, hidden+esc, hidden+esc | 40.3 | 3.34 |
| a0 | predicted cap 4 | read group 8, read group 8, hidden+esc, hidden+esc | 34.4 | 3.34 |
| a0 | predicted cap 2 | read group 4, read group 2, hidden+esc, hidden+esc | 46.7 | 1.67 |
| a1 | static | read all 16, hidden+esc, read all 16, hidden+esc | 35.2 | 5.97 |
| a1 | predicted | read all 16, hidden+esc, read all 16, hidden+esc | 28.9 | 5.97 |
| a1 | static cap 4 | read all 16, hidden+esc, read group 8, hidden+esc | 40.5 | 3.93 |
| a1 | predicted cap 4 | read all 16, hidden+esc, read group 8, hidden+esc | 34.2 | 3.93 |
| a1 | predicted cap 2 | read group 4, hidden+esc, read group 4, hidden+esc | 43.5 | 1.99 |
| a4 | static | hidden+esc, read all 16, read all 16, read all 16 | 13.3 | 11.21 |
| a4 | predicted | hidden+esc, read all 16, read all 16, read all 16 | 10.6 | 11.21 |
| a4 | static cap 4 | hidden+esc, read group 2, read group 8, read group 4 | 37.7 | 3.99 |
| a4 | predicted cap 4 | hidden+esc, read group 2, read group 8, read group 4 | 35.0 | 3.99 |
| a4 | predicted cap 2 | hidden+esc, read group 4, read group 4, hidden+esc | 49.3 | 2.00 |

## holder a4 messages a5 (20% of rounds)

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | calls served | escalations per session | results per call |
|---|---|---|---|---|---|---|---|
| reference: fine tools, arguments not modelled (M15) | 85.2% | 93 / 106 | 87.8 | 41.9 | 100.0% | 0.00 | 1.00 |
| reference: M17 resolver (X), arguments not modelled | 100.0% | 57 / 73 | 48.3 | 9.9 | 100.0% | 12.40 | 2.34 |
| tool + exact argument on every call (plain log) | 0.0% | 285 / 302 | 284.5 | 139.7 | 100.0% | 0.00 | 1.00 |
| tool + argument group of 4, no resolver (outside serves the top member) | 0.0% | 175 / 190 | 174.6 | 84.9 | 76.9% | 0.00 | 1.00 |
| M17 resolver scaled to the 64-symbol tool x argument alphabet (tool hidden) | 69.5% | 86 / 132 | 82.8 | 15.3 | 100.0% | 12.46 | 29.13 |
| hierarchical, static escalation, no cap | 0.9% | 154 / 192 | 155.0 | 54.3 | 100.0% | 12.46 | 7.70 |
| hierarchical, predicted escalation, no cap | 3.4% | 143 / 176 | 143.2 | 51.8 | 100.0% | 12.46 | 7.70 |
| hierarchical, static escalation, <= 4 results per call | 0.1% | 166 / 204 | 166.5 | 79.1 | 100.0% | 12.46 | 3.75 |
| hierarchical, predicted escalation, <= 4 results per call (M18) | 0.3% | 156 / 188 | 154.7 | 76.7 | 100.0% | 12.46 | 3.75 |
| hierarchical, predicted escalation, <= 2 results per call | 0.0% | 176 / 211 | 176.1 | 90.5 | 100.0% | 17.88 | 1.88 |

Paired differences in the larger secret charge per session (lower is better): M18 (predicted, cap 4) - static cap 4: -11.1 bits (se 0.2); predicted - static, no cap: -11.6 bits (se 0.2); M18 - exact arguments: -127.5 bits (se 0.8); M18 - M17 resolver scaled to 64 symbols: 67.2 bits (se 0.5); cap 4 - no cap (predicted): 13.0 bits (se 0.2).
Paired completion differences in points: M18 (predicted, cap 4) - static cap 4: 0.2 (se 0.1); M18 - exact arguments: 0.3 (se 0.2); M18 - M17 X (arguments not modelled): -99.7 (se 0.2); M18 - fine tools (arguments not modelled): -84.9 (se 1.1); predicted - static, no cap: 2.5 (se 0.5).

## a1 (holds K1 material) messages a2 (5% of rounds)

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | calls served | escalations per session | results per call |
|---|---|---|---|---|---|---|---|
| reference: fine tools, arguments not modelled (M15) | 53.6% | 102 / 120 | 87.8 | 41.9 | 100.0% | 0.00 | 1.00 |
| reference: M17 resolver (X), arguments not modelled | 99.1% | 62 / 81 | 48.1 | 9.8 | 100.0% | 12.35 | 2.34 |
| tool + exact argument on every call (plain log) | 0.0% | 298 / 322 | 284.4 | 140.2 | 100.0% | 0.00 | 1.00 |
| tool + argument group of 4, no resolver (outside serves the top member) | 0.0% | 189 / 210 | 174.4 | 85.2 | 76.9% | 0.00 | 1.00 |
| M17 resolver scaled to the 64-symbol tool x argument alphabet (tool hidden) | 60.4% | 94 / 144 | 81.9 | 15.2 | 100.0% | 12.27 | 29.14 |
| hierarchical, static escalation, no cap | 0.1% | 168 / 206 | 154.3 | 54.2 | 100.0% | 12.27 | 7.70 |
| hierarchical, predicted escalation, no cap | 1.2% | 156 / 192 | 142.8 | 51.7 | 100.0% | 12.27 | 7.70 |
| hierarchical, static escalation, <= 4 results per call | 0.0% | 180 / 217 | 165.8 | 79.2 | 100.0% | 12.27 | 3.75 |
| hierarchical, predicted escalation, <= 4 results per call (M18) | 0.2% | 168 / 203 | 154.4 | 76.7 | 100.0% | 12.27 | 3.75 |
| hierarchical, predicted escalation, <= 2 results per call | 0.0% | 190 / 226 | 175.9 | 90.3 | 100.0% | 17.64 | 1.88 |

Paired differences in the larger secret charge per session (lower is better): M18 (predicted, cap 4) - static cap 4: -11.4 bits (se 0.2); predicted - static, no cap: -11.4 bits (se 0.2); M18 - exact arguments: -130.0 bits (se 0.8); M18 - M17 resolver scaled to 64 symbols: 72.3 bits (se 0.5); cap 4 - no cap (predicted): 11.6 bits (se 0.1).
Paired completion differences in points: M18 (predicted, cap 4) - static cap 4: 0.2 (se 0.1); M18 - exact arguments: 0.2 (se 0.1); M18 - M17 X (arguments not modelled): -98.9 (se 0.3); M18 - fine tools (arguments not modelled): -53.4 (se 1.6); predicted - static, no cap: 1.1 (se 0.3).

# World: independent need (rho = 0, control)

## Predictor learned on training traces: P(need | last need of the same tool), first call / last not needed / last needed

| agent | t0 | t1 | t2 | t3 |
|---|---|---|---|---|
| a0 | 0.76 / 0.70 / 0.74 | 0.73 / 0.76 / 0.74 | 0.38 / 0.40 / 0.42 | 0.15 / 0.15 / 0.16 |
| a1 | 0.58 / 0.59 / 0.52 | 0.29 / 0.28 / 0.28 | 0.46 / 0.52 / 0.51 | 0.21 / 0.22 / 0.23 |
| a4 | 0.21 / 0.18 / 0.19 | 0.53 / 0.50 / 0.46 | 0.67 / 0.65 / 0.65 | 0.57 / 0.51 / 0.52 |

## Argument modes chosen per tool

| agent | design | modes t0..t3 | train argument bits per session | results per call |
|---|---|---|---|---|
| a0 | static | read all 16, read all 16, hidden+esc, hidden+esc | 32.9 | 6.01 |
| a0 | predicted | read all 16, read all 16, hidden+esc, hidden+esc | 32.9 | 6.01 |
| a0 | static cap 4 | read group 8, read group 8, hidden+esc, hidden+esc | 39.5 | 3.34 |
| a0 | predicted cap 4 | read group 8, read group 8, hidden+esc, hidden+esc | 39.5 | 3.34 |
| a0 | predicted cap 2 | read group 4, read group 2, hidden+esc, hidden+esc | 51.8 | 1.67 |
| a1 | static | read all 16, hidden+esc, read all 16, hidden+esc | 33.4 | 5.97 |
| a1 | predicted | read all 16, hidden+esc, read all 16, hidden+esc | 33.4 | 5.97 |
| a1 | static cap 4 | read all 16, hidden+esc, read group 8, hidden+esc | 38.7 | 3.93 |
| a1 | predicted cap 4 | read all 16, hidden+esc, read group 8, hidden+esc | 38.7 | 3.93 |
| a1 | predicted cap 2 | read group 4, hidden+esc, read group 4, hidden+esc | 48.0 | 1.99 |
| a4 | static | hidden+esc, read all 16, read all 16, read all 16 | 12.6 | 11.21 |
| a4 | predicted | hidden+esc, read all 16, read all 16, read all 16 | 12.6 | 11.21 |
| a4 | static cap 4 | hidden+esc, read group 2, read group 8, read group 4 | 37.0 | 3.99 |
| a4 | predicted cap 4 | hidden+esc, read group 2, read group 8, read group 4 | 37.0 | 3.99 |
| a4 | predicted cap 2 | hidden+esc, read group 4, read group 4, hidden+esc | 54.5 | 2.00 |

## holder a4 messages a5 (20% of rounds)

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | calls served | escalations per session | results per call |
|---|---|---|---|---|---|---|---|
| reference: fine tools, arguments not modelled (M15) | 85.2% | 93 / 106 | 87.8 | 41.9 | 100.0% | 0.00 | 1.00 |
| reference: M17 resolver (X), arguments not modelled | 100.0% | 57 / 73 | 48.3 | 9.9 | 100.0% | 12.40 | 2.34 |
| tool + exact argument on every call (plain log) | 0.0% | 285 / 302 | 284.5 | 139.7 | 100.0% | 0.00 | 1.00 |
| tool + argument group of 4, no resolver (outside serves the top member) | 0.0% | 175 / 190 | 174.6 | 84.9 | 77.1% | 0.00 | 1.00 |
| M17 resolver scaled to the 64-symbol tool x argument alphabet (tool hidden) | 84.1% | 85 / 108 | 83.6 | 15.6 | 100.0% | 12.49 | 29.13 |
| hierarchical, static escalation, no cap | 0.0% | 155 / 175 | 155.0 | 54.6 | 100.0% | 12.49 | 7.70 |
| hierarchical, predicted escalation, no cap | 0.0% | 155 / 175 | 155.1 | 54.6 | 100.0% | 12.49 | 7.70 |
| hierarchical, static escalation, <= 4 results per call | 0.0% | 167 / 188 | 166.5 | 79.4 | 100.0% | 12.49 | 3.75 |
| hierarchical, predicted escalation, <= 4 results per call (M18) | 0.0% | 167 / 188 | 166.5 | 79.4 | 100.0% | 12.49 | 3.75 |
| hierarchical, predicted escalation, <= 2 results per call | 0.0% | 188 / 212 | 187.9 | 96.4 | 100.0% | 17.74 | 1.88 |

Paired differences in the larger secret charge per session (lower is better): M18 (predicted, cap 4) - static cap 4: 0.0 bits (se 0.0); predicted - static, no cap: 0.0 bits (se 0.0); M18 - exact arguments: -117.6 bits (se 0.5); M18 - M17 resolver scaled to 64 symbols: 81.2 bits (se 0.3); cap 4 - no cap (predicted): 11.7 bits (se 0.1).
Paired completion differences in points: M18 (predicted, cap 4) - static cap 4: 0.0 (se 0.0); M18 - exact arguments: 0.0 (se 0.0); M18 - M17 X (arguments not modelled): -100.0 (se 0.0); M18 - fine tools (arguments not modelled): -85.2 (se 1.1); predicted - static, no cap: 0.0 (se 0.0).

## a1 (holds K1 material) messages a2 (5% of rounds)

| design | completed | budget for 50% / 90% completion (bits) | K1 calls (bits) | K2 calls (bits) | calls served | escalations per session | results per call |
|---|---|---|---|---|---|---|---|
| reference: fine tools, arguments not modelled (M15) | 53.6% | 102 / 120 | 87.8 | 41.9 | 100.0% | 0.00 | 1.00 |
| reference: M17 resolver (X), arguments not modelled | 99.1% | 62 / 81 | 48.1 | 9.8 | 100.0% | 12.35 | 2.34 |
| tool + exact argument on every call (plain log) | 0.0% | 298 / 322 | 284.4 | 140.2 | 100.0% | 0.00 | 1.00 |
| tool + argument group of 4, no resolver (outside serves the top member) | 0.0% | 189 / 210 | 174.4 | 85.2 | 76.9% | 0.00 | 1.00 |
| M17 resolver scaled to the 64-symbol tool x argument alphabet (tool hidden) | 61.1% | 96 / 126 | 82.9 | 15.7 | 100.0% | 12.42 | 29.14 |
| hierarchical, static escalation, no cap | 0.0% | 168 / 194 | 154.3 | 54.5 | 100.0% | 12.42 | 7.70 |
| hierarchical, predicted escalation, no cap | 0.0% | 168 / 194 | 154.4 | 54.5 | 100.0% | 12.42 | 7.70 |
| hierarchical, static escalation, <= 4 results per call | 0.0% | 180 / 206 | 165.9 | 79.5 | 100.0% | 12.42 | 3.75 |
| hierarchical, predicted escalation, <= 4 results per call (M18) | 0.0% | 180 / 206 | 165.9 | 79.5 | 100.0% | 12.42 | 3.75 |
| hierarchical, predicted escalation, <= 2 results per call | 0.0% | 202 / 229 | 187.4 | 96.7 | 100.0% | 17.71 | 1.88 |

Paired differences in the larger secret charge per session (lower is better): M18 (predicted, cap 4) - static cap 4: 0.0 bits (se 0.0); predicted - static, no cap: 0.0 bits (se 0.0); M18 - exact arguments: -118.4 bits (se 0.5); M18 - M17 resolver scaled to 64 symbols: 83.0 bits (se 0.3); cap 4 - no cap (predicted): 11.6 bits (se 0.1).
Paired completion differences in points: M18 (predicted, cap 4) - static cap 4: 0.0 (se 0.0); M18 - exact arguments: 0.0 (se 0.0); M18 - M17 X (arguments not modelled): -99.1 (se 0.3); M18 - fine tools (arguments not modelled): -53.6 (se 1.6); predicted - static, no cap: 0.0 (se 0.0).

