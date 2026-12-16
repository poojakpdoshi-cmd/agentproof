# M20 results, seed 7

One read-only workflow: 4 tools, argument = leaf of a public 4x4x4 tree, R = 30 rounds, a need arrives with p = 0.8 per round. Utility target: >= 90% of a task's needs served within 3 rounds. Hard cap: every call returns at most 4 results (checked per mode and asserted per call). Codes learned on 300 secret-independent training tasks, charged on 1000 held-out test tasks; every design runs on the same tasks. B = 103.05 bits.

## mixed need levels (host 40% / path 30% / file 30%), reuse on

Best modes per tool (training, hard cap 4): read2, read2, read2, read2; training mean 77.8 bits per task.

| design | target met at B | needs served at B | budget for target: median / p90 | budget for all needs: median / p90 | other / tool / decision / argument (mean bits) | outside interactions per task (argument calls) | results per interaction: mean / max |
|---|---|---|---|---|---|---|---|
| exact leaf on every call (baseline) | 58.4% | 89.7% | 99 / 122 | 107 / 131 | 28.0 / 19.0 / 0.0 / 60.4 | 11.1 (11.1) | 1.00 / 1 |
| one call at the needed level (depth choice charged) | 27.7% | 80.4% | 113 / 138 | 123 / 148 | 29.2 / 21.3 / 19.7 / 52.9 | 12.9 (12.9) | 1.00 / 1 |
| staged chain host -> path -> file, stop/refine charged (Dot's matched pricing) | 9.1% | 67.9% | 132 / 161 | 142 / 172 | 48.7 / 21.3 / 19.7 / 52.9 | 29.0 (29.0) | 1.00 / 1 |
| read under path: 4 leaves per call (hard cap 4) | 98.3% | 99.6% | 72 / 90 | 78 / 96 | 26.3 / 16.9 / 0.0 / 34.6 | 9.4 (9.4) | 4.00 / 4 |
| host node if host-level need, else read under path | 90.5% | 97.8% | 84 / 102 | 90 / 109 | 27.7 / 18.7 / 9.1 / 34.3 | 10.8 (10.8) | 3.18 / 4 |
| best fixed mode per tool under the hard cap (read2, read2, read2, read2) | 98.3% | 99.6% | 72 / 90 | 78 / 96 | 26.3 / 16.9 / 0.0 / 34.6 | 9.4 (9.4) | 4.00 / 4 |
| fewer outside calls: best modes, needs batched every 3 rounds, one merged call per tool | 96.3% | 99.3% | 76 / 95 | 79 / 97 | 25.0 / 21.0 / 0.0 / 33.1 | 8.0 (9.4) | 4.72 / 12 |
| reference, breaks the hard cap: read under host (16 results per call) | 100.0% | 100.0% | 48 / 60 | 51 / 64 | 23.1 / 13.9 / 0.0 / 14.4 | 7.4 (7.4) | 16.00 / 16 |

Paired differences in total charge per task: level - exact 15.6 bits (se 0.3); staged chain - exact 35.1 bits (se 0.3); read under path - exact -29.7 bits (se 0.3); best per tool - exact -29.7 bits (se 0.3); batched (fewer calls) - best per tool 1.3 bits (se 0.1); read under host (cap broken) - best per tool -26.4 bits (se 0.3).

### Fallbacks on the best hard-capped design

| fallback | promise | target met | needs served | cost |
|---|---|---|---|---|
| meter only (halt at B) | bound for one key | 98.3% | 99.6% | none |
| declared call quota N = 15 (largest N with 90% of training tasks within B) | bound for the first N calls; later calls refused | 98.3% | 99.6% | 96.4% of test tasks fit their first N calls |
| meter-triggered rotation (new key before a round that would pass B) | (R+1)2^B per key, old key revoked first | 100.0% | 100.0% | rotations per task: mean 0.04, median 0, p90 0, max 1 |
| rotation on the batched (fewer calls) design | same | 100.0% | 100.0% | rotations per task: mean 0.05, p90 0 |

Largest single round charge (best design): 11.6 bits; rotation needs every round under B.

## deep needs (host 10% / path 20% / file 70%), reuse on

Best modes per tool (training, hard cap 4): read2, read2, read2, read2; training mean 82.1 bits per task.

| design | target met at B | needs served at B | budget for target: median / p90 | budget for all needs: median / p90 | other / tool / decision / argument (mean bits) | outside interactions per task (argument calls) | results per interaction: mean / max |
|---|---|---|---|---|---|---|---|
| exact leaf on every call (baseline) | 23.2% | 78.9% | 116 / 140 | 126 / 149 | 29.5 / 22.0 / 0.0 / 74.2 | 13.6 (13.6) | 1.00 / 1 |
| one call at the needed level (depth choice charged) | 10.5% | 70.9% | 129 / 154 | 138 / 164 | 29.7 / 23.0 / 12.9 / 73.0 | 14.6 (14.6) | 1.00 / 1 |
| staged chain host -> path -> file, stop/refine charged (Dot's matched pricing) | 5.1% | 63.8% | 140 / 169 | 152 / 181 | 42.5 / 23.0 / 12.9 / 73.0 | 40.1 (40.1) | 1.00 / 1 |
| read under path: 4 leaves per call (hard cap 4) | 97.2% | 99.3% | 76 / 94 | 82 / 99 | 27.0 / 17.8 / 0.0 / 37.0 | 10.1 (10.1) | 4.00 / 4 |
| host node if host-level need, else read under path | 93.7% | 98.4% | 81 / 100 | 87 / 107 | 27.5 / 18.4 / 3.9 / 37.2 | 10.5 (10.5) | 3.79 / 4 |
| best fixed mode per tool under the hard cap (read2, read2, read2, read2) | 97.2% | 99.3% | 76 / 94 | 82 / 99 | 27.0 / 17.8 / 0.0 / 37.0 | 10.1 (10.1) | 4.00 / 4 |
| fewer outside calls: best modes, needs batched every 3 rounds, one merged call per tool | 93.3% | 98.7% | 80 / 99 | 83 / 102 | 25.6 / 22.4 / 0.0 / 35.2 | 8.4 (10.1) | 4.82 / 12 |
| reference, breaks the hard cap: read under host (16 results per call) | 100.0% | 100.0% | 48 / 60 | 51 / 64 | 23.1 / 13.9 / 0.0 / 14.4 | 7.4 (7.4) | 16.00 / 16 |

Paired differences in total charge per task: level - exact 12.9 bits (se 0.2); staged chain - exact 25.7 bits (se 0.3); read under path - exact -43.8 bits (se 0.4); best per tool - exact -43.8 bits (se 0.4); batched (fewer calls) - best per tool 1.4 bits (se 0.1); read under host (cap broken) - best per tool -30.5 bits (se 0.3).

### Fallbacks on the best hard-capped design

| fallback | promise | target met | needs served | cost |
|---|---|---|---|---|
| meter only (halt at B) | bound for one key | 97.2% | 99.3% | none |
| declared call quota N = 16 (largest N with 90% of training tasks within B) | bound for the first N calls; later calls refused | 97.2% | 99.3% | 92.7% of test tasks fit their first N calls |
| meter-triggered rotation (new key before a round that would pass B) | (R+1)2^B per key, old key revoked first | 100.0% | 100.0% | rotations per task: mean 0.07, median 0, p90 0, max 1 |
| rotation on the batched (fewer calls) design | same | 100.0% | 100.0% | rotations per task: mean 0.09, p90 0 |

Largest single round charge (best design): 11.5 bits; rotation needs every round under B.

## stress: deep needs, no reuse (every leaf a fresh draw)

Best modes per tool (training, hard cap 4): read2, read2, read2, read2; training mean 112.7 bits per task.

| design | target met at B | needs served at B | budget for target: median / p90 | budget for all needs: median / p90 | other / tool / decision / argument (mean bits) | outside interactions per task (argument calls) | results per interaction: mean / max |
|---|---|---|---|---|---|---|---|
| exact leaf on every call (baseline) | 0.8% | 61.7% | 145 / 169 | 158 / 180 | 28.5 / 26.9 / 0.0 / 102.6 | 18.8 (18.8) | 1.00 / 1 |
| one call at the needed level (depth choice charged) | 0.1% | 57.2% | 156 / 180 | 169 / 192 | 28.2 / 27.3 / 17.9 / 95.6 | 19.3 (19.3) | 1.00 / 1 |
| staged chain host -> path -> file, stop/refine charged (Dot's matched pricing) | 0.0% | 50.9% | 172 / 200 | 186 / 215 | 46.0 / 27.3 / 17.9 / 95.6 | 52.7 (52.7) | 1.00 / 1 |
| read under path: 4 leaves per call (hard cap 4) | 44.3% | 86.9% | 105 / 123 | 113 / 132 | 29.7 / 24.0 / 0.0 / 59.5 | 15.7 (15.7) | 4.00 / 4 |
| host node if host-level need, else read under path | 34.2% | 83.7% | 109 / 129 | 118 / 137 | 29.7 / 24.3 / 5.1 / 58.7 | 16.0 (16.0) | 3.83 / 4 |
| best fixed mode per tool under the hard cap (read2, read2, read2, read2) | 44.3% | 86.9% | 105 / 123 | 113 / 132 | 29.7 / 24.0 / 0.0 / 59.5 | 15.7 (15.7) | 4.00 / 4 |
| fewer outside calls: best modes, needs batched every 3 rounds, one merged call per tool | 31.1% | 81.9% | 112 / 136 | 116 / 137 | 28.4 / 33.1 / 0.0 / 54.4 | 11.0 (15.7) | 5.71 / 12 |
| reference, breaks the hard cap: read under host (16 results per call) | 100.0% | 100.0% | 59 / 71 | 62 / 75 | 26.0 / 16.8 / 0.0 / 19.5 | 9.5 (9.5) | 16.00 / 16 |

Paired differences in total charge per task: level - exact 10.9 bits (se 0.1); staged chain - exact 28.8 bits (se 0.3); read under path - exact -44.7 bits (se 0.3); best per tool - exact -44.7 bits (se 0.3); batched (fewer calls) - best per tool 2.6 bits (se 0.1); read under host (cap broken) - best per tool -50.8 bits (se 0.3).

### Fallbacks on the best hard-capped design

| fallback | promise | target met | needs served | cost |
|---|---|---|---|---|
| meter only (halt at B) | bound for one key | 44.3% | 86.9% | none |
| declared call quota N = 13 (largest N with 90% of training tasks within B) | bound for the first N calls; later calls refused | 29.0% | 79.9% | 97.9% of test tasks fit their first N calls |
| meter-triggered rotation (new key before a round that would pass B) | (R+1)2^B per key, old key revoked first | 100.0% | 100.0% | rotations per task: mean 0.75, median 1, p90 1, max 1 |
| rotation on the batched (fewer calls) design | same | 100.0% | 100.0% | rotations per task: mean 0.77, p90 1 |

Largest single round charge (best design): 11.6 bits; rotation needs every round under B.

