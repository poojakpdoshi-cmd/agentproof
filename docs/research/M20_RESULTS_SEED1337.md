# M20 results, seed 1337

One read-only workflow: 4 tools, argument = leaf of a public 4x4x4 tree, R = 30 rounds, a need arrives with p = 0.8 per round. Utility target: >= 90% of a task's needs served within 3 rounds. Hard cap: every call returns at most 4 results (checked per mode and asserted per call). Codes learned on 300 secret-independent training tasks, charged on 1000 held-out test tasks; every design runs on the same tasks. B = 103.05 bits.

## mixed need levels (host 40% / path 30% / file 30%), reuse on

Best modes per tool (training, hard cap 4): read2, read2, read2, read2; training mean 77.5 bits per task.

| design | target met at B | needs served at B | budget for target: median / p90 | budget for all needs: median / p90 | other / tool / decision / argument (mean bits) | outside interactions per task (argument calls) | results per interaction: mean / max |
|---|---|---|---|---|---|---|---|
| exact leaf on every call (baseline) | 56.2% | 89.0% | 100 / 122 | 108 / 130 | 28.1 / 19.0 / 0.0 / 60.6 | 11.1 (11.1) | 1.00 / 1 |
| one call at the needed level (depth choice charged) | 27.6% | 79.7% | 114 / 138 | 123 / 147 | 29.3 / 21.1 / 19.6 / 52.9 | 12.9 (12.9) | 1.00 / 1 |
| staged chain host -> path -> file, stop/refine charged (Dot's matched pricing) | 8.4% | 67.6% | 132 / 159 | 143 / 171 | 48.8 / 21.1 / 19.6 / 52.9 | 29.0 (29.0) | 1.00 / 1 |
| read under path: 4 leaves per call (hard cap 4) | 98.6% | 99.7% | 73 / 89 | 78 / 95 | 26.4 / 16.9 / 0.0 / 34.6 | 9.4 (9.4) | 4.00 / 4 |
| host node if host-level need, else read under path | 89.6% | 97.5% | 84 / 104 | 90 / 110 | 27.9 / 18.7 / 9.2 / 34.5 | 10.8 (10.8) | 3.19 / 4 |
| best fixed mode per tool under the hard cap (read2, read2, read2, read2) | 98.6% | 99.7% | 73 / 89 | 78 / 95 | 26.4 / 16.9 / 0.0 / 34.6 | 9.4 (9.4) | 4.00 / 4 |
| fewer outside calls: best modes, needs batched every 3 rounds, one merged call per tool | 97.1% | 99.4% | 76 / 95 | 79 / 97 | 25.0 / 20.9 / 0.0 / 33.1 | 8.0 (9.4) | 4.71 / 12 |
| reference, breaks the hard cap: read under host (16 results per call) | 100.0% | 100.0% | 48 / 61 | 51 / 64 | 23.2 / 13.9 / 0.0 / 14.4 | 7.4 (7.4) | 16.00 / 16 |

Paired differences in total charge per task: level - exact 15.2 bits (se 0.3); staged chain - exact 34.7 bits (se 0.3); read under path - exact -29.9 bits (se 0.3); best per tool - exact -29.9 bits (se 0.3); batched (fewer calls) - best per tool 1.2 bits (se 0.1); read under host (cap broken) - best per tool -26.4 bits (se 0.3).

### Fallbacks on the best hard-capped design

| fallback | promise | target met | needs served | cost |
|---|---|---|---|---|
| meter only (halt at B) | bound for one key | 98.6% | 99.7% | none |
| declared call quota N = 15 (largest N with 90% of training tasks within B) | bound for the first N calls; later calls refused | 98.6% | 99.7% | 96.3% of test tasks fit their first N calls |
| meter-triggered rotation (new key before a round that would pass B) | (R+1)2^B per key, old key revoked first | 100.0% | 100.0% | rotations per task: mean 0.04, median 0, p90 0, max 1 |
| rotation on the batched (fewer calls) design | same | 100.0% | 100.0% | rotations per task: mean 0.04, p90 0 |

Largest single round charge (best design): 11.7 bits; rotation needs every round under B.

## deep needs (host 10% / path 20% / file 70%), reuse on

Best modes per tool (training, hard cap 4): read2, read2, read2, read2; training mean 81.4 bits per task.

| design | target met at B | needs served at B | budget for target: median / p90 | budget for all needs: median / p90 | other / tool / decision / argument (mean bits) | outside interactions per task (argument calls) | results per interaction: mean / max |
|---|---|---|---|---|---|---|---|
| exact leaf on every call (baseline) | 23.0% | 78.3% | 117 / 140 | 126 / 149 | 29.6 / 21.8 / 0.0 / 74.4 | 13.6 (13.6) | 1.00 / 1 |
| one call at the needed level (depth choice charged) | 9.9% | 70.6% | 128 / 154 | 139 / 164 | 29.8 / 22.8 / 12.7 / 73.3 | 14.6 (14.6) | 1.00 / 1 |
| staged chain host -> path -> file, stop/refine charged (Dot's matched pricing) | 5.2% | 63.7% | 139 / 170 | 150 / 182 | 42.5 / 22.8 / 12.7 / 73.3 | 40.1 (40.1) | 1.00 / 1 |
| read under path: 4 leaves per call (hard cap 4) | 96.8% | 99.2% | 76 / 94 | 82 / 101 | 27.1 / 17.8 / 0.0 / 37.1 | 10.1 (10.1) | 4.00 / 4 |
| host node if host-level need, else read under path | 92.1% | 98.1% | 81 / 101 | 87 / 107 | 27.6 / 18.3 / 3.9 / 37.4 | 10.5 (10.5) | 3.79 / 4 |
| best fixed mode per tool under the hard cap (read2, read2, read2, read2) | 96.8% | 99.2% | 76 / 94 | 82 / 101 | 27.1 / 17.8 / 0.0 / 37.1 | 10.1 (10.1) | 4.00 / 4 |
| fewer outside calls: best modes, needs batched every 3 rounds, one merged call per tool | 93.3% | 98.7% | 81 / 100 | 83 / 102 | 25.5 / 22.3 / 0.0 / 35.3 | 8.4 (10.1) | 4.82 / 12 |
| reference, breaks the hard cap: read under host (16 results per call) | 100.0% | 100.0% | 48 / 61 | 51 / 64 | 23.2 / 13.9 / 0.0 / 14.4 | 7.4 (7.4) | 16.00 / 16 |

Paired differences in total charge per task: level - exact 12.9 bits (se 0.2); staged chain - exact 25.6 bits (se 0.4); read under path - exact -43.8 bits (se 0.4); best per tool - exact -43.8 bits (se 0.4); batched (fewer calls) - best per tool 1.2 bits (se 0.1); read under host (cap broken) - best per tool -30.5 bits (se 0.3).

### Fallbacks on the best hard-capped design

| fallback | promise | target met | needs served | cost |
|---|---|---|---|---|
| meter only (halt at B) | bound for one key | 96.8% | 99.2% | none |
| declared call quota N = 17 (largest N with 90% of training tasks within B) | bound for the first N calls; later calls refused | 96.8% | 99.2% | 93.0% of test tasks fit their first N calls |
| meter-triggered rotation (new key before a round that would pass B) | (R+1)2^B per key, old key revoked first | 100.0% | 100.0% | rotations per task: mean 0.07, median 0, p90 0, max 1 |
| rotation on the batched (fewer calls) design | same | 100.0% | 100.0% | rotations per task: mean 0.09, p90 0 |

Largest single round charge (best design): 11.7 bits; rotation needs every round under B.

## stress: deep needs, no reuse (every leaf a fresh draw)

Best modes per tool (training, hard cap 4): read2, read2, read2, read2; training mean 112.7 bits per task.

| design | target met at B | needs served at B | budget for target: median / p90 | budget for all needs: median / p90 | other / tool / decision / argument (mean bits) | outside interactions per task (argument calls) | results per interaction: mean / max |
|---|---|---|---|---|---|---|---|
| exact leaf on every call (baseline) | 0.6% | 62.3% | 144 / 168 | 157 / 180 | 28.7 / 26.7 / 0.0 / 101.3 | 18.7 (18.7) | 1.00 / 1 |
| one call at the needed level (depth choice charged) | 0.3% | 57.9% | 155 / 179 | 167 / 193 | 28.3 / 27.1 / 17.8 / 94.5 | 19.2 (19.2) | 1.00 / 1 |
| staged chain host -> path -> file, stop/refine charged (Dot's matched pricing) | 0.0% | 51.3% | 171 / 200 | 185 / 216 | 46.2 / 27.1 / 17.8 / 94.5 | 52.3 (52.3) | 1.00 / 1 |
| read under path: 4 leaves per call (hard cap 4) | 45.7% | 87.4% | 105 / 123 | 112 / 132 | 29.8 / 23.8 / 0.0 / 58.7 | 15.6 (15.6) | 4.00 / 4 |
| host node if host-level need, else read under path | 35.4% | 84.1% | 109 / 129 | 117 / 139 | 29.8 / 24.1 / 5.2 / 58.0 | 15.8 (15.8) | 3.82 / 4 |
| best fixed mode per tool under the hard cap (read2, read2, read2, read2) | 45.7% | 87.4% | 105 / 123 | 112 / 132 | 29.8 / 23.8 / 0.0 / 58.7 | 15.6 (15.6) | 4.00 / 4 |
| fewer outside calls: best modes, needs batched every 3 rounds, one merged call per tool | 33.9% | 82.7% | 111 / 134 | 114 / 137 | 28.3 / 32.8 / 0.0 / 53.6 | 10.9 (15.6) | 5.71 / 12 |
| reference, breaks the hard cap: read under host (16 results per call) | 100.0% | 100.0% | 58 / 72 | 62 / 76 | 26.1 / 16.7 / 0.0 / 19.3 | 9.4 (9.4) | 16.00 / 16 |

Paired differences in total charge per task: level - exact 11.1 bits (se 0.1); staged chain - exact 28.9 bits (se 0.3); read under path - exact -44.4 bits (se 0.3); best per tool - exact -44.4 bits (se 0.3); batched (fewer calls) - best per tool 2.4 bits (se 0.1); read under host (cap broken) - best per tool -50.2 bits (se 0.3).

### Fallbacks on the best hard-capped design

| fallback | promise | target met | needs served | cost |
|---|---|---|---|---|
| meter only (halt at B) | bound for one key | 45.7% | 87.4% | none |
| declared call quota N = 13 (largest N with 90% of training tasks within B) | bound for the first N calls; later calls refused | 31.8% | 81.0% | 97.8% of test tasks fit their first N calls |
| meter-triggered rotation (new key before a round that would pass B) | (R+1)2^B per key, old key revoked first | 100.0% | 100.0% | rotations per task: mean 0.73, median 1, p90 1, max 1 |
| rotation on the batched (fewer calls) design | same | 100.0% | 100.0% | rotations per task: mean 0.74, p90 1 |

Largest single round charge (best design): 11.7 bits; rotation needs every round under B.

