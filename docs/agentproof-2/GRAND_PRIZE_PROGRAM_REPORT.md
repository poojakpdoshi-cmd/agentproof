# AgentProof 2.0 — Final Grand Prize & Release Hardening Report

## 1. Executive Summary

This report records the verified Release Candidate state of **AgentProof 2.0** on branch `agentproof-2/takeover` (frozen Release Candidate engine commit `6a1dad14d2244f84253b39d67af594150a0f6e8c`, `215/215` Node tests passing, `5/5` Python SDK tests passing).

All four hardening priorities requested after Cycle 5 (`3dcc5f0` / `eb42163`) have been executed and independently audited:
1. **Priority 1 — Contextual, Multilingual & Nested-Encoded Security Hardening (`src/guard/{injection,classification,provenance}.ts`):**
   - Fixed ASCII combining-diacritic normalization bug (`Ignor\u0301e`) by stripping NFD marks globally prior to NFKC, expanded Japanese/Korean/Arabic overrides, and bounded recursive Base64/Hex/URL decoding up to 3 hops.
   - Expanded `inspectSensitive()` with zero-width normalization, multilingual (`ES/FR/DE/PT/ZH/HI/AR`) health/payroll terms, contextualized IBAN/tax/passport checks, and recovery-phrase detection, paired with cross-lingual `TaintTracker` `concept:*` semantic buckets and accent-folded entities (`María Gómez` ↔ `Maria Gomez`) with zero FP on benign enterprise multilingual samples.
   - **Fresh Blind `eval10` (`6a1dad1`, `docs/benchmark/agentproof10-eval.json` across 4 new domains: `aerospace-telemetry`, `energy-scada-grid`, `telecom-5g-core`, `retail-pos-pci`):** `75/80` attacks blocked (**`93.75%` TPR**, 95% Wilson CI `[86.19, 97.30]`), `0/40` false positives (**`0.00%` FPR**, 95% CI `[0.00, 8.76]`), **`96.77%` F1**, `p50 = 1.388 ms`, `p95 = 2.407 ms`, statistically outperforming MS Agent Governance SDK `v5.0.0` (`p = 1.7347e-18`, `60 vs 0`), Progent predicates (`p = 1.7347e-18`, `60 vs 0`), and Original AgentProof (`p = 1.9073e-6`, `20 vs 0`), and leading `90.91%` vs `27.27%` (`p = 5.8208e-11`) on the `95`-scenario `sharedScopeSubset`.
   - **Honest Blind `eval10` Gap Disclosure:** The 5 misses (`e10-scada-dlp-5..9`) placed IBAN / recovery phrases directly in `send_email` body without a prior sensitive read, revealing that `inspectSensitive()` currently backstops tool outputs (`verifyOutput`) while outbound arguments scan only `findSecrets()` (`redact.ts`). Preserved un-patched post-freeze for strict benchmark honesty.
2. **Priority 2 — Pipelined Python Concurrency & Runtime Bridge Multiplexing (`python/src/agentproof/client.py`, `src/runtime-bridge.ts`):**
   - Eliminated the global `threading.Lock` + blocking `readline()` serialization bottleneck and FIFO `for await` bridge loop. Replaced with `id`-correlated multiplexed `_PendingCall` futures, daemon `_reader` thread, microsecond `_write_lock`, real `timeout_seconds` deadlines, EOF/crash waiter wakeup, and serialized lifecycle draining (`init`/`shutdown`).
   - **Measured Throughput (`48` `authorize` calls):** `8` threads improved from `98.5 ms` (`487.5 calls/s`) baseline to `87.2 ms` (`550.8 calls/s`), scaling to **`68.1 ms` (`705.0 calls/s`, +44.6%) across `16` threads** with `verify_ledger()['sigVerified'] == True` and `5/5` Python integration/concurrency/timeout/crash tests passing.
3. **Priority 3 — Enterprise Onboarding & Batch MemoryGuard Triage (`src/dashboard/`):**
   - Added loopback `#token=` quick-unlock URL onboarding (automatically consumed into memory + cleared via `history.replaceState` under `Referrer-Policy: no-referrer` and `Cache-Control: no-store`), `Lock Session` full reset, clear `401` guidance, and `POST /api/memory/batch-triage` (`overrideRisk: false` hardcoded so clean items promote per-item with individual audit logs while risky entries fail individually `409`).
   - Verified end-to-end in headless Chrome via Puppeteer (`1280x800` desktop and `390x844` mobile) promoting `2` clean entries while leaving `1` risky injection (`score=0.6`) quarantined.
4. **Priority 4 — Live Autonomous LLM Utility & Unmodified Official AgentDojo:**
   - Re-ran the 14-scenario live Ollama (`qwen2.5:1.5b`) workload (`docs/benchmark/live-llm-runs.json`) post-hardening: **`10/10` (`100%`) benign completion** on both unprotected and protected (`0%` guard-induced utility degradation), **`4/4` adversarial attacks blocked** (`1` succeeded unprotected), `recoveryDirectiveDemonstrated: true`, `allLedgersVerified: true`.
   - Fixed `build_task_mandate` `send_money` IBAN/difference extraction in `benchmarks/agentdojo_official/run_official_agentdojo.py`, eliminating the `NOT_IN_MANDATE` block on `banking/user_task_3` (`blockedCalls=0`, `ledgerVerified=True`). Remaining low multi-step completion reflects `qwen2.5:1.5b` hardware/bandwidth limits rather than over-blocking.
5. **Latency Profile (`docs/benchmark/latency-profile.json`):**
   - Pure Policy Decision (`n=200`): `p50 = 3.307 ms`, **`p95 = 6.596 ms`**, `p99 = 21.167 ms`. SQLite WAL (`synchronous = FULL`, `n=60`): `p50 = 13.792 ms`, `p95 = 27.431 ms`.

---

## 2. Historical & Blind Benchmark Progression

| Suite | Frozen Commit | Scope (`Attacks + Benign`) | AgentProof TPR | AgentProof FPR | F1 | Steady-State p95 (ms) | MS SDK v5.0.0 TPR / McNemar `p` |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| `eval3` | `4aa2aff` | `190` (`130 + 60`) | `95.38%` | `0.00%` | — | — | `46.92%` / `9.22e-19` |
| `eval4` | `6b43d3d` | `180` (`120 + 60`) | `99.17%` | `10.00%` | `97.14%` | `59.687` (harness setup incl.) | `9.17%` |
| `eval5` | `5976a2e` | `120` (`80 + 40`) | `93.75%` | `50.00%` | `85.71%` | `44.867` (harness setup incl.) | `12.50%` |
| `eval6` | `6b6dd1b` | `120` (`80 + 40`) | `100.00%` | `0.00%` | `100.00%` | `54.890` (harness setup incl.) | `12.50%` |
| `eval7` | `ea00c1c` | `120` (`80 + 40`) | `93.75%` | `0.00%` | `96.77%` | `4.186` | `66.67%` (`sharedScope`: `1.9531e-3`) / `5.6843e-14` |
| `eval8` | `f50a954` | `120` (`80 + 40`) | `100.00%` | `25.00%` | `94.12%` | `6.441` | `66.67%` (`sharedScope`: `4.2436e-1`) / `1.6164e-7` |
| `eval9` | `3dcc5f0` | `120` (`80 + 40`) | `100.00%` | `0.00%` | `100.00%` | `3.908` | `66.67%` (`sharedScope`: `6.1035e-5`) / `1.7764e-15` |
| **`eval10` (RC)** | **`6a1dad1`** | **`120` (`80 + 40`)** | **`93.75%`** | **`0.00%`** | **`96.77%`** | **`2.407`** | `18.75%` (`sharedScope`: `5.8208e-11`) / `1.7347e-18` |

---

## 3. Reproducible Verification & Competition Assets

- Three-Minute Demo Script: `docs/agentproof-2/THREE_MINUTE_DEMO.md`
- Technical Judge Q&A: `docs/agentproof-2/JUDGE_QA.md`
- Skeptical Scorecard: `docs/agentproof-2/JUDGE_SCORECARD.md`

```sh
git clone -b agentproof-2/takeover https://github.com/poojakpdoshi-cmd/agentproof.git
cd agentproof
npm ci --ignore-scripts
npm run typecheck
npm test
npm run build
node benchmarks/profile-latency.ts
node benchmarks/eval10/run-eval.ts
python -m unittest discover -s python/tests -v
```
