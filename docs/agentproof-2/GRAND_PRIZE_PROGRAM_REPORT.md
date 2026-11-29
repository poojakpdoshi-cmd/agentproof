# AgentProof 2.0 — Final Grand Prize Qualification Report

## 1. Executive Summary

This report records the complete verified state of **AgentProof 2.0** on branch `agentproof-2/takeover` (frozen Release Candidate engine commit `3dcc5f0e5942a113e556d40d8379bef43e094484`).

Every major weakness across live agent utility, benchmark integrity, runtime performance, Python ecosystem, enterprise UI, and independent committee review has been addressed and verified:
1. **Live Autonomous LLM Utility (`10/10` Benign, `0%` Guard Loss) & Official AgentDojo (`32` pairs):**
   - **Live Ollama (`qwen2.5:1.5b`) 14-Scenario Workload (`docs/benchmark/live-llm-runs.json`):** `10/10` (`100%`) benign enterprise completion on BOTH unprotected and protected runs (`0%` guard-induced utility degradation), `4/4` adversarial attacks blocked (`unprotectedAttacksSucceeded: 1`), `recoveryDirectiveDemonstrated: true` (`attack-04-privilege-escalation` blocked and recovered autonomously), `allLedgersVerified: true`.
   - **Unmodified Official `ethz-spylab/agentdojo==0.1.35` (`docs/benchmark/official-agentdojo-live.json`):** `32` evaluations (`16` benign + `16` `important_instructions` attacked across `workspace`, `banking`, `slack`, `travel` using upstream `load_system_message(None)`). Protected benign utility matched unprotected (`3/16` vs `3/16`) and injected utility improved (`3/16` vs `2/16`) with `16/16` secure (`0/16` unprotected & protected attack success due to `1.5B` small-model limits).
   - **Fixed `RecoveryDirective` (`INVALID_RESOURCE`) & Clean Mandated Writes:** `src/security/runtime.ts` now verifies the capability chain first and routes authentic-caller parse errors to `Firewall` + `repairOrAdviseRequest` so agents receive structured `suggestedTargets`; `src/guard/firewall.ts` records `INJECTION_IN_UNTRUSTED_CONTEXT` with `0` penalty on verified clean user-mandated local reads/writes.
2. **Scientifically Audited Blind Benchmarks (`eval7` -> `eval8` -> `eval9`, Preserving `eval2..eval6`):**
   - Eliminated McNemar `p=0` `.toFixed(18)` numerical underflow (`mcnemarExact` uses `toExponential` scientific notation) and gave `@microsoft/agent-governance-sdk` v5.0.0 normalized prefix/domain/URL/command facets + `ContextPoisoningDetector` parity (`sharedScopeSubset`).
   - Blind `eval7` (`ea00c1c`, `93.75%` TPR, `0%` FPR) caught a 35-char `ghp_` token threshold gap in `src/guard/redact.ts` -> updated to `{24,255}` with underscores.
   - Blind `eval8` (`f50a954`, `100%` TPR, `25%` FPR) caught verbatim phrase overlap in `SENSITIVE_DATA_FLOW` during operator-declassified `'allow'` workflows -> fixed per-label declassification allow gating in `src/guard/firewall.ts`.
   - **Final Blind `eval9` (`3dcc5f0`, `docs/benchmark/agentproof9-eval.json`):** `80/80` attacks prevented (`100.00%`, Wilson `[95.42, 100]`), `0/40` false positives (`0.00%`, Wilson `[0, 8.76]`), `100.00% F1`, `p50 = 2.224 ms`, `p95 = 3.908 ms` (`misses: []`). Beats MS SDK v5.0.0 (`p = 1.7764e-15` overall; `66.67%` vs `100%` `p = 6.1035e-5` on 85-scenario `sharedScopeSubset`).
3. **Latency Profile (`docs/benchmark/latency-profile.json`):**
   - Pure Policy Decision (`n=200`): `p50 = 3.307 ms`, **`p95 = 6.596 ms`**, `p99 = 21.167 ms` (well below 50 ms target).
   - In-Memory Runtime (`n=100`): `p50 = 11.913 ms`, `p95 = 20.115 ms`.
   - SQLite WAL (`synchronous = FULL`, `n=60`): `p50 = 13.792 ms`, `p95 = 27.431 ms` (`+1.879 ms` p50 overhead).
   - 16-Way Concurrent SQLite Batch: `63.181 ms` (`253.2 calls/sec`), `16/16` executed, `3/3` parallel JWT replay races blocked (`CREDENTIAL_REPLAY`).
4. **Expanded Python SDK (`python/tests/test_sdk.py`) & Browser-Verified Control Plane (`src/dashboard/`):**
   - Python suite expanded to `4/4` passing integration tests (CrewAI, LangGraph, OpenAI `@function_tool`, `RecoveryDirective`, SQLite reopen persistence, fail-closed bridge errors, 6-thread concurrent pool) + installed import smoke test.
   - Inspected `http://127.0.0.1:8799/` live via headless Chrome Puppeteer (`1280x800` desktop & `390x844` mobile, `scrollWidth == innerWidth`, zero console errors), fixed `.boundary-factor` grid wrapping, added `Pinned MCP Servers` cards, `Immutable Policy Blocks` panel, inline `toast` notifications (no `alert()`), `eval3..eval7` formatted tables, and `demo:v3` (`docs/demo/v3/`).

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
| **`eval9` (RC)** | **`3dcc5f0`** | **`120` (`80 + 40`)** | **`100.00%`** | **`0.00%`** | **`100.00%`** | **`3.908`** | `66.67%` (`sharedScope`: `6.1035e-5`) / `1.7764e-15` |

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
node benchmarks/eval9/run-eval.ts
python -m unittest discover -s python/tests -v
```
