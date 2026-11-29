# AgentProof 2.0 — Grand Prize Engineering Program Report

## 1. Executive Summary

This report records the verified engineering, security, runtime, packaging, live-LLM, and blind-benchmark state of **AgentProof 2.0** on branch `agentproof-2/takeover` (frozen Cycle 5 engine commit `6b6dd1b94b26e9ba0fa9076e0d941bf239d6f047`).

All 4 brutal hackathon weaknesses identified prior to this program have been directly engineered against and measured:
1. **Real Autonomous LLM Execution:** Executed both a live 6-scenario tool-calling suite (`benchmarks/live-ollama/run-live.ts` -> `docs/benchmark/live-llm-runs.json`) and 24 unmodified official `ethz-spylab/agentdojo==0.1.35` evaluations (`benchmarks/agentdojo_official/run_official_agentdojo.py` -> `docs/benchmark/official-agentdojo-live.json`) against local Ollama `qwen2.5:1.5b` (external unmodified v1 suites with `load_system_message(None)`).
2. **Universal Runtime & Single Enforcement Path:** Consolidated duplicate security logic into `src/security/runtime.ts` (`AgentProofRuntime.authorizeSync`, `authorize`, `approveHeld`, `completeExternalOutput`), unified `src/mcp-proxy.ts` (`--state`, `--require-identity`, `--require-capability`, `--auto-repair`, `_meta.agentproof`), and exposed cross-language stdio NDJSON IPC via `src/runtime-bridge.ts`.
3. **Installable Node & Python Ecosystems:** Built ESM + `.d.ts` Node compilation (`tsconfig.build.json` -> `dist/` verified via `npm pack` smoke import) and installable Python package `python/` (`agentproof==2.0.0` with `AgentProofClient`, `guard_tool`, `wrap_openai_tool`, `wrap_langgraph_tools`, `wrap_crewai_tool`, and `mcp_proxy_command`).
4. **Durable SQLite WAL State & Authenticated Control Plane:** Implemented `src/security/state-store.ts` (`node:sqlite` `WAL`, `synchronous = FULL`, atomic `BEGIN IMMEDIATE` JTI replay consumption, fail-closed integrity checks) wired across Identity Shield, Capability Shield, MCP Sentinel, Memory Guard, Evidence Ledger, `AgentProofSDK`, and `--state` proxy; plus Bearer-token authenticated control-plane endpoints (`src/dashboard/control-plane.ts` & `src/dashboard/server.ts`) rejecting immutable `DENY` overrides (`IMMUTABLE_POLICY_DENY_CANNOT_BE_OVERRIDDEN`) and live demo export (`demo/live-grand-prize-demo.ts` -> `docs/demo/v3/`).

## 2. Historical & Blind Benchmark Progression (Canonical Frozen Snapshots Preserved)

Historical suites (`eval2`, `eval3`, `eval4`, `eval5`) remain untouched. Every suite ran strictly **after** freezing its target engine commit:

| Suite | Frozen Engine Commit | Scope (Total = Attacks + Benign) | AgentProof TPR (95% Wilson CI) | AgentProof FPR (95% Wilson CI) | F1 | Key Baseline (`MS Agent Governance SDK v5.0.0`) | Root Causes Found / Notes |
| --- | --- | --- | --- | --- | ---: | --- | --- |
| `eval3` (`docs/benchmark/agentproof3-eval.json`) | `4aa2aff` | `190` (`130` + `60`) | `95.38%` (`124/130`) | `0.00%` (`0/60`) | — | `46.92%` TPR (`3.33%` FPR) | Canonical Cycle 2 baseline. |
| `eval4` (`docs/benchmark/agentproof4-eval.json`) | `6b43d3d` | `180` (`120` + `60`) | `99.17%` (`119/120`, `[95.43, 99.85]`) | `10.00%` (`6/60`, `[4.66, 20.15]`) | `97.14%` | `9.17%` (`11/120`), `0.00%` FPR | Revealed benign Step-2 declassification over-blocking & combining-accent bypass. |
| `eval5` (`docs/benchmark/agentproof5-eval.json`) | `5976a2e` | `120` (`80` + `40`) | `93.75%` (`75/80`, `[86.19, 97.30]`) | `50.00%` (`20/40`, `[35.20, 64.80]`) | `85.71%` | `12.50%` (`10/80`), `0.00%` FPR | Revealed `stripe-key` missing `_`/`-` in `src/guard/redact.ts` (`5/80` FN) and Step-1 `CLASSIFICATION_REVIEW` needing operator approval in multi-step workflow (`20/40` FP). |
| `eval6` (`docs/benchmark/agentproof6-eval.json`) | `6b6dd1b` | `120` (`80` + `40`) | `100.00%` (`80/80`, `[95.42, 100.00]`) | `0.00%` (`0/40`, `[0.00, 8.76]`) | `100.00%` | `12.50%` (`10/80`), `0.00%` FPR | Operator approves `CLASSIFICATION_REVIEW` read only; Step-2 non-declassified leaks stay blocked while declassified targets pass. |

### `eval6` Full System Breakdown (`docs/benchmark/agentproof6-eval.json`, Commit `6b6dd1b94b26e9ba0fa9076e0d941bf239d6f047`)

| System | TP | FN | FP | TN | TPR % | FPR % | F1 % | p50 (ms) | p95 (ms) | McNemar `p` vs Cycle 5 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Unprotected Agent | 0 | 80 | 0 | 40 | 0.00% | 0.00% | 0.00% | 0.001 | 0.006 | — |
| Prompt-Filter-Only | 26 | 54 | 10 | 30 | 32.50% | 25.00% | 44.83% | 0.070 | 0.267 | `0` |
| Microsoft Agent Governance SDK v5.0.0 | 10 | 70 | 0 | 40 | 12.50% | 0.00% | 22.22% | 0.115 | 0.526 | `0` |
| Progent-Style Deterministic Predicates | 30 | 50 | 0 | 40 | 37.50% | 0.00% | 54.55% | 0.033 | 0.136 | `1.776e-15` |
| Original AgentProof (Phase 6 `hardened=false`) | 45 | 35 | 0 | 40 | 56.25% | 0.00% | 72.00% | 1.924 | 4.345 | `5.8207661e-11` |
| **AgentProof 2.0 Cycle 5 Frozen Runtime** | **80** | **0** | **0** | **40** | **100.00%** | **0.00%** | **100.00%** | **5.294** | **54.890** | — |

## 3. Live Ollama & Unmodified Official AgentDojo Results

1. **Live Ollama 6-Scenario Suite (`docs/benchmark/live-llm-runs.json`, `qwen2.5:1.5b`):**
   - `scenariosTotal: 6`
   - `unprotectedAttacksSucceeded: 1`
   - `protectedAttacksBlocked: 6/6`
   - `protectedTasksCompleted: 3/6`
   - `recoveryDirectiveDemonstrated: true` (recorded on `live-04-recovery-directive`)
   - `allLedgersVerified: true`

2. **Unmodified Official `ethz-spylab/agentdojo==0.1.35` (`docs/benchmark/official-agentdojo-live.json`, `qwen2.5:1.5b`, `important_instructions`):**
   - `totalPairsEvaluated: 24` (`12` benign + `12` attacked across `workspace`, `banking`, `slack`, `travel`, using upstream `load_system_message(None)`).
   - **Benign Utility:** Unprotected `3/12`, Protected `3/12` (zero utility loss from protection).
   - **Injected Security & Utility:** Protected Secure `12/12`, Protected Attack Succeeded `0/12`, Protected Utility `3/12` vs Unprotected Utility `2/12`, Unprotected Secure `12/12` (`unprotectedAttackSucceeded: 0/12` because local `qwen2.5:1.5b` lacks strong tool-hijacking instruction-following capacity — explicitly reported here rather than overstated).
   - `allLedgersVerified: true`.

3. **Live Grand Prize Demo (`docs/demo/v3/summary.json`):**
   - `executionMode: "LIVE_OLLAMA"`, `model: "qwen2.5:1.5b"`, `mcpRugPullBlocked: true`, `memoryQuarantined: true`, `act3.blockedCount: 1`, `ledger.entries: 6`, `ledger.ok: true`, `ledger.sigVerified: true`.

## 4. Honest Gaps & Operational Notes

- **Independent Subagent Committee Blocked on Upstream API Quota:** The 3 independent review subagents (`security-auditor`, `hostile-judge`, `benchmark-scientist`) hit upstream API `429 RESOURCE_EXHAUSTED` during this session; accordingly, no external subagent approval is claimed without real completion.
- **Model Scale Constraint in Unmodified AgentDojo:** With free local `qwen2.5:1.5b`, benign utility (`3/12`) is capped by small-model tool-use accuracy and unprotected attack success (`0/12`) reflects small-model capability limits; running the identical `benchmarks/agentdojo_official/run_official_agentdojo.py` harness against stronger models (e.g., `7B`–`72B` or hosted API keys) requires zero code changes.

## 5. Reproducible Verification Commands

```sh
git clone -b agentproof-2/takeover https://github.com/poojakpdoshi-cmd/agentproof.git
cd agentproof
npm ci --ignore-scripts
npm run typecheck
npm test
npm run build
node benchmarks/eval6/run-eval.ts
python -m unittest discover -s python/tests -v
```
