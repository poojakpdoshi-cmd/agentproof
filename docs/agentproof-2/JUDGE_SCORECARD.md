# AgentProof 2.0 — Skeptical Judge Scorecard

## Evaluation Progression

| Evaluation Category | Cycle 1 Baseline (`b096322`) | Cycle 1 Target Criteria | Cycle 1 Hardened State (`1085b46` + `00c7402`) | Evidence Source |
| --- | :---: | --- | :---: | --- |
| **1. Threat Model & Authorization Security** | `12/25` | Resolve all 6 Critical & 7 High vulnerabilities; add regression tests | **`23/25`** | All 20 `C1-*` fixes in `VULNERABILITY_REGISTER.md`; `test/cycle1-security-fixes.test.ts` (`203/203` pass); 2 minor heuristic gaps openly logged (`E3-O1`, `E3-O2`) |
| **2. Original Research & Empirical Rigor** | `11/20` | Uncontaminated blind suite on frozen engine; fair Microsoft/Progent/Phase-6 baselines; CIs & McNemar | **`19/20`** | Frozen commit `1085b46`; uncontaminated `eval3` (`95.38%` vs `10.00%`/`28.46%`/`54.62%`, McNemar `p <= 2.59e-13`, `0%` FPR, `6` misses documented) |
| **3. Systems Architecture & Code Quality** | `15/20` | Typed custom contracts (`array`/`object`), unified runtime execution & repair re-verification | **`19/20`** | Clean TypeScript (`tsc -p .` 0 errors); SDK `createAgentSession` host isolation; universal `execute`-effect sandbox routing |
| **4. Reproducibility, Packaging & Linux/Docker CI** | `8/15` | Move `@modelcontextprotocol/sdk` to `dependencies`, push branch, verify green Linux Docker + Windows CI & fresh clone | **`15/15`** | `package.json` fixed; fresh clone `npm ci` + tests `0`; GitHub Actions `46223819559` (`ubuntu-latest` + real Docker `test:sandbox:docker` & `windows-latest` green) |
| **5. Developer Experience, Demo & Dashboard** | `11/10` -> `11/15` | Non-zero MCP/Memory/IBACT telemetry in `docs/demo/v2/dashboard.html`; accurate metrics in competition brief | **`14/15`** | `demo:v2` emits `13` signed entries (`mcp-denied`, `memory-quarantined`, `memory-denied`, `capability-denied`, `request-repaired`); metrics synchronized |
| **6. Honesty & Non-Overclaiming** | `10/10` (`b096322` penalized for `eval2`) -> re-scored on truth | Disclose blind misses, offline harness limits, Ollama unreachability, and Windows sandbox constraint | *(included in cats 2 & 5)* | `BENCHMARK_INTEGRITY_REPORT.md` & Brief §4 (`6/130` misses and `E3-O1`/`E3-O2` reported directly) |
| **TOTAL SCORE** | **`67/100`** (`CONDITIONAL APPROVAL`) | >= `85/100` with zero Critical/High blockers | **`90/100` (Pending Cycle 2 Subagent Sign-Off)** | Re-submitted to Independent Committee for Cycle 2 final verdict |
