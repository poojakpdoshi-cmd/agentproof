# AgentProof 2.0 — Engineering Progress & Audit Trail

| Milestone | Commit / Run ID | Outcome | Key Evidence |
| --- | --- | --- | --- |
| **Phase 0–1 Architecture & Takeover** | `3c06ca2` | Baseline audit & roadmap established | Restored failing Phase 6.2 lineage expectations; documented architectural debt |
| **Phase 2–8 Implementation Baseline** | `b096322` (`review-baseline-b096322`) | 198/198 tests passing locally | Implemented IBACT, McpSentinel, MemoryGuard, DockerSandbox, Ed25519 Ledger, RequestRepair, SDK & v2 Dashboard |
| **Cycle 1 Independent Committee Review** | Subagents (`3a419a37`, `c99440bf`, `80df9c3d`) | Security **REJECTED** (20 findings); Benchmark **REJECTED** (`eval2` leak); Judge **CONDITIONAL (67/100)** | Exposed Critical newline chaining, agent `source:'user'` forgery, `CapabilityShield` fallback, `mcpGuard` pre-list bypass, `eval2` contamination, missing Linux Docker CI |
| **Cycle 1 Hardening & Freeze** | **`1085b46`** | **203/203 tests passing** (incl. `cycle1-security-fixes.test.ts`); `demo:v2` telemetry wired | Fixed all 20 security findings, moved `@modelcontextprotocol/sdk` to `dependencies`, regenerated `docs/demo/v2/` (`13` Ed25519 entries), frozen before `eval3` |
| **Uncontaminated `eval3` Execution** | **`00c7402`** (`docs/benchmark/agentproof3-eval.json`) | **95.38% (124/130)** attacks prevented, **100% (60/60)** benign clean, **0% FPR**, live stdio MCP `3.27–18.22 ms` | Evaluated against `@microsoft/agent-governance-sdk@5.0.0` (`10.00%`), Progent-style (`28.46%`), Fair Original AgentProof (`54.62%`); `src/` untouched (`git diff 1085b46 -- src/ package.json` empty) |
| **Cross-Platform CI & Fresh Clone SRE** | GitHub Actions Run **`46223819559`** | **`ubuntu-latest` (with real Docker `test:sandbox:docker`) & `windows-latest` PASSED** | Also verified clean temporary `git clone` -> `npm ci --ignore-scripts` -> `typecheck` -> `demo:v2` -> SDK/Cycle-1 tests (`exit 0`) |
| **Cycle 2 Final Reports & Re-Review** | Pending current commit + committee re-review | Complete all 7 governance docs & submit to independent subagent committee | Target: `APPROVED FOR COMPETITION` |
