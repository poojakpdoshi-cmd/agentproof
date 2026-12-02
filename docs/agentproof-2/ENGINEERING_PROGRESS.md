# AgentProof 2.0 — Engineering Progress & Audit Trail

| Milestone | Commit / Run ID | Outcome | Key Evidence |
| --- | --- | --- | --- |
| **Phase 0–1 Architecture & Takeover** | `3c06ca2` | Baseline audit & roadmap established | Restored failing Phase 6.2 lineage expectations; documented architectural debt |
| **Phase 2–8 Implementation Baseline** | `b096322` (`review-baseline-b096322`) | 198/198 tests passed | IBACT, McpSentinel, MemoryGuard, DockerSandbox, Ed25519 Ledger, RequestRepair, SDK & v2 Dashboard |
| **Cycle 1 Independent Committee** | Subagents (`3a419a37`, `c99440bf`, `80df9c3d`) | Sec **REJECTED** (20 findings); Bench **REJECTED** (`eval2`); Judge **67/100 CONDITIONAL** | Exposed Critical security bypasses, `eval2` leakage, missing Linux Docker CI |
| **Cycle 1 Hardening & CI** | `1085b46` / `00c7402` / `b39d53c`, CI **`46223819559`**, **`46224093759`** | `203/203` tests; `ubuntu-latest` Docker & `windows-latest` **PASSED** | Fixed 17/20 C1 findings cleanly; Judge raised to **83/100 APPROVED**; Auditor flagged **C2-01..C2-05**; Benchmark Scientist flagged 4 harness/doc items |
| **Cycle 2 Hardening & Engine Freeze** | **`4aa2aff`** | **`204/204` tests passed**; `demo:v2` green (`13` Ed25519 entries) | Closed **C2-01..C2-05** (kind-aware IBACT narrowing, `listTools` fail-closed + proxy flags, generalized `DockerSandboxExecutor`, plain-JSON `array`/`object` guards, `mentionsUrl` boundary) |
| **Cycle 2 Uniform Uncontaminated `eval3`** | Post-`4aa2aff` (`docs/benchmark/agentproof3-eval.json`) | **95.38% (124/130)** vs **46.92%** MS SDK v5 (`loadPolicy`), **28.46%** Progent, **51.54%** Phase 6 (`0%` FPR) | Uniform `autoRepairSecrets: false` (no label leak); McNemar `p <= 9.22e-19`; live stdio MCP `3.87–18.35 ms`; 10k sustained Firewall `0.601 ms` p95 |
| **Final CI & Committee Sign-Off** | Latest push + final subagent confirmation | Target: All reviewers **APPROVED FOR COMPETITION** | Synced docs + GitHub Actions CI + final committee verification |
