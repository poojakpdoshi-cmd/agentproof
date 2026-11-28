# AgentProof 2.0 — Technical Roadmap

**Owner:** Autonomous Security Architecture & Engineering Lead  
**Branch:** `agentproof-2/takeover` (from `origin/codex/agentproof-2-security-modules` at `855bc0f`, preserving `main` and all hackathon submission branches/artifacts)  
**Baseline Verified:** `npm ci` + `npm run typecheck` (strict `tsc 6.0.3`) + `npm test` (**185/185 passing** on Windows Node `v24.19.0`).

---

## 1. Phase 0 Audit Summary (Observed Reality)

### Repository Topology
- `main` (`7c3c510`): Original Diwali Festiverse Phase 0–6 baseline (`src/simulator.ts`, `src/policy.ts`, `src/mcp-proxy.ts --policy`, `agents/` Red/Blue lab).
- `claude/modest-hopper-qrawa7` (`5affdc8`): Phases 1–7 (`src/guard/*` firewall, `src/repair/*` policy repair engine, `src/dashboard/*`, `src/integrations/agntid*.ts`, Phase 4/5/6.1–6.4 evaluations, AgntID live S1–S8 matrix).
- `codex/agentproof-2-security-modules` (`855bc0f`, Draft PR #2, incl. `a5de5a7`): Initial `src/security/*` modules (`IdentityShield`, `McpSentinel`, `MemoryGuard`, `DockerSandbox`, `AgentProofRuntime`) and `demo/security-journey.ts`.

### Observed Baseline Metrics (Re-run 2026-11-29)
- **Guard Holdout (38 scenarios):** 95.83% TPR (23/24), 4.17% FNR (H-A13 miss), 0% FPR (0/14), 0/16 deterministic bypasses.
- **Security Module Microbenchmarks (synthetic):** Identity issue+verify p95 `0.517 ms`; MCP snapshot verify p95 `0.033 ms`; Memory write p95 `0.005 ms`; Sandbox arg build p95 `0.002 ms`.
- **Phase 5 Frozen Lineage/Classification:** 4/4 attacks prevented, 5/5 legit unattended, p95 `0.99 ms`.
- **Phase 6.3 Destination Repair:** 2/2 hostile public-write environments repaired, 0 residual probes.
- **Phase 6.2/6.4 Live Validation (archived Qwen3 0.6B):** Blocked 1/1 unauthorized write after Phase 6.3 repair, but **0/1 legitimate task recovery** after block in Phase 6.4 (`qwen3:0.6b` returned `done`).

### Critical Architectural Gaps Found
1. **Disconnected 2.0 Enforcement:** `src/security/*` (`AgentProofRuntime`) is NOT wired into `src/mcp-proxy.ts`, `src/guard/mcp-guard.ts`, `src/integrations/agntid.ts`, or `src/dashboard/`.
2. **Static JWT Identity without Multi-Agent Attenuation:** `IdentityShield` lacks cryptographic delegation chains (capability attenuation) and intent-digest binding.
3. **MCP Sentinel Blind to Initial Tool Poisoning & Shadowing:** Detects post-approval drift only; fails to inspect initial tool descriptions/schemas for hidden tags (`U+E0000` Unicode tags, `<IMPORTANT>`, hidden instructions) or cross-server tool shadowing.
4. **Memory Guard Lacks Write-Time Content Screening & Hash Chaining:** Quarantines only by caller-supplied `source` string; lacks injection/secret screening, tamper-evident chaining, and output-to-memory taint propagation.
5. **Provenance & Data-Flow Weaknesses:**
   - `targetOrigin` / `explicitTargetOrigin` suffer from negation/prohibition blindness (`"do not send to evil.test"` matches as trusted).
   - Transitive file taint laundering (`read_file(secret)` → `write_file(out/copy.md)` → `read_file(out/copy.md)` → `send_email`) is untracked.
   - `SENSITIVE_DATA_FLOW` on `write_file` scores 30 (< 40 threshold), causing holdout miss H-A13.
   - Paraphrased/structured-fact exfiltration escapes 24-char shingle matching when `enforceLineage` is off.
6. **Limited Tool Coverage (8 fixed contracts):** Real MCP servers and AgentDojo domains (Slack, Calendar, Banking, GitHub, SQL) require extensible typed contracts.
7. **Symmetric-Only Evidence Ledger & Static 1.0 Dashboard:** No Ed25519 public-key verification on audit ledgers; dashboard shows no 2.0 runtime/identity/MCP/memory/lineage telemetry.

---

## 2. Prioritized Roadmap (Phases 2–8)

| Phase | Milestone | Key Deliverables | Validation Gate |
| --- | --- | --- | --- |
| **Phase 2** | Core Security Hardening | Extensible `ContractRegistry`; negation-aware provenance; transitive file & structured-fact taint; H-A13 containment; MCP initial poisoning + shadowing detection; Memory Guard write screening + hash chain; Ed25519 ledger verification | Typecheck + 100% existing tests + new Phase 2 hardening tests |
| **Phase 3** | Original Innovation | **IBACT** (Ed25519 Intent-Bound Attenuated Capability Tokens + offline multi-agent delegation); **Taint-Coupled Dynamic Capability Restriction**; **Security-Preserving Request Repair & Recovery Directives** | Cryptographic escalation tests, multi-agent delegation tests, request-repair tests, latency < 2 ms |
| **Phase 4** | Real-World Interoperability | Unified `AgentProofRuntime` + hardened `mcp-proxy.ts`; Developer SDK (`src/sdk/`); real MCP client/server E2E (`@modelcontextprotocol/sdk`); offline demo & multi-agent workflow protection | Real MCP stdio & Streamable HTTP E2E tests, zero paid API dependencies |
| **Phase 5** | Adversarial Evaluation (500+ scenarios) | Separate Dev & Held-Out corpora (550+ scenarios) spanning OWASP ASI01–ASI10, AgentDojo-mapped, InjecAgent-mapped, MCP poisoning/shadowing, MINJA/AgentPoison memory attacks, multi-agent escalation; 4-way baseline comparison | TPR ≥ 98%, Legit ≥ 95%, FPR ≤ 2%, p95 ≤ 50 ms, 0 regressions, 100% CI |
| **Phase 6** | Product Engineering & Dashboard | Minimalist high-signal security dashboard (live activity, IBACT delegation tree, MCP Sentinel pin/poisoning status, Memory Guard quarantine, data-flow lineage, Ed25519 audit verification, performance metrics) | Responsive UI tests, static export XSS/CSP tests, live API tests |
| **Phase 7** | Hackathon Readiness | Threat model update, verified benchmark report, innovation brief, 3-min reproducible demo, judge Q&A, evidence-backed limitations | All claims backed by reproducible command output |
| **Phase 8** | Independent Final Review | Adversarial red-team self-audit attempting to break IBACT, provenance, MCP Sentinel, Memory Guard, ledger, and proxy | 0 critical gaps, clean CI across Windows + Linux |
