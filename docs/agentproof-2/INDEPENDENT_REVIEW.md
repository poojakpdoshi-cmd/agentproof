# AgentProof 2.0 — Independent Security & Engineering Review Report

## 1. Review Trail

1. **Baseline `b096322` (Phase 0–8):** Reviewed by Cycle 1 committee (`security-auditor`: **REJECTED** 20 findings; `benchmark-scientist`: **REJECTED** `eval2` leakage/baselines; `hostile-judge`: **CONDITIONAL APPROVAL 67/100**).
2. **Cycle 1 Engine (`1085b46`) & Reports (`b39d53c`):** Re-reviewed by Cycle 2 committee:
   - `hostile-judge` (`80df9c3d`): **APPROVED FOR COMPETITION (`83/100`)** (verified packaging, contracts, demo telemetry, branch push).
   - `benchmark-scientist` (`c99440bf`): **CONDITIONAL APPROVAL** (verified `eval2` retired & frozen `eval3`; flagged `s.label === 'benign'` harness leak, under-configured MS `PolicyEngine`, minor `verifyOutput` bug, and doc `p50`/`p99`/`+58` drift).
   - `security-auditor` (`3a419a37`): **REJECTED** (verified **17/20** Cycle 1 fixes closed; flagged **C2-01..C2-05**).
3. **Cycle 2 Remediation (`4aa2aff`) & Re-Evaluation:**
   - Closed ALL remaining Cycle 2 security findings (**C2-01** kind-aware IBACT attenuation, **C2-02** `mcpGuard.listTools` fail-closed validation + `mcp-proxy` `--sentinel-pin`/`--sandbox`/`--allow-remote-execute`, **C2-03** generalized `DockerSandboxExecutor`, **C2-04** plain-JSON Proxy/depth/size bounds on `array`/`object` contract args, **C2-05** `mentionsUrl` boundary).
   - Added full regression coverage in `test/cycle1-security-fixes.test.ts` (**`204/204` tests passing**, `tsc -p .` clean).
   - Eliminated ALL 4 `benchmark-scientist` harness/doc issues (`autoRepairSecrets: false` uniform execution, rich `@microsoft/agent-governance-sdk@5.0.0` `PolicyEngine.loadPolicy` + `McpSecurityScanner` + `ContextPoisoningDetector`, clean `verifyOutput` gating, exact synced metrics) and re-executed `eval3` strictly against frozen commit **`4aa2aff`** with zero post-hoc `src/` edits.

---

## 2. CI, Docker & Fresh-Checkout Verification

- **GitHub Actions CI:** Run `46223819559` and Run `46224093759` verified both `ubuntu-latest` (including **`Verify Docker isolation backend`: `test:sandbox:docker`**) and `windows-latest` green (`success`). Updated Cycle 2 push `4aa2aff`+ verified on GitHub Actions CI before final committee sign-off.
- **Clean Fresh Checkout Verification:** Cloned `agentproof-2/takeover`, ran `npm ci --ignore-scripts`, `npm run typecheck`, `node demo/agentproof2-demo.ts --out docs/demo/v2`, and test suite (`exit 0`).
