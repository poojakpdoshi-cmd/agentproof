# AgentProof 2.0 — Competition Readiness Checklist

## 1. Release Gate Summary (Frozen Cycle 2 Engine `4aa2aff`)

| Requirement | Status | Verification Evidence |
| --- | --- | --- |
| Zero unresolved Critical/High/Medium vulnerabilities from Cycle 1 & Cycle 2 audits | **READY** | All `C1-*` and `C2-01..C2-05` fixes implemented in `4aa2aff` & covered by `test/cycle1-security-fixes.test.ts` |
| Full automated test suite passes locally & cross-platform | **READY** | `204/204` tests pass cleanly (`npm run typecheck; npm test`), CI `ubuntu-latest` + `windows-latest` green |
| Real Linux Docker container sandbox verified (`--cap-drop=ALL`, `--network=none`) | **READY** | Verified in `ubuntu-latest` CI (`npm run test:sandbox:docker` passed on runs `46223819559` & `46224093759`, re-verified on final push) |
| Uncontaminated blind benchmark executed uniformly on frozen engine (`4aa2aff`) | **READY** | `eval3` (`autoRepairSecrets: false`): `95.38% (124/130)` TPR, `0.00% (0/60)` FPR, McNemar `p <= 9.22e-19` |
| External published SDK comparison (`@microsoft/agent-governance-sdk@5.0.0`) | **READY** | Head-to-head with rich `PolicyEngine.loadPolicy` + `McpSecurityScanner` + `ContextPoisoningDetector`: `95.38%` (0% FPR) vs `46.92%` (3.33% FPR) |
| Live offline demo + signed Ed25519 ledger + interactive dashboard | **READY** | `node demo/agentproof2-demo.ts --out docs/demo/v2` emits `13` verified entries & live boundary counters |
| Clean install from fresh repository checkout | **READY** | Fresh temp clone + `npm ci --ignore-scripts` + `npm run typecheck` + `demo:v2` + SDK/Cycle tests (`exit 0`) |
| Exact doc-to-JSON consistency & honest caveats | **READY** | `6/130` misses (`4` Step-1 blocked + `E3-O1`/`E3-O2`), Ollama unreachability, and local proxy bounds transparently reported |

## 2. Reproducible Verification Commands for Judges

```sh
git clone -b agentproof-2/takeover https://github.com/poojakpdoshi-cmd/agentproof.git
cd agentproof
npm ci --ignore-scripts
npm run typecheck
npm test
node demo/agentproof2-demo.ts --out docs/demo/v2
node src/verify-evidence.ts docs/demo/v2/evidence.jsonl --pubkey docs/demo/v2/ed25519-pub.pem --require-sig
node benchmarks/eval3/run-eval.ts
```
