# AgentProof 2.0 — Consolidated Competition Readiness Report

## 1. Final Release Gate Summary (release candidate `b334103`, benchmark engine freeze `f08ecb8`, on `agentproof-2/enterprise-adoption`)

| Requirement | Status | Verification Evidence |
| --- | --- | --- |
| Generalized outbound DLP across `send`, `egress`, `execute` & custom contracts (closing `eval10` misses) | **READY** | `src/guard/firewall.ts`, `src/guard/classification.ts` (Mod-97 IBAN + recovery seeds + multilingual DLP), `src/guard/risk.ts` (`SENSITIVE_DATA_IN_OUTBOUND`) + regression suite in `test/universal-runtime.test.ts` |
| Full Node, Python & build verification locally and in cross-platform CI | **READY** | `219/219` Node tests, `6/6` Python SDK tests, `tsc -p .` + `tsc -p tsconfig.build.json` passing; CI verified on `ubuntu-latest` + `windows-latest` |
| Linux Docker sandbox verification (`--cap-drop=ALL`, `--network=none`) | **CI-ONLY (PASS)** | Verified on GitHub Actions `ubuntu-latest` CI (`Verify Docker isolation backend`); Docker CLI not installed on local Windows host |
| Fresh uncontaminated blind evaluation strictly post-freeze (`eval11` on `f08ecb8`, `eval2..eval10` preserved) | **READY** | `benchmarks/eval11/run-eval.ts` -> `docs/benchmark/agentproof11-eval.json`: `80/80` (`100.00%` TPR), `38/40` (`5.00%` FPR — 2 shared exact command misses), `98.77%` F1, `p95 = 2.129 ms`, McNemar `p = 2.7105e-20` vs MS SDK v5 |
| Pipelined Python concurrency (`agentproof==2.0.0`) | **READY** | Equivalent 48-call `authorize` benchmark: `8` threads `98.5 ms (487.5 calls/s)` -> `87.2 ms (550.8 calls/s)`, `16` threads `68.1 ms (705.0 calls/s)` with `timeout_seconds` & crash EOF wakeup |
| Authenticated enterprise control plane & batch MemoryGuard triage | **READY** | Loopback `#token=` quick-unlock (`Referrer-Policy: no-referrer`, `history.replaceState`), `Lock Session`, `POST /api/memory/batch-triage` (`overrideRisk: false`), Puppeteer Chrome desktop/mobile verified |
| Live Ollama (`qwen2.5:1.5b`) & unmodified AgentDojo evaluation | **READY** | `demo:v3` ran `LIVE_OLLAMA` (`sigVerified: true`), `live-llm-runs.json` `10/10` benign + `4/4` attacks blocked (`RecoveryDirective` proven); `banking/user_task_3` `blockedCalls=0` with `1.5B` scale limits documented honestly |
| Branch discipline & competition compliance | **READY** | Held strictly on `agentproof-2/enterprise-adoption` (no `main` merge, no npm/PyPI publish, no hackathon registration/submission; Apart Research period restrictions preserved) |

## 2. Clean Installation & Reproduction Commands

```sh
git clone --branch agentproof-2/enterprise-adoption https://github.com/poojakpdoshi-cmd/agentproof.git
cd agentproof
npm ci --ignore-scripts --no-audit --no-fund
npm run typecheck
npm run build
npm test
python -m unittest discover -s python/tests -v
npm run demo:v3
node dist/verify-evidence.js docs/demo/v3/evidence.jsonl --pubkey docs/demo/v3/ledger-ed25519.pub.pem --require-sig
node benchmarks/eval11/run-eval.ts
```
