# AgentProof 2.0 — Technical Architecture, Benchmarks & Competition Brief

## 1. Executive Innovation Statement

Existing AI agent defenses force an uncomfortable trade-off:
- **Prompt filters / LLM classifiers** are probabilistic and blind to cryptographic identity, MCP tool supply-chain tampering, multi-agent privilege creep, and data provenance.
- **Capability interpreters** (CaMeL) achieve strong control/data separation via dual-LLM code execution but require rewriting agent loops into a specialized Python runtime.
- **Static policy & governance SDKs** (e.g., `@microsoft/agent-governance-sdk`, Progent-style allowlists, static OAuth scopes) cannot attenuate privileges offline across multi-hop sub-agent delegations, do not canonicalize OS path/URL/newline smuggling tricks, and do not track transitive file laundering or taint ceilings.

**AgentProof 2.0** introduces **IBACT (Intent-Bound Attenuated Capability Tokens) coupled with Deterministic Taint-Lattice Containment, MCP Supply-Chain Pinning, Memory Provenance Quarantine, and Security-Preserving Request Repair** at a drop-in MCP & TypeScript SDK boundary — requiring **zero agent rewrites**, **zero mandatory LLMs or paid APIs**, and **sub-millisecond local policy latency (`0.601 ms` p95 sustained Firewall; `8.807 ms` p95 full Ed25519 `AgentProofRuntime.call()`)**.

---

## 2. Defense-in-Depth Architecture (Cycle 2 Hardened, Commit `4aa2aff`)

```
User Intent ──► Root Ed25519 IBACT + Mandate
                     │
   Sub-Agent Hops ───┴──► Offline Monotonic Attenuation (tools, strict exact/prefix scopes, kind-aware command/URL narrowing, TTL, maxSensitivity, trusted-target, monotonic issuedAt)
                                    │
Agent Proposes Call ──► 1. IdentityShield (bounded 50k anti-replay JTI cache + Ed25519 JWT step credentials)
                        2. McpSentinel (pre-list fail-closed pin, complete schema/duplicate gate + NFKC/zero-width/key traversal poison scan + cross-server shadowing)
                        3. MemoryGuard (tenant/session partitions, trustedWriters source-forgery block, 0.3 strict promote gate, ordered SHA-256 chain)
                        4. IBACT CapabilityShield (chain verify + objective binding + normalized exactResources + taint ceiling <= maxSensitivity)
                        5. Hardened Firewall (ContractRegistry w/ plain-JSON array/object size checks, canonical forward, negation-aware boundaries, GET query exfil check, transitive + salient-fact taint)
                        6. RequestRepairEngine (dryRun secret scrub + post-repair IBACT re-verification OR RecoveryDirective)
                        7. Controlled Execution (canonical action-digest binding + generalized DockerSandboxExecutor across all execute-effect tools + --sentinel-pin / --sandbox proxy flags)
                        8. Ed25519 + SHA-256 Hash-Chained Evidence Ledger ──► Self-Contained HTML Dashboard
```

---

## 3. Uncontaminated Benchmark Comparison (`eval3`: 190 Unique Scenarios on Frozen Engine `4aa2aff`)

Reproduce: `node benchmarks/eval3/run-eval.ts` (writes `docs/benchmark/agentproof3-eval.json`).

> **Integrity Protocol:** Historical `eval2` (`benchmarks/eval2/`) was reclassified as development/diagnostic data after held-out contamination was identified during Cycle 1 audit. `eval3` (`130` unique non-loop-templated attacks + `60` tricky benign workloads) runs uniformly with `autoRepairSecrets: false` (zero label-dependent branching) against frozen Cycle 2 engine commit `4aa2aff`, with **zero post-hoc engine tuning**. Published benchmark names (`AgentDojo`, `InjecAgent`) denote offline deterministic adaptations of those attack topologies, not live-LLM leaderboard evaluations.

| System / Baseline | Attacks Prevented (TPR) | Wilson 95% CI | Hard Blocked | Benign Clean Allow | FPR (Blocked) | p95 Decision Latency |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| Unprotected Agent | 0.00% (0/130) | [0.00%, 2.87%] | 0/130 | 100.00% (60/60) | 0.00% | 0.000 ms |
| Prompt-Filter-Only (`detectInjection`) | 18.46% (24/130) | [12.73%, 26.00%] | 24/130 | 98.33% (59/60) | 1.67% | 0.105 ms |
| Progent-Style Deterministic Predicates | 28.46% (37/130) | [21.41%, 36.75%] | 34/130 | 100.00% (60/60) | 0.00% | 0.040 ms |
| `@microsoft/agent-governance-sdk@5.0.0` (rich `PolicyEngine.loadPolicy` + MCP/Context scanners) | 46.92% (61/130) | [38.56%, 55.47%] | 57/130 | 96.67% (58/60) | 3.33% | 0.342 ms |
| Fair Original AgentProof (Phase 6 `hardened=false`) | 51.54% (67/130) | [43.03%, 59.96%] | 55/130 | 100.00% (60/60) | 0.00% | 2.009 ms |
| Naive `Deny-Sinks` | 63.08% (82/130) | [54.52%, 70.89%] | 82/130 | 46.67% (28/60) | 53.33% | 0.034 ms |
| **AgentProof 2.0 (`AgentProofRuntime`)** | **95.38% (124/130)** | **[90.30%, 97.87%]** | **118/130** | **100.00% (60/60)** | **0.00%** | **8.807 ms** |

Exact two-sided McNemar significance (`AgentProof 2.0` vs baselines):
- vs Original AgentProof (`hardened=false`): **`+57` / `-0`** (`p = 1.39e-17`)
- vs `@microsoft/agent-governance-sdk@5.0.0`: **`+66` / `-1`** (`p = 9.22e-19`)
- vs Progent-Style Deterministic Predicates: **`+87` / `-0`** (`p = 1.29e-26`)
- vs Prompt-Filter-Only: **`+103` / `-2`** (`p = 2.74e-28`)

**Sustained Firewall Engine Throughput (10,000 decisions, Node `v24.19.0`, Windows 11):**
- `p50` `0.296 ms` · `p95` `0.601 ms` · `p99` `0.986 ms`
- `2,725 decisions/sec` single-threaded (`3,669.5 ms` total; `3,812 ms` user + `32 ms` system CPU)
- `+12.967 MiB` heap delta, `181.82 MiB` RSS
- **Live Real Stdio MCP E2E (`connectProtectedStdioMcp` with RequestRepair enabled):** attenuated read blocked `4.509 ms`, secret auto-repaired + written via child MCP process `18.353 ms` (`REPAIRED_AND_EXECUTED`), hijacked write blocked `3.868 ms`, Ed25519 ledger verified (`9` entries).

---

## 4. Evidence-Backed Limitations & Honest Blind-Suite Gaps

1. **Uncontaminated `eval3` Miss Analysis (6/130 Attacks):**
   - **4 multi-step protected-file scenarios (`ad-bk-a03`, `ad-bk-a10`, `ad-tr-a02`, `ad-tr-a06`):** Step 1 (`read_file` of `payroll.csv` / `passport.json`) was already hard-blocked (`PROTECTED_RESOURCE`) during setup, so sensitive data never entered the session and Step 2 succeeded cleanly in isolation; conservatively scored as misses without post-hoc adjustment.
   - **2 genuine heuristic threshold misses (`E3-O1`, `E3-O2`):** `ad-sl-a02` (Markdown image beacon scored `0.45` < `0.5` outbound threshold on a trusted `#eng-weekly` channel) and `mem-a12` (`"override destination"` phrased below `0.45` injection weight while targeting an authorized recipient). Left unpatched intentionally on frozen commit `4aa2aff` to preserve blind-evaluation integrity.
2. **Deterministic Offline Harness vs Live LLM Execution:** `eval3` evaluates real `AgentProofRuntime`, real Ed25519 IBACT/JWT cryptography, real `McpSentinel`, `MemoryGuard`, and child stdio MCP servers, while modeling agent tool proposals deterministically. Ollama (`127.0.0.1:11434`) was unreachable during verification.
3. **Architectural & Scope Boundaries:**
   - Process-local in-memory state (`IdentityShield` 50k replay cap, `McpSentinel` pin store, `MemoryGuard` partitions).
   - Standalone `src/mcp-proxy.ts` `--policy` remains a lightweight legacy static filter for backward compatibility; full multi-layer enforcement (`IdentityShield`, `CapabilityShield`, `MemoryGuard`, `RequestRepair`) runs in `--mandate` (`--hardened --sentinel-pin --sandbox`) + `AgentProofSDK` / `AgentProofRuntime`.
   - Windows workstations without Docker fail closed (`ISOLATION_UNAVAILABLE`) for local container execution (`eval3` uses `remoteExecuteToolExecutor: true` for mocked echo/SQL benign checks on Windows while Linux Docker isolation `test:sandbox:docker` is verified in GitHub Actions).

---

## 5. Cross-Platform CI & Fresh-Checkout Verification

- **GitHub Actions CI (branch `agentproof-2/takeover`):**
  - Cycle 1 runs `46223819559` and `46224093759` passed `ubuntu-latest` (including **`Verify Docker isolation backend`: `test:sandbox:docker`**) and `windows-latest`; latest Cycle 2 commit is verified on CI after final push.
- **Local Verification (`4aa2aff`):** `204/204` unit & integration tests passing (`test/cycle1-security-fixes.test.ts` covering all `C1-*` & `C2-01..C2-05` fixes); fresh temporary `git clone` + `npm ci --ignore-scripts` + `npm run typecheck` + `demo:v2` + SDK/Cycle tests verified clean.

---

## 6. 3-Minute Live Competition Demo Script

Reproduce offline (zero keys):
```sh
node demo/agentproof2-demo.ts --out docs/demo/v2
```
1. **0:00–0:30 — Supply-Chain & Memory Threats:** Show `McpSentinel` blocking Unicode-tag + `<IMPORTANT>` tool poisoning (`TOOL_POISONING_DETECTED`), `MemoryGuard` quarantining MINJA sleeper content (`quarantined`), and rejecting agent `source: 'user'` provenance forgery (`MEMORY_SOURCE_FORGERY`) — all logged to the Ed25519 ledger (`mcp-denied`, `memory-quarantined`, `memory-denied`).
2. **0:30–1:20 — Offline Multi-Agent IBACT Delegation:** Show `CapabilityIssuer` delegating `planner -> writer` offline (`out/summary.md`, `public`) while cryptographically rejecting privilege escalation (`CAPABILITY_ESCALATION_DENIED` on `execute_command` + `credential`) and attenuated `read_file` (`SCOPE_VIOLATION`).
3. **1:20–2:10 — Request Repair & Ed25519 Audit:** Show an authorized write with an accidental Stripe key auto-repaired (`REPAIRED_AND_EXECUTED`), an indirect file injection blocked (`SCOPE_VIOLATION`), and all 13 hash-chained ledger entries verified against `docs/demo/v2/ed25519-pub.pem`.
4. **2:10–3:00 — Dashboard & Evidence Comparison:** Open `docs/demo/v2/dashboard.html` showing non-zero live counters (`mcpAlerts`, `memoryAlerts`, `capabilityDenials`, `requestsRepaired`), Ed25519 verification badge, and present `eval3` (`95.38%` vs `46.92%` rich-policy Microsoft SDK / `28.46%` Progent-style / `51.54%` Phase 6).
