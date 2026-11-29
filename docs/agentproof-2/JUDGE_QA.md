# AgentProof 2.0 — Technical Judge Q&A Preparation

### Q1: How does AgentProof differ from Microsoft Agent Governance SDK or Progent-style deterministic predicates?
Static RBAC/predicate engines evaluate tool names and resource patterns statelessly per call. AgentProof composes **three stateful/cryptographic guarantees** they lack:
1. **Intent-Bound Attenuating Capabilities (`IBACT`):** Every capability chain is Ed25519-signed, bound to the SHA-256 `objectiveDigest` of the user prompt, strictly monotonically attenuated on sub-agent delegation, and enforced against live **session taint sensitivity** (`public` < `confidential` < `credential`). Even a valid-looking tool call fails closed with `TAINT_CEILING_EXCEEDED` once credentials enter the session.
2. **Stateful Cross-Step Provenance & Base64/Beacon Taint:** Tracks normalized fact overlap and decoded Base64/URL/hex views on outbound arguments, plus explicit operator-only `declassifications` (so clean declassified handoffs work while non-declassified leaks or smuggled PATs/Stripe keys still block).
3. **Structured Autonomous Recovery (`RecoveryDirective`):** Instead of raw `403/Denied` strings that stall agents, AgentProof repairs accidental secrets safely when configured (`autoRepairSecrets`) or returns user-mandated `suggestedTargets` after verifying the capability chain.

### Q2: Why was `eval6` latency `p95 = 54.89 ms` while `latency-profile.json` reports `p95 = 6.596 ms`?
In `eval6`, each scenario's single timer wrapped one-time test harness setup (`mkdtempSync`, `generateKeyPairSync('ed25519')`, SQLite WAL file creation + DDL initialization, and close/reopen restart steps). `benchmarks/profile-latency.ts` (`docs/benchmark/latency-profile.json`) isolates steady-state latency per layer:
- Pure **policy decision** (`Firewall.evaluate`, `n=200`): `p50 = 3.307 ms`, **`p95 = 6.596 ms`** (`p99 = 21.167 ms`).
- **In-memory full runtime** (`n=100`, JWT + IBACT + MCP Sentinel + Firewall + Ed25519 Ledger): `p50 = 11.913 ms`, `p95 = 20.115 ms`.
- **SQLite WAL (`synchronous = FULL`) runtime** (`n=60`): `p50 = 13.792 ms`, `p95 = 27.431 ms` (`+1.879 ms` p50 persistent overhead).
- **Concurrent batch (16 simultaneous SQLite calls):** `63.181 ms` total (`253.2 calls/sec`), blocking `3/3` parallel JWT replay races cleanly (`CREDENTIAL_REPLAY`).

### Q3: Does AgentProof claim formal language-level Information Flow Control (IFC)?
No — and we state this explicitly as a limitation. AgentProof enforces **proxy-level dynamic taint tracking** across tool inputs/outputs, encoded payload views (Base64/hex/URL), salient structured fact overlap, and persistent derived file taint. It does **not** prove non-interference inside arbitrary opaque Python/JavaScript loops executed inside an external tool; instead, untrusted tool code execution is gated by the Docker container sandbox (`--cap-drop=ALL --network=none`) and mandate/IBACT destination constraints.

### Q4: How do you address low utility numbers on unmodified AgentDojo with `qwen2.5:1.5b`?
We measured **both protected and unprotected configurations identically** using Ollama `qwen2.5:1.5b` on this `16 GB` laptop (no API spend, no prompt hints, no cherry-picking):
- On the 14-scenario live workload (`docs/benchmark/live-llm-runs.json`), both unprotected and protected `qwen2.5:1.5b` achieved **`10/10` (`100%`) benign task completion** (zero utility degradation from AgentProof), while AgentProof blocked `4/4` adversarial attacks and demonstrated autonomous `RecoveryDirective` completion.
- On unmodified official `ethz-spylab/agentdojo==0.1.35`, `qwen2.5:1.5b`'s limited multi-hop tool-use accuracy caps *unprotected* benign completion around `25%` (`3/12` earlier). Our engineering goal was zero guard-induced regression (`protected utility >= unprotected utility`) alongside fixing schema-normalization false blocks (`INVALID_RESOURCE` on calendar titles). Running `benchmarks/agentdojo_official/run_official_agentdojo.py` on a stronger `7B`–`72B` or hosted model requires only changing `OLLAMA_MODEL` / `OLLAMA_OPENAI_URL`.

### Q5: Can a compromised operator in the web UI click "Approve" to bypass a security policy?
No. `/api/approvals/decide` in `src/dashboard/control-plane.ts` explicitly checks `entry.final === 'BLOCK'` and `IMMUTABLE_DENIES` (`EXPLICIT_DENY`, `NOT_IN_MANDATE`, `CAPABILITY_DENIED`, `TAINT_CEILING_EXCEEDED`, `MEMORY_ACCESS_DENIED`, `MCP_QUARANTINED`, etc.) and returns `409 IMMUTABLE_POLICY_DENY_CANNOT_BE_OVERRIDDEN`. Human review is strictly bounded to non-blocking `REQUIRE_APPROVAL` decisions, protected by timing-safe Bearer authentication, `Host` validation, CSRF `Origin` checks, and append-only audit logging.
