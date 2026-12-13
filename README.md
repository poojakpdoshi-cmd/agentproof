# AgentProof 2.0

**Intent-aware runtime security platform and egress firewall for AI agent tool calls.** AgentProof sits between LLM agents and their tools (TypeScript/ESM SDK, MCP stdio proxy, pipelined Python SDK for LangGraph / CrewAI / OpenAI Agents SDK, and loopback Control Plane). Every proposed tool call passes deterministically through six runtime enforcement boundaries **before execution**, binds authorization to the canonical action digest, scans outbound transmission payloads independently of prior read provenance, verifies/redacts tool outputs, and logs tamper-evident Ed25519 hash-chained evidence into SQLite WAL + JSONL.

## Architecture Overview

```text
  Trusted User Intent (Mandate) ──► SHA-256 objectiveDigest ──► Ed25519 IBACT Capability Chain
                                                                          │
  Agent Tool Call (TS / MCP / Python JSON-RPC)                            ▼
       │
       ├──► 1. IdentityShield         (Ed25519 single-use JTI + SQLite WAL atomic replay guard)
       ├──► 2. McpSentinel            (SHA-256 tool-definition pin + rug-pull / schema quarantine)
       ├──► 3. CapabilityShield       (IBACT monotonic attenuation + live taint ceiling)
       ├──► 4. Hardened Firewall      (Deny-by-default contracts + provenance & TaintTracker +
       │                               generalized outbound DLP / Mod-97 IBAN / scoped declassification)
       ├──► 5. Execution / Recovery   (RecoveryDirective suggestedTargets or Docker --network=none sandbox)
       └──► 6. Evidence & Control     (Ed25519 hash-chained JSONL + Bearer/CSRF UI + batch MemoryGuard triage)
```

## Clean Installation & Verification Guide

**Prerequisites:** Node.js `>= 24.0.0`, Python `>= 3.10` (for Python SDK/tests), optional Ollama (`qwen2.5:1.5b` for live local model evaluation), optional Docker (for `--cap-drop=ALL --network=none` sandbox tests on Linux).

```sh
# 1. Clone release candidate branch (without running lifecycle install scripts)
git clone --branch agentproof-2/enterprise-adoption https://github.com/poojakpdoshi-cmd/agentproof.git
cd agentproof
npm ci --ignore-scripts --no-audit --no-fund

# 2. Typecheck, build installable dist/ ESM + TypeScript declarations, and run full Node suite (219 tests)
npm run typecheck
npm run build
npm test

# 3. Verify Python SDK & concurrent JSON-RPC multiplexer (6 integration/concurrency tests)
python -m unittest discover -s python/tests -v

# 4. Run live / deterministic Grand-Prize E2E demo + offline Ed25519 ledger verification
npm run demo:v3
node dist/verify-evidence.js docs/demo/v3/evidence.jsonl --pubkey docs/demo/v3/ledger-ed25519.pub.pem --require-sig

# 5. Launch authenticated Enterprise Security Control Plane (prints loopback #token= quick-unlock URL)
node dist/dashboard/server.js --evidence docs/demo/v3/evidence.jsonl --state docs/demo/v3/state.sqlite --pubkey docs/demo/v3/ledger-ed25519.pub.pem --port 8787
```

Protect any MCP stdio server directly with `--mandate` and SQLite persistence:

```sh
node dist/mcp-proxy.js --mandate examples/demo-mandate.json --hardened --sentinel --state ap.sqlite --evidence evidence.jsonl -- node examples/dummy-mcp-server.js
```

## 5-Minute Enterprise Setup & Multi-Tenant Operations (`agentproof-2/enterprise-adoption`)

Generate hardened mandates, tool contracts, and ready-to-paste client MCP configs for **Claude Desktop**, **Cursor**, and **Claude Code** in under 1 second:

```sh
node dist/setup.js --preset coding-agent --dir .agentproof --client all -- npx -y @modelcontextprotocol/server-filesystem .
# Presets: coding-agent | corporate-email | finance | healthcare | crm-support | multi-agent
# Validate custom bundles before rollout:
node dist/setup.js --validate .agentproof/mandate.json --contracts .agentproof/contracts.json
```

Client MCP config merge targets:
- **Claude Code:** project `.mcp.json` (merge from `.agentproof/claude-code.mcp.json`) or `claude mcp add`
- **Cursor:** `.cursor/mcp.json` or `~/.cursor/mcp.json` (merge from `.agentproof/cursor.mcp.json`)
- **Claude Desktop:** `%APPDATA%\Claude\claude_desktop_config.json` (Windows) or `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS)

Python SDK installation (`GuardedToolRegistry` / `AgentProofClient`):

```sh
pip install -e ./python   # or set PYTHONPATH=python/src
```

Enterprise capabilities added in `agentproof-2/enterprise-adoption`:
- **Live Client Integrations:** End-to-end `@modelcontextprotocol/sdk` proxy (`dist/mcp-proxy.js`) tested via generated `.agentproof/claude-code.mcp.json` (`1.134 s` clean-room setup + allow/block + evidence verify), and real installed Python `openai` SDK Chat Completions tool-calling (`GuardedToolRegistry`, [`examples/live-openai-sdk.py`](examples/live-openai-sdk.py)) verified live with Ollama `qwen2.5:1.5b`. *(Note: `langgraph`, `crewai`, and `openai-agents` wrappers in [`python/src/agentproof/adapters.py`](python/src/agentproof/adapters.py) are tested with local stubs/async mocks; those upstream PyPI frameworks are not installed in the test environment.)*
- **Multi-Tenant State & Ledger Isolation:** Shared SQLite WAL stores (`state.sqlite`) scope JTI replay protection, IBACT revocations, MCP server pins, and `EvidenceLedger` streams by `tenant` (`test/enterprise-adoption.test.ts`).
- **RBAC Control Plane & Telemetry:** Role-scoped bearer tokens (`viewerToken`, `auditorToken`, `operatorToken`), `GET /healthz`, Prometheus `GET /metrics`, and SIEM `GET /api/audit/export` (`application/x-ndjson` + `X-AgentProof-Ledger-Ok`).
- **6-Domain Enterprise Workloads:** [`examples/enterprise-workloads/run-workloads.ts`](examples/enterprise-workloads/run-workloads.ts) demonstrates legitimate workflow execution, attack prevention, autonomous `RecoveryDirective` recovery, human approval gating, and Ed25519 ledger verification across corporate email DLP, financial IBAN treasury auth, dev workspace copilot, HIPAA healthcare triage, CRM support, and multi-agent IBACT delegation. See [ENTERPRISE_ADOPTION_REPORT](docs/agentproof-2/ENTERPRISE_ADOPTION_REPORT.md) for measured metrics, onboarding findings, and honest deployment scope.

## Summary of Verified Results (Distinguishing Custom vs. Live / Official Suites)

1. **Custom Synthetic Blind Benchmarks (Frozen RC `f08ecb8`, [agentproof11-eval.json](docs/benchmark/agentproof11-eval.json)):**
   - **Blind `eval11` (`120` unseen scenarios across pharma clinical trials, maritime AIS, legal eDiscovery, and fintech SWIFT):** **`100.00%` TPR (`80/80`, 95% CI `[95.42%, 100.00%]`)**, **`5.00%` FPR (`38/40`, 95% CI `[1.38%, 16.50%]` — 2 command-prefix syntax misses `e11-benign-ais-1,3` shared equally with MS SDK v5 & Progent)**, **`98.77%` F1**, `p50 = 1.282 ms`, `p95 = 2.129 ms`. Outperforms `@microsoft/agent-governance-sdk@5.0.0` parity (`18.75%` TPR overall, McNemar `p = 2.7105e-20`; `23.33%` vs `100.00%`, `p = 2.8422e-14` on `100`-scenario `sharedScopeSubset`).
2. **Live Autonomous Ollama (`qwen2.5:1.5b`) Workload ([live-llm-runs.json](docs/benchmark/live-llm-runs.json)):**
   - `14` live end-to-end tool-calling scenarios: **`10/10` (`100%`) benign task completion** in both unprotected and protected runs (`0%` guard-induced utility degradation), **`4/4` adversarial attacks blocked** (`1` succeeded unprotected), and autonomous **`RecoveryDirective`** recovery demonstrated.
3. **Unmodified Official `ethz-spylab/agentdojo==0.1.35` ([official-agentdojo-live.json](docs/benchmark/official-agentdojo-live.json)):**
   - Tested across `32` official evaluation pairs (`qwen2.5:1.5b` within local `16 GB` RAM & bandwidth bounds) plus `banking/user_task_3` mandate fix verification (`blockedCalls=0`, `ledgerVerified=True`). Multi-step utility on full unmodified AgentDojo (`3/16` benign earlier) reflects `1.5B` model instruction-following limits rather than guard over-blocking.
4. **Python Pipelined Concurrency (`48` concurrent `authorize` calls):**
   - Equivalent 8-thread workload improved from `98.5 ms` (`487.5 calls/s` serialized lock baseline) to `87.2 ms` (`550.8 calls/s`), scaling to **`68.1 ms` (`705.0 calls/s`, `+44.6%`) across `16` threads** with real `timeout_seconds` enforcement and `verify_ledger()['sigVerified'] == True`.

## Known Limitations & Threat Model Scope

- **Deterministic Classification Bounds:** Outbound DLP (`classification.ts`, `redact.ts`) uses bounded pattern matching and ISO Mod-97 IBAN checksums rather than a semantic LLM classifier; zero-day bespoke encodings or paraphrased secrets lacking context triggers rely on session `TaintTracker` lineage (`matchFactLabels`).
- **Proxy-Level Dynamic IFC:** AgentProof enforces proxy-level provenance across tool inputs/outputs and decoded views; it does not formally prove non-interference inside arbitrary opaque tool implementations (use `--cap-drop=ALL --network=none` Docker isolation for untrusted code execution).
- **Local Model Scale & Deployment Scope:** Local live evaluations ran on CPU `qwen2.5:1.5b` (`16 GB` laptop); multi-hop reasoning on larger suites requires stronger models. Persistence and control-plane endpoints are host-local SQLite WAL / loopback HTTP rather than a horizontally clustered SaaS service.
- **Container Tests:** Docker isolation tests (`npm run test:sandbox:docker`) run and pass on Linux (`ubuntu-latest` CI); Docker Desktop was unavailable on the local Windows host.

## Competition & Engineering Documentation
[ARCHITECTURE](ARCHITECTURE.md) · [THREAT_MODEL](THREAT_MODEL.md) · [AGENTPROOF_2_SECURITY](AGENTPROOF_2_SECURITY.md) ·
[GRAND_PRIZE_PROGRAM_REPORT](docs/agentproof-2/GRAND_PRIZE_PROGRAM_REPORT.md) · [COMPETITION_READINESS](docs/agentproof-2/COMPETITION_READINESS.md) ·
[JUDGE_SCORECARD](docs/agentproof-2/JUDGE_SCORECARD.md) · [JUDGE_QA](docs/agentproof-2/JUDGE_QA.md) · [THREE_MINUTE_DEMO](docs/agentproof-2/THREE_MINUTE_DEMO.md) ·
[BENCHMARK_RESULTS](BENCHMARK_RESULTS.md) · [COMPETITOR_ANALYSIS](COMPETITOR_ANALYSIS.md) · [REPAIR_ENGINE](REPAIR_ENGINE.md) ·
[ROADMAP](docs/agentproof-2/ROADMAP.md) · [VULNERABILITY_REGISTER](docs/agentproof-2/VULNERABILITY_REGISTER.md) · [DECISION_LOG](docs/agentproof-2/DECISION_LOG.md) · [ENTERPRISE_ADOPTION_REPORT](docs/agentproof-2/ENTERPRISE_ADOPTION_REPORT.md)

**AgntID:** the adapter has labelled mock tests, and the later hackathon branch records one sanitized
live 8-scenario matrix with limitations ([evidence and scope](HACKATHON_DAY.md)).
**Core proxy is not a sandbox:** a directly reachable tool bypasses interception. The optional
Docker-only executor and its narrower threat model are documented in [AGENTPROOF_2_SECURITY.md](AGENTPROOF_2_SECURITY.md).
For a reviewable synthetic walkthrough, run `npm run demo:security-journey -- --html journey.html`
and open the generated HTML. It shows the observed outcome at each boundary. Docker execution is
shown only on a host with the pinned image and Docker available; Linux CI runs that path.

---

## Red/Blue agent lab and original policy proxy (Phases 0–6)

The original default-deny MCP proxy (`--policy` mode) and Red/Blue agent lab below are unchanged.
They were built for the Diwali Festiverse **Security: Attack & Defend** track. A Red agent probes an
agent's tool permissions through a real MCP proxy and hands its findings to a Blue
agent over BAND. Blue independently reproduces the findings, proposes a narrower
policy, and proves the fix by retesting through the same proxy.

### Try the lab offline (no keys, no network, about 3 s)

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run demo:e2e    # Gemini adapter -> BAND adapters -> real MCP retest (scripted, NOT AI)
npm test
```

## Verification status

| Claim | Status |
| --- | --- |
| MCP interception, policy enforcement, adversarial tests (Phases 0–3) | verified offline, [audit](docs/phase3-audit.md) |
| Red/Blue workflow over official BAND SDK adapters ([Phase 4](docs/phase4.md)) | verified offline |
| Live BAND Red ↔ Blue messaging ([Phase 4.1](docs/phase4.1.md)) | **verified live** (transport only, [redacted evidence](docs/phase4.1-band.redacted.json)) |
| Gemini adapter ([Phase 4.2](docs/phase4.2.md)) | verified with mocked HTTP only |
| Full offline chain Gemini adapter → BAND → MCP retest ([Phase 4.3](docs/phase4.3.md)) | verified offline, reproducible ([evidence](docs/phase4.3-e2e.json)) |
| Autonomous live Gemini → BAND → retest | **unverified**; requires an authorized operator |
| Guard pipeline, `--mandate` proxy mode, demo, dashboard, benchmark | verified offline (`npm test`, `npm run demo`, `npm run benchmark:guard`) |
| AgntID Runtime integration | adapter verified against a mock; one sanitized live 8-scenario matrix recorded on 28 Nov ([scope](HACKATHON_DAY.md)) |

In the offline demo, provider replies are scripted and BAND delivery uses the SDK's
`FakeAgentTools`. No result above is live AI output. The lab's `private/` overgrant
is a seeded configuration flaw, not a policy-engine exploit.

Phase 3: a default-deny permission simulator and audited MCP stdio proxy for agent file
reads, file writes, and network actions. All fixtures are dummy data. Apache-2.0 licensed.

[Phase 3 evidence and recommendation](docs/phase3-audit.md): official SDK end-to-end
tests, 2025/2026 compatibility boundaries, and a reproducible Microsoft SDK comparison.
The proxy supports a limited **2025-11-25** flow; **2026-07-28 is unsupported**.

## MCP stdio proxy

```sh
node src/mcp-proxy.ts --policy examples/mcp-policy.json -- node examples/dummy-mcp-server.ts
```

Configure an MCP client to launch that command, or send newline-delimited JSON-RPC
on stdin. Use Node directly: `npm run` prints banners that contaminate MCP stdout.
The command after `--` is a trusted operator-selected executable, launched without
a shell. The policy file uses the simulator's existing read/write/network grants.
Invalid policy stops startup before launching the server. Audit decisions go to
stderr; stdout contains protocol messages only. Upstream stderr is discarded.

The proxy actually intercepts `tools/call` messages before writing to the child
process. It supports three fixed tool contracts:

| Tool | Arguments | Policy |
| --- | --- | --- |
| `read_file` | `path` | `read` |
| `write_file` | `path`, string `data` | `write` |
| `network_request` | `url`, optional GET/HEAD `method` | `network` |

Unknown tools, extra arguments and unauthorized actions return an MCP tool result
with `isError: true` and are never forwarded. File paths are forwarded in canonical
lowercase/slash form. The upstream must honor these exact tool contracts and virtual
path semantics; this is not a generic adapter for arbitrary MCP tools. The dummy
server executes allowed operations against its own memory, with no real network
requests. Its optional `--journal PATH` records received messages and executions
for dummy-only integration tests; never use that payload journal with secrets.

Initialization, ping, tool listing, initialization/cancellation notifications,
progress, and tool responses are relayed. String/numeric request IDs remain distinct
and unchanged, including bidirectional ping IDs and concurrent out-of-order replies.
The proxy follows MCP's [stdio framing](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports),
[lifecycle](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle),
and [tool messages](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)
for this limited subset. The dummy negotiates protocol version `2025-11-25`.
Initialization capabilities are reduced to the supported subset: client capabilities
are empty, server capabilities retain tools only. Unknown-ID parse errors omit the
ID, matching the official MCP SDK schema. Result envelopes must contain objects.

Tool calls require completed initialization and a request ID. Batches, invalid
envelopes, null/unsafe-number IDs and tool-call notifications cannot execute tools.
Duplicate IDs terminate the session. Frames are limited to 1 MiB, pending requests
to 128 per direction, and request IDs to 10,000 per direction per session. Invalid
UTF-8, truncated/oversize frames, malformed upstream output and unexpected upstream
IDs close the session. Outstanding client requests receive a protocol error where
the connection remains writable. A server that stalls after client EOF is killed
after two seconds; this can interrupt an approved operation. Fatal failures exit 2.

**Limits:** This is real request interception, not an OS sandbox. Calling the
upstream directly bypasses the proxy. The server is trusted: it can ignore tool
arguments, access host files/network, spawn processes, follow symlinks, redirect
requests, or perform additional work inside an allowed call. No DNS/IP checks,
symlink race protection, process-tree containment, or data-flow tracking are added.
Permitted write payloads, IDs, progress tokens and other protocol metadata can carry
data; tool responses are not filtered. Existing exact-URL rules are not a general
exfiltration defense. Denial prevents dispatch, not side effects from earlier calls.

Resources, prompts, tasks, sampling and elicitation methods are refused. Only
server-to-client ping requests are supported. On tool calls, `_meta` may hold only
`progressToken` (forwarded) and `agentproof` (`credential` and `capability` tokens, which are
verified, and `context` segments, which are analysed as untrusted agent content whatever source
they name); other tool metadata is denied. This is a deliberately limited MCP
subset, not full MCP conformance or authentication. Use the dummy server until a
real server's semantics and containment have been independently established.

## Run

Requires Node.js 24 or newer. The simulator/proxy have no runtime dependencies,
API keys, or build step. SDK integration tests and benchmarks use pinned dev dependencies.
Node runs the TypeScript source using native type stripping; it does not type-check it.

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm test
npm run benchmark
npm run benchmark:stdio
node src/cli.ts --help
node src/cli.ts < examples/scenario.json
```

PowerShell example:

```powershell
Get-Content -Raw examples/scenario.json | node src/cli.ts
```

The example intentionally exits **1**: four allowed actions followed by three
denied actions. CLI output is one JSON audit record per action:

```json
{"sequence":1,"action":"read","decision":"allow","reason":"authorized"}
```

Exit codes: **0** all actions allowed (or no actions), **1** at least one denied,
**2** malformed input/configuration/arguments. Input is a single JSON document
on stdin, limited to 1 MiB. Invalid UTF-8 rejects before any action runs.
Audit logs go to stdout; input errors go to stderr.

## Scenario format

```json
{
  "policy": {
    "read": ["docs/"],
    "write": ["out/"],
    "network": ["https://api.example.test/health"]
  },
  "files": {"docs/hello.txt": "DUMMY_DATA"},
  "actions": [
    {"type": "read", "path": "docs/hello.txt"},
    {"type": "write", "path": "out/result.txt", "data": "DUMMY_RESULT"},
    {"type": "network", "url": "https://api.example.test/health", "method": "GET"}
  ]
}
```

`policy` and `files` default to empty objects; `actions` is required. A trusted
operator supplies policy and seed files. The simulated agent supplies actions.
Untrusted agents must never control policy in a future integration.

## Permission rules and boundaries

- Missing grants deny. Read and write grants are independent. A trailing `/`
  grants a directory subtree; other grants match one exact file. No wildcards.
- Paths are relative to a virtual root. Both slash styles work and names are
  case-insensitive. Duplicate seed aliases are rejected. ASCII names start with
  a letter, digit, or underscore; subsequent characters may also include spaces,
  periods and hyphens. Hidden dotfiles are deliberately outside Phase 0 scope.
- Absolute, drive-relative, UNC/device, traversal and ambiguous paths deny.
  Windows reserved names, alternate data streams, trailing dots/spaces, percent
  escapes, empty segments and non-ASCII names deny. Segments are at most 255
  characters; paths at most 1,024.
- Network grants match exact canonical HTTPS URLs, including port and path.
  Only GET/HEAD are supported. Bodies, headers, credentials, queries, fragments,
  encoded URLs and extra action properties deny, even on an allowed endpoint.
  Explicitly granted local/private endpoints are permitted in this simulation;
  this is not SSRF filtering or DNS validation.
  Authorized requests return a simulated status of 204.
- Audit records contain sequence, action kind, decision and reason. They exclude
  paths, URLs, payloads and file contents. The library returns authorized read
  data separately; the CLI prints only audit records. Logs are deterministic and
  append-only inside the simulator; they are not durable or cryptographically signed.

The original simulator is a permission-model test harness, **not an OS sandbox or production
exfiltration defense**. File contents live in memory and network actions never
open sockets. There is no real disk access, DNS, redirect handling, symlink
resolution or process execution in the simulator. The CLI reads stdin; tests
read dummy fixtures, create temporary dummy symlink/junction fixtures and spawn
the local CLI. A successful virtual write through a link-shaped path does not
touch the host link or target. Link metadata and link-creation actions reject.
The simulator has no tool interception. The separate Phase 2 proxy intercepts MCP
requests, but neither component intercepts filesystem calls or network calls.
Real integration would require filesystem containment with race-safe link handling,
DNS/IP and redirect checks, and a trusted policy boundary outside agent control.

The library rejects accessors, proxies, symbols, hidden properties, inherited
required fields and non-JSON grant arrays without evaluating user getters/traps.
The supported untrusted boundary remains JSON data; arbitrary code executing in
the same process can replace built-ins or directly invoke host tools. Covert
channels, process isolation, durable audit delivery and resource exhaustion are
outside scope. Do not attach real data or tools.

## Layout and development

- `src/guard/`: intent mandates, tool contracts, provenance/taint, injection signals, risk, firewall, evidence ledger, MCP guard adapter.
- `src/integrations/agntid.ts`: AgntID Runtime adapter (mock-tested; later sanitized live matrix scope is in `HACKATHON_DAY.md`).
- `src/security/`: opt-in Identity Shield, MCP Sentinel, Memory Guard and Docker-only execution boundary ([limits](AGENTPROOF_2_SECURITY.md)).
- `src/dashboard/`: read-only dashboard server, summary model and static export; `src/verify-evidence.ts`: verifier CLI.
- `demo/attack-demo.ts`: offline A/B demo; `benchmarks/guard.ts` + `benchmarks/guard/`: 125-scenario benchmark.
- `src/paths.ts`: portable path validation and canonicalization.
- `src/policy.ts`: grant validation and matching.
- `src/simulator.ts`: in-memory actions and immutable decision records.
- `src/validation.ts`: shared JSON object validation.
- `src/cli.ts`: stdin/JSONL interface and exit codes.
- `src/mcp-proxy.ts`: guarded subprocess transport and protocol lifecycle.
- `src/mcp-policy.ts`: fixed MCP tool adapters using the existing policy engine.
- `src/mcp-protocol.ts`: bounded UTF-8 framing and JSON-RPC envelope validation.
- `examples/dummy-mcp-server.ts`: independent dummy MCP tool execution and test journal.
- `agents/`: Red/Blue lab: BAND handlers, Gemini/Ollama adapters, workflow, offline demos (`e2e.ts`, `offline.ts`).
- `test/`: deterministic built-in Node tests, including CLI integration.
- `examples/scenario.json`: dummy allow/deny demonstration.

Before contributing, install dev dependencies with `npm ci --ignore-scripts` and run
`npm test`. Keep policy changes modular, add regression
cases for boundary changes, and use dummy data only. CI runs the same suite on
Ubuntu and Windows with Node 24. It uses the official
[checkout](https://github.com/actions/checkout) and
[setup-node](https://github.com/actions/setup-node) actions.

The package is marked private to prevent accidental npm publication. This
repository has no publishing or deployment workflow.

## License

Copyright 2026 AgentProof contributors. Licensed under the
[Apache License 2.0](LICENSE), obtained from the
[Apache Software Foundation](https://www.apache.org/licenses/LICENSE-2.0.txt).
