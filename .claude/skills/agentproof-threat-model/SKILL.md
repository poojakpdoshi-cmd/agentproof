---
name: agentproof-threat-model
description: Threat-model a change to AgentProof (new tool integration, detector, MCP feature, SDK surface, dashboard or ledger change) against THREAT_MODEL.md. Use when designing or reviewing a feature, when asked "what could go wrong", when a change crosses a trust boundary, or when THREAT_MODEL.md / AGENTPROOF_2_SECURITY.md needs updating.
---

# Threat-modelling a change to AgentProof

AgentProof's own threat model lives in `THREAT_MODEL.md` (assets, actors, OWASP ASI threats → controls,
tamper-evidence limits, out of scope) and `AGENTPROOF_2_SECURITY.md` (security modules, sandbox). A change
is done only when those still describe the system truthfully.

## 1. Locate the change on the data path
```
agent/LLM ──proposal──▶ mcp-proxy.ts / runtime-bridge.ts / sdk ──▶ Firewall.evaluate (src/guard/firewall.ts)
                                                                    ├─ mandate.ts, contracts.ts, policy
                                                                    ├─ provenance.ts (taint, target origin)
                                                                    ├─ injection.ts, redact.ts (DLP)
                                                                    └─ security/* (sentinel, identity, memory, capability, sandbox)
tool/web/email/file output ──▶ Firewall.observe ──▶ session taint ──▶ later decisions
every decision ──▶ ledger.ts (hash chain, HMAC, Ed25519) ──▶ verify-evidence.ts, dashboard
```
Ask which arrow the change adds or alters. New arrows are new trust boundaries.

## 2. Classify every input the change reads
| Source | Trust | Consequence |
| --- | --- | --- |
| Operator mandate, contracts, policy bundle, CLI flags | trusted | may be authoritative; still validate shape |
| User intent (`user` source) | trusted for intent, not authority | cannot widen the mandate |
| Agent proposal (tool name, arguments) | **untrusted** | must be decided, never executed directly |
| `tool/web/email/file/retrieval/agent` content | **untrusted** | can carry injection; size up to the 1 MiB window |
| MCP server definitions | pinned identity, untrusted behaviour | MCP Sentinel catches drift, not hidden behaviour |
| AgntID / external authorizer | trusted verdicts | outage or malformed answer must fail closed |

Anything untrusted that reaches a regex, a loop over earlier items, a path join, a URL parser, a
shell, `JSON.parse` of nested data, or a log line needs a bound and a test.

## 3. Walk the threat table
For each row of `THREAT_MODEL.md` ("Threats → controls") ask whether the change:
- adds a new way to reach the threat (e.g. a new outbound sink is a new exfiltration path: does it go
  through `SECRET_IN_OUTBOUND`, `TARGET_FROM_UNTRUSTED`, `CONFIDENTIAL_CONTEXT`?);
- weakens a control (a new `catch` that returns ALLOW, a cache that skips evaluation, a default that
  allows, an approval path the agent can satisfy itself);
- changes the residual risk the row states.

Also check the cross-cutting invariants:
- **Fail closed**: errors, timeouts, unknown tools, unknown servers and malformed input → BLOCK or
  REQUIRE_APPROVAL, never ALLOW.
- **Decision = execution**: the executed action is the one whose digest was authorised (one-time token).
- **Evidence**: every decision is logged, redacted before writing, and keys come from the environment.
- **Bounded work**: linear-time on untrusted input up to the analysis window (see `vulnerability-triage`).
- **No new ambient authority**: no network, shell or filesystem access the mandate did not grant.

## 4. Abuse cases, then tests
Write 3–6 concrete abuse cases as "attacker controls X, does Y, expects Z". Turn each into a synthetic
test (`test/*.test.ts`) or a red-team probe (`red-team-agentproof` skill, `evaluate_tool_calls` MCP tool).
Mark the ones the design accepts as residual risk.

## 5. Update the documents
- New or changed control → the matching row in `THREAT_MODEL.md`; new limitation → "Residual risk"
  or "Out of scope". Do not claim protection a test does not show.
- Security-module behaviour → `AGENTPROOF_2_SECURITY.md`.
- Findings you did not fix → open observations in `docs/agentproof-2/VULNERABILITY_REGISTER.md`.
- Keep the honesty of "Tamper-evident ≠ tamper-proof" and "Out of scope": a tool reachable directly,
  not through the proxy or executor, bypasses AgentProof.
