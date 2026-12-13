---
name: security-code-review
description: Security review of AgentProof changes (firewall, detectors, proxy, ledger, SDKs). Use when reviewing a diff or PR, before committing security-relevant code, or when asked "is this safe?" about code in src/, python/ or scripts/. Covers AgentProof's own invariants (deny-by-default, fail closed, bounded synchronous analysis, constant-time compares, redacted evidence) and runs the project's security tooling.
---

# Security code review for AgentProof

AgentProof sits between an untrusted agent and its tools. A bug here is a bypass, a leak or an outage
for every agent behind it. Review against the invariants below, run the tools, then report findings
ranked by exploitability, each with a concrete input that triggers it.

## 1. Scope the change
- `git diff --stat` and read every changed file in `src/guard/`, `src/security/`, `src/mcp-proxy.ts`,
  `src/runtime-bridge.ts`, `src/sdk/`, `python/src/agentproof/` in full, not only the hunks.
- For each changed function, answer: **who controls its inputs?** Use the trust table in
  `THREAT_MODEL.md`. Agent proposals, tool outputs, web, email, files and retrieved documents are
  untrusted (`SOURCES` in `src/guard/provenance.ts`; `trusted()` is user/system/operator only).

## 2. Run the tooling
```bash
npm run security:credentials      # new credential-shaped strings (baseline: security/secret-scan-baseline.json)
npm run security:redos            # empirical ReDoS probe of every regex literal in src/
npm run security:semgrep          # project rules in security/semgrep/agentproof-rules.yml (+ rule self-tests)
npm run security:deps             # npm audit, production dependencies
npm run typecheck && npm test     # Node >= 24
```
With the `agentproof-security` MCP server you can also probe a single changed regex with
`probe_regex_redos`, and replay attack sequences with `evaluate_tool_calls` (see the red-team skill).

## 3. Invariant checklist
| Invariant | Look for | Reference |
| --- | --- | --- |
| Deny by default | any path that returns ALLOW without a matching mandate rule; new tools without a contract | `src/guard/firewall.ts`, `src/guard/contracts.ts` |
| Fail closed | `catch` blocks that allow, authorizer timeouts that allow, `undefined` treated as permitted | Semgrep `agentproof.fail-open-catch`; `AUTHZ_UNAVAILABLE` |
| Strict validation | hand-rolled parsing instead of `record()`/`keys()` in `src/validation.ts`; `__proto__`/`constructor` keys; Proxies/getters in arguments (C2-04) | `src/validation.ts`, `isPlainJsonValue` |
| Canonicalize before deciding | path traversal, UNC, URL userinfo, mixed case, Unicode confusables, whitespace in commands | `src/paths.ts`, `canonicalCommand` in `contracts.ts` |
| Decision = execution | tokens bound to `actionDigest`; anything that mutates the action after `evaluate` | `firewall.ts` token checks (TOCTOU row in the threat model) |
| Constant-time secrets | `===` on MACs, tokens, signatures | `safeEqual` in `src/guard/canonical.ts`; Semgrep rule |
| Bounded synchronous work | every regex, loop or nested scan over untrusted text must be linear in the 1 MiB window; quadratic code stalls **all** sessions | `vulnerability-triage` skill; T-01..T-04 in the register |
| Evidence is redacted | raw arguments or outputs written to the ledger, logs or errors | `redactValue`, `clip` in `firewall.ts` |
| No secrets on command lines | keys passed as argv instead of env (`AGENTPROOF_EVIDENCE_KEY`) | `SECURITY.md` |
| Localhost by default | servers listening on all interfaces; missing Host/Origin checks on write APIs | Semgrep `agentproof.listen-all-interfaces`; `src/repair/server.ts` |
| No shell | `exec`, `shell: true`, string commands | Semgrep `agentproof.child-process-shell` |

## 4. Triage what you find
- Reproduce with the smallest input, then measure (time, memory, decision). Do not report a regex
  as ReDoS because a tool says so: check the maximum input length that actually reaches it
  (`contracts.ts` commands are canonicalized and capped at 4096; mandate objectives are operator-written).
- Rate severity by reachability × impact. An untrusted-source path that causes a bypass or a multi-second
  stall is HIGH; operator-only input is informational.
- Follow `vulnerability-triage` for the fix and the register entry.

## 5. Report format
For each finding: ID suggestion, severity, file:line, who controls the input, a triggering input
(synthetic data only; assemble credential-shaped strings at runtime), the observed effect, and a fix.
End with what you ran and what you did not check.
