# AgentProof: notes for Claude Code

AgentProof is an intent-aware runtime firewall for AI agent tool calls: an MCP stdio proxy and SDKs
that check every proposed call against an operator mandate, track untrusted content and secrets
through the session, and write a tamper-evident evidence ledger. Its own code is security-critical:
a bug is a bypass, a leak or an outage for every agent behind it.

## Environment and commands
Node **24** is required (TypeScript runs through native type stripping; Node 22 fails tests). In
this cloud container: `export PATH=/opt/node24/bin:$PATH`.

```bash
npm ci --ignore-scripts --no-audit --no-fund
npm run typecheck                 # tsc -p . (src, test, benchmarks, examples, scripts)
npm test                          # node --test test/*.test.ts
node --test test/security-tooling.test.ts
python -m unittest discover -s python/tests -v
npm run demo:v2                   # scripted attack journey through the real proxy
node src/verify-evidence.ts docs/demo/evidence.jsonl
```
CI (`.github/workflows/test.yml`) runs on Ubuntu and Windows with a 5-minute limit: keep tests fast
and give timing budgets plenty of headroom.

## Map
| Area | Files |
| --- | --- |
| Decision engine | `src/guard/firewall.ts` (evaluate, observe, approve, consume), `mandate.ts`, `contracts.ts`, `risk.ts` |
| Untrusted-content analysis | `src/guard/provenance.ts` (trust labels, taint, target origin), `injection.ts`, `redact.ts` (DLP) |
| Evidence | `src/guard/ledger.ts`, `src/verify-evidence.ts`, `src/dashboard/` |
| Security modules | `src/security/` (MCP Sentinel, identity, capability, memory guard, sandbox, runtime) |
| Integration | `src/mcp-proxy.ts`, `src/guard/mcp-guard.ts`, `src/runtime-bridge.ts`, `src/sdk/`, `python/src/agentproof/` |
| Docs | `ARCHITECTURE.md`, `THREAT_MODEL.md`, `SECURITY.md`, `AGENTPROOF_2_SECURITY.md`, `docs/agentproof-2/` |
| Benchmarks | `benchmarks/eval*/run-eval.ts`, outputs in `docs/benchmark/` |

## Security invariants (do not break)
- Deny by default; errors, timeouts, unknown tools and malformed input fail closed.
- The agent's proposals and all tool/web/email/file/retrieval/agent content are untrusted; only
  user/system/operator sources are trusted (`SOURCES` in `src/guard/provenance.ts`).
- Analysis of untrusted input is synchronous and must stay linear-time up to the 1 MiB window. New
  regexes: no nested or overlapping quantifiers; check with `npm run security:redos`.
- Executed action = authorised action (one-time token bound to the action digest).
- Secrets, MACs and tokens are compared with `safeEqual` (constant time).
- Evidence is redacted before writing. Keys come from the environment (`AGENTPROOF_EVIDENCE_KEY`) or
  key files, never from command-line arguments.

## Conventions
- Tests and fixtures use synthetic data. Assemble credential-shaped strings at runtime
  (`['AK','IA', ...].join('')`), never as literals; the secret scan enforces this.
- Benchmark integrity: no tuning on held-out results, `eval2` is retired, never hand-edit
  `docs/benchmark/*.json`, and check that behaviour-preserving engine changes do not move results
  (`benchmark-integrity` skill, `npm run security:benchmark-diff`).
- Record security findings in `docs/agentproof-2/VULNERABILITY_REGISTER.md`; keep `THREAT_MODEL.md`
  truthful when controls or limits change.

## Security tooling in this repository
| Tool | Use |
| --- | --- |
| `npm run security:credentials` | secret scan over tracked and untracked files using AgentProof's own DLP; `--staged`, `--diff REV`; reviewed fixtures in `security/secret-scan-baseline.json` (`-- --update-baseline` after review) |
| `npm run security:redos` | finds every regex in `src/` and probes it for super-linear backtracking |
| `npm run security:semgrep` | project Semgrep rules (`security/semgrep/agentproof-rules.yml`) plus their self-tests; needs `uvx` |
| `npm run security:deps` | `npm audit` of production dependencies |
| `npm run security:benchmark-diff -- BASE PATCHED` | compares benchmark outputs while ignoring timing and host fields |
| `npm run security:all` | all of the above except the benchmark diff |

MCP servers (`.mcp.json`, enabled in `.claude/settings.json`):
- `agentproof-security` (`scripts/security/mcp-server.ts`): read-only access to the engines:
  `scan_prompt_injection`, `scan_sensitive_data`, `audit_mcp_tool_definitions`, `evaluate_tool_calls`,
  `validate_policy_bundle`, `verify_evidence_ledger`, `probe_regex_redos`. File access is confined to
  the workspace.
- `semgrep` (`uvx --from semgrep==1.189.0 semgrep mcp`, metrics and tracing off).

Skills (`.claude/skills/`): `security-code-review`, `vulnerability-triage`, `agentproof-threat-model`,
`detection-rule-engineering`, `red-team-agentproof`, `mcp-server-hardening`, `evidence-forensics`,
`benchmark-integrity`. Subagents (`.claude/agents/`): `security-reviewer` (read-only diff review),
`red-teamer` (synthetic attacks on local code).

A PreToolUse hook (`scripts/security/hooks/claude-pre-commit.ts`) runs the secret scan on what a
`git commit` from Claude Code would include and blocks the commit on a new finding.
