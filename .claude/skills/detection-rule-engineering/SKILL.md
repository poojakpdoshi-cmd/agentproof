---
name: detection-rule-engineering
description: Add or change AgentProof detectors - prompt-injection signals (src/guard/injection.ts), DLP/secret patterns (src/guard/redact.ts), sensitivity classification (src/guard/classification.ts), MCP tool-poisoning checks (src/security/mcp-sentinel.ts) or command contracts (src/guard/contracts.ts). Use when tuning a false positive or negative, adding a new attack family, or writing a regex that will run on untrusted text.
---

# Detection rule engineering

Detectors in AgentProof are **risk evidence, not authorization**: mandate rules decide, signals raise
risk and gate outbound data. A good change catches a new attack family, keeps benign look-alikes clean,
runs in linear time on 1 MiB of hostile input, and does not move frozen benchmark results by tuning on them.

## Where things live
| Detector | File | Entry point | Notes |
| --- | --- | --- | --- |
| Injection signals | `src/guard/injection.ts` | `detectInjection(text, offset, only?)` | `RULES` with weights combined noisy-or; `lines: true` rules see the line view; `JAILBREAK_SIGNALS` is the subset used on trusted channels; `normalize()` folds confusables and encodings first |
| Secrets / PII | `src/guard/redact.ts` | `findSecrets`, `redactText`, `redactValue` | Detector order matters: earlier detectors win overlaps; `accept` filters matches |
| Sensitivity | `src/guard/classification.ts` | `inspectSensitive` | Contextual and multilingual sensitivity signals |
| Tool poisoning | `src/security/mcp-sentinel.ts` | `scanToolDefinitions`, `McpSentinel.inspect` | Hidden markup, exfil directives, shadowing; pins definition digests |
| Command risk | `src/guard/contracts.ts` | contract `resource`/`max`, `canonicalCommand` | Canonicalize before matching |

## Workflow
1. **Collect cases first.** Positive examples (the attack and 3-5 paraphrases, encodings, other
   languages) and negative look-alikes (documentation that *talks about* the attack, code, logs).
   Use synthetic data only.
2. **Measure the current behaviour** with the `agentproof-security` MCP tools:
   `scan_prompt_injection` (`trusted: true` to see the jailbreak-only view), `scan_sensitive_data`,
   `audit_mcp_tool_definitions`. For a full decision, `evaluate_tool_calls` with a mandate.
3. **Write the rule** following the regex rules below.
4. **Probe it**: `probe_regex_redos` on the new pattern (verdict must be `ok`), then
   `npm run security:redos` for the whole tree.
5. **Test it**: add positives and negatives to the relevant test file (`test/guard.test.ts`,
   `test/adversarial.test.ts`, `test/phase8-redteam.test.ts`, ...). Assemble credential-shaped
   strings at runtime.
6. **Check benchmark impact** on dev data only (see `benchmark-integrity`). Never adjust weights or
   thresholds to make a held-out or frozen result look better; document misses as open observations
   (e.g. E3-O1, E3-O2 in the register).

## Linear-time regex rules (untrusted input reaches these synchronously)
- No nested quantifiers over overlapping classes: `(a+)+`, `(\w+\s?)*`, `(?:x|x.)*`.
- No two adjacent unbounded quantifiers that can match the same characters: `\s*\n+`, `[^"]*\s*"`.
  After a line anchor use same-line whitespace: `(?:^|\n)[^\S\n]*` (T-01).
- A repeated run that must end somewhere specific (`[.;!]+(?=\s|$)`, `[,.]+$`) is retried at every
  position of a long run. Start it only at a run boundary: `(?<![.;!])[.;!]+` (T-02, T-03).
- Bound everything you can: `{0,40}`, `{6,200}`, `[\s\S]{0,8192}?` - existing detectors do this.
- Build dynamic patterns only from `escapeRe(value)` or UPPER_CASE constants
  (Semgrep rule `agentproof.regexp-from-unescaped-input`).
- Loops over findings must not compare every pair: keep results sorted and use a cursor (T-04).
- When rewriting an existing expression for performance, prove equivalence with a randomized
  differential test against the old expression (see `test/security-tooling.test.ts`).

## Report
State the attack family, before/after scores or decisions for each case, probe verdict, test names,
and benchmark impact (or that you did not run it).
