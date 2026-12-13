---
name: evidence-forensics
description: Verify, investigate and explain an AgentProof evidence ledger (evidence JSONL) — hash chain, HMAC, Ed25519 signatures, head anchors — and reconstruct what an agent tried and what AgentProof decided. Use when checking a ledger for tampering, answering "why was this blocked/allowed", preparing evidence for an audit, or changing src/guard/ledger.ts or src/verify-evidence.ts.
---

# Evidence forensics

Implementation: `src/guard/ledger.ts` (`EvidenceLedger`, `verifyLedger`, `parseJsonl`). CLI:
`src/verify-evidence.ts`. Limits: `THREAT_MODEL.md` → "Tamper-evident ≠ tamper-proof".

## Entry format
One JSON object per line: `{ v: 1, seq, ts, type, data, prev, hash, mac?, sig? }`.
- `hash` = SHA-256 of the canonical body; `prev` = previous entry's `hash` (genesis is 64 zeros).
- `mac` = HMAC-SHA256(key, hash) when the writer had `AGENTPROOF_EVIDENCE_KEY`.
- `sig` = Ed25519 signature over `hash` (base64url) when the writer had a signing key.
- Types seen in practice: `mandate`, `decision`, `execution`, `approval`, `binding-violation`.
  `decision.data` holds `actionId`, `agent`, `policyId`, `ruleId`, `action`, `actionDigest`,
  `context`, the decision and its risk factors. `data` is **redacted before writing**.

## Verify
```bash
node src/verify-evidence.ts docs/demo/evidence.jsonl --anchor "$(tr -d '\n' < docs/demo/anchor.txt)"
# with HMAC: the key is read from the environment only, never from argv (shell history, ps)
AGENTPROOF_EVIDENCE_KEY="$(cat /secure/path/key.hex)" node src/verify-evidence.ts FILE --require-mac
# zero-secret third-party check
node src/verify-evidence.ts FILE --pubkey evidence-pub.pem --require-sig
```
Exit 0 intact, 1 tampered, 2 usage. Inside Claude Code, the `verify_evidence_ledger` MCP tool does the
same for a workspace file and also counts entry types and decisions; it reads the HMAC key only from
the MCP server's own environment.

| Issue code | Meaning | Typical cause |
| --- | --- | --- |
| `PARSE_ERROR` | line is not JSON | partial write, manual edit, mixed files |
| `SCHEMA` | object lacks the entry fields | foreign data appended |
| `SEQUENCE` | `seq` not consecutive from 1 | insertion, deletion, reordering |
| `CHAIN` | `prev` ≠ previous `hash` | insertion, deletion, reordering |
| `HASH` | body does not hash to `hash` | in-place edit (e.g. BLOCK → ALLOW) |
| `MAC_MISSING` / `MAC` | HMAC absent or wrong | rewrite without the key, wrong key, unkeyed writer |
| `SIG_MISSING` / `SIG` | signature absent or wrong | rewrite without the signing key, wrong public key |
| `ANCHOR` | externally recorded `seq:hash` not in the file | tail truncation or full rewrite |
| `EMPTY` | no entries | deleted or truncated to zero |

## What a clean result proves, and what it does not
- Proves: no in-place edit, insertion, reordering or middle deletion; with HMAC or signatures, no full
  rewrite by someone without the key; with an anchor recorded elsewhere, no tail truncation before it.
- Does not prove: that entries after the last anchor were not dropped; anything against a holder of
  the HMAC or signing key; that the raw payloads were what the digests suggest (low-entropy argument
  digests can be brute-forced, so treat evidence as confidential); that a tool reached directly,
  bypassing the proxy, was ever logged.
- Report exactly which checks ran (`macVerified`, `sigVerified`, anchor checked) next to the verdict.

## Investigating a decision
1. Verify first; never reason from an unverified ledger.
2. Find the `decision` by `actionId` or `actionDigest`; read `ruleId`, `policyId`, the reasons and the
   risk factors (`TARGET_FROM_UNTRUSTED`, `SECRET_IN_OUTBOUND`, `CONFIDENTIAL_CONTEXT`,
   `PROTECTED_RESOURCE_ACCESS`, …).
3. Pair it with the matching `approval` (approver must differ from the agent) and `execution` entries.
   A `binding-violation` records a failed one-time-token check at execution time: `INVALID_TOKEN`,
   `TOKEN_REPLAY`, `TOKEN_EXPIRED`, `NOT_AUTHORIZED`, `POLICY_CHANGED`, `MANDATE_EXPIRED` or
   `DECISION_EXECUTION_MISMATCH` (the action presented differs from the one authorised).
4. To reproduce, replay the action against the same mandate with the `evaluate_tool_calls` MCP tool or
   `src/repair/replay.ts`, using synthetic content in place of redacted values.

## Rules when changing the ledger code
- Keep `safeEqual` (constant-time) for every hash, MAC and signature compare.
- Never log or return keys; keys come from `AGENTPROOF_EVIDENCE_KEY` / key files, never argv.
- Any format change needs a version bump in `v`, verifier support for old entries, and tests that
  tamper each field and expect the specific issue code (see the `verifyLedger` tests in
  `test/guard.test.ts` and `test/phase2-hardening.test.ts`).
