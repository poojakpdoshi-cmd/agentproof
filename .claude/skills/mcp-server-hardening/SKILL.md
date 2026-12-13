---
name: mcp-server-hardening
description: Build, review or audit MCP servers and MCP tool metadata for AgentProof - the stdio proxy (src/mcp-proxy.ts, src/guard/mcp-guard.ts), McpSentinel pinning, the agentproof-security developer server (scripts/security/mcp-server.ts) and third-party servers placed behind the proxy. Use when adding an MCP tool, wrapping an upstream server, or checking tool definitions for poisoning or shadowing.
---

# MCP server hardening

An MCP server's tool list is untrusted input to the model: descriptions and schemas can carry
instructions ("tool poisoning"), a second server can register the same name ("shadowing"), and
definitions can change after approval ("rug pull"). AgentProof's answers are McpSentinel (scan and pin
definitions) and the proxy (mandate decisions on every call). Behaviour behind a clean definition stays
untrusted (`THREAT_MODEL.md`).

## Auditing a server's tools
1. Get the tool list (`tools/list`) as JSON.
2. Run `audit_mcp_tool_definitions` (agentproof-security MCP) with `{ tools, serverId }`.
   - `structurallyValid: false` means the proxy would quarantine the whole list (missing `inputSchema`,
     duplicate names, extra keys; see C2-02).
   - `verdict: poisoned` lists codes such as `HIDDEN_MARKUP`, `CREDENTIAL_EXFIL_DIRECTIVE`;
     `shadowing` means a name collides with a protected tool.
   - Keep `perToolDigest` and compare it on the next audit: any change needs re-approval.
3. Put the server behind the proxy with `--sentinel` and pins (`npm run setup` generates the client
   config; see `src/setup.ts` `buildMcpClientConfig`).

## Writing an MCP server in this repo (checklist)
Use `scripts/security/mcp-server.ts` as the reference implementation.
- **Metadata passes our own scan**: `createServer()` refuses to start if `scanToolDefinitions(TOOLS)`
  finds anything. Descriptions say what the tool does, never what the model "must" do.
- **Annotations**: `readOnlyHint`, `destructiveHint`, `openWorldHint` set honestly.
- **Schemas**: `additionalProperties: false`, required fields, and size limits enforced in code, not only
  in the schema (`text()` with a max length, arrays capped, integers range-checked).
- **Filesystem**: resolve every path with `realpath` against a fixed root and reject anything outside
  (`workspacePath`): absolute paths, `..`, symlinks out, NUL bytes.
- **Secrets**: never accept keys as tool arguments; read them from the environment
  (`AGENTPROOF_EVIDENCE_KEY`). Never echo matched secret values; return type, offset, line.
- **Errors**: return `isError: true` with a short message passed through `redactText`; never crash the
  process or print stack traces to stdout (stdout is the JSON-RPC channel on stdio).
- **CPU**: anything that could be slow on adversarial input runs with a budget (see `probeRegex`, which
  uses a worker with `resourceLimits` and a hard timeout).
- **No network, no writes** unless that is the tool's purpose, and then behind the proxy with a mandate.
- **Tests**: drive it over a real stdio transport with the SDK client (`test/security-tooling.test.ts`).

## Wrapping a third-party server
- Pin the exact package version in `.mcp.json` (e.g. `semgrep==1.189.0` via `uvx`), disable telemetry in
  `env`, and prefer servers that run locally.
- For anything that can write, send or execute, run it behind `npm run proxy` with a mandate instead
  of exposing it directly; a tool reachable directly bypasses AgentProof.
