#!/usr/bin/env node
// agentproof-security: a local, read-only MCP server that gives coding agents (Claude Code, Cursor, ...)
// direct access to AgentProof's own security engines while they develop AgentProof:
//
//   scan_prompt_injection        injection.ts heuristic detector (score + signals)
//   scan_sensitive_data          redact.ts + classification.ts DLP (findings are located, never echoed)
//   audit_mcp_tool_definitions   McpSentinel tool-poisoning / shadowing scan + pin digest
//   evaluate_tool_calls          Firewall decisions for a mandate and a sequence of proposed calls
//   validate_policy_bundle       mandate + contract registry validation
//   verify_evidence_ledger       hash-chain / Ed25519 / HMAC verification of an evidence JSONL file
//   probe_regex_redos            empirical ReDoS probe (worker thread with a hard timeout)
//
// Run: node scripts/security/mcp-server.ts   (stdio transport; registered in .mcp.json)
// Safety properties: no network access, no writes, file access confined to the workspace root
// (AGENTPROOF_WORKSPACE or the launch directory, symlinks resolved), inputs bounded, and every tool
// error is returned as an MCP tool error instead of crashing the server. The evidence HMAC key is
// read only from AGENTPROOF_EVIDENCE_KEY, never from tool arguments.
import { createPublicKey } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { readFileSync, realpathSync, statSync } from 'node:fs';
import { isAbsolute, relative, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { digest } from '../../src/guard/canonical.ts';
import { inspectSensitive } from '../../src/guard/classification.ts';
import { parseContractRegistry } from '../../src/guard/contracts.ts';
import { Firewall } from '../../src/guard/firewall.ts';
import { JAILBREAK_SIGNALS, detectInjection, normalize } from '../../src/guard/injection.ts';
import { parseJsonl, verifyLedger } from '../../src/guard/ledger.ts';
import { parseMandate } from '../../src/guard/mandate.ts';
import { SOURCES } from '../../src/guard/provenance.ts';
import type { Segment } from '../../src/guard/provenance.ts';
import { findSecrets, redactText } from '../../src/guard/redact.ts';
import { McpSentinel, scanToolDefinitions } from '../../src/security/mcp-sentinel.ts';
import type { McpToolDefinition } from '../../src/security/mcp-sentinel.ts';
import { record } from '../../src/validation.ts';
import { probeRegex } from './lib/redos.ts';

const MAX_TEXT = 1 << 20;
const MAX_STEPS = 64;
const MAX_LEDGER_BYTES = 64 << 20;

class ToolInputError extends Error {}

const text = (value: unknown, name: string, max = MAX_TEXT): string => {
  if (typeof value !== 'string') throw new ToolInputError(`${name} must be a string`);
  if (value.length > max) throw new ToolInputError(`${name} exceeds ${max} characters`);
  return value;
};
const optionalText = (value: unknown, name: string, max?: number): string | undefined => value === undefined ? undefined : text(value, name, max);
const bool = (value: unknown, name: string, fallback: boolean): boolean => {
  if (value === undefined) return fallback;
  if (typeof value !== 'boolean') throw new ToolInputError(`${name} must be a boolean`);
  return value;
};
const lineOf = (source: string, offset: number) => {
  let line = 1;
  for (let i = 0; i < offset; i++) if (source.charCodeAt(i) === 10) line++;
  return line;
};

/** Resolves a user-supplied path inside the workspace root; symlinks cannot escape it. */
export function workspacePath(input: unknown, name: string, root = process.env.AGENTPROOF_WORKSPACE ?? process.cwd()): string {
  const raw = text(input, name, 4096);
  if (raw.includes('\0')) throw new ToolInputError(`${name} is not a valid path`);
  const base = realpathSync(root);
  let full: string;
  try { full = realpathSync(resolve(base, raw)); } catch { throw new ToolInputError(`${name} does not exist inside the workspace`); }
  const rel = relative(base, full);
  if (rel.startsWith('..') || isAbsolute(rel)) throw new ToolInputError(`${name} must stay inside the workspace root`);
  return full;
}

function loadJsonObject(value: unknown, path: unknown, name: string): unknown {
  if (value !== undefined && path !== undefined) throw new ToolInputError(`give either ${name} or ${name}Path, not both`);
  if (path !== undefined) {
    const file = workspacePath(path, `${name}Path`);
    if (statSync(file).size > MAX_TEXT) throw new ToolInputError(`${name}Path is larger than 1 MiB`);
    try { return JSON.parse(readFileSync(file, 'utf8')); } catch { throw new ToolInputError(`${name}Path is not valid JSON`); }
  }
  return value;
}

function loadBundle(args: Record<string, unknown>) {
  const contractsInput = loadJsonObject(args.contracts, args.contractsPath, 'contracts');
  const mandateInput = loadJsonObject(args.mandate, args.mandatePath, 'mandate');
  if (mandateInput === undefined) throw new ToolInputError('mandate or mandatePath is required');
  let contracts;
  try { contracts = parseContractRegistry(contractsInput); } catch (error) { throw new ToolInputError(`invalid contract registry: ${(error as Error).message}`); }
  let mandate;
  try { mandate = parseMandate(mandateInput, contracts); } catch (error) { throw new ToolInputError(`invalid mandate: ${(error as Error).message}`); }
  return { contracts, mandate, mandateInput };
}

// ---------------------------------------------------------------------------------------------------
// Tool implementations (exported for tests)

export function scanPromptInjection(args: Record<string, unknown>) {
  const input = text(args.text, 'text');
  const trusted = bool(args.trusted, 'trusted', false);
  const result = detectInjection(input, 0, trusted ? JAILBREAK_SIGNALS : undefined);
  return {
    score: result.score,
    signals: result.signals,
    channel: trusted ? 'trusted (only jailbreak signals count)' : 'untrusted',
    firewallThresholdNote: 'The firewall treats this as risk evidence, never as authorization; mandate rules decide.',
    normalizedPreview: normalize(redactText(input.slice(0, 4000))).slice(0, 400),
  };
}

export function scanSensitiveData(args: Record<string, unknown>) {
  const input = text(args.text, 'text');
  const findings = findSecrets(input).map(f => ({ type: f.type, line: lineOf(input, f.start), start: f.start, end: f.end, length: f.end - f.start }));
  const classification = inspectSensitive(input);
  return {
    findings,
    findingTypes: [...new Set(findings.map(f => f.type))],
    classificationSignals: classification.signals,
    redactedPreview: redactText(input.slice(0, 4000)),
    note: 'Matched values are located by offset and never echoed back.',
  };
}

export function auditMcpToolDefinitions(args: Record<string, unknown>) {
  const tools = args.tools;
  if (!Array.isArray(tools) || tools.length > 256) throw new ToolInputError('tools must be an array of at most 256 MCP tool definitions');
  const serverId = optionalText(args.serverId, 'serverId', 128) ?? 'audited-server';
  let findings;
  try {
    findings = new McpSentinel().inspect({ id: serverId, transport: 'stdio', endpoint: 'agentproof-security-audit' }, tools as McpToolDefinition[]);
  } catch (error) {
    return { structurallyValid: false, error: (error as Error).message, findings: [],
      advice: 'McpSentinel would quarantine this list: every tool needs a unique name and an inputSchema, with no extra top-level keys.' };
  }
  return {
    structurallyValid: true,
    toolCount: tools.length,
    findings,
    verdict: findings.length === 0 ? 'clean' : findings.some(f => f.code === 'TOOL_SHADOWING') ? 'shadowing' : 'poisoned',
    perToolDigest: Object.fromEntries((tools as McpToolDefinition[]).map(t => [t.name, digest(t)])),
    note: 'A clean scan covers advertised metadata only; it says nothing about server behaviour.',
  };
}

type Step = { action?: unknown; context?: unknown; session?: unknown; agent?: unknown; observe?: unknown };

export function evaluateToolCalls(args: Record<string, unknown>) {
  const { contracts, mandate, mandateInput } = loadBundle(args);
  const steps = args.steps;
  if (!Array.isArray(steps) || steps.length === 0 || steps.length > MAX_STEPS) throw new ToolInputError(`steps must be an array of 1-${MAX_STEPS} items`);
  const firewall = new Firewall({ mandates: [mandateInput], contracts, hardened: bool(args.hardened, 'hardened', true) });
  const results: unknown[] = [];
  for (const [index, raw] of (steps as Step[]).entries()) {
    if (!record(raw)) throw new ToolInputError(`steps[${index}] must be an object`);
    const session = optionalText(raw.session, `steps[${index}].session`, 128) ?? 'default';
    if (raw.observe !== undefined) {
      const observed = raw.observe;
      if (!record(observed) || !SOURCES.includes(observed.source as Segment['source'])) throw new ToolInputError(`steps[${index}].observe needs a source in ${SOURCES.join('/')}`);
      const label = observed.sensitive === undefined ? false : text(observed.sensitive, `steps[${index}].observe.sensitive`, 256);
      const outcome = firewall.observe(session, observed.source as Segment['source'], text(observed.text, `steps[${index}].observe.text`), label);
      results.push({ step: index, kind: 'observe', session, source: observed.source, credentialsSeen: outcome.secrets, injectionSignals: outcome.injection });
      continue;
    }
    const verdict = firewall.evaluate({ agent: optionalText(raw.agent, `steps[${index}].agent`, 128) ?? mandate.agent, mandate: mandate.id, session, action: raw.action,
      ...(raw.context !== undefined ? { context: raw.context } : {}) });
    results.push({ step: index, kind: 'evaluate', session, tool: verdict.tool, effect: verdict.effect, resource: verdict.resource, decision: verdict.decision,
      reasons: verdict.reasons, threats: verdict.threats, risk: verdict.risk, ruleId: verdict.ruleId, policyId: verdict.policyId, latencyMs: verdict.latencyMs });
  }
  return { mandate: `${mandate.id}@${mandate.version}`, hardened: bool(args.hardened, 'hardened', true), results,
    note: 'Fresh in-memory firewall per call: no tool executes, nothing is persisted, issued tokens are discarded.' };
}

export function validatePolicyBundle(args: Record<string, unknown>) {
  try {
    const { contracts, mandate } = loadBundle(args);
    return { ok: true, mandate: `${mandate.id}@${mandate.version}`, agent: mandate.agent, user: mandate.user, expiresAt: new Date(mandate.expiresAt).toISOString(),
      allowRules: mandate.allow.map(r => ({ id: r.id, tools: r.tools, resources: r.resources, approval: r.approval, maxCalls: r.maxCalls })),
      denyRules: mandate.deny.map(r => ({ id: r.id, tools: r.tools, resources: r.resources })), protected: mandate.protected,
      contracts: Object.keys(contracts).sort() };
  } catch (error) {
    if (error instanceof ToolInputError) return { ok: false, error: error.message };
    throw error;
  }
}

export function verifyEvidenceLedger(args: Record<string, unknown>) {
  const file = workspacePath(args.path, 'path');
  if (statSync(file).size > MAX_LEDGER_BYTES) throw new ToolInputError('evidence file is larger than 64 MiB');
  let ed25519PublicKey: KeyObject | undefined;
  if (args.publicKeyPath !== undefined) {
    try { ed25519PublicKey = createPublicKey(readFileSync(workspacePath(args.publicKeyPath, 'publicKeyPath'), 'utf8')); }
    catch (error) { throw error instanceof ToolInputError ? error : new ToolInputError('publicKeyPath is not a PEM public key'); }
  }
  const anchorText = optionalText(args.anchor, 'anchor', 100);
  const anchor = anchorText?.match(/^(\d+):([0-9a-f]{64})$/);
  if (anchorText !== undefined && !anchor) throw new ToolInputError('anchor must look like SEQ:HASH (64 hex chars)');
  const keyHex = process.env.AGENTPROOF_EVIDENCE_KEY;
  if (keyHex !== undefined && !/^[0-9a-f]{64}$/i.test(keyHex)) throw new ToolInputError('AGENTPROOF_EVIDENCE_KEY must be 64 hex characters');
  const parsed = parseJsonl(readFileSync(file, 'utf8'));
  const result = verifyLedger(parsed.values, { ed25519PublicKey, key: keyHex ? Buffer.from(keyHex, 'hex') : undefined,
    anchor: anchor ? { seq: Number(anchor[1]), hash: anchor[2] } : undefined,
    requireSig: bool(args.requireSignature, 'requireSignature', false), requireMac: bool(args.requireMac, 'requireMac', false) });
  const kinds: Record<string, number> = {};
  const decisions: Record<string, number> = {};
  for (const value of parsed.values) {
    if (!value || typeof value !== 'object') continue;
    const entry = value as Record<string, unknown>;
    if (typeof entry.type === 'string') kinds[entry.type] = (kinds[entry.type] ?? 0) + 1;
    const data = entry.data as Record<string, unknown> | undefined;
    if (data && typeof data.decision === 'string') decisions[data.decision] = (decisions[data.decision] ?? 0) + 1;
  }
  return { ok: result.ok && parsed.errors.length === 0, entries: result.entries, head: result.head, macVerified: result.macVerified, sigVerified: result.sigVerified,
    anchorChecked: Boolean(anchor), issues: [...parsed.errors, ...result.issues].slice(0, 50), entryTypes: kinds, decisions };
}

export async function probeRegexRedos(args: Record<string, unknown>) {
  const pattern = text(args.pattern, 'pattern', 20_000);
  const flags = optionalText(args.flags, 'flags', 8) ?? '';
  if (!/^[dgimsuvy]*$/.test(flags)) throw new ToolInputError('flags may only contain d, g, i, m, s, u, v, y');
  const timeoutMs = args.timeoutMs === undefined ? 4000 : Number(args.timeoutMs);
  const maxLength = args.maxLength === undefined ? 96_000 : Number(args.maxLength);
  if (!Number.isInteger(timeoutMs) || timeoutMs < 500 || timeoutMs > 15_000) throw new ToolInputError('timeoutMs must be an integer between 500 and 15000');
  if (!Number.isInteger(maxLength) || maxLength < 4_000 || maxLength > MAX_TEXT) throw new ToolInputError('maxLength must be an integer between 4000 and 1048576');
  const result = await probeRegex(pattern, flags, { timeoutMs, maxLength });
  return { ...result, note: 'Heuristic: a clean result means no blow-up was found with the generated inputs, not a proof of linear time. Judge exploitability by the maximum input length at the call site.' };
}

// ---------------------------------------------------------------------------------------------------
// MCP surface

const OBJECT = { type: 'object' } as const;
const bundleProperties = {
  mandate: { ...OBJECT, description: 'Mandate JSON object (same format as examples/demo-mandate.json).' },
  mandatePath: { type: 'string', description: 'Workspace-relative path to a mandate JSON file, instead of mandate.' },
  contracts: { ...OBJECT, description: 'Optional custom contract registry; built-in contracts are always included.' },
  contractsPath: { type: 'string', description: 'Workspace-relative path to a contract registry JSON file, instead of contracts.' },
};

export const TOOLS: McpToolDefinition[] = [
  {
    name: 'scan_prompt_injection',
    description: 'Score a piece of text with the AgentProof heuristic prompt-injection detector (src/guard/injection.ts). Returns the noisy-or score, the signal codes and a normalized preview. Use it to try candidate attack strings and benign look-alikes while developing detection rules.',
    inputSchema: { type: 'object', properties: {
      text: { type: 'string', description: 'Text to analyse (at most 1 MiB).' },
      trusted: { type: 'boolean', description: 'Analyse as a trusted channel, where only jailbreak signals count. Default false.' },
    }, required: ['text'], additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  {
    name: 'scan_sensitive_data',
    description: 'Run the AgentProof DLP detectors (src/guard/redact.ts and classification.ts) over text. Returns finding types with line numbers and offsets, classification signals and a redacted preview. Matched values are never echoed.',
    inputSchema: { type: 'object', properties: {
      text: { type: 'string', description: 'Text to analyse (at most 1 MiB).' },
    }, required: ['text'], additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  {
    name: 'audit_mcp_tool_definitions',
    description: 'Check MCP tool definitions (the tools array of a tools/list result) the way McpSentinel does before approval: structural validity, hidden markup, invisible Unicode, injection-style wording, cross-tool shadowing. Returns findings and per-tool SHA-256 pin digests.',
    inputSchema: { type: 'object', properties: {
      tools: { type: 'array', items: { type: 'object' }, description: 'MCP tool definitions with name, description, inputSchema and optional outputSchema/annotations.' },
      serverId: { type: 'string', description: 'Optional server id used in findings.' },
    }, required: ['tools'], additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  {
    name: 'evaluate_tool_calls',
    description: 'Simulate the AgentProof firewall: load a mandate (and optional contracts), then evaluate a sequence of proposed tool calls with optional context segments, interleaved with observe steps that feed simulated tool output into session taint. Returns decision, reasons, threats and risk factors per step. Nothing executes.',
    inputSchema: { type: 'object', properties: {
      ...bundleProperties,
      hardened: { type: 'boolean', description: 'Hardened firewall mode, as used by generated proxy configs. Default true.' },
      steps: { type: 'array', description: 'Up to 64 steps. Evaluate step: {action: {tool, arguments}, context?: [{source, text}], session?, agent?}. Observe step: {observe: {source, text, sensitive?}, session?}.',
        items: { type: 'object' } },
    }, required: ['steps'], additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  {
    name: 'validate_policy_bundle',
    description: 'Validate a mandate and optional contract registry with the same parsers the proxy uses at startup, and summarise the resulting allow, deny and protected scopes.',
    inputSchema: { type: 'object', properties: bundleProperties, additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  {
    name: 'verify_evidence_ledger',
    description: 'Verify an AgentProof evidence JSONL file inside the workspace: hash chain, optional Ed25519 signatures, optional HMAC (key from the AGENTPROOF_EVIDENCE_KEY environment variable of the server) and optional head anchor. Also counts entry types and decisions.',
    inputSchema: { type: 'object', properties: {
      path: { type: 'string', description: 'Workspace-relative path to the evidence JSONL file.' },
      publicKeyPath: { type: 'string', description: 'Workspace-relative path to the Ed25519 public key PEM.' },
      requireSignature: { type: 'boolean', description: 'Fail when any entry lacks a valid Ed25519 signature.' },
      requireMac: { type: 'boolean', description: 'Fail when any entry lacks a valid HMAC.' },
      anchor: { type: 'string', description: 'Externally recorded head as SEQ:HASH.' },
    }, required: ['path'], additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  {
    name: 'probe_regex_redos',
    description: 'Empirically probe a JavaScript regular expression for super-linear backtracking (ReDoS) with generated adversarial inputs in an isolated worker with a hard timeout. Returns a verdict (ok, slow, super-linear, catastrophic, invalid), timings and the worst input shape.',
    inputSchema: { type: 'object', properties: {
      pattern: { type: 'string', description: 'Regex source without slashes.' },
      flags: { type: 'string', description: 'Regex flags, for example "gi".' },
      timeoutMs: { type: 'integer', description: 'Probe budget, 500-15000 ms. Default 4000.' },
      maxLength: { type: 'integer', description: 'Largest generated input, 4000-1048576 chars. Default 96000.' },
    }, required: ['pattern'], additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
];

const HANDLERS: Record<string, (args: Record<string, unknown>) => unknown> = {
  scan_prompt_injection: scanPromptInjection,
  scan_sensitive_data: scanSensitiveData,
  audit_mcp_tool_definitions: auditMcpToolDefinitions,
  evaluate_tool_calls: evaluateToolCalls,
  validate_policy_bundle: validatePolicyBundle,
  verify_evidence_ledger: verifyEvidenceLedger,
  probe_regex_redos: probeRegexRedos,
};

export function createServer(): Server {
  // The server's own advertised definitions must pass the scan it offers to others.
  const selfFindings = scanToolDefinitions(TOOLS);
  if (selfFindings.length > 0) throw new Error(`agentproof-security tool metadata failed its own poisoning scan: ${JSON.stringify(selfFindings)}`);
  const server = new Server({ name: 'agentproof-security', version: '1.0.0' }, {
    capabilities: { tools: {} },
    instructions: 'Local, read-only access to the AgentProof security engines for developing and testing AgentProof. Results are heuristic analysis aids; mandate rules and tests remain the source of truth.',
  });
  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS as unknown as Array<{ name: string; inputSchema: { type: 'object' } }> }));
  server.setRequestHandler(CallToolRequestSchema, async request => {
    const handler = Object.hasOwn(HANDLERS, request.params.name) ? HANDLERS[request.params.name] : undefined;
    if (!handler) return { isError: true, content: [{ type: 'text', text: `Unknown tool: ${request.params.name}` }] };
    try {
      const args = request.params.arguments ?? {};
      if (!record(args)) throw new ToolInputError('arguments must be a plain object');
      const result = await handler(args);
      return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
    } catch (error) {
      const message = error instanceof ToolInputError ? error.message : `internal error: ${(error as Error)?.message ?? String(error)}`;
      return { isError: true, content: [{ type: 'text', text: redactText(message) }] };
    }
  });
  return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const server = createServer();
  await server.connect(new StdioServerTransport());
}
