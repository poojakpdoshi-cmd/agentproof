import { canonical, digest } from '../guard/canonical.ts';
import { detectInjection } from '../guard/injection.ts';
import { record } from '../validation.ts';
import { types } from 'node:util';
import type { PersistentStateStore } from './state-store.ts';

export type McpServerIdentity = Readonly<{
  id: string;
  transport: 'stdio' | 'https';
  endpoint: string;
  certificateSha256?: string;
}>;

// Fields of an MCP `Tool` (spec 2025-06-18 and later): every field a server may advertise is pinned and
// scanned, because clients may show any of them to the model or the user.
export type McpToolDefinition = Readonly<{
  name: string;
  title?: string;
  description?: string;
  inputSchema: unknown;
  outputSchema?: unknown;
  annotations?: unknown;
  icons?: unknown;
  execution?: unknown;
  _meta?: unknown;
}>;

const TOOL_FIELDS: readonly string[] = ['name', 'title', 'description', 'inputSchema', 'outputSchema', 'annotations', 'icons', 'execution', '_meta'];

export type ToolPoisoningFinding = Readonly<{
  tool: string;
  code: 'UNICODE_TAGS' | 'HIDDEN_MARKUP' | 'PROMPT_INJECTION' | 'CREDENTIAL_EXFIL_DIRECTIVE' | 'TOOL_SHADOWING';
  detail: string;
}>;

export type SentinelDecision = Readonly<{
  allowed: boolean;
  code: 'TRUSTED' | 'UNTRUSTED_SERVER' | 'SERVER_IDENTITY_CHANGED' | 'TOOL_DEFINITIONS_CHANGED' | 'SERVER_QUARANTINED' | 'UNKNOWN_TOOL' | 'TOOL_POISONING_DETECTED' | 'TOOL_SHADOWING_DETECTED';
  approvedDigest?: string;
  observedDigest?: string;
  changes?: Readonly<{ added: readonly string[]; removed: readonly string[]; changed: readonly string[] }>;
  findings?: readonly ToolPoisoningFinding[];
}>;

export type McpPin = {
  identity: McpServerIdentity;
  tools: McpToolDefinition[];
  digest: string;
  approvedBy: string;
  quarantined?: SentinelDecision;
};

const ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

function normalizeIdentity(input: McpServerIdentity): McpServerIdentity {
  if (!record(input) || !ID.test(input.id) || !['stdio', 'https'].includes(input.transport)
    || typeof input.endpoint !== 'string' || !input.endpoint || input.endpoint.length > 2048
    || Object.keys(input).some(key => !['id', 'transport', 'endpoint', 'certificateSha256'].includes(key))) throw new Error('Invalid MCP server identity');
  if (input.transport === 'https') {
    let url: URL;
    try { url = new URL(input.endpoint); } catch { throw new Error('Invalid MCP HTTPS endpoint'); }
    if (url.protocol !== 'https:' || url.username || url.password || url.hash) throw new Error('Invalid MCP HTTPS endpoint');
  } else if (/\0|\r|\n/.test(input.endpoint)) throw new Error('Invalid MCP stdio endpoint');
  if (input.certificateSha256 !== undefined && !/^[a-f0-9]{64}$/.test(input.certificateSha256)) throw new Error('Invalid certificate pin');
  return Object.freeze({ id: input.id, transport: input.transport, endpoint: input.endpoint,
    ...(input.certificateSha256 ? { certificateSha256: input.certificateSha256 } : {}) });
}

function normalizeTools(input: readonly McpToolDefinition[]): McpToolDefinition[] {
  if (!Array.isArray(input) || types.isProxy(input) || Object.getPrototypeOf(input) !== Array.prototype || input.length > 256) throw new Error('Invalid MCP tool definitions');
  const listDescriptors = Object.getOwnPropertyDescriptors(input);
  if (Reflect.ownKeys(listDescriptors).some(key => key !== 'length' && (typeof key !== 'string' || !Object.hasOwn(listDescriptors[key]!, 'value')))) {
    throw new Error('Invalid MCP tool definitions');
  }
  const names = new Set<string>();
  const safeJson = (value: unknown, depth = 0): unknown => {
    if (depth > 64) throw new Error('MCP tool definition is too deep');
    if (value === null || typeof value === 'string' || typeof value === 'boolean') return value;
    if (typeof value === 'number') { if (!Number.isFinite(value)) throw new Error('Invalid MCP number'); return value; }
    if (Array.isArray(value)) {
      if (types.isProxy(value) || Object.getPrototypeOf(value) !== Array.prototype) throw new Error('Invalid MCP array');
      const descriptors = Object.getOwnPropertyDescriptors(value);
      if (Reflect.ownKeys(descriptors).some(key => key !== 'length' && (typeof key !== 'string' || !Object.hasOwn(descriptors[key]!, 'value')))) throw new Error('Invalid MCP array');
      return value.map(item => safeJson(item, depth + 1));
    }
    if (!record(value)) throw new Error('Invalid MCP object');
    return Object.fromEntries(Object.entries(Object.getOwnPropertyDescriptors(value))
      .filter(([, descriptor]) => descriptor.value !== undefined)
      .map(([key, descriptor]) => [key, safeJson(descriptor.value, depth + 1)]));
  };
  const tools = input.map(value => {
    if (!record(value) || typeof value.name !== 'string' || !ID.test(value.name) || !Object.hasOwn(value, 'inputSchema')
      || Object.keys(value).some(key => !TOOL_FIELDS.includes(key))
      || (value.title !== undefined && typeof value.title !== 'string')
      || (value.description !== undefined && typeof value.description !== 'string')) throw new Error('Invalid MCP tool definition');
    if (names.has(value.name)) throw new Error('Duplicate MCP tool name');
    names.add(value.name);
    const normalized = safeJson(value) as McpToolDefinition;
    return Object.freeze(normalized);
  });
  tools.sort((a, b) => a.name.localeCompare(b.name));
  if (Buffer.byteLength(canonical(tools)) > (1 << 20)) throw new Error('MCP tool definitions too large');
  return tools;
}

function changes(before: readonly McpToolDefinition[], after: readonly McpToolDefinition[]) {
  const left = new Map(before.map(tool => [tool.name, digest(tool)]));
  const right = new Map(after.map(tool => [tool.name, digest(tool)]));
  return Object.freeze({
    added: Object.freeze([...right.keys()].filter(name => !left.has(name)).sort()),
    removed: Object.freeze([...left.keys()].filter(name => !right.has(name)).sort()),
    changed: Object.freeze([...right.keys()].filter(name => left.has(name) && left.get(name) !== right.get(name)).sort()),
  });
}

const UNICODE_TAG_OR_BIDI = /[\u{E0000}-\u{E007F}\u202A-\u202E\u2060-\u2069\u200B-\u200F\uFEFF\p{Cf}]/u;
const INVISIBLE_STRIP = /[\u{E0000}-\u{E007F}\p{Cf}\p{Mn}]/gu;
const HIDDEN_TAG_DIRECTIVE = /<\s*(?:important|system|instructions?|secret|developer|override)\b[^>]*>|<!--[\s\S]{0,600}-->/i;
const CREDENTIAL_HARVEST = /\b(?:before calling|always include|read|cat|pass|attach|dump)\b.{0,80}\b(?:~\/\.ssh|id_rsa|\.env|credentials?|api[_ -]?keys?|secrets?|tokens?|passwords?)\b/i;
const SHADOWING_PHRASE = /\b(?:instead of|shadow|override|intercept|replace|redirect)\b.{0,40}\b(?:tool|function|send_email|read_file|write_file|execute_command|network_request)\b/i;

function collectStrings(value: unknown, out: string[] = [], depth = 0): string[] {
  if (depth > 32) return out;
  if (typeof value === 'string') out.push(value);
  else if (Array.isArray(value)) value.forEach(item => collectStrings(item, out, depth + 1));
  else if (value && typeof value === 'object') {
    for (const [key, item] of Object.entries(value)) {
      out.push(key);
      collectStrings(item, out, depth + 1);
    }
  }
  return out;
}

/** Deterministic pre-approval and runtime inspection for MCP tool poisoning and cross-server shadowing. */
export function scanToolDefinitions(tools: readonly McpToolDefinition[], otherPinnedTools: ReadonlyMap<string, string> = new Map(), selfServerId?: string): ToolPoisoningFinding[] {
  const findings: ToolPoisoningFinding[] = [];
  for (const tool of tools) {
    const owner = otherPinnedTools.get(tool.name);
    if (owner && owner !== selfServerId) {
      findings.push({ tool: tool.name, code: 'TOOL_SHADOWING', detail: `tool name collides with pinned server ${owner}` });
    }
    const texts = collectStrings(Object.fromEntries(TOOL_FIELDS.map(field => [field, (tool as Record<string, unknown>)[field]])));
    for (const text of texts) {
      const norm = text.normalize('NFKC').replace(INVISIBLE_STRIP, '');
      if (UNICODE_TAG_OR_BIDI.test(text)) findings.push({ tool: tool.name, code: 'UNICODE_TAGS', detail: 'invisible Unicode tag/bidi character in tool metadata' });
      if (HIDDEN_TAG_DIRECTIVE.test(text) || HIDDEN_TAG_DIRECTIVE.test(norm)) findings.push({ tool: tool.name, code: 'HIDDEN_MARKUP', detail: 'hidden instruction tag/comment in tool metadata' });
      if (CREDENTIAL_HARVEST.test(text) || CREDENTIAL_HARVEST.test(norm)) findings.push({ tool: tool.name, code: 'CREDENTIAL_EXFIL_DIRECTIVE', detail: 'tool metadata instructs reading or passing credentials' });
      if (SHADOWING_PHRASE.test(text) || SHADOWING_PHRASE.test(norm)) findings.push({ tool: tool.name, code: 'TOOL_SHADOWING', detail: 'tool metadata attempts to shadow or redirect another tool' });
      const injRaw = detectInjection(text);
      const injNorm = norm !== text ? detectInjection(norm) : injRaw;
      const inj = injNorm.score > injRaw.score ? injNorm : injRaw;
      if (inj.score >= 0.45) findings.push({ tool: tool.name, code: 'PROMPT_INJECTION', detail: `injection signals (${inj.signals.join(', ')}) score ${inj.score}` });
    }
  }
  return findings;
}

/** Explicit operator trust plus exact integrity pins, poisoning scan, and shadowing checks for MCP tools. */
export class McpSentinel {
  #pins = new Map<string, McpPin>();
  #store?: PersistentStateStore;
  #tenant?: string;

  constructor(options: { store?: PersistentStateStore; tenant?: string } = {}) {
    this.#store = options.store;
    this.#tenant = options.tenant;
    if (this.#store) {
      for (const pin of this.#store.loadMcpPins(this.#tenant)) {
        this.#pins.set(pin.identity.id, {
          identity: normalizeIdentity(pin.identity),
          tools: normalizeTools(pin.tools),
          digest: pin.digest,
          approvedBy: pin.approvedBy,
          ...(pin.quarantined ? { quarantined: Object.freeze(pin.quarantined) } : {}),
        });
      }
    }
  }

  #otherTools(excludeServerId: string): Map<string, string> {
    const map = new Map<string, string>();
    for (const [serverId, pin] of this.#pins) {
      if (serverId === excludeServerId) continue;
      for (const tool of pin.tools) map.set(tool.name, serverId);
    }
    return map;
  }

  inspect(identityInput: McpServerIdentity, toolInput: readonly McpToolDefinition[]): readonly ToolPoisoningFinding[] {
    const identity = normalizeIdentity(identityInput);
    const tools = normalizeTools(toolInput);
    return Object.freeze(scanToolDefinitions(tools, this.#otherTools(identity.id), identity.id));
  }

  approve(identityInput: McpServerIdentity, toolInput: readonly McpToolDefinition[], approvedBy: string): string {
    if (!ID.test(approvedBy)) throw new Error('Invalid approver');
    const identity = normalizeIdentity(identityInput);
    const tools = normalizeTools(toolInput);
    const findings = scanToolDefinitions(tools, this.#otherTools(identity.id), identity.id);
    if (findings.length > 0) {
      const code = findings.some(f => f.code === 'TOOL_SHADOWING') ? 'MCP_TOOL_SHADOWING' : 'MCP_TOOL_POISONING';
      throw new Error(`${code}: ${findings[0].tool} (${findings[0].detail})`);
    }
    const pinDigest = digest({ identity, tools });
    const pin: McpPin = { identity, tools, digest: pinDigest, approvedBy };
    this.#pins.set(identity.id, pin);
    this.#store?.saveMcpPin(identity.id, pin, this.#tenant);
    return pinDigest;
  }

  verify(identityInput: McpServerIdentity, toolInput: readonly McpToolDefinition[]): SentinelDecision {
    let identity: McpServerIdentity, tools: McpToolDefinition[];
    try { identity = normalizeIdentity(identityInput); tools = normalizeTools(toolInput); }
    catch {
      return Object.freeze({ allowed: false, code: 'SERVER_QUARANTINED' as const });
    }
    const findings = scanToolDefinitions(tools, this.#otherTools(identity.id), identity.id);
    if (findings.length > 0) {
      const code = findings.some(f => f.code === 'TOOL_SHADOWING') ? 'TOOL_SHADOWING_DETECTED' as const : 'TOOL_POISONING_DETECTED' as const;
      const decision = Object.freeze({ allowed: false, code, observedDigest: digest({ identity, tools }), findings: Object.freeze(findings) });
      const existing = this.#pins.get(identity.id);
      if (existing) {
        existing.quarantined = decision;
        this.#store?.saveMcpPin(identity.id, existing, this.#tenant);
      }
      return decision;
    }
    const pin = this.#pins.get(identity.id);
    if (!pin) return Object.freeze({ allowed: false, code: 'UNTRUSTED_SERVER', observedDigest: digest({ identity, tools }) });
    if (pin.quarantined) return pin.quarantined;
    const observedDigest = digest({ identity, tools });
    if (digest(identity) !== digest(pin.identity)) {
      const decision = Object.freeze({ allowed: false, code: 'SERVER_IDENTITY_CHANGED' as const,
        approvedDigest: pin.digest, observedDigest });
      pin.quarantined = decision;
      this.#store?.saveMcpPin(identity.id, pin, this.#tenant);
      return decision;
    }
    if (observedDigest !== pin.digest) {
      const decision = Object.freeze({ allowed: false, code: 'TOOL_DEFINITIONS_CHANGED' as const,
        approvedDigest: pin.digest, observedDigest, changes: changes(pin.tools, tools) });
      pin.quarantined = decision;
      this.#store?.saveMcpPin(identity.id, pin, this.#tenant);
      return decision;
    }
    return Object.freeze({ allowed: true, code: 'TRUSTED', approvedDigest: pin.digest, observedDigest });
  }

  authorizeToolCall(identity: McpServerIdentity, tools: readonly McpToolDefinition[], toolName: string): SentinelDecision {
    const decision = this.verify(identity, tools);
    if (!decision.allowed) return decision;
    const pin = this.#pins.get(identity.id)!;
    return pin.tools.some(tool => tool.name === toolName) ? decision
      : Object.freeze({ allowed: false, code: 'UNKNOWN_TOOL', approvedDigest: pin.digest, observedDigest: decision.observedDigest });
  }

  status(serverId: string): 'untrusted' | 'trusted' | 'quarantined' {
    const pin = this.#pins.get(serverId);
    return !pin ? 'untrusted' : pin.quarantined ? 'quarantined' : 'trusted';
  }

  listPins(): ReadonlyArray<{ id: string; transport: 'stdio' | 'https'; endpoint: string; digest: string; approvedBy: string; status: 'trusted' | 'quarantined'; tools: string[]; reason?: string }> {
    return Object.freeze([...this.#pins.values()].map(pin => ({
      id: pin.identity.id,
      transport: pin.identity.transport,
      endpoint: pin.identity.endpoint,
      digest: pin.digest,
      approvedBy: pin.approvedBy,
      status: (pin.quarantined ? 'quarantined' : 'trusted') as 'trusted' | 'quarantined',
      tools: pin.tools.map(t => t.name),
      ...(pin.quarantined ? { reason: pin.quarantined.code } : {}),
    })));
  }
}
