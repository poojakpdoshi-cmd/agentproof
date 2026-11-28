import { canonical, digest } from '../guard/canonical.ts';
import { record } from '../validation.ts';
import { types } from 'node:util';

export type McpServerIdentity = Readonly<{
  id: string;
  transport: 'stdio' | 'https';
  endpoint: string;
  certificateSha256?: string;
}>;

export type McpToolDefinition = Readonly<{
  name: string;
  description?: string;
  inputSchema: unknown;
  outputSchema?: unknown;
  annotations?: unknown;
}>;

export type SentinelDecision = Readonly<{
  allowed: boolean;
  code: 'TRUSTED' | 'UNTRUSTED_SERVER' | 'SERVER_IDENTITY_CHANGED' | 'TOOL_DEFINITIONS_CHANGED' | 'SERVER_QUARANTINED' | 'UNKNOWN_TOOL';
  approvedDigest?: string;
  observedDigest?: string;
  changes?: Readonly<{ added: readonly string[]; removed: readonly string[]; changed: readonly string[] }>;
}>;

type Pin = {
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
    return Object.fromEntries(Object.entries(Object.getOwnPropertyDescriptors(value)).map(([key, descriptor]) => [key, safeJson(descriptor.value, depth + 1)]));
  };
  const tools = input.map(value => {
    if (!record(value) || typeof value.name !== 'string' || !ID.test(value.name) || !Object.hasOwn(value, 'inputSchema')
      || Object.keys(value).some(key => !['name', 'description', 'inputSchema', 'outputSchema', 'annotations'].includes(key))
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

/** Explicit operator trust plus exact integrity pins for advertised MCP tool definitions. */
export class McpSentinel {
  #pins = new Map<string, Pin>();

  approve(identityInput: McpServerIdentity, toolInput: readonly McpToolDefinition[], approvedBy: string): string {
    if (!ID.test(approvedBy)) throw new Error('Invalid approver');
    const identity = normalizeIdentity(identityInput);
    const tools = normalizeTools(toolInput);
    const pinDigest = digest({ identity, tools });
    this.#pins.set(identity.id, { identity, tools, digest: pinDigest, approvedBy });
    return pinDigest;
  }

  verify(identityInput: McpServerIdentity, toolInput: readonly McpToolDefinition[]): SentinelDecision {
    let identity: McpServerIdentity, tools: McpToolDefinition[];
    try { identity = normalizeIdentity(identityInput); tools = normalizeTools(toolInput); }
    catch {
      const decision = Object.freeze({ allowed: false, code: 'SERVER_QUARANTINED' as const });
      if (record(identityInput) && typeof identityInput.id === 'string') {
        const pin = this.#pins.get(identityInput.id);
        if (pin) pin.quarantined = decision;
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
      return decision;
    }
    if (observedDigest !== pin.digest) {
      const decision = Object.freeze({ allowed: false, code: 'TOOL_DEFINITIONS_CHANGED' as const,
        approvedDigest: pin.digest, observedDigest, changes: changes(pin.tools, tools) });
      pin.quarantined = decision;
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
}
