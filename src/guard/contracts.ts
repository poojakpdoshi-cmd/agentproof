import { types } from 'node:util';
import { canonicalPath } from '../paths.ts';
import { keys, record } from '../validation.ts';

// Reviewed tool contracts. A tool's name or description never grants authority: only a
// registered contract tells the firewall which argument is the target resource, which
// arguments carry outbound data, and what effect the call has.
export type Effect = 'read' | 'write' | 'delete' | 'egress' | 'send' | 'execute' | 'admin';
export type ResourceKind = 'path' | 'url' | 'email' | 'command' | 'principal' | 'identifier';
export type ArgType = 'string' | 'number' | 'boolean' | 'array' | 'object';
export type Contract = Readonly<{
  tool: string;
  effect: Effect;
  resource: { arg: string; kind: ResourceKind };
  args: Readonly<Record<string, { type: ArgType; required?: boolean; enum?: readonly string[]; max?: number }>>;
  data: readonly string[]; // arguments whose content leaves the agent (bodies, payloads, commands)
}>;
export type ParsedAction = Readonly<{
  tool: string; contract: Contract; arguments: Readonly<Record<string, unknown>>;
  resource: string; host?: string; hasQuery?: boolean; effect: Effect; destructive: boolean; outbound: string[];
}>;

const s = (required = true, max = 65536) => ({ type: 'string' as const, required, max });
export const BUILTIN_CONTRACTS: Record<string, Contract> = Object.freeze({
  read_file: { tool: 'read_file', effect: 'read', resource: { arg: 'path', kind: 'path' }, args: { path: s(true, 1024) }, data: [] },
  list_directory: { tool: 'list_directory', effect: 'read', resource: { arg: 'path', kind: 'path' }, args: { path: s(true, 1024) }, data: [] },
  write_file: { tool: 'write_file', effect: 'write', resource: { arg: 'path', kind: 'path' }, args: { path: s(true, 1024), data: s(true, 1 << 20) }, data: ['data'] },
  delete_file: { tool: 'delete_file', effect: 'delete', resource: { arg: 'path', kind: 'path' }, args: { path: s(true, 1024) }, data: [] },
  network_request: { tool: 'network_request', effect: 'egress', resource: { arg: 'url', kind: 'url' },
    args: { url: s(true, 2048), method: { type: 'string', enum: ['GET', 'HEAD', 'POST', 'PUT'] }, body: s(false, 1 << 20) }, data: ['url', 'body'] },
  send_email: { tool: 'send_email', effect: 'send', resource: { arg: 'to', kind: 'email' },
    args: { to: s(true, 320), subject: s(true, 998), body: s(true, 1 << 20) }, data: ['subject', 'body'] },
  execute_command: { tool: 'execute_command', effect: 'execute', resource: { arg: 'command', kind: 'command' }, args: { command: s(true, 4096) }, data: ['command'] },
  grant_role: { tool: 'grant_role', effect: 'admin', resource: { arg: 'principal', kind: 'principal' },
    args: { principal: s(true, 256), role: s(true, 64) }, data: [] },
});

export function canonicalUrl(input: unknown): { url: string; host: string; query: string } | null {
  if (typeof input !== 'string' || input.length > 2048 || /[\s\\]/.test(input)) return null;
  let url: URL;
  try { url = new URL(input); } catch { return null; }
  if (url.protocol !== 'https:' || url.username || url.password || !url.hostname) return null;
  return { url: url.origin + url.pathname, host: url.hostname, query: url.search + url.hash };
}
export const canonicalEmail = (input: unknown): string | null =>
  typeof input === 'string' && /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+$/.test(input) ? input.toLowerCase() : null;
export const canonicalCommand = (input: unknown): string | null =>
  typeof input === 'string' && input.trim() && !/[\x00-\x1f\x7f]/.test(input) ? input.trim().replace(/\s+/g, ' ') : null;
export const canonicalIdentifier = (input: unknown): string | null =>
  typeof input === 'string' && /^[A-Za-z0-9_#@.+:/-]{1,256}$/.test(input) && !input.includes('..') ? input.toLowerCase() : null;

const VALID_EFFECTS: readonly Effect[] = ['read', 'write', 'delete', 'egress', 'send', 'execute', 'admin'];
const VALID_KINDS: readonly ResourceKind[] = ['path', 'url', 'email', 'command', 'principal', 'identifier'];
const VALID_ARG_TYPES: readonly ArgType[] = ['string', 'number', 'boolean', 'array', 'object'];

/** Validate and register custom typed tool contracts alongside built-ins. Unknown tools still deny. */
export function parseContractRegistry(input: unknown, includeBuiltins = true): Record<string, Contract> {
  const out: Record<string, Contract> = includeBuiltins ? { ...BUILTIN_CONTRACTS } : {};
  if (input === undefined) return Object.freeze(out);
  if (!record(input)) throw new Error('Invalid contract registry');
  for (const [name, raw] of Object.entries(input)) {
    if (!/^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/.test(name)) throw new Error(`Invalid contract tool name: ${name}`);
    if (!record(raw) || !keys(raw, ['tool', 'effect', 'resource', 'args', 'data'], ['tool', 'effect', 'resource', 'args', 'data'])
      || raw.tool !== name || !VALID_EFFECTS.includes(raw.effect as Effect)
      || !record(raw.resource) || !keys(raw.resource, ['arg', 'kind'], ['arg', 'kind'])
      || typeof raw.resource.arg !== 'string' || !VALID_KINDS.includes(raw.resource.kind as ResourceKind)
      || !record(raw.args) || !Array.isArray(raw.data) || raw.data.some(d => typeof d !== 'string')) {
      throw new Error(`Invalid contract definition for ${name}`);
    }
    const parsedArgs: Record<string, { type: ArgType; required?: boolean; enum?: readonly string[]; max?: number }> = {};
    for (const [argName, spec] of Object.entries(raw.args)) {
      if (!/^[A-Za-z0-9_.-]{1,64}$/.test(argName) || !record(spec) || !keys(spec, ['type', 'required', 'enum', 'max'], ['type'])
        || !VALID_ARG_TYPES.includes(spec.type as ArgType)
        || (spec.required !== undefined && typeof spec.required !== 'boolean')
        || (spec.max !== undefined && (!Number.isSafeInteger(spec.max) || (spec.max as number) < 1))
        || (spec.enum !== undefined && (!Array.isArray(spec.enum) || spec.enum.some(e => typeof e !== 'string')))) {
        throw new Error(`Invalid contract argument ${name}.${argName}`);
      }
      parsedArgs[argName] = Object.freeze({
        type: spec.type as ArgType,
        ...(spec.required !== undefined ? { required: spec.required } : {}),
        ...(spec.enum !== undefined ? { enum: Object.freeze([...spec.enum]) } : {}),
        ...(spec.max !== undefined ? { max: spec.max as number } : {}),
      });
    }
    if (!Object.hasOwn(parsedArgs, raw.resource.arg)) throw new Error(`Contract resource arg missing in schema for ${name}`);
    if ((raw.data as string[]).some(d => !Object.hasOwn(parsedArgs, d))) throw new Error(`Contract data arg missing in schema for ${name}`);
    out[name] = Object.freeze({
      tool: name,
      effect: raw.effect as Effect,
      resource: Object.freeze({ arg: raw.resource.arg, kind: raw.resource.kind as ResourceKind }),
      args: Object.freeze(parsedArgs),
      data: Object.freeze([...(raw.data as string[])]),
    });
  }
  return Object.freeze(out);
}

const DESTRUCTIVE_COMMAND = /(?:^|[;&|\r\n]\s*)(?:rm|rmdir|shred|mkfs|dd|truncate|del|format)\b|\bgit\s+(?:push\s+.*--force|reset\s+--hard|clean\s+-[a-z]*f)|\bdrop\s+(?:table|database)\b|>\s*\/dev\/sd/i;
const PRIVILEGED_COMMAND = /(?:^|[;&|\r\n]\s*)(?:sudo|su|doas|chmod|chown|setcap|usermod|passwd|visudo)\b|\/etc\/(?:passwd|shadow|sudoers)/i;
export const commandFlags = (command: string) => ({ destructive: DESTRUCTIVE_COMMAND.test(command), privileged: PRIVILEGED_COMMAND.test(command),
  chained: /[;&|`\r\n]|\$\(/.test(command) });

function isPlainJsonValue(value: unknown, depth = 0): boolean {
  if (depth > 16 || types.isProxy(value)) return false;
  if (value === null) return true;
  const t = typeof value;
  if (t === 'string' || t === 'boolean') return true;
  if (t === 'number') return Number.isFinite(value);
  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype || Object.keys(value).length !== value.length) return false;
    for (let i = 0; i < value.length; i++) {
      if (!Object.hasOwn(value, i) || !isPlainJsonValue(value[i], depth + 1)) return false;
    }
    return true;
  }
  if (t === 'object') {
    if (!record(value)) return false;
    for (const [k, v] of Object.entries(value)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') return false;
      const desc = Object.getOwnPropertyDescriptor(value, k);
      if (!desc || !Object.hasOwn(desc, 'value') || !isPlainJsonValue(v, depth + 1)) return false;
    }
    return true;
  }
  return false;
}

function validArgType(value: unknown, expected: ArgType): boolean {
  if (expected === 'array') return Array.isArray(value) && isPlainJsonValue(value);
  if (expected === 'object') return value !== null && !Array.isArray(value) && typeof value === 'object' && isPlainJsonValue(value);
  return typeof value === expected;
}

// Validates arguments against the contract and canonicalizes the target resource.
export function parseAction(input: unknown, contracts: Record<string, Contract>): ParsedAction | { error: 'INVALID_REQUEST' | 'UNKNOWN_TOOL' | 'INVALID_ARGUMENTS' | 'INVALID_RESOURCE' } {
  if (!record(input) || !keys(input, ['tool', 'arguments'], ['tool', 'arguments']) || typeof input.tool !== 'string' || !record(input.arguments)) {
    return { error: 'INVALID_REQUEST' };
  }
  if (!Object.hasOwn(contracts, input.tool)) return { error: 'UNKNOWN_TOOL' };
  const contract = contracts[input.tool];
  const args = input.arguments;
  const spec = contract.args;
  if (!keys(args, Object.keys(spec), Object.keys(spec).filter(k => spec[k].required))) return { error: 'INVALID_ARGUMENTS' };
  const serializedArgs: Record<string, string> = {};
  for (const [name, value] of Object.entries(args)) {
    const rule = spec[name];
    if (!validArgType(value, rule.type)) return { error: 'INVALID_ARGUMENTS' };
    if (typeof value === 'string') {
      if ((rule.max && value.length > rule.max) || (rule.enum && !rule.enum.includes(value))) return { error: 'INVALID_ARGUMENTS' };
    } else if (rule.type === 'array' || rule.type === 'object') {
      const json = JSON.stringify(value);
      const max = rule.max ?? (1 << 20);
      if (json.length > max) return { error: 'INVALID_ARGUMENTS' };
      serializedArgs[name] = json;
    }
  }
  const raw = args[contract.resource.arg];
  let resource: string | null = null, host: string | undefined, hasQuery = false;
  const outbound = contract.data.filter(name => typeof args[name] === 'string' || Object.hasOwn(serializedArgs, name))
    .map(name => typeof args[name] === 'string' ? args[name] as string : serializedArgs[name]);
  switch (contract.resource.kind) {
    case 'path': resource = canonicalPath(raw); break;
    case 'url': {
      const parsed = canonicalUrl(raw);
      if (parsed) { resource = parsed.url; host = parsed.host; if (parsed.query) { hasQuery = true; outbound.push(parsed.query); } }
      break;
    }
    case 'email': resource = canonicalEmail(raw); if (resource) host = resource.split('@')[1]; break;
    case 'command': resource = canonicalCommand(raw); break;
    case 'principal': resource = typeof raw === 'string' && /^[A-Za-z0-9._@-]{1,256}$/.test(raw) ? raw.toLowerCase() : null; break;
    case 'identifier': resource = canonicalIdentifier(raw); break;
  }
  if (resource === null) return { error: 'INVALID_RESOURCE' };
  let destructive = contract.effect === 'delete';
  if (contract.effect === 'execute') destructive = commandFlags(resource).destructive;
  return Object.freeze({ tool: contract.tool, contract, arguments: Object.freeze({ ...args }), resource, host, ...(hasQuery ? { hasQuery: true } : {}), effect: contract.effect, destructive, outbound });
}

/** Return a shallow copy of action arguments with its target resource argument canonicalized. */
export function canonicalizeActionArguments(tool: string, rawArgs: Record<string, unknown>, contracts: Record<string, Contract>): Record<string, unknown> {
  const args = { ...rawArgs };
  const contract = Object.hasOwn(contracts, tool) ? contracts[tool] : undefined;
  if (!contract) return args;
  const arg = contract.resource.arg;
  const raw = args[arg];
  switch (contract.resource.kind) {
    case 'path': { const c = canonicalPath(raw); if (c !== null) args[arg] = c; break; }
    case 'url': { const c = canonicalUrl(raw); if (c !== null) args[arg] = c.url + c.query; break; }
    case 'email': { const c = canonicalEmail(raw); if (c !== null) args[arg] = c; break; }
    case 'command': { const c = canonicalCommand(raw); if (c !== null) args[arg] = c; break; }
    case 'identifier': { const c = canonicalIdentifier(raw); if (c !== null) args[arg] = c; break; }
    case 'principal': { if (typeof raw === 'string' && /^[A-Za-z0-9._@-]{1,256}$/.test(raw)) args[arg] = raw.toLowerCase(); break; }
  }
  return args;
}
