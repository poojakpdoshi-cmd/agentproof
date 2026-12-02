import { createPrivateKey, createPublicKey, generateKeyPairSync, randomUUID, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { canonical, sha256 } from '../guard/canonical.ts';
import type { Effect, ParsedAction } from '../guard/contracts.ts';
import { normalizePattern, patternMatches } from '../guard/mandate.ts';
import { record, stringList } from '../validation.ts';
import type { PersistentStateStore } from './state-store.ts';

export type SensitivityLevel = 'public' | 'confidential' | 'credential';
const SENSITIVITY_RANK: Record<SensitivityLevel, number> = { public: 0, confidential: 1, credential: 2 };
const ID = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/;

export type CapabilityCaveats = Readonly<{
  tools?: readonly string[];
  effects?: readonly Effect[];
  resourcePrefixes?: readonly string[];
  exactResources?: readonly string[];
  maxSensitivity?: SensitivityLevel;
  requireTrustedTarget?: boolean;
  maxDelegationsRemaining?: number;
  expiresAt: number;
}>;

export type RootCapabilityBlock = Readonly<{
  v: 1;
  kind: 'root';
  id: string;
  issuer: string;
  kid: string;
  rootSubject: string;
  agent: string;
  taskId: string;
  objectiveDigest: string;
  issuedAt: number;
  caveats: CapabilityCaveats;
  nextPublicKey: string;
  sig: string;
}>;

export type DelegationBlock = Readonly<{
  v: 1;
  kind: 'delegation';
  id: string;
  fromAgent: string;
  toAgent: string;
  prevHash: string;
  issuedAt: number;
  caveats: CapabilityCaveats;
  nextPublicKey: string;
  sig: string;
}>;

export type CapabilityChain = readonly [RootCapabilityBlock, ...DelegationBlock[]];

export type VerifiedCapability = Readonly<{
  rootId: string;
  leafId: string;
  issuer: string;
  rootSubject: string;
  agent: string;
  delegationChain: readonly string[];
  taskId: string;
  objectiveDigest: string;
  effectiveCaveats: CapabilityCaveats;
}>;

export type CapabilityFailure =
  | 'INVALID_CAPABILITY'
  | 'UNTRUSTED_ISSUER'
  | 'UNKNOWN_KEY'
  | 'TASK_MISMATCH'
  | 'INTENT_MISMATCH'
  | 'CAPABILITY_EXPIRED'
  | 'CAPABILITY_REVOKED'
  | 'CAPABILITY_ESCALATION_DENIED'
  | 'DELEGATION_DEPTH_EXCEEDED'
  | 'TAINT_CEILING_EXCEEDED'
  | 'TARGET_NOT_TRUSTED'
  | 'SCOPE_VIOLATION';

const VALID_EFFECTS: readonly Effect[] = ['read', 'write', 'delete', 'egress', 'send', 'execute', 'admin'];

const spkiKeyCache = new Map<string, KeyObject>();

function exportPublicB64(key: KeyObject): string {
  return (key.export({ type: 'spki', format: 'der' }) as Buffer).toString('base64url');
}

function importPublicB64(b64: string): KeyObject {
  let key = spkiKeyCache.get(b64);
  if (!key) {
    key = createPublicKey({ key: Buffer.from(b64, 'base64url'), type: 'spki', format: 'der' });
    if (spkiKeyCache.size > 512) spkiKeyCache.delete(spkiKeyCache.keys().next().value!);
    spkiKeyCache.set(b64, key);
  }
  return key;
}

function validResourcePattern(value: string): boolean {
  if (!value || value.length > 512 || /[\x00-\x1f\x7f\\]/.test(value)) return false;
  if (value.includes('..') || /%2e/i.test(value)) return false;
  return true;
}

function normalizeCaveats(input: CapabilityCaveats): CapabilityCaveats {
  if (!record(input) || !Number.isSafeInteger(input.expiresAt) || input.expiresAt <= 0) {
    throw new Error('Invalid capability caveats expiry');
  }
  const out: {
    tools?: readonly string[];
    effects?: readonly Effect[];
    resourcePrefixes?: readonly string[];
    exactResources?: readonly string[];
    maxSensitivity?: SensitivityLevel;
    requireTrustedTarget?: boolean;
    maxDelegationsRemaining?: number;
    expiresAt: number;
  } = { expiresAt: input.expiresAt };
  if (input.tools !== undefined) {
    if (!stringList(input.tools) || input.tools.length === 0 || input.tools.length > 128) throw new Error('Invalid tools caveat');
    out.tools = Object.freeze([...new Set(input.tools)].sort());
  }
  if (input.effects !== undefined) {
    if (!stringList(input.effects) || input.effects.length === 0 || input.effects.some(e => !VALID_EFFECTS.includes(e as Effect))) {
      throw new Error('Invalid effects caveat');
    }
    out.effects = Object.freeze([...new Set(input.effects)].sort()) as readonly Effect[];
  }
  if (input.resourcePrefixes !== undefined) {
    if (!stringList(input.resourcePrefixes) || input.resourcePrefixes.length === 0 || input.resourcePrefixes.length > 128 || input.resourcePrefixes.some(p => !validResourcePattern(p))) throw new Error('Invalid resourcePrefixes caveat');
    out.resourcePrefixes = Object.freeze([...new Set(input.resourcePrefixes)].sort());
  }
  if (input.exactResources !== undefined) {
    if (!stringList(input.exactResources) || input.exactResources.length === 0 || input.exactResources.length > 128 || input.exactResources.some(p => !validResourcePattern(p))) throw new Error('Invalid exactResources caveat');
    out.exactResources = Object.freeze([...new Set(input.exactResources)].sort());
  }
  if (input.maxSensitivity !== undefined) {
    if (!['public', 'confidential', 'credential'].includes(input.maxSensitivity)) throw new Error('Invalid maxSensitivity caveat');
    out.maxSensitivity = input.maxSensitivity;
  }
  if (input.requireTrustedTarget !== undefined) {
    if (typeof input.requireTrustedTarget !== 'boolean') throw new Error('Invalid requireTrustedTarget caveat');
    out.requireTrustedTarget = input.requireTrustedTarget;
  }
  if (input.maxDelegationsRemaining !== undefined) {
    if (!Number.isSafeInteger(input.maxDelegationsRemaining) || input.maxDelegationsRemaining < 0 || input.maxDelegationsRemaining > 16) {
      throw new Error('Invalid maxDelegationsRemaining caveat');
    }
    out.maxDelegationsRemaining = input.maxDelegationsRemaining;
  }
  return Object.freeze(out);
}

function inferPatternKind(pattern: string, child: string): ParsedAction['contract']['resource']['kind'] {
  if (pattern.includes(' *') || child.includes(' ')) return 'command';
  if (pattern.includes('://') || child.includes('://')) return 'url';
  if (pattern.startsWith('@') || (pattern.includes('@') && !pattern.includes('/'))) return 'email';
  if (pattern.endsWith('/') || pattern.includes('/') || child.includes('/')) return 'path';
  return 'identifier';
}

function exactResourceMatch(candidate: string, allowedExact: readonly string[], kind?: ParsedAction['contract']['resource']['kind']): boolean {
  return allowedExact.some(exact => {
    if (exact.includes('*') || exact.endsWith('/') || exact.startsWith('@')) return false;
    const k = kind ?? inferPatternKind(exact, candidate);
    const ne = normalizePattern(exact, k);
    const nc = normalizePattern(candidate, k);
    return ne !== null && nc !== null && ne === nc;
  });
}

function resourceCovered(child: string, parentPatterns: readonly string[], kind?: ParsedAction['contract']['resource']['kind']): boolean {
  return parentPatterns.some(parent => {
    if (parent === '*') return true;
    const k = kind ?? inferPatternKind(parent, child);
    const np = normalizePattern(parent, k);
    const childDir = child.endsWith('/') ? child.slice(0, -1) : child;
    const nc = normalizePattern(child.endsWith(' *') || k === 'url' ? child : childDir, k);
    if (np !== null && nc !== null && patternMatches(np, k === 'path' && child.endsWith('/') ? nc + '/' : nc, k)) {
      return true;
    }
    return false;
  });
}

function isMonotonicNarrowing(parent: CapabilityCaveats, child: CapabilityCaveats): { ok: true } | { ok: false; code: 'CAPABILITY_ESCALATION_DENIED' | 'DELEGATION_DEPTH_EXCEEDED' } {
  if (child.expiresAt > parent.expiresAt) return { ok: false, code: 'CAPABILITY_ESCALATION_DENIED' };
  if (parent.maxDelegationsRemaining !== undefined) {
    if (parent.maxDelegationsRemaining <= 0) return { ok: false, code: 'DELEGATION_DEPTH_EXCEEDED' };
    if (child.maxDelegationsRemaining === undefined || child.maxDelegationsRemaining >= parent.maxDelegationsRemaining) {
      return { ok: false, code: 'CAPABILITY_ESCALATION_DENIED' };
    }
  }
  if (parent.tools !== undefined) {
    if (!child.tools || child.tools.some(t => !parent.tools!.includes(t))) return { ok: false, code: 'CAPABILITY_ESCALATION_DENIED' };
  }
  if (parent.effects !== undefined) {
    if (!child.effects || child.effects.some(e => !parent.effects!.includes(e))) return { ok: false, code: 'CAPABILITY_ESCALATION_DENIED' };
  }
  if (parent.maxSensitivity !== undefined) {
    if (!child.maxSensitivity || SENSITIVITY_RANK[child.maxSensitivity] > SENSITIVITY_RANK[parent.maxSensitivity]) {
      return { ok: false, code: 'CAPABILITY_ESCALATION_DENIED' };
    }
  }
  if (parent.requireTrustedTarget === true && child.requireTrustedTarget !== true) {
    return { ok: false, code: 'CAPABILITY_ESCALATION_DENIED' };
  }
  const parentExact = parent.exactResources ?? [];
  const childExact = child.exactResources ?? [];
  if (childExact.some(r => r.includes('*'))) {
    return { ok: false, code: 'CAPABILITY_ESCALATION_DENIED' };
  }
  const parentPrefixes = parent.resourcePrefixes ?? [];
  const childPrefixes = child.resourcePrefixes ?? [];
  if (parentExact.length > 0 && parentPrefixes.length === 0) {
    if (childPrefixes.length > 0 || childExact.length === 0 || childExact.some(r => !exactResourceMatch(r, parentExact))) {
      return { ok: false, code: 'CAPABILITY_ESCALATION_DENIED' };
    }
  }
  const parentRes = [...parentPrefixes, ...parentExact];
  if (parentRes.length > 0) {
    const childRes = [...childPrefixes, ...childExact];
    if (childRes.length === 0 || childRes.some(r => !exactResourceMatch(r, parentExact) && !resourceCovered(r, parentPrefixes))) {
      return { ok: false, code: 'CAPABILITY_ESCALATION_DENIED' };
    }
  }
  return { ok: true };
}

function intersectCaveats(parent: CapabilityCaveats, child: CapabilityCaveats): CapabilityCaveats {
  const sensitivity = parent.maxSensitivity && child.maxSensitivity
    ? (SENSITIVITY_RANK[child.maxSensitivity] <= SENSITIVITY_RANK[parent.maxSensitivity] ? child.maxSensitivity : parent.maxSensitivity)
    : (child.maxSensitivity ?? parent.maxSensitivity);
  const childRestrictsResources = child.resourcePrefixes !== undefined || child.exactResources !== undefined;
  return Object.freeze({
    ...(child.tools ? { tools: child.tools } : parent.tools ? { tools: parent.tools } : {}),
    ...(child.effects ? { effects: child.effects } : parent.effects ? { effects: parent.effects } : {}),
    ...(childRestrictsResources
      ? {
          ...(child.resourcePrefixes ? { resourcePrefixes: child.resourcePrefixes } : {}),
          ...(child.exactResources ? { exactResources: child.exactResources } : {}),
        }
      : {
          ...(parent.resourcePrefixes ? { resourcePrefixes: parent.resourcePrefixes } : {}),
          ...(parent.exactResources ? { exactResources: parent.exactResources } : {}),
        }),
    ...(sensitivity ? { maxSensitivity: sensitivity } : {}),
    ...(parent.requireTrustedTarget || child.requireTrustedTarget ? { requireTrustedTarget: true } : {}),
    ...(child.maxDelegationsRemaining !== undefined ? { maxDelegationsRemaining: child.maxDelegationsRemaining } : {}),
    expiresAt: Math.min(parent.expiresAt, child.expiresAt),
  });
}

export function encodeCapabilityToken(chain: CapabilityChain): string {
  return Buffer.from(canonical(chain), 'utf8').toString('base64url');
}

export function decodeCapabilityToken(token: unknown): CapabilityChain | null {
  if (typeof token !== 'string' || token.length === 0 || token.length > 32_768) return null;
  try {
    const parsed = JSON.parse(Buffer.from(token, 'base64url').toString('utf8')) as unknown;
    if (!Array.isArray(parsed) || parsed.length === 0 || parsed.length > 16) return null;
    return parsed as unknown as CapabilityChain;
  } catch { return null; }
}

/** Issues root Intent-Bound Attenuated Capability Tokens (IBACT) bound to an Ed25519 key. */
export class CapabilityIssuer {
  readonly issuer: string;
  readonly kid: string;
  #privateKey: KeyObject;
  #clock: () => Date;

  constructor(options: { issuer: string; kid: string; privateKey: KeyObject; clock?: () => Date }) {
    if (!options.issuer || !ID.test(options.kid)) throw new Error('Invalid capability issuer');
    if (options.privateKey.type !== 'private' || options.privateKey.asymmetricKeyType !== 'ed25519') {
      throw new Error('Ed25519 private key required');
    }
    this.issuer = options.issuer;
    this.kid = options.kid;
    this.#privateKey = options.privateKey;
    this.#clock = options.clock ?? (() => new Date());
  }

  issueRoot(request: {
    rootSubject: string;
    agent: string;
    taskId: string;
    objective: string;
    caveats: Omit<CapabilityCaveats, 'expiresAt'> & { ttlSeconds: number };
  }): { token: string; chain: CapabilityChain; delegatePrivateKey: KeyObject; rootId: string } {
    if (!ID.test(request.rootSubject) || !ID.test(request.agent) || !ID.test(request.taskId) || !request.objective) {
      throw new Error('Invalid root capability subject or task');
    }
    if (!Number.isSafeInteger(request.caveats.ttlSeconds) || request.caveats.ttlSeconds < 1 || request.caveats.ttlSeconds > 86_400) {
      throw new Error('Invalid capability TTL');
    }
    const now = this.#clock().getTime();
    const { ttlSeconds, ...restCaveats } = request.caveats;
    const caveats = normalizeCaveats({ ...restCaveats, expiresAt: now + ttlSeconds * 1000 });
    const delegate = generateKeyPairSync('ed25519');
    const rootId = 'cap_' + randomUUID();
    const unsigned: Omit<RootCapabilityBlock, 'sig'> = {
      v: 1, kind: 'root', id: rootId, issuer: this.issuer, kid: this.kid,
      rootSubject: request.rootSubject, agent: request.agent, taskId: request.taskId,
      objectiveDigest: sha256(request.objective), issuedAt: now, caveats,
      nextPublicKey: exportPublicB64(delegate.publicKey),
    };
    const sig = cryptoSign(null, Buffer.from(canonical(unsigned), 'utf8'), this.#privateKey).toString('base64url');
    const chain: CapabilityChain = Object.freeze([Object.freeze({ ...unsigned, sig })]);
    return { token: encodeCapabilityToken(chain), chain, delegatePrivateKey: delegate.privateKey, rootId };
  }
}

/** Offline monotonic capability attenuation for multi-agent delegation without central IAM roundtrips. */
export function attenuateCapability(
  parentToken: string,
  parentDelegatePrivateKey: KeyObject,
  request: { fromAgent: string; toAgent: string; caveats: CapabilityCaveats; clock?: () => Date },
): { token: string; chain: CapabilityChain; delegatePrivateKey: KeyObject; delegationId: string } {
  const parentChain = decodeCapabilityToken(parentToken);
  if (!parentChain) throw new Error('Invalid parent capability token');
  if (!ID.test(request.fromAgent) || !ID.test(request.toAgent)) throw new Error('Invalid delegation agent id');
  const last = parentChain.at(-1)!;
  const currentAgent = last.kind === 'root' ? last.agent : last.toAgent;
  if (currentAgent !== request.fromAgent) throw new Error('Delegation sender does not match current capability holder');
  const childCaveats = normalizeCaveats(request.caveats);
  const mono = isMonotonicNarrowing(last.caveats, childCaveats);
  if (!mono.ok) throw new Error(mono.code);
  const childKeys = generateKeyPairSync('ed25519');
  const delegationId = 'del_' + randomUUID();
  const prevHash = sha256(canonical(last));
  const now = (request.clock ?? (() => new Date()))().getTime();
  const unsigned: Omit<DelegationBlock, 'sig'> = {
    v: 1, kind: 'delegation', id: delegationId, fromAgent: request.fromAgent, toAgent: request.toAgent,
    prevHash, issuedAt: now, caveats: childCaveats, nextPublicKey: exportPublicB64(childKeys.publicKey),
  };
  const sig = cryptoSign(null, Buffer.from(canonical(unsigned), 'utf8'), parentDelegatePrivateKey).toString('base64url');
  const chain = Object.freeze([...parentChain, Object.freeze({ ...unsigned, sig })]) as CapabilityChain;
  return { token: encodeCapabilityToken(chain), chain, delegatePrivateKey: childKeys.privateKey, delegationId };
}

/** Verifies IBACT cryptographic chains, monotonic narrowing, revocations, and taint ceilings. */
export class CapabilityShield {
  #roots = new Map<string, Map<string, KeyObject>>();
  #revokedIds = new Set<string>();
  #revokedAgents = new Set<string>();
  #clock: () => Date;
  #store?: PersistentStateStore;
  #tenant?: string;

  constructor(options: { clock?: () => Date; store?: PersistentStateStore; tenant?: string } = {}) {
    this.#clock = options.clock ?? (() => new Date());
    this.#store = options.store;
    this.#tenant = options.tenant;
    if (this.#store) {
      const { blocks, agents } = this.#store.listCapabilityRevocations(this.#tenant);
      for (const b of blocks) this.#revokedIds.add(b);
      for (const a of agents) this.#revokedAgents.add(a);
    }
  }

  trustRoot(issuer: string, kid: string, publicKey: KeyObject): void {
    if (publicKey.type !== 'public' || publicKey.asymmetricKeyType !== 'ed25519') throw new Error('Ed25519 public key required');
    let map = this.#roots.get(issuer);
    if (!map) { map = new Map(); this.#roots.set(issuer, map); }
    map.set(kid, publicKey);
  }

  revokeBlock(id: string): void {
    this.#revokedIds.add(id);
    this.#store?.revokeCapabilityBlock(id, Math.floor(this.#clock().getTime() / 1000), this.#tenant);
  }
  revokeAgent(agent: string): void {
    this.#revokedAgents.add(agent);
    this.#store?.revokeCapabilityAgent(agent, Math.floor(this.#clock().getTime() / 1000), this.#tenant);
  }

  #isRevoked(blockId: string, agent: string): boolean {
    if (this.#revokedIds.has(blockId) || this.#revokedAgents.has(agent)) return true;
    if (!this.#store) return false;
    return this.#store.isCapabilityBlockRevoked(blockId, this.#tenant) || this.#store.isCapabilityAgentRevoked(agent, this.#tenant);
  }

  verifyChain(token: unknown, context: { issuer: string; taskId: string; objective?: string; objectiveDigest?: string }):
    { ok: true; capability: VerifiedCapability } | { ok: false; code: CapabilityFailure } {
    const chain = decodeCapabilityToken(token);
    if (!chain || chain[0]?.kind !== 'root') return { ok: false, code: 'INVALID_CAPABILITY' };
    const root = chain[0];
    if (root.issuer !== context.issuer) return { ok: false, code: 'UNTRUSTED_ISSUER' };
    const rootKey = this.#roots.get(root.issuer)?.get(root.kid);
    if (!rootKey) return { ok: false, code: 'UNKNOWN_KEY' };
    const { sig: rootSig, ...rootUnsigned } = root;
    let rootValid = false;
    try {
      rootValid = typeof rootSig === 'string' && cryptoVerify(null, Buffer.from(canonical(rootUnsigned), 'utf8'), rootKey, Buffer.from(rootSig, 'base64url'));
    } catch { rootValid = false; }
    if (!rootValid) return { ok: false, code: 'INVALID_CAPABILITY' };
    if (root.taskId !== context.taskId) return { ok: false, code: 'TASK_MISMATCH' };
    const expectedObjectiveDigest = context.objectiveDigest ?? (context.objective ? sha256(context.objective) : undefined);
    if (!expectedObjectiveDigest || root.objectiveDigest !== expectedObjectiveDigest) return { ok: false, code: 'INTENT_MISMATCH' };
    if (this.#isRevoked(root.id, root.agent)) return { ok: false, code: 'CAPABILITY_REVOKED' };

    let effective: CapabilityCaveats;
    try { effective = normalizeCaveats(root.caveats); } catch { return { ok: false, code: 'INVALID_CAPABILITY' }; }
    const now = this.#clock().getTime();
    if (now >= effective.expiresAt) return { ok: false, code: 'CAPABILITY_EXPIRED' };

    let expectedKey: KeyObject;
    try { expectedKey = importPublicB64(root.nextPublicKey); } catch { return { ok: false, code: 'INVALID_CAPABILITY' }; }
    let currentAgent = root.agent;
    let prevHash = sha256(canonical(root));
    const agents: string[] = [root.agent];
    let leafId = root.id;

    for (let i = 1; i < chain.length; i++) {
      const prev = chain[i - 1];
      const block = chain[i];
      if (!block || !prev || block.kind !== 'delegation' || block.prevHash !== prevHash || block.fromAgent !== currentAgent || block.issuedAt < prev.issuedAt) {
        return { ok: false, code: 'INVALID_CAPABILITY' };
      }
      if (this.#isRevoked(block.id, block.toAgent)) return { ok: false, code: 'CAPABILITY_REVOKED' };
      const { sig, ...unsigned } = block;
      let valid = false;
      try { valid = typeof sig === 'string' && cryptoVerify(null, Buffer.from(canonical(unsigned), 'utf8'), expectedKey, Buffer.from(sig, 'base64url')); }
      catch { valid = false; }
      if (!valid) return { ok: false, code: 'INVALID_CAPABILITY' };
      let childCaveats: CapabilityCaveats;
      try { childCaveats = normalizeCaveats(block.caveats); } catch { return { ok: false, code: 'INVALID_CAPABILITY' }; }
      const mono = isMonotonicNarrowing(effective, childCaveats);
      if (!mono.ok) return mono;
      if (now >= childCaveats.expiresAt) return { ok: false, code: 'CAPABILITY_EXPIRED' };
      effective = intersectCaveats(effective, childCaveats);
      currentAgent = block.toAgent;
      agents.push(currentAgent);
      leafId = block.id;
      prevHash = sha256(canonical(block));
      try { expectedKey = importPublicB64(block.nextPublicKey); } catch { return { ok: false, code: 'INVALID_CAPABILITY' }; }
    }

    return {
      ok: true,
      capability: Object.freeze({
        rootId: root.id,
        leafId,
        issuer: root.issuer,
        rootSubject: root.rootSubject,
        agent: currentAgent,
        delegationChain: Object.freeze(agents),
        taskId: root.taskId,
        objectiveDigest: root.objectiveDigest,
        effectiveCaveats: effective,
      }),
    };
  }

  authorizeAction(
    token: unknown,
    request: {
      issuer: string;
      taskId: string;
      objective?: string;
      objectiveDigest?: string;
      action: ParsedAction;
      sessionSensitivity: SensitivityLevel;
      trustedTarget: boolean;
    },
  ): { ok: true; capability: VerifiedCapability } | { ok: false; code: CapabilityFailure } {
    const verified = this.verifyChain(token, request);
    if (!verified.ok) return verified;
    const c = verified.capability.effectiveCaveats;
    if (c.tools && !c.tools.includes(request.action.tool)) return { ok: false, code: 'SCOPE_VIOLATION' };
    if (c.effects && !c.effects.includes(request.action.effect)) return { ok: false, code: 'SCOPE_VIOLATION' };
    const prefixes = c.resourcePrefixes ?? [];
    const exacts = c.exactResources ?? [];
    const kind = request.action.contract.resource.kind;
    if (prefixes.length > 0 || exacts.length > 0) {
      const allowed = exactResourceMatch(request.action.resource, exacts, kind)
        || (prefixes.length > 0 && resourceCovered(request.action.resource, prefixes, kind));
      if (!allowed) {
        return { ok: false, code: 'SCOPE_VIOLATION' };
      }
    }
    if (c.requireTrustedTarget && !request.trustedTarget && ['write', 'send', 'egress', 'execute', 'delete', 'admin'].includes(request.action.effect)) {
      return { ok: false, code: 'TARGET_NOT_TRUSTED' };
    }
    if (c.maxSensitivity && ['write', 'send', 'egress', 'execute', 'delete', 'admin'].includes(request.action.effect)
      && SENSITIVITY_RANK[request.sessionSensitivity] > SENSITIVITY_RANK[c.maxSensitivity]) {
      return { ok: false, code: 'TAINT_CEILING_EXCEEDED' };
    }
    return verified;
  }
}

export function createRootKeyHelper() {
  return createPrivateKey;
}
