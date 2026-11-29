import { randomUUID } from 'node:crypto';
import { canonical, sha256 } from '../guard/canonical.ts';
import { detectInjection } from '../guard/injection.ts';
import { secretTypes } from '../guard/redact.ts';
import { record, stringList } from '../validation.ts';
import type { PersistentStateStore } from './state-store.ts';

export type MemorySourceKind = 'operator' | 'user' | 'agent' | 'tool' | 'web' | 'file';
export type MemoryStatus = 'quarantined' | 'active';

export type MemorySecurityScan = Readonly<{
  injectionScore: number;
  signals: readonly string[];
  secretTypes: readonly string[];
  invisibleChars: number;
}>;

export type MemoryPolicy = Readonly<{
  id: string;
  tenant: string;
  session: string;
  namespaces: readonly string[];
  readers: readonly string[];
  writers: readonly string[];
  trustedWriters?: readonly string[];
  promoters: readonly string[];
  trustedSources: readonly MemorySourceKind[];
  maxEntryBytes?: number;
  allowRiskyTrustedWrite?: boolean;
  strictPromotion?: boolean;
}>;

export type MemoryContext = Readonly<{ policyId: string; tenant: string; session: string; principal: string }>;
export type MemoryProvenance = Readonly<{
  source: MemorySourceKind;
  sourceId: string;
  author: string;
  observedAt: string;
  contentDigest: string;
}>;

export type MemoryVersion = Readonly<{
  id: string;
  version: number;
  namespace: string;
  content: string;
  status: MemoryStatus;
  provenance: MemoryProvenance;
  security: MemorySecurityScan;
  prevDigest: string;
  entryDigest: string;
  createdAt: string;
  reason?: string;
  basedOn?: number;
}>;

const INVISIBLE_OR_TAG = /[\u{E0000}-\u{E007F}\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/gu;
const ID = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/;
const MEMORY_GENESIS = '0'.repeat(64);

function scanMemoryContent(content: string): MemorySecurityScan {
  const inj = detectInjection(content);
  const secrets = secretTypes(content);
  const invisibleChars = content.match(INVISIBLE_OR_TAG)?.length ?? 0;
  return Object.freeze({
    injectionScore: inj.score,
    signals: Object.freeze([...inj.signals]),
    secretTypes: Object.freeze([...secrets]),
    invisibleChars,
  });
}

function ids(values: readonly string[], label: string): readonly string[] {
  if (!stringList(values) || values.length === 0 || values.length > 128 || values.some(value => !ID.test(value))) {
    throw new Error(`Invalid memory ${label}`);
  }
  return Object.freeze([...new Set(values)]);
}

function parsePolicy(input: MemoryPolicy): MemoryPolicy {
  if (!record(input) || Object.keys(input).some(key => !['id', 'tenant', 'session', 'namespaces', 'readers', 'writers', 'trustedWriters', 'promoters', 'trustedSources', 'maxEntryBytes', 'allowRiskyTrustedWrite', 'strictPromotion'].includes(key))
    || typeof input.id !== 'string' || typeof input.tenant !== 'string' || typeof input.session !== 'string'
    || !ID.test(input.id) || !ID.test(input.tenant) || !ID.test(input.session)) throw new Error('Invalid memory policy identity');
  if (!stringList(input.trustedSources)) throw new Error('Invalid trusted memory sources');
  const trustedSources = [...new Set(input.trustedSources)] as MemorySourceKind[];
  if (trustedSources.some(source => !['operator', 'user', 'agent', 'tool', 'web', 'file'].includes(source))) throw new Error('Invalid trusted memory sources');
  const maxEntryBytes = input.maxEntryBytes ?? 64 * 1024;
  if (!Number.isSafeInteger(maxEntryBytes) || maxEntryBytes < 1 || maxEntryBytes > (1 << 20)) throw new Error('Invalid memory entry limit');
  if (input.allowRiskyTrustedWrite !== undefined && typeof input.allowRiskyTrustedWrite !== 'boolean') throw new Error('Invalid memory policy flag');
  if (input.strictPromotion !== undefined && typeof input.strictPromotion !== 'boolean') throw new Error('Invalid memory strictPromotion flag');
  const trustedWriters = input.trustedWriters !== undefined ? ids(input.trustedWriters, 'trustedWriters') : undefined;
  return Object.freeze({ id: input.id, tenant: input.tenant, session: input.session,
    namespaces: ids(input.namespaces, 'namespaces'), readers: ids(input.readers, 'readers'), writers: ids(input.writers, 'writers'),
    ...(trustedWriters ? { trustedWriters } : {}),
    promoters: ids(input.promoters, 'promoters'), trustedSources: Object.freeze(trustedSources), maxEntryBytes,
    allowRiskyTrustedWrite: input.allowRiskyTrustedWrite === true,
    strictPromotion: input.strictPromotion === true });
}

/**
 * Policy-bound memory with strict tenant/session partitions, write-time injection/secret screening,
 * and per-partition SHA-256 hash chaining. Untrusted or risky content is quarantined automatically.
 */
export class MemoryGuard {
  #policies = new Map<string, MemoryPolicy>();
  #entries = new Map<string, MemoryVersion[]>();
  #partitionHead = new Map<string, string>();
  #partitionLogs = new Map<string, MemoryVersion[]>();
  #clock: () => Date;
  #ids: () => string;
  #store?: PersistentStateStore;

  constructor(options: { policies: readonly MemoryPolicy[]; clock?: () => Date; ids?: () => string; store?: PersistentStateStore; tenant?: string }) {
    this.#clock = options.clock ?? (() => new Date());
    this.#ids = options.ids ?? (() => 'mem_' + randomUUID());
    this.#store = options.store;
    if (this.#store) {
      for (const persistedPolicy of this.#store.loadMemoryPolicies(options.tenant)) {
        const parsed = parsePolicy(persistedPolicy);
        this.#policies.set(this.#policyKey(parsed.tenant, parsed.session, parsed.id), parsed);
      }
    }
    const seen = new Set<string>();
    for (const input of options.policies) {
      const policy = parsePolicy(input);
      const policyKey = this.#policyKey(policy.tenant, policy.session, policy.id);
      if (seen.has(policyKey)) throw new Error('Duplicate memory policy');
      seen.add(policyKey);
      this.#policies.set(policyKey, policy);
      this.#store?.saveMemoryPolicy(policy);
    }
    if (this.#store) {
      const state = this.#store.loadMemoryState(options.tenant);
      this.#partitionHead = state.heads;
      this.#entries = state.entries;
      this.#partitionLogs = state.logs;
      const prefixes = new Set([...this.#partitionHead.keys(), ...this.#partitionLogs.keys()]);
      for (const prefix of prefixes) {
        if (!this.#verifyPartition(prefix).ok) throw new Error('MEMORY_STATE_CORRUPT');
      }
    }
  }

  #policyKey(tenant: string, session: string, id: string): string {
    return `${tenant}\u0000${session}\u0000${id}`;
  }

  #authorize(context: MemoryContext, role: 'readers' | 'writers' | 'promoters', namespace?: string): MemoryPolicy {
    const policy = this.#policies.get(this.#policyKey(context.tenant, context.session, context.policyId));
    if (!policy || context.tenant !== policy.tenant || context.session !== policy.session || !policy[role].includes(context.principal)
      || (namespace !== undefined && !policy.namespaces.includes(namespace))) throw new Error('MEMORY_ACCESS_DENIED');
    return policy;
  }

  #partition(context: MemoryContext): string {
    return `${context.tenant}\u0000${context.session}\u0000`;
  }

  #seal(partition: string, base: Omit<MemoryVersion, 'prevDigest' | 'entryDigest'>): MemoryVersion {
    const prevDigest = this.#partitionHead.get(partition) ?? MEMORY_GENESIS;
    const entryDigest = sha256(canonical({ ...base, prevDigest }));
    const sealed = Object.freeze({ ...base, prevDigest, entryDigest });
    this.#store?.appendMemoryVersion(partition, sealed);
    this.#partitionHead.set(partition, entryDigest);
    const log = this.#partitionLogs.get(partition);
    if (log) log.push(sealed);
    else this.#partitionLogs.set(partition, [sealed]);
    return sealed;
  }

  write(input: { namespace: string; content: string; source: MemorySourceKind; sourceId: string }, context: MemoryContext): MemoryVersion {
    const policy = this.#policies.get(this.#policyKey(context.tenant, context.session, context.policyId));
    if (!policy || context.tenant !== policy.tenant || context.session !== policy.session || !policy.namespaces.includes(input.namespace)) {
      throw new Error('MEMORY_ACCESS_DENIED');
    }
    const isWriter = policy.writers.includes(context.principal);
    const isExplicitTrustedWriter = policy.trustedWriters?.includes(context.principal) === true;
    if (!isWriter && !isExplicitTrustedWriter) throw new Error('MEMORY_ACCESS_DENIED');
    if (typeof input.content !== 'string' || Buffer.byteLength(input.content) > policy.maxEntryBytes! || !ID.test(input.sourceId)
      || !['operator', 'user', 'agent', 'tool', 'web', 'file'].includes(input.source)) throw new Error('INVALID_MEMORY_WRITE');
    const trustedWriters = policy.trustedWriters ?? (policy.strictPromotion ? policy.promoters : undefined);
    if (trustedWriters && policy.trustedSources.includes(input.source) && !trustedWriters.includes(context.principal)) {
      throw new Error('MEMORY_SOURCE_FORGERY');
    }
    if (!isWriter && isExplicitTrustedWriter && !policy.trustedSources.includes(input.source)) {
      throw new Error('MEMORY_ACCESS_DENIED');
    }
    const id = this.#ids();
    const partition = this.#partition(context);
    if (!ID.test(id) || this.#entries.has(partition + id)) throw new Error('INVALID_MEMORY_ID');
    const time = this.#clock().toISOString();
    const security = scanMemoryContent(input.content);
    const risky = policy.strictPromotion
      ? (security.injectionScore >= 0.3 || security.invisibleChars >= 1 || security.secretTypes.length > 0)
      : (security.injectionScore >= 0.5 || security.invisibleChars >= 3 || security.secretTypes.length > 0);
    const status: MemoryStatus = policy.trustedSources.includes(input.source) && (!risky || policy.allowRiskyTrustedWrite) ? 'active' : 'quarantined';
    const version = this.#seal(partition, { id, version: 1, namespace: input.namespace, content: input.content, status,
      provenance: Object.freeze({ source: input.source, sourceId: input.sourceId, author: context.principal,
        observedAt: time, contentDigest: sha256(input.content) }), security, createdAt: time });
    this.#entries.set(partition + id, [version]);
    return version;
  }

  promote(id: string, expectedVersion: number, context: MemoryContext, reason: string, options: { overrideRisk?: boolean } = {}): MemoryVersion {
    const policy = this.#authorize(context, 'promoters');
    const partition = this.#partition(context);
    const history = this.#entries.get(partition + id);
    const current = history?.at(-1);
    if (!current || current.version !== expectedVersion || current.status !== 'quarantined') throw new Error('MEMORY_VERSION_CONFLICT');
    if (!reason || reason.length > 500) throw new Error('INVALID_PROMOTION_REASON');
    const risky = policy.strictPromotion
      ? (current.security.injectionScore >= 0.3 || current.security.secretTypes.length > 0 || current.security.invisibleChars > 0)
      : current.security.injectionScore >= 0.6;
    if (risky && !options.overrideRisk) {
      throw new Error('MEMORY_PROMOTION_BLOCKED_BY_RISK');
    }
    const next = this.#seal(partition, { id: current.id, version: current.version + 1, namespace: current.namespace, content: current.content,
      status: 'active', provenance: current.provenance, security: current.security, createdAt: this.#clock().toISOString(), reason, basedOn: current.version });
    history!.push(next);
    return next;
  }

  rollback(id: string, targetVersion: number, context: MemoryContext, reason: string): MemoryVersion {
    this.#authorize(context, 'promoters');
    const partition = this.#partition(context);
    const history = this.#entries.get(partition + id);
    const target = history?.find(version => version.version === targetVersion);
    const current = history?.at(-1);
    if (!target || !current || !reason || reason.length > 500) throw new Error('INVALID_MEMORY_ROLLBACK');
    const next = this.#seal(partition, { id: target.id, version: current.version + 1, namespace: target.namespace, content: target.content,
      status: target.status, provenance: target.provenance, security: target.security, createdAt: this.#clock().toISOString(), reason, basedOn: target.version });
    history!.push(next);
    return next;
  }

  read(namespace: string, context: MemoryContext): readonly MemoryVersion[] {
    this.#authorize(context, 'readers', namespace);
    const prefix = this.#partition(context);
    return Object.freeze([...this.#entries.entries()]
      .filter(([key]) => key.startsWith(prefix))
      .map(([, history]) => history.at(-1)!)
      .filter(version => version.namespace === namespace && version.status === 'active'));
  }

  quarantined(namespace: string, context: MemoryContext): readonly MemoryVersion[] {
    this.#authorize(context, 'promoters', namespace);
    const prefix = this.#partition(context);
    return Object.freeze([...this.#entries.entries()]
      .filter(([key]) => key.startsWith(prefix))
      .map(([, history]) => history.at(-1)!)
      .filter(version => version.namespace === namespace && version.status === 'quarantined'));
  }

  history(id: string, context: MemoryContext): readonly MemoryVersion[] {
    this.#authorize(context, 'promoters');
    const history = this.#entries.get(this.#partition(context) + id);
    if (!history) throw new Error('MEMORY_NOT_FOUND');
    return Object.freeze([...history]);
  }

  #verifyPartition(prefix: string): { ok: boolean; versions: number; head: string } {
    const log = this.#partitionLogs.get(prefix) ?? [];
    const entryCount = [...this.#entries.entries()].filter(([k]) => k.startsWith(prefix)).reduce((n, [, h]) => n + h.length, 0);
    let expectedPrev = MEMORY_GENESIS;
    let ok = entryCount === log.length;
    for (const v of log) {
      const { prevDigest, entryDigest, ...rest } = v;
      if (prevDigest !== expectedPrev || sha256(v.content) !== v.provenance.contentDigest
        || sha256(canonical({ ...rest, prevDigest })) !== entryDigest) {
        ok = false;
      }
      expectedPrev = entryDigest;
    }
    const head = this.#partitionHead.get(prefix) ?? MEMORY_GENESIS;
    if (expectedPrev !== head) ok = false;
    return { ok, versions: log.length, head };
  }

  verifyIntegrity(context: MemoryContext): { ok: boolean; versions: number; head: string } {
    this.#authorize(context, 'readers');
    return this.#verifyPartition(this.#partition(context));
  }
}
