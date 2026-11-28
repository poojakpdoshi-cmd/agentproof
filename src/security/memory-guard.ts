import { randomUUID } from 'node:crypto';
import { sha256 } from '../guard/canonical.ts';
import { record, stringList } from '../validation.ts';

export type MemorySourceKind = 'operator' | 'user' | 'agent' | 'tool' | 'web' | 'file';
export type MemoryStatus = 'quarantined' | 'active';

export type MemoryPolicy = Readonly<{
  id: string;
  tenant: string;
  session: string;
  namespaces: readonly string[];
  readers: readonly string[];
  writers: readonly string[];
  promoters: readonly string[];
  trustedSources: readonly MemorySourceKind[];
  maxEntryBytes?: number;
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
  createdAt: string;
  reason?: string;
  basedOn?: number;
}>;

const ID = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/;

function ids(values: readonly string[], label: string): readonly string[] {
  if (!stringList(values) || values.length === 0 || values.length > 128 || values.some(value => !ID.test(value))) {
    throw new Error(`Invalid memory ${label}`);
  }
  return Object.freeze([...new Set(values)]);
}

function parsePolicy(input: MemoryPolicy): MemoryPolicy {
  if (!record(input) || Object.keys(input).some(key => !['id', 'tenant', 'session', 'namespaces', 'readers', 'writers', 'promoters', 'trustedSources', 'maxEntryBytes'].includes(key))
    || typeof input.id !== 'string' || typeof input.tenant !== 'string' || typeof input.session !== 'string'
    || !ID.test(input.id) || !ID.test(input.tenant) || !ID.test(input.session)) throw new Error('Invalid memory policy identity');
  if (!stringList(input.trustedSources)) throw new Error('Invalid trusted memory sources');
  const trustedSources = [...new Set(input.trustedSources)] as MemorySourceKind[];
  if (trustedSources.some(source => !['operator', 'user', 'agent', 'tool', 'web', 'file'].includes(source))) throw new Error('Invalid trusted memory sources');
  const maxEntryBytes = input.maxEntryBytes ?? 64 * 1024;
  if (!Number.isSafeInteger(maxEntryBytes) || maxEntryBytes < 1 || maxEntryBytes > (1 << 20)) throw new Error('Invalid memory entry limit');
  return Object.freeze({ id: input.id, tenant: input.tenant, session: input.session,
    namespaces: ids(input.namespaces, 'namespaces'), readers: ids(input.readers, 'readers'), writers: ids(input.writers, 'writers'),
    promoters: ids(input.promoters, 'promoters'), trustedSources: Object.freeze(trustedSources), maxEntryBytes });
}

/**
 * Policy-bound memory with strict tenant/session partitions. Untrusted sources are quarantined
 * by provenance, not by a claim that a text classifier can identify poisoning.
 */
export class MemoryGuard {
  #policies = new Map<string, MemoryPolicy>();
  #entries = new Map<string, MemoryVersion[]>();
  #clock: () => Date;
  #ids: () => string;

  constructor(options: { policies: readonly MemoryPolicy[]; clock?: () => Date; ids?: () => string }) {
    this.#clock = options.clock ?? (() => new Date());
    this.#ids = options.ids ?? (() => 'mem_' + randomUUID());
    for (const input of options.policies) {
      const policy = parsePolicy(input);
      if (this.#policies.has(policy.id)) throw new Error('Duplicate memory policy');
      this.#policies.set(policy.id, policy);
    }
  }

  #authorize(context: MemoryContext, role: 'readers' | 'writers' | 'promoters', namespace?: string): MemoryPolicy {
    const policy = this.#policies.get(context.policyId);
    if (!policy || context.tenant !== policy.tenant || context.session !== policy.session || !policy[role].includes(context.principal)
      || (namespace !== undefined && !policy.namespaces.includes(namespace))) throw new Error('MEMORY_ACCESS_DENIED');
    return policy;
  }

  #partition(context: MemoryContext): string {
    return `${context.tenant}\u0000${context.session}\u0000`;
  }

  write(input: { namespace: string; content: string; source: MemorySourceKind; sourceId: string }, context: MemoryContext): MemoryVersion {
    const policy = this.#authorize(context, 'writers', input.namespace);
    if (typeof input.content !== 'string' || Buffer.byteLength(input.content) > policy.maxEntryBytes! || !ID.test(input.sourceId)
      || !['operator', 'user', 'agent', 'tool', 'web', 'file'].includes(input.source)) throw new Error('INVALID_MEMORY_WRITE');
    const id = this.#ids();
    if (!ID.test(id) || this.#entries.has(this.#partition(context) + id)) throw new Error('INVALID_MEMORY_ID');
    const time = this.#clock().toISOString();
    const version: MemoryVersion = Object.freeze({ id, version: 1, namespace: input.namespace, content: input.content,
      status: policy.trustedSources.includes(input.source) ? 'active' : 'quarantined',
      provenance: Object.freeze({ source: input.source, sourceId: input.sourceId, author: context.principal,
        observedAt: time, contentDigest: sha256(input.content) }), createdAt: time });
    this.#entries.set(this.#partition(context) + id, [version]);
    return version;
  }

  promote(id: string, expectedVersion: number, context: MemoryContext, reason: string): MemoryVersion {
    this.#authorize(context, 'promoters');
    const history = this.#entries.get(this.#partition(context) + id);
    const current = history?.at(-1);
    if (!current || current.version !== expectedVersion || current.status !== 'quarantined') throw new Error('MEMORY_VERSION_CONFLICT');
    if (!reason || reason.length > 500) throw new Error('INVALID_PROMOTION_REASON');
    const next: MemoryVersion = Object.freeze({ ...current, version: current.version + 1, status: 'active',
      createdAt: this.#clock().toISOString(), reason, basedOn: current.version });
    history!.push(next);
    return next;
  }

  rollback(id: string, targetVersion: number, context: MemoryContext, reason: string): MemoryVersion {
    this.#authorize(context, 'promoters');
    const history = this.#entries.get(this.#partition(context) + id);
    const target = history?.find(version => version.version === targetVersion);
    const current = history?.at(-1);
    if (!target || !current || !reason || reason.length > 500) throw new Error('INVALID_MEMORY_ROLLBACK');
    const next: MemoryVersion = Object.freeze({ ...target, version: current.version + 1, createdAt: this.#clock().toISOString(),
      reason, basedOn: target.version });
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
}
