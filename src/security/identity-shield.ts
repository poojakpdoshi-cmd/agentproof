import { randomUUID } from 'node:crypto';
import { SignJWT, decodeJwt, decodeProtectedHeader, jwtVerify } from 'jose';
import { stringList } from '../validation.ts';
import type { PersistentStateStore } from './state-store.ts';

const CLAIM = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/;
const SCOPE = /^[a-z0-9][a-z0-9._:/-]{0,127}$/;

export type TaskCredentialRequest = Readonly<{
  subject: string;
  audience: string;
  taskId: string;
  scopes: readonly string[];
  ttlSeconds: number;
}>;

export type IssuedTaskCredential = Readonly<{ token: string; jti: string; expiresAt: number }>;
export type VerifiedAgentIdentity = Readonly<{
  issuer: string;
  subject: string;
  audience: string;
  taskId: string;
  scopes: readonly string[];
  jti: string;
  issuedAt: number;
  expiresAt: number;
}>;

export type IdentityFailure =
  | 'INVALID_CREDENTIAL'
  | 'UNTRUSTED_ISSUER'
  | 'UNKNOWN_KEY'
  | 'TASK_MISMATCH'
  | 'INSUFFICIENT_SCOPE'
  | 'CREDENTIAL_REPLAY'
  | 'CREDENTIAL_REVOKED'
  | 'CREDENTIAL_LIFETIME_EXCEEDED';

function checkedClaim(value: string, label: string): string {
  if (!CLAIM.test(value)) throw new Error(`Invalid ${label}`);
  return value;
}

function checkedAudience(value: string): string {
  if (!value || value.length > 512 || /[\x00-\x1f\x7f]/.test(value)) throw new Error('Invalid audience');
  return value;
}

function checkedScopes(value: readonly string[]): string[] {
  if (!stringList(value) || value.length === 0 || value.length > 64 || value.some(scope => !SCOPE.test(scope))) {
    throw new Error('Invalid scopes');
  }
  return [...new Set(value)].sort();
}

/** Standards-based Ed25519 JWT issuer for short-lived, task-bound credentials. */
export class TaskCredentialIssuer {
  readonly issuer: string;
  readonly kid: string;
  readonly maxTtlSeconds: number;
  #privateKey: CryptoKey;
  #clock: () => Date;

  constructor(options: {
    issuer: string;
    kid: string;
    privateKey: CryptoKey;
    maxTtlSeconds?: number;
    clock?: () => Date;
  }) {
    this.issuer = checkedAudience(options.issuer);
    this.kid = checkedClaim(options.kid, 'key id');
    if (options.privateKey.type !== 'private' || options.privateKey.algorithm.name !== 'Ed25519') throw new Error('Ed25519 private key required');
    this.#privateKey = options.privateKey;
    this.maxTtlSeconds = options.maxTtlSeconds ?? 300;
    if (!Number.isSafeInteger(this.maxTtlSeconds) || this.maxTtlSeconds < 1 || this.maxTtlSeconds > 3600) throw new Error('Invalid maximum TTL');
    this.#clock = options.clock ?? (() => new Date());
  }

  async issue(request: TaskCredentialRequest): Promise<IssuedTaskCredential> {
    const subject = checkedClaim(request.subject, 'subject');
    const taskId = checkedClaim(request.taskId, 'task id');
    const audience = checkedAudience(request.audience);
    const scopes = checkedScopes(request.scopes);
    if (!Number.isSafeInteger(request.ttlSeconds) || request.ttlSeconds < 1 || request.ttlSeconds > this.maxTtlSeconds) {
      throw new Error('Credential TTL exceeds policy');
    }
    const now = Math.floor(this.#clock().getTime() / 1000);
    const expiresAt = now + request.ttlSeconds;
    const jti = randomUUID();
    const token = await new SignJWT({ task_id: taskId, scope: scopes })
      .setProtectedHeader({ alg: 'EdDSA', typ: 'agentproof-task+jwt', kid: this.kid })
      .setIssuer(this.issuer)
      .setSubject(subject)
      .setAudience(audience)
      .setIssuedAt(now)
      .setNotBefore(now)
      .setExpirationTime(expiresAt)
      .setJti(jti)
      .sign(this.#privateKey);
    return Object.freeze({ token, jti, expiresAt });
  }
}

type TrustedKey = Readonly<{ publicKey: CryptoKey; maxTtlSeconds: number }>;

/**
 * Verifies issuer, audience, signature, task and scope, then atomically consumes the JWT ID.
 * Routing hints decoded before signature verification are never treated as trusted claims.
 */
export class IdentityShield {
  #keys = new Map<string, Map<string, TrustedKey>>();
  #used = new Map<string, number>();
  #revoked = new Map<string, number>();
  #subjectRevokedAt = new Map<string, number>();
  #clock: () => Date;
  #store?: PersistentStateStore;
  #tenant?: string;

  constructor(options: { clock?: () => Date; store?: PersistentStateStore; tenant?: string } = {}) {
    this.#clock = options.clock ?? (() => new Date());
    this.#store = options.store;
    this.#tenant = options.tenant;
  }

  trustIssuer(options: { issuer: string; kid: string; publicKey: CryptoKey; maxTtlSeconds?: number }): void {
    const issuer = checkedAudience(options.issuer);
    const kid = checkedClaim(options.kid, 'key id');
    if (options.publicKey.type !== 'public' || options.publicKey.algorithm.name !== 'Ed25519') throw new Error('Ed25519 public key required');
    const maxTtlSeconds = options.maxTtlSeconds ?? 300;
    if (!Number.isSafeInteger(maxTtlSeconds) || maxTtlSeconds < 1 || maxTtlSeconds > 3600) throw new Error('Invalid maximum TTL');
    let keys = this.#keys.get(issuer);
    if (!keys) { keys = new Map(); this.#keys.set(issuer, keys); }
    keys.set(kid, Object.freeze({ publicKey: options.publicKey, maxTtlSeconds }));
  }

  removeTrustedKey(issuer: string, kid: string): void {
    this.#keys.get(issuer)?.delete(kid);
  }

  revokeCredential(jti: string, expiresAt = Number.MAX_SAFE_INTEGER): void {
    checkedClaim(jti, 'JWT id');
    this.#revoked.set(jti, expiresAt);
    this.#store?.revokeIdentityJti(jti, expiresAt, this.#tenant);
  }

  revokeSubject(issuer: string, subject: string, issuedBefore = Math.floor(this.#clock().getTime() / 1000)): void {
    const subjectKey = `${checkedAudience(issuer)}\u0000${checkedClaim(subject, 'subject')}`;
    this.#subjectRevokedAt.set(subjectKey, issuedBefore);
    this.#store?.revokeIdentitySubject(subjectKey, issuedBefore, this.#tenant);
  }

  #prune(now: number): void {
    for (const [id, expiry] of this.#used) if (expiry < now) this.#used.delete(id);
    for (const [id, expiry] of this.#revoked) if (expiry < now) this.#revoked.delete(id);
  }

  async verifyAndConsume(token: unknown, request: {
    issuer: string;
    audience: string;
    taskId: string;
    requiredScopes: readonly string[];
  }): Promise<{ ok: true; identity: VerifiedAgentIdentity } | { ok: false; code: IdentityFailure }> {
    if (typeof token !== 'string' || token.length > 8192) return { ok: false, code: 'INVALID_CREDENTIAL' };
    let unsafeIssuer: unknown, unsafeKid: unknown;
    try {
      unsafeIssuer = decodeJwt(token).iss;
      unsafeKid = decodeProtectedHeader(token).kid;
    } catch { return { ok: false, code: 'INVALID_CREDENTIAL' }; }
    if (unsafeIssuer !== request.issuer) return { ok: false, code: 'UNTRUSTED_ISSUER' };
    const issuerKeys = this.#keys.get(request.issuer);
    if (!issuerKeys) return { ok: false, code: 'UNTRUSTED_ISSUER' };
    if (typeof unsafeKid !== 'string' || !issuerKeys.has(unsafeKid)) return { ok: false, code: 'UNKNOWN_KEY' };
    const trusted = issuerKeys.get(unsafeKid)!;
    let payload;
    try {
      ({ payload } = await jwtVerify(token, trusted.publicKey, {
        issuer: request.issuer,
        audience: checkedAudience(request.audience),
        algorithms: ['EdDSA'],
        typ: 'agentproof-task+jwt',
        clockTolerance: 0,
        currentDate: this.#clock(),
      }));
    } catch { return { ok: false, code: 'INVALID_CREDENTIAL' }; }
    const taskId = payload.task_id;
    const scopes = payload.scope;
    if (typeof payload.sub !== 'string' || typeof payload.jti !== 'string' || typeof payload.iat !== 'number' || typeof payload.exp !== 'number'
      || typeof taskId !== 'string' || !Array.isArray(scopes) || scopes.some(scope => typeof scope !== 'string')) {
      return { ok: false, code: 'INVALID_CREDENTIAL' };
    }
    if (payload.exp - payload.iat > trusted.maxTtlSeconds || payload.exp <= payload.iat) return { ok: false, code: 'CREDENTIAL_LIFETIME_EXCEEDED' };
    if (taskId !== request.taskId) return { ok: false, code: 'TASK_MISMATCH' };
    let required: string[];
    try { required = checkedScopes(request.requiredScopes); } catch { return { ok: false, code: 'INSUFFICIENT_SCOPE' }; }
    if (!required.every(scope => scopes.includes(scope))) return { ok: false, code: 'INSUFFICIENT_SCOPE' };
    const now = Math.floor(this.#clock().getTime() / 1000);
    if (this.#store) {
      const subjectKey = `${request.issuer}\u0000${payload.sub}`;
      const persisted = this.#store.consumeIdentityJti(payload.jti, subjectKey, payload.iat, payload.exp, now, this.#tenant);
      if (!persisted.ok) return { ok: false, code: persisted.code };
    } else {
      this.#prune(now);
      if (this.#revoked.has(payload.jti) || payload.iat <= (this.#subjectRevokedAt.get(`${request.issuer}\u0000${payload.sub}`) ?? -1)) {
        return { ok: false, code: 'CREDENTIAL_REVOKED' };
      }
      if (this.#used.has(payload.jti)) return { ok: false, code: 'CREDENTIAL_REPLAY' };
      if (this.#used.size >= 50_000) {
        this.#prune(now);
        if (this.#used.size >= 50_000) return { ok: false, code: 'CREDENTIAL_REPLAY' };
      }
      this.#used.set(payload.jti, payload.exp);
    }
    return { ok: true, identity: Object.freeze({ issuer: request.issuer, subject: payload.sub, audience: request.audience,
      taskId, scopes: Object.freeze([...scopes]), jti: payload.jti, issuedAt: payload.iat, expiresAt: payload.exp }) };
  }
}
