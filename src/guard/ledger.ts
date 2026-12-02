import { appendFileSync, existsSync, readFileSync } from 'node:fs';
import { sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { canonical, hmac, safeEqual, sha256 } from './canonical.ts';
import { redactValue } from './redact.ts';
import type { PersistentStateStore } from '../security/state-store.ts';

// Hash-chained, append-only evidence. Each entry commits to its predecessor's hash, so any
// in-place edit, reorder, insertion or middle deletion is detectable. Without an HMAC key
// anyone can recompute a fully rewritten chain, and without an external anchor (the last
// seq+hash recorded elsewhere) tail truncation is undetectable. Optional Ed25519 signatures
// enable zero-secret third-party verification. Tamper-evident, not tamper-proof.
export type Entry = { v: 1; seq: number; ts: string; type: string; data: unknown; prev: string; hash: string; mac?: string; sig?: string };
export type Anchor = { seq: number; hash: string };
export type VerifyIssue = { seq: number | null; line: number; code: 'PARSE_ERROR' | 'SCHEMA' | 'SEQUENCE' | 'CHAIN' | 'HASH' | 'MAC_MISSING' | 'MAC' | 'SIG_MISSING' | 'SIG' | 'ANCHOR' | 'EMPTY' };
export type VerifyResult = { ok: boolean; entries: number; head: Anchor | null; macVerified: boolean; sigVerified: boolean; issues: VerifyIssue[] };

export const GENESIS = '0'.repeat(64);
const body = (e: Pick<Entry, 'v' | 'seq' | 'ts' | 'type' | 'data' | 'prev'>) => canonical({ v: e.v, seq: e.seq, ts: e.ts, type: e.type, data: e.data, prev: e.prev });

export class EvidenceLedger {
  #entries: Entry[] = [];
  #key?: Buffer;
  #ed25519PrivateKey?: KeyObject;
  #file?: string;
  #store?: PersistentStateStore;
  #stream: string;
  #clock: () => Date;

  constructor(options: {
    key?: Buffer;
    ed25519PrivateKey?: KeyObject;
    ed25519PublicKey?: KeyObject;
    file?: string;
    store?: PersistentStateStore;
    stream?: string;
    verifyExistingSignatures?: boolean;
    clock?: () => Date;
  } = {}) {
    this.#key = options.key;
    this.#ed25519PrivateKey = options.ed25519PrivateKey;
    this.#file = options.file;
    this.#store = options.store;
    this.#stream = options.stream ?? 'default';
    this.#clock = options.clock ?? (() => new Date());
    const verifySigKey = options.verifyExistingSignatures === false ? undefined : options.ed25519PublicKey;
    if (this.#file && existsSync(this.#file)) {
      // Refuse to extend a chain that does not verify: appending would launder tampering.
      const existing = parseJsonl(readFileSync(this.#file, 'utf8'));
      if (existing.errors.length > 0 || (existing.values.length > 0 && !verifyLedger(existing.values, { key: this.#key, ed25519PublicKey: verifySigKey }).ok)) {
        throw new Error('Existing evidence file failed verification');
      }
      this.#entries = existing.values as Entry[];
    } else if (this.#store) {
      const lines = this.#store.loadLedgerLines(this.#stream);
      if (lines.length > 0) {
        const existing = parseJsonl(lines.join('\n'));
        if (existing.errors.length > 0 || !verifyLedger(existing.values, { key: this.#key, ed25519PublicKey: verifySigKey }).ok) {
          throw new Error('Existing SQLite evidence ledger failed verification');
        }
        this.#entries = existing.values as Entry[];
      }
    }
  }

  append(type: string, data: unknown): Entry {
    const last = this.#entries.at(-1);
    const entry: Entry = { v: 1, seq: (last?.seq ?? 0) + 1, ts: this.#clock().toISOString(), type,
      data: redactValue(data), prev: last?.hash ?? GENESIS, hash: '' };
    entry.hash = sha256(body(entry));
    if (this.#key) entry.mac = hmac(this.#key, entry.hash);
    if (this.#ed25519PrivateKey) entry.sig = cryptoSign(null, Buffer.from(entry.hash, 'utf8'), this.#ed25519PrivateKey).toString('base64url');
    const serialized = JSON.stringify(entry);
    if (this.#store) this.#store.appendLedgerLine(this.#stream, entry.seq, serialized);
    if (this.#file) appendFileSync(this.#file, serialized + '\n');
    this.#entries.push(Object.freeze(entry) as Entry);
    return entry;
  }

  get entries(): readonly Entry[] { return this.#entries.slice(); }
  head(): Anchor | null { const last = this.#entries.at(-1); return last ? { seq: last.seq, hash: last.hash } : null; }
  toJsonl(): string { return this.#entries.map(e => JSON.stringify(e)).join('\n') + (this.#entries.length ? '\n' : ''); }
}

export function parseJsonl(text: string): { values: unknown[]; errors: VerifyIssue[] } {
  const values: unknown[] = [], errors: VerifyIssue[] = [];
  text.split('\n').forEach((line, i) => {
    if (line.trim() === '') return;
    try { values.push(JSON.parse(line)); } catch { errors.push({ seq: null, line: i + 1, code: 'PARSE_ERROR' }); }
  });
  return { values, errors };
}

// Independent verification: recomputes every hash from canonical content; does not trust
// stored hashes, sequence numbers or the producer's code path.
export function verifyLedger(values: readonly unknown[], options: { key?: Buffer; ed25519PublicKey?: KeyObject; anchor?: Anchor; requireMac?: boolean; requireSig?: boolean } = {}): VerifyResult {
  const issues: VerifyIssue[] = [];
  let prev = GENESIS, expected = 1, macVerified = options.key !== undefined, sigVerified = options.ed25519PublicKey !== undefined;
  values.forEach((value, i) => {
    const line = i + 1;
    const e = value as Entry;
    if (value === null || typeof value !== 'object' || e.v !== 1 || !Number.isSafeInteger(e.seq) || typeof e.ts !== 'string'
      || typeof e.type !== 'string' || typeof e.prev !== 'string' || typeof e.hash !== 'string' || !/^[0-9a-f]{64}$/.test(e.hash)) {
      issues.push({ seq: null, line, code: 'SCHEMA' }); macVerified = false; sigVerified = false; return;
    }
    if (e.seq !== expected) issues.push({ seq: e.seq, line, code: 'SEQUENCE' });
    if (e.prev !== prev) issues.push({ seq: e.seq, line, code: 'CHAIN' });
    let recomputed = '';
    try { recomputed = sha256(body(e)); } catch { /* non-canonical data */ }
    if (!safeEqual(recomputed, e.hash)) issues.push({ seq: e.seq, line, code: 'HASH' });
    if (options.key) {
      if (typeof e.mac !== 'string') { issues.push({ seq: e.seq, line, code: 'MAC_MISSING' }); macVerified = false; }
      else if (!safeEqual(hmac(options.key, e.hash), e.mac)) { issues.push({ seq: e.seq, line, code: 'MAC' }); macVerified = false; }
    } else if (options.requireMac) { issues.push({ seq: e.seq, line, code: 'MAC_MISSING' }); }
    if (options.ed25519PublicKey) {
      if (typeof e.sig !== 'string') { issues.push({ seq: e.seq, line, code: 'SIG_MISSING' }); sigVerified = false; }
      else {
        let valid = false;
        try { valid = cryptoVerify(null, Buffer.from(e.hash, 'utf8'), options.ed25519PublicKey, Buffer.from(e.sig, 'base64url')); } catch { valid = false; }
        if (!valid) { issues.push({ seq: e.seq, line, code: 'SIG' }); sigVerified = false; }
      }
    } else if (options.requireSig) { issues.push({ seq: e.seq, line, code: 'SIG_MISSING' }); }
    prev = e.hash;
    expected = e.seq + 1;
  });
  const last = values.at(-1) as Entry | undefined;
  const head = last && typeof last === 'object' && Number.isSafeInteger(last.seq) && typeof last.hash === 'string' ? { seq: last.seq, hash: last.hash } : null;
  if (options.anchor) {
    // The anchor must still be present, unchanged, at its recorded position.
    const anchored = values.find(v => (v as Entry)?.seq === options.anchor!.seq) as Entry | undefined;
    if (!anchored || anchored.hash !== options.anchor.hash) issues.push({ seq: options.anchor.seq, line: 0, code: 'ANCHOR' });
  }
  if (values.length === 0) issues.push({ seq: null, line: 0, code: 'EMPTY' });
  return { ok: issues.length === 0, entries: values.length, head, macVerified: macVerified && issues.length === 0, sigVerified: sigVerified && issues.length === 0, issues };
}
