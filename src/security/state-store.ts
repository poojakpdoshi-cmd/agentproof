import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { McpPin } from './mcp-sentinel.ts';
import type { MemoryPolicy, MemoryVersion } from './memory-guard.ts';

const SCHEMA_VERSION = '1';

export type StoredMcpPin = McpPin;

export type PersistedApproval = {
  actionId: string;
  decision: 'approved' | 'rejected';
  decidedBy: string;
  decidedAt: number;
  mandateId?: string;
  tenant?: string;
};

function sanitizeSqliteError(err: unknown): Error {
  const msg = err instanceof Error ? err.message : String(err);
  if (/malformed|not a database|corrupt|disk image/i.test(msg)) {
    return new Error(`STATE_STORE_CORRUPT: ${msg}`);
  }
  return new Error(`STATE_STORE_ERROR: ${msg}`);
}

export class PersistentStateStore {
  readonly path: string;
  readonly #db: DatabaseSync;
  #closed = false;

  private constructor(path: string, db: DatabaseSync) {
    this.path = path;
    this.#db = db;
  }

  static open(filePath: string): PersistentStateStore {
    if (!filePath || typeof filePath !== 'string') {
      throw new Error('STATE_STORE_INVALID_PATH');
    }
    if (filePath !== ':memory:') {
      mkdirSync(dirname(filePath), { recursive: true });
    }
    let db: DatabaseSync;
    try {
      db = new DatabaseSync(filePath, { timeout: 5000 });
      db.exec('PRAGMA busy_timeout = 5000;');
      if (filePath !== ':memory:') {
        db.exec('PRAGMA journal_mode = WAL;');
      }
      db.exec('PRAGMA synchronous = FULL;');
      db.exec('PRAGMA foreign_keys = ON;');

      const check = db.prepare('PRAGMA quick_check(1);').get() as Record<string, unknown> | undefined;
      const checkVal = check ? String(Object.values(check)[0] ?? '') : '';
      if (checkVal.toLowerCase() !== 'ok') {
        db.close();
        throw new Error(`STATE_STORE_CORRUPT: quick_check=${checkVal}`);
      }

      db.exec(`
        CREATE TABLE IF NOT EXISTS schema_meta (
          key TEXT PRIMARY KEY,
          value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS identity_used_jti (
          jti TEXT PRIMARY KEY,
          expires_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS identity_revoked_jti (
          jti TEXT PRIMARY KEY,
          expires_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS identity_subject_revoked (
          subject TEXT PRIMARY KEY,
          revoked_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS capability_revoked_blocks (
          block_id TEXT PRIMARY KEY,
          revoked_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS capability_revoked_agents (
          agent_id TEXT PRIMARY KEY,
          revoked_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS mcp_pins (
          server_id TEXT PRIMARY KEY,
          pin_json TEXT NOT NULL,
          updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS memory_policies (
          policy_id TEXT PRIMARY KEY,
          policy_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS memory_partitions (
          partition TEXT PRIMARY KEY,
          head TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS memory_entries (
          seq INTEGER PRIMARY KEY AUTOINCREMENT,
          partition TEXT NOT NULL,
          id TEXT NOT NULL,
          version INTEGER NOT NULL,
          entry_json TEXT NOT NULL,
          UNIQUE(partition, id, version)
        );
        CREATE INDEX IF NOT EXISTS idx_memory_entries_part_id ON memory_entries(partition, id, version);
        CREATE TABLE IF NOT EXISTS ledger_entries (
          stream TEXT NOT NULL,
          seq INTEGER NOT NULL,
          line_json TEXT NOT NULL,
          PRIMARY KEY(stream, seq)
        );
        CREATE TABLE IF NOT EXISTS control_approvals (
          action_id TEXT PRIMARY KEY,
          decision TEXT NOT NULL,
          decided_by TEXT NOT NULL,
          decided_at INTEGER NOT NULL,
          mandate_id TEXT
        );
      `);

      const verRow = db.prepare("SELECT value FROM schema_meta WHERE key = 'schema_version'").get() as { value?: string } | undefined;
      if (!verRow) {
        db.prepare("INSERT INTO schema_meta (key, value) VALUES ('schema_version', ?)").run(SCHEMA_VERSION);
      } else if (verRow.value !== SCHEMA_VERSION) {
        db.close();
        throw new Error(`STATE_STORE_SCHEMA_MISMATCH: expected ${SCHEMA_VERSION}, got ${verRow.value}`);
      }
    } catch (err) {
      if (err instanceof Error && err.message.startsWith('STATE_STORE_')) throw err;
      throw sanitizeSqliteError(err);
    }
    return new PersistentStateStore(filePath, db);
  }

  close(): void {
    if (this.#closed) return;
    this.#closed = true;
    this.#db.close();
  }

  #assertOpen(): void {
    if (this.#closed) throw new Error('STATE_STORE_CLOSED');
  }

  transaction<T>(fn: () => T): T {
    this.#assertOpen();
    this.#db.exec('BEGIN IMMEDIATE;');
    try {
      const out = fn();
      this.#db.exec('COMMIT;');
      return out;
    } catch (err) {
      try {
        this.#db.exec('ROLLBACK;');
      } catch {
        // Ignore rollback failure when underlying handle is already broken.
      }
      throw err;
    }
  }

  // --- Identity Shield state ---
  static #scope(tenant: string | undefined, key: string): string {
    if (tenant?.includes('\u0000')) {
      throw new Error('STATE_STORE_INVALID_TENANT');
    }
    return tenant && tenant !== 'default' ? `${tenant}\u0000${key}` : key;
  }

  consumeIdentityJti(jti: string, subject: string, iat: number, exp: number, nowSec: number, tenant?: string): { ok: true } | { ok: false; code: 'CREDENTIAL_REVOKED' | 'CREDENTIAL_REPLAY' } {
    const scopedJti = PersistentStateStore.#scope(tenant, jti);
    const scopedSubj = PersistentStateStore.#scope(tenant, subject);
    return this.transaction(() => {
      this.#db.prepare('DELETE FROM identity_used_jti WHERE expires_at < ?').run(nowSec);
      this.#db.prepare('DELETE FROM identity_revoked_jti WHERE expires_at < ?').run(nowSec);

      const revokedJti = this.#db.prepare('SELECT 1 FROM identity_revoked_jti WHERE jti = ?').get(scopedJti);
      if (revokedJti) return { ok: false, code: 'CREDENTIAL_REVOKED' };

      const subjRow = this.#db.prepare('SELECT revoked_at FROM identity_subject_revoked WHERE subject = ?').get(scopedSubj) as { revoked_at?: number } | undefined;
      if (subjRow && typeof subjRow.revoked_at === 'number' && iat <= subjRow.revoked_at) {
        return { ok: false, code: 'CREDENTIAL_REVOKED' };
      }

      const used = this.#db.prepare('SELECT 1 FROM identity_used_jti WHERE jti = ?').get(scopedJti);
      if (used) return { ok: false, code: 'CREDENTIAL_REPLAY' };

      const countRow = this.#db.prepare('SELECT COUNT(*) AS cnt FROM identity_used_jti').get() as { cnt: number };
      if ((countRow?.cnt ?? 0) >= 50_000) return { ok: false, code: 'CREDENTIAL_REPLAY' };

      this.#db.prepare('INSERT INTO identity_used_jti (jti, expires_at) VALUES (?, ?)').run(scopedJti, exp);
      return { ok: true };
    });
  }

  revokeIdentityJti(jti: string, expiresAt: number, tenant?: string): void {
    const scopedJti = PersistentStateStore.#scope(tenant, jti);
    this.transaction(() => {
      this.#db.prepare('INSERT OR REPLACE INTO identity_revoked_jti (jti, expires_at) VALUES (?, ?)').run(scopedJti, expiresAt);
    });
  }

  revokeIdentitySubject(subject: string, revokedAt: number, tenant?: string): void {
    const scopedSubj = PersistentStateStore.#scope(tenant, subject);
    this.transaction(() => {
      const existing = this.#db.prepare('SELECT revoked_at FROM identity_subject_revoked WHERE subject = ?').get(scopedSubj) as { revoked_at?: number } | undefined;
      const merged = Math.max(existing?.revoked_at ?? -Infinity, revokedAt);
      this.#db.prepare('INSERT OR REPLACE INTO identity_subject_revoked (subject, revoked_at) VALUES (?, ?)').run(scopedSubj, merged);
    });
  }

  listIdentityCounts(): { usedJti: number; revokedJti: number; revokedSubjects: number } {
    this.#assertOpen();
    const u = (this.#db.prepare('SELECT COUNT(*) AS cnt FROM identity_used_jti').get() as { cnt: number }).cnt;
    const r = (this.#db.prepare('SELECT COUNT(*) AS cnt FROM identity_revoked_jti').get() as { cnt: number }).cnt;
    const s = (this.#db.prepare('SELECT COUNT(*) AS cnt FROM identity_subject_revoked').get() as { cnt: number }).cnt;
    return { usedJti: u, revokedJti: r, revokedSubjects: s };
  }

  // --- Capability Shield state ---
  revokeCapabilityBlock(blockId: string, revokedAt = Math.floor(Date.now() / 1000), tenant?: string): void {
    const scopedBlock = PersistentStateStore.#scope(tenant, blockId);
    this.transaction(() => {
      this.#db.prepare('INSERT OR REPLACE INTO capability_revoked_blocks (block_id, revoked_at) VALUES (?, ?)').run(scopedBlock, revokedAt);
    });
  }

  revokeCapabilityAgent(agentId: string, revokedAt = Math.floor(Date.now() / 1000), tenant?: string): void {
    const scopedAgent = PersistentStateStore.#scope(tenant, agentId);
    this.transaction(() => {
      this.#db.prepare('INSERT OR REPLACE INTO capability_revoked_agents (agent_id, revoked_at) VALUES (?, ?)').run(scopedAgent, revokedAt);
    });
  }

  isCapabilityBlockRevoked(blockId: string, tenant?: string): boolean {
    this.#assertOpen();
    return Boolean(this.#db.prepare('SELECT 1 FROM capability_revoked_blocks WHERE block_id = ?').get(PersistentStateStore.#scope(tenant, blockId)));
  }

  isCapabilityAgentRevoked(agentId: string, tenant?: string): boolean {
    this.#assertOpen();
    return Boolean(this.#db.prepare('SELECT 1 FROM capability_revoked_agents WHERE agent_id = ?').get(PersistentStateStore.#scope(tenant, agentId)));
  }

  listCapabilityRevocations(tenant?: string): { blocks: string[]; agents: string[] } {
    this.#assertOpen();
    const rawBlocks = (this.#db.prepare('SELECT block_id FROM capability_revoked_blocks ORDER BY revoked_at ASC').all() as { block_id: string }[]).map(r => r.block_id);
    const rawAgents = (this.#db.prepare('SELECT agent_id FROM capability_revoked_agents ORDER BY revoked_at ASC').all() as { agent_id: string }[]).map(r => r.agent_id);
    const filter = (items: string[]) => {
      if (tenant === undefined) return items;
      if (tenant === 'default') return items.filter(k => !k.includes('\u0000'));
      const prefix = `${tenant}\u0000`;
      return items.filter(k => k.startsWith(prefix)).map(k => k.slice(prefix.length));
    };
    return { blocks: filter(rawBlocks), agents: filter(rawAgents) };
  }

  // --- MCP Sentinel state ---
  saveMcpPin(serverId: string, pin: StoredMcpPin, tenant?: string): void {
    const scopedId = PersistentStateStore.#scope(tenant, serverId);
    this.transaction(() => {
      this.#db.prepare('INSERT OR REPLACE INTO mcp_pins (server_id, pin_json, updated_at) VALUES (?, ?, ?)')
        .run(scopedId, JSON.stringify(pin), Date.now());
    });
  }

  loadMcpPins(tenant?: string): StoredMcpPin[] {
    this.#assertOpen();
    const rows = this.#db.prepare('SELECT server_id, pin_json FROM mcp_pins ORDER BY server_id ASC').all() as { server_id: string; pin_json: string }[];
    const filtered = tenant === undefined
      ? rows
      : tenant === 'default'
        ? rows.filter(r => !r.server_id.includes('\u0000'))
        : rows.filter(r => r.server_id.startsWith(`${tenant}\u0000`));
    return filtered.map(r => {
      try {
        return JSON.parse(r.pin_json) as StoredMcpPin;
      } catch (err) {
        throw sanitizeSqliteError(err);
      }
    });
  }

  // --- Memory Guard state ---
  saveMemoryPolicy(policy: MemoryPolicy): void {
    const scopedPolicyId = `${policy.tenant}\u0000${policy.session}\u0000${policy.id}`;
    this.transaction(() => {
      this.#db.prepare('INSERT OR REPLACE INTO memory_policies (policy_id, policy_json) VALUES (?, ?)')
        .run(scopedPolicyId, JSON.stringify(policy));
    });
  }

  loadMemoryPolicies(tenant?: string): MemoryPolicy[] {
    this.#assertOpen();
    const rows = this.#db.prepare('SELECT policy_json FROM memory_policies').all() as { policy_json: string }[];
    const policies = rows.map(r => JSON.parse(r.policy_json) as MemoryPolicy);
    return tenant === undefined ? policies : policies.filter(p => p.tenant === tenant);
  }

  appendMemoryVersion(partition: string, version: MemoryVersion): void {
    this.transaction(() => {
      this.#db.prepare('INSERT INTO memory_entries (partition, id, version, entry_json) VALUES (?, ?, ?, ?)')
        .run(partition, version.id, version.version, JSON.stringify(version));
      this.#db.prepare('INSERT OR REPLACE INTO memory_partitions (partition, head) VALUES (?, ?)')
        .run(partition, version.entryDigest);
    });
  }

  loadMemoryState(tenant?: string): { heads: Map<string, string>; entries: Map<string, MemoryVersion[]>; logs: Map<string, MemoryVersion[]> } {
    this.#assertOpen();
    if (tenant?.includes('\u0000')) {
      throw new Error('STATE_STORE_INVALID_TENANT');
    }
    const partitionPrefix = tenant !== undefined ? `${tenant}\u0000` : undefined;
    const heads = new Map<string, string>();
    const entries = new Map<string, MemoryVersion[]>();
    const logs = new Map<string, MemoryVersion[]>();

    const headRows = this.#db.prepare('SELECT partition, head FROM memory_partitions').all() as { partition: string; head: string }[];
    for (const r of headRows) {
      if (partitionPrefix !== undefined && !r.partition.startsWith(partitionPrefix)) continue;
      heads.set(r.partition, r.head);
    }

    const entryRows = this.#db.prepare('SELECT partition, id, entry_json FROM memory_entries ORDER BY seq ASC').all() as { partition: string; id: string; entry_json: string }[];
    for (const r of entryRows) {
      if (partitionPrefix !== undefined && !r.partition.startsWith(partitionPrefix)) continue;
      let parsed: MemoryVersion;
      try {
        parsed = JSON.parse(r.entry_json) as MemoryVersion;
      } catch (err) {
        throw sanitizeSqliteError(err);
      }
      const frozen = Object.freeze(parsed) as MemoryVersion;
      const key = r.partition + r.id;
      const hist = entries.get(key);
      if (hist) hist.push(frozen);
      else entries.set(key, [frozen]);

      const log = logs.get(r.partition);
      if (log) log.push(frozen);
      else logs.set(r.partition, [frozen]);
    }
    return { heads, entries, logs };
  }

  // --- Evidence Ledger persistence ---
  appendLedgerLine(stream: string, seq: number, lineJson: string): void {
    this.transaction(() => {
      this.#db.prepare('INSERT INTO ledger_entries (stream, seq, line_json) VALUES (?, ?, ?)')
        .run(stream, seq, lineJson);
    });
  }

  loadLedgerLines(stream: string): string[] {
    this.#assertOpen();
    const rows = this.#db.prepare('SELECT line_json FROM ledger_entries WHERE stream = ? ORDER BY seq ASC').all(stream) as { line_json: string }[];
    return rows.map(r => r.line_json);
  }

  // --- Control Plane persisted approvals ---
  saveApproval(approval: PersistedApproval): void {
    const scopedActionId = PersistentStateStore.#scope(approval.tenant, approval.actionId);
    this.transaction(() => {
      this.#db.prepare('INSERT OR REPLACE INTO control_approvals (action_id, decision, decided_by, decided_at, mandate_id) VALUES (?, ?, ?, ?, ?)')
        .run(scopedActionId, approval.decision, approval.decidedBy, approval.decidedAt, approval.mandateId ?? null);
    });
  }

  listApprovals(tenant?: string): PersistedApproval[] {
    this.#assertOpen();
    if (tenant?.includes('\u0000')) {
      throw new Error('STATE_STORE_INVALID_TENANT');
    }
    const rows = this.#db.prepare('SELECT action_id, decision, decided_by, decided_at, mandate_id FROM control_approvals ORDER BY decided_at DESC').all() as Array<{
      action_id: string; decision: 'approved' | 'rejected'; decided_by: string; decided_at: number; mandate_id: string | null;
    }>;
    const prefix = tenant && tenant !== 'default' ? `${tenant}\u0000` : undefined;
    const filtered = prefix
      ? rows.filter(r => r.action_id.startsWith(prefix))
      : rows.filter(r => !r.action_id.includes('\u0000'));
    return filtered.map(r => ({
      actionId: prefix ? r.action_id.slice(prefix.length) : r.action_id,
      decision: r.decision,
      decidedBy: r.decided_by,
      decidedAt: r.decided_at,
      ...(r.mandate_id ? { mandateId: r.mandate_id } : {}),
      ...(tenant ? { tenant } : {}),
    }));
  }
}
