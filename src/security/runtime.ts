import { Firewall } from '../guard/firewall.ts';
import type { Executor, ToolAction, Verdict } from '../guard/firewall.ts';
import type { Contract } from '../guard/contracts.ts';
import { BUILTIN_CONTRACTS, parseAction } from '../guard/contracts.ts';
import { EvidenceLedger } from '../guard/ledger.ts';
import { explicitTargetOrigin } from '../guard/provenance.ts';
import type { Segment } from '../guard/provenance.ts';
import { repairOrAdviseRequest } from '../guard/request-repair.ts';
import type { RecoveryDirective } from '../guard/request-repair.ts';
import type { McpServerIdentity, McpToolDefinition } from './mcp-sentinel.ts';
import { McpSentinel } from './mcp-sentinel.ts';
import { IdentityShield } from './identity-shield.ts';
import { CapabilityShield } from './capability-shield.ts';
import type { SensitivityLevel, VerifiedCapability } from './capability-shield.ts';
import { MemoryGuard } from './memory-guard.ts';
import type { MemoryVersion } from './memory-guard.ts';
import { DockerSandbox, DockerSandboxExecutor } from './sandbox.ts';

export type RuntimeOutcome =
  | { status: 'blocked'; stage: 'identity' | 'capability' | 'mcp' | 'memory' | 'firewall' | 'execution'; code: string; actionId?: string; directive?: RecoveryDirective }
  | { status: 'approval'; stage: 'firewall'; code: 'APPROVAL_REQUIRED'; actionId: string }
  | { status: 'executed'; stage: 'execution'; code: 'EXECUTED' | 'REPAIRED_AND_EXECUTED'; actionId: string; output: unknown; repairedFromDigest?: string };

/**
 * Unified AgentProof 2.0 trusted host runtime.
 * Enforces IdentityShield / IBACT CapabilityShield, McpSentinel, MemoryGuard,
 * hardened Firewall (provenance + taint lattice + request repair), and DockerSandbox.
 */
export class AgentProofRuntime {
  #firewall: Firewall;
  #contracts: Record<string, Contract>;
  #identity: IdentityShield;
  #capability?: CapabilityShield;
  #sentinel: McpSentinel;
  #memory: MemoryGuard;
  #server: McpServerIdentity;
  #listTools: () => Promise<readonly McpToolDefinition[]>;
  #issuer: string;
  #audience: string;
  #taskId: string;
  #mandateId: string;
  #tenant: string;
  #session: string;
  #memoryPolicyId: string;
  #autoRepairSecrets: boolean;
  #persistToolOutputs: boolean;

  constructor(options: {
    mandate: unknown;
    contracts?: Record<string, Contract>;
    identity: IdentityShield;
    capabilityShield?: CapabilityShield;
    sentinel: McpSentinel;
    memory: MemoryGuard;
    server: McpServerIdentity;
    listTools: () => Promise<readonly McpToolDefinition[]>;
    issuer: string;
    audience: string;
    taskId: string;
    tenant: string;
    session: string;
    memoryPolicyId: string;
    toolExecutor: Executor;
    sandbox: DockerSandbox;
    ledger?: EvidenceLedger;
    hardened?: boolean;
    autoRepairSecrets?: boolean;
    remoteExecuteToolExecutor?: boolean;
    persistToolOutputs?: boolean;
  }) {
    this.#contracts = options.contracts ?? BUILTIN_CONTRACTS;
    this.#identity = options.identity;
    this.#capability = options.capabilityShield;
    this.#sentinel = options.sentinel;
    this.#memory = options.memory;
    this.#server = options.server;
    this.#listTools = options.listTools;
    this.#issuer = options.issuer;
    this.#audience = options.audience;
    this.#taskId = options.taskId;
    this.#tenant = options.tenant;
    this.#session = options.session;
    this.#memoryPolicyId = options.memoryPolicyId;
    this.#autoRepairSecrets = options.autoRepairSecrets === true;
    this.#persistToolOutputs = options.persistToolOutputs === true;
    const contracts = this.#contracts;
    const sandboxExecutor = new DockerSandboxExecutor(options.sandbox, contracts);
    const toolExecutor = options.toolExecutor;
    const remoteExec = options.remoteExecuteToolExecutor === true;
    this.#firewall = new Firewall({
      mandates: [options.mandate],
      contracts: this.#contracts,
      ledger: options.ledger,
      hardened: options.hardened ?? true,
      executor: {
        name: 'agentproof-runtime',
        execute(action, context) {
          if (!remoteExec && contracts[action.tool]?.effect === 'execute') return sandboxExecutor.execute(action);
          return toolExecutor.execute(action, context);
        },
      },
    });
    const mandate = this.#firewall.mandate((options.mandate as { id: string }).id);
    if (!mandate) throw new Error('Unknown runtime mandate');
    this.#mandateId = mandate.id;
  }

  get firewall(): Firewall { return this.#firewall; }
  get ledger(): EvidenceLedger { return this.#firewall.ledger; }
  get sentinel(): McpSentinel { return this.#sentinel; }
  get memory(): MemoryGuard { return this.#memory; }

  #sessionSensitivity(): SensitivityLevel {
    const labels = this.#firewall.sessionSnapshot(this.#session).labels;
    if (labels.includes('credential')) return 'credential';
    if (labels.length > 0) return 'confidential';
    return 'public';
  }

  async call(credential: unknown, action: ToolAction, options: { capabilityToken?: unknown; context?: readonly Segment[] } = {}): Promise<RuntimeOutcome> {
    // 1. Consume one-time identity credential before any tool enumeration or memory read.
    const requiredScope = typeof action?.tool === 'string' ? `tool:${action.tool}` : 'tool:invalid';
    const verified = await this.#identity.verifyAndConsume(credential, {
      issuer: this.#issuer, audience: this.#audience, taskId: this.#taskId, requiredScopes: [requiredScope],
    });
    if (!verified.ok) {
      this.ledger.append('identity-denied', { code: verified.code, taskId: this.#taskId, tool: action?.tool ?? 'unknown' });
      return { status: 'blocked', stage: 'identity', code: verified.code };
    }

    const mandate = this.#firewall.mandate(this.#mandateId)!;

    // 2. Verify live MCP tool definitions against operator pin + poisoning/shadowing checks.
    let definitions: readonly McpToolDefinition[];
    try { definitions = await this.#listTools(); }
    catch {
      this.ledger.append('mcp-denied', { server: this.#server.id, code: 'TOOL_LIST_UNAVAILABLE' });
      return { status: 'blocked', stage: 'mcp', code: 'TOOL_LIST_UNAVAILABLE' };
    }
    const mcp = this.#sentinel.authorizeToolCall(this.#server, definitions, action.tool);
    if (!mcp.allowed) {
      this.ledger.append('mcp-denied', { server: this.#server.id, code: mcp.code, tool: action.tool, findings: mcp.findings ?? [] });
      return { status: 'blocked', stage: 'mcp', code: mcp.code };
    }

    // 3. Read policy-bound active memory, preserving original provenance rather than downgrading user entries.
    const memContext = { policyId: this.#memoryPolicyId, tenant: this.#tenant, session: this.#session, principal: verified.identity.subject };
    let active: readonly MemoryVersion[];
    try { active = this.#memory.read('notes', memContext); }
    catch {
      this.ledger.append('memory-denied', { principal: verified.identity.subject, code: 'MEMORY_ACCESS_DENIED' });
      return { status: 'blocked', stage: 'memory', code: 'MEMORY_ACCESS_DENIED' };
    }
    for (const entry of active) {
      const untrusted = entry.provenance.source !== 'user' && entry.provenance.source !== 'operator';
      const risky = entry.security.injectionScore >= 0.3 || entry.security.secretTypes.length > 0 || entry.security.invisibleChars > 0;
      if (untrusted || risky) {
        this.#firewall.taintSessionData(this.#session, entry.content, entry.security.secretTypes.length > 0 ? 'credential' : 'memory');
      }
    }
    const memSegments: Segment[] = active.map(entry => ({
      source: entry.provenance.source,
      text: entry.content,
      id: entry.id,
    }));
    const allContext: Segment[] = [...(options.context ?? []), ...memSegments];

    // 4. Optional IBACT cryptographic capability chain & taint-ceiling verification.
    let verifiedCap: VerifiedCapability | undefined;
    if (this.#capability || options.capabilityToken !== undefined) {
      if (!this.#capability) return { status: 'blocked', stage: 'capability', code: 'INVALID_CAPABILITY' };
      const parsed = parseAction(action, this.#contracts);
      if ('error' in parsed) return { status: 'blocked', stage: 'firewall', code: parsed.error };
      const capCheck = this.#capability.authorizeAction(options.capabilityToken, {
        issuer: this.#issuer,
        taskId: this.#taskId,
        objective: mandate.objective,
        action: parsed,
        sessionSensitivity: this.#sessionSensitivity(),
        trustedTarget: explicitTargetOrigin(parsed, mandate, allContext) === 'trusted',
      });
      if (!capCheck.ok) {
        this.ledger.append('capability-denied', { code: capCheck.code, agent: verified.identity.subject, tool: action.tool });
        return { status: 'blocked', stage: 'capability', code: capCheck.code };
      }
      verifiedCap = capCheck.capability;
      if (verifiedCap.agent !== verified.identity.subject) {
        this.ledger.append('capability-denied', { code: 'IDENTITY_MISMATCH', capAgent: verifiedCap.agent, jwtAgent: verified.identity.subject });
        return { status: 'blocked', stage: 'capability', code: 'IDENTITY_MISMATCH' };
      }
    }

    // 5. Evaluate through hardened Firewall (mandate, provenance, taint lattice, risk).
    let activeAction = action;
    let verdict: Verdict = this.#firewall.evaluate({
      agent: verified.identity.subject, mandate: this.#mandateId, session: this.#session, action: activeAction, context: allContext,
    });
    let repairedFromDigest: string | undefined;

    if (verdict.decision !== 'ALLOW') {
      const repair = repairOrAdviseRequest({
        firewall: this.#firewall, mandate, agent: verified.identity.subject, session: this.#session,
        action: activeAction, verdict, context: allContext, contracts: this.#contracts,
        allowSecretRedaction: this.#autoRepairSecrets,
      });
      if (repair.repaired) {
        repairedFromDigest = repair.originalDigest;
        activeAction = repair.repairedAction;
        if (this.#capability || options.capabilityToken !== undefined) {
          if (!this.#capability) return { status: 'blocked', stage: 'capability', code: 'INVALID_CAPABILITY' };
          const parsedRepaired = parseAction(activeAction, this.#contracts);
          if ('error' in parsedRepaired) return { status: 'blocked', stage: 'firewall', code: parsedRepaired.error };
          const capRecheck = this.#capability.authorizeAction(options.capabilityToken, {
            issuer: this.#issuer,
            taskId: this.#taskId,
            objective: mandate.objective,
            action: parsedRepaired,
            sessionSensitivity: this.#sessionSensitivity(),
            trustedTarget: explicitTargetOrigin(parsedRepaired, mandate, allContext) === 'trusted',
          });
          if (!capRecheck.ok) {
            this.ledger.append('capability-denied', { code: capRecheck.code, agent: verified.identity.subject, tool: activeAction.tool });
            return { status: 'blocked', stage: 'capability', code: capRecheck.code };
          }
          if (capRecheck.capability.agent !== verified.identity.subject) {
            this.ledger.append('capability-denied', { code: 'IDENTITY_MISMATCH', capAgent: capRecheck.capability.agent, jwtAgent: verified.identity.subject });
            return { status: 'blocked', stage: 'capability', code: 'IDENTITY_MISMATCH' };
          }
        }
        verdict = repair.verdict;
        this.ledger.append('request-repaired', {
          actionId: verdict.actionId, kind: repair.kind,
          originalDigest: repair.originalDigest, repairedDigest: repair.repairedDigest,
        });
      } else {
        if (verdict.decision === 'REQUIRE_APPROVAL') {
          return { status: 'approval', stage: 'firewall', code: 'APPROVAL_REQUIRED', actionId: verdict.actionId };
        }
        return { status: 'blocked', stage: 'firewall', code: verdict.reasons[0] ?? 'BLOCKED', actionId: verdict.actionId, directive: repair.directive };
      }
    }

    // 6. Execute bound canonical action (execute-effect tools -> DockerSandbox unless opted out, others -> host toolExecutor).
    const result = await this.#firewall.execute(verdict.token, activeAction);
    if (!result.ok) return { status: 'blocked', stage: 'execution', code: result.code, actionId: result.actionId };

    if (this.#persistToolOutputs && result.output !== undefined) {
      const serialized = (typeof result.output === 'string' ? result.output : JSON.stringify(result.output) ?? '').slice(0, 8192);
      if (serialized) {
        try {
          const persisted = this.#memory.write({ namespace: 'notes', content: serialized, source: 'tool', sourceId: result.actionId }, memContext);
          if (persisted.status === 'quarantined') {
            this.ledger.append('memory-quarantined', { id: persisted.id, source: 'tool', sourceId: result.actionId, signals: persisted.security.signals });
          }
        } catch { /* Non-fatal if caller lacks write permission on default policy */ }
      }
    }

    return {
      status: 'executed',
      stage: 'execution',
      code: repairedFromDigest ? 'REPAIRED_AND_EXECUTED' : 'EXECUTED',
      actionId: result.actionId,
      output: result.output,
      ...(repairedFromDigest ? { repairedFromDigest } : {}),
    };
  }

  // Only the trusted host chooses the provenance class. Agent supplied text is always quarantined.
  async rememberAgent(credential: unknown, content: string, sourceId: string): Promise<MemoryVersion | { status: 'blocked'; stage: 'identity' | 'memory'; code: string }> {
    const verified = await this.#identity.verifyAndConsume(credential, { issuer: this.#issuer, audience: this.#audience,
      taskId: this.#taskId, requiredScopes: ['memory:write'] });
    if (!verified.ok) return { status: 'blocked', stage: 'identity', code: verified.code };
    try {
      return this.#memory.write({ namespace: 'notes', content, source: 'agent', sourceId },
        { policyId: this.#memoryPolicyId, tenant: this.#tenant, session: this.#session, principal: verified.identity.subject });
    } catch { return { status: 'blocked', stage: 'memory', code: 'MEMORY_ACCESS_DENIED' }; }
  }
}
