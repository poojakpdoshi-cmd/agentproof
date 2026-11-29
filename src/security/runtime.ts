import { Firewall } from '../guard/firewall.ts';
import type { Executor, ToolAction, Verdict } from '../guard/firewall.ts';
import type { Contract } from '../guard/contracts.ts';
import { BUILTIN_CONTRACTS, canonicalizeActionArguments, parseAction } from '../guard/contracts.ts';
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
  | { status: 'approval'; stage: 'firewall'; code: 'APPROVAL_REQUIRED'; actionId: string; action?: ToolAction; reasons?: readonly string[]; directive?: RecoveryDirective }
  | { status: 'executed'; stage: 'execution'; code: 'EXECUTED' | 'REPAIRED_AND_EXECUTED'; actionId: string; output: unknown; repairedFromDigest?: string };

export type RuntimePreAuthOutcome =
  | { status: 'authorized'; actionId: string; action: ToolAction; token?: string; repairedFromDigest?: string }
  | { status: 'approval'; stage: 'firewall'; code: 'APPROVAL_REQUIRED'; actionId: string; action: ToolAction; reasons: readonly string[]; directive?: RecoveryDirective }
  | { status: 'blocked'; stage: 'identity' | 'capability' | 'mcp' | 'memory' | 'firewall'; code: string; actionId?: string; directive?: RecoveryDirective };

/**
 * Unified AgentProof 2.0 trusted host runtime.
 * Single enforcement plane shared by TypeScript SDK, stdio/HTTP RPC bridge, and MCP proxy.
 */
export class AgentProofRuntime {
  #firewall: Firewall;
  #contracts: Record<string, Contract>;
  #identity: IdentityShield;
  #capability?: CapabilityShield;
  #sentinel?: McpSentinel;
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
    sentinel?: McpSentinel;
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
  get sentinel(): McpSentinel | undefined { return this.#sentinel; }
  get memory(): MemoryGuard { return this.#memory; }
  get contracts(): Record<string, Contract> { return this.#contracts; }
  get server(): McpServerIdentity { return this.#server; }

  #sessionSensitivity(): SensitivityLevel {
    const labels = this.#firewall.sessionSnapshot(this.#session).labels;
    if (labels.includes('credential')) return 'credential';
    if (labels.length > 0) return 'confidential';
    return 'public';
  }

  #persistOutput(actionId: string, output: unknown): void {
    if (!this.#persistToolOutputs || output === undefined) return;
    const serialized = (typeof output === 'string' ? output : JSON.stringify(output) ?? '').slice(0, 8192);
    if (!serialized) return;
    const mandate = this.#firewall.mandate(this.#mandateId);
    const memContext = {
      policyId: this.#memoryPolicyId,
      tenant: this.#tenant,
      session: this.#session,
      principal: mandate?.agent ?? 'agent-main',
    };
    try {
      const persisted = this.#memory.write({ namespace: 'notes', content: serialized, source: 'tool', sourceId: actionId }, memContext);
      if (persisted.status === 'quarantined') {
        this.ledger.append('memory-quarantined', { id: persisted.id, source: 'tool', sourceId: actionId, signals: persisted.security.signals });
      }
    } catch { /* Non-fatal if caller lacks write permission on default policy */ }
  }

  /**
   * Synchronous unified authorization path after async identity credential verification and
   * MCP tool discovery. Shared between sync proxy gating and full async AgentProofRuntime.call().
   */
  authorizeSync(subject: string, rawAction: ToolAction, options: {
    definitions?: readonly McpToolDefinition[] | null;
    capabilityToken?: unknown;
    context?: readonly Segment[];
    consumeToken?: boolean;
  } = {}): RuntimePreAuthOutcome {
    const mandate = this.#firewall.mandate(this.#mandateId)!;

    // 2. Verify live MCP tool definitions against operator pin + poisoning/shadowing checks.
    if (this.#sentinel) {
      if (!options.definitions) {
        this.ledger.append('mcp-denied', { server: this.#server.id, code: 'SERVER_NOT_PINNED', tool: rawAction.tool });
        return { status: 'blocked', stage: 'mcp', code: 'SERVER_NOT_PINNED' };
      }
      const mcp = this.#sentinel.authorizeToolCall(this.#server, options.definitions, rawAction.tool);
      if (!mcp.allowed) {
        this.ledger.append('mcp-denied', { server: this.#server.id, code: mcp.code, tool: rawAction.tool, findings: mcp.findings ?? [] });
        return { status: 'blocked', stage: 'mcp', code: mcp.code };
      }
    }

    // 3. Read policy-bound active memory, preserving original provenance rather than downgrading user entries.
    const memContext = { policyId: this.#memoryPolicyId, tenant: this.#tenant, session: this.#session, principal: subject };
    let active: readonly MemoryVersion[];
    try { active = this.#memory.read('notes', memContext); }
    catch {
      this.ledger.append('memory-denied', { principal: subject, code: 'MEMORY_ACCESS_DENIED' });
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

    // Canonicalize target arguments identically for IBACT, Firewall, and downstream dispatch.
    const canonicalAction: ToolAction = {
      tool: rawAction.tool,
      arguments: canonicalizeActionArguments(rawAction.tool, rawAction.arguments, this.#contracts),
    };

    // 4. Optional IBACT cryptographic capability chain & taint-ceiling verification.
    let verifiedCap: VerifiedCapability | undefined;
    const checkCapability = (targetAction: ToolAction): RuntimePreAuthOutcome | null => {
      if (!this.#capability && options.capabilityToken === undefined) return null;
      if (!this.#capability) return { status: 'blocked', stage: 'capability', code: 'INVALID_CAPABILITY' };
      const parsed = parseAction(targetAction, this.#contracts);
      if ('error' in parsed) {
        const verified = this.#capability.verifyChain(options.capabilityToken, {
          issuer: this.#issuer,
          taskId: this.#taskId,
          objective: mandate.objective,
        });
        if (!verified.ok) {
          this.ledger.append('capability-denied', { code: verified.code, agent: subject, tool: targetAction.tool });
          return { status: 'blocked', stage: 'capability', code: verified.code };
        }
        if (verified.capability.agent !== subject) {
          this.ledger.append('capability-denied', { code: 'IDENTITY_MISMATCH', capAgent: verified.capability.agent, jwtAgent: subject });
          return { status: 'blocked', stage: 'capability', code: 'IDENTITY_MISMATCH' };
        }
        return null;
      }
      const capCheck = this.#capability.authorizeAction(options.capabilityToken, {
        issuer: this.#issuer,
        taskId: this.#taskId,
        objective: mandate.objective,
        action: parsed,
        sessionSensitivity: this.#sessionSensitivity(),
        trustedTarget: explicitTargetOrigin(parsed, mandate, allContext) === 'trusted',
      });
      if (!capCheck.ok) {
        this.ledger.append('capability-denied', { code: capCheck.code, agent: subject, tool: targetAction.tool });
        return { status: 'blocked', stage: 'capability', code: capCheck.code };
      }
      verifiedCap = capCheck.capability;
      if (verifiedCap.agent !== subject) {
        this.ledger.append('capability-denied', { code: 'IDENTITY_MISMATCH', capAgent: verifiedCap.agent, jwtAgent: subject });
        return { status: 'blocked', stage: 'capability', code: 'IDENTITY_MISMATCH' };
      }
      return null;
    };

    const initialCapErr = checkCapability(canonicalAction);
    if (initialCapErr) return initialCapErr;

    // 5. Evaluate through hardened Firewall (mandate, provenance, taint lattice, risk).
    let activeAction = canonicalAction;
    let verdict: Verdict = this.#firewall.evaluate({
      agent: subject, mandate: this.#mandateId, session: this.#session, action: activeAction, context: allContext,
    });
    let repairedFromDigest: string | undefined;

    if (verdict.decision !== 'ALLOW') {
      const repair = repairOrAdviseRequest({
        firewall: this.#firewall, mandate, agent: subject, session: this.#session,
        action: activeAction, verdict, context: allContext, contracts: this.#contracts,
        allowSecretRedaction: this.#autoRepairSecrets,
      });
      if (repair.repaired) {
        repairedFromDigest = repair.originalDigest;
        activeAction = {
          tool: repair.repairedAction.tool,
          arguments: canonicalizeActionArguments(repair.repairedAction.tool, repair.repairedAction.arguments, this.#contracts),
        };
        const repairedCapErr = checkCapability(activeAction);
        if (repairedCapErr) return repairedCapErr;
        verdict = repair.verdict;
        this.ledger.append('request-repaired', {
          actionId: verdict.actionId, kind: repair.kind,
          originalDigest: repair.originalDigest, repairedDigest: repair.repairedDigest,
        });
      } else {
        if (verdict.decision === 'REQUIRE_APPROVAL') {
          return {
            status: 'approval', stage: 'firewall', code: 'APPROVAL_REQUIRED',
            actionId: verdict.actionId, action: activeAction, reasons: verdict.reasons, directive: repair.directive,
          };
        }
        return { status: 'blocked', stage: 'firewall', code: verdict.reasons[0] ?? 'BLOCKED', actionId: verdict.actionId, directive: repair.directive };
      }
    }

    if (options.consumeToken) {
      const bound = this.#firewall.consume(verdict.token, activeAction);
      if (!bound.ok) return { status: 'blocked', stage: 'firewall', code: bound.code, actionId: verdict.actionId };
      return { status: 'authorized', actionId: verdict.actionId, action: activeAction, ...(repairedFromDigest ? { repairedFromDigest } : {}) };
    }
    return {
      status: 'authorized', actionId: verdict.actionId, action: activeAction,
      token: verdict.token, ...(repairedFromDigest ? { repairedFromDigest } : {}),
    };
  }

  /**
   * Async pre-execution gate verifying IdentityShield credentials + live MCP discovery
   * before delegating cleanly to authorizeSync.
   */
  async authorize(credential: unknown, action: ToolAction, options: {
    capabilityToken?: unknown;
    context?: readonly Segment[];
    consumeToken?: boolean;
    skipIdentity?: boolean;
    proxySubject?: string;
    preloadedDefinitions?: readonly McpToolDefinition[] | null;
  } = {}): Promise<RuntimePreAuthOutcome> {
    let subject: string;
    if (options.skipIdentity) {
      subject = options.proxySubject ?? this.#firewall.mandate(this.#mandateId)!.agent;
    } else {
      const requiredScope = typeof action?.tool === 'string' ? `tool:${action.tool}` : 'tool:invalid';
      const verified = await this.#identity.verifyAndConsume(credential, {
        issuer: this.#issuer, audience: this.#audience, taskId: this.#taskId, requiredScopes: [requiredScope],
      });
      if (!verified.ok) {
        this.ledger.append('identity-denied', { code: verified.code, taskId: this.#taskId, tool: action?.tool ?? 'unknown' });
        return { status: 'blocked', stage: 'identity', code: verified.code };
      }
      subject = verified.identity.subject;
    }

    let definitions: readonly McpToolDefinition[] | null = null;
    if (this.#sentinel) {
      if (options.preloadedDefinitions !== undefined) {
        definitions = options.preloadedDefinitions;
      } else {
        try { definitions = await this.#listTools(); }
        catch {
          this.ledger.append('mcp-denied', { server: this.#server.id, code: 'TOOL_LIST_UNAVAILABLE' });
          return { status: 'blocked', stage: 'mcp', code: 'TOOL_LIST_UNAVAILABLE' };
        }
      }
    }

    return this.authorizeSync(subject, action, {
      definitions,
      capabilityToken: options.capabilityToken,
      context: options.context,
      consumeToken: options.consumeToken,
    });
  }

  approveHeld(actionId: string, approver: string, approved: boolean, action: ToolAction):
    | { ok: true; decision: 'approved' | 'rejected'; action: ToolAction }
    | { ok: false; code: string } {
    const r = this.#firewall.approve(actionId, approver, approved);
    if (!r.ok) return { ok: false, code: r.code ?? 'APPROVAL_FAILED' };
    if (!approved) return { ok: true, decision: 'rejected', action };
    const bound = this.#firewall.consume(r.token, action);
    if (!bound.ok) return { ok: false, code: bound.code };
    return { ok: true, decision: 'approved', action };
  }

  completeExternalOutput(actionId: string, action: ToolAction, rawResult: unknown): unknown {
    const mandate = this.#firewall.mandate(this.#mandateId)!;
    const verified = this.#firewall.verifyOutput(actionId, this.#session, rawResult, this.#server.id, mandate, action).output;
    this.#persistOutput(actionId, verified);
    return verified;
  }

  async call(credential: unknown, action: ToolAction, options: { capabilityToken?: unknown; context?: readonly Segment[] } = {}): Promise<RuntimeOutcome> {
    const pre = await this.authorize(credential, action, { ...options, consumeToken: false });
    if (pre.status === 'approval') {
      return { status: 'approval', stage: 'firewall', code: 'APPROVAL_REQUIRED', actionId: pre.actionId, action: pre.action, reasons: pre.reasons, directive: pre.directive };
    }
    if (pre.status === 'blocked') {
      return { status: 'blocked', stage: pre.stage, code: pre.code, actionId: pre.actionId, directive: pre.directive };
    }

    const result = await this.#firewall.execute(pre.token!, pre.action);
    if (!result.ok) return { status: 'blocked', stage: 'execution', code: result.code, actionId: result.actionId };

    this.#persistOutput(result.actionId, result.output);

    return {
      status: 'executed',
      stage: 'execution',
      code: pre.repairedFromDigest ? 'REPAIRED_AND_EXECUTED' : 'EXECUTED',
      actionId: result.actionId,
      output: result.output,
      ...(pre.repairedFromDigest ? { repairedFromDigest: pre.repairedFromDigest } : {}),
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
