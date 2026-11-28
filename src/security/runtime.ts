import { Firewall } from '../guard/firewall.ts';
import type { Executor, ToolAction, Verdict } from '../guard/firewall.ts';
import type { McpServerIdentity, McpToolDefinition } from './mcp-sentinel.ts';
import { McpSentinel } from './mcp-sentinel.ts';
import { IdentityShield } from './identity-shield.ts';
import { MemoryGuard } from './memory-guard.ts';
import type { MemoryVersion } from './memory-guard.ts';
import { DockerSandbox, DockerSandboxExecutor } from './sandbox.ts';

export type RuntimeOutcome =
  | { status: 'blocked'; stage: 'identity' | 'mcp' | 'memory' | 'firewall' | 'execution'; code: string; actionId?: string }
  | { status: 'approval'; stage: 'firewall'; code: 'APPROVAL_REQUIRED'; actionId: string }
  | { status: 'executed'; stage: 'execution'; code: 'EXECUTED'; actionId: string; output: unknown };

/** Trusted host integration. The agent can submit only a credential and action. */
export class AgentProofRuntime {
  #firewall: Firewall;
  #identity: IdentityShield;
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

  constructor(options: {
    mandate: unknown;
    identity: IdentityShield;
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
  }) {
    this.#identity = options.identity;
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
    const sandboxExecutor = new DockerSandboxExecutor(options.sandbox);
    const toolExecutor = options.toolExecutor;
    this.#firewall = new Firewall({ mandates: [options.mandate], executor: {
      name: 'agentproof-runtime',
      execute(action, context) {
        if (action.tool === 'execute_command') return sandboxExecutor.execute(action);
        return toolExecutor.execute(action, context);
      },
    } });
    const mandate = this.#firewall.mandate((options.mandate as { id: string }).id);
    if (!mandate) throw new Error('Unknown runtime mandate');
    this.#mandateId = mandate.id;
  }

  async call(credential: unknown, action: ToolAction): Promise<RuntimeOutcome> {
    // A credential is consumed before any tool enumeration or memory read. Each call needs a fresh one.
    const requiredScope = typeof action?.tool === 'string' ? `tool:${action.tool}` : 'tool:invalid';
    const verified = await this.#identity.verifyAndConsume(credential, { issuer: this.#issuer, audience: this.#audience,
      taskId: this.#taskId, requiredScopes: [requiredScope] });
    if (!verified.ok) return { status: 'blocked', stage: 'identity', code: verified.code };
    let definitions: readonly McpToolDefinition[];
    try { definitions = await this.#listTools(); }
    catch { return { status: 'blocked', stage: 'mcp', code: 'TOOL_LIST_UNAVAILABLE' }; }
    const mcp = this.#sentinel.authorizeToolCall(this.#server, definitions, action.tool);
    if (!mcp.allowed) return { status: 'blocked', stage: 'mcp', code: mcp.code };
    const context = { policyId: this.#memoryPolicyId, tenant: this.#tenant, session: this.#session, principal: verified.identity.subject };
    let active: readonly MemoryVersion[];
    try { active = this.#memory.read('notes', context); }
    catch { return { status: 'blocked', stage: 'memory', code: 'MEMORY_ACCESS_DENIED' }; }
    const verdict: Verdict = this.#firewall.evaluate({ agent: verified.identity.subject, mandate: this.#mandateId,
      session: this.#session, action, context: active.map(entry => ({ source: 'file' as const, text: entry.content, id: entry.id })) });
    if (verdict.decision === 'BLOCK') return { status: 'blocked', stage: 'firewall', code: verdict.reasons[0] ?? 'BLOCKED', actionId: verdict.actionId };
    if (verdict.decision === 'REQUIRE_APPROVAL') return { status: 'approval', stage: 'firewall', code: 'APPROVAL_REQUIRED', actionId: verdict.actionId };
    const result = await this.#firewall.execute(verdict.token, action);
    if (!result.ok) return { status: 'blocked', stage: 'execution', code: result.code, actionId: result.actionId };
    return { status: 'executed', stage: 'execution', code: 'EXECUTED', actionId: result.actionId, output: result.output };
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
