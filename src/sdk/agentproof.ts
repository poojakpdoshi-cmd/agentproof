import { generateKeyPairSync } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { generateKeyPair } from 'jose';
import type { Contract } from '../guard/contracts.ts';
import { BUILTIN_CONTRACTS } from '../guard/contracts.ts';
import type { Executor, ToolAction } from '../guard/firewall.ts';
import { EvidenceLedger } from '../guard/ledger.ts';
import type { Segment } from '../guard/provenance.ts';
import { CapabilityIssuer, CapabilityShield, attenuateCapability } from '../security/capability-shield.ts';
import type { CapabilityCaveats } from '../security/capability-shield.ts';
import { IdentityShield, TaskCredentialIssuer } from '../security/identity-shield.ts';
import { McpSentinel } from '../security/mcp-sentinel.ts';
import type { McpServerIdentity, McpToolDefinition, SentinelDecision } from '../security/mcp-sentinel.ts';
import { MemoryGuard } from '../security/memory-guard.ts';
import type { MemoryPolicy, MemorySourceKind, MemoryVersion } from '../security/memory-guard.ts';
import { AgentProofRuntime } from '../security/runtime.ts';
import type { RuntimeOutcome } from '../security/runtime.ts';
import { DockerSandbox } from '../security/sandbox.ts';
import { PersistentStateStore } from '../security/state-store.ts';

export type WrappedToolHandler = (args: Record<string, unknown>, context?: readonly Segment[]) => Promise<RuntimeOutcome>;

export type ProtectedMcpClientOptions = {
  server: McpServerIdentity;
  command: string;
  args?: string[];
  approvedBy?: string;
  remoteExecuteToolExecutor?: boolean;
};

/**
 * Developer-friendly AgentProof 2.0 SDK for securing AI agent workflows, multi-agent delegation,
 * and real Model Context Protocol (MCP) clients with zero mandatory paid APIs.
 */
export class AgentProofSDK {
  readonly issuerId: string;
  readonly audience: string;
  readonly tenant: string;
  readonly session: string;
  readonly ledger: EvidenceLedger;
  readonly ed25519PublicKey: KeyObject;
  readonly identityShield: IdentityShield;
  readonly capabilityShield: CapabilityShield;
  readonly sentinel: McpSentinel;
  readonly memory: MemoryGuard;
  readonly contracts: Record<string, Contract>;
  readonly store?: PersistentStateStore;

  #jwtIssuer: TaskCredentialIssuer;
  #capIssuer: CapabilityIssuer;
  #ownsStore: boolean;

  private constructor(init: {
    issuerId: string;
    audience: string;
    tenant: string;
    session: string;
    ledger: EvidenceLedger;
    ed25519PublicKey: KeyObject;
    identityShield: IdentityShield;
    capabilityShield: CapabilityShield;
    sentinel: McpSentinel;
    memory: MemoryGuard;
    contracts: Record<string, Contract>;
    jwtIssuer: TaskCredentialIssuer;
    capIssuer: CapabilityIssuer;
    store?: PersistentStateStore;
    ownsStore?: boolean;
  }) {
    this.issuerId = init.issuerId;
    this.audience = init.audience;
    this.tenant = init.tenant;
    this.session = init.session;
    this.ledger = init.ledger;
    this.ed25519PublicKey = init.ed25519PublicKey;
    this.identityShield = init.identityShield;
    this.capabilityShield = init.capabilityShield;
    this.sentinel = init.sentinel;
    this.memory = init.memory;
    this.contracts = init.contracts;
    this.store = init.store;
    this.#jwtIssuer = init.jwtIssuer;
    this.#capIssuer = init.capIssuer;
    this.#ownsStore = Boolean(init.ownsStore);
  }

  static async create(options: {
    issuerId?: string;
    audience?: string;
    tenant?: string;
    session?: string;
    evidenceFile?: string;
    stateFile?: string;
    store?: PersistentStateStore;
    ledgerStream?: string;
    ledgerKeyPair?: { privateKey: KeyObject; publicKey: KeyObject };
    contracts?: Record<string, Contract>;
    memoryPolicies?: readonly MemoryPolicy[];
    agents?: readonly string[];
    promoters?: readonly string[];
  } = {}): Promise<AgentProofSDK> {
    const issuerId = options.issuerId ?? 'https://identity.agentproof.local';
    const audience = options.audience ?? 'agentproof-runtime';
    const tenant = options.tenant ?? 'default-tenant';
    const session = options.session ?? 'default-session';
    const jwtKeys = await generateKeyPair('EdDSA');
    const capKeys = generateKeyPairSync('ed25519');
    const ledgerKeys = options.ledgerKeyPair ?? generateKeyPairSync('ed25519');
    const ownsStore = !options.store && Boolean(options.stateFile);
    const store = options.store ?? (options.stateFile ? PersistentStateStore.open(options.stateFile) : undefined);
    try {
      const ledger = new EvidenceLedger({
        file: options.evidenceFile,
        store,
        stream: options.ledgerStream ?? (options.tenant ? tenant : undefined),
        ed25519PrivateKey: ledgerKeys.privateKey,
        ed25519PublicKey: ledgerKeys.publicKey,
        verifyExistingSignatures: Boolean(options.ledgerKeyPair),
      });
      const identityShield = new IdentityShield({ store, tenant });
      identityShield.trustIssuer({ issuer: issuerId, kid: 'sdk-jwt-1', publicKey: jwtKeys.publicKey, maxTtlSeconds: 600 });
      const capabilityShield = new CapabilityShield({ store, tenant });
      capabilityShield.trustRoot(issuerId, 'sdk-cap-1', capKeys.publicKey);
      const agents = options.agents && options.agents.length > 0 ? [...options.agents] : ['agent-main'];
      const promoters = options.promoters && options.promoters.length > 0 ? [...options.promoters] : ['security-operator'];
      const memory = new MemoryGuard({
        store,
        tenant,
        policies: options.memoryPolicies ?? [{
          id: 'default-memory', tenant, session, namespaces: ['notes'],
          readers: [...agents, 'host-operator'], writers: agents, trustedWriters: ['host-operator'],
          promoters, trustedSources: ['user', 'operator'], strictPromotion: true,
        }],
      });
      return new AgentProofSDK({
        issuerId, audience, tenant, session, ledger,
        ed25519PublicKey: ledgerKeys.publicKey,
        identityShield, capabilityShield,
        sentinel: new McpSentinel({ store, tenant }), memory,
        contracts: options.contracts ?? BUILTIN_CONTRACTS,
        jwtIssuer: new TaskCredentialIssuer({ issuer: issuerId, kid: 'sdk-jwt-1', privateKey: jwtKeys.privateKey, maxTtlSeconds: 600 }),
        capIssuer: new CapabilityIssuer({ issuer: issuerId, kid: 'sdk-cap-1', privateKey: capKeys.privateKey }),
        store,
        ownsStore,
      });
    } catch (err) {
      if (ownsStore && store) store.close();
      throw err;
    }
  }

  close(): void {
    if (this.#ownsStore && this.store) this.store.close();
  }

  issueRootCapability(request: {
    rootSubject: string; agent: string; taskId: string; objective: string;
    caveats: Omit<CapabilityCaveats, 'expiresAt'> & { ttlSeconds: number };
  }) {
    return this.#capIssuer.issueRoot(request);
  }

  delegate(parentToken: string, parentKey: KeyObject, request: { fromAgent: string; toAgent: string; caveats: CapabilityCaveats }) {
    return attenuateCapability(parentToken, parentKey, request);
  }

  async issueStepCredential(request: { subject: string; taskId: string; scopes: readonly string[]; ttlSeconds?: number }) {
    return this.#jwtIssuer.issue({
      subject: request.subject, audience: this.audience, taskId: request.taskId,
      scopes: request.scopes, ttlSeconds: request.ttlSeconds ?? 60,
    });
  }

  writeMemory(input: { namespace?: string; content: string; source: MemorySourceKind; sourceId: string; principal?: string; policyId?: string }): MemoryVersion {
    const version = this.memory.write(
      { namespace: input.namespace ?? 'notes', content: input.content, source: input.source, sourceId: input.sourceId },
      { policyId: input.policyId ?? 'default-memory', tenant: this.tenant, session: this.session, principal: input.principal ?? 'host-operator' },
    );
    if (version.status === 'quarantined') {
      this.ledger.append('memory-quarantined', { id: version.id, source: input.source, sourceId: input.sourceId, principal: input.principal ?? 'host-operator', signals: version.security.signals });
    }
    return version;
  }

  approveMcpServer(server: McpServerIdentity, tools: readonly McpToolDefinition[], approvedBy = 'sdk-operator'): string {
    try {
      const digest = this.sentinel.approve(server, tools, approvedBy);
      this.ledger.append('mcp-approved', { server: server.id, approvedBy, digest, tools: tools.map(t => t.name) });
      return digest;
    } catch (err) {
      this.ledger.append('mcp-denied', { server: server.id, code: 'TOOL_POISONING_DETECTED', detail: err instanceof Error ? err.message : 'rejected' });
      throw err;
    }
  }

  verifyMcpTools(server: McpServerIdentity, tools: readonly McpToolDefinition[], toolName?: string): SentinelDecision {
    const decision = toolName ? this.sentinel.authorizeToolCall(server, tools, toolName) : this.sentinel.verify(server, tools);
    if (!decision.allowed) {
      this.ledger.append('mcp-denied', { server: server.id, code: decision.code, ...(toolName ? { tool: toolName } : {}), findings: decision.findings ?? [] });
    }
    return decision;
  }

  createRuntime(options: {
    mandate: unknown;
    server: McpServerIdentity;
    listTools: () => Promise<readonly McpToolDefinition[]>;
    taskId: string;
    memoryPolicyId?: string;
    toolExecutor: Executor;
    sandbox?: DockerSandbox;
    autoRepairSecrets?: boolean;
    remoteExecuteToolExecutor?: boolean;
    persistToolOutputs?: boolean;
  }): AgentProofRuntime {
    return new AgentProofRuntime({
      mandate: options.mandate,
      contracts: this.contracts,
      identity: this.identityShield,
      capabilityShield: this.capabilityShield,
      sentinel: this.sentinel,
      memory: this.memory,
      server: options.server,
      listTools: options.listTools,
      issuer: this.issuerId,
      audience: this.audience,
      taskId: options.taskId,
      tenant: this.tenant,
      session: this.session,
      memoryPolicyId: options.memoryPolicyId ?? 'default-memory',
      toolExecutor: options.toolExecutor,
      sandbox: options.sandbox ?? new DockerSandbox({ image: 'alpine:3.22.2@sha256:4b7ce07002c69e8f3d704a9c5d6fd3053be500b7f1c69fc0d80990c2ad8dd412' }),
      ledger: this.ledger,
      hardened: true,
      autoRepairSecrets: options.autoRepairSecrets ?? true,
      remoteExecuteToolExecutor: options.remoteExecuteToolExecutor,
      persistToolOutputs: options.persistToolOutputs,
    });
  }

  /** Host-isolated agent session helper: exposes only bounded tool callers and non-trusted memory access. */
  createAgentSession(options: {
    runtime: AgentProofRuntime;
    toolNames: readonly string[];
    agent: string;
    taskId: string;
    capabilityToken?: string;
    memoryPolicyId?: string;
    namespace?: string;
  }) {
    const tools = this.wrapTools(options.runtime, options.toolNames, {
      agent: options.agent, taskId: options.taskId, capabilityToken: options.capabilityToken,
    });
    const policyId = options.memoryPolicyId ?? 'default-memory';
    const namespace = options.namespace ?? 'notes';
    return Object.freeze({
      tools,
      rememberAgent: async (content: string, sourceId: string) => {
        const cred = await this.issueStepCredential({ subject: options.agent, taskId: options.taskId, scopes: ['memory:write'] });
        return options.runtime.rememberAgent(cred.token, content, sourceId);
      },
      readMemory: () => this.memory.read(namespace, { policyId, tenant: this.tenant, session: this.session, principal: options.agent }),
    });
  }

  /**
   * Wrap a set of agent tool names into guarded handlers compatible with LangGraph / OpenAI / custom loops.
   * Each call automatically mints a fresh single-use JWT step credential and enforces IBACT + Firewall + Sentinel.
   */
  wrapTools(
    runtime: AgentProofRuntime,
    toolNames: readonly string[],
    identity: { agent: string; taskId: string; capabilityToken?: string },
  ): Record<string, WrappedToolHandler> {
    const wrapped: Record<string, WrappedToolHandler> = {};
    for (const tool of toolNames) {
      wrapped[tool] = async (args: Record<string, unknown>, context?: readonly Segment[]) => {
        const cred = await this.issueStepCredential({ subject: identity.agent, taskId: identity.taskId, scopes: [`tool:${tool}`] });
        const action: ToolAction = { tool, arguments: args };
        return runtime.call(cred.token, action, { capabilityToken: identity.capabilityToken, context });
      };
    }
    return wrapped;
  }

  /** Connect to a real MCP stdio server via official @modelcontextprotocol/sdk, pin its tools, and enforce runtime guards. */
  async connectProtectedStdioMcp(options: ProtectedMcpClientOptions & {
    mandate: unknown;
    taskId: string;
    memoryPolicyId?: string;
    autoRepairSecrets?: boolean;
  }) {
    const [{ Client }, { StdioClientTransport }] = await Promise.all([
      import('@modelcontextprotocol/sdk/client/index.js'),
      import('@modelcontextprotocol/sdk/client/stdio.js'),
    ]);
    const transport = new StdioClientTransport({ command: options.command, args: options.args ?? [], stderr: 'pipe' });
    const client = new Client({ name: 'agentproof-sdk-mcp-client', version: '2.0.0' });
    try {
      await client.connect(transport, { timeout: 10_000 });
      const listTools = async (): Promise<readonly McpToolDefinition[]> => {
        const res = await client.listTools(undefined, { timeout: 5_000 });
        return res.tools.map(t => ({
          name: t.name,
          ...(t.description !== undefined ? { description: t.description } : {}),
          inputSchema: t.inputSchema,
          ...(t.outputSchema !== undefined ? { outputSchema: t.outputSchema } : {}),
          ...(t.annotations !== undefined ? { annotations: t.annotations } : {}),
        }));
      };
      const initialTools = await listTools();
      this.approveMcpServer(options.server, initialTools, options.approvedBy ?? 'sdk-operator');
      const runtime = this.createRuntime({
        mandate: options.mandate,
        server: options.server,
        listTools,
        taskId: options.taskId,
        memoryPolicyId: options.memoryPolicyId,
        autoRepairSecrets: options.autoRepairSecrets,
        remoteExecuteToolExecutor: options.remoteExecuteToolExecutor,
        toolExecutor: {
          name: `mcp:${options.server.id}`,
          async execute(action) {
            return client.callTool({ name: action.tool, arguments: action.arguments }, undefined, { timeout: 10_000 });
          },
        },
      });
      return {
        runtime,
        initialTools,
        async close() {
          await client.close();
          await transport.close();
        },
      };
    } catch (error) {
      await client.close().catch(() => {});
      await transport.close().catch(() => {});
      throw error;
    }
  }
}
