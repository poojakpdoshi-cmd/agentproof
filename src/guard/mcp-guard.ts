import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { keys, record } from '../validation.ts';
import { casePreservedPath } from '../paths.ts';
import { safeEqual } from './canonical.ts';
import { BUILTIN_CONTRACTS } from './contracts.ts';
import type { Contract } from './contracts.ts';
import type { ToolAction } from './firewall.ts';
import { EvidenceLedger } from './ledger.ts';
import { parseMandate } from './mandate.ts';
import { trusted } from './provenance.ts';
import type { Segment, Source } from './provenance.ts';
import { redactValue } from './redact.ts';
import type { RecoveryDirective } from './request-repair.ts';
import { CapabilityShield } from '../security/capability-shield.ts';
import { IdentityShield } from '../security/identity-shield.ts';
import { McpSentinel } from '../security/mcp-sentinel.ts';
import type { McpServerIdentity, McpToolDefinition } from '../security/mcp-sentinel.ts';
import { MemoryGuard } from '../security/memory-guard.ts';
import type { MemoryPolicy } from '../security/memory-guard.ts';
import { AgentProofRuntime } from '../security/runtime.ts';
import type { RuntimePreAuthOutcome } from '../security/runtime.ts';
import { DockerSandbox } from '../security/sandbox.ts';
import { PersistentStateStore } from '../security/state-store.ts';

// Adapts the unified AgentProofRuntime to the MCP proxy's tool-call interception point.
export type GuardDecision = {
  allowed: boolean;
  reason: string;
  tool: string;
  params?: Record<string, unknown>;
  actionId?: string;
  action?: ToolAction;
  directive?: RecoveryDirective;
};

export function mcpGuard(mandateInput: unknown, options: {
  evidence?: string;
  key?: Buffer;
  contracts?: Record<string, Contract>;
  hardened?: boolean;
  autoRepairSecrets?: boolean;
  persistToolOutputs?: boolean;
  stateFile?: string;
  store?: PersistentStateStore;
  identity?: IdentityShield;
  requireIdentity?: boolean;
  issuer?: string;
  audience?: string;
  taskId?: string;
  capabilityShield?: CapabilityShield;
  requireCapability?: boolean;
  capabilityRootKey?: { issuer: string; kid: string; publicKey: KeyObject };
  defaultCapabilityToken?: unknown;
  memory?: MemoryGuard;
  memoryPolicies?: readonly MemoryPolicy[];
  sentinel?: { instance: McpSentinel; server: McpServerIdentity; approvedBy?: string; autoApproveCleanFirstList?: boolean };
} = {}) {
  const contracts = options.contracts ?? BUILTIN_CONTRACTS;
  const ownsStore = !options.store && Boolean(options.stateFile);
  const store = options.store ?? (options.stateFile ? PersistentStateStore.open(options.stateFile) : undefined);

  const parsedMandate = parseMandate(mandateInput, contracts);
  const mandateAgent = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/.test(parsedMandate.agent)
    ? parsedMandate.agent
    : 'mcp-agent';
  const tenant = 'mcp-tenant';
  const session = 'mcp';
  const issuer = options.issuer ?? 'https://identity.agentproof.local';
  const audience = options.audience ?? 'agentproof-mcp-proxy';
  const taskId = options.taskId ?? parsedMandate.id;
  const memoryPolicyId = options.memoryPolicies?.[0]?.id ?? 'mcp-default-memory';

  const ledger = new EvidenceLedger({ file: options.evidence, key: options.key, store, stream: tenant });
  const identity = options.identity ?? new IdentityShield({ store, tenant });
  const capabilityShield = options.capabilityShield ?? (options.capabilityRootKey || options.requireCapability
    ? new CapabilityShield({ store, tenant })
    : undefined);
  if (capabilityShield && options.capabilityRootKey) {
    capabilityShield.trustRoot(options.capabilityRootKey.issuer, options.capabilityRootKey.kid, options.capabilityRootKey.publicKey);
  }
  const memory = options.memory ?? new MemoryGuard({
    tenant,
    store,
    policies: options.memoryPolicies ?? [{
      id: memoryPolicyId,
      tenant,
      session,
      namespaces: ['notes'],
      readers: [mandateAgent, 'host-operator'],
      writers: [mandateAgent, 'host-operator'],
      trustedWriters: ['host-operator'],
      promoters: ['security-operator', 'host-operator'],
      trustedSources: ['user', 'operator'],
      strictPromotion: true,
    }],
  });

  const serverIdentity: McpServerIdentity = options.sentinel?.server ?? {
    id: 'mcp-upstream',
    transport: 'stdio',
    endpoint: 'mcp-upstream',
  };
  let pinnedTools: McpToolDefinition[] | null = null;

  const runtime = new AgentProofRuntime({
    mandate: mandateInput,
    contracts,
    identity,
    capabilityShield,
    sentinel: options.sentinel?.instance,
    memory,
    server: serverIdentity,
    listTools: async () => pinnedTools ?? [],
    issuer,
    audience,
    taskId,
    tenant,
    session,
    memoryPolicyId,
    toolExecutor: {
      name: 'mcp-proxy-noop',
      execute() { throw new Error('MCP_PROXY_EXTERNAL_EXECUTION_ONLY'); },
    },
    sandbox: new DockerSandbox({ image: 'alpine:3.22.2@sha256:4b7ce07002c69e8f3d704a9c5d6fd3053be500b7f1c69fc0d80990c2ad8dd412' }),
    ledger,
    hardened: options.hardened === true,
    autoRepairSecrets: options.autoRepairSecrets === true,
    persistToolOutputs: options.persistToolOutputs ?? Boolean(store),
  });

  const firewall = runtime.firewall;
  const mandate = firewall.mandate((mandateInput as { id: string }).id)!;
  const visible = new Set(mandate.allow.flatMap(rule => rule.tools.includes('*') ? Object.keys(contracts) : rule.tools));
  const held = new Map<string, { action: ToolAction; params: Record<string, unknown>; tool: string; reasons: string; resolve: (d: GuardDecision) => void }>();

  const validateParamsAndMeta = (params: unknown):
    | { ok: true; tool: string; action: ToolAction; cleanedParams: Record<string, unknown>; credential?: unknown; capabilityToken?: unknown; context?: readonly Segment[] }
    | { ok: false; tool: string; reason: string } => {
    const tool = record(params) && typeof params.name === 'string' && Object.hasOwn(contracts, params.name) ? params.name : 'unknown';
    if (!record(params) || !keys(params, ['name', 'arguments', '_meta'], ['name', 'arguments']) || !record(params.arguments)) {
      return { ok: false, tool, reason: 'invalid-arguments' };
    }
    let credential: unknown;
    let capabilityToken: unknown = options.defaultCapabilityToken;
    let extraContext: readonly Segment[] | undefined;
    let forwardedMeta: Record<string, unknown> | undefined;

    if (Object.hasOwn(params, '_meta')) {
      const meta = params._meta;
      if (!record(meta) || !keys(meta, ['progressToken', 'agentproof'])) return { ok: false, tool, reason: 'invalid-metadata' };
      if (Object.hasOwn(meta, 'progressToken')) {
        const token = meta.progressToken;
        if (typeof token !== 'string' && !(typeof token === 'number' && Number.isSafeInteger(token))) {
          return { ok: false, tool, reason: 'invalid-metadata' };
        }
        forwardedMeta = { progressToken: token };
      }
      if (Object.hasOwn(meta, 'agentproof')) {
        const ap = meta.agentproof;
        if (!record(ap) || !keys(ap, ['credential', 'capability', 'context'])) return { ok: false, tool, reason: 'invalid-metadata' };
        credential = ap.credential;
        if (Object.hasOwn(ap, 'capability')) capabilityToken = ap.capability;
        if (Object.hasOwn(ap, 'context')) {
          if (!Array.isArray(ap.context)) return { ok: false, tool, reason: 'invalid-metadata' };
          // The tools/call request arrives on the agent's channel, so text it carries is never trusted
          // intent: a segment labelled user/system/operator is analysed as untrusted agent content.
          // Otherwise anyone who can write the request could vouch for its own target (register J-02).
          extraContext = ap.context.map(segment => record(segment) && typeof segment.source === 'string' && trusted(segment.source as Source)
            ? { ...segment, source: 'agent' } : segment) as Segment[];
        }
      }
    }

    const cleanedParams: Record<string, unknown> = {
      name: params.name,
      arguments: { ...params.arguments },
      ...(forwardedMeta ? { _meta: forwardedMeta } : {}),
    };
    return {
      ok: true,
      tool,
      action: { tool: String(params.name), arguments: { ...params.arguments } },
      cleanedParams,
      credential,
      capabilityToken,
      context: extraContext,
    };
  };

  // Policy is decided on the canonical, lower-cased path, and that is what the ledger records. On a
  // case-sensitive filesystem the lower-cased path names another file (README.md -> readme.md), so the
  // path is forwarded with the agent's case when it is the authorised path up to case AND lies, case for
  // case, inside an allow grant for the tool. Otherwise the canonical path is forwarded, which keeps a
  // call like SRC/x.ts inside the literal src/ grant instead of creating a sibling directory (J-04).
  const forwardArguments = (tool: string, raw: unknown, authorized: Record<string, unknown>): Record<string, unknown> => {
    const contract = Object.hasOwn(contracts, tool) ? contracts[tool] : undefined;
    if (!contract || contract.resource.kind !== 'path' || !record(raw)) return authorized;
    const arg = contract.resource.arg;
    const preserved = casePreservedPath(raw[arg]);
    if (preserved === null || preserved === authorized[arg] || preserved.toLowerCase() !== authorized[arg]) return authorized;
    const inGrant = mandate.allow.some(rule => (rule.tools.includes(tool) || rule.tools.includes('*')) && rule.resources.some(resource => {
      if (resource === '*') return true;
      const directory = resource.endsWith('/');
      const grant = casePreservedPath(directory ? resource.slice(0, -1) : resource);
      return grant !== null && (directory ? preserved.startsWith(grant + '/') : preserved === grant);
    }));
    return inGrant ? { ...authorized, [arg]: preserved } : authorized;
  };

  const toGuardDecision = (tool: string, cleanedParams: Record<string, unknown>, pre: RuntimePreAuthOutcome): GuardDecision => {
    if (pre.status === 'blocked') {
      const reason = pre.stage === 'mcp'
        ? `sentinel ${pre.code}`
        : pre.stage === 'firewall'
          ? `blocked ${pre.code}`
          : `${pre.stage} ${pre.code}`;
      return { allowed: false, reason, tool, ...(pre.actionId ? { actionId: pre.actionId } : {}), ...(pre.directive ? { directive: pre.directive } : {}) };
    }
    if (pre.status === 'approval') {
      return {
        allowed: false,
        reason: `approval-required ${pre.reasons.join(',')}`,
        tool,
        actionId: pre.actionId,
        action: pre.action,
        params: { ...cleanedParams, arguments: forwardArguments(tool, cleanedParams.arguments, pre.action.arguments) },
        ...(pre.directive ? { directive: pre.directive } : {}),
      };
    }
    return {
      allowed: true,
      reason: pre.repairedFromDigest ? 'repaired-and-authorized' : 'authorized',
      tool,
      actionId: pre.actionId,
      action: pre.action,
      params: { ...cleanedParams, arguments: forwardArguments(tool, cleanedParams.arguments, pre.action.arguments) },
    };
  };

  const gate = (params: unknown): GuardDecision => {
    const parsed = validateParamsAndMeta(params);
    if (!parsed.ok) return { allowed: false, reason: parsed.reason, tool: parsed.tool };
    if (options.requireIdentity) {
      return { allowed: false, reason: 'identity IDENTITY_REQUIRED_ASYNC', tool: parsed.tool };
    }
    const pre = runtime.authorizeSync(mandate.agent, parsed.action, {
      definitions: pinnedTools,
      capabilityToken: parsed.capabilityToken,
      context: parsed.context,
      consumeToken: true,
    });
    return toGuardDecision(parsed.tool, parsed.cleanedParams, pre);
  };

  const gateAsync = async (params: unknown): Promise<GuardDecision> => {
    const parsed = validateParamsAndMeta(params);
    if (!parsed.ok) return { allowed: false, reason: parsed.reason, tool: parsed.tool };
    const useIdentity = Boolean(options.requireIdentity || parsed.credential !== undefined);
    const pre = await runtime.authorize(parsed.credential, parsed.action, {
      skipIdentity: !useIdentity,
      proxySubject: mandate.agent,
      preloadedDefinitions: pinnedTools,
      capabilityToken: parsed.capabilityToken,
      context: parsed.context,
      consumeToken: true,
    });
    return toGuardDecision(parsed.tool, parsed.cleanedParams, pre);
  };

  const output = (actionId: string, action: ToolAction, result: unknown): unknown =>
    runtime.completeExternalOutput(actionId, action, result);

  const listTools = (result: unknown): unknown => {
    if (!record(result) || !Array.isArray(result.tools)) return result;
    const validEntry = (t: unknown): t is McpToolDefinition =>
      record(t) && typeof t.name === 'string' && Object.hasOwn(t, 'inputSchema');
    if (options.sentinel) {
      const sentinelCfg = options.sentinel;
      const seenNames = new Set<string>();
      for (const item of result.tools) {
        if (!validEntry(item) || seenNames.has(item.name)) {
          ledger.append('mcp-sentinel', { server: sentinelCfg.server.id, code: 'TOOL_POISONING_DETECTED', detail: 'malformed or duplicate tool definition in tools/list' });
          return { ...result, tools: [] };
        }
        seenNames.add(item.name);
      }
      const rawTools = result.tools as McpToolDefinition[];
      if (sentinelCfg.autoApproveCleanFirstList && sentinelCfg.instance.status(sentinelCfg.server.id) === 'untrusted') {
        try {
          sentinelCfg.instance.approve(sentinelCfg.server, rawTools, sentinelCfg.approvedBy ?? 'operator');
          pinnedTools = rawTools;
        } catch (err) {
          ledger.append('mcp-sentinel', { server: sentinelCfg.server.id, code: 'TOOL_POISONING_DETECTED', detail: err instanceof Error ? err.message : 'rejected' });
          return { ...result, tools: [] };
        }
      } else {
        const verified = sentinelCfg.instance.verify(sentinelCfg.server, rawTools);
        if (!verified.allowed) {
          ledger.append('mcp-sentinel', { server: sentinelCfg.server.id, code: verified.code, findings: verified.findings ?? [] });
          return { ...result, tools: [] };
        }
        pinnedTools = rawTools;
      }
      return { ...result, tools: pinnedTools.filter(t => visible.has(t.name)) };
    }
    return { ...result, tools: result.tools.filter(t => record(t) && typeof t.name === 'string' && visible.has(t.name)) };
  };

  const hold = (d: GuardDecision, timeoutMs: number): Promise<GuardDecision> => new Promise(resolve => {
    if (held.size >= 32 || !d.actionId || !d.action || !d.params) { resolve({ ...d, reason: 'approval-queue-full' }); return; }
    const id = d.actionId;
    const timer = setTimeout(() => { held.delete(id); resolve({ ...d, reason: 'approval-timeout' }); }, timeoutMs);
    held.set(id, { action: d.action, params: d.params, tool: d.tool, reasons: d.reason, resolve: r => { clearTimeout(timer); held.delete(id); resolve(r); } });
  });

  const decide = (actionId: string, approver: string, approved: boolean): { ok: boolean; code?: string } => {
    const h = held.get(actionId);
    if (!h) return { ok: false, code: 'NO_PENDING_APPROVAL' };
    const r = runtime.approveHeld(actionId, approver, approved, h.action);
    if (!r.ok) return { ok: false, code: r.code };
    store?.saveApproval({ actionId, decision: approved ? 'approved' : 'rejected', decidedBy: approver, decidedAt: Date.now(), mandateId: mandate.id, tenant });
    if (r.decision === 'rejected') { h.resolve({ allowed: false, reason: 'approval-rejected', tool: h.tool, actionId }); return { ok: true }; }
    h.resolve({ allowed: true, reason: 'approved', tool: h.tool, actionId, action: h.action, params: h.params });
    return { ok: true };
  };

  const approvalServer = (port: number) => {
    const token = randomBytes(24).toString('hex');
    const hosts = new Set([`127.0.0.1:${port}`, `localhost:${port}`]);
    const server = createServer(async (req, res) => {
      const sendJson = (code: number, body: unknown) => res.writeHead(code, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }).end(JSON.stringify(body));
      if (!hosts.has(req.headers.host ?? '') || !safeEqual(req.headers.authorization ?? '', `Bearer ${token}`)) return sendJson(403, { error: 'forbidden' });
      if (req.method === 'GET' && req.url === '/pending') return sendJson(200, [...held.entries()].map(([id, h]) => ({ actionId: id, tool: h.tool, arguments: redactValue(h.action.arguments), reasons: h.reasons })));
      if (req.method !== 'POST' || req.url !== '/decide') return sendJson(404, { error: 'not found' });
      let raw = '';
      for await (const c of req) { raw += c; if (raw.length > 4096) return sendJson(413, { error: 'too large' }); }
      try { const b = JSON.parse(raw); const r = decide(String(b.actionId), String(b.approver ?? ''), b.approved === true); return sendJson(r.ok ? 200 : 409, r); }
      catch { return sendJson(400, { error: 'json' }); }
    });
    server.listen(port, '127.0.0.1');
    server.unref();
    return { token, close: () => server.close() };
  };

  const close = () => {
    if (ownsStore && store) store.close();
  };

  return { gate, gateAsync, output, listTools, firewall, runtime, store, hold, decide, approvalServer, close };
}
