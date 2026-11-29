#!/usr/bin/env node
import { createInterface } from 'node:readline';
import { randomUUID } from 'node:crypto';
import type { Contract } from './guard/contracts.ts';
import { BUILTIN_CONTRACTS, parseContractRegistry } from './guard/contracts.ts';
import type { ToolAction } from './guard/firewall.ts';
import { verifyLedger } from './guard/ledger.ts';
import type { Segment } from './guard/provenance.ts';
import { AgentProofSDK } from './sdk/agentproof.ts';
import type { McpServerIdentity, McpToolDefinition } from './security/mcp-sentinel.ts';
import type { MemoryPolicy, MemorySourceKind } from './security/memory-guard.ts';
import type { AgentProofRuntime } from './security/runtime.ts';
import { record } from './validation.ts';

type RpcReq = { jsonrpc?: unknown; id?: string | number | null; method?: unknown; params?: unknown };

const writeLine = (obj: unknown) => {
  process.stdout.write(JSON.stringify(obj) + '\n');
};

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.includes('--help')) {
    process.stdout.write('Usage: node src/runtime-bridge.ts [--state FILE.sqlite] [--evidence FILE.jsonl]\n');
    return;
  }
  const flag = (name: string) => {
    const idx = args.indexOf(name);
    return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : undefined;
  };
  const defaultStateFile = flag('--state');
  const defaultEvidenceFile = flag('--evidence');

  let sdk: AgentProofSDK | undefined;
  const runtimes = new Map<string, { runtime: AgentProofRuntime; tools: McpToolDefinition[]; server: McpServerIdentity; session: string }>();

  let initPromise: Promise<AgentProofSDK> | undefined;
  let lifecycle = Promise.resolve();
  let shuttingDown = false;
  const active = new Set<Promise<void>>();

  const ensureSdk = async (params: Record<string, unknown> = {}) => {
    if (sdk) return sdk;
    if (initPromise) return initPromise;
    initPromise = (async () => {
      const contracts: Record<string, Contract> = record(params.contracts)
        ? { ...BUILTIN_CONTRACTS, ...parseContractRegistry(params.contracts) }
        : BUILTIN_CONTRACTS;
      sdk = await AgentProofSDK.create({
        issuerId: typeof params.issuerId === 'string' ? params.issuerId : undefined,
        audience: typeof params.audience === 'string' ? params.audience : undefined,
        tenant: typeof params.tenant === 'string' ? params.tenant : undefined,
        session: typeof params.session === 'string' ? params.session : undefined,
        stateFile: typeof params.stateFile === 'string' ? params.stateFile : defaultStateFile,
        evidenceFile: typeof params.evidenceFile === 'string' ? params.evidenceFile : defaultEvidenceFile,
        contracts,
        agents: Array.isArray(params.agents) ? params.agents.filter((a): a is string => typeof a === 'string') : undefined,
        promoters: Array.isArray(params.promoters) ? params.promoters.filter((p): p is string => typeof p === 'string') : undefined,
        memoryPolicies: Array.isArray(params.memoryPolicies) ? params.memoryPolicies as MemoryPolicy[] : undefined,
      });
      return sdk;
    })();
    try {
      return await initPromise;
    } finally {
      initPromise = undefined;
    }
  };

  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });

  const dispatchLine = async (rawLine: string): Promise<void> => {
    const line = rawLine.trim();
    if (!line || shuttingDown) return;
    let req: RpcReq;
    try {
      req = JSON.parse(line) as RpcReq;
    } catch {
      writeLine({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
      return;
    }
    const id = req.id ?? null;
    if (req.jsonrpc !== '2.0' || typeof req.method !== 'string') {
      writeLine({ jsonrpc: '2.0', id, error: { code: -32600, message: 'Invalid Request' } });
      return;
    }
    const p = record(req.params) ? req.params : {};

    if (req.method === 'init') {
      lifecycle = lifecycle.then(async () => {
        try {
          await Promise.allSettled([...active]);
          if (sdk) {
            sdk.close();
            sdk = undefined;
            runtimes.clear();
          }
          const s = await ensureSdk(p);
          writeLine({
            jsonrpc: '2.0',
            id,
            result: {
              issuerId: s.issuerId,
              audience: s.audience,
              tenant: s.tenant,
              session: s.session,
              ledgerHead: s.ledger.head(),
              persistent: Boolean(s.store),
            },
          });
        } catch (err) {
          writeLine({
            jsonrpc: '2.0',
            id,
            error: { code: -32000, message: err instanceof Error ? err.message : String(err) },
          });
        }
      });
      await lifecycle;
      return;
    }

    if (req.method === 'shutdown') {
      shuttingDown = true;
      lifecycle = lifecycle.then(async () => {
        try {
          await Promise.allSettled([...active]);
          if (sdk) {
            sdk.close();
            sdk = undefined;
          }
          writeLine({ jsonrpc: '2.0', id, result: { ok: true } });
        } finally {
          rl.close();
        }
      });
      await lifecycle;
      return;
    }

    const work = (async () => {
      await lifecycle;
      try {
        let result: unknown;
        switch (req.method) {
          case 'ping':
            result = { ok: true, runtime: 'agentproof-universal-bridge', version: '2.0.0' };
            break;
        case 'issue_root_capability': {
          const s = await ensureSdk();
          const issued = s.issueRootCapability({
            rootSubject: String(p.rootSubject ?? 'operator'),
            agent: String(p.agent ?? 'agent-main'),
            taskId: String(p.taskId ?? 'task-1'),
            objective: String(p.objective ?? ''),
            caveats: (record(p.caveats) ? p.caveats : { ttlSeconds: 300 }) as Parameters<AgentProofSDK['issueRootCapability']>[0]['caveats'],
          });
          result = { token: issued.token, blockId: issued.rootId, expiresAt: issued.chain[0].caveats.expiresAt };
          break;
        }
        case 'revoke_capability_block': {
          const s = await ensureSdk();
          s.capabilityShield.revokeBlock(String(p.blockId));
          result = { ok: true };
          break;
        }
        case 'revoke_agent': {
          const s = await ensureSdk();
          s.capabilityShield.revokeAgent(String(p.agent));
          result = { ok: true };
          break;
        }
        case 'issue_step_credential': {
          const s = await ensureSdk();
          const cred = await s.issueStepCredential({
            subject: String(p.subject ?? 'agent-main'),
            taskId: String(p.taskId ?? 'task-1'),
            scopes: Array.isArray(p.scopes) ? p.scopes.map(String) : ['tool:*'],
            ttlSeconds: typeof p.ttlSeconds === 'number' ? p.ttlSeconds : 120,
          });
          result = cred;
          break;
        }
        case 'approve_mcp_server': {
          const s = await ensureSdk();
          const server = p.server as McpServerIdentity;
          const tools = p.tools as McpToolDefinition[];
          const digest = s.approveMcpServer(server, tools, typeof p.approvedBy === 'string' ? p.approvedBy : 'bridge-operator');
          result = { digest, status: s.sentinel.status(server.id) };
          break;
        }
        case 'verify_mcp_tools': {
          const s = await ensureSdk();
          result = s.verifyMcpTools(p.server as McpServerIdentity, p.tools as McpToolDefinition[], typeof p.toolName === 'string' ? p.toolName : undefined);
          break;
        }
        case 'write_memory': {
          const s = await ensureSdk();
          result = s.writeMemory({
            namespace: typeof p.namespace === 'string' ? p.namespace : 'notes',
            content: String(p.content ?? ''),
            source: (typeof p.source === 'string' ? p.source : 'agent') as MemorySourceKind,
            sourceId: String(p.sourceId ?? 'src-1'),
            principal: typeof p.principal === 'string' ? p.principal : 'host-operator',
            policyId: typeof p.policyId === 'string' ? p.policyId : undefined,
          });
          break;
        }
        case 'read_memory': {
          const s = await ensureSdk();
          result = s.memory.read(typeof p.namespace === 'string' ? p.namespace : 'notes', {
            policyId: typeof p.policyId === 'string' ? p.policyId : 'default-memory',
            tenant: s.tenant,
            session: s.session,
            principal: typeof p.principal === 'string' ? p.principal : 'host-operator',
          });
          break;
        }
        case 'quarantined_memory': {
          const s = await ensureSdk();
          result = s.memory.quarantined(typeof p.namespace === 'string' ? p.namespace : 'notes', {
            policyId: typeof p.policyId === 'string' ? p.policyId : 'default-memory',
            tenant: s.tenant,
            session: s.session,
            principal: typeof p.principal === 'string' ? p.principal : 'security-operator',
          });
          break;
        }
        case 'promote_memory': {
          const s = await ensureSdk();
          result = s.memory.promote(
            String(p.id),
            Number(p.expectedVersion),
            {
              policyId: typeof p.policyId === 'string' ? p.policyId : 'default-memory',
              tenant: s.tenant,
              session: s.session,
              principal: typeof p.principal === 'string' ? p.principal : 'security-operator',
            },
            String(p.reason ?? 'operator promotion'),
            { overrideRisk: p.overrideRisk === true },
          );
          break;
        }
        case 'rollback_memory': {
          const s = await ensureSdk();
          result = s.memory.rollback(
            String(p.id),
            Number(p.targetVersion),
            {
              policyId: typeof p.policyId === 'string' ? p.policyId : 'default-memory',
              tenant: s.tenant,
              session: s.session,
              principal: typeof p.principal === 'string' ? p.principal : 'security-operator',
            },
            String(p.reason ?? 'operator rollback'),
          );
          break;
        }
        case 'create_runtime': {
          const s = await ensureSdk();
          const server: McpServerIdentity = record(p.server)
            ? p.server as McpServerIdentity
            : { id: 'bridge-tools', transport: 'stdio', endpoint: 'bridge://local' };
          const tools: McpToolDefinition[] = Array.isArray(p.tools)
            ? p.tools as McpToolDefinition[]
            : Object.values(s.contracts).map(c => ({
              name: c.tool,
              description: `Tool ${c.tool} (${c.effect})`,
              inputSchema: { type: 'object' },
            }));
          if (s.sentinel.status(server.id) === 'untrusted') {
            s.approveMcpServer(server, tools, 'bridge-operator');
          }
          const runtimeId = typeof p.runtimeId === 'string' ? p.runtimeId : `rt_${randomUUID()}`;
          const runtime = s.createRuntime({
            mandate: p.mandate,
            server,
            listTools: async () => runtimes.get(runtimeId)?.tools ?? tools,
            taskId: String(p.taskId ?? 'task-1'),
            memoryPolicyId: typeof p.memoryPolicyId === 'string' ? p.memoryPolicyId : undefined,
            autoRepairSecrets: p.autoRepairSecrets !== false,
            persistToolOutputs: p.persistToolOutputs === true,
            toolExecutor: {
              name: 'bridge-external',
              execute() { throw new Error('BRIDGE_AUTHORIZE_ONLY'); },
            },
          });
          runtimes.set(runtimeId, { runtime, tools, server, session: s.session });
          result = { runtimeId, serverId: server.id, taskId: String(p.taskId ?? 'task-1') };
          break;
        }
        case 'update_runtime_tools': {
          const entry = runtimes.get(String(p.runtimeId));
          if (!entry) throw new Error('UNKNOWN_RUNTIME');
          entry.tools = p.tools as McpToolDefinition[];
          result = { ok: true, count: entry.tools.length };
          break;
        }
        case 'authorize': {
          const entry = runtimes.get(String(p.runtimeId));
          if (!entry) throw new Error('UNKNOWN_RUNTIME');
          const action = p.action as ToolAction;
          const context = Array.isArray(p.context) ? p.context as Segment[] : undefined;
          const pre = await entry.runtime.authorize(p.credential, action, {
            capabilityToken: p.capabilityToken,
            context,
            consumeToken: p.consumeToken !== false,
            skipIdentity: p.skipIdentity === true,
            proxySubject: typeof p.subject === 'string' ? p.subject : undefined,
          });
          result = pre;
          break;
        }
        case 'complete_output': {
          const entry = runtimes.get(String(p.runtimeId));
          if (!entry) throw new Error('UNKNOWN_RUNTIME');
          const output = entry.runtime.completeExternalOutput(String(p.actionId), p.action as ToolAction, p.output);
          result = { output, sessionSnapshot: entry.runtime.firewall.sessionSnapshot(entry.session) };
          break;
        }
        case 'verify_ledger': {
          const s = await ensureSdk();
          result = verifyLedger(s.ledger.entries, { ed25519PublicKey: s.ed25519PublicKey });
          break;
        }
        case 'ledger_entries': {
          const s = await ensureSdk();
          const limit = typeof p.limit === 'number' && p.limit > 0 ? Math.min(200, Math.floor(p.limit)) : 50;
          result = { entries: s.ledger.entries.slice(-limit), head: s.ledger.head() };
          break;
        }
        default:
          writeLine({ jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown method: ${req.method}` } });
          return;
      }
      writeLine({ jsonrpc: '2.0', id, result });
    } catch (err) {
      writeLine({
        jsonrpc: '2.0',
        id,
        error: { code: -32000, message: err instanceof Error ? err.message : String(err) },
      });
    }
    })();
    active.add(work);
    work.finally(() => active.delete(work));
    await work;
  };

  await new Promise<void>(resolve => {
    rl.on('line', line => {
      void dispatchLine(line);
    });
    rl.on('close', () => {
      void lifecycle.then(() => Promise.allSettled([...active])).finally(() => {
        if (sdk) {
          sdk.close();
          sdk = undefined;
        }
        resolve();
      });
    });
  });
}

main().catch(err => {
  process.stderr.write(`agentproof-bridge error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exitCode = 2;
});
