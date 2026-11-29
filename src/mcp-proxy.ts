#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { importSPKI } from 'jose';
import { toolGate } from './mcp-policy.ts';
import { parseContractRegistry } from './guard/contracts.ts';
import { mcpGuard } from './guard/mcp-guard.ts';
import type { GuardDecision } from './guard/mcp-guard.ts';
import type { ToolAction } from './guard/firewall.ts';
import { IdentityShield } from './security/identity-shield.ts';
import { McpSentinel } from './security/mcp-sentinel.ts';
import type { McpServerIdentity, McpToolDefinition } from './security/mcp-sentinel.ts';
import type { MemoryPolicy } from './security/memory-guard.ts';
import { DockerSandbox, DockerSandboxExecutor } from './security/sandbox.ts';
import { PersistentStateStore } from './security/state-store.ts';
import { lines, message, rpcError, send, MAX_FRAME } from './mcp-protocol.ts';
import type { Id, Message } from './mcp-protocol.ts';
import { record } from './validation.ts';

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.length === 1 && args[0] === '--help') {
    process.stdout.write('Usage: node src/mcp-proxy.ts --mandate mandate.json [--state FILE.sqlite] [--evidence FILE] [--approvals PORT] [--contracts FILE] [--hardened] [--sentinel] [--sandbox] [--auto-repair] [--require-identity] [--identity-key FILE] [--require-capability] [--capability-key FILE] [--capability-token FILE] -- COMMAND [ARGS...]\n'
      + '       node src/mcp-proxy.ts --policy policy.json -- COMMAND [ARGS...]   [deprecated legacy mode]\n');
    return;
  }
  const guardMode = args[0] === '--mandate';
  const separator = args.indexOf('--');
  const options = guardMode ? args.slice(2, separator) : [];
  const valueFlags = new Set(['--evidence', '--state', '--approvals', '--approval-timeout', '--contracts', '--sentinel-pin', '--sandbox-image', '--identity-key', '--capability-key', '--capability-token', '--memory-policy', '--issuer', '--audience']);
  const boolFlags = new Set(['--hardened', '--sentinel', '--sandbox', '--allow-remote-execute', '--require-identity', '--require-capability', '--auto-repair', '--persist-tool-outputs']);
  const flag = (name: string) => {
    const idx = options.indexOf(name);
    return idx >= 0 ? options[idx + 1] : undefined;
  };
  const hasFlag = (name: string) => options.includes(name);
  let cursor = 0;
  while (cursor < options.length) {
    const opt = options[cursor];
    if (boolFlags.has(opt)) cursor += 1;
    else if (valueFlags.has(opt) && cursor + 1 < options.length) cursor += 2;
    else throw new Error('Invalid arguments');
  }
  const evidence = flag('--evidence');
  const stateFile = flag('--state');
  const contractsFile = flag('--contracts');
  const approvalPort = flag('--approvals') === undefined ? undefined : Number(flag('--approvals'));
  const approvalTimeout = Number(flag('--approval-timeout') ?? 120) * 1000;
  if ((args[0] !== '--policy' && !guardMode) || !args[1] || separator !== (guardMode ? 2 + options.length : 2) || !args[separator + 1]
    || (approvalPort !== undefined && !(Number.isInteger(approvalPort) && approvalPort > 0 && approvalPort < 65536))
    || !(approvalTimeout > 0 && approvalTimeout <= 3_600_000)) throw new Error('Invalid arguments');
  const policyBytes = readFileSync(args[1]);
  if (policyBytes.length > MAX_FRAME) throw new Error('Policy too large');
  // Invalid policy or mandate aborts before the upstream process is even created.
  const config: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(policyBytes));
  const contracts = contractsFile ? parseContractRegistry(JSON.parse(readFileSync(contractsFile, 'utf8'))) : undefined;
  const command = args[separator + 1];
  const sentinelPinFile = flag('--sentinel-pin');
  const sandboxImage = flag('--sandbox-image') ?? 'alpine:3.22.2@sha256:4b7ce07002c69e8f3d704a9c5d6fd3053be500b7f1c69fc0d80990c2ad8dd412';
  const effectiveContracts = contracts ?? (await import('./guard/contracts.ts')).BUILTIN_CONTRACTS;
  const sandboxExec = hasFlag('--sandbox') ? new DockerSandboxExecutor(new DockerSandbox({ image: sandboxImage }), effectiveContracts) : undefined;
  const store = guardMode && stateFile ? PersistentStateStore.open(stateFile) : undefined;

  let identity: IdentityShield | undefined;
  const idKeyFile = flag('--identity-key');
  if (idKeyFile) {
    const idCfg = JSON.parse(readFileSync(idKeyFile, 'utf8')) as { issuer: string; kid: string; pem: string; maxTtlSeconds?: number };
    identity = new IdentityShield({ store });
    identity.trustIssuer({
      issuer: idCfg.issuer,
      kid: idCfg.kid,
      publicKey: await importSPKI(idCfg.pem, 'EdDSA'),
      maxTtlSeconds: idCfg.maxTtlSeconds,
    });
  }

  let capabilityRootKey: { issuer: string; kid: string; publicKey: ReturnType<typeof createPublicKey> } | undefined;
  const capKeyFile = flag('--capability-key');
  if (capKeyFile) {
    const capCfg = JSON.parse(readFileSync(capKeyFile, 'utf8')) as { issuer: string; kid: string; pem: string };
    capabilityRootKey = { issuer: capCfg.issuer, kid: capCfg.kid, publicKey: createPublicKey(capCfg.pem) };
  }
  const capTokenFile = flag('--capability-token');
  const defaultCapabilityToken = capTokenFile ? readFileSync(capTokenFile, 'utf8').trim() : undefined;
  const memPolicyFile = flag('--memory-policy');
  const memoryPolicies = memPolicyFile ? (JSON.parse(readFileSync(memPolicyFile, 'utf8')) as MemoryPolicy[]) : undefined;

  let sentinel: { instance: McpSentinel; server: McpServerIdentity; approvedBy: string; autoApproveCleanFirstList: boolean } | undefined;
  if (sentinelPinFile) {
    const pinData = JSON.parse(readFileSync(sentinelPinFile, 'utf8')) as { server: McpServerIdentity; tools: McpToolDefinition[]; approvedBy?: string };
    const inst = new McpSentinel({ store });
    const approver = pinData.approvedBy ?? 'proxy-operator';
    if (inst.status(pinData.server.id) === 'untrusted') {
      inst.approve(pinData.server, pinData.tools, approver);
    }
    sentinel = { instance: inst, server: pinData.server, approvedBy: approver, autoApproveCleanFirstList: false };
  } else if (hasFlag('--sentinel')) {
    sentinel = {
      instance: new McpSentinel({ store }),
      server: { id: 'mcp-upstream', transport: 'stdio' as const, endpoint: command },
      approvedBy: 'proxy-operator',
      autoApproveCleanFirstList: true,
    };
  }
  const guard = guardMode ? mcpGuard(config, {
    evidence,
    store,
    contracts,
    hardened: hasFlag('--hardened'),
    autoRepairSecrets: hasFlag('--auto-repair'),
    persistToolOutputs: hasFlag('--persist-tool-outputs'),
    identity,
    requireIdentity: hasFlag('--require-identity'),
    issuer: flag('--issuer'),
    audience: flag('--audience'),
    capabilityRootKey,
    requireCapability: hasFlag('--require-capability'),
    defaultCapabilityToken,
    memoryPolicies,
    sentinel,
  }) : undefined;
  const gate = guard ? guard.gateAsync : toolGate(config);
  const approvals = guard && approvalPort !== undefined ? guard.approvalServer(approvalPort) : undefined;
  if (approvals) process.stderr.write(JSON.stringify({ approvals: `http://127.0.0.1:${approvalPort}`, token: approvals.token }) + '\n');
  let heldCalls = 0;
  const child = spawn(command, args.slice(separator + 2), { stdio: ['pipe', 'pipe', 'pipe'], shell: false });
  const clientPending = new Map<Id, { method: string; actionId?: string; action?: ToolAction }>();
  const serverPending = new Set<Id>();
  const clientSeen = new Set<Id>();
  const serverSeen = new Set<Id>();
  let state: 'new' | 'initializing' | 'initialized' | 'ready' = 'new';
  let failed = false;
  let sequence = 0;
  let shutdown: ReturnType<typeof setTimeout> | undefined;
  const audit = (tool: string, decision: string, reason: string) => {
    process.stderr.write(JSON.stringify({ sequence: ++sequence, tool, decision, reason }) + '\n');
  };
  const stop = () => { child.kill(); process.stdin.destroy(); };
  const closed = new Promise<void>(resolve => {
    child.on('error', () => { failed = true; stop(); });
    child.on('close', code => { if (code !== 0) failed = true; process.stdin.destroy(); resolve(); });
  });
  // Upstream diagnostics are not trusted audit records and may contain payloads.
  child.stderr.resume();
  child.stdin.on('error', () => { failed = true; stop(); });
  process.stdout.on('error', () => { failed = true; stop(); });
  const claim = (seen: Set<Id>, id: Id) => {
    if (seen.has(id) || seen.size >= 10000) throw new Error('Duplicate ID or session limit');
    seen.add(id);
  };

  const client = async () => {
    for await (const line of lines(process.stdin)) {
      if (failed) break;
      let input: unknown;
      try { input = JSON.parse(line); }
      catch { await send(process.stdout, rpcError(null, -32700, 'Parse error')); continue; }
      if (!message(input)) { await send(process.stdout, rpcError(null, -32600, 'Invalid Request')); continue; }
      const value: Message = input;
      const hasId = Object.hasOwn(value, 'id');
      if (!value.method) {
        if (!serverPending.delete(value.id!)) throw new Error('Unsolicited client response');
        await send(child.stdin, value);
        continue;
      }
      if (hasId) claim(clientSeen, value.id!);
      const error = async (code: number, text: string) => {
        if (hasId) await send(process.stdout, rpcError(value.id!, code, text));
      };
      if (!hasId) {
        if (value.method === 'notifications/initialized' && state === 'initialized') {
          state = 'ready';
          await send(child.stdin, value);
        } else if (value.method === 'notifications/cancelled' && state === 'ready') {
          await send(child.stdin, value);
        } else if (value.method === 'tools/call') audit('unknown', 'deny', 'request-id-required');
        continue;
      }
      if (value.method === 'initialize') {
        if (state !== 'new') { await error(-32600, 'Already initialized'); continue; }
        if (!record(value.params) || !record(value.params.capabilities)) {
          await error(-32602, 'Invalid initialization'); continue;
        }
        // Upstream may use only capabilities this intermediary actually relays.
        value.params = { ...value.params, capabilities: {} };
        state = 'initializing';
      } else if (value.method !== 'ping' && state !== 'ready') {
        await error(-32000, 'Initialization required'); continue;
      }
      if (value.method === 'tools/call') {
        const forwardAuthorizedToolCall = async (req: Message, resolved: GuardDecision & { actionId?: string; action?: ToolAction }) => {
          if (guard && effectiveContracts[resolved.tool]?.effect === 'execute') {
            if (sandboxExec) {
              try {
                const raw = await sandboxExec.execute(resolved.action!);
                const verified = resolved.actionId && resolved.action ? guard.output(resolved.actionId, resolved.action, raw) : raw;
                await send(process.stdout, { jsonrpc: '2.0', id: req.id, result: verified });
              } catch (err) {
                await send(process.stdout, { jsonrpc: '2.0', id: req.id,
                  result: { isError: true, content: [{ type: 'text', text: 'AgentProof sandbox denied: ' + (err instanceof Error ? err.message : 'ISOLATION_UNAVAILABLE') }] } });
              }
              return;
            }
            if (hasFlag('--hardened') && !hasFlag('--allow-remote-execute')) {
              await send(process.stdout, { jsonrpc: '2.0', id: req.id,
                result: { isError: true, content: [{ type: 'text', text: 'AgentProof denied: execute tools require --sandbox or --allow-remote-execute in --hardened mode' }] } });
              return;
            }
          }
          if (child.stdin.writableEnded) return;
          if (clientPending.size >= 128) throw new Error('Too many pending requests');
          req.params = resolved.params;
          clientPending.set(req.id!, { method: 'tools/call', actionId: resolved.actionId, action: resolved.action });
          await send(child.stdin, req);
        };
        const decision: GuardDecision = await gate(value.params);
        audit(decision.tool, decision.allowed ? 'allow' : 'deny', decision.reason);
        if (!decision.allowed && approvals && guard && decision.reason.startsWith('approval-required')) {
          // Hold the call (without blocking other traffic) until a human decides or it times out.
          heldCalls++;
          const request = value;
          void guard.hold(decision, approvalTimeout).then(async resolved => {
            heldCalls--;
            audit(resolved.tool, resolved.allowed ? 'allow' : 'deny', resolved.reason);
            if (failed) return;
            if (resolved.allowed) await forwardAuthorizedToolCall(request, resolved);
            else await send(process.stdout, { jsonrpc: '2.0', id: request.id,
              result: { isError: true, content: [{ type: 'text', text: 'AgentProof denied: ' + resolved.reason }] } });
          }).catch(() => { failed = true; stop(); });
          continue;
        }
        if (!decision.allowed) {
          const text = decision.directive
            ? `AgentProof denied: ${decision.reason} | directive: ${JSON.stringify(decision.directive)}`
            : `AgentProof denied: ${decision.reason}`;
          await send(process.stdout, { jsonrpc: '2.0', id: value.id,
            result: { isError: true, content: [{ type: 'text', text }] } });
          continue;
        }
        await forwardAuthorizedToolCall(value, decision);
        continue;
      } else if (!['initialize', 'ping', 'tools/list'].includes(value.method)) {
        await error(-32601, 'Method not supported by AgentProof'); continue;
      }
      if (clientPending.size >= 128) throw new Error('Too many pending requests');
      clientPending.set(value.id!, { method: value.method });
      await send(child.stdin, value);
    }
    // Give held approvals a chance to resolve before closing the upstream.
    while (heldCalls > 0 && !failed) await new Promise(r => setTimeout(r, 50));
    child.stdin.end();
    shutdown = setTimeout(() => { failed = true; stop(); }, 2000);
    shutdown.unref();
  };

  const server = async () => {
    for await (const line of lines(child.stdout)) {
      if (failed) break;
      const value: unknown = JSON.parse(line);
      if (!message(value)) throw new Error('Invalid server message');
      if (!value.method) {
        const pending = clientPending.get(value.id!);
        if (!pending) throw new Error('Unsolicited server response');
        const method = pending.method;
        // Guard mode: verify tool output (secret redaction, injection flags, data-flow taint)
        // and show the agent only the tools its mandate can ever authorize.
        if (guard && Object.hasOwn(value, 'result')) {
          if (method === 'tools/call' && pending.actionId && pending.action) {
            const verified = guard.output(pending.actionId, pending.action, value.result);
            if (!record(verified)) throw new Error('Invalid tool result');
            value.result = verified;
          } else if (method === 'tools/list') value.result = guard.listTools(value.result);
        }
        if (method === 'initialize') {
          if (Object.hasOwn(value, 'error')) state = 'new';
          else {
            if (!record(value.result) || !record(value.result.capabilities)) throw new Error('Invalid initialization result');
            const capabilities = value.result.capabilities;
            value.result = { ...value.result, capabilities: Object.hasOwn(capabilities, 'tools')
              ? { tools: capabilities.tools } : {} };
            state = 'initialized';
          }
        }
        clientPending.delete(value.id!);
        await send(process.stdout, value);
      } else if (Object.hasOwn(value, 'id')) {
        claim(serverSeen, value.id!);
        // Do not allow upstream sampling/elicitation to become an unguarded tool channel.
        if (value.method !== 'ping') {
          await send(child.stdin, rpcError(value.id!, -32601, 'Server method not supported by AgentProof'));
          continue;
        }
        if (serverPending.size >= 128) throw new Error('Too many pending server requests');
        serverPending.add(value.id!);
        await send(process.stdout, value);
      } else if (['notifications/progress', 'notifications/message', 'notifications/tools/list_changed',
        'notifications/cancelled'].includes(value.method)) await send(process.stdout, value);
    }
    for (const id of clientPending.keys()) {
      clientPending.delete(id);
      failed = true;
      await send(process.stdout, rpcError(id, -32002, 'Upstream unavailable'));
    }
    process.stdin.destroy();
  };

  try {
    await Promise.all([client(), server()]);
  } catch {
    failed = true;
    stop();
    for (const id of clientPending.keys()) {
      clientPending.delete(id);
      await send(process.stdout, rpcError(id, -32002, 'Proxy session failed')).catch(() => {});
    }
    clientPending.clear();
  } finally {
    await closed;
    if (shutdown) clearTimeout(shutdown);
    approvals?.close();
    guard?.close();
    store?.close();
  }
  if (failed) throw new Error('Proxy session failed');
}

main().catch(() => {
  process.stderr.write('AgentProof proxy stopped: invalid configuration or protocol/session failure.\n');
  process.exitCode = 2;
});
