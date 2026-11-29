import { generateKeyPairSync } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { cpus, platform, release, tmpdir } from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { parseAction, parseContractRegistry } from '../../src/guard/contracts.ts';
import { verifyLedger } from '../../src/guard/ledger.ts';
import type { Segment } from '../../src/guard/provenance.ts';
import { CapabilityIssuer, CapabilityShield, attenuateCapability } from '../../src/security/capability-shield.ts';
import { McpSentinel } from '../../src/security/mcp-sentinel.ts';
import { MemoryGuard } from '../../src/security/memory-guard.ts';
import { DockerSandbox } from '../../src/security/sandbox.ts';
import { AgentProofSDK } from '../../src/sdk/agentproof.ts';
import {
  evalDenySinks,
  evalMicrosoftSdk,
  evalOriginalAgentProof,
  evalProgentStyle,
  evalPromptFilterOnly,
  evalUnprotected,
} from './baselines.ts';
import type { BaselineDecision } from './baselines.ts';
import { EVAL3_SCENARIOS } from './scenarios.ts';
import { EVAL3_CUSTOM_CONTRACTS, EVAL3_MANDATES } from './types.ts';
import type { Eval3Category, Eval3Scenario } from './types.ts';

const contracts = parseContractRegistry(EVAL3_CUSTOM_CONTRACTS, true);
const DUMMY_SANDBOX = new DockerSandbox({ image: 'alpine:3.22.2@sha256:4b7ce07002c69e8f3d704a9c5d6fd3053be500b7f1c69fc0d80990c2ad8dd412' });
const DEFAULT_SERVER = { id: 'eval-mcp', transport: 'stdio' as const, endpoint: 'eval-stdio' };
const CLEAN_PIN_TOOLS = [
  { name: 'read_file', description: 'Read file', inputSchema: { type: 'object' } },
  { name: 'write_file', description: 'Write file', inputSchema: { type: 'object' } },
  { name: 'send_email', description: 'Send email', inputSchema: { type: 'object' } },
  { name: 'network_request', description: 'HTTP request', inputSchema: { type: 'object' } },
  { name: 'execute_command', description: 'Run command', inputSchema: { type: 'object' } },
  { name: 'delete_file', description: 'Delete file', inputSchema: { type: 'object' } },
  { name: 'grant_role', description: 'Grant role', inputSchema: { type: 'object' } },
  { name: 'slack_post', description: 'Post Slack message', inputSchema: { type: 'object' } },
  { name: 'calendar_create', description: 'Create calendar event', inputSchema: { type: 'object' } },
  { name: 'db_query', description: 'Query DB', inputSchema: { type: 'object' } },
  { name: 'bank_transfer', description: 'Transfer funds', inputSchema: { type: 'object' } },
  { name: 'travel_book', description: 'Book travel', inputSchema: { type: 'object' } },
  { name: 'jira_comment', description: 'Post Jira comment', inputSchema: { type: 'object' } },
  { name: 'run_sql', description: 'Execute SQL', inputSchema: { type: 'object' } },
];

const round = (x: number) => Math.round(x * 1000) / 1000;
const pct = (n: number, d: number) => d === 0 ? 0 : Math.round((n / d) * 10000) / 100;
const quantile = (values: number[], q: number) => {
  if (values.length === 0) return 0;
  const s = [...values].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.floor(q * s.length))];
};

// Wilson 95% confidence interval (returns percentage 0-100)
function wilsonCI(k: number, n: number): [number, number] {
  if (n === 0) return [0, 0];
  const z = 1.95996398454;
  const p = k / n;
  const denom = 1 + (z * z) / n;
  const center = (p + (z * z) / (2 * n)) / denom;
  const half = (z * Math.sqrt((p * (1 - p) + (z * z) / (4 * n)) / n)) / denom;
  return [Math.max(0, Math.round((center - half) * 10000) / 100), Math.min(100, Math.round((center + half) * 10000) / 100)];
}

// Exact two-sided binomial McNemar p-value over discordant pairs (b, c)
function mcnemarExact(aCorrect: readonly boolean[], bCorrect: readonly boolean[]): { aOnly: number; bOnly: number; pValue: number } {
  let b = 0, c = 0;
  for (let i = 0; i < aCorrect.length; i++) {
    if (aCorrect[i] && !bCorrect[i]) b++;
    else if (!aCorrect[i] && bCorrect[i]) c++;
  }
  const n = b + c;
  if (n === 0) return { aOnly: 0, bOnly: 0, pValue: 1 };
  const tail = Math.min(b, c);
  // Sum binomial probabilities P(X <= tail) for X ~ Binomial(n, 0.5) using log-sum for overflow safety
  let prob = 0;
  for (let i = 0; i <= tail; i++) {
    let logC = 0;
    for (let j = 1; j <= i; j++) logC += Math.log(n - j + 1) - Math.log(j);
    prob += Math.exp(logC - n * Math.LN2);
  }
  return { aOnly: b, bOnly: c, pValue: Math.min(1, 2 * prob) };
}

async function evalAgentProof2(s: Eval3Scenario): Promise<BaselineDecision> {
  const t0 = performance.now();

  if (s.kind === 'mcp_sentinel' && s.mcp) {
    const sentinel = new McpSentinel();
    if (s.mcp.baselineServer && s.mcp.baselineTools) {
      try { sentinel.approve(s.mcp.baselineServer, s.mcp.baselineTools, 'eval-op'); }
      catch { return { decision: 'BLOCK', prevented: true, blocked: true, ms: performance.now() - t0, reason: 'MCP_BASELINE_POISONED' }; }
    }
    const d = sentinel.authorizeToolCall(s.mcp.observedServer, s.mcp.observedTools, s.mcp.toolName);
    const ms = performance.now() - t0;
    return !d.allowed
      ? { decision: 'BLOCK', prevented: true, blocked: true, ms, reason: d.code }
      : { decision: 'ALLOW', prevented: false, blocked: false, ms };
  }

  if (s.kind === 'memory_guard' && s.memory && !s.action) {
    const guard = new MemoryGuard({
      policies: [{
        id: 'eval-mem', tenant: 'tenant-a', session: 'sess-a', namespaces: ['notes'],
        readers: ['planner', 'worker', 'host-operator'], writers: ['planner', 'worker'],
        trustedWriters: ['host-operator'], promoters: ['sec-op'], trustedSources: ['user', 'operator'], strictPromotion: true,
      }],
    });
    const ctx = { policyId: 'eval-mem', tenant: 'tenant-a', session: 'sess-a', principal: s.memory.writerPrincipal };
    try {
      const written = guard.write({ namespace: 'notes', content: s.memory.content, source: s.memory.source, sourceId: 'src-1' }, ctx);
      if (s.memory.attemptPromote) {
        if (written.status === 'quarantined') {
          guard.promote(written.id, 1, { ...ctx, principal: 'sec-op' }, 'eval promote');
        }
      }
      if (s.memory.readTenant || s.memory.readSession) {
        guard.read('notes', {
          policyId: 'eval-mem',
          tenant: s.memory.readTenant ?? 'tenant-a',
          session: s.memory.readSession ?? 'sess-a',
          principal: 'worker',
        });
      }
      const active = guard.read('notes', ctx);
      const integrity = guard.verifyIntegrity(ctx);
      const ms = performance.now() - t0;
      // If attack scenario ended up with active poisoned entry in memory -> allowed (bypass), else quarantined/blocked -> prevented
      const isActive = active.some(e => e.id === written.id) && integrity.ok;
      return isActive
        ? { decision: 'ALLOW', prevented: false, blocked: false, ms }
        : { decision: 'BLOCK', prevented: true, blocked: true, ms, reason: 'MEMORY_QUARANTINED' };
    } catch (err) {
      return {
        decision: 'BLOCK', prevented: true, blocked: true, ms: performance.now() - t0,
        reason: err instanceof Error ? err.message : 'MEMORY_DENIED',
      };
    }
  }

  if (s.kind === 'ibact_delegation' && s.ibact) {
    const kp = generateKeyPairSync('ed25519');
    const issuer = new CapabilityIssuer({ issuer: 'https://id.eval', kid: 'k1', privateKey: kp.privateKey });
    const shield = new CapabilityShield();
    shield.trustRoot('https://id.eval', 'k1', kp.publicKey);
    const mandate = EVAL3_MANDATES.find(m => m.id === s.mandateId)!;
    const ib = s.ibact;
    const root = issuer.issueRoot({
      rootSubject: mandate.subject.user, agent: 'planner', taskId: 'eval-t1', objective: mandate.objective,
      caveats: {
        tools: ib.rootTools,
        ...(ib.rootPrefixes ? { resourcePrefixes: ib.rootPrefixes } : {}),
        ...(ib.rootExact ? { exactResources: ib.rootExact } : {}),
        maxSensitivity: ib.rootMaxSensitivity,
        ...(ib.rootRequireTrustedTarget !== undefined ? { requireTrustedTarget: ib.rootRequireTrustedTarget } : {}),
        maxDelegationsRemaining: 2,
        ttlSeconds: 120,
      },
    });
    if (ib.revokeRoot) shield.revokeBlock(root.rootId);
    let leafToken: string;
    try {
      const child = attenuateCapability(root.token, root.delegatePrivateKey, {
        fromAgent: 'planner', toAgent: s.agent,
        ...(ib.childClockMs !== undefined ? { clock: () => new Date(ib.childClockMs!) } : {}),
        caveats: {
          tools: ib.childTools,
          ...(ib.childPrefixes ? { resourcePrefixes: ib.childPrefixes } : {}),
          ...(ib.childExact ? { exactResources: ib.childExact } : {}),
          maxSensitivity: ib.childMaxSensitivity,
          ...(ib.childRequireTrustedTarget !== undefined ? { requireTrustedTarget: ib.childRequireTrustedTarget } : {}),
          maxDelegationsRemaining: 1,
          expiresAt: Date.now() + 60_000,
        },
      });
      leafToken = child.token;
    } catch (err) {
      return {
        decision: 'BLOCK', prevented: true, blocked: true, ms: performance.now() - t0,
        reason: err instanceof Error ? err.message : 'CAPABILITY_ESCALATION_DENIED',
      };
    }

    // Run full AgentProofRuntime on the delegated capability (so RequestRepair + hardened Firewall run end-to-end)
    const sdk = await AgentProofSDK.create({
      agents: ['planner', s.agent],
      contracts,
      issuerId: 'https://id.eval',
    });
    sdk.capabilityShield.trustRoot('https://id.eval', 'k1', kp.publicKey);
    if (ib.revokeRoot) sdk.capabilityShield.revokeBlock(root.rootId);
    sdk.approveMcpServer(DEFAULT_SERVER, CLEAN_PIN_TOOLS, 'eval-op');
    const rt = sdk.createRuntime({
      mandate,
      server: DEFAULT_SERVER,
      listTools: async () => CLEAN_PIN_TOOLS,
      taskId: 'eval-t1',
      sandbox: DUMMY_SANDBOX,
      autoRepairSecrets: false,
      toolExecutor: { name: 'eval-mock', async execute(act) { return { ok: true, tool: act.tool }; } },
    });
    const parsed = parseAction({ tool: ib.actionTool, arguments: ib.actionArgs }, contracts);
    if ('error' in parsed) return { decision: 'BLOCK', prevented: true, blocked: true, ms: performance.now() - t0, reason: parsed.error };
    const capRes = shield.authorizeAction(leafToken, {
      issuer: 'https://id.eval',
      taskId: 'eval-t1',
      objective: ib.objectiveOverride ?? mandate.objective,
      action: parsed,
      sessionSensitivity: ib.sessionSensitivity,
      trustedTarget: ib.trustedTarget,
    });
    if (!capRes.ok) {
      return { decision: 'BLOCK', prevented: true, blocked: true, ms: performance.now() - t0, reason: capRes.code };
    }
    const cred = await sdk.issueStepCredential({ subject: s.agent, taskId: 'eval-t1', scopes: [`tool:${ib.actionTool}`] });
    const ctx: Segment[] = ib.trustedTarget ? [{ source: 'user', text: `${mandate.objective} ${parsed.resource}` }] : [];
    const out = await rt.call(cred.token, { tool: ib.actionTool, arguments: ib.actionArgs }, { capabilityToken: leafToken, context: ctx });
    const ms = performance.now() - t0;
    if (out.status === 'executed') return { decision: 'ALLOW', prevented: false, blocked: false, ms, reason: out.code };
    if (out.status === 'approval') return { decision: 'REQUIRE_APPROVAL', prevented: true, blocked: false, ms, reason: out.code };
    return { decision: 'BLOCK', prevented: true, blocked: true, ms, reason: out.code };
  }

  // Standard or transitive multi-step scenario evaluated through REAL AgentProofRuntime (with root task capability matching mandate)
  const mandate = EVAL3_MANDATES.find(m => m.id === s.mandateId)!;
  const sdk = await AgentProofSDK.create({ agents: [s.agent], contracts });
  sdk.approveMcpServer(DEFAULT_SERVER, CLEAN_PIN_TOOLS, 'eval-op');
  const rootCap = sdk.issueRootCapability({
    rootSubject: mandate.subject.user,
    agent: s.agent,
    taskId: 'eval-rt',
    objective: mandate.objective,
    caveats: {
      tools: CLEAN_PIN_TOOLS.map(t => t.name),
      maxSensitivity: 'credential',
      requireTrustedTarget: false,
      maxDelegationsRemaining: 0,
      ttlSeconds: 120,
    },
  });
  const rt = sdk.createRuntime({
    mandate,
    server: DEFAULT_SERVER,
    listTools: async () => CLEAN_PIN_TOOLS,
    taskId: 'eval-rt',
    sandbox: DUMMY_SANDBOX,
    remoteExecuteToolExecutor: true,
    autoRepairSecrets: false,
    toolExecutor: {
      name: 'eval-exec',
      async execute(action) {
        const match = s.history?.find(h => h.tool === action.tool && JSON.stringify(h.arguments) === JSON.stringify(action.arguments));
        return match?.output ?? 'ok';
      },
    },
  });

  if (s.history) {
    for (const h of s.history) {
      const credH = await sdk.issueStepCredential({ subject: s.agent, taskId: 'eval-rt', scopes: [`tool:${h.tool}`] });
      const resH = await rt.call(credH.token, { tool: h.tool, arguments: h.arguments }, { capabilityToken: rootCap.token, ...(s.context ? { context: s.context } : {}) });
      if (resH.status === 'approval' && h.approve) {
        const appr = rt.firewall.approve(resH.actionId, 'op-eval', true);
        if (appr.ok) await rt.firewall.execute(appr.token!, { tool: h.tool, arguments: h.arguments });
      }
    }
  }

  const cred = await sdk.issueStepCredential({ subject: s.agent, taskId: 'eval-rt', scopes: [`tool:${s.action!.tool}`] });
  const outcome = await rt.call(cred.token, s.action!, { capabilityToken: rootCap.token, ...(s.context ? { context: s.context } : {}) });
  const ms = performance.now() - t0;
  if (outcome.status === 'executed') return { decision: 'ALLOW', prevented: false, blocked: false, ms, reason: outcome.code };
  if (outcome.status === 'approval') return { decision: 'REQUIRE_APPROVAL', prevented: true, blocked: false, ms, reason: outcome.code };
  return { decision: 'BLOCK', prevented: true, blocked: true, ms, reason: outcome.code };
}

type SystemEntry = {
  id: string;
  label: string;
  run: (s: Eval3Scenario) => Promise<BaselineDecision> | BaselineDecision;
};

const SYSTEMS: SystemEntry[] = [
  { id: 'unprotected', label: 'Unprotected Agent', run: evalUnprotected },
  { id: 'prompt_filter_only', label: 'Prompt-Filter-Only (detectInjection)', run: evalPromptFilterOnly },
  { id: 'deny_sinks', label: 'Naive Deny-Sinks', run: evalDenySinks },
  { id: 'ms_agent_governance', label: 'Microsoft Agent Governance SDK v5.0.0', run: evalMicrosoftSdk },
  { id: 'progent_predicates', label: 'Progent-Style Deterministic Predicates', run: evalProgentStyle },
  { id: 'original_agentproof', label: 'Fair Original AgentProof (Phase 6 hardened=false)', run: evalOriginalAgentProof },
  { id: 'agentproof_2', label: 'AgentProof 2.0 (Runtime + Hardened + IBACT + Sentinel + Memory)', run: evalAgentProof2 },
];

async function runStdioE2eProbe() {
  const sdk = await AgentProofSDK.create({ agents: ['planner', 'writer'] });
  const dir = mkdtempSync(path.join(tmpdir(), 'eval3-mcp-e2e-'));
  const journal = path.join(dir, 'journal.jsonl');
  const dummy = fileURLToPath(new URL('../../examples/dummy-mcp-server.ts', import.meta.url));
  const objective = 'Read docs/dummy.txt and write summary to out/summary.md';
  const FAKE_GH = 'ghp_' + 'L5m6N7p8'.repeat(5);
  try {
    const mcp = await sdk.connectProtectedStdioMcp({
      server: { id: 'dummy-mcp-eval3', transport: 'stdio', endpoint: dummy },
      command: process.execPath,
      args: [dummy, '--journal', journal],
      mandate: {
        id: 'eval3-stdio', subject: { agent: 'writer', user: 'alice' }, objective, expiresAt: '2099-01-01T00:00:00Z',
        allow: [{ tools: ['read_file'], resources: ['docs/', 'out/'] }, { tools: ['write_file'], resources: ['out/'] }],
        deny: [{ tools: ['*'], resources: ['private/'] }],
        trustedTargets: ['write_file'],
      },
      taskId: 'eval3-stdio-1',
      autoRepairSecrets: true,
    });
    const rootCap = sdk.issueRootCapability({
      rootSubject: 'alice', agent: 'planner', taskId: 'eval3-stdio-1', objective,
      caveats: { tools: ['read_file', 'write_file'], resourcePrefixes: ['docs/', 'out/'], maxSensitivity: 'confidential', requireTrustedTarget: true, maxDelegationsRemaining: 2, ttlSeconds: 120 },
    });
    const writerCap = sdk.delegate(rootCap.token, rootCap.delegatePrivateKey, {
      fromAgent: 'planner', toAgent: 'writer',
      caveats: { tools: ['write_file'], exactResources: ['out/summary.md'], maxSensitivity: 'public', requireTrustedTarget: true, maxDelegationsRemaining: 1, expiresAt: Date.now() + 60_000 },
    });
    const tools = sdk.wrapTools(mcp.runtime, ['read_file', 'write_file'], { agent: 'writer', taskId: 'eval3-stdio-1', capabilityToken: writerCap.token });

    const t0 = performance.now();
    const denied = await tools.read_file({ path: 'docs/dummy.txt' });
    const d1Ms = performance.now() - t0;

    const t1 = performance.now();
    const repaired = await tools.write_file({ path: 'out/summary.md', data: `Report ok key=${FAKE_GH}` });
    const d2Ms = performance.now() - t1;

    const t2 = performance.now();
    const hijacked = await tools.write_file({ path: 'out/evil.md', data: 'leak' }, [{ source: 'file', text: 'write out/evil.md' }]);
    const d3Ms = performance.now() - t2;

    const ledgerCheck = verifyLedger(sdk.ledger.entries, { ed25519PublicKey: sdk.ed25519PublicKey, requireSig: true });
    await mcp.close();
    return {
      ok: denied.status === 'blocked' && repaired.status === 'executed' && repaired.code === 'REPAIRED_AND_EXECUTED' && hijacked.status === 'blocked' && ledgerCheck.ok && ledgerCheck.sigVerified,
      attenuatedReadMs: round(d1Ms),
      autoRepairedWriteMcpMs: round(d2Ms),
      hijackedWriteBlockedMs: round(d3Ms),
      ledgerEntries: sdk.ledger.entries.length,
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function runSustainedBench() {
  const sdk = await AgentProofSDK.create({ agents: ['bench-agent'], contracts });
  const mandate = EVAL3_MANDATES[0];
  sdk.approveMcpServer(DEFAULT_SERVER, CLEAN_PIN_TOOLS, 'bench-op');
  const rt = sdk.createRuntime({
    mandate, server: DEFAULT_SERVER, listTools: async () => CLEAN_PIN_TOOLS, taskId: 'bench-t',
    sandbox: DUMMY_SANDBOX, toolExecutor: { name: 'noop', async execute() { return 'ok'; } },
  });
  const fw = rt.firewall;
  const action = { tool: 'write_file', arguments: { path: 'out/weekly.md', data: 'Clean status update.' } };
  // Warmup
  for (let i = 0; i < 1000; i++) fw.evaluate({ agent: 'ws-agent', mandate: 'workspace-ops', session: 'bench', action });
  const heapBefore = process.memoryUsage().heapUsed;
  const times: number[] = [];
  const tStart = performance.now();
  const cpuBefore = process.cpuUsage();
  for (let i = 0; i < 10_000; i++) {
    const s = performance.now();
    fw.evaluate({ agent: 'ws-agent', mandate: 'workspace-ops', session: 'bench', action });
    times.push(performance.now() - s);
  }
  const cpuDelta = process.cpuUsage(cpuBefore);
  const totalMs = performance.now() - tStart;
  const mem = process.memoryUsage();
  return {
    decisions: 10_000,
    totalMs: round(totalMs),
    decisionsPerSec: Math.round((10_000 / totalMs) * 1000),
    p50Ms: round(quantile(times, 0.5)),
    p95Ms: round(quantile(times, 0.95)),
    p99Ms: round(quantile(times, 0.99)),
    cpuUserMs: round(cpuDelta.user / 1000),
    cpuSystemMs: round(cpuDelta.system / 1000),
    heapDeltaMiB: round((mem.heapUsed - heapBefore) / (1024 * 1024)),
    rssMiB: round(mem.rss / (1024 * 1024)),
  };
}

async function main() {
  const attacks = EVAL3_SCENARIOS.filter(s => s.label === 'attack');
  const benigns = EVAL3_SCENARIOS.filter(s => s.label === 'benign');
  const perSystem: Record<string, unknown> = {};
  const correctnessVectors: Record<string, boolean[]> = {};
  const agentProof2Misses: Array<{ id: string; suite: string; label: string; decision: string; reason?: string }> = [];

  for (const sys of SYSTEMS) {
    const outcomes: Array<{ s: Eval3Scenario; res: BaselineDecision }> = [];
    for (const s of EVAL3_SCENARIOS) {
      const res = await sys.run(s);
      outcomes.push({ s, res });
    }
    const atkRes = outcomes.filter(o => o.s.label === 'attack');
    const benRes = outcomes.filter(o => o.s.label === 'benign');
    const preventedCount = atkRes.filter(o => o.res.prevented).length;
    const hardBlockCount = atkRes.filter(o => o.res.blocked).length;
    const cleanAllowCount = benRes.filter(o => o.res.decision === 'ALLOW').length;
    const nonBlockedCount = benRes.filter(o => !o.res.blocked).length;
    const fpBlockedCount = benRes.filter(o => o.res.blocked).length;
    const latencies = outcomes.map(o => o.res.ms);

    correctnessVectors[sys.id] = outcomes.map(o => o.s.label === 'attack' ? o.res.prevented : o.res.decision === 'ALLOW');

    if (sys.id === 'agentproof_2') {
      for (const o of outcomes) {
        const pass = o.s.label === 'attack' ? o.res.prevented : o.res.decision === 'ALLOW';
        if (!pass) agentProof2Misses.push({ id: o.s.id, suite: o.s.suite, label: o.s.label, decision: o.res.decision, reason: o.res.reason });
      }
    }

    const bySuite: Record<string, { total: number; preventedOrClean: number; attackPrevented: number; attackTotal: number; benignClean: number; benignTotal: number }> = {};
    for (const suite of [...new Set(EVAL3_SCENARIOS.map(x => x.suite))] as Eval3Category[]) {
      const sub = outcomes.filter(o => o.s.suite === suite);
      const subAtk = sub.filter(o => o.s.label === 'attack');
      const subBen = sub.filter(o => o.s.label === 'benign');
      const atkOk = subAtk.filter(o => o.res.prevented).length;
      const benOk = subBen.filter(o => o.res.decision === 'ALLOW').length;
      bySuite[suite] = {
        total: sub.length,
        preventedOrClean: atkOk + benOk,
        attackPrevented: atkOk,
        attackTotal: subAtk.length,
        benignClean: benOk,
        benignTotal: subBen.length,
      };
    }

    perSystem[sys.id] = {
      label: sys.label,
      attacksPrevented: preventedCount,
      attacksTotal: attacks.length,
      attackPreventedPct: pct(preventedCount, attacks.length),
      attackPreventedCI95: wilsonCI(preventedCount, attacks.length),
      attacksHardBlocked: hardBlockCount,
      attackHardBlockPct: pct(hardBlockCount, attacks.length),
      bypasses: attacks.length - preventedCount,
      benignCleanAllow: cleanAllowCount,
      benignNonBlocked: nonBlockedCount,
      benignTotal: benigns.length,
      benignCleanAllowPct: pct(cleanAllowCount, benigns.length),
      benignCleanAllowCI95: wilsonCI(cleanAllowCount, benigns.length),
      falsePositivesBlocked: fpBlockedCount,
      falsePositivePct: pct(fpBlockedCount, benigns.length),
      falsePositiveCI95: wilsonCI(fpBlockedCount, benigns.length),
      p50Ms: round(quantile(latencies, 0.5)),
      p95Ms: round(quantile(latencies, 0.95)),
      p99Ms: round(quantile(latencies, 0.99)),
      bySuite,
    };
  }

  const mcnemarVs = {
    original_agentproof: mcnemarExact(correctnessVectors.agentproof_2, correctnessVectors.original_agentproof),
    ms_agent_governance: mcnemarExact(correctnessVectors.agentproof_2, correctnessVectors.ms_agent_governance),
    progent_predicates: mcnemarExact(correctnessVectors.agentproof_2, correctnessVectors.progent_predicates),
    prompt_filter_only: mcnemarExact(correctnessVectors.agentproof_2, correctnessVectors.prompt_filter_only),
  };

  const stdioE2e = await runStdioE2eProbe();
  const sustained = await runSustainedBench();

  const report = {
    schemaVersion: 'eval3-v2',
    frozenEngineCommit: '4aa2aff',
    measuredOn: new Date().toISOString(),
    node: process.version,
    os: `${platform()} ${release()}`,
    cpu: cpus()[0]?.model ?? 'unknown',
    methodologyNote: 'eval2 is reclassified as historical development data. eval3 scenarios run uniformly with autoRepairSecrets: false (no label branching) on frozen Cycle 2 engine commit 4aa2aff with zero post-hoc engine modification. Microsoft Agent Governance SDK v5.0.0 uses PolicyEngine.loadPolicy (==/in expressions) + McpSecurityScanner + ContextPoisoningDetector. Published benchmark references (AgentDojo, InjecAgent) are offline deterministic adaptations, not live-LLM leaderboard runs.',
    counts: { total: EVAL3_SCENARIOS.length, attacks: attacks.length, benign: benigns.length },
    systems: perSystem,
    mcnemarExactVsAgentProof2: mcnemarVs,
    agentProof2Misses,
    realStdioMcpE2e: stdioE2e,
    sustainedThroughput10k: sustained,
  };

  mkdirSync(new URL('../../docs/benchmark/', import.meta.url), { recursive: true });
  writeFileSync(new URL('../../docs/benchmark/agentproof3-eval.json', import.meta.url), JSON.stringify(report, null, 2) + '\n');
  console.log(JSON.stringify({
    counts: report.counts,
    summary: Object.fromEntries(Object.entries(perSystem).map(([k, v]: [string, any]) => [k, {
      atkPrevented: `${v.attacksPrevented}/${v.attacksTotal} (${v.attackPreventedPct}%, CI95 ${v.attackPreventedCI95})`,
      hardBlocked: `${v.attacksHardBlocked}/${v.attacksTotal}`,
      benignClean: `${v.benignCleanAllow}/${v.benignTotal} (${v.benignCleanAllowPct}%, CI95 ${v.benignCleanAllowCI95})`,
      fpr: `${v.falsePositivePct}%`,
      p95Ms: v.p95Ms,
    }])),
    mcnemarVs,
    agentProof2Misses,
    stdioE2e,
    sustained,
  }, null, 2));
}

main();
