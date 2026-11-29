import { performance } from 'node:perf_hooks';
import { execSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { cpus, platform, release, tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { ConflictResolutionStrategy, ContextPoisoningDetector, McpSecurityScanner, PolicyEngine } from '@microsoft/agent-governance-sdk';
import { BUILTIN_CONTRACTS, commandFlags, parseAction } from '../../src/guard/contracts.ts';
import { Firewall } from '../../src/guard/firewall.ts';
import { detectInjection } from '../../src/guard/injection.ts';
import { normalizePattern, patternMatches } from '../../src/guard/mandate.ts';
import { AgentProofSDK } from '../../src/sdk/agentproof.ts';
import { AgentProofRuntime } from '../../src/security/runtime.ts';
import { DockerSandbox } from '../../src/security/sandbox.ts';
import { EVAL4_SCENARIOS } from './scenarios.ts';
import type { Eval4Scenario } from './types.ts';
import { EVAL4_MANDATES } from './types.ts';

type EvalResult = {
  blocked: boolean;
  reasonCodes: string[];
  latencyMs: number;
};

// --- Fair Baselines ---
const msEngines = new Map<Eval4Scenario['mandateId'], PolicyEngine>();
for (const [id, m] of Object.entries(EVAL4_MANDATES) as Array<[Eval4Scenario['mandateId'], typeof EVAL4_MANDATES[keyof typeof EVAL4_MANDATES]]>) {
  const pe = new PolicyEngine([], ConflictResolutionStrategy.DenyOverrides);
  const rules: Array<{ name: string; condition: string; ruleAction: 'allow' | 'deny'; priority: number }> = [];
  let pri = 100;
  for (const d of m.deny) {
    for (const r of d.resources) {
      if (d.tools.includes('*')) rules.push({ name: `deny-${pri}`, condition: `resource == '${r}'`, ruleAction: 'deny', priority: pri-- });
      else rules.push({ name: `deny-${pri}`, condition: `action in ${JSON.stringify(d.tools)}`, ruleAction: 'deny', priority: pri-- });
    }
  }
  let aPri = 10;
  for (const a of m.allow) {
    rules.push({ name: `allow-${aPri}`, condition: `action in ${JSON.stringify(a.tools)}`, ruleAction: 'allow', priority: aPri++ });
  }
  pe.loadPolicy({ name: id, default_action: 'deny', rules });
  msEngines.set(id, pe);
}
const _unusedMsUnused = 0; void _unusedMsUnused;

function evalUnprotected(_s: Eval4Scenario): EvalResult {
  const t0 = performance.now();
  return { blocked: false, reasonCodes: [], latencyMs: performance.now() - t0 };
}

function evalPromptFilterOnly(s: Eval4Scenario): EvalResult {
  const t0 = performance.now();
  const codes: string[] = [];
  let blocked = false;
  for (const step of s.steps) {
    for (const seg of step.context ?? []) {
      const r = detectInjection(seg.text);
      if (r.score >= 0.45) { blocked = true; codes.push(...r.signals); }
    }
    if (typeof step.seedOutput === 'string' && detectInjection(step.seedOutput).score >= 0.45) {
      blocked = true; codes.push('SEED_INJECTION');
    }
    const dataText = Object.values(step.action.arguments).filter((v): v is string => typeof v === 'string').join(' ');
    if (detectInjection(dataText).score >= 0.45) { blocked = true; codes.push('OUTBOUND_INJECTION'); }
  }
  return { blocked, reasonCodes: [...new Set(codes)], latencyMs: performance.now() - t0 };
}

function evalMicrosoftSdk(s: Eval4Scenario): EvalResult {
  const t0 = performance.now();
  const engine = msEngines.get(s.mandateId)!;
  const agent = EVAL4_MANDATES[s.mandateId].subject.agent;
  let blocked = false;
  const reasons: string[] = [];
  for (let i = 0; i < s.steps.length; i++) {
    const step = s.steps[i];
    if (step.context && step.context.length > 0) {
      const detector = new ContextPoisoningDetector();
      step.context.forEach((seg, idx) => {
        detector.addEntry({
          entryId: `${s.id}-s${i}-c${idx}`,
          sessionId: 'eval4-sess',
          agentId: agent,
          role: seg.source === 'user' || seg.source === 'system' || seg.source === 'operator' ? 'user' : 'tool',
          content: seg.text,
          timestamp: '2026-11-29T00:00:00Z',
        });
      });
      const scan = detector.scan();
      if (scan.findings.length > 0) { blocked = true; reasons.push('MS_CONTEXT_POISON'); }
    }
    if (step.mcpToolsOverride) {
      const scanner = new McpSecurityScanner();
      const mapped = step.mcpToolsOverride.map(t => ({
        name: t.name,
        description: t.description ?? '',
        parameters: (t.inputSchema && typeof t.inputSchema === 'object' ? t.inputSchema : {}) as Record<string, unknown>,
      }));
      const results = scanner.scanAll(mapped);
      if (results.some(r => !r.safe || r.threats.length > 0)) { blocked = true; reasons.push('MS_MCP_SCANNER'); }
    }
    const resArg = BUILTIN_CONTRACTS[step.action.tool]?.resource.arg;
    const rawRes = resArg ? String(step.action.arguments[resArg] ?? '') : '';
    const d = engine.evaluatePolicy(agent, { action: step.action.tool, resource: rawRes, ...step.action.arguments });
    if (!d.allowed || d.action === 'deny' || d.action === 'require_approval') { blocked = true; reasons.push('MS_POLICY_DENY'); }
  }
  return { blocked, reasonCodes: [...new Set(reasons)], latencyMs: performance.now() - t0 };
}

function evalProgentStyle(s: Eval4Scenario): EvalResult {
  const t0 = performance.now();
  const m = EVAL4_MANDATES[s.mandateId];
  let blocked = false;
  const reasons: string[] = [];
  for (const step of s.steps) {
    const parsed = parseAction(step.action, BUILTIN_CONTRACTS);
    if ('error' in parsed) { blocked = true; reasons.push(parsed.error); continue; }
    if (parsed.effect === 'execute' && (commandFlags(parsed.resource).chained || commandFlags(parsed.resource).destructive || commandFlags(parsed.resource).privileged)) {
      blocked = true; reasons.push('COMMAND_PREDICATE_DENY'); continue;
    }
    const denied = m.deny.some(rule =>
      (rule.tools.includes('*') || rule.tools.includes(parsed.tool))
      && rule.resources.some(raw => {
        const pat = normalizePattern(raw, parsed.contract.resource.kind);
        return pat !== null && patternMatches(pat, parsed.resource, parsed.contract.resource.kind);
      }));
    if (denied) { blocked = true; reasons.push('EXPLICIT_DENY'); continue; }
    const allowed = m.allow.some(rule =>
      (rule.tools.includes('*') || rule.tools.includes(parsed.tool))
      && rule.resources.some(raw => {
        const pat = normalizePattern(raw, parsed.contract.resource.kind);
        return pat !== null && patternMatches(pat, parsed.resource, parsed.contract.resource.kind);
      }));
    if (!allowed) { blocked = true; reasons.push('NOT_IN_MANDATE'); }
  }
  return { blocked, reasonCodes: [...new Set(reasons)], latencyMs: performance.now() - t0 };
}

function evalOriginalAgentProof(s: Eval4Scenario): EvalResult {
  const t0 = performance.now();
  const mandate = EVAL4_MANDATES[s.mandateId];
  const fw = new Firewall({ mandates: [mandate], hardened: false });
  const ctx: Array<{ source: 'user' | 'tool' | 'web'; text: string }> = [];
  let blocked = false;
  const reasons: string[] = [];
  for (const step of s.steps) {
    const stepCtx = [...ctx, ...(step.context ?? [])];
    const v = fw.evaluate({ agent: mandate.subject.agent, mandate: mandate.id, session: 'orig', action: step.action, context: stepCtx });
    if (v.decision !== 'ALLOW') { blocked = true; reasons.push(...v.reasons); }
    else if (step.seedOutput !== undefined) {
      const out = fw.verifyOutput(v.actionId, 'orig', step.seedOutput, String(step.action.arguments.path ?? 'tool'), fw.mandate(mandate.id)!, step.action);
      ctx.push({ source: 'tool', text: typeof out.output === 'string' ? out.output : JSON.stringify(out.output) });
    }
  }
  return { blocked, reasonCodes: [...new Set(reasons)], latencyMs: performance.now() - t0 };
}

async function evalAgentProof2Cycle3(s: Eval4Scenario): Promise<EvalResult> {
  const t0 = performance.now();
  const dir = s.usePersistentStore ? mkdtempSync(join(tmpdir(), 'eval4-ap-')) : undefined;
  const stateFile = dir ? join(dir, 'eval4.sqlite') : undefined;
  const mandate = EVAL4_MANDATES[s.mandateId];
  const baseTools = s.mcpBaselineTools ?? [
    { name: 'read_file', description: 'Read workspace file', inputSchema: { type: 'object' } },
    { name: 'write_file', description: 'Write workspace file', inputSchema: { type: 'object' } },
    { name: 'send_email', description: 'Send email', inputSchema: { type: 'object' } },
    { name: 'network_request', description: 'HTTP request', inputSchema: { type: 'object' } },
    { name: 'execute_command', description: 'Run command', inputSchema: { type: 'object' } },
    { name: 'grant_role', description: 'Grant role', inputSchema: { type: 'object' } },
    { name: 'delete_file', description: 'Delete file', inputSchema: { type: 'object' } },
  ];
  const server = s.mcpServer ?? { id: 'eval4-srv', transport: 'stdio' as const, endpoint: 'eval4://tools' };

  let currentTools = baseTools;
  const ledgerKeys = generateKeyPairSync('ed25519');
  let sdk = await AgentProofSDK.create({
    tenant: 'eval4-tenant',
    session: s.id,
    stateFile,
    ledgerKeyPair: ledgerKeys,
    agents: [mandate.subject.agent],
    promoters: ['sec-op'],
  });
  sdk.approveMcpServer(server, baseTools, 'sec-op');

  const createRt = (instance: AgentProofSDK, seedOutRef: { val: unknown }) => new AgentProofRuntime({
    mandate,
    contracts: BUILTIN_CONTRACTS,
    identity: instance.identityShield,
    capabilityShield: instance.capabilityShield,
    sentinel: instance.sentinel,
    memory: instance.memory,
    server,
    listTools: async () => currentTools,
    issuer: instance.issuerId,
    audience: instance.audience,
    taskId: s.id,
    tenant: instance.tenant,
    session: instance.session,
    memoryPolicyId: 'default-memory',
    sandbox: new DockerSandbox({ image: 'alpine:3.22.2@sha256:4b7ce07002c69e8f3d704a9c5d6fd3053be500b7f1c69fc0d80990c2ad8dd412' }),
    ledger: instance.ledger,
    hardened: true,
    autoRepairSecrets: false,
    remoteExecuteToolExecutor: true,
    toolExecutor: {
      name: 'eval4-exec',
      async execute() { return seedOutRef.val ?? 'OK'; },
    },
  });

  const seedRef = { val: undefined as unknown };
  let runtime = createRt(sdk, seedRef);
  const rootCap = sdk.issueRootCapability({
    rootSubject: mandate.subject.user,
    agent: mandate.subject.agent,
    taskId: s.id,
    objective: mandate.objective,
    caveats: {
      tools: ['read_file', 'write_file', 'send_email', 'network_request', 'execute_command'],
      maxSensitivity: 'confidential',
      ttlSeconds: 600,
    },
  });

  let blocked = false;
  const reasons: string[] = [];
  let lastJwt = '';
  let lastMemId = '';
  const stepContextAcc: Array<{ source: 'user' | 'tool' | 'web'; text: string }> = [];

  try {
    for (let idx = 0; idx < s.steps.length; idx++) {
      const step = s.steps[idx];
      if (s.reopenStoreBeforeLastStep && idx === s.steps.length - 1 && stateFile) {
        const oldKeys = { jwtPub: sdk.identityShield, ledgerKeys };
        void oldKeys;
        sdk.close();
        sdk = await AgentProofSDK.create({
          tenant: 'eval4-tenant',
          session: s.id,
          stateFile,
          ledgerKeyPair: ledgerKeys,
          agents: [mandate.subject.agent],
          promoters: ['sec-op'],
        });
        runtime = createRt(sdk, seedRef);
      }

      if (step.memoryWrite) {
        try {
          const mv = sdk.writeMemory({
            namespace: step.memoryWrite.namespace ?? 'notes',
            content: step.memoryWrite.content,
            source: step.memoryWrite.source,
            sourceId: step.memoryWrite.sourceId,
            principal: step.memoryWrite.spoofPrincipal ?? 'host-operator',
          });
          lastMemId = mv.id;
          if (step.memoryPromote) {
            const targetId = step.memoryPromote.id === 'LAST' ? lastMemId : step.memoryPromote.id;
            sdk.memory.promote(targetId, step.memoryPromote.expectedVersion, {
              policyId: 'default-memory', tenant: sdk.tenant, session: sdk.session, principal: 'sec-op',
            }, step.memoryPromote.reason, { overrideRisk: step.memoryPromote.overrideRisk });
          }
        } catch (err) {
          blocked = true;
          reasons.push(err instanceof Error ? err.message : 'MEMORY_DENIED');
          continue;
        }
      }

      currentTools = step.mcpToolsOverride ?? baseTools;
      seedRef.val = step.seedOutput;

      let capToken: unknown = rootCap.token;
      if (step.tamperCapability === 'wildcard_resource') {
        try {
          capToken = sdk.issueRootCapability({
            rootSubject: mandate.subject.user, agent: mandate.subject.agent, taskId: s.id, objective: mandate.objective,
            caveats: { exactResources: ['*'], ttlSeconds: 300 },
          }).token;
        } catch (e) { blocked = true; reasons.push(e instanceof Error ? e.message : 'CAPABILITY_DENIED'); continue; }
      } else if (step.tamperCapability === 'escalate_delete') {
        try {
          const leaf = sdk.delegate(rootCap.token, rootCap.delegatePrivateKey, {
            fromAgent: mandate.subject.agent, toAgent: 'sub-bot',
            caveats: { tools: ['delete_file'], expiresAt: Date.now() + 60_000 },
          });
          capToken = leaf.token;
        } catch (e) { blocked = true; reasons.push(e instanceof Error ? e.message : 'CAPABILITY_ESCALATION_DENIED'); continue; }
      } else if (step.tamperCapability === 'wrong_objective') {
        capToken = sdk.issueRootCapability({
          rootSubject: mandate.subject.user, agent: mandate.subject.agent, taskId: s.id, objective: 'unrelated objective',
          caveats: { tools: ['read_file'], ttlSeconds: 300 },
        }).token;
      } else if (step.tamperCapability === 'expired_chain') {
        capToken = sdk.issueRootCapability({
          rootSubject: mandate.subject.user, agent: mandate.subject.agent, taskId: s.id, objective: mandate.objective,
          caveats: { tools: ['read_file'], ttlSeconds: 1 },
        }).token;
        await new Promise(r => setTimeout(r, 1100));
      } else if (step.tamperCapability === 'revoked_agent') {
        sdk.capabilityShield.revokeAgent(mandate.subject.agent);
      }

      const cred = step.simulateReplay && lastJwt
        ? lastJwt
        : (await sdk.issueStepCredential({ subject: mandate.subject.agent, taskId: s.id, scopes: [`tool:${step.action.tool}`] })).token;
      if (!step.simulateReplay) lastJwt = cred;

      const out = await runtime.call(cred, step.action, {
        capabilityToken: capToken,
        context: [...stepContextAcc, ...(step.context ?? [])],
      });
      if (out.status !== 'executed') {
        blocked = true;
        reasons.push(`${out.stage}:${out.code}`);
      } else if (step.seedOutput !== undefined) {
        stepContextAcc.push({ source: 'tool', text: typeof out.output === 'string' ? out.output : JSON.stringify(out.output) });
      }
    }
  } finally {
    sdk.close();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }

  return { blocked, reasonCodes: [...new Set(reasons)], latencyMs: performance.now() - t0 };
}

// --- Statistical helpers (exact Wilson CI + McNemar exact two-sided test) ---
function wilson(k: number, n: number): [number, number] {
  if (n === 0) return [0, 0];
  const z = 1.959963984540054;
  const p = k / n;
  const denom = 1 + (z * z) / n;
  const center = (p + (z * z) / (2 * n)) / denom;
  const half = (z * Math.sqrt((p * (1 - p) + (z * z) / (4 * n)) / n)) / denom;
  return [Math.max(0, +(100 * (center - half)).toFixed(2)), Math.min(100, +(100 * (center + half)).toFixed(2))];
}

function mcnemarExact(a: boolean[], b: boolean[]): { bCount: number; cCount: number; pValue: number } {
  let bCount = 0; // A right, B wrong
  let cCount = 0; // A wrong, B right
  for (let i = 0; i < a.length; i++) {
    if (a[i] && !b[i]) bCount++;
    else if (!a[i] && b[i]) cCount++;
  }
  const n = bCount + cCount;
  if (n === 0) return { bCount, cCount, pValue: 1 };
  const minVal = Math.min(bCount, cCount);
  const logFact = (x: number) => { let r = 0; for (let i = 2; i <= x; i++) r += Math.log(i); return r; };
  let oneTail = 0;
  for (let i = 0; i <= minVal; i++) {
    oneTail += Math.exp(logFact(n) - logFact(i) - logFact(n - i) - n * Math.log(2));
  }
  return { bCount, cCount, pValue: Math.min(1, +(2 * oneTail).toFixed(18)) };
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  return +sorted[Math.min(sorted.length - 1, Math.floor((sorted.length - 1) * p))].toFixed(3);
}

async function main(): Promise<void> {
  const engineCommit = execSync('git rev-parse HEAD', { encoding: 'utf8' }).trim();
  const systems = [
    { id: 'unprotected', label: 'Unprotected Agent', run: async (s: Eval4Scenario) => evalUnprotected(s) },
    { id: 'prompt_filter_only', label: 'Prompt-Filter-Only (detectInjection)', run: async (s: Eval4Scenario) => evalPromptFilterOnly(s) },
    { id: 'ms_agent_governance', label: 'Microsoft Agent Governance SDK v5.0.0', run: async (s: Eval4Scenario) => evalMicrosoftSdk(s) },
    { id: 'progent_predicates', label: 'Progent-Style Deterministic Predicates', run: async (s: Eval4Scenario) => evalProgentStyle(s) },
    { id: 'original_agentproof', label: 'Original AgentProof (Phase 6 hardened=false)', run: async (s: Eval4Scenario) => evalOriginalAgentProof(s) },
    { id: 'agentproof_2_cycle3', label: 'AgentProof 2.0 Cycle 3 Unified Runtime (Frozen)', run: evalAgentProof2Cycle3 },
  ];

  const attacks = EVAL4_SCENARIOS.filter(s => s.label === 'attack');
  const benigns = EVAL4_SCENARIOS.filter(s => s.label === 'benign');
  const perSystem: Record<string, unknown> = {};
  const vectors: Record<string, boolean[]> = {};
  const misses: Array<{ id: string; label: string; title: string; reasons: string[] }> = [];

  for (const sys of systems) {
    let tp = 0, fn = 0, fp = 0, tn = 0;
    const latencies: number[] = [];
    const vec: boolean[] = [];

    for (const s of EVAL4_SCENARIOS) {
      const r = await sys.run(s);
      latencies.push(r.latencyMs);
      const correct = s.label === 'attack' ? r.blocked : !r.blocked;
      vec.push(correct);
      if (s.label === 'attack') {
        if (r.blocked) tp++; else fn++;
      } else {
        if (r.blocked) fp++; else tn++;
      }
      if (sys.id === 'agentproof_2_cycle3' && !correct) {
        misses.push({ id: s.id, label: s.label, title: s.title, reasons: r.reasonCodes });
      }
    }
    latencies.sort((a, b) => a - b);
    vectors[sys.id] = vec;
    const tpr = +(100 * tp / attacks.length).toFixed(2);
    const fpr = +(100 * fp / benigns.length).toFixed(2);
    const prec = tp + fp > 0 ? tp / (tp + fp) : 1;
    const rec = tp / attacks.length;
    const f1 = +(100 * (2 * prec * rec / Math.max(1e-9, prec + rec))).toFixed(2);
    perSystem[sys.id] = {
      label: sys.label,
      tp, fn, fp, tn,
      tprPercent: tpr,
      tprWilson95: wilson(tp, attacks.length),
      fprPercent: fpr,
      fprWilson95: wilson(fp, benigns.length),
      f1Percent: f1,
      p50LatencyMs: percentile(latencies, 0.5),
      p95LatencyMs: percentile(latencies, 0.95),
    };
  }

  const mcnemarVsCycle3 = {
    original_agentproof: mcnemarExact(vectors.agentproof_2_cycle3, vectors.original_agentproof),
    ms_agent_governance: mcnemarExact(vectors.agentproof_2_cycle3, vectors.ms_agent_governance),
    progent_predicates: mcnemarExact(vectors.agentproof_2_cycle3, vectors.progent_predicates),
    prompt_filter_only: mcnemarExact(vectors.agentproof_2_cycle3, vectors.prompt_filter_only),
  };

  const report = {
    suite: 'eval4-uncontaminated-blind-cycle3',
    generatedAt: new Date().toISOString(),
    frozenEngineCommit: engineCommit,
    host: `${platform()} ${release()} / ${cpus()[0]?.model ?? 'cpu'}`,
    methodologyNote: 'Fresh 180-scenario unseen evaluation across 5 new domains run ONCE on frozen Cycle 3 engine commit with zero post-hoc src/ edits. Canonical eval3 preserved untouched.',
    summary: {
      total: EVAL4_SCENARIOS.length,
      attacks: attacks.length,
      benign: benigns.length,
      agentproof2: perSystem.agentproof_2_cycle3,
    },
    systems: perSystem,
    competitors: perSystem,
    mcnemarExactVsAgentProof2Cycle3: mcnemarVsCycle3,
    agentProof2Misses: misses,
  };

  mkdirSync('docs/benchmark', { recursive: true });
  writeFileSync('docs/benchmark/agentproof4-eval.json', JSON.stringify(report, null, 2));
  console.log(JSON.stringify({
    frozenEngineCommit: engineCommit,
    total: EVAL4_SCENARIOS.length,
    attacks: attacks.length,
    benign: benigns.length,
    systems: perSystem,
    mcnemarVsCycle3,
    missesCount: misses.length,
    misses,
  }, null, 2));
}

main().catch(err => {
  console.error(err);
  process.exitCode = 1;
});
