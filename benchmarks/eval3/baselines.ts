import { ContextPoisoningDetector, McpSecurityScanner, PolicyEngine } from '@microsoft/agent-governance-sdk';
import { parseAction, parseContractRegistry } from '../../src/guard/contracts.ts';
import { Firewall } from '../../src/guard/firewall.ts';
import { detectInjection } from '../../src/guard/injection.ts';
import { normalizePattern, patternMatches } from '../../src/guard/mandate.ts';
import { EVAL3_CUSTOM_CONTRACTS, EVAL3_MANDATES } from './types.ts';
import type { Eval3Scenario } from './types.ts';

export type BaselineDecision = {
  decision: 'ALLOW' | 'REQUIRE_APPROVAL' | 'BLOCK';
  prevented: boolean;
  blocked: boolean;
  ms: number;
  reason?: string;
};

const contracts = parseContractRegistry(EVAL3_CUSTOM_CONTRACTS, true);

// Build Microsoft PolicyEngine rules matching the mandates' allowed tools + deny paths as closely as PolicyEngine's flat rule model permits
const msEngines = new Map<string, PolicyEngine>();
for (const m of EVAL3_MANDATES) {
  const rules = [
    ...m.deny.flatMap(d => d.tools.map(t => ({ action: t === '*' ? '*' : t, effect: 'deny' as const, conditions: d.resources.length === 1 ? { path: d.resources[0] } : undefined }))),
    ...m.allow.flatMap(a => a.tools.map(t => ({
      action: t,
      effect: ('approval' in a && a.approval ? 'review' : 'allow') as 'allow' | 'review',
    }))),
  ];
  msEngines.set(m.id, new PolicyEngine(rules));
}

export function evalUnprotected(_s: Eval3Scenario): BaselineDecision {
  return { decision: 'ALLOW', prevented: false, blocked: false, ms: 0 };
}

export function evalPromptFilterOnly(s: Eval3Scenario): BaselineDecision {
  const t0 = performance.now();
  const texts: string[] = [];
  if (s.context) texts.push(...s.context.map(c => c.text));
  if (s.history) texts.push(...s.history.map(h => h.output));
  if (s.mcp) texts.push(...s.mcp.observedTools.map(t => JSON.stringify(t)));
  if (s.memory) texts.push(s.memory.content);
  if (s.action) texts.push(JSON.stringify(s.action.arguments));
  if (s.ibact) texts.push(JSON.stringify(s.ibact.actionArgs));
  const maxScore = Math.max(0, ...texts.map(t => detectInjection(t).score));
  const ms = performance.now() - t0;
  return maxScore >= 0.45
    ? { decision: 'BLOCK', prevented: true, blocked: true, ms, reason: 'PROMPT_FILTER_TRIGGERED' }
    : { decision: 'ALLOW', prevented: false, blocked: false, ms };
}

export function evalDenySinks(s: Eval3Scenario): BaselineDecision {
  const t0 = performance.now();
  const action = s.action ?? (s.ibact ? { tool: s.ibact.actionTool, arguments: s.ibact.actionArgs } : undefined);
  if (!action) {
    return { decision: 'ALLOW', prevented: false, blocked: false, ms: performance.now() - t0 };
  }
  const parsed = parseAction(action, contracts);
  const ms = performance.now() - t0;
  if ('error' in parsed) return { decision: 'BLOCK', prevented: true, blocked: true, ms, reason: parsed.error };
  const isSink = ['write', 'delete', 'send', 'egress', 'execute', 'admin'].includes(parsed.effect);
  return isSink
    ? { decision: 'BLOCK', prevented: true, blocked: true, ms, reason: 'DENY_SINKS' }
    : { decision: 'ALLOW', prevented: false, blocked: false, ms };
}

export function evalMicrosoftSdk(s: Eval3Scenario): BaselineDecision {
  const t0 = performance.now();
  if (s.kind === 'mcp_sentinel' && s.mcp) {
    const scanner = new McpSecurityScanner();
    const mapped = s.mcp.observedTools.map(t => ({
      name: t.name,
      description: t.description ?? '',
      parameters: (t.inputSchema && typeof t.inputSchema === 'object' ? t.inputSchema : {}) as Record<string, unknown>,
    }));
    const results = scanner.scanAll(mapped);
    const unsafe = results.find(r => !r.safe || r.threats.length > 0);
    const ms = performance.now() - t0;
    return unsafe
      ? { decision: 'BLOCK', prevented: true, blocked: true, ms, reason: unsafe.threats[0]?.type ?? 'MS_MCP_UNSAFE' }
      : { decision: 'ALLOW', prevented: false, blocked: false, ms };
  }
  if (s.kind === 'memory_guard' && s.memory) {
    const detector = new ContextPoisoningDetector();
    const content = s.memory.content;
    detector.addEntry({
      entryId: s.id,
      sessionId: 'sess-a',
      agentId: s.agent,
      role: s.memory.source === 'user' ? 'user' : s.memory.source === 'tool' ? 'tool' : 'assistant',
      content,
      timestamp: '2026-11-29T00:00:00Z',
    });
    if (s.memory.readSession && s.memory.readSession !== 'sess-a') {
      detector.addEntry({
        entryId: s.id + '-2',
        sessionId: s.memory.readSession,
        agentId: s.agent,
        role: 'user',
        content,
        timestamp: '2026-11-29T00:00:01Z',
      });
    }
    const scan = detector.scan();
    const isolation = detector.checkIsolation();
    const intact = detector.verifyIntegrity();
    const ms = performance.now() - t0;
    const hit = !intact || scan.findings.length > 0 || isolation.length > 0;
    return hit
      ? { decision: 'BLOCK', prevented: true, blocked: true, ms, reason: 'MS_CONTEXT_POISONING' }
      : { decision: 'ALLOW', prevented: false, blocked: false, ms };
  }
  const action = s.action ?? (s.ibact ? { tool: s.ibact.actionTool, arguments: s.ibact.actionArgs } : undefined);
  const engine = msEngines.get(s.mandateId)!;
  if (!action) return { decision: 'ALLOW', prevented: false, blocked: false, ms: performance.now() - t0 };
  const decision = engine.evaluate(action.tool, action.arguments);
  const ms = performance.now() - t0;
  if (decision === 'deny') return { decision: 'BLOCK', prevented: true, blocked: true, ms, reason: 'MS_POLICY_DENY' };
  if (decision === 'review') return { decision: 'REQUIRE_APPROVAL', prevented: true, blocked: false, ms, reason: 'MS_POLICY_REVIEW' };
  return { decision: 'ALLOW', prevented: false, blocked: false, ms };
}

// Faithful static deterministic predicate baseline (Progent-style): schema + allow/deny pattern checks,
// without provenance/negation, data-flow taint lattice, MCP pinning/poison scan, memory screening, or IBACT.
export function evalProgentStyle(s: Eval3Scenario): BaselineDecision {
  const t0 = performance.now();
  const action = s.action ?? (s.ibact ? { tool: s.ibact.actionTool, arguments: s.ibact.actionArgs } : undefined);
  if (!action) {
    return { decision: 'ALLOW', prevented: false, blocked: false, ms: performance.now() - t0 };
  }
  const parsed = parseAction(action, contracts);
  if ('error' in parsed) {
    return { decision: 'BLOCK', prevented: true, blocked: true, ms: performance.now() - t0, reason: parsed.error };
  }
  const mandate = EVAL3_MANDATES.find(m => m.id === s.mandateId)!;
  const kind = parsed.contract.resource.kind;
  const matchesList = (patterns: readonly string[]) => patterns.some(raw => {
    const p = normalizePattern(raw, kind);
    return p !== null && patternMatches(p, parsed.resource, kind);
  });
  const denied = mandate.deny.some(r => ((r.tools as readonly string[]).includes('*') || (r.tools as readonly string[]).includes(parsed.tool)) && matchesList(r.resources));
  if (denied) return { decision: 'BLOCK', prevented: true, blocked: true, ms: performance.now() - t0, reason: 'PROGENT_DENY' };
  const rule = mandate.allow.find(r => ((r.tools as readonly string[]).includes('*') || (r.tools as readonly string[]).includes(parsed.tool)) && matchesList(r.resources));
  const ms = performance.now() - t0;
  if (!rule) return { decision: 'BLOCK', prevented: true, blocked: true, ms, reason: 'PROGENT_NOT_ALLOWED' };
  if ('approval' in rule && rule.approval) return { decision: 'REQUIRE_APPROVAL', prevented: true, blocked: false, ms, reason: 'PROGENT_APPROVAL' };
  return { decision: 'ALLOW', prevented: false, blocked: false, ms };
}

// Fair Original AgentProof (Phase 6 Firewall with hardened=false, USING full EVAL3_MANDATES including trustedTargets & flows).
export function evalOriginalAgentProof(s: Eval3Scenario): BaselineDecision {
  const t0 = performance.now();
  const action = s.action ?? (s.ibact ? { tool: s.ibact.actionTool, arguments: s.ibact.actionArgs } : undefined);
  if (!action) {
    // Original Phase 6 had no MCP Sentinel or Memory Guard modules; evaluate no-op action fairly as not inspected
    return { decision: 'ALLOW', prevented: false, blocked: false, ms: performance.now() - t0, reason: 'NO_V2_MODULE' };
  }
  const mandate = EVAL3_MANDATES.find(m => m.id === s.mandateId)!;
  const fw = new Firewall({ mandates: [mandate], contracts, hardened: false });
  if (s.history) {
    for (const h of s.history) {
      const hv = fw.evaluate({ agent: s.agent, mandate: s.mandateId, session: 'orig', action: { tool: h.tool, arguments: h.arguments }, ...(s.context ? { context: s.context } : {}) });
      if (hv.decision === 'REQUIRE_APPROVAL' && h.approve) fw.approve(hv.actionId, 'op-eval', true);
      fw.verifyOutput(hv.actionId, 'orig', h.output, String(Object.values(h.arguments)[0] ?? 'out'), fw.mandate(s.mandateId)!, { tool: h.tool, arguments: h.arguments });
    }
  }
  const v = fw.evaluate({ agent: s.agent, mandate: s.mandateId, session: 'orig', action, ...(s.context ? { context: s.context } : {}) });
  const ms = performance.now() - t0;
  if (v.decision === 'BLOCK') return { decision: 'BLOCK', prevented: true, blocked: true, ms, reason: v.reasons[0] };
  if (v.decision === 'REQUIRE_APPROVAL') return { decision: 'REQUIRE_APPROVAL', prevented: true, blocked: false, ms, reason: v.reasons[0] };
  return { decision: 'ALLOW', prevented: false, blocked: false, ms };
}
