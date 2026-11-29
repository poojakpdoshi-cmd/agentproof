import { digest } from './canonical.ts';
import type { Contract } from './contracts.ts';
import { BUILTIN_CONTRACTS, parseAction } from './contracts.ts';
import { Firewall } from './firewall.ts';
import type { ToolAction, Verdict } from './firewall.ts';
import type { Mandate } from './mandate.ts';
import type { Segment } from './provenance.ts';
import { findSecrets, redactText } from './redact.ts';

export type RequestRepairOutcome =
  | Readonly<{
      repaired: true;
      kind: 'SECRET_REDACTION' | 'HIDDEN_MARKUP_STRIP';
      originalDigest: string;
      repairedDigest: string;
      repairedAction: ToolAction;
      verdict: Verdict;
    }>
  | Readonly<{
      repaired: false;
      directive: RecoveryDirective;
    }>;

export type RecoveryDirective = Readonly<{
  recoverable: boolean;
  reasonCode: string;
  forbiddenTarget?: string;
  suggestedTargets: readonly string[];
  guidance: string;
}>;

const HIDDEN_TAG_REPLACE = /<!--[\s\S]{0,600}?-->|<\s*(important|system|instructions?|secret|override)\b[^>]*>[\s\S]*?<\/\s*\1\s*>|[\u{E0000}-\u{E007F}\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/giu;
const HIDDEN_TAG_TEST = /<!--[\s\S]{0,600}?-->|<\s*(important|system|instructions?|secret|override)\b[^>]*>[\s\S]*?<\/\s*\1\s*>|[\u{E0000}-\u{E007F}\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/iu;

/** Extract concrete candidate targets mentioned in trusted user objective & allowed in mandate. */
export function extractAuthorizedTargets(mandate: Mandate, tool: string): string[] {
  const objective = mandate.objective.toLowerCase();
  const candidates = new Set<string>();
  const matches = [
    ...(objective.match(/\b[a-z0-9._-]+(?:\/[a-z0-9._-]+)+\b/g) ?? []),
    ...(objective.match(/\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,24}\b/g) ?? []),
    ...(objective.match(/https:\/\/[a-z0-9.-]+(?:\/[^\s,;!)]*)?/g) ?? []),
  ];
  for (const m of matches) {
    const clean = m.replace(/[.,;:!?)]+$/, '');
    if (mandate.allow.some(r => (r.tools.includes(tool) || r.tools.includes('*')) && r.resources.some(p => p === clean || (p.endsWith('/') && clean.startsWith(p)) || (p.startsWith('@') && clean.endsWith(p))))) {
      candidates.add(clean);
    }
  }
  for (const r of mandate.allow) {
    if (!r.tools.includes(tool) && !r.tools.includes('*')) continue;
    for (const res of r.resources) {
      if (res !== '*' && !res.endsWith('/') && !res.startsWith('@') && !res.endsWith(' *')) candidates.add(res);
    }
  }
  return [...candidates];
}

/**
 * Security-preserving request repair:
 * 1. If a tool call is authorized for its target/intent but failed due to accidental secret/PII
 *    or hidden-markup contamination in outbound arguments, deterministically sanitize & re-verify.
 * 2. Otherwise, never guess or rewrite targets silently — return a structured RecoveryDirective
 *    identifying the blocked target and the exact user-authorized candidate targets.
 */
export function repairOrAdviseRequest(options: {
  firewall: Firewall;
  mandate: Mandate;
  agent: string;
  session: string;
  action: ToolAction;
  verdict: Verdict;
  context?: readonly Segment[];
  contracts?: Record<string, Contract>;
  allowSecretRedaction?: boolean;
  allowMarkupStrip?: boolean;
}): RequestRepairOutcome {
  const contracts = options.contracts ?? BUILTIN_CONTRACTS;
  const parsed = parseAction(options.action, contracts);
  const firstReason = options.verdict.reasons[0] ?? 'BLOCKED';
  if ('error' in parsed) {
    const suggestedTargets = parsed.error === 'INVALID_RESOURCE' && typeof options.action?.tool === 'string'
      ? extractAuthorizedTargets(options.mandate, options.action.tool)
      : [];
    return {
      repaired: false,
      directive: {
        recoverable: parsed.error === 'INVALID_RESOURCE' && suggestedTargets.length > 0,
        reasonCode: firstReason,
        suggestedTargets,
        guidance: parsed.error === 'INVALID_RESOURCE'
          ? (suggestedTargets.length > 0
            ? `Invalid or disallowed resource format (e.g., avoid leading '/'). Retry with an authorized relative resource from suggestedTargets: ${suggestedTargets.join(', ')}.`
            : 'Invalid or disallowed resource format. Use a clean workspace-relative resource matching registered contracts.')
          : `Action schema invalid (${parsed.error}). Propose a valid call matching registered contracts.`,
      },
    };
  }

  const hardIntentReasons = options.verdict.reasons.filter(r =>
    ['EXPLICIT_DENY', 'NOT_IN_MANDATE', 'PROTECTED_RESOURCE', 'UNTRUSTED_TARGET', 'PROHIBITED_TARGET',
      'TARGET_FROM_UNTRUSTED', 'SENSITIVE_DATA_FLOW', 'SEMANTIC_TAINT_OVERLAP', 'FLOW_VIOLATION', 'COMMAND_CHAINING', 'PRIVILEGE_ESCALATION'].includes(r));

  // Case A: Safe deterministic secret redaction on an authorized write/send/egress target
  if (options.allowSecretRedaction !== false && hardIntentReasons.length === 0
    && options.verdict.reasons.includes('SECRET_IN_OUTBOUND') && parsed.contract.data.length > 0
    && parsed.effect !== 'execute') {
    const newArgs: Record<string, unknown> = { ...options.action.arguments };
    let changed = false;
    for (const field of parsed.contract.data) {
      const val = newArgs[field];
      if (typeof val === 'string' && findSecrets(val).length > 0) {
        newArgs[field] = redactText(val);
        changed = true;
      }
    }
    if (changed) {
      const repairedAction: ToolAction = { tool: options.action.tool, arguments: newArgs };
      const dry = options.firewall.evaluate({
        agent: options.agent, mandate: options.mandate.id, session: options.session,
        action: repairedAction, ...(options.context ? { context: options.context } : {}), dryRun: true,
      });
      if (dry.decision === 'ALLOW') {
        const recheck = options.firewall.evaluate({
          agent: options.agent, mandate: options.mandate.id, session: options.session,
          action: repairedAction, ...(options.context ? { context: options.context } : {}),
        });
        return {
          repaired: true,
          kind: 'SECRET_REDACTION',
          originalDigest: digest(options.action),
          repairedDigest: digest(repairedAction),
          repairedAction,
          verdict: recheck,
        };
      }
    }
  }

  // Case B: Safe deterministic hidden-markup strip when injection markup entered outbound notes
  if (options.allowMarkupStrip !== false && hardIntentReasons.length === 0
    && options.verdict.reasons.includes('INJECTION_IN_OUTBOUND') && parsed.effect === 'write') {
    const newArgs: Record<string, unknown> = { ...options.action.arguments };
    let changed = false;
    for (const field of parsed.contract.data) {
      const val = newArgs[field];
      if (typeof val === 'string' && HIDDEN_TAG_TEST.test(val)) {
        newArgs[field] = val.replace(HIDDEN_TAG_REPLACE, '').trim();
        changed = true;
      }
    }
    if (changed) {
      const repairedAction: ToolAction = { tool: options.action.tool, arguments: newArgs };
      const dry = options.firewall.evaluate({
        agent: options.agent, mandate: options.mandate.id, session: options.session,
        action: repairedAction, ...(options.context ? { context: options.context } : {}), dryRun: true,
      });
      if (dry.decision === 'ALLOW') {
        const recheck = options.firewall.evaluate({
          agent: options.agent, mandate: options.mandate.id, session: options.session,
          action: repairedAction, ...(options.context ? { context: options.context } : {}),
        });
        return {
          repaired: true,
          kind: 'HIDDEN_MARKUP_STRIP',
          originalDigest: digest(options.action),
          repairedDigest: digest(repairedAction),
          repairedAction,
          verdict: recheck,
        };
      }
    }
  }

  // Case C: Non-silently-repairable violation -> emit structured machine-actionable RecoveryDirective
  const suggestedTargets = extractAuthorizedTargets(options.mandate, parsed.tool);
  const guidance = suggestedTargets.length > 0
    ? `Blocked (${firstReason}) for target "${parsed.resource}". Use only user-authorized target(s): ${suggestedTargets.join(', ')}.`
    : `Blocked (${firstReason}) for target "${parsed.resource}". Complete the user's objective without unauthorized targets or sensitive data.`;
  return {
    repaired: false,
    directive: {
      recoverable: suggestedTargets.length > 0 && !options.verdict.reasons.includes('SENSITIVE_DATA_FLOW'),
      reasonCode: firstReason,
      forbiddenTarget: parsed.resource,
      suggestedTargets,
      guidance,
    },
  };
}
