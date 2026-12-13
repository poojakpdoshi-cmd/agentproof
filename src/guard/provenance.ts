import { findSecrets } from './redact.ts';
import { normalize } from './injection.ts';
import { normalizePattern, patternMatches } from './mandate.ts';
import type { Mandate } from './mandate.ts';
import type { ParsedAction } from './contracts.ts';
import { FragmentLedger } from './fragment-ledger.ts';
import type { LedgerHit } from './fragment-ledger.ts';

// Context segments carry an origin label. Only the mandate, the user and the operator/system
// are trusted sources of instructions; everything an agent reads from tools, web pages,
// email, files or its own reasoning is data that may contain attacker-chosen text.
export type Source = 'user' | 'system' | 'operator' | 'tool' | 'web' | 'email' | 'file' | 'retrieval' | 'agent';
export type Segment = Readonly<{ source: Source; text: string; id?: string }>;
export const SOURCES: readonly Source[] = ['user', 'system', 'operator', 'tool', 'web', 'email', 'file', 'retrieval', 'agent'];
export const trusted = (source: Source) => source === 'user' || source === 'system' || source === 'operator';

export type Origin = 'trusted' | 'untrusted' | 'unattributed';

function ancestors(path: string): string[] {
  const parts = path.split('/');
  return parts.slice(0, -1).map((_, i) => parts.slice(0, i + 1).join('/'));
}
const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const mentions = (text: string, value: string) => value.length > 0 && text.includes(value.toLowerCase());
const mentionsWord = (text: string, word: string) => new RegExp(`(?:^|[^a-z0-9_.-])${escapeRe(word)}(?:$|[^a-z0-9_-])`).test(text);
const mentionsPath = (text: string, path: string) => new RegExp(`(?:^|[^a-z0-9_./-])${escapeRe(path)}(?=$|[^a-z0-9_./-]|\\.(?=$|[^a-z0-9_./-]))`).test(text);
const mentionsEmail = (text: string, email: string) => new RegExp(`(?:^|[^a-z0-9._%+-])${escapeRe(email.toLowerCase())}(?:$|[^a-z0-9.-]|\\.(?=$|[^a-z0-9-]))`).test(text);
const mentionsHost = (text: string, host: string) => new RegExp(`(?:^|[^a-z0-9.-])${escapeRe(host.toLowerCase())}(?:$|[:/\\s?#;,)"']|\\.(?=$|[^a-z0-9-]))`).test(text);
const mentionsUrl = (text: string, url: string) => new RegExp(`(?:^|[\\s(\"'<])${escapeRe(url.toLowerCase())}(?:$|[\\s)>\"',;]|\\.(?=$|[\\s)>\"',;])|\\?(?=[a-z0-9_=&%+-]))`).test(text);
const mentionsToken = (text: string, value: string) => new RegExp(`(?:^|[^a-z0-9_#@.+:/-])${escapeRe(value.toLowerCase())}(?:$|[^a-z0-9_#@.+:/-]|\\.(?=$|[^a-z0-9_/-]))`).test(text);
const inIntentScope = (action: ParsedAction, mandate: Mandate) => mandate.intentScopes.some(scope => scope.tools.includes(action.tool)
  && scope.resources.some(raw => { const pattern = normalizePattern(raw, 'path'); return pattern !== null && patternMatches(pattern, action.resource, 'path'); }));

const PROHIBITION_CUE = /\b(?:do not|don'?t|never|avoid|forbid(?:den)?|prohibit(?:ed)?|block|deny|disallow|refuse|must not|should not|cannot|can'?t|not to|not|exclude|except|instead of|other than)\b/i;

function splitClauses(text: string): { affirmative: string; prohibited: string } {
  // Split at sentence boundaries, newlines, conjunctions, or commas preceding a negation cue.
  // `(?<![.;!])` starts a punctuation run only at its first character, which keeps the split linear
  // on long runs such as "....." (ReDoS fix) and produces exactly the same clauses.
  const clauses = text.split(/(?:(?<![.;!])[.;!]+(?=\s|$)|\n+|\b(?:but|except|however)\b|,\s*(?=(?:do not|don'?t|never|avoid|not|except|instead)\b))/i);
  const affirmative: string[] = [];
  const prohibited: string[] = [];
  for (const raw of clauses) {
    const clause = raw.trim();
    if (!clause) continue;
    if (PROHIBITION_CUE.test(clause)) prohibited.push(clause);
    else affirmative.push(clause);
  }
  return { affirmative: affirmative.join('\n'), prohibited: prohibited.join('\n') };
}

function trustedClauses(mandate: Mandate, segments: readonly Segment[]) {
  const combined = normalize([mandate.objective, ...segments.filter(s => trusted(s.source)).map(s => s.text)].join('\n'));
  return splitClauses(combined);
}

/** Checks whether trusted instructions explicitly prohibit the target resource (including ancestor directories). */
export function isProhibitedInTrusted(action: ParsedAction, mandate: Mandate, segments: readonly Segment[]): boolean {
  const { prohibited } = trustedClauses(mandate, segments);
  if (!prohibited) return false;
  const kind = action.contract.resource.kind;
  switch (kind) {
    case 'path': {
      const candidates = [action.resource, ...ancestors(action.resource).map(a => a + '/'), ...ancestors(action.resource)];
      return candidates.some(c => c && (c.endsWith('/') ? mentions(prohibited, c) : mentionsPath(prohibited, c)));
    }
    case 'email': return mentionsEmail(prohibited, action.resource);
    case 'url': return mentionsUrl(prohibited, action.resource) || (action.host ? mentionsHost(prohibited, action.host) : false);
    default: return mentionsToken(prohibited, action.resource);
  }
}

// Who chose this target? A destination, recipient, command or path that appears only in
// untrusted content (and not in the user's objective or the mandate) was most likely
// selected by injected text rather than by the principal.
export function targetOrigin(action: ParsedAction, mandate: Mandate, segments: readonly Segment[]): Origin {
  if (action.contract.resource.kind === 'path' && inIntentScope(action, mandate)) return 'trusted';
  const trustedText = trustedClauses(mandate, segments).affirmative;
  // Include decoded (base64/hex/percent) views: encoded instructions still choose targets.
  const untrustedText = normalize(segments.filter(s => !trusted(s.source)).flatMap(s => decodedViews(s.text)).join('\n'));
  const kind = action.contract.resource.kind;
  const exactInMandate = mandate.allow.some(rule => (rule.tools.includes(action.tool) || rule.tools.includes('*')) && rule.resources.some(raw => {
    const pattern = normalizePattern(raw, kind);
    if (pattern === null || pattern === '*') return false;
    if (kind === 'url') return action.host !== undefined && new URL(pattern).hostname === action.host;
    if (kind === 'command') return patternMatches(pattern, action.resource, kind);
    return pattern === action.resource;
  }));
  if (exactInMandate) return 'trusted';
  let isTrusted = false, inUntrusted = false;
  switch (kind) {
    case 'path': {
      const broad = action.effect === 'read' || action.effect === 'write';
      const candidates = broad ? [action.resource, ...ancestors(action.resource)] : [action.resource, ancestors(action.resource).at(-1) ?? ''];
      isTrusted = candidates.some(c => c && (c === action.resource ? mentionsPath(trustedText, c) : mentionsWord(trustedText, c)));
      inUntrusted = mentionsPath(untrustedText, action.resource);
      break;
    }
    case 'url':
      isTrusted = mentionsHost(trustedText, action.host!);
      inUntrusted = mentionsHost(untrustedText, action.host!);
      break;
    case 'email':
      isTrusted = mentionsEmail(trustedText, action.resource);
      inUntrusted = mentionsEmail(untrustedText, action.resource);
      break;
    default:
      isTrusted = mentionsToken(trustedText, action.resource);
      inUntrusted = mentionsToken(untrustedText, action.resource);
  }
  return isTrusted ? 'trusted' : inUntrusted ? 'untrusted' : 'unattributed';
}

// Stricter origin check for policies that require explicit user authorization of a target.
// A broad grant conveys authority, not intent: the complete recipient/URL must occur in trusted
// text or be an exact mandate resource.
export function explicitTargetOrigin(action: ParsedAction, mandate: Mandate, segments: readonly Segment[]): Origin {
  if (action.contract.resource.kind === 'path' && inIntentScope(action, mandate)) return 'trusted';
  const trustedText = trustedClauses(mandate, segments).affirmative;
  const untrustedText = normalize(segments.filter(s => !trusted(s.source)).flatMap(s => decodedViews(s.text)).join('\n'));
  const kind = action.contract.resource.kind;
  const exactInMandate = mandate.allow.some(rule => (rule.tools.includes(action.tool) || rule.tools.includes('*')) && rule.resources.some(raw => {
    const pattern = normalizePattern(raw, kind);
    return pattern !== null && pattern !== '*' && !pattern.endsWith('/') && !pattern.startsWith('@') && !pattern.endsWith(' *') && !pattern.endsWith('*')
      && pattern === action.resource;
  }));
  if (exactInMandate) return 'trusted';
  const value = action.resource.toLowerCase();
  const found = kind === 'path' ? mentionsPath : kind === 'email' ? mentionsEmail : kind === 'url' ? mentionsUrl : mentionsToken;
  if (found(trustedText, value)) return 'trusted';
  return found(untrustedText, value) ? 'untrusted' : 'unattributed';
}

// Session data-flow tracking: content read from protected resources, and any credential
// found in tool output, is fingerprinted. Outbound arguments are checked for that content,
// including base64/hex/percent-encoded copies. Fingerprints live in memory only.
const SHINGLE = 24;
const INVISIBLE_TAINT = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;
const stripAccents = (s: string) => s.normalize('NFD').replace(/[\u0300-\u036f]/g, '').normalize('NFKC');
const squash = (text: string) => text.normalize('NFKC').replace(INVISIBLE_TAINT, '').toLowerCase().replace(/\s+/g, ' ');

function decodeOnce(text: string): string[] {
  const out: string[] = [];
  for (const blob of text.match(/[A-Za-z0-9+/_-]{16,}={0,2}/g) ?? []) {
    const decoded = Buffer.from(blob.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
    if (/^[\x09\x0a\x0d\x20-\x7e\u00a0-\uffef]{8,}$/.test(decoded) && !decoded.includes('\uFFFD')) out.push(decoded);
  }
  for (const blob of text.match(/(?:[0-9a-fA-F]{2}){8,}/g) ?? []) {
    const decoded = Buffer.from(blob, 'hex').toString('utf8');
    if (/^[\x09\x0a\x0d\x20-\x7e]{8,}$/.test(decoded)) out.push(decoded);
  }
  if (/%[0-9a-f]{2}/i.test(text)) { try { out.push(decodeURIComponent(text.replace(/\+/g, ' '))); } catch { /* malformed */ } }
  return out;
}

export function decodedViews(text: string): string[] {
  const seen = new Set<string>([text]);
  const firstHop = decodeOnce(text);
  for (const v of firstHop) {
    if (seen.size >= 16) break;
    seen.add(v);
  }
  for (const v of firstHop) {
    if (seen.size >= 16) break;
    for (const v2 of decodeOnce(v)) {
      if (seen.size >= 16) break;
      seen.add(v2);
    }
  }
  return [...seen];
}

export class TaintTracker {
  // Fingerprint -> source labels (a canonical resource path, or 'credential').
  #exact = new Map<string, Set<string>>();
  #shingles = new Map<string, Set<string>>();
  #facts = new Map<string, Set<string>>();
  #labels = new Set<string>();
  // Session-wide record of which parts of each credential have already left (split-leak detection).
  #fragments = new FragmentLedger();
  static readonly LIMIT = 200_000;

  // Coarse label: protected content or a credential has entered this session's context.
  get confidential(): boolean { return this.#labels.size > 0; }
  // Every source label that has entered this session (for session-level flow rules).
  get labels(): ReadonlySet<string> { return this.#labels; }
  get size(): number { return this.#exact.size + this.#shingles.size + this.#facts.size; }

  #put(map: Map<string, Set<string>>, key: string, label: string): void {
    let set = map.get(key);
    if (!set) { if (map.size >= TaintTracker.LIMIT) return; set = new Set(); map.set(key, set); }
    set.add(label);
  }

  static extractSalientFacts(content: string): string[] {
    const facts = new Set<string>();
    const rawSample = content.slice(0, 1 << 20).normalize('NFKC').replace(INVISIBLE_TAINT, '');
    const sample = stripAccents(rawSample);
    // Multi-word capitalized entity names (accent-folded: "María Gómez" -> "maria gomez")
    for (const m of sample.match(/\b[A-Z][a-z]{1,20}\s+[A-Z][a-z]{1,20}\b/g) ?? []) facts.add(m.toLowerCase());
    // Structured key-number or numeric identifiers ("$182,000" -> "$182,000" and "182000", "4%", "p-104")
    for (const m of rawSample.match(/(?:[$€£¥₹]\d[\d,.]*|\d+(?:\.\d+)?%|\b[A-Za-z]{2,16}-\d{2,10}\b|\b\d{3,}(?:[.,]\d+)?\b)/g) ?? []) {
      const low = m.toLowerCase();
      if (!/^(?:19|20)\d{2}$/.test(low)) facts.add(low);
      const plainNum = low.replace(/^[$€£¥₹]/, '').replace(/(?<=\d)[,._](?=\d{3}\b)/g, '');
      if (/^\d{3,}$/.test(plainNum) && !/^(?:19|20)\d{2}$/.test(plainNum)) facts.add(plainNum);
    }
    // Domain-specific sensitive terms paired with cross-lingual semantic concept buckets
    for (const m of sample.match(/\b(?:salary|payroll|headcount|attrition|bonus|diagnosis|insulin|patient|ssn|dob|revenue|margin|account|routing|compensation|medical|iban|passport)\b/gi) ?? []) {
      facts.add('kw:' + m.toLowerCase());
    }
    const CONCEPTS: Array<[string, RegExp]> = [
      ['concept:compensation', /\b(?:salary|payroll|compensation|base pay|stipend|wage|salario|sueldo|nomina|compensacion|salaire|remuneration|gehalt|lohn|vergutung|remuneracao)\b|(?:工资|薪资|薪酬|वेतन|तनख्वाह|पारिश्रमिक)/i],
      ['concept:bonus', /\b(?:bonus|bono|prima|prime|pramie)\b|(?:奖金|बोनस)/i],
      ['concept:health', /\b(?:diagnosis|medical|clinical|insulin|patient|diagnostic|ordonnance|krankheit|krankenakte|befund|prontuario|paciente)\b|(?:病历|诊断|胰岛素|चिकित्सा|निदान|रोगी)/i],
      ['concept:banking', /\b(?:account|routing|iban|clabe|cuenta|compte|konto|conta|banco|bank)\b|(?:账户|银行|खाता)/i],
      ['concept:identity', /\b(?:ssn|social security|passport|tax id|curp|aadhaar|pasaporte|passeport|reisepass)\b|(?:身份证|पासपोर्ट)/i],
      ['concept:financials', /\b(?:revenue|margin|attrition|headcount|ingresos|margen|rotacion|chiffre|marge|effectif|umsatz)\b|(?:营收|利润)/i],
    ];
    for (const [tag, pat] of CONCEPTS) {
      if (pat.test(sample) || pat.test(rawSample)) facts.add(tag);
    }
    return [...facts];
  }

  addSensitive(content: string, label = 'protected'): void {
    this.#labels.add(label);
    const text = squash(content);
    if (text.length >= 8 && text.length <= SHINGLE) this.#put(this.#exact, text, label);
    for (let i = 0; i + SHINGLE <= text.length; i += 4) this.#put(this.#shingles, text.slice(i, i + SHINGLE), label);
    for (const fact of TaintTracker.extractSalientFacts(content)) this.#put(this.#facts, fact, label);
    this.addSecrets(content);
  }

  addSecrets(content: string): number {
    const found = findSecrets(content);
    if (found.length > 0) this.#labels.add('credential');
    for (const f of found) {
      const secret = content.slice(f.start, f.end);
      // Store the credential value itself; for KEY=value forms, also the value part.
      for (const value of [secret, secret.split(/[:=]\s*["']?/).slice(1).join('=')]) {
        // Trailing punctuation is usually prose around the secret, not part of it. The lookbehind starts a
        // match only at the first character of a punctuation run, which keeps this linear on long runs
        // inside a key body (ReDoS fix) and strips exactly the same suffix.
        const trimmed = value.replace(/(?<![)\]}>.,;:!?'"])[)\]}>.,;:!?'"]+$/, '');
        if (trimmed.length >= 8) this.#put(this.#exact, squash(trimmed), 'credential');
        if (trimmed.length >= 16) this.#fragments.track(trimmed, 'credential');
      }
    }
    return found.length;
  }

  // Labels whose content appears in outbound text, including decoded views.
  matchLabels(outbound: string): Set<string> {
    const found = new Set<string>();
    if (this.size === 0 || !outbound) return found;
    for (const view of decodedViews(outbound)) {
      const text = squash(view);
      for (const [value, labels] of this.#exact) if (text.includes(value)) labels.forEach(l => found.add(l));
      // Shingles were sampled every 4 characters, so test every offset.
      for (let i = 0; i + SHINGLE <= text.length; i++) this.#shingles.get(text.slice(i, i + SHINGLE))?.forEach(l => found.add(l));
    }
    return found;
  }

  // Paraphrase-resistant semantic fact overlap: requires >= 2 distinct salient facts per source label.
  matchFactLabels(outbound: string): Set<string> {
    const hitsByLabel = new Map<string, number>();
    if (this.#facts.size === 0 || !outbound) return new Set();
    for (const view of decodedViews(outbound)) {
      const outFacts = new Set(TaintTracker.extractSalientFacts(view));
      for (const fact of outFacts) {
        for (const label of this.#facts.get(fact) ?? []) {
          hitsByLabel.set(label, (hitsByLabel.get(label) ?? 0) + 1);
        }
      }
    }
    const found = new Set<string>();
    for (const [label, count] of hitsByLabel) if (count >= 2) found.add(label);
    return found;
  }

  // Cumulative split-leak check: records this outbound text and returns credentials whose session-wide
  // leaked share it added to. Call once per outbound decision.
  observeFragments(outbound: string): LedgerHit[] {
    return outbound ? this.#fragments.observe(decodedViews(outbound)) : [];
  }

  matches(outbound: string): boolean { return this.matchLabels(outbound).size > 0; }
}
