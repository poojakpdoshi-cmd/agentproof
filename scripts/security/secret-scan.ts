#!/usr/bin/env node
// Repository secret scan built on AgentProof's own DLP engine (src/guard/redact.ts findSecrets).
//
//   node scripts/security/secret-scan.ts                 scan tracked + untracked (not ignored) files
//   node scripts/security/secret-scan.ts --staged        scan only lines added in the staged diff
//   node scripts/security/secret-scan.ts --diff REV      scan only lines added since REV (e.g. HEAD)
//   node scripts/security/secret-scan.ts FILE ...        scan the given files
//   options: --json   --baseline FILE   --update-baseline
//
// Findings are reported as file:line, detector type and a fingerprint (first 16 hex chars of
// SHA-256 over "type:value"). The matched value itself is never printed or stored. Known synthetic
// fixtures are listed by fingerprint in security/secret-scan-baseline.json; anything else fails.
// Exit codes: 0 clean, 1 new findings, 2 usage or git error.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { findSecrets } from '../../src/guard/redact.ts';

export type SecretHit = { file: string; line: number; type: string; fingerprint: string };
export type Baseline = { version: 1; description?: string; fingerprints: Record<string, { type: string; files: string[]; reason?: string }> };

const MAX_FILE = 2 << 20;
export const DEFAULT_BASELINE = 'security/secret-scan-baseline.json';

export const fingerprint = (type: string, value: string) => createHash('sha256').update(`${type}:${value}`).digest('hex').slice(0, 16);

/** Scans one text block; `firstLine` maps block offsets back to file line numbers. */
export function scanText(file: string, text: string, firstLine = 1, lineMap?: number[]): SecretHit[] {
  const starts = [0];
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) starts.push(i + 1);
  const lineAt = (offset: number) => {
    let lo = 0, hi = starts.length - 1;
    while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid] <= offset) lo = mid; else hi = mid - 1; }
    return lineMap ? lineMap[lo] : firstLine + lo;
  };
  return findSecrets(text).map(f => ({ file, line: lineAt(f.start), type: f.type, fingerprint: fingerprint(f.type, text.slice(f.start, f.end)) }));
}

const git = (args: string[], cwd: string) => execFileSync('git', ['-c', 'core.quotePath=false', ...args], { cwd, maxBuffer: 256 << 20 }).toString('utf8');

export function scanFiles(files: string[], cwd: string): SecretHit[] {
  const hits: SecretHit[] = [];
  for (const file of files) {
    const full = resolve(cwd, file);
    let text: string;
    try {
      if (!statSync(full).isFile() || statSync(full).size > MAX_FILE) continue;
      text = readFileSync(full, 'utf8');
    } catch { continue; }
    if (text.includes('\0')) continue; // binary
    // CRLF checkouts (Windows autocrlf) must yield the same fingerprints as LF ones.
    hits.push(...scanText(file.replaceAll('\\', '/'), text.replaceAll('\r\n', '\n')));
  }
  return hits;
}

/** Scans only added lines of a unified diff, grouping consecutive additions so multi-line keys are seen whole. */
export function scanDiff(diff: string): SecretHit[] {
  const hits: SecretHit[] = [];
  let file = '';
  let nextLine = 0;
  let block: string[] = [];
  let blockLines: number[] = [];
  const flush = () => {
    if (block.length && file) hits.push(...scanText(file, block.join('\n'), blockLines[0], blockLines));
    block = []; blockLines = [];
  };
  for (const line of diff.split('\n')) {
    if (line.startsWith('+++ ')) { flush(); file = line === '+++ /dev/null' ? '' : line.slice(4).replace(/\t$/, '').replace(/^"(.*)"$/, '$1').replace(/^b\//, ''); continue; }
    if (line.startsWith('--- ') || line.startsWith('diff --git') || line.startsWith('index ')) { flush(); continue; }
    const hunk = line.match(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
    if (hunk) { flush(); nextLine = Number(hunk[1]); continue; }
    if (line.startsWith('+')) { block.push(line.slice(1)); blockLines.push(nextLine++); continue; }
    flush();
    if (line.startsWith(' ')) nextLine++;
  }
  flush();
  return hits;
}

export function loadBaseline(path: string): Baseline {
  if (!existsSync(path)) return { version: 1, fingerprints: {} };
  const parsed = JSON.parse(readFileSync(path, 'utf8')) as Baseline;
  if (parsed?.version !== 1 || typeof parsed.fingerprints !== 'object' || parsed.fingerprints === null) throw new Error(`invalid baseline file ${path}`);
  return parsed;
}

export function newFindings(hits: SecretHit[], baseline: Baseline): SecretHit[] {
  return hits.filter(h => !Object.hasOwn(baseline.fingerprints, h.fingerprint));
}

function main(): void {
  process.stdout.on('error', (error: NodeJS.ErrnoException) => { if (error.code !== 'EPIPE') throw error; });
  const args = process.argv.slice(2);
  const value = (flag: string) => { const i = args.indexOf(flag); return i >= 0 ? args[i + 1] : undefined; };
  if (args.includes('--help')) {
    process.stdout.write('Usage: node scripts/security/secret-scan.ts [--staged | --diff REV | FILE ...] [--json] [--baseline FILE] [--update-baseline]\n');
    return;
  }
  const cwd = process.cwd();
  const baselinePath = resolve(cwd, value('--baseline') ?? DEFAULT_BASELINE);
  const valued = new Set(['--baseline', '--diff']);
  const positional = args.filter((a, i) => !a.startsWith('--') && !valued.has(args[i - 1] ?? ''));
  let hits: SecretHit[];
  let scope: string;
  try {
    if (args.includes('--staged')) {
      scope = 'staged changes';
      hits = scanDiff(git(['diff', '--cached', '-U0', '--no-color', '--no-ext-diff', '--diff-filter=ACMR'], cwd));
    } else if (value('--diff')) {
      const rev = value('--diff')!;
      if (!/^[A-Za-z0-9._\/~^@{}-]{1,200}$/.test(rev) || rev.startsWith('-')) throw new Error('--diff expects a git revision');
      scope = `changes since ${rev}`;
      hits = scanDiff(git(['diff', rev, '-U0', '--no-color', '--no-ext-diff', '--diff-filter=ACMR'], cwd));
    } else if (positional.length) {
      scope = `${positional.length} file(s)`;
      hits = scanFiles(positional, cwd);
    } else {
      scope = 'tracked and untracked files';
      const files = [...git(['ls-files', '-z'], cwd).split('\0'), ...git(['ls-files', '-z', '--others', '--exclude-standard'], cwd).split('\0')].filter(Boolean);
      hits = scanFiles([...new Set(files)].filter(f => resolve(cwd, f) !== baselinePath), cwd);
    }
  } catch (error) {
    process.stderr.write(`secret-scan: ${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 2;
    return;
  }
  const baseline = loadBaseline(baselinePath);
  if (args.includes('--update-baseline')) {
    const next: Baseline = { version: 1, description: baseline.description ?? 'Fingerprints of synthetic, credential-shaped test fixtures. Values are never stored. Regenerate with: node scripts/security/secret-scan.ts --update-baseline', fingerprints: {} };
    for (const hit of hits) {
      const previous = baseline.fingerprints[hit.fingerprint];
      const entry = next.fingerprints[hit.fingerprint] ??= { type: hit.type, files: [], ...(previous?.reason ? { reason: previous.reason } : {}) };
      if (!entry.files.includes(hit.file)) entry.files.push(hit.file);
    }
    next.fingerprints = Object.fromEntries(Object.entries(next.fingerprints).sort(([a], [b]) => a.localeCompare(b)));
    writeFileSync(baselinePath, JSON.stringify(next, null, 2) + '\n');
    process.stdout.write(`Baseline written: ${Object.keys(next.fingerprints).length} fingerprints from ${hits.length} findings in ${scope}. Review the diff before committing it.\n`);
    return;
  }
  const fresh = newFindings(hits, baseline);
  if (args.includes('--json')) process.stdout.write(JSON.stringify({ scope, findings: hits.length, baselined: hits.length - fresh.length, new: fresh }, null, 2) + '\n');
  else {
    process.stdout.write(`Secret scan (${scope}): ${hits.length} finding(s), ${hits.length - fresh.length} baselined, ${fresh.length} new.\n`);
    for (const hit of fresh) process.stdout.write(`  ${hit.file}:${hit.line}  ${hit.type}  fp=${hit.fingerprint}\n`);
    if (fresh.length) process.stdout.write('\nIf a finding is a real credential: remove it, rotate it, and purge it from history. If it is a synthetic\nfixture, prefer assembling it at runtime (see SECURITY.md); baseline it only as a last resort.\n');
  }
  process.exitCode = fresh.length ? 1 : 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main();
