#!/usr/bin/env node
// ReDoS audit: finds every regex literal (and `new RegExp('constant')`) in the given TypeScript /
// JavaScript files and probes each one for super-linear backtracking with scripts/security/lib/redos.ts.
//
//   node scripts/security/redos-audit.ts [PATH ...] [--json] [--timeout MS] [--max-length N] [--concurrency N]
//
// PATH defaults to src/. Exit codes: 0 no blow-up found, 1 at least one catastrophic or super-linear
// regex, 2 usage error. "slow" results (linear but expensive at 1 MiB) are reported but do not fail.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { availableParallelism } from 'node:os';
import { join, relative, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import ts from 'typescript';
import { probeRegex } from './lib/redos.ts';
import type { RegexProbeResult } from './lib/redos.ts';

export type RegexSite = { file: string; line: number; source: string; flags: string };
export type DynamicSite = { file: string; line: number; text: string };

const CODE = /\.(?:ts|mts|cts|js|mjs|cjs)$/;

function walkFiles(path: string, out: string[] = []): string[] {
  const stat = statSync(path);
  if (stat.isFile()) { if (CODE.test(path) && !path.endsWith('.d.ts')) out.push(path); return out; }
  for (const entry of readdirSync(path)) {
    if (entry === 'node_modules' || entry === 'dist' || entry.startsWith('.')) continue;
    walkFiles(join(path, entry), out);
  }
  return out;
}

/** Statically extracts regexes from one source file. */
export function extractRegexes(file: string, text: string): { sites: RegexSite[]; dynamic: DynamicSite[] } {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
  const sites: RegexSite[] = [];
  const dynamic: DynamicSite[] = [];
  const lineOf = (node: ts.Node) => sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
  const constant = (node: ts.Expression | undefined): string | undefined =>
    node && (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) ? node.text : undefined;
  const visit = (node: ts.Node): void => {
    if (node.kind === ts.SyntaxKind.RegularExpressionLiteral) {
      const literal = (node as ts.RegularExpressionLiteral).text;
      const end = literal.lastIndexOf('/');
      sites.push({ file, line: lineOf(node), source: literal.slice(1, end), flags: literal.slice(end + 1) });
    } else if ((ts.isNewExpression(node) || ts.isCallExpression(node)) && ts.isIdentifier(node.expression) && node.expression.text === 'RegExp') {
      const source = constant(node.arguments?.[0]);
      const flags = node.arguments && node.arguments.length > 1 ? constant(node.arguments[1]) : '';
      if (source !== undefined && flags !== undefined) sites.push({ file, line: lineOf(node), source, flags });
      else dynamic.push({ file, line: lineOf(node), text: node.getText(sf).slice(0, 120) });
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return { sites, dynamic };
}

async function pool<T, R>(items: T[], size: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(size, items.length) }, async () => {
    while (next < items.length) { const i = next++; out[i] = await fn(items[i]); }
  }));
  return out;
}

export async function auditPaths(paths: string[], options: { timeoutMs?: number; maxLength?: number; concurrency?: number } = {}) {
  const files = paths.flatMap(p => walkFiles(resolve(p)));
  const sites: RegexSite[] = [];
  const dynamic: DynamicSite[] = [];
  for (const file of files) {
    const found = extractRegexes(relative(process.cwd(), file).replaceAll('\\', '/'), readFileSync(file, 'utf8'));
    sites.push(...found.sites);
    dynamic.push(...found.dynamic);
  }
  // Identical patterns are probed once.
  const unique = new Map<string, RegexSite[]>();
  for (const site of sites) {
    const key = `/${site.source}/${site.flags}`;
    unique.set(key, [...(unique.get(key) ?? []), site]);
  }
  const entries = [...unique.values()];
  const results = await pool(entries, options.concurrency ?? Math.max(1, Math.min(4, availableParallelism() - 1)),
    group => probeRegex(group[0].source, group[0].flags, { timeoutMs: options.timeoutMs, maxLength: options.maxLength }));
  const findings = results.map((result, i) => ({ ...result, sites: entries[i].map(s => `${s.file}:${s.line}`) }))
    .filter(r => r.verdict !== 'ok');
  return { files: files.length, regexes: sites.length, unique: entries.length, dynamic, findings };
}

const FAILING: ReadonlySet<RegexProbeResult['verdict']> = new Set(['catastrophic', 'super-linear']);

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const value = (flag: string) => { const i = args.indexOf(flag); return i >= 0 ? args[i + 1] : undefined; };
  const numeric = (flag: string) => { const v = value(flag); if (v === undefined) return undefined; const n = Number(v); if (!Number.isInteger(n) || n <= 0) throw new Error(`${flag} expects a positive integer`); return n; };
  if (args.includes('--help')) {
    process.stdout.write('Usage: node scripts/security/redos-audit.ts [PATH ...] [--json] [--timeout MS] [--max-length N] [--concurrency N]\n');
    return;
  }
  const optionArgs = new Set(['--timeout', '--max-length', '--concurrency']);
  const paths = args.filter((a, i) => !a.startsWith('--') && !optionArgs.has(args[i - 1] ?? ''));
  const report = await auditPaths(paths.length ? paths : ['src'], { timeoutMs: numeric('--timeout'), maxLength: numeric('--max-length'), concurrency: numeric('--concurrency') });
  if (args.includes('--json')) process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  else {
    process.stdout.write(`ReDoS audit: ${report.regexes} regexes (${report.unique} unique) in ${report.files} files; ${report.dynamic.length} dynamic RegExp constructions not probed.\n`);
    for (const f of report.findings) {
      process.stdout.write(`\n[${f.verdict.toUpperCase()}] ${f.sites.join(', ')}\n  /${f.source.length > 160 ? f.source.slice(0, 160) + '…' : f.source}/${f.flags}\n  ${f.detail}\n`);
      if (f.worstInput) process.stdout.write(`  input: ${JSON.stringify(f.worstInput.prefix)} + ${JSON.stringify(f.worstInput.pump)} x N + ${JSON.stringify(f.worstInput.suffix)}\n`);
    }
    for (const d of report.dynamic) process.stdout.write(`\n[DYNAMIC] ${d.file}:${d.line} ${d.text}\n  review manually or probe it with the agentproof-security MCP tool probe_regex_redos\n`);
    if (report.findings.length === 0) process.stdout.write('\nNo super-linear behaviour found with the generated inputs (heuristic, not a proof).\n');
  }
  process.exitCode = report.findings.some(f => FAILING.has(f.verdict)) ? 1 : 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch(error => { process.stderr.write(`redos-audit: ${error instanceof Error ? error.message : String(error)}\n`); process.exitCode = 2; });
}
