#!/usr/bin/env node
// Compares benchmark outputs from two trees (e.g. the base commit and a patched commit) while
// ignoring fields that legitimately change from run to run: timings, throughput, memory, dates and
// host details. Any other difference means the change moved detection results.
//
//   node scripts/security/benchmark-diff.ts BASE.json PATCHED.json
//   node scripts/security/benchmark-diff.ts BASE_DIR PATCHED_DIR      compares every *.json present in both
//   options: --ignore REGEX   extra key names to ignore (matched against the last path segment)
//            --json          machine-readable output
//
// Exit codes: 0 identical apart from volatile fields, 1 differences found, 2 usage or read error.
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, join } from 'node:path';
import { pathToFileURL } from 'node:url';

export type Difference = { file: string; path: string; base: unknown; patched: unknown };

// Key names whose values depend on the machine, the clock or scheduling noise.
export const VOLATILE_KEY = /(?:Ms|MiB|Sec|PerSec|Delta|LatencyMs)$|^(?:ms|p50|p90|p95|p99|max|min|mean|median|cpu|rss|heap\w*|node|os|host|platform|arch|date|localDate|generatedAt|measuredAt|start_time|end_time|timestamp|ts|gcExposed|throughput\w*)$/;

const MAX_ITEMS = 1000;

export function diffValues(base: unknown, patched: unknown, ignore: RegExp, file = '', path = '$', out: Difference[] = []): Difference[] {
  if (out.length >= MAX_ITEMS) return out;
  if (Array.isArray(base) && Array.isArray(patched)) {
    if (base.length !== patched.length) out.push({ file, path: `${path}.length`, base: base.length, patched: patched.length });
    const n = Math.min(base.length, patched.length);
    for (let i = 0; i < n; i++) diffValues(base[i], patched[i], ignore, file, `${path}[${i}]`, out);
    return out;
  }
  if (isRecord(base) && isRecord(patched)) {
    const keys = new Set([...Object.keys(base), ...Object.keys(patched)]);
    for (const key of [...keys].sort()) {
      if (ignore.test(key)) continue;
      const child = `${path}.${key}`;
      if (!Object.hasOwn(base, key)) out.push({ file, path: child, base: undefined, patched: patched[key] });
      else if (!Object.hasOwn(patched, key)) out.push({ file, path: child, base: base[key], patched: undefined });
      else diffValues(base[key], patched[key], ignore, file, child, out);
    }
    return out;
  }
  if (!Object.is(base, patched)) out.push({ file, path, base, patched });
  return out;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readJson(file: string): unknown {
  return JSON.parse(readFileSync(file, 'utf8'));
}

export function diffPaths(base: string, patched: string, ignore: RegExp = VOLATILE_KEY): { compared: string[]; onlyInOne: string[]; differences: Difference[] } {
  if (statSync(base).isDirectory() !== statSync(patched).isDirectory()) throw new Error('compare two files or two directories');
  if (!statSync(base).isDirectory()) {
    return { compared: [basename(patched)], onlyInOne: [], differences: diffValues(readJson(base), readJson(patched), ignore, basename(patched)) };
  }
  const list = (dir: string) => new Set(readdirSync(dir).filter(name => name.endsWith('.json')));
  const a = list(base), b = list(patched);
  const compared = [...a].filter(name => b.has(name)).sort();
  const onlyInOne = [...new Set([...a, ...b])].filter(name => !(a.has(name) && b.has(name))).sort();
  const differences: Difference[] = [];
  for (const name of compared) diffValues(readJson(join(base, name)), readJson(join(patched, name)), ignore, name, '$', differences);
  return { compared, onlyInOne, differences };
}

const preview = (value: unknown) => {
  const text = value === undefined ? 'undefined' : JSON.stringify(value);
  return text.length > 120 ? `${text.slice(0, 117)}...` : text;
};

function main(argv: string[]): number {
  const args = [...argv];
  const json = args.includes('--json');
  let ignore = VOLATILE_KEY;
  const at = args.indexOf('--ignore');
  if (at !== -1) {
    const extra = args[at + 1];
    if (!extra) { process.stderr.write('--ignore needs a regular expression\n'); return 2; }
    // The developer running this CLI supplies the pattern on purpose; it only matches JSON key names.
    // nosemgrep: agentproof.regexp-from-unescaped-input
    ignore = new RegExp(`${VOLATILE_KEY.source}|${extra}`);
    args.splice(at, 2);
  }
  const files = args.filter(arg => arg !== '--json');
  if (files.length !== 2 || !files.every(existsSync)) {
    process.stderr.write('Usage: node scripts/security/benchmark-diff.ts BASE PATCHED [--ignore REGEX] [--json]\n');
    return 2;
  }
  let result;
  try { result = diffPaths(files[0], files[1], ignore); } catch (error) {
    process.stderr.write(`benchmark-diff: ${(error as Error).message}\n`);
    return 2;
  }
  if (json) process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  else {
    for (const name of result.onlyInOne) process.stdout.write(`only in one tree: ${name}\n`);
    for (const d of result.differences) process.stdout.write(`${d.file} ${d.path}: ${preview(d.base)} -> ${preview(d.patched)}\n`);
    process.stdout.write(`${result.compared.length} file(s) compared, ${result.differences.length} non-volatile difference(s)${result.differences.length >= MAX_ITEMS ? ' (truncated)' : ''}\n`);
  }
  return result.differences.length > 0 || result.onlyInOne.length > 0 ? 1 : 0;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) process.exitCode = main(process.argv.slice(2));
