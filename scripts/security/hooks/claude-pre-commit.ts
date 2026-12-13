#!/usr/bin/env node
// Claude Code PreToolUse hook (matcher: Bash). Before a command that runs `git commit`, scans what the
// commit would contain with the repository secret scanner and blocks the call (exit 2) on any finding
// that is not in security/secret-scan-baseline.json. Values are never echoed, only file:line, type and
// fingerprint. Wired up in .claude/settings.json; also usable by hand:
//   echo '{"tool_name":"Bash","tool_input":{"command":"git commit -m x"}}' | node scripts/security/hooks/claude-pre-commit.ts
// Exit codes follow the hook protocol: 0 allow, 2 block (stderr is shown to Claude), 1 hook error (non-blocking).
import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { DEFAULT_BASELINE, loadBaseline, newFindings, scanDiff, scanFiles, type SecretHit } from '../secret-scan.ts';

const COMMAND_WRAPPERS = new Set(['env', 'command', 'time', 'nohup', 'sudo', 'exec', 'nice']);
// Global git options that take a separate value (`git -C dir commit`).
const GIT_VALUE_OPTIONS = new Set(['-C', '-c', '--git-dir', '--work-tree', '--namespace', '--super-prefix', '--config-env']);

export type CommitIntent = { commits: boolean; trackedChanges: boolean; untrackedFiles: boolean };

/**
 * Finds `git ... commit` in any segment of a shell command, and what else the commit may take in:
 * unstaged tracked changes (commit -a/--all, or a git add in the same command) and untracked files (git add).
 */
export function commitIntent(command: string): CommitIntent {
  let commits = false;
  let trackedChanges = false;
  let untrackedFiles = false;
  for (const segment of command.split(/&&|\|\||[;|\n]/)) {
    const tokens = segment.trim().replace(/^[({]+\s*/, '').split(/\s+/);
    // The command word must be git, after optional VAR=value assignments and wrappers such as env or time.
    let gitAt = 0;
    while (gitAt < tokens.length && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[gitAt]) || COMMAND_WRAPPERS.has(tokens[gitAt]))) gitAt++;
    if (!/(?:^|[\\/])git(?:\.exe)?$/.test(tokens[gitAt] ?? '')) continue;
    let subAt = gitAt + 1;
    while (subAt < tokens.length && tokens[subAt].startsWith('-')) subAt += GIT_VALUE_OPTIONS.has(tokens[subAt]) ? 2 : 1;
    const sub = tokens[subAt];
    if (sub === 'add' || sub === 'stage') { trackedChanges = true; untrackedFiles = true; }
    if (sub !== 'commit') continue;
    commits = true;
    const after = tokens.slice(subAt + 1);
    if (after.some(t => t === '--all' || /^-[A-Za-z]*a[A-Za-z]*$/.test(t))) trackedChanges = true;
  }
  return { commits, trackedChanges: commits && trackedChanges, untrackedFiles: commits && untrackedFiles };
}

const git = (args: string[], cwd: string) => execFileSync('git', ['-c', 'core.quotePath=false', ...args], { cwd, maxBuffer: 256 << 20, stdio: ['ignore', 'pipe', 'pipe'] }).toString('utf8');

export function scanPendingCommit(cwd: string, intent: Pick<CommitIntent, 'trackedChanges' | 'untrackedFiles'>): { root: string; hits: SecretHit[] } {
  const root = git(['rev-parse', '--show-toplevel'], cwd).trim();
  const diffArgs = ['-U0', '--no-color', '--no-ext-diff', '--diff-filter=ACMR'];
  const hits = scanDiff(git(['diff', '--cached', ...diffArgs], root));
  if (intent.trackedChanges) hits.push(...scanDiff(git(['diff', ...diffArgs], root)));
  if (intent.untrackedFiles) {
    const untracked = git(['ls-files', '-z', '--others', '--exclude-standard'], root).split('\0').filter(Boolean);
    hits.push(...scanFiles(untracked.filter(f => resolve(root, f) !== resolve(root, DEFAULT_BASELINE)), root));
  }
  const seen = new Set<string>();
  return { root, hits: hits.filter(h => { const key = `${h.file}:${h.line}:${h.fingerprint}`; return seen.has(key) ? false : (seen.add(key), true); }) };
}

async function main(): Promise<void> {
  let raw = '';
  for await (const chunk of process.stdin) raw += chunk;
  let input: { tool_name?: string; tool_input?: { command?: unknown }; cwd?: string };
  try { input = JSON.parse(raw); } catch { process.stderr.write('claude-pre-commit: hook input is not JSON\n'); process.exitCode = 1; return; }
  const command = input.tool_input?.command;
  if (input.tool_name !== 'Bash' || typeof command !== 'string') return;
  const intent = commitIntent(command);
  if (!intent.commits) return;
  try {
    const { root, hits } = scanPendingCommit(input.cwd ?? process.env.CLAUDE_PROJECT_DIR ?? process.cwd(), intent);
    const fresh = newFindings(hits, loadBaseline(resolve(root, DEFAULT_BASELINE)));
    if (!fresh.length) return;
    process.stderr.write(`Commit blocked by the AgentProof secret scan: ${fresh.length} credential-shaped value(s) in the pending commit.\n`);
    for (const hit of fresh) process.stderr.write(`  ${hit.file}:${hit.line}  ${hit.type}  fp=${hit.fingerprint}\n`);
    process.stderr.write('Remove the value (rotate it if real). For a synthetic test fixture, assemble it at runtime as SECURITY.md asks.\n'
      + 'Only if neither is possible, add it with `node scripts/security/secret-scan.ts --update-baseline` and review that diff.\n');
    process.exitCode = 2;
  } catch (error) {
    process.stderr.write(`claude-pre-commit: scan failed (commit not blocked): ${error instanceof Error ? error.message.split('\n')[0] : String(error)}\n`);
    process.exitCode = 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) await main();
