import { randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import { BUILTIN_CONTRACTS } from '../guard/contracts.ts';
import type { Contract } from '../guard/contracts.ts';
import type { Executor, ToolAction } from '../guard/firewall.ts';

export type SandboxLimits = Readonly<{
  timeoutMs: number;
  memoryMiB: number;
  cpus: number;
  pids: number;
  outputBytes: number;
  tmpfsMiB: number;
}>;

export type SandboxResult = Readonly<{ exitCode: number; stdout: string; stderr: string; durationMs: number }>;
export type SandboxErrorCode = 'ISOLATION_UNAVAILABLE' | 'INVALID_SANDBOX_REQUEST' | 'SANDBOX_TIMEOUT' | 'OUTPUT_LIMIT' | 'SANDBOX_FAILED';

export class SandboxError extends Error {
  readonly code: SandboxErrorCode;
  readonly details?: unknown;
  constructor(code: SandboxErrorCode, message: string, details?: unknown) {
    super(message);
    this.name = 'SandboxError';
    this.code = code;
    this.details = details;
  }
}

const DEFAULT_LIMITS: SandboxLimits = Object.freeze({ timeoutMs: 5_000, memoryMiB: 128, cpus: 0.5, pids: 64, outputBytes: 1 << 20, tmpfsMiB: 16 });
const IMAGE = /^[a-z0-9][a-z0-9._/:@-]*@sha256:[a-f0-9]{64}$/;

function validateLimits(input: Partial<SandboxLimits> = {}): SandboxLimits {
  const value = { ...DEFAULT_LIMITS, ...input };
  if (!Number.isSafeInteger(value.timeoutMs) || value.timeoutMs < 50 || value.timeoutMs > 120_000
    || !Number.isSafeInteger(value.memoryMiB) || value.memoryMiB < 16 || value.memoryMiB > 4096
    || typeof value.cpus !== 'number' || !Number.isFinite(value.cpus) || value.cpus < 0.1 || value.cpus > 4
    || !Number.isSafeInteger(value.pids) || value.pids < 8 || value.pids > 512
    || !Number.isSafeInteger(value.outputBytes) || value.outputBytes < 1024 || value.outputBytes > (16 << 20)
    || !Number.isSafeInteger(value.tmpfsMiB) || value.tmpfsMiB < 1 || value.tmpfsMiB > 256) throw new SandboxError('INVALID_SANDBOX_REQUEST', 'Invalid sandbox limits');
  return Object.freeze(value);
}

function validateArgv(argv: readonly string[]): string[] {
  if (!Array.isArray(argv) || argv.length === 0 || argv.length > 128 || argv.some(arg => typeof arg !== 'string' || arg.length > 16_384 || /\0/.test(arg))) {
    throw new SandboxError('INVALID_SANDBOX_REQUEST', 'Invalid command arguments');
  }
  return [...argv];
}

export function dockerRunArgs(image: string, containerName: string, argv: readonly string[], limitsInput: Partial<SandboxLimits> = {}): string[] {
  if (!IMAGE.test(image) || !/^agentproof-[a-f0-9-]{36}$/.test(containerName)) throw new SandboxError('INVALID_SANDBOX_REQUEST', 'Pinned image digest required');
  const limits = validateLimits(limitsInput);
  const command = validateArgv(argv);
  return [
    'run', '--rm', '--pull=never', `--name=${containerName}`, '--network=none', '--ipc=none', '--read-only', '--cap-drop=ALL',
    '--security-opt=no-new-privileges:true', `--pids-limit=${limits.pids}`, `--memory=${limits.memoryMiB}m`,
    `--memory-swap=${limits.memoryMiB}m`, `--cpus=${limits.cpus}`, '--user=65532:65532', '--hostname=agentproof',
    '--workdir=/tmp', `--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=${limits.tmpfsMiB}m`, '--ulimit=nofile=64:64',
    '--env=HOME=/tmp', '--env=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', '--stop-timeout=1',
    image, ...command,
  ];
}

type ProcessResult = { code: number | null; stdout: string; stderr: string; timedOut: boolean; overflow: boolean; error?: Error };

function execute(binary: string, args: readonly string[], options: { input?: string; timeoutMs: number; outputBytes: number; onLimit?: () => void }): Promise<ProcessResult> {
  return new Promise(resolve => {
    let stdout = '', stderr = '', timedOut = false, overflow = false, settled = false;
    const env: Record<string, string> = { PATH: process.env.PATH ?? '' };
    if (process.env.SystemRoot) env.SystemRoot = process.env.SystemRoot;
    if (process.env.DOCKER_HOST) env.DOCKER_HOST = process.env.DOCKER_HOST;
    const child = spawn(binary, args, { shell: false, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'], env });
    const finish = (result: Omit<ProcessResult, 'stdout' | 'stderr' | 'timedOut' | 'overflow'>) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ ...result, stdout, stderr, timedOut, overflow });
    };
    const add = (which: 'stdout' | 'stderr', chunk: Buffer) => {
      if (overflow) return;
      const next = (which === 'stdout' ? stdout : stderr) + chunk.toString('utf8');
      if (Buffer.byteLength(stdout) + Buffer.byteLength(stderr) + chunk.length > options.outputBytes) {
        overflow = true; options.onLimit?.(); child.kill(); return;
      }
      if (which === 'stdout') stdout = next; else stderr = next;
    };
    child.stdout.on('data', chunk => add('stdout', chunk));
    child.stderr.on('data', chunk => add('stderr', chunk));
    child.on('error', error => finish({ code: null, error }));
    child.on('close', code => finish({ code }));
    const timer = setTimeout(() => { timedOut = true; options.onLimit?.(); child.kill(); }, options.timeoutMs);
    if (options.input !== undefined) child.stdin.end(options.input); else child.stdin.end();
  });
}

/** Docker is the only backend. There is deliberately no host-process fallback. */
export class DockerSandbox {
  readonly image: string;
  readonly limits: SandboxLimits;
  readonly binary: string;
  #probeMaxAgeMs: number;
  #lastProbe = 0;
  #available = false;

  constructor(options: { image: string; limits?: Partial<SandboxLimits>; binary?: string; probeMaxAgeMs?: number }) {
    if (!IMAGE.test(options.image)) throw new SandboxError('INVALID_SANDBOX_REQUEST', 'Image must include a sha256 digest');
    this.image = options.image;
    this.limits = validateLimits(options.limits);
    this.binary = options.binary ?? 'docker';
    this.#probeMaxAgeMs = options.probeMaxAgeMs ?? 30_000;
  }

  async probe(): Promise<boolean> {
    const result = await execute(this.binary, ['version', '--format', '{{.Server.Version}}'], { timeoutMs: 3_000, outputBytes: 4096 });
    this.#lastProbe = Date.now();
    this.#available = !result.error && result.code === 0 && result.stdout.trim().length > 0;
    return this.#available;
  }

  async #kill(name: string): Promise<void> {
    await execute(this.binary, ['kill', name], { timeoutMs: 2_000, outputBytes: 4096 });
  }

  async run(request: { argv: readonly string[]; stdin?: string }): Promise<SandboxResult> {
    const argv = validateArgv(request.argv);
    if (request.stdin !== undefined && (typeof request.stdin !== 'string' || Buffer.byteLength(request.stdin) > (1 << 20))) {
      throw new SandboxError('INVALID_SANDBOX_REQUEST', 'Sandbox input is too large');
    }
    if ((Date.now() - this.#lastProbe > this.#probeMaxAgeMs && !(await this.probe())) || !this.#available) {
      throw new SandboxError('ISOLATION_UNAVAILABLE', 'Docker isolation is unavailable');
    }
    const name = `agentproof-${randomUUID()}`;
    const started = performance.now();
    const result = await execute(this.binary, dockerRunArgs(this.image, name, argv, this.limits), {
      input: request.stdin, timeoutMs: this.limits.timeoutMs, outputBytes: this.limits.outputBytes,
      onLimit: () => { void this.#kill(name); },
    });
    if (result.timedOut) { await this.#kill(name); throw new SandboxError('SANDBOX_TIMEOUT', 'Sandbox execution timed out'); }
    if (result.overflow) { await this.#kill(name); throw new SandboxError('OUTPUT_LIMIT', 'Sandbox output limit exceeded'); }
    if (result.error || result.code === null) throw new SandboxError('ISOLATION_UNAVAILABLE', 'Docker isolation could not start');
    if (result.code !== 0) throw new SandboxError('SANDBOX_FAILED', 'Sandbox command failed', { exitCode: result.code, stderr: result.stderr.slice(0, 1024) });
    return Object.freeze({ exitCode: result.code, stdout: result.stdout, stderr: result.stderr,
      durationMs: Math.round((performance.now() - started) * 1000) / 1000 });
  }
}

/** Firewall executor that routes execute-effect tools exclusively through DockerSandbox. */
export class DockerSandboxExecutor implements Executor {
  readonly name = 'docker-sandbox';
  #sandbox: DockerSandbox;
  #contracts: Record<string, Contract>;
  constructor(sandbox: DockerSandbox, contracts: Record<string, Contract> = BUILTIN_CONTRACTS) {
    this.#sandbox = sandbox;
    this.#contracts = contracts;
  }
  async execute(action: ToolAction): Promise<unknown> {
    const contract = Object.hasOwn(this.#contracts, action.tool) ? this.#contracts[action.tool] : undefined;
    if (!contract || contract.effect !== 'execute' || typeof action.arguments[contract.resource.arg] !== 'string') {
      throw new SandboxError('INVALID_SANDBOX_REQUEST', 'Unsupported or malformed execute tool');
    }
    const result = await this.#sandbox.run({ argv: ['/bin/sh', '-lc', action.arguments[contract.resource.arg] as string] });
    return { content: [{ type: 'text', text: result.stdout }], stderr: result.stderr, exitCode: result.exitCode };
  }
}
