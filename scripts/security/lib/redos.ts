// Empirical ReDoS probe for JavaScript regular expressions.
//
// AgentProof's detectors (injection.ts, redact.ts, classification.ts, mcp-sentinel.ts) run regexes
// over attacker-controlled text of up to 1 MiB, so super-linear backtracking is a denial-of-service
// bug. This probe measures how V8's backtracking engine actually behaves on generated adversarial
// inputs: pump strings built from the pattern's own literals and from common delimiter characters,
// followed by a character that forces the match to fail.
//
// It is a heuristic test, not a proof. A clean result means "no blow-up found with these inputs",
// not "linear on every input". Each probe runs in a worker thread with a hard timeout and a heap
// limit, so a catastrophic pattern cannot hang the caller.
import { Worker } from 'node:worker_threads';

export type RegexVerdict = 'ok' | 'slow' | 'super-linear' | 'catastrophic' | 'invalid';

export type RegexProbeResult = {
  source: string;
  flags: string;
  verdict: RegexVerdict;
  detail: string;
  /** Growth exponent between the two largest sizes: ~1 linear, ~2 quadratic. */
  exponent?: number;
  /** Rough time for a 1 MiB input, extrapolated from the largest measured size. */
  estimatedMsAt1MiB?: number;
  worstInput?: { prefix: string; pump: string; suffix: string };
  timings?: Array<{ length: number; ms: number }>;
};

export type ProbeOptions = {
  /** Wall-clock budget for the whole probe; exceeding it means catastrophic backtracking. */
  timeoutMs?: number;
  /** Largest generated input length (characters). */
  maxLength?: number;
};

const ONE_MIB = 1 << 20;
const BASE_PUMPS = ['a', 'A', '0', ' ', '\n', '\t', ' \n', '-', '_', '.', '/', '\\', '@', '=', ':', ';', '<', '>', '#', '*', '|', '!', '&', '$', '(', '[', '%', '"', "'", '+', ',',
  '\u200b', 'a ', 'a.', 'a@', 'a=', '0-', 'aa:'];

/** Literal words in a pattern source, used to steer inputs into the pattern's slow paths. */
export function literalFragments(source: string, limit = 16): string[] {
  const words = source
    .replace(/\\[pPuxk]\{[^}]*\}|\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}|\\[a-zA-Z]/g, ' ')
    .replace(/\[[^\]]*\]|\{\d+(?:,\d*)?\}|\(\?[:=!<]+/g, ' ')
    .match(/[A-Za-z][A-Za-z_-]{1,30}/g) ?? [];
  return [...new Set(words)].slice(0, limit);
}

/** Candidate inputs: prefix + pump repeated to the target length + a mismatching suffix. */
export function candidates(source: string): Array<{ prefix: string; pump: string; suffix: string }> {
  const words = literalFragments(source);
  const prefixes = ['', ...words.slice(0, 10), ...words.slice(0, 4).map(w => w + ' ')];
  const pumps = [...BASE_PUMPS, ...words.map(w => w + ' '), ...words.slice(0, 6).map(w => w + '.'), ...words.slice(0, 6)];
  const out: Array<{ prefix: string; pump: string; suffix: string }> = [];
  for (const prefix of prefixes) for (const pump of pumps) out.push({ prefix, pump, suffix: '\u0000!' });
  return out;
}

// Runs inside the worker. Plain JavaScript (eval worker), so no TypeScript syntax here.
const WORKER_SOURCE = String.raw`
const { parentPort, workerData } = require('node:worker_threads');
const { performance } = require('node:perf_hooks');
const { source, flags, candidates, screenLength, sizes } = workerData;
const re = new RegExp(source, flags.replace(/[gy]/g, ''));
const build = (c, length) => {
  const body = length - c.prefix.length - c.suffix.length;
  return c.prefix + c.pump.repeat(Math.max(1, Math.ceil(body / c.pump.length))).slice(0, Math.max(1, body)) + c.suffix;
};
const time = (input, runs) => {
  let best = Infinity;
  for (let i = 0; i < runs; i++) {
    const t0 = performance.now();
    re.test(input);
    best = Math.min(best, performance.now() - t0);
  }
  return best;
};
// Screen every candidate at a small size, then grow only the slowest few.
const screened = [];
for (let i = 0; i < candidates.length; i++) {
  parentPort.postMessage({ type: 'progress', index: i, length: screenLength });
  screened.push({ index: i, ms: time(build(candidates[i], screenLength), 2) });
}
screened.sort((a, b) => b.ms - a.ms);
const results = [];
for (const { index } of screened.slice(0, 5)) {
  const timings = [];
  for (const length of sizes) {
    parentPort.postMessage({ type: 'progress', index, length, timings });
    timings.push({ length, ms: time(build(candidates[index], length), length <= 24000 ? 3 : 1) });
  }
  results.push({ index, timings });
}
parentPort.postMessage({ type: 'done', results });
`;

export function probeRegex(source: string, flags = '', options: ProbeOptions = {}): Promise<RegexProbeResult> {
  const timeoutMs = options.timeoutMs ?? 5000;
  const maxLength = Math.min(Math.max(options.maxLength ?? 96_000, 4_000), ONE_MIB);
  const sizes = [maxLength / 16, maxLength / 4, maxLength].map(Math.round);
  // Compiling (not matching) an arbitrary pattern only checks its syntax; matching happens in the bounded worker.
  // nosemgrep: agentproof.regexp-from-unescaped-input
  try { new RegExp(source, flags); } catch (error) {
    return Promise.resolve({ source, flags, verdict: 'invalid', detail: error instanceof Error ? error.message : String(error) });
  }
  const list = candidates(source);
  return new Promise(resolvePromise => {
    let last: { index: number; length: number; timings?: Array<{ length: number; ms: number }> } | undefined;
    let settled = false;
    const worker = new Worker(WORKER_SOURCE, {
      eval: true,
      workerData: { source, flags, candidates: list, screenLength: 3000, sizes },
      resourceLimits: { maxOldGenerationSizeMb: 256, maxYoungGenerationSizeMb: 64 },
    });
    const finish = (result: RegexProbeResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      void worker.terminate();
      resolvePromise(result);
    };
    const timer = setTimeout(() => {
      const worst = last ? list[last.index] : undefined;
      const timings = last?.timings?.map(t => ({ length: t.length, ms: Math.round(t.ms * 1000) / 1000 }));
      // Blowing the budget on the small screening input means exponential backtracking; blowing it
      // only once inputs grow means a polynomial (usually quadratic) blow-up.
      const reached = last?.length ?? 3000;
      const exponential = reached <= 3000;
      finish({ source, flags, verdict: exponential ? 'catastrophic' : 'super-linear',
        detail: exponential
          ? `probe exceeded ${timeoutMs} ms on a ${reached}-char input: exponential backtracking`
          : `probe exceeded ${timeoutMs} ms once input grew to ${reached} chars: polynomial (likely quadratic) backtracking`,
        ...(worst ? { worstInput: worst } : {}), ...(timings?.length ? { timings } : {}) });
    }, timeoutMs);
    worker.on('message', (message: { type: string; index?: number; length?: number; timings?: Array<{ length: number; ms: number }>; results?: Array<{ index: number; timings: Array<{ length: number; ms: number }> }> }) => {
      if (message.type === 'progress') { last = { index: message.index!, length: message.length!, timings: message.timings }; return; }
      if (message.type !== 'done') return;
      finish(assess(source, flags, list, message.results!));
    });
    worker.on('error', error => finish({ source, flags, verdict: 'invalid', detail: `probe failed: ${error.message}` }));
    worker.on('exit', code => { if (!settled) finish({ source, flags, verdict: 'invalid', detail: `probe worker exited with code ${code}` }); });
  });
}

function assess(source: string, flags: string, list: ReturnType<typeof candidates>, results: Array<{ index: number; timings: Array<{ length: number; ms: number }> }>): RegexProbeResult {
  let worst: RegexProbeResult | undefined;
  for (const { index, timings } of results) {
    const [, mid, big] = timings;
    // Sub-millisecond timings are dominated by noise; clamp before taking the ratio.
    const exponent = Math.log(Math.max(big.ms, 0.05) / Math.max(mid.ms, 0.05)) / Math.log(big.length / mid.length);
    // Only trust the exponent when timings are large enough to rise above timer and GC noise.
    const superLinear = exponent >= 1.5 && big.ms >= 5;
    const estimatedMsAt1MiB = big.ms * Math.pow(ONE_MIB / big.length, superLinear ? exponent : 1);
    let verdict: RegexVerdict = 'ok';
    let detail = `linear-looking: ${big.ms.toFixed(2)} ms at ${big.length} chars`;
    if (superLinear) {
      verdict = 'super-linear';
      detail = `time grows ~n^${exponent.toFixed(1)}: ${mid.ms.toFixed(1)} ms -> ${big.ms.toFixed(1)} ms for ${mid.length} -> ${big.length} chars (~${Math.round(estimatedMsAt1MiB)} ms at 1 MiB)`;
    } else if (estimatedMsAt1MiB >= 1000) {
      verdict = 'slow';
      detail = `~${Math.round(estimatedMsAt1MiB)} ms extrapolated at 1 MiB (${big.ms.toFixed(1)} ms at ${big.length} chars)`;
    }
    const result: RegexProbeResult = { source, flags, verdict, detail, exponent: Math.round(exponent * 100) / 100,
      estimatedMsAt1MiB: Math.round(estimatedMsAt1MiB), worstInput: list[index], timings: timings.map(t => ({ length: t.length, ms: Math.round(t.ms * 1000) / 1000 })) };
    const rank = (r: RegexProbeResult) => ['ok', 'slow', 'super-linear'].indexOf(r.verdict) * 1e9 + (r.estimatedMsAt1MiB ?? 0);
    if (!worst || rank(result) > rank(worst)) worst = result;
  }
  return worst ?? { source, flags, verdict: 'ok', detail: 'no candidates' };
}
