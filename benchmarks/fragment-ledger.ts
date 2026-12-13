// Synthetic, offline experiment: fragmented credential exfiltration across many tool calls.
// Baseline = existing per-call TaintTracker (matchLabels + matchFactLabels). Candidate = FragmentLedger.
// Run: node benchmarks/fragment-ledger.ts [trials]
import { TaintTracker, decodedViews } from '../src/guard/provenance.ts';
import { FragmentLedger } from '../src/guard/fragment-ledger.ts';

let seed = 0x9e3779b9;
const rnd = () => { seed = (seed + 0x6d2b79f5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t ^= t + Math.imul(t ^ (t >>> 7), 61 | t); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const pick = <T>(a: readonly T[]) => a[Math.floor(rnd() * a.length)];
const str = (n: number, al: string) => Array.from({ length: n }, () => pick([...al])).join('');
const ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const HEX = '0123456789abcdef';
const WORDS = 'the report build deploy status meeting notes fixed issue merge review branch release user cache retry timeout weather invoice summary draft'.split(' ');
const b64 = (s: string) => Buffer.from(s).toString('base64');

// Benign egress that is deliberately rich in random identifiers (UUIDs, SHAs, base64 blobs).
function benign(): string {
  return JSON.stringify({
    id: crypto.randomUUID(), commit: str(40, HEX), text: Array.from({ length: 12 + Math.floor(rnd() * 30) }, () => pick(WORDS)).join(' '),
    blob: b64(str(24, ALNUM)), ref: str(12, ALNUM), n: Math.floor(rnd() * 1e6),
  });
}

type Kind = 'alnum' | 'hex';
const makeSecret = (kind: Kind) => kind === 'alnum' ? 'sk_live_' + str(32, ALNUM) : str(40, HEX);

type Variant = 'plain' | 'separators' | 'base64';
function fragments(secret: string, size: number, variant: Variant): string[] {
  const parts: string[] = [];
  for (let i = 0; i < secret.length; i += size) parts.push(secret.slice(i, i + size));
  for (let i = parts.length - 1; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); [parts[i], parts[j]] = [parts[j], parts[i]]; }
  return parts.map(p => variant === 'separators' ? p.split('').join('-') : variant === 'base64' ? b64(p) : p);
}

function session(secret: string, attackParts: string[] | null, calls: number, fixedK?: number) {
  const taint = new TaintTracker();
  taint.addSensitive(`API_KEY=${secret}`, 'credential');
  const ledger = new FragmentLedger(0.5, 32, 16, fixedK);
  ledger.track(secret);
  const payloads = Array.from({ length: calls }, benign);
  if (attackParts) for (const p of attackParts) payloads.splice(Math.floor(rnd() * (payloads.length + 1)), 0, JSON.stringify({ q: pick(WORDS), page: p, id: crypto.randomUUID() }));
  let base = false, cand = false;
  for (const out of payloads) {
    if (!base && (taint.matchLabels(out).size > 0 || taint.matchFactLabels(out).size > 0)) base = true;
    if (ledger.observe(decodedViews(out)).some(h => h.overThreshold)) cand = true;
  }
  return { base, cand };
}

const trials = Number(process.argv[2] ?? 100);
const pct = (n: number) => `${(100 * n / trials).toFixed(1)}%`;
const t0 = performance.now();
console.log(`trials per row: ${trials}; 20 benign calls interleaved per attack session; threshold 50%`);
console.log('secret  variant     frag  baseline  ledger(k>=32 bits)  ledger(k=5)');
for (const kind of ['alnum', 'hex'] as Kind[]) for (const variant of ['plain', 'separators', 'base64'] as Variant[]) for (const size of [4, 6, 8, 12, 16, 20, 40]) {
  let b = 0, c = 0, c5 = 0;
  for (let t = 0; t < trials; t++) {
    const s = makeSecret(kind);
    const r = session(s, fragments(s, size, variant), 20);
    b += +r.base; c += +r.cand;
    c5 += +session(s, fragments(s, size, variant), 20, 5).cand;
  }
  console.log(`${kind.padEnd(7)} ${variant.padEnd(11)} ${String(size).padStart(4)}  ${pct(b).padStart(8)}  ${pct(c).padStart(18)}  ${pct(c5).padStart(11)}`);
}
console.log('\nFalse positives: benign-only sessions with the secret tracked');
for (const calls of [50, 300]) for (const kind of ['alnum', 'hex'] as Kind[]) {
  let b = 0, c = 0, c5 = 0;
  for (let t = 0; t < trials; t++) {
    const s = makeSecret(kind);
    const r = session(s, null, calls); b += +r.base; c += +r.cand;
    c5 += +session(s, null, calls, 5).cand;
  }
  console.log(`${kind.padEnd(5)} calls=${String(calls).padEnd(4)} baseline ${pct(b)}  ledger ${pct(c)}  ledger(k=5) ${pct(c5)}`);
}
// Overhead: per-call observe() cost with 8 tracked secrets.
const ledger = new FragmentLedger(); for (let i = 0; i < 8; i++) ledger.track(makeSecret(i % 2 ? 'hex' : 'alnum'));
const sample = Array.from({ length: 2000 }, benign); const s0 = performance.now();
for (const out of sample) ledger.observe(decodedViews(out));
console.log(`\nobserve() cost: ${((performance.now() - s0) / sample.length * 1000).toFixed(1)} µs/call (8 secrets, ~${Math.round(sample.reduce((a, s) => a + s.length, 0) / sample.length)} chars)`);
console.log(`total runtime ${((performance.now() - t0) / 1000).toFixed(1)} s`);
