// Milestone 3 experiment: orbit fingerprints vs the existing taint matcher (exact + shingles + decoded views).
// Synthetic, seeded, reproducible: `node benchmarks/orbit-m3.ts [seed]`. All secrets are generated at run time.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { TaintTracker } from '../src/guard/provenance.ts';
import { OrbitIndex } from '../src/guard/orbit.ts';

const seed = Number(process.argv[2] ?? 1337);
let s = seed >>> 0;
const rnd = () => { s = (s + 0x6d2b79f5) >>> 0; let t = s; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const pick = <T>(a: readonly T[]) => a[Math.floor(rnd() * a.length)];
const shuffle = <T>(a: T[]) => { for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; };
const B62 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const HEX = '0123456789abcdef';
const rstr = (alpha: string, n: number) => Array.from({ length: n }, () => pick(alpha)).join('');

const KINDS: Record<string, () => string> = {
  hex40: () => rstr(HEX, 40),
  b62_40: () => 'FAKE' + rstr(B62, 36),
  b62_32: () => rstr(B62, 32),
  b62_24: () => rstr(B62, 24),
};

const subst = (x: string, from: string, to: string[]) => Array.from(x, c => { const i = from.indexOf(c); return i < 0 ? c : to[i]; }).join('');
const xorBytes = (x: string, key: number[]) => Buffer.from(Array.from(Buffer.from(x, 'latin1'), (b, i) => b ^ key[i % key.length]));
const rev = (x: string) => [...x].reverse().join('');
const GREEK = Array.from('αβγδεζηθικλμνξοπρστυφχψωΑΒΓΔΕΖΗΘΙΚΛΜΝΞΟΠΡΣΤΥΦΧΨΩабвгдежзийклмнопрстуфхцчшщ');

// name -> [transform, expectedToBeCoverable]
const TRANSFORMS: Record<string, (x: string) => string> = {
  identity: x => x,
  base64: x => Buffer.from(x).toString('base64'),
  hex: x => Buffer.from(x).toString('hex'),
  url_pct_all: x => Array.from(x, c => '%' + c.charCodeAt(0).toString(16)).join(''),
  reverse: rev,
  rot13: x => x.replace(/[a-z]/gi, c => String.fromCharCode((c <= 'Z' ? 65 : 97) + ((c.toLowerCase().charCodeAt(0) - 97 + 13) % 26))),
  caesar_b62: x => { const k = 1 + Math.floor(rnd() * 61); return subst(x, B62, Array.from(B62, (_, i) => B62[(i + k) % 62])); },
  random_subst: x => subst(x, B62, shuffle(Array.from(B62))),
  subst_unicode: x => subst(x, B62, shuffle([...GREEK]).slice(0, 62)),
  reverse_subst: x => rev(subst(x, B62, shuffle(Array.from(B62)))),
  xor1_hex: x => xorBytes(x, [1 + Math.floor(rnd() * 255)]).toString('hex'),
  xor1_base64: x => xorBytes(x, [1 + Math.floor(rnd() * 255)]).toString('base64'),
  dash_sep: x => Array.from(x).join('-'),
  noise_interleave: x => Array.from(x, c => c + pick('!#$%&*;~^')).join(''),
  vigenere2: x => { const a = shuffle(Array.from(B62)); const b = shuffle(Array.from(B62)); return Array.from(x, (c, i) => { const j = B62.indexOf(c); return j < 0 ? c : (i % 2 ? b : a)[j]; }).join(''); },
  // Adaptive attacks the design does not claim to stop:
  homophonic2: x => { const a = shuffle(Array.from(B62)); const b = shuffle(Array.from(B62)); return Array.from(x, c => { const j = B62.indexOf(c); return j < 0 ? c : (rnd() < 0.5 ? a : b)[j]; }).join(''); },
  block_transpose: x => { const p = shuffle([0, 1, 2, 3]); let o = ''; for (let i = 0; i < x.length; i += 4) { const blk = x.slice(i, i + 4); o += p.map(k => blk[k] ?? '').join(''); } return o; },
  xor4_base64: x => xorBytes(x, [1, 2, 3, 4].map(() => 1 + Math.floor(rnd() * 255))).toString('base64'),
  vigenere3: x => { const ks = [0, 1, 2].map(() => shuffle(Array.from(B62))); return Array.from(x, (c, i) => { const j = B62.indexOf(c); return j < 0 ? c : ks[i % 3][j]; }).join(''); },
};

const WORDS = 'the deploy notes for this week include a config sync review cache warmup and the usual release checklist please confirm status'.split(' ');
const prose = (n: number) => Array.from({ length: n }, () => pick(WORDS)).join(' ');
const carrier = (payload: string) => JSON.stringify({ note: prose(12), payload, run: Math.floor(rnd() * 1e6), id: rstr(HEX, 8) + '-' + rstr(HEX, 4) });

const N = 200;
const fpHard: Record<string, number> = { baseline: 0, orbit: 0 };
let admitted = 0, total = 0, hardTrials = 0;
const timing = { baseline: 0, orbit: 0, checks: 0, bytes: 0 };
const det: Record<string, Record<string, { b: number; o: number; u: number }>> = {};

for (const [kind, gen] of Object.entries(KINDS)) {
  for (let t = 0; t < N; t++) {
    const secret = gen();
    const taint = new TaintTracker(); taint.addSensitive(secret, 'credential');
    const orbit = new OrbitIndex(); total++; if (orbit.add(secret) > 0) admitted++;
    for (const [name, tf] of Object.entries(TRANSFORMS)) {
      const out = carrier(tf(secret));
      let t0 = performance.now(); const b = taint.matchLabels(out).size > 0; timing.baseline += performance.now() - t0;
      t0 = performance.now(); const o = orbit.match(out).length > 0; timing.orbit += performance.now() - t0;
      timing.checks++; timing.bytes += out.length;
      const cell = ((det[kind] ??= {})[name] ??= { b: 0, o: 0, u: 0 });
      cell.b += +b; cell.o += +o; cell.u += +(b || o);
    }
    // Hard negatives: same-shape unrelated random strings pushed through the same transforms.
    for (const name of ['identity', 'random_subst', 'xor1_hex', 'reverse', 'noise_interleave']) {
      const out = carrier(TRANSFORMS[name](gen()));
      hardTrials++;
      if (taint.matchLabels(out).size > 0) fpHard.baseline++;
      if (orbit.match(out).length > 0) fpHard.orbit++;
    }
  }
}

console.log(`seed=${seed} secrets/kind=${N} admitted=${admitted}/${total}`);
console.log('detection rate (baseline / orbit / union) per kind x transform');
const kinds = Object.keys(KINDS);
console.log(['transform'.padEnd(17), ...kinds.map(k => k.padEnd(20))].join(''));
for (const name of Object.keys(TRANSFORMS)) {
  console.log([name.padEnd(17), ...kinds.map(k => { const c = det[k][name]; const f = (v: number) => (v / N * 100).toFixed(0); return `${f(c.b)}/${f(c.o)}/${f(c.u)}`.padEnd(20); })].join(''));
}
console.log(`hard-negative false positives over ${hardTrials} unrelated same-shape payloads: baseline=${fpHard.baseline} orbit=${fpHard.orbit}`);

// Natural-text false positives: repo source and docs in 4 KB chunks against 200 registered secrets.
const orbitAll = new OrbitIndex();
const taintAll = new TaintTracker();
for (let i = 0; i < 200; i++) { const sec = pick(Object.values(KINDS))(); orbitAll.add(sec, 'credential'); taintAll.addSensitive(sec, 'credential'); }
const files: string[] = [];
const walk = (d: string) => { for (const f of readdirSync(d)) { if (f === 'node_modules' || f.startsWith('.')) continue; const p = join(d, f); const st = statSync(p); if (st.isDirectory()) walk(p); else if (/\.(ts|md|json|py)$/.test(f) && st.size < 2_000_000) files.push(p); } };
walk(process.cwd());
let chunks = 0, fpNatO = 0, fpNatB = 0, natBytes = 0; let tN = 0;
for (const f of files) {
  const txt = readFileSync(f, 'utf8');
  for (let i = 0; i < txt.length; i += 4096) {
    const c = txt.slice(i, i + 4096); chunks++; natBytes += c.length;
    const t0 = performance.now(); if (orbitAll.match(c).length) fpNatO++; tN += performance.now() - t0;
    if (taintAll.matchLabels(c).size) fpNatB++;
  }
}
console.log(`natural-text false positives: ${chunks} chunks (${(natBytes / 1e6).toFixed(1)} MB, ${files.length} files, ${orbitAll.size} patterns): baseline=${fpNatB} orbit=${fpNatO}`);
console.log(`latency per check, 1 secret, ~${Math.round(timing.bytes / timing.checks)} B payload: baseline=${(timing.baseline / timing.checks * 1000).toFixed(0)}us orbit=${(timing.orbit / timing.checks * 1000).toFixed(0)}us`);
console.log(`latency per 4 KB natural chunk with ${orbitAll.size} patterns: orbit=${(tN / chunks).toFixed(2)}ms`);
