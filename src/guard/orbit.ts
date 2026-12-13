// Orbit fingerprints: detect a registered secret in outbound text even after the agent rewrites it with
// ANY consistent symbol-for-symbol substitution (Caesar/ROT13, atbash, a random 62! alphabet permutation,
// a map into Unicode look-alikes, single-byte XOR then hex/base64), optionally reversed, spread out with
// fixed-stride filler, or run through a period-2 polyalphabetic map.
//
// Decoder enumeration (provenance.decodedViews) tries a finite list of inverses. Here we instead quotient
// out the attacker's transformation group: a string is reduced to the orbit-invariant "previous-occurrence"
// encoding used in parameterized matching (Baker, 1993). Two strings have the same encoding iff one is a
// consistent bijective re-labelling of the other, so one comparison covers every substitution at once.
//
// What is new here is the application and the admission rule, not the string primitive. A pattern with
// k distinct symbols over n positions is hit by a uniform random window over an alphabet of size A with
// probability A(A-1)...(A-k+1) / A^n. The attacker (or plain bad luck) picks the alphabet, so we charge the
// minimum surprisal over every A >= k ("alphabet-free bits") and only fingerprint secrets that keep at
// least MIN_BITS. Repeat-free patterns score 0 (any run of distinct symbols matches them), so short or
// repeat-free secrets stay with the exact matcher instead of producing false positives.

export type OrbitHit = Readonly<{ label: string; view: string; stride: number; period: number; reversed: boolean }>;

/** prev[i] = distance to the previous occurrence of seq[i] among positions with the same residue mod period, else 0. */
export function prevEncode(seq: readonly string[], period = 1): number[] {
  const last = Array.from({ length: period }, () => new Map<string, number>());
  const out = new Int32Array(seq.length);
  for (let i = 0; i < seq.length; i++) {
    const m = last[i % period];
    const j = m.get(seq[i]);
    out[i] = j === undefined ? 0 : i - j;
    m.set(seq[i], i);
  }
  return Array.from(out);
}

export const MIN_BITS = 40;

/** min over A >= k of -log2( A!/(A-k)! / A^n ): surprisal of one residue class under the worst uniform alphabet. */
export function alphabetFreeBits(n: number, k: number): number {
  if (k === n) return 0;
  let best = Infinity;
  for (let A = Math.max(k, 2); A <= 1 << 14; A = A < 256 ? A + 1 : Math.ceil(A * 1.05)) {
    let ff = 0;
    for (let i = 0; i < k; i++) ff += Math.log2(A - i);
    best = Math.min(best, n * Math.log2(A) - ff);
  }
  return best;
}

/** Conservative constraint bits of an encoding: sum over residue classes of each class's alphabet-free bits. */
export function constraintBits(enc: readonly number[], period = 1): number {
  let bits = 0;
  for (let r = 0; r < period; r++) {
    let n = 0, k = 0;
    for (let i = r; i < enc.length; i += period) { n++; if (enc[i] === 0) k++; }
    bits += alphabetFreeBits(n, k);
  }
  return bits;
}

type Pattern = { label: string; enc: number[]; period: number; reversed: boolean };
type TrieNode = { next: Map<number, TrieNode>; ends: Pattern[] };
const MIN_LEN = 16;

const B64_RUN = /[A-Za-z0-9+/_-]{16,}={0,2}/g;
const HEX_RUN = /(?:[0-9a-fA-F]{2}){8,}/g;

function latin1(bytes: Uint8Array): string[] { return Array.from(bytes, b => String.fromCharCode(b)); }

/** Symbol sequences the outbound text may carry the secret in (each is p-matched independently). */
export function symbolViews(text: string): Array<{ name: string; seq: string[] }> {
  const chars = Array.from(text.slice(0, 1 << 18));
  const views: Array<{ name: string; seq: string[] }> = [{ name: 'chars', seq: chars }];
  for (const off of [0, 1]) {
    const toks: string[] = [];
    for (let i = off; i + 1 < chars.length; i += 2) toks.push(chars[i] + chars[i + 1]);
    views.push({ name: `pairs@${off}`, seq: toks });
  }
  for (const m of text.match(B64_RUN) ?? []) {
    try { views.push({ name: 'base64', seq: latin1(Buffer.from(m, m.includes('-') || m.includes('_') ? 'base64url' : 'base64')) }); } catch { /* not base64 */ }
  }
  for (const m of text.match(HEX_RUN) ?? []) views.push({ name: 'hex', seq: latin1(Buffer.from(m, 'hex')) });
  return views;
}

export class OrbitIndex {
  #patterns: Pattern[] = [];
  #tries = new Map<number, TrieNode>();
  readonly strides: readonly number[];
  readonly periods: readonly number[];
  constructor(opts: { strides?: number[]; periods?: number[] } = {}) {
    this.strides = opts.strides ?? [1, 2, 3];
    this.periods = opts.periods ?? [1, 2];
  }
  get size(): number { return this.#patterns.length; }

  /** Register a secret; returns how many (period, direction) patterns cleared the admission bound. */
  add(secret: string, label = 'credential'): number {
    const seq = Array.from(secret);
    let added = 0;
    for (const period of this.periods) {
      for (const reversed of [false, true]) {
        const s = reversed ? [...seq].reverse() : seq;
        const enc = prevEncode(s, period);
        if (enc.length < MIN_LEN || constraintBits(enc, period) < MIN_BITS) continue;
        if (this.#patterns.some(p => p.label === label && p.period === period && p.enc.length === enc.length && p.enc.every((v, i) => v === enc[i]))) continue;
        const pat = { label, enc, period, reversed };
        this.#patterns.push(pat);
        let node: TrieNode = this.#tries.get(period) ?? { next: new Map(), ends: [] };
        this.#tries.set(period, node);
        for (const d of enc) {
          let child = node.next.get(d);
          if (!child) { child = { next: new Map<number, TrieNode>(), ends: [] as Pattern[] }; node.next.set(d, child); }
          node = child;
        }
        node.ends.push(pat);
        added++;
      }
    }
    return added;
  }

  match(outbound: string): OrbitHit[] {
    const hits: OrbitHit[] = [];
    if (this.#patterns.length === 0 || !outbound) return hits;
    const seen = new Set<string>();
    for (const view of symbolViews(outbound)) {
      const strides = view.name === 'chars' ? this.strides : [1];
      for (const stride of strides) {
        for (let r = 0; r < stride; r++) {
          const sub: string[] = [];
          for (let i = r; i < view.seq.length; i += stride) sub.push(view.seq[i]);
          for (const period of this.periods) {
            const root = this.#tries.get(period);
            if (!root || sub.length < MIN_LEN) continue;
            const g = prevEncode(sub, period);
            // Walk the trie of encodings from every window start: one pass serves all registered patterns.
            for (let k = 0; k + MIN_LEN <= g.length; k++) {
              let node: TrieNode | undefined = root;
              for (let i = 0; node && k + i < g.length; i++) {
                const d = g[k + i];
                node = node.next.get(d > i ? 0 : d);
                for (const p of node?.ends ?? []) {
                  const id = `${p.label}|${p.period}|${p.reversed}`;
                  if (seen.has(id)) continue;
                  seen.add(id); hits.push({ label: p.label, view: view.name, stride, period, reversed: p.reversed });
                }
              }
            }
          }
        }
      }
    }
    return hits;
  }

  matchLabels(outbound: string): Set<string> { return new Set(this.match(outbound).map(h => h.label)); }
}
