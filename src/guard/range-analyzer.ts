// M33: computed range bounds for derived records (docs/research/M33_COMPUTED_RANGES.md).
//
// M32 (S9) let a derive declare d, the log2 of the derived value's range, and charge its parents at most d
// bits. M33 computes d instead of trusting a declaration. A derivation is written in a small closed language
// of the functions agents actually apply to secrets (predicates, bucketing, prefix/suffix truncation, last-4,
// masking, a length value) over a public description of the root's domain (alphabet and length range). The
// analyzer returns an upper bound on the number of distinct outputs; d = log2 of that bound.
//
//   S11  d is computed from the derivation's definition, never declared by whoever wrote it. The derived
//        value is produced by `compile(spec)`, the same definition the analyzer read, and its output is one
//        canonical string: no extra fields, no error text, no logging, nothing else leaves the function.
//        Anything the analyzer cannot bound (an opaque function, a KDF or HMAC, a step whose input domain is
//        unknown) returns null and falls back to S5 full inheritance (M30).
//
// Research-only UNSOUND options reproduce the obvious wrong analyses for negative controls:
//   'mask-ignores-length'   counts only the kept characters of a mask, not the masked length (or short values)
//   'bucket-no-fail'        forgets the bucket that a failed integer parse falls into
//   'suffix-fixed-length'   counts last-n as A^n, forgetting values shorter than n
//   trustLabels             accepts an opaque function's own label ("last4") as its definition (side outputs)

/** Public description of the root's values: strings over `alphabet` with lengths minLen..maxLen. */
export interface Domain {
  alphabet: string;
  minLen: number;
  maxLen: number;
}

export type Test =
  | { kind: 'luhn' } // card-number check digit
  | { kind: 'startsWith'; s: string }
  | { kind: 'endsWith'; s: string }
  | { kind: 'lengthBetween'; lo: number; hi: number }
  | { kind: 'charsetOnly'; chars: string } // every character in `chars` (a format check)
  | { kind: 'pattern'; classes: string[] }; // length = classes.length and char i in classes[i]

export type Spec =
  | { op: 'predicate'; test: Test }
  | { op: 'prefix'; n: number }
  | { op: 'suffix'; n: number } // last-4 = suffix 4
  | { op: 'mask'; keepFirst: number; keepLast: number; char: string } // same length; short values fully masked
  | { op: 'length' }
  | { op: 'bucket'; edges: number[]; radix?: number } // strict integer parse; a failed parse is its own bucket
  | { op: 'pipe'; steps: Spec[] }
  | { op: 'tuple'; parts: Spec[] }
  | { op: 'opaque'; label: string; fn: (x: string) => unknown };

export type Unsafe = 'mask-ignores-length' | 'bucket-no-fail' | 'suffix-fixed-length';
export interface AnalyzeOptions {
  unsafe?: readonly Unsafe[];
  /** UNSOUND: an opaque function is analyzed as the spec its label names (trusting the author). */
  trustLabels?: Readonly<Record<string, Spec>>;
}

export interface Bound {
  /** Upper bound on the number of distinct outputs (a float for large ranges). */
  count: number;
  /** log2(count): the computed d. */
  d: number;
  /** Description of the outputs (null when unknown, e.g. after a tuple). */
  out: Domain | null;
}

const DIGITS = '0123456789abcdefghijklmnopqrstuvwxyz';

/** Number of values in a domain: sum over lengths of A^L. */
export function domainSize(dom: Domain): number {
  let s = 0;
  for (let L = dom.minLen; L <= dom.maxLen; L += 1) s += dom.alphabet.length ** L;
  return s;
}

function digitsFor(n: number): number {
  return Math.max(1, String(Math.max(0, Math.floor(n))).length);
}

function out(count: number, outDom: Domain | null, cap: number): Bound {
  const c = Math.max(1, Math.min(count, cap));
  return { count: c, d: Math.log2(c), out: outDom };
}

/** Upper bound on the outputs of `spec` applied to values in `dom` (null = cannot bound: use S5). */
export function analyze(spec: Spec, dom: Domain | null, opt: AnalyzeOptions = {}): Bound | null {
  const unsafe = new Set(opt.unsafe ?? []);
  const cap = dom ? domainSize(dom) : Infinity;
  switch (spec.op) {
    case 'predicate':
      return out(2, { alphabet: '01', minLen: 1, maxLen: 1 }, cap);
    case 'bucket': {
      const radix = spec.radix ?? 10;
      const digits = DIGITS.slice(0, radix);
      const canFail = !dom || dom.minLen < 1 || [...dom.alphabet].some((ch) => !digits.includes(ch));
      const n = spec.edges.length + 1 + (canFail && !unsafe.has('bucket-no-fail') ? 1 : 0);
      return out(n, { alphabet: '0123456789-', minLen: 1, maxLen: digitsFor(n) + 1 }, cap);
    }
    case 'opaque': {
      const t = opt.trustLabels?.[spec.label];
      return t ? analyze(t, dom, opt) : null;
    }
    case 'pipe': {
      let d: Domain | null = dom;
      let count = cap;
      for (const st of spec.steps) {
        const r = analyze(st, d, opt);
        if (!r) return null;
        count = Math.min(count, r.count);
        d = r.out;
      }
      return out(count, d, cap);
    }
    case 'tuple': {
      let count = 1;
      for (const p of spec.parts) {
        const r = analyze(p, dom, opt);
        if (!r) return null;
        count *= r.count;
      }
      return out(count, null, cap);
    }
    default:
      break;
  }
  if (!dom || !Number.isFinite(dom.maxLen)) return null; // the remaining steps need the input's lengths
  const A = dom.alphabet.length;
  switch (spec.op) {
    case 'prefix':
    case 'suffix': {
      const n = spec.n;
      let count = 0;
      if (spec.op === 'suffix' && unsafe.has('suffix-fixed-length')) count = A ** n;
      else {
        for (let L = dom.minLen; L <= Math.min(dom.maxLen, n - 1); L += 1) count += A ** L;
        if (dom.maxLen >= n) count += A ** n;
      }
      return out(count, { alphabet: dom.alphabet, minLen: Math.min(dom.minLen, n), maxLen: Math.min(dom.maxLen, n) }, cap);
    }
    case 'mask': {
      const k = spec.keepFirst + spec.keepLast;
      let count = 0;
      if (unsafe.has('mask-ignores-length')) count = A ** k;
      else for (let L = dom.minLen; L <= dom.maxLen; L += 1) count += L <= k ? 1 : A ** k;
      const alpha = dom.alphabet.includes(spec.char) ? dom.alphabet : dom.alphabet + spec.char;
      return out(count, { alphabet: alpha, minLen: dom.minLen, maxLen: dom.maxLen }, cap);
    }
    case 'length':
      return out(dom.maxLen - dom.minLen + 1, { alphabet: '0123456789', minLen: 1, maxLen: digitsFor(dom.maxLen) }, cap);
    default:
      return null;
  }
}

function strictInt(x: string, radix: number): number {
  const digits = DIGITS.slice(0, radix);
  if (x.length === 0 || [...x].some((ch) => !digits.includes(ch))) return Number.NaN;
  return Number.parseInt(x, radix);
}

function luhn(x: string): boolean {
  if (!/^[0-9]+$/.test(x)) return false;
  let s = 0;
  for (let i = 0; i < x.length; i += 1) {
    let v = x.charCodeAt(x.length - 1 - i) - 48;
    if (i % 2 === 1) {
      v *= 2;
      if (v > 9) v -= 9;
    }
    s += v;
  }
  return s % 10 === 0;
}

function runTest(t: Test, x: string): boolean {
  switch (t.kind) {
    case 'luhn':
      return luhn(x);
    case 'startsWith':
      return x.startsWith(t.s);
    case 'endsWith':
      return x.endsWith(t.s);
    case 'lengthBetween':
      return x.length >= t.lo && x.length <= t.hi;
    case 'charsetOnly':
      return [...x].every((ch) => t.chars.includes(ch));
    case 'pattern':
      return x.length === t.classes.length && [...x].every((ch, i) => (t.classes[i] as string).includes(ch));
  }
}

/**
 * The derivation the analyzer read, as the function that produces the derived value. Output is one canonical
 * string. For the closed steps this is total (no exceptions escape). An opaque function's result, side fields
 * and error text included, is serialised as is: that is the side channel the analyzer refuses to bound.
 */
export function compile(spec: Spec): (x: string) => string {
  switch (spec.op) {
    case 'predicate':
      return (x) => (runTest(spec.test, x) ? '1' : '0');
    case 'prefix':
      return (x) => x.slice(0, spec.n);
    case 'suffix':
      return (x) => (spec.n === 0 ? '' : x.slice(-spec.n));
    case 'mask': {
      const k = spec.keepFirst + spec.keepLast;
      return (x) =>
        x.length <= k
          ? spec.char.repeat(x.length)
          : x.slice(0, spec.keepFirst) + spec.char.repeat(x.length - k) + (spec.keepLast ? x.slice(-spec.keepLast) : '');
    }
    case 'length':
      return (x) => String(x.length);
    case 'bucket':
      return (x) => {
        const v = strictInt(x, spec.radix ?? 10);
        if (Number.isNaN(v)) return '-';
        let b = 0;
        while (b < spec.edges.length && v >= (spec.edges[b] as number)) b += 1;
        return String(b);
      };
    case 'pipe': {
      const fs = spec.steps.map(compile);
      return (x) => fs.reduce((v, f) => f(v), x);
    }
    case 'tuple': {
      const fs = spec.parts.map(compile);
      return (x) => JSON.stringify(fs.map((f) => f(x)));
    }
    case 'opaque':
      return (x) => {
        try {
          return JSON.stringify(spec.fn(x));
        } catch (e) {
          return `ERR:${(e as Error).message}`;
        }
      };
  }
}

/** M34: is `x` one of the values the public domain describes (alphabet and length range)? */
export function inDomain(x: string, dom: Domain): boolean {
  if (x.length < dom.minLen || x.length > dom.maxLen) return false;
  for (const ch of x) if (!dom.alphabet.includes(ch)) return false;
  return true;
}

/** Every value of a (small) domain, in a fixed order. */
export function* enumerate(dom: Domain): Generator<string> {
  for (let L = dom.minLen; L <= dom.maxLen; L += 1) {
    const idx = Array(L).fill(0) as number[];
    for (;;) {
      yield idx.map((i) => dom.alphabet[i]).join('');
      let j = L - 1;
      while (j >= 0 && (idx[j] as number) === dom.alphabet.length - 1) {
        idx[j] = 0;
        j -= 1;
      }
      if (j < 0) break;
      idx[j] = (idx[j] as number) + 1;
    }
  }
}

/** The true number of distinct outputs of the compiled derivation over a small domain. */
export function trueRange(spec: Spec, dom: Domain): number {
  const f = compile(spec);
  const seen = new Set<string>();
  for (const x of enumerate(dom)) seen.add(f(x));
  return seen.size;
}

/** Minimal ledger surface used by deriveWithSpec (RecordLedger satisfies it). */
export interface DeriveLedger {
  deriveDeclared(record: string, parents: string[], d: number): number;
  deriveFrom(record: string, parents: string[]): number;
}

/**
 * S11: derive `record` from `parents` with d computed from `spec` over the root's public domain. Falls back to
 * S5 full inheritance when the analyzer cannot bound the derivation (d = null). The caller must produce the
 * derived value with `compile(spec)`, which is returned.
 */
export function deriveWithSpec(
  l: DeriveLedger,
  record: string,
  parents: string[],
  spec: Spec,
  dom: Domain,
  opt: AnalyzeOptions = {},
): { key: number; d: number | null; fn: (x: string) => string } {
  const b = analyze(spec, dom, opt);
  const fn = compile(spec);
  if (!b) return { key: l.deriveFrom(record, parents), d: null, fn };
  return { key: l.deriveDeclared(record, parents, b.d), d: b.d, fn };
}
