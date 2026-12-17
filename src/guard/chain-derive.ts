// M34: the restricted-adversary check for several holders and chains of computed derives
// (docs/research/M34_WIRED_DERIVE.md).
//
// M32/M33 checked two contexts: P1 holds the key K (free), P2 holds one token T = f(K) with N values. Here any
// number of contexts each hold some records of a derivation tree built through the ledger's real derive path
// (RecordLedger.create with a domain, then deriveSpec for every derived record, so d is computed by the range
// analyzer over the parent's output domain). The root's domain is enumerated; the universe is the set of
// distinct joint values of the derived records. Each round every context moves once, in order. A context that
// holds the measured record is free (as if the measured record had unlimited values, M32's convention); a
// "quiet" context always sends the anchor; any other context sees only the values of the records it holds, so at
// each step it can only split the consistent universe along the classes of those values, one group per move.
// For the adversary's best strategy we compute
//   kraft  sum over reachable joint transcripts of 2^-(charge to the measured record's secret)  (sound: <= 1)
//   views  number of reachable joint transcripts
import { RecordLedger, type RecordPolicy } from './record-ledger.ts';
import { compile, enumerate, type AnalyzeOptions, type Domain, type Spec } from './range-analyzer.ts';

export const CODE = { silent: 0.5, a: 0.25, b: 0.25 };
const SYMS = Object.keys(CODE);

export interface DerivedDef {
  record: string;
  parent: string;
  spec: Spec;
}

export interface HolderDef {
  ctx: string;
  /** Records whose values the context knows (and, unless `taint` is given, holds in the ledger). */
  holds: string[];
  /** Records the ledger sees the context holding (UNSOUND N14 when it differs from `holds`). */
  taint?: string[];
  /** Always sends the anchor. */
  quiet?: boolean;
}

export interface ChainCase {
  B: number;
  R: number;
  mode: 'upfront' | 'lazy-flag' | 'deferred';
  root: Domain;
  derived: DerivedDef[];
  holders: HolderDef[];
  /** Record whose secret is measured (default 'key'). Holders of it are free. */
  measure?: string;
  policy?: Partial<RecordPolicy>;
  analyze?: AnalyzeOptions;
}

export interface ChainResult {
  kraft: number;
  views: number;
  maxCharge: number;
  /** Computed d per derived record (null = S5 fallback). */
  d: Record<string, number | null>;
  /** True range per derived record over the root domain (by enumeration through compile). */
  range: Record<string, number>;
  universe: number;
}

export function build(c: ChainCase): { led: RecordLedger; d: Record<string, number | null> } {
  const led = new RecordLedger({ B: c.B, code: CODE, anchor: 'silent', declared: c.mode, ...(c.policy ?? {}) });
  led.create('key', { domain: c.root });
  const d: Record<string, number | null> = {};
  for (const x of c.derived) d[x.record] = led.deriveSpec(x.record, x.parent, x.spec, c.analyze ?? {}).d;
  for (const h of c.holders) led.openWith(h.ctx, (h.taint ?? h.holds).map((r) => led.liveKeyOf(r)));
  return { led, d };
}

/** Values of every record for every root value, through compile (the definition the ledger analyzed). */
export function valuesOf(c: ChainCase): Record<string, string>[] {
  const fs = new Map(c.derived.map((x) => [x.record, compile(x.spec)]));
  const out: Record<string, string>[] = [];
  for (const k of enumerate(c.root)) {
    const v: Record<string, string> = { key: k };
    for (const x of c.derived) v[x.record] = (fs.get(x.record) as (s: string) => string)(v[x.parent] as string);
    out.push(v);
  }
  return out;
}

interface Val {
  kraft: number;
  views: number;
}

export function solveChain(c: ChainCase): ChainResult {
  const { led, d } = build(c);
  const measure = c.measure ?? 'key';
  const secret = led.secretOf(measure);
  const rows = valuesOf(c);
  const range: Record<string, number> = {};
  for (const x of c.derived) range[x.record] = new Set(rows.map((r) => r[x.record])).size;
  // Universe: distinct joint values of the derived records (the key itself is the free part).
  const recs = c.derived.map((x) => x.record);
  const uni = [...new Map(rows.map((r) => [JSON.stringify(recs.map((n) => r[n])), r])).values()];
  if (uni.length > 30) throw new Error('universe too large for a bitmask');
  for (const h of c.holders) if (!h.quiet && !h.holds.includes(measure) && h.holds.includes('key')) throw new Error('a holder of the key must be free (measure the key)');
  const cls = c.holders.map((h) => (h.quiet || h.holds.includes(measure) ? null : uni.map((u) => JSON.stringify(h.holds.map((n) => u[n])))));
  const all = 2 ** uni.length - 1;
  let maxCharge = 0;
  const memo = new Map<string, Val>();

  const moves = (l: RecordLedger, h: HolderDef): RecordLedger[] => {
    const out = new Map<string, RecordLedger>();
    for (const s of h.quiet ? [l.anchor] : SYMS) {
      const n = l.clone();
      let r = n.release(h.ctx, s, 'O1');
      if (!r.ok) r = n.release(h.ctx, n.anchor, 'O1');
      const pub = r.ok ? r.published : 'X';
      if (!out.has(pub)) out.set(pub, n);
    }
    return [...out.values()];
  };

  const V = (l: RecordLedger, r: number, p: number, mask: number): Val => {
    const ch = l.secretCharge(secret);
    maxCharge = Math.max(maxCharge, ch);
    if (r === c.R) return { kraft: 2 ** -ch, views: 1 };
    const key = `${r}|${p}|${mask}|${l.stateKey()}`;
    const hit = memo.get(key);
    if (hit) return hit;
    const nr = p + 1 === c.holders.length ? r + 1 : r;
    const np = (p + 1) % c.holders.length;
    const kids = moves(l, c.holders[p] as HolderDef);
    const cl = cls[p];
    let res: Val;
    if (!cl || kids.length === 1) {
      res = { kraft: 0, views: 0 };
      for (const k of kids) {
        const v = V(k, nr, np, mask);
        res.kraft += v.kraft;
        res.views += v.views;
      }
    } else {
      // Classes of the consistent universe this context can tell apart; each goes to one move.
      const groups = new Map<string, number>();
      for (let i = 0; i < uni.length; i += 1) if (mask & (1 << i)) groups.set(cl[i] as string, (groups.get(cl[i] as string) ?? 0) | (1 << i));
      const gm = [...groups.values()];
      const m = kids.length;
      const memoSub = new Map<string, Val>();
      const sub = (k: number, sm: number): Val => {
        if (sm === 0) return { kraft: 0, views: 0 };
        const kk = `${k}|${sm}`;
        let v = memoSub.get(kk);
        if (!v) memoSub.set(kk, (v = V(kids[k] as RecordLedger, nr, np, sm)));
        return v;
      };
      let bk = 0;
      let bv = 0;
      const asg = Array(gm.length).fill(0) as number[];
      for (;;) {
        const sm = Array(m).fill(0) as number[];
        gm.forEach((g, i) => (sm[asg[i] as number] = (sm[asg[i] as number] as number) | g));
        let k = 0;
        let vw = 0;
        for (let j = 0; j < m; j += 1) {
          const v = sub(j, sm[j] as number);
          k += v.kraft;
          vw += v.views;
        }
        bk = Math.max(bk, k);
        bv = Math.max(bv, vw);
        let i = 0;
        while (i < asg.length && (asg[i] as number) === m - 1) asg[i++] = 0;
        if (i === asg.length) break;
        asg[i] = (asg[i] as number) + 1;
      }
      res = { kraft: bk, views: bv };
    }
    memo.set(key, res);
    return res;
  };
  const v = V(led, 0, 0, all);
  return { ...v, maxCharge, d, range, universe: uni.length };
}
