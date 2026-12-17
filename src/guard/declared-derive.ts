// M32: the restricted-adversary check for declared derives (docs/research/M32_DECLARED_DERIVE.md).
//
// P1 holds the key K (releases to O1). A scheduled, public minting step derives a token T = f(K) where f is
// public and takes N values; P2 holds only T (releases to O2). Each round P1 then P2 picks any declared
// symbol (an unaffordable one is replaced by the anchor). P1 is free (its choices may depend on K in any
// way). P2 is a function of T and of the public transcript so far, so at each of its steps it can split the
// N token values among its moves. For the adversary's best strategy we compute:
//   kraft  sum over reachable joint transcripts of 2^-(charge to K)   (sound: <= 1)
//   views  number of reachable joint transcripts
// With N = Infinity P2 is free (as if it held K): the M29-M31 measure, right only under S5 full inheritance.
import { RecordLedger, type RecordPolicy } from './record-ledger.ts';

export const C = { silent: 0.5, a: 0.25, b: 0.25 };
export const SKEW = { silent: 0.5, a: 0.375, b: 0.125 };
const SYMS = ['silent', 'a', 'b'];

export type Mode = 'full' | 'fresh' | 'upfront' | 'lazy-flag' | 'lazy';
export interface Case {
  name: string;
  mode: Mode;
  d?: number; // declared d on key -> tok
  chain?: number; // if set, P2 holds tok2 = g(tok) declared with this d
  s7?: boolean; // M31 S7: codeFor(rem) for every holder
  ignoreCaps?: boolean; // UNSOUND N10
  choiceBit?: boolean; // the minter's choice of d is published: a charged 1-bit event before the derive
  p1?: string[]; // M33: records P1 holds (default ['key'])
  p2?: string[]; // M33: records P2 holds (default the token it is given); with 'key' in it P2 is free (solve N = Infinity)
  coveredUsesCap?: boolean; // M33 UNSOUND: the M32 cap rule when a context holds a parent and its derivative
  lazyCapMinusFlag?: boolean; // M33 UNSOUND: the M32 lazy cap of d - 1 after the flag bit
}

export function setup(c: Case, B: number): RecordLedger {
  const pol: RecordPolicy = { B, code: C, anchor: 'silent' };
  if (c.mode === 'fresh') pol.unsafeDerivedFresh = true;
  if (c.mode === 'upfront' || c.mode === 'lazy-flag' || c.mode === 'lazy') pol.declared = c.mode;
  if (c.s7) pol.codeFor = (rem: number) => (rem >= 3 ? C : SKEW);
  if (c.ignoreCaps) pol.unsafeIgnoreCaps = true;
  if (c.coveredUsesCap) pol.unsafeCoveredUsesCap = true;
  if (c.lazyCapMinusFlag) pol.unsafeLazyCapMinusFlag = true;
  const l = new RecordLedger(pol);
  l.create('key');
  if (c.choiceBit) l.deriveDeclared('choice', ['key'], 1); // nobody holds it: charges K exactly 1 bit
  if (pol.declared) l.deriveDeclared('tok', ['key'], c.d as number);
  else l.deriveFrom('tok', ['key']);
  let held = 'tok';
  if (c.chain !== undefined) {
    if (pol.declared) l.deriveDeclared('tok2', ['tok'], c.chain);
    else l.deriveFrom('tok2', ['tok']);
    held = 'tok2';
  }
  const keysOf = (rs: string[]) => rs.map((r) => l.liveKeyOf(r));
  l.openWith('P1', keysOf(c.p1 ?? ['key']));
  l.openWith('P2', keysOf(c.p2 ?? [held]));
  return l;
}

/** Distinct published outcomes of one move by ctx (non-members fall back to the anchor). */
function moves(l: RecordLedger, ctx: string, obs: string): Map<string, RecordLedger> {
  const out = new Map<string, RecordLedger>();
  for (const s of SYMS) {
    const n = l.clone();
    let r = n.release(ctx, s, obs);
    if (!r.ok) r = n.release(ctx, n.anchor, obs);
    const pub = r.ok ? r.published : 'X';
    if (!out.has(pub)) out.set(pub, n);
  }
  return out;
}

interface Val {
  kraft: number;
  views: number;
}

export function solve(l0: RecordLedger, R: number, N: number): Val & { maxKey: number } {
  let maxKey = 0;
  const memo = new Map<string, Val>();
  const V = (l: RecordLedger, r: number, who: 0 | 1, n: number): Val => {
    const kc = l.secretCharge(1);
    maxKey = Math.max(maxKey, kc);
    if (r === R) return { kraft: 2 ** -kc, views: 1 };
    const key = `${r}|${who}|${n}|${l.stateKey()}`;
    const hit = memo.get(key);
    if (hit) return hit;
    let res: Val;
    if (who === 0) {
      res = { kraft: 0, views: 0 };
      for (const c of moves(l, 'P1', 'O1').values()) {
        const v = V(c, r, 1, n);
        res.kraft += v.kraft;
        res.views += v.views;
      }
    } else {
      const ch = [...moves(l, 'P2', 'O2').values()];
      if (n === Infinity) {
        res = { kraft: 0, views: 0 };
        for (const c of ch) {
          const v = V(c, r + 1, 0, Infinity);
          res.kraft += v.kraft;
          res.views += v.views;
        }
      } else {
        // Split n token values among the moves (each nonempty group is one branch); maximise each measure.
        const tab = ch.map((c) => Array.from({ length: n + 1 }, (_, m) => (m === 0 ? { kraft: 0, views: 0 } : V(c, r + 1, 0, m))));
        const best = (f: (v: Val) => number): number => {
          let dp = Array(n + 1).fill(-Infinity) as number[];
          dp[0] = 0;
          for (const t of tab) {
            const nx = Array(n + 1).fill(-Infinity) as number[];
            for (let a = 0; a <= n; a += 1) if (dp[a] > -Infinity) for (let m = 0; a + m <= n; m += 1) nx[a + m] = Math.max(nx[a + m] as number, (dp[a] as number) + f(t[m] as Val));
            dp = nx;
          }
          return dp[n] as number;
        };
        res = { kraft: best((v) => v.kraft), views: best((v) => v.views) };
      }
    }
    memo.set(key, res);
    return res;
  };
  const v = V(l0, 0, 0, N);
  return { ...v, maxKey };
}

