// M29: shared records, several reader contexts, and rekeying (docs/research/M29_SHARED_RECORDS.md).
//
// A fictional offline ledger on top of the M28 affordable-set schedule. Accounting only; not wired into
// the firewall. The rules it implements:
//
//   S1  One budget per secret value, not per context and not per key. A record holds a secret value
//       (a version). Every release by a context is charged to every version in that context's taint,
//       whichever context made it and whichever observer receives it.
//   S2  Menus use the true accounted state. A context's menu is the M28 affordable set with
//       rem = min over its taint of (B - used), where `used` counts every charged release, including
//       releases delivered to another observer (an "unpublished" drain). The bound is then a joint bound
//       over all observers together; any one observer sees a coarsening of it.
//   S3  Rekeying is not rotation. A rekey issues a new key for the same version and revokes the old key
//       (no new reads with it). The version, its used charge and every context's taint stay. Only a new
//       secret value (rotateSecret) starts a fresh budget, and only for contexts that read just that value.
//   S4  Dependency changes are releases (M28): a tainted context that reads another version publishes a
//       charged 'read' under its menu. A context with empty taint reads for free.
//   S5  (M30) Provenance follows data flow. A record written by a context (derived, minted or copied from
//       what it read) keeps the versions that context held as ancestors, by stable version id, never by
//       comparing contents. A release by any context holding the new record is charged to the new version
//       and to every ancestor (transitively), and its menu uses the smallest remainder among them. Rekeying
//       a derived record keeps its ancestors; only an independent record (create) starts a separate balance.
//   S6  (M30) Menus may be restricted by a validity predicate computed from the releasing context's released
//       state (the M26/M28 planner split); the affordable set and its mass are taken over valid symbols only.
//
// Research-only UNSOUND flags reproduce the obvious wrong designs for negative controls:
//   unsafePerContextBudget   budgets per (context, version): each reader of a shared record gets B.
//   unsafeRekeyResets        a rekey starts a new version with used 0 for the same secret value.
//   unsafeMenuPublishedOnly  menus subtract only charges to the main observer (O1); unpublished drains
//                            are charged but not counted in menus.
//   unsafeDerivedFresh       (M30) a derived record gets a fresh balance and no ancestors.
//   unsafeContextCodes       (M31) the releasing (tainted) context picks the code in force, unpublished.
//
// M31 (docs/research/M31_CHEAPER_SHARING.md) adds two ways to make a shared record cheaper:
//   S7  The code in force may change per step, but only as a public function of accounted state
//       (`codeFor(rem)`, rem = the releasing context's accounted remainder). Every input of codeFor is a
//       function of the joint transcript, so each step is still a prefix code over the menu.
//   S8  Each context may hold a share of B fixed in public before any release (`shares`); its menu uses the
//       smaller of the record's remainder and its share's remainder. With `poolOnStop`, a context's unused
//       share is split among the other active share holders when it publishes stop (a published event).
//
// M32 (docs/research/M32_DECLARED_DERIVE.md) replaces S5's full inheritance, per derive, by a declared leak:
//   S9  A derive may publicly declare d: the derived value takes at most 2^d values as its parents vary (a
//       fixed public function of the parents, checked against its range; never chosen by a tainted context).
//       The derived record gets its own balance B and no full ancestors. Its parents are charged at most d
//       bits in total through that derive, in one of two ways (policy.declared):
//         'upfront'    d bits charged to every parent (and their S5 ancestors) at derive time; nothing later.
//         'lazy-flag'  1 bit at derive time, then each release charged to the derived record (or anything
//                      below it) flows to the parents as min(bits, cap left); the cap starts at d and is
//                      shared by everything downstream. Description length 1 + min(c, d) keeps Kraft <= 1.
//       Menus of contexts holding the derived record also respect every parent a release can reach: a parent
//       constrains the menu unless the cap left on the path is below its remainder minus the anchor price.
//       M33 correction: the lazy cap starts at d (not d - 1), so a lazy derive charges at most 1 + d in total.
//   S10 (M33) A release by a context that holds a parent in full does not use up the cap of a derive below that
//       parent (the parent already pays the full release). The M32 rule (unsafeCoveredUsesCap) let the cap run
//       out unpaid and leaked up to the cap through later derivative-only holders.
//   UNSOUND controls: 'lazy' (no flag bit: Kraft up to 2), unsafeIgnoreCaps (menus and S7 codes of holders
//   ignore capped parents), and a d below log2 of the true range (under-declared; set in the check script).

//
// M34 (docs/research/M34_WIRED_DERIVE.md) wires S11 into this ledger's derive path:
//   S12 A record may be created with a public domain and a value. The value is checked against the domain at
//       creation: outside it, the record is refused (default) or kept as unbounded, and then every derive from
//       it falls back to S5. `deriveSpec(record, parent, spec)` computes d with the range analyzer over the
//       parent's domain, charges it as a declared derive (upfront recommended), produces the derived value with
//       compile(spec) only, and gives the new record the analyzer's output domain, so a derive of a derive is
//       bounded over its real parent's outputs. An unbounded spec, an unknown or unbounded parent domain, or a
//       ledger without a declared mode falls back to S5 full inheritance. Values leave the ledger only through
//       readValue, which is a read (S4): a context cannot get a value without the taint that pays for it.
//   S13 A derive of a derive takes no more values than its parent: its computed bound is capped by the parent's
//       (the analyzer's output domain can be looser than its count, e.g. a length step's outputs).
//   UNSOUND controls: unsafeSkipDomainCheck (no check at creation), unsafeChainRootDomain (N16: a chained step
//   analyzed on the root's domain), unsafeChainMinCap (N17, lazy: a chain shares one cap, its smallest d),
//   unsafeChainSkipsParent (N18, upfront: a chained derive charges its parent's parents, not its parent).
//
// M35 (docs/research/M35_DEFERRED_DERIVE.md) defers the upfront charge to the first read:
//   S14 Deferred upfront ('deferred'). A derive charges nothing when it is made. When a version is first read
//       (openWith, read or readValue: each is a scheduled public event or itself a charged 'read', so the
//       charge depends only on what the ledger has already counted, the S7 principle), every pending derive
//       edge above it is charged along the composed bound: edge e (child c -> parent p, bound d_e) charges p
//       min(d_e, smallest d on the path from the read version up to e), unless an earlier read version below e
//       is the read version or an ancestor of it (its value is a function of what was already paid for). Charges
//       through one edge add up (siblings reveal their joint values) and stop at d_e, so each parent pays at most
//       what upfront pays and an unread intermediate costs the root only what its read descendants reveal: a
//       chain whose middle record nobody holds costs one pipe derive. A read whose charges a parent cannot pay
//       (keeping the anchor reserve) is refused.
//   UNSOUND controls: unsafeDeferStopsAtUnread (N19: the charge stops at an intermediate nobody has read, so the
//   root escapes), unsafeDeferMaxNotSum (N20: charges through one edge take the max, not the sum, so siblings go
//   free), unsafeDeferPrivateTrigger (N21: the charge fires at the holder's first non-anchor release, a choice
//   the holder makes from its value, instead of at the read).

import { priceCode } from './epoch-ledger.ts';
import { analyze, compile, domainSize, inDomain, type AnalyzeOptions, type Domain, type Spec } from './range-analyzer.ts';

export interface RecordPolicy {
  /** Budget in bits per secret value. */
  B: number;
  /** Declared public code (symbol -> probability). Needs 'silent'; 'read' prices dependency changes. */
  code: Readonly<Record<string, number>>;
  /** Always-kept symbol (default 'stop' if declared, else 'silent'). */
  anchor?: string;
  unsafePerContextBudget?: boolean;
  unsafeRekeyResets?: boolean;
  unsafeMenuPublishedOnly?: boolean;
  unsafeDerivedFresh?: boolean;
  /** M31 S7: code in force for a release, a function of the releasing context's accounted remainder only. */
  codeFor?: (rem: number) => Readonly<Record<string, number>>;
  /** M31 S8: each context's share of B, fixed in public before any release (contexts without one use B). */
  shares?: Readonly<Record<string, number>>;
  /** M31 S8: on a published stop, the context's unused share goes to the other active share holders. */
  poolOnStop?: boolean;
  /** M31 UNSOUND: the releasing context picks one of these codes per step (e.g. k from its own doubt). */
  unsafeContextCodes?: readonly Readonly<Record<string, number>>[];
  /** M32 S9: how a declared derive charges its parents ('lazy' is the UNSOUND no-flag variant). */
  declared?: 'upfront' | 'lazy-flag' | 'lazy' | 'deferred';
  /** M32 UNSOUND: menus (and S7 codes) of a derived record's holders ignore the parents it flows to. */
  unsafeIgnoreCaps?: boolean;
  /**
   * M33 UNSOUND (the M32 behaviour): a release by a context that holds both a parent and its declared derivative
   * still uses up the derive's cap, although the parent is already charged in full for that release. The cap
   * then runs out without the parent being charged, and later releases by derivative-only holders go free.
   */
  unsafeCoveredUsesCap?: boolean;
  /**
   * M33 UNSOUND (the M32 behaviour): lazy + flag caps later flows at d - 1, so the parent is charged at most d in
   * total. The flag argument needs 1 + min(c, d): the cap must start at d. Seen above 1 at B = 6 for N = 5..8.
   */
  unsafeLazyCapMinusFlag?: boolean;
  /** M34 S12: a created value outside its declared domain is refused (default) or kept unbounded (S5 below it). */
  outOfDomain?: 'refuse' | 's5';
  /** M34 UNSOUND: values are not checked against the declared domain at creation. */
  unsafeSkipDomainCheck?: boolean;
  /** M34 UNSOUND N16: a derive of a derive is analyzed on the root's domain, not on its parent's output domain. */
  unsafeChainRootDomain?: boolean;
  /** M34 UNSOUND N17 (lazy): a chained derive shrinks its parent's cap to its own d (one shared cap, the smallest). */
  unsafeChainMinCap?: boolean;
  /** M34 UNSOUND N18 (upfront): a derive of a declared-derived record charges that record's parents, not it. */
  unsafeChainSkipsParent?: boolean;
  /** M35 UNSOUND N19 (deferred): a read charges pending edges only up to the first parent nobody has read. */
  unsafeDeferStopsAtUnread?: boolean;
  /** M35 UNSOUND N20 (deferred): charges through one edge take the largest need, not the sum (siblings free). */
  unsafeDeferMaxNotSum?: boolean;
  /** M35 UNSOUND N21 (deferred): pending charges fire at the holder's first non-anchor release, not at the read. */
  unsafeDeferPrivateTrigger?: boolean;
}

/** M34: how deriveSpec charged a derive. */
export interface SpecDerive {
  key: number;
  /** Computed d (bits), or null for an S5 fallback. */
  d: number | null;
  /** Why the derive fell back to S5 (absent when d was computed). */
  fallback?: 'unbounded-spec' | 'unbounded-parent' | 'no-declared-mode' | 'several-parents';
}

/** M32 S9: a declared derive edge from a derived version to its parents (S5 closure), with its cap left. */
interface Edge {
  parents: number[];
  d: number;
  left: number;
  /** M35 S14: a deferred upfront edge, charged when the child or a descendant is first read. */
  pending?: boolean;
  /** M35: bits charged through this edge so far (<= d). */
  paid?: number;
  /**
   * M35: the read versions at or below the child that are charged through this edge, none a function of another,
   * each with the bits charged for it (a later read of an ancestor of some of them takes their place).
   */
  seen?: [number, number][];
}

/** M30: symbols the releasing context may send now, from its released state (planner split). */
export type Validity = (symbol: string) => boolean;

export interface Version {
  idx: number;
  record: string;
  /** Identity of the underlying secret value; a sound rekey never changes it, rotateSecret always does. */
  secret: number;
  used: number;
  /** Charges from releases delivered to the main observer O1 (used only by the unsafe published-only menu). */
  publishedUsed: number;
  /** M30 S5: versions this one was derived from (closed under ancestry), by stable id. */
  ancestors: number[];
  /** M34: public domain of the value (null = unbounded: derives below fall back to S5; undefined = none given). */
  domain?: Domain | null;
  /** M34 S13: upper bound on the number of values this version can take (a child of it takes no more). */
  count?: number;
  /** M34: the domain of the root this version descends from (used only by the UNSOUND N16 control). */
  rootDomain?: Domain | null;
}

interface Key {
  version: number;
  revoked: boolean;
}

export type RecordResult =
  | { ok: true; published: string; bits: number; charged: number[] }
  | { ok: false; reason: 'unauthorized' | 'unknown-symbol' | 'unaffordable' | 'revoked' };

export class RecordLedger {
  readonly policy: RecordPolicy;
  readonly prices: Map<string, number>;
  readonly anchor: string;
  readonly versions: Version[] = [];
  private readonly priceCache = new Map<object, Map<string, number>>();
  private readonly shareOf = new Map<string, number>();
  private readonly retired = new Set<string>();
  private readonly keys = new Map<number, Key>();
  private readonly live = new Map<string, number>(); // record -> live version idx
  private readonly taint = new Map<string, Set<number>>();
  private readonly ctxUsed = new Map<string, number>(); // `${ctx}|${v}` (per-context unsafe mode)
  private readonly edges = new Map<number, Edge>(); // M32: derived version idx -> declared edge
  private readonly values = new Map<number, string>(); // M34: version idx -> value (only for records given one)
  private nextKey = 1;
  private nextSecret = 1;

  constructor(policy: RecordPolicy) {
    this.policy = policy;
    this.prices = priceCode(policy.code);
    const cmax = Math.max(...this.prices.values());
    if (!Number.isFinite(policy.B) || cmax > policy.B + 1e-9) throw new Error('every symbol must fit in B');
    this.anchor = policy.anchor ?? (this.prices.has('stop') ? 'stop' : 'silent');
    if (!this.prices.has(this.anchor) || this.anchor === 'read') throw new Error(`bad anchor '${this.anchor}'`);
    this.priceCache.set(policy.code, this.prices);
    for (const [c, b] of Object.entries(policy.shares ?? {})) this.shareOf.set(c, b);
  }

  /** Prices of a declared code (checked to fit B and to hold the anchor). */
  pricesOf(code: Readonly<Record<string, number>>): Map<string, number> {
    let p = this.priceCache.get(code);
    if (!p) {
      p = priceCode(code);
      if (Math.max(...p.values()) > this.policy.B + 1e-9) throw new Error('every symbol must fit in B');
      if (!p.has(this.anchor)) throw new Error('every code must hold the anchor');
      this.priceCache.set(code, p);
    }
    return p;
  }

  /** M31: the code in force for ctx's next release (S7), or the context's private pick (unsafe control). */
  codeAt(ctx: string, choose?: number): Readonly<Record<string, number>> {
    const u = this.policy.unsafeContextCodes;
    if (u && choose !== undefined) return u[choose] as Readonly<Record<string, number>>;
    if (this.policy.codeFor) return this.policy.codeFor(this.remaining(ctx));
    return this.policy.code;
  }

  shareLeft(ctx: string): number | undefined {
    const s = this.shareOf.get(ctx);
    if (s === undefined) return undefined;
    let mx = 0;
    for (const [k, v] of this.ctxUsed) if (k.startsWith(`${ctx}|`)) mx = Math.max(mx, v);
    return s - mx;
  }

  /** M31 S8 pooling: ctx's unused share is split equally among the other active share holders. */
  private retire(ctx: string): void {
    const left = this.shareLeft(ctx);
    if (left === undefined || this.retired.has(ctx)) return;
    this.retired.add(ctx);
    this.shareOf.set(ctx, (this.shareOf.get(ctx) as number) - left);
    const act = [...this.shareOf.keys()].filter((c) => !this.retired.has(c));
    for (const c of act) this.shareOf.set(c, (this.shareOf.get(c) as number) + left / act.length);
  }

  /**
   * Creates a record with a fresh secret value and returns its first key. M34 S12: with a public `domain`, the
   * value (if given) is checked against it: outside the domain the record is refused (throws), or under
   * outOfDomain 's5' kept with an unbounded domain, so that every derive from it falls back to S5.
   */
  create(record: string, opts: { domain?: Domain; value?: string } = {}): number {
    if (this.live.has(record)) throw new Error(`record '${record}' exists`);
    let dom: Domain | null | undefined = opts.domain;
    if (dom && opts.value !== undefined && !this.policy.unsafeSkipDomainCheck && !inDomain(opts.value, dom)) {
      if ((this.policy.outOfDomain ?? 'refuse') === 'refuse') throw new Error(`create: value of '${record}' is outside its declared domain`);
      dom = null;
    }
    const key = this.newVersion(record, this.nextSecret++);
    const v = this.versions[this.versions.length - 1] as Version;
    if (dom !== undefined) {
      v.domain = dom;
      if (dom) v.count = domainSize(dom);
      v.rootDomain = opts.domain ?? null;
    }
    if (opts.value !== undefined) this.values.set(v.idx, opts.value);
    return key;
  }

  /**
   * M34 S12 (S11 wired in): a scheduled, public derive of `record` from one parent through `spec`. d is
   * computed by the range analyzer over the parent's domain and charged as a declared derive; the derived value
   * (when the parent has one) is compile(spec)(parent value), and the new record's domain is the analyzer's
   * output domain. Falls back to S5 full inheritance when the spec or the parent's domain is unbounded, when
   * the policy has no declared mode, or for several parents. Throws as deriveDeclared does when a parent cannot
   * pay the upfront charge.
   */
  deriveSpec(record: string, parents: string | string[], spec: Spec, opt: AnalyzeOptions = {}): SpecDerive {
    const ps = Array.isArray(parents) ? parents : [parents];
    const pv = ps.map((p) => {
      const i = this.live.get(p);
      if (i === undefined) throw new Error(`unknown record '${p}'`);
      return this.versions[i] as Version;
    });
    const one = pv.length === 1 ? (pv[0] as Version) : undefined;
    const dom = one ? (this.policy.unsafeChainRootDomain ? one.rootDomain : one.domain) : undefined;
    let b = one && dom ? analyze(spec, dom, opt) : null;
    // S13: a function of the parent takes no more values than the parent (the bound of a chained derive is
    // capped by its parent's count, e.g. the length of a 3-valued record has 3 values, not 10).
    if (b && one?.count !== undefined && one.count < b.count) b = { ...b, count: one.count, d: Math.log2(one.count) };
    let fallback: SpecDerive['fallback'];
    if (!one) fallback = 'several-parents';
    else if (!dom) fallback = 'unbounded-parent';
    else if (!b) fallback = 'unbounded-spec';
    else if (!this.policy.declared) fallback = 'no-declared-mode';
    const key = fallback || !b ? this.deriveFrom(record, ps) : this.deriveDeclared(record, ps, b.d);
    const v = this.versions[this.versions.length - 1] as Version;
    // The derived record's values are compile(spec)'s outputs: bounded by the analyzer's output domain when it
    // has one. After an S5 fallback with no bound, the record is unbounded too.
    v.domain = b ? b.out : null;
    if (b) v.count = b.count;
    v.rootDomain = one ? (one.rootDomain ?? null) : null;
    if (one) {
      const x = this.values.get(one.idx);
      if (x !== undefined) {
        const y = compile(spec)(x);
        if (v.domain && !inDomain(y, v.domain)) v.domain = null; // never trust a bound the value breaks
        this.values.set(v.idx, y);
      }
    }
    return fallback ? { key, d: null, fallback } : { key, d: (b as { d: number }).d };
  }

  /**
   * M34: ctx reads the value behind `key`. The only way a value leaves the ledger, and always a read (S4): it
   * taints ctx with the version (a charged 'read' if ctx is already tainted by something else).
   */
  readValue(ctx: string, key: number, observer = 'O1', valid?: Validity): { ok: true; value: string } | { ok: false; reason: string } {
    const k = this.keys.get(key);
    if (!k) return { ok: false, reason: 'unauthorized' };
    const x = this.values.get(k.version);
    if (x === undefined) return { ok: false, reason: 'no-value' };
    const r = this.read(ctx, key, observer, valid);
    return r.ok ? { ok: true, value: x } : { ok: false, reason: r.reason };
  }

  /** M34: the public domain of a record's live version (null = unbounded, undefined = none declared). */
  domainOf(record: string): Domain | null | undefined {
    const i = this.live.get(record);
    return i === undefined ? undefined : (this.versions[i] as Version).domain;
  }

  /** M34: the secret id behind a record's live version. */
  secretOf(record: string): number {
    const i = this.live.get(record);
    if (i === undefined) throw new Error(`unknown record '${record}'`);
    return (this.versions[i] as Version).secret;
  }

  /**
   * M30 S5: `ctx` writes a new record derived from (or a copy of) what it holds, e.g. a token minted from a
   * key. The new version carries a fresh secret id and, as ancestors, every version in ctx's taint closure.
   * Writing is not a release here: in the checks a derive is a scheduled, public event. A derive that a
   * tainted context can choose to make or not is itself a choice and must be a charged symbol.
   */
  derive(record: string, ctx: string): number {
    if (this.live.has(record)) throw new Error(`record '${record}' exists`);
    const t = this.taint.get(ctx);
    if (!t) throw new Error(`derive: unknown context '${ctx}'`);
    const anc = this.policy.unsafeDerivedFresh ? [] : this.closure(t);
    return this.newVersion(record, this.nextSecret++, anc);
  }

  /** M30: a scheduled writer derives `record` from the live versions of `parents` (same rule as derive). */
  deriveFrom(record: string, parents: string[]): number {
    if (this.live.has(record)) throw new Error(`record '${record}' exists`);
    const vs = parents.map((p) => {
      const v = this.live.get(p);
      if (v === undefined) throw new Error(`unknown record '${p}'`);
      return v;
    });
    return this.newVersion(record, this.nextSecret++, this.policy.unsafeDerivedFresh ? [] : this.closure(vs));
  }

  /**
   * M32 S9: a scheduled, public derive with declared leak d (bits). The new record gets its own balance and
   * no full ancestors; its parents (and their S5 ancestors) are charged at most d bits in total through it.
   * Refused (throws) if a parent cannot pay the derive-time charge while keeping the anchor reserve.
   */
  deriveDeclared(record: string, parents: string[], d: number): number {
    const mode = this.policy.declared;
    if (!mode) throw new Error('deriveDeclared needs policy.declared');
    if (!(d >= 0)) throw new Error('declared d must be >= 0');
    if (this.live.has(record)) throw new Error(`record '${record}' exists`);
    let vs = parents.map((p) => {
      const v = this.live.get(p);
      if (v === undefined) throw new Error(`unknown record '${p}'`);
      return v;
    });
    if (this.policy.unsafeChainSkipsParent && mode === 'upfront') {
      // N18 UNSOUND: a parent that is itself a declared derive is replaced by its own parents.
      vs = [...new Set(vs.flatMap((i) => this.edges.get(i)?.parents ?? [i]))];
    }
    if (this.policy.unsafeChainMinCap && mode !== 'upfront') {
      // N17 UNSOUND: the chain keeps one cap, its smallest d (the parent's edge shrinks to d).
      for (const i of vs) {
        const e = this.edges.get(i);
        if (e) e.left = Math.min(e.left, d);
      }
    }
    const now = mode === 'upfront' ? d : mode === 'lazy-flag' ? Math.min(1, d) : 0;
    const cap = mode === 'upfront' || mode === 'deferred' ? 0 : mode === 'lazy-flag' ? (this.policy.unsafeLazyCapMinusFlag ? Math.max(0, d - now) : d) : d;
    const anchorP = this.prices.get(this.anchor) as number;
    const amounts = this.flow(vs, now);
    for (const [i, a] of amounts) {
      if (a > 0 && (this.versions[i] as Version).used + a > this.policy.B - anchorP + 1e-9) throw new Error('derive: a parent cannot pay the declared charge');
    }
    for (const [i, a] of this.flow(vs, now, true)) (this.versions[i] as Version).used += a;
    const key = this.newVersion(record, this.nextSecret++, []);
    const edge: Edge = { parents: this.closure(vs), d, left: cap };
    if (mode === 'deferred') Object.assign(edge, { pending: true, paid: 0, seen: [] });
    this.edges.set(this.versions.length - 1, edge);
    return key;
  }

  /** M35: v and every version above it through pending (deferred) edges. */
  private pendingPath(v: number): Set<number> {
    const out = new Set<number>([v]);
    const todo = [v];
    while (todo.length) {
      const e = this.edges.get(todo.pop() as number);
      if (!e?.pending) continue;
      for (const p of e.parents) if (!out.has(p)) (out.add(p), todo.push(p));
    }
    return out;
  }

  /** M35: is version i held (in any context's taint)? */
  private isRead(i: number): boolean {
    for (const t of this.taint.values()) if (t.has(i)) return true;
    return false;
  }

  /**
   * M35 S14: charges the first read of version v puts on the parents of pending edges above it (amount per
   * version). With `commit` the edges record v and what they were paid. Idempotent: a second read of v (or of
   * anything already covered) charges nothing.
   */
  private settle(v: number, commit: boolean): Map<number, number> {
    const amounts = new Map<number, number>();
    const path = this.pendingPath(v);
    const todo: { node: number; need: number }[] = [{ node: v, need: Infinity }];
    const done = new Set<number>();
    while (todo.length) {
      const { node, need } = todo.pop() as { node: number; need: number };
      if (done.has(node)) continue;
      done.add(node);
      const e = this.edges.get(node);
      if (!e?.pending) continue;
      const seen = e.seen as [number, number][];
      if (seen.some(([y]) => path.has(y))) continue; // v is a function of a version already paid for below e
      const n = Math.min(need, e.d);
      const paid = e.paid as number;
      // Earlier reads below e that are functions of v: v's charge includes what they already paid.
      const sub = seen.filter(([y]) => y !== v && this.pendingPath(y).has(v));
      const credit = sub.reduce((a, [, c]) => a + c, 0);
      const delta = this.policy.unsafeDeferMaxNotSum ? Math.max(0, n - paid) : Math.max(0, Math.min(n - credit, e.d - paid));
      if (commit) {
        e.seen = [...seen.filter((x) => !sub.includes(x)), [v, credit + delta]];
        e.paid = paid + delta;
      }
      if (delta > 0) for (const [i, a] of this.flow(e.parents, delta)) amounts.set(i, (amounts.get(i) ?? 0) + a);
      for (const p of e.parents) {
        if (!this.edges.get(p)?.pending) continue;
        if (this.policy.unsafeDeferStopsAtUnread && !this.isRead(p)) continue; // N19 UNSOUND
        todo.push({ node: p, need: n });
      }
    }
    return amounts;
  }

  /** M35: true if the first read of v can be paid (every parent keeps its anchor reserve). */
  private settleAffordable(v: number): boolean {
    const anchorP = this.prices.get(this.anchor) as number;
    for (const [i, a] of this.settle(v, false)) if ((this.versions[i] as Version).used + a > this.policy.B - anchorP + 1e-9) return false;
    return true;
  }

  private settleCommit(v: number): void {
    for (const [i, a] of this.settle(v, true)) (this.versions[i] as Version).used += a;
  }

  /** M35: bits charged so far through the deferred edge into `record`'s live version (undefined if none). */
  deferredPaid(record: string): number | undefined {
    const i = this.live.get(record);
    return i === undefined ? undefined : this.edges.get(i)?.paid;
  }

  /**
   * M32: amounts a charge of `bits` to the versions `start` (and their S5 ancestors) puts on every version,
   * flowing through declared edges as min(amount, cap left). With `commit`, edge caps are used up.
   */
  private flow(start: Iterable<number>, bits: number, commit = false): Map<number, number> {
    const amt = new Map<number, number>();
    for (const i of this.closure(start)) amt.set(i, bits);
    for (let i = this.versions.length - 1; i >= 0; i -= 1) {
      const a = amt.get(i);
      const e = this.edges.get(i);
      if (!a || !e) continue;
      const f = Math.min(a, e.left);
      if (f <= 0) continue;
      const ps = this.closure(e.parents);
      // M33 S10: if every parent is already charged at least the full amount for this release (the releasing
      // context holds them, or another path reached them in full), the release costs the cap nothing.
      if (!this.policy.unsafeCoveredUsesCap && ps.every((p) => (amt.get(p) ?? 0) >= a - 1e-12)) continue;
      if (commit) e.left -= f;
      for (const p of ps) amt.set(p, Math.max(amt.get(p) ?? 0, f));
    }
    return amt;
  }

  /** M32: per version a release by a holder of `vs` can reach, the most it can be charged (Infinity = full). */
  private reach(vs: Iterable<number>): Map<number, number> {
    const cap = new Map<number, number>();
    for (const i of this.closure(vs)) cap.set(i, Infinity);
    for (let i = this.versions.length - 1; i >= 0; i -= 1) {
      const c = cap.get(i);
      const e = this.edges.get(i);
      if (c === undefined || !e) continue;
      const f = Math.min(c, e.left);
      if (f <= 0) continue;
      for (const p of this.closure(e.parents)) cap.set(p, Math.max(cap.get(p) ?? 0, f));
    }
    return cap;
  }

  /** Versions charged by a release of a context holding `vs`: the versions and all their ancestors. */
  closure(vs: Iterable<number>): number[] {
    const out = new Set<number>();
    for (const i of vs) {
      out.add(i);
      for (const a of (this.versions[i] as Version).ancestors) out.add(a);
    }
    return [...out].sort((a, b) => a - b);
  }

  private newVersion(record: string, secret: number, ancestors: number[] = []): number {
    const idx = this.versions.length;
    this.versions.push({ idx, record, secret, used: 0, publishedUsed: 0, ancestors: [...ancestors] });
    this.live.set(record, idx);
    return this.issue(idx);
  }

  private issue(version: number): number {
    const id = this.nextKey++;
    this.keys.set(id, { version, revoked: false });
    return id;
  }

  /**
   * S3: re-issues access to the same secret value. The old key is revoked (refused for new reads); the
   * version, its charge and every taint are kept. Under unsafeRekeyResets the new key opens a new
   * version with used 0 for the same secret (the wrong design).
   */
  rekey(oldKey: number): number {
    const k = this.keys.get(oldKey);
    if (!k || k.revoked) throw new Error('rekey: unknown or revoked key');
    k.revoked = true;
    const v = this.versions[k.version] as Version;
    if (this.policy.unsafeRekeyResets) return this.newVersion(v.record, v.secret, v.ancestors);
    return this.issue(k.version);
  }

  /** A new secret value for the record (true rotation): revoke every key of the record, fresh version. */
  rotateSecret(record: string): number {
    for (const k of this.keys.values()) if ((this.versions[k.version] as Version).record === record) k.revoked = true;
    return this.newVersion(record, this.nextSecret++);
  }

  open(ctx: string): void {
    if (!this.taint.has(ctx)) this.taint.set(ctx, new Set());
  }

  /**
   * M33: a scheduled, public start where ctx is handed several records at once before it releases anything
   * (e.g. a context that holds a key and a token derived from it). Not a release; refused once ctx is tainted.
   */
  openWith(ctx: string, keys: number[]): void {
    this.open(ctx);
    const t = this.taint.get(ctx) as Set<number>;
    if (t.size > 0) throw new Error('openWith: context already holds records');
    for (const id of keys) {
      const k = this.keys.get(id);
      if (!k || k.revoked) throw new Error('openWith: unknown or revoked key');
      if (this.policy.declared === 'deferred' && !this.policy.unsafeDeferPrivateTrigger) {
        if (!this.settleAffordable(k.version)) throw new Error('openWith: a parent cannot pay the deferred charge');
        this.settleCommit(k.version);
      }
      t.add(k.version);
    }
  }

  taintOf(ctx: string): number[] {
    return [...(this.taint.get(ctx) ?? [])].sort((a, b) => a - b);
  }

  private usedFor(ctx: string, v: Version, menu: boolean): number {
    if (this.policy.unsafePerContextBudget) return this.ctxUsed.get(`${ctx}|${v.idx}`) ?? 0;
    if (menu && this.policy.unsafeMenuPublishedOnly) return v.publishedUsed;
    return v.used;
  }

  /** Remaining bits for ctx's menu: min over its taint (Infinity if untainted). */
  remaining(ctx: string): number {
    const t = this.taint.get(ctx);
    if (!t || t.size === 0) return Infinity;
    let rem = Infinity;
    const sh = this.shareOf.get(ctx);
    for (const i of this.closure(t)) {
      rem = Math.min(rem, this.policy.B - this.usedFor(ctx, this.versions[i] as Version, true));
      if (sh !== undefined) rem = Math.min(rem, sh - (this.ctxUsed.get(`${ctx}|${i}`) ?? 0));
    }
    if (this.edges.size > 0 && !this.policy.unsafeIgnoreCaps) {
      // M32: a parent reached through a declared edge constrains the menu unless the cap left on the path
      // stays below its remainder minus the anchor price (then no release can push it past B).
      const anchorP = this.prices.get(this.anchor) as number;
      for (const [i, c] of this.reach(t)) {
        if (c === Infinity) continue;
        const r = this.policy.B - this.usedFor(ctx, this.versions[i] as Version, true);
        if (c + anchorP > r + 1e-12) rem = Math.min(rem, r);
      }
    }
    return rem;
  }

  /** The M28 affordable set: anchor + every symbol with full price <= rem - anchor price. */
  menu(ctx: string, valid?: Validity, choose?: number): { rem: number; members: string[]; mass: number; code: Readonly<Record<string, number>> } {
    const rem = this.remaining(ctx);
    const code = this.codeAt(ctx, choose);
    const prices = this.pricesOf(code);
    const lim = rem - (prices.get(this.anchor) as number) + 1e-12;
    const members: string[] = [];
    let mass = 0;
    for (const [sym, b] of prices) {
      if (sym !== this.anchor && (b > lim || (valid && !valid(sym)))) continue;
      members.push(sym);
      mass += code[sym] as number;
    }
    return { rem, members, mass, code };
  }

  /**
   * ctx reads the record version behind `key`. Refused for a revoked key. S4: if ctx is already tainted
   * and does not yet hold this version, the read is a charged release of 'read' (to `observer`).
   */
  read(ctx: string, key: number, observer = 'O1', valid?: Validity): RecordResult {
    const t = this.taint.get(ctx);
    const k = this.keys.get(key);
    if (!t || !k) return { ok: false, reason: 'unauthorized' };
    if (k.revoked) return { ok: false, reason: 'revoked' };
    let res: RecordResult = { ok: true, published: 'read', bits: 0, charged: [] };
    const defer = this.policy.declared === 'deferred' && !this.policy.unsafeDeferPrivateTrigger;
    if (defer && !this.settleAffordable(k.version)) return { ok: false, reason: 'unaffordable' };
    if (t.size > 0 && !t.has(k.version)) {
      if (!this.pricesOf(this.codeAt(ctx)).has('read')) return { ok: false, reason: 'unknown-symbol' };
      res = this.charge(ctx, 'read', observer, valid);
      if (!res.ok) return res;
    }
    if (defer) this.settleCommit(k.version);
    t.add(k.version);
    return res;
  }

  /** ctx releases `symbol` to `observer` ('O1' is the main observer). Non-members change nothing. */
  release(ctx: string, symbol: string, observer = 'O1', valid?: Validity, choose?: number): RecordResult {
    if (!this.taint.has(ctx)) return { ok: false, reason: 'unauthorized' };
    if (symbol === 'read' || !this.pricesOf(this.codeAt(ctx, choose)).has(symbol)) return { ok: false, reason: 'unknown-symbol' };
    const r = this.charge(ctx, symbol, observer, valid, choose);
    if (r.ok && symbol === 'stop' && this.policy.poolOnStop) this.retire(ctx);
    return r;
  }

  private charge(ctx: string, symbol: string, observer: string, valid?: Validity, choose?: number): RecordResult {
    if (this.policy.declared === 'deferred' && this.policy.unsafeDeferPrivateTrigger && symbol !== this.anchor) {
      // N21 UNSOUND: the pending charges of what ctx holds fire only now, when ctx chooses a non-anchor symbol.
      for (const v of this.taint.get(ctx) ?? []) this.settleCommit(v);
    }
    const m = this.menu(ctx, valid, choose);
    if (!m.members.includes(symbol)) return { ok: false, reason: 'unaffordable' };
    const bits = Math.max(0, (this.pricesOf(m.code).get(symbol) as number) + Math.log2(m.mass));
    const amounts = this.flow(this.taint.get(ctx) as Set<number>, bits, true);
    const t: number[] = [];
    for (const [i, a] of [...amounts].sort((x, y) => x[0] - y[0])) {
      if (a <= 0) continue;
      t.push(i);
      const v = this.versions[i] as Version;
      v.used += a;
      if (observer === 'O1') v.publishedUsed += a;
      const key = `${ctx}|${i}`;
      this.ctxUsed.set(key, (this.ctxUsed.get(key) ?? 0) + a);
    }
    return { ok: true, published: symbol, bits, charged: t };
  }

  /** Total charge to one underlying secret value (summed over versions that hold it). */
  secretCharge(secret: number): number {
    let s = 0;
    for (const v of this.versions) if (v.secret === secret) s += v.used;
    return s;
  }

  liveKeyOf(record: string): number {
    const v = this.live.get(record);
    for (const [id, k] of this.keys) if (k.version === v && !k.revoked) return id;
    throw new Error(`no live key for '${record}'`);
  }

  clone(): RecordLedger {
    const c = new RecordLedger(this.policy);
    for (const v of this.versions) c.versions.push({ ...v, ancestors: [...v.ancestors] });
    for (const [id, k] of this.keys) c.keys.set(id, { ...k });
    for (const [r, v] of this.live) c.live.set(r, v);
    for (const [k, v] of this.taint) c.taint.set(k, new Set(v));
    for (const [k, v] of this.ctxUsed) c.ctxUsed.set(k, v);
    for (const [k, v] of this.shareOf) c.shareOf.set(k, v);
    for (const k of this.retired) c.retired.add(k);
    for (const [k, e] of this.edges) c.edges.set(k, { ...e, parents: [...e.parents], ...(e.seen ? { seen: e.seen.map(([a, b]) => [a, b] as [number, number]) } : {}) });
    for (const [k, x] of this.values) c.values.set(k, x);
    c.nextKey = this.nextKey;
    c.nextSecret = this.nextSecret;
    return c;
  }

  stateKey(): string {
    return JSON.stringify([
      this.versions.map((v) => [v.secret, +v.used.toFixed(9), +v.publishedUsed.toFixed(9)]),
      [...this.keys].map(([i, k]) => [i, k.version, k.revoked]),
      [...this.taint].map(([k, v]) => [k, [...v].sort()]),
      [...this.ctxUsed].map(([k, v]) => [k, +v.toFixed(9)]).sort(),
      [...this.shareOf].map(([k, v]) => [k, +v.toFixed(9), this.retired.has(k)]),
      [...this.edges].map(([k, e]) => [k, +e.left.toFixed(9), e.paid === undefined ? null : +e.paid.toFixed(9), e.seen ? e.seen.map(([a, b]) => `${a}:${b.toFixed(9)}`).sort() : null]),
    ]);
  }
}

/** One reader context in a shared-record scenario. */
export interface Reader {
  name: string;
  /** Records read at the start of `fromRound` (in order). A later record is a charged dependency change. */
  reads: string[];
  fromRound: number;
  /** Observer that receives this context's releases ('O1' main; anything else is an unpublished drain). */
  observer: string;
  /** If set, the context always tries this symbol (its choice depends on no secret varied in the check). */
  fixed?: string;
  /** Let the context choose, each round, whether to read `optionalRead` (a choice: charged when tainted). */
  optionalRead?: string;
}

export interface SharedScenario {
  records: string[];
  readers: Reader[];
  /** M30: records written at the start by a minting context that reads `from` (scheduled, public). */
  derive?: { record: string; from: string[] }[];
  /** Rounds at the start of which the first record is rekeyed (a public, scheduled event). */
  rekeyAt?: number[];
  /** Secret value whose leak is measured (default 1, the first record's first value). */
  secret?: number;
  limit?: number;
}

/**
 * Exhaustive check over all secret-dependent choices of the readers (every non-fixed reader chooses any
 * declared symbol each round; a non-member is replaced by the anchor). The joint transcript is every event
 * to every observer, tagged with context and observer. Returns distinct joint transcripts, distinct O1-only
 * transcripts, the Kraft sum over joint transcripts of 2^-(charge to the measured secret), and the largest
 * charge to that secret. Sound designs keep joint <= 2^B and Kraft <= 1.
 */
export function sharedViews(R: number, policy: RecordPolicy, sc: SharedScenario): { joint: number; o1: number; kraft: number; maxSecret: number } {
  const syms = Object.keys(policy.code).filter((s) => s !== 'read');
  const secret = sc.secret ?? 1;
  const seen = new Map<string, number>();
  const o1 = new Set<string>();
  const visited = new Set<string>();
  let maxSecret = 0;
  const limit = sc.limit ?? 200000;
  const init = new RecordLedger(policy);
  for (const r of sc.records) init.create(r);
  for (const d of sc.derive ?? []) {
    init.deriveFrom(d.record, d.from);
  }
  for (const rd of sc.readers) init.open(rd.name);

  // Each round: rekeys, then readers act in order. A reader's per-round step is (optional read) + symbol.
  type Step = { led: RecordLedger; tr: string[] };
  const dfs = (st: Step, r: number, i: number): void => {
    if (seen.size > limit) return;
    const key = `${r}|${i}|${st.tr.join(',')}|${st.led.stateKey()}`;
    if (visited.has(key)) return;
    visited.add(key);
    maxSecret = Math.max(maxSecret, st.led.secretCharge(secret));
    if (r === R) {
      const k = st.tr.join(',');
      seen.set(k, Math.min(seen.get(k) ?? Infinity, st.led.secretCharge(secret)));
      o1.add(st.tr.filter((e) => e.endsWith('@O1')).join(','));
      return;
    }
    if (i === sc.readers.length) return dfs(st, r + 1, 0);
    let base = st;
    if (i === 0 && sc.rekeyAt?.includes(r)) {
      const l = st.led.clone();
      l.rekey(l.liveKeyOf(sc.records[0] as string));
      base = { led: l, tr: [...st.tr, 'rekey@all'] };
    }
    const rd = sc.readers[i] as Reader;
    if (r < rd.fromRound) return dfs(base, r, i + 1);
    const prep = base.led.clone();
    const ptr = [...base.tr];
    if (r === rd.fromRound) {
      for (const rec of rd.reads) {
        const res = prep.read(rd.name, prep.liveKeyOf(rec), rd.observer);
        if (res.ok && res.bits > 0) ptr.push(`${rd.name}:read@${rd.observer}`);
        else if (!res.ok) ptr.push(`${rd.name}:readX@${rd.observer}`);
      }
    }
    const canRead = rd.optionalRead !== undefined;
    for (const doRead of canRead && !rd.fixed ? [false, true] : [false]) {
      for (const sym of rd.fixed ? [rd.fixed] : syms) {
        const l = prep.clone();
        const t = [...ptr];
        if (doRead) {
          const before = l.taintOf(rd.name).join();
          const rr = l.read(rd.name, l.liveKeyOf(rd.optionalRead as string), rd.observer);
          if (l.taintOf(rd.name).join() === before) continue; // nothing new to read: same as not reading
          t.push(rr.ok ? `${rd.name}:read@${rd.observer}` : `${rd.name}:readX@${rd.observer}`);
        }
        let res = l.release(rd.name, sym, rd.observer);
        if (!res.ok) res = l.release(rd.name, l.anchor, rd.observer);
        t.push(`${rd.name}:${res.ok ? res.published : 'X'}@${rd.observer}`);
        dfs({ led: l, tr: t }, r, i + 1);
      }
    }
  };
  dfs({ led: init, tr: [] }, 0, 0);
  let kraft = 0;
  for (const u of seen.values()) kraft += 2 ** -u;
  return { joint: seen.size, o1: o1.size, kraft, maxSecret };
}
