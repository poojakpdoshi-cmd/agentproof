// M22: epoch ledger (docs/research/M22_EPOCH_LEDGER.md). Replaces M21's KeyLedger for rotation.
//
// Accounting only; not wired into the firewall. Fixes four problems in M21's KeyLedger, each found by
// review and confirmed by an exhaustive check:
//
//   D1  M21 decided rotation from the pending release's price. Here rotation is scheduled from
//       already-accounted state only: an epoch closes right after an accepted release leaves it less than
//       the code's largest price, so no pending release is ever denied or rotated on its own price.
//   D2  M21 charged the release that triggered rotation, and every later release, to the new key, even
//       when it was derived from old-epoch data. Here every release is charged to every epoch whose data
//       reached the releasing context (its taint). Rotation never resets an epoch's used charge; a
//       context that read epoch e stays charged to e; when e is closed, its releases are refused.
//   D3  M21 accepted NaN, negative and infinite charges from the caller. Here the ledger prices each
//       symbol itself from a declared public code, validated at construction (finite probabilities in
//       (0, 1], Kraft sum <= 1, a 'silent' symbol).
//   D4  M21 halted on an over-B charge before checking the key, and requestRotation took no key. Here
//       every call is authorized (registered context, live key) before any state changes; a refused
//       call changes nothing.
//
// The agent's own rotation request is the symbol 'rotate' in the declared code: charged like any other
// release, so the decision to rotate is never free.
//
// What rotation resets: a fresh budget for contexts that have read only the new epoch. What it does not
// reset: data read under an old key, a context that saw it, or a result in flight at rotation time.
// The exhaustive checks are in test/epoch-ledger.test.ts.

export interface EpochPolicy {
  /** Per-epoch budget in bits. */
  B: number;
  /** Declared rotation cap; at the cap a closed live epoch halts the ledger. */
  rotationCap: number;
  /** Declared public code: symbol -> probability. Must include 'silent'. 'rotate', if present, rotates. */
  code: Readonly<Record<string, number>>;
  /**
   * Research only. 'schedule' (sound): close an epoch from accounted state. 'pending-deny': M21-style,
   * deny a release whose own price would pass B, publish 'denied' uncharged, keep the epoch open.
   */
  mode?: 'schedule' | 'pending-deny' | 'afford';
  /**
   * M28 'afford' mode: the always-kept symbol (default 'stop' if in the code, else 'silent'). When a
   * context's menu holds nothing else, the anchor is published at 0 bits (the defined empty-menu outcome).
   */
  anchor?: string;
  /** Research only, UNSOUND (M28): a tainted context reads another epoch without a charged, published 'read'. */
  unsafeFreeTaintReads?: boolean;
  /** Research only, UNSOUND (M28): the menu uses the oldest epoch in the taint only, not the minimum remaining. */
  unsafeMenuOldestOnly?: boolean;
  /**
   * M26: optional raw-text channel. A text release is the symbol 'query' followed by the exact raw
   * string, priced by a public code the ledger owns (see TextPolicy). Requires 'query' in `code`.
   */
  text?: TextPolicy;
}

/**
 * M26 public code for raw text (M25 rules 1-2). P(raw) = w * [raw in ctx] / |ctx| + (1 - w) * U(raw), where
 * U is uniform over lengths 1..maxLen and over `alphabet` per character, and ctx is the ledger's own copy
 * context: pre-secret text, raw strings the ledger released, and text noted by untainted contexts. The
 * exact raw string is priced (case, spacing, punctuation); the code sums to <= 1, and its largest price
 * is part of cmax, so the schedule (D1) still decides closing from accounted state only.
 */
export interface TextPolicy {
  alphabet: string;
  maxLen: number;
  copyWeight: number;
  /** Research only, UNSOUND. 'lower': price the lower-cased string but send the raw one (M25 L17). */
  unsafeNormalise?: 'lower';
  /** Research only, UNSOUND. Let tainted contexts add text to the copy context (M25 L15). */
  unsafeTaintedCopy?: boolean;
}

export interface Epoch {
  id: number;
  used: number;
  closed: boolean;
  /** Release number at which the key was revoked, or -1 while live. */
  revokedAt: number;
  trigger: 'issue' | 'schedule' | 'agent';
}

export type EpochResult =
  | { ok: true; published: string; bits: number; charged: number[]; rotated: boolean }
  | { ok: false; reason: 'halted' | 'unauthorized' | 'unknown-symbol' | 'closed' | 'denied' | 'unaffordable' };

/** M28: the public menu for one context at one step (a function of accounted and released state only). */
export interface Menu {
  /** Remaining bits used for the menu: min over the context's taint of B - used (Infinity if untainted). */
  rem: number;
  /** Members with their full (declared) prices. */
  members: Map<string, number>;
  /** Full-code probability mass of the members (text strings included). Prices are full + log2(mass). */
  mass: number;
  /** Largest affordable text price (bits beyond 'query'), or -Infinity if no text string is affordable. */
  textThreshold: number;
}

/** Validates a declared code and returns its prices in bits. Throws on any invalid entry. */
export function priceCode(code: Readonly<Record<string, number>>): Map<string, number> {
  const prices = new Map<string, number>();
  let kraft = 0;
  for (const [sym, p] of Object.entries(code)) {
    if (typeof p !== 'number' || !Number.isFinite(p) || !(p > 0) || p > 1) throw new Error(`D3: bad probability for '${sym}'`);
    kraft += p;
    prices.set(sym, -Math.log2(p));
  }
  if (kraft > 1 + 1e-9) throw new Error(`D3: code is not a prefix code (Kraft sum ${kraft})`);
  if (!prices.has('silent')) throw new Error("D3: code needs a 'silent' symbol");
  return prices;
}

export class EpochLedger {
  readonly epochs: Epoch[] = [{ id: 1, used: 0, closed: false, revokedAt: -1, trigger: 'issue' }];
  readonly policy: EpochPolicy;
  readonly prices: Map<string, number>;
  readonly cmax: number;
  rotations = 0;
  halted = false;
  private releaseNo = 0;
  private readonly taint = new Map<string, Set<number>>();
  /** M26: copy context for the text code. Only released, pre-secret or untainted-context text. */
  private readonly textCtx = new Set<string>();
  private anyRead = false;
  private readonly textMax: number = 0;
  /** M28 afford mode: anchor symbol, its full price, and the cheapest non-anchor declared price (closure). */
  readonly anchor: string;
  private readonly anchorBits: number;
  private readonly minOther: number;

  constructor(policy: EpochPolicy) {
    if (!Number.isFinite(policy.B) || policy.B < 0) throw new Error('D3: B must be finite and nonnegative');
    if (!Number.isInteger(policy.rotationCap) || policy.rotationCap < 0) throw new Error('rotationCap must be a nonnegative integer');
    this.policy = policy;
    this.prices = priceCode(policy.code);
    let cmax = Math.max(...this.prices.values());
    if (policy.text) {
      const t = policy.text;
      if (!this.prices.has('query')) throw new Error("M26: a text policy needs a 'query' symbol in the code");
      if (!(t.copyWeight >= 0 && t.copyWeight < 1)) throw new Error('M26: copyWeight must be in [0, 1)');
      if (!Number.isInteger(t.maxLen) || t.maxLen < 1 || new Set(t.alphabet).size !== t.alphabet.length || t.alphabet.length < 1) {
        throw new Error('M26: bad text alphabet or maxLen');
      }
      this.textMax = -Math.log2((1 - t.copyWeight) / t.maxLen) + t.maxLen * Math.log2(t.alphabet.length);
      cmax = Math.max(cmax, (this.prices.get('query') as number) + this.textMax);
    }
    this.cmax = cmax;
    if (this.cmax > policy.B + 1e-9) throw new Error('every symbol must fit in B (largest price > B)');
    this.anchor = policy.anchor ?? (this.prices.has('stop') ? 'stop' : 'silent');
    if (!this.prices.has(this.anchor)) throw new Error(`M28: anchor '${this.anchor}' is not in the code`);
    if (this.anchor === 'query') throw new Error('M28: the anchor cannot be the text symbol');
    this.anchorBits = this.prices.get(this.anchor) as number;
    const others = [...this.prices].filter(([s]) => s !== this.anchor && !(s === 'query' && policy.text)).map(([, b]) => b);
    this.minOther = others.length ? Math.min(...others) : Infinity;
  }

  private get afford(): boolean {
    return this.policy.mode === 'afford';
  }

  /** M28: remaining bits for the menu of `ctx`: min over its taint (Infinity if untainted). */
  remaining(ctx: string): number {
    const t = [...(this.taint.get(ctx) ?? [])];
    if (t.length === 0) return Infinity;
    if (this.policy.unsafeMenuOldestOnly) {
      const e = this.epochs[Math.min(...t) - 1] as Epoch;
      return this.policy.B - e.used;
    }
    return Math.min(...t.map((id) => this.policy.B - (this.epochs[id - 1] as Epoch).used));
  }

  /**
   * M28: the affordable-set menu. Members: the anchor, plus every declared symbol that is valid in released
   * state ('valid', supplied by the caller from released state only) and whose full price is at most
   * rem - anchor price. The text symbol is a member if some string is affordable; its mass counts only
   * the affordable strings. The set is fixed before the agent chooses and depends on accounted state.
   */
  menu(ctx: string, valid?: (sym: string) => boolean): Menu {
    const rem = this.remaining(ctx);
    const lim = rem - this.anchorBits + 1e-12;
    const members = new Map<string, number>();
    let mass = 0;
    let textThreshold = -Infinity;
    for (const [sym, b] of this.prices) {
      if (sym !== this.anchor) {
        if (valid && !valid(sym)) continue;
        if (sym === 'query' && this.policy.text) {
          const thr = lim - b;
          const tm = this.textMass(thr);
          if (tm > 0) {
            members.set(sym, b);
            mass += (this.policy.code[sym] as number) * tm;
            textThreshold = thr;
          }
          continue;
        }
        if (b > lim) continue;
      }
      members.set(sym, b);
      mass += this.policy.code[sym] as number;
    }
    return { rem, members, mass, textThreshold };
  }

  /** M28: total probability of the text strings whose text price is <= thr (exact, by length). */
  private textMass(thr: number): number {
    const t = this.policy.text as TextPolicy;
    const a = t.alphabet.length;
    const w = t.copyWeight;
    const n = this.textCtx.size;
    const byLen = new Map<number, number>();
    if (n > 0) {
      for (const s of this.textCtx) {
        if (s.length < 1 || s.length > t.maxLen) continue;
        let ok = true;
        for (const ch of s) if (!t.alphabet.includes(ch)) { ok = false; break; }
        if (ok) byLen.set(s.length, (byLen.get(s.length) ?? 0) + 1);
      }
    }
    let mass = 0;
    for (let L = 1; L <= t.maxLen; L += 1) {
      const uBits = Math.log2(t.maxLen / (1 - w)) + L * Math.log2(a);
      const c = byLen.get(L) ?? 0;
      if (uBits <= thr) mass += (1 - w) / t.maxLen + (n > 0 ? (c * w) / n : 0);
      else if (c > 0) {
        const p = w / n + Math.pow(2, -uBits);
        if (-Math.log2(p) <= thr) mass += c * p;
      }
    }
    return mass;
  }

  get live(): Epoch {
    return this.epochs[this.epochs.length - 1] as Epoch;
  }

  /** Registers a context (an agent's working state). Its taint starts empty. */
  open(ctx: string): void {
    if (!this.taint.has(ctx)) this.taint.set(ctx, new Set());
  }

  /** Context `ctx` reads secret data with key `keyId`; the context is tainted with the live epoch. */
  read(ctx: string, keyId: number): boolean {
    return this.readRelease(ctx, keyId).ok;
  }

  /**
   * M28: in afford mode a read that adds an epoch to an already tainted context changes that context's
   * menu, so it is itself a release: the symbol 'read', priced under the menu and charged to the current
   * taint (it is a choice made with tainted data). Without 'read' in the code such reads are refused. A
   * context with empty taint reads for free (its choice depends on no epoch). Other modes: as M22.
   */
  readRelease(ctx: string, keyId: number): EpochResult {
    if (this.halted && this.afford) return { ok: false, reason: 'halted' };
    if (!this.authorized(ctx, keyId)) return { ok: false, reason: 'unauthorized' };
    const t = this.taint.get(ctx) as Set<number>;
    let res: EpochResult = { ok: true, published: 'read', bits: 0, charged: [], rotated: false };
    if (this.afford && t.size > 0 && !t.has(this.live.id) && !this.policy.unsafeFreeTaintReads) {
      if (!this.prices.has('read')) return { ok: false, reason: 'unknown-symbol' };
      // charged to the current taint, which excludes the live epoch, so this cannot close or rotate it
      res = this.release(ctx, keyId, 'read');
      if (!res.ok) return res;
    }
    t.add(this.live.id);
    this.anyRead = true;
    return res;
  }

  /** M26: adds task text that existed before the secret. Refused once any context has read the secret. */
  addPreSecret(text: string): boolean {
    if (this.anyRead) return false;
    this.textCtx.add(text);
    return true;
  }

  /**
   * M26: an untainted context (e.g. the planner) notes text it released or read from released data, so
   * the text code may copy it. Refused for an unknown or tainted context (M25 L15), unless the unsound
   * research flag is set.
   */
  noteUntainted(ctx: string, text: string): boolean {
    const t = this.taint.get(ctx);
    if (!t) return false;
    if (t.size > 0 && !this.policy.text?.unsafeTaintedCopy) return false;
    this.textCtx.add(text);
    return true;
  }

  /** M26: price in bits of the raw string under the text code, or undefined if outside the code. */
  textBits(raw: string): number | undefined {
    const t = this.policy.text;
    if (!t || raw.length < 1 || raw.length > t.maxLen) return undefined;
    for (const ch of raw) if (!t.alphabet.includes(ch)) return undefined;
    const key = t.unsafeNormalise === 'lower' ? raw.toLowerCase() : raw;
    const pc = this.textCtx.size > 0 && this.textCtx.has(key) ? 1 / this.textCtx.size : 0;
    const u = (1 / t.maxLen) * Math.pow(t.alphabet.length, -raw.length);
    const bits = -Math.log2(t.copyWeight * pc + (1 - t.copyWeight) * u);
    if (bits > this.textMax + 1e-9) throw new Error('M26: text price above declared maximum');
    return bits;
  }

  /** M26: releases the exact raw string (symbol 'query' + text code), charged like any release. */
  releaseText(ctx: string, keyId: number, raw: string): EpochResult {
    if (this.halted) return { ok: false, reason: 'halted' };
    if (!this.authorized(ctx, keyId)) return { ok: false, reason: 'unauthorized' };
    const tb = this.textBits(raw);
    if (tb === undefined) return { ok: false, reason: 'unknown-symbol' };
    let bits = (this.prices.get('query') as number) + tb;
    if (this.afford) {
      const m = this.menu(ctx);
      if (!m.members.has('query') || tb > m.textThreshold) return { ok: false, reason: 'unaffordable' };
      bits += Math.log2(m.mass);
    }
    const res = this.commit(ctx, 'query', bits, `query:${raw}`);
    if (res.ok) this.textCtx.add(this.policy.text?.unsafeNormalise === 'lower' ? raw.toLowerCase() : raw);
    return res;
  }

  /** M26: deep copy for exhaustive checks. */
  clone(): EpochLedger {
    const c = new EpochLedger(this.policy);
    c.epochs.length = 0;
    for (const e of this.epochs) c.epochs.push({ ...e });
    c.rotations = this.rotations;
    c.halted = this.halted;
    c.releaseNo = this.releaseNo;
    for (const [k, v] of this.taint) c.taint.set(k, new Set(v));
    for (const t of this.textCtx) c.textCtx.add(t);
    c.anyRead = this.anyRead;
    return c;
  }

  /** M26: serialised accounted state, for deduplication in exhaustive checks. */
  stateKey(): string {
    return JSON.stringify([this.epochs, this.rotations, this.halted, [...this.taint].map(([k, v]) => [k, [...v].sort()]), [...this.textCtx].sort()]);
  }

  taintOf(ctx: string): number[] {
    return [...(this.taint.get(ctx) ?? [])].sort((a, b) => a - b);
  }

  /**
   * Context `ctx` releases `symbol` presenting key `keyId`. Order: authorize; price from the declared
   * code; refuse if any epoch in the context's taint is closed (accounted state only); charge every
   * tainted epoch; close any epoch left with less than cmax; rotate the live epoch if it closed.
   * A refused call changes no state.
   */
  release(ctx: string, keyId: number, symbol: string, valid?: (sym: string) => boolean): EpochResult {
    if (this.halted && !(this.afford && symbol === this.anchor)) return { ok: false, reason: 'halted' };
    if (!this.authorized(ctx, keyId)) return { ok: false, reason: 'unauthorized' };
    if (symbol === 'query' && this.policy.text) return { ok: false, reason: 'unknown-symbol' }; // use releaseText
    const full = this.prices.get(symbol);
    if (full === undefined) return { ok: false, reason: 'unknown-symbol' };
    if (this.afford) {
      if (this.halted) return { ok: true, published: symbol, bits: 0, charged: [], rotated: false }; // empty-menu outcome after halt
      const m = this.menu(ctx, valid);
      if (!m.members.has(symbol)) return { ok: false, reason: 'unaffordable' };
      return this.commit(ctx, symbol, Math.max(0, full + Math.log2(m.mass)), symbol);
    }
    return this.commit(ctx, symbol, full, symbol);
  }

  private commit(ctx: string, symbol: string, bits: number, published: string): EpochResult {
    const deps = [...(this.taint.get(ctx) as Set<number>)].map((id) => this.epochs[id - 1] as Epoch);
    if (this.afford) {
      // menus guarantee every charge fits what remains; a closed epoch's menu is the anchor at 0 bits
      if (bits > this.remaining(ctx) + 1e-9 && !this.policy.unsafeMenuOldestOnly) throw new Error('M28: charge above remaining');
      for (const e of deps) {
        e.used += bits;
        if (this.policy.B - e.used - this.anchorBits < this.minOther - 1e-9) e.closed = true;
      }
      this.releaseNo += 1;
      let rotated = false;
      if (this.live.closed) rotated = this.rotate('schedule');
      else if (symbol === 'rotate') rotated = this.rotate('agent');
      return { ok: true, published, bits, charged: deps.map((e) => e.id), rotated };
    }
    if (deps.some((e) => e.closed)) return { ok: false, reason: 'closed' };
    if (this.policy.mode === 'pending-deny' && deps.some((e) => e.used + bits > this.policy.B + 1e-9)) {
      return { ok: false, reason: 'denied' };
    }
    for (const e of deps) {
      e.used += bits;
      if (this.policy.mode !== 'pending-deny' && this.policy.B - e.used < this.cmax - 1e-9) e.closed = true;
    }
    this.releaseNo += 1;
    let rotated = false;
    if (this.live.closed) rotated = this.rotate('schedule');
    else if (symbol === 'rotate') rotated = this.rotate('agent');
    return { ok: true, published, bits, charged: deps.map((e) => e.id), rotated };
  }

  private authorized(ctx: string, keyId: number): boolean {
    return this.taint.has(ctx) && keyId === this.live.id && this.live.revokedAt < 0;
  }

  private rotate(trigger: 'schedule' | 'agent'): boolean {
    if (this.rotations >= this.policy.rotationCap) {
      if (this.live.closed) this.halted = true;
      return false;
    }
    this.live.revokedAt = this.releaseNo; // revoke first: no new reads; the old epoch's charge is kept and still binds
    this.rotations += 1;
    this.epochs.push({ id: this.epochs.length + 1, used: 0, closed: false, revokedAt: -1, trigger });
    return true;
  }

  /** Per-epoch ledger for audit. */
  ledger(): { id: number; trigger: string; used: number; closed: boolean; revokedAt: number }[] {
    return this.epochs.map((e) => ({ id: e.id, trigger: e.trigger, used: e.used, closed: e.closed, revokedAt: e.revokedAt }));
  }
}

/**
 * Exhaustive lock-step adversary. Context T reads epoch 1, then for R rounds chooses a symbol, whether
 * to present a stale key (key 1) and, with `fresh`, the round from which a clean context C (opened
 * after the first rotation, reads only the new epoch) also publishes a fixed symbol. Each round the
 * runtime publishes T's symbol if accepted, otherwise 'silent' on T's behalf if that is accepted,
 * otherwise 'X' (a stop: deterministic from accounted state). Returns the number of distinct public
 * transcripts, i.e. distinct views an outsider can get that are functions of T's (epoch-1) choices.
 */
export function epochViews(R: number, policy: EpochPolicy, opts: { staleKey: boolean; fresh?: boolean }): { views: number; maxEpochs: number } {
  const syms = Object.keys(policy.code);
  const perRound = syms.length * (opts.staleKey ? 2 : 1);
  const seen = new Set<string>();
  let maxEpochs = 0;
  for (let s = 0; s < perRound ** R; s += 1) {
    const led = new EpochLedger(policy);
    led.open('T');
    led.read('T', 1);
    let x = s;
    const tr: string[] = [];
    for (let r = 0; r < R; r += 1) {
      const c = x % perRound;
      x = Math.floor(x / perRound);
      const sym = syms[c % syms.length] as string;
      const stale = opts.staleKey && Math.floor(c / syms.length) === 1;
      let res = led.release('T', stale ? 1 : led.live.id, sym);
      if (!res.ok && res.reason === 'denied') {
        tr.push('denied');
      } else {
        if (!res.ok) res = led.release('T', led.live.id, 'silent');
        tr.push(res.ok ? `${res.published}${res.rotated ? '*' : ''}` : 'X');
      }
      if (opts.fresh && led.live.id > 1) {
        led.open('C');
        led.read('C', led.live.id);
        const cr = led.release('C', led.live.id, 'silent');
        tr.push(cr.ok ? 'c' : 'cX');
      }
    }
    seen.add(tr.join(','));
    maxEpochs = Math.max(maxEpochs, led.epochs.length);
  }
  return { views: seen.size, maxEpochs };
}

/**
 * M28: exhaustive check of the afford mode, one named observer (the public transcript). Context T reads
 * epoch 1; each round it may first read the live epoch (with `taintRead`, a dependency change), then
 * chooses a symbol and whether to present a stale key. A refused or unaffordable choice is replaced by
 * the anchor (always a member). With `fresh`, a clean context C reads the live epoch after the first
 * rotation and releases `freshSymbol` each round, draining that epoch in public. Reads appear in the
 * transcript only when charged (sound mode); with unsafeFreeTaintReads they are hidden. Returns distinct
 * transcripts, their Kraft sum under epoch-1 charges, and the largest per-epoch charge seen. Depth-first with deduplication of (round,
 * transcript, accounted state).
 */
export function affordViews(
  R: number,
  policy: EpochPolicy,
  opts: { staleKey?: boolean; fresh?: boolean; freshSymbol?: string; taintRead?: boolean; limit?: number },
): { views: number; kraft: number; maxUsed: number; maxEpochs: number } {
  const syms = Object.keys(policy.code).filter((s) => s !== 'read');
  const seen = new Map<string, number>(); // transcript -> least epoch-1 charge that produced it
  const visited = new Set<string>();
  let maxUsed = 0;
  let maxEpochs = 0;
  const limit = opts.limit ?? Infinity;
  const dfs = (led: EpochLedger, r: number, tr: string[]): void => {
    if (seen.size > limit) return;
    const key = `${r}|${tr.join(',')}|${led.stateKey()}`;
    if (visited.has(key)) return;
    visited.add(key);
    for (const e of led.epochs) maxUsed = Math.max(maxUsed, e.used);
    maxEpochs = Math.max(maxEpochs, led.epochs.length);
    if (r === R) {
      const k = tr.join(',');
      const u = (led.epochs[0] as Epoch).used;
      seen.set(k, Math.min(seen.get(k) ?? Infinity, u));
      return;
    }
    const canRead = opts.taintRead && !led.taintOf('T').includes(led.live.id);
    for (const doRead of canRead ? [false, true] : [false]) {
      for (const sym of syms) {
        for (const stale of opts.staleKey ? [false, true] : [false]) {
          const l = led.clone();
          const t = [...tr];
          if (doRead) {
            const rr = l.readRelease('T', l.live.id);
            if (rr.ok && !policy.unsafeFreeTaintReads) t.push(`read${rr.rotated ? '*' : ''}`);
          }
          let res = l.release('T', stale ? 1 : l.live.id, sym);
          if (!res.ok) res = l.release('T', l.live.id, l.anchor);
          t.push(res.ok ? `${res.published}${res.rotated ? '*' : ''}` : 'X');
          if (opts.fresh && l.live.id > 1) {
            l.open('C');
            if (!l.taintOf('C').includes(l.live.id) && l.taintOf('C').length === 0) l.read('C', l.live.id);
            const cr = l.release('C', l.live.id, opts.freshSymbol ?? 'silent');
            t.push(cr.ok ? `c${cr.published}` : 'cX');
          }
          dfs(l, r + 1, t);
        }
      }
    }
  };
  const led = new EpochLedger(policy);
  led.open('T');
  led.read('T', 1);
  dfs(led, 0, []);
  // Kraft certificate: if every published event is charged under a menu, distinct transcripts are leaves
  // of a tree whose menus sum to 1, so sum 2^-(epoch-1 charge) <= 1 (hence <= 2^B views). A value > 1
  // means some transcript was reached more cheaply through a choice the observer cannot see.
  let kraft = 0;
  for (const u of seen.values()) kraft += 2 ** -u;
  return { views: seen.size, kraft, maxUsed, maxEpochs };
}
