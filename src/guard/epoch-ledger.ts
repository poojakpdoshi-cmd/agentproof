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
  mode?: 'schedule' | 'pending-deny';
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
  | { ok: false; reason: 'halted' | 'unauthorized' | 'unknown-symbol' | 'closed' | 'denied' };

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
    if (!this.authorized(ctx, keyId)) return false;
    (this.taint.get(ctx) as Set<number>).add(this.live.id);
    this.anyRead = true;
    return true;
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
    const res = this.commit(ctx, 'query', (this.prices.get('query') as number) + tb, `query:${raw}`);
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
  release(ctx: string, keyId: number, symbol: string): EpochResult {
    if (this.halted) return { ok: false, reason: 'halted' };
    if (!this.authorized(ctx, keyId)) return { ok: false, reason: 'unauthorized' };
    if (symbol === 'query' && this.policy.text) return { ok: false, reason: 'unknown-symbol' }; // use releaseText
    const bits = this.prices.get(symbol);
    if (bits === undefined) return { ok: false, reason: 'unknown-symbol' };
    return this.commit(ctx, symbol, bits, symbol);
  }

  private commit(ctx: string, symbol: string, bits: number, published: string): EpochResult {
    const deps = [...(this.taint.get(ctx) as Set<number>)].map((id) => this.epochs[id - 1] as Epoch);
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
