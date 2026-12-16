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

  constructor(policy: EpochPolicy) {
    if (!Number.isFinite(policy.B) || policy.B < 0) throw new Error('D3: B must be finite and nonnegative');
    if (!Number.isInteger(policy.rotationCap) || policy.rotationCap < 0) throw new Error('rotationCap must be a nonnegative integer');
    this.policy = policy;
    this.prices = priceCode(policy.code);
    this.cmax = Math.max(...this.prices.values());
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
    return true;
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
    const bits = this.prices.get(symbol);
    if (bits === undefined) return { ok: false, reason: 'unknown-symbol' };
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
    return { ok: true, published: symbol, bits, charged: deps.map((e) => e.id), rotated };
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
