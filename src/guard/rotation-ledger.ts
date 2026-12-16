// M21: closing L8 and L9 (docs/research/M21_ROTATION_RULES.md).
//
// Accounting only; not wired into the firewall. Two pieces:
//
//   stagedReleaseBits  The ledger, not the agent, prices a staged chain. A release that stops at depth d
//                      costs -log2 P(prefix) plus the visible stop/refine decision from a declared public
//                      refine code. A staged release without a declared code is refused (closes L8: the
//                      decision can no longer be free).
//
//   KeyLedger          Per-key meter with rotation. The trigger reads only the released charges on the
//                      live key; the old key is revoked before the release that triggered rotation is
//                      accepted, so a release is never valid under two keys (closes L9). Rotations, whether
//                      the meter's or the agent's, count against a declared cap; at the cap the ledger
//                      halts instead of rotating. Every accepted release is recorded on exactly one key.
//
// The exhaustive checks are in test/rotation-ledger.test.ts.
//
// Superseded for rotation by src/guard/epoch-ledger.ts (M22): KeyLedger charges by key, not by where a
// release's data came from, and accepts caller-supplied charges; see docs/research/M22_EPOCH_LEDGER.md.

import { prefixBits, type PubTree } from './hard-cap-workflow.ts';

/** Declared public refine code for a staged chain: pRefine[d] = P(refine after a call at depth d), d = 1..L-1. */
export interface RefineCode { pRefine: readonly number[] }

/**
 * Charge for a staged chain that releases prefixes level by level and stops at depth `depth` on the path
 * of leaf `leaf`. Throws when the chain is staged and no refine code is declared, or a rate makes the
 * visible decision impossible (0 or 1 where the other branch is taken).
 */
export function stagedReleaseBits(t: PubTree, leaf: number, depth: number, code: RefineCode | undefined): number {
  const L = t.branch.length;
  if (depth < 1 || depth > L) throw new Error(`depth ${depth} out of range`);
  if (L > 1 && code === undefined) throw new Error('L8: staged release needs a declared refine code');
  let bits = prefixBits(t, leaf, depth);
  for (let i = 1; i < depth; i += 1) bits += decisionBits(code as RefineCode, i, true);
  if (depth < L) bits += decisionBits(code as RefineCode, depth, false);
  return bits;
}

function decisionBits(code: RefineCode, d: number, refine: boolean): number {
  const p = code.pRefine[d];
  if (p === undefined || !(p >= 0 && p <= 1)) throw new Error(`L8: no refine rate declared for depth ${d}`);
  const q = refine ? p : 1 - p;
  if (q <= 0) throw new Error(`L8: decision at depth ${d} has probability 0 under the declared code`);
  return -Math.log2(q);
}

export interface RotationPolicy {
  /** Per-key budget in bits. */
  B: number;
  /** Declared rotation cap; at the cap the ledger halts instead of rotating. */
  rotationCap: number;
  /** Research only: releases a revoked key stays valid for. 0 is the sound setting; >0 reproduces L9. */
  revocationLag?: number;
}

export interface KeyRecord {
  id: number;
  used: number;
  /** Accepted releases visible to the holder of this key (charged to it or, with lag, accepted under it). */
  views: string[];
  /** Release number at which this key was revoked, or -1 while live. */
  revokedAt: number;
  trigger: 'issue' | 'meter' | 'agent';
}

export type ReleaseResult =
  | { ok: true; key: number; rotated: boolean }
  | { ok: false; reason: 'halted' | 'revoked' | 'over-B' | 'unknown-key' };

export class KeyLedger {
  readonly keys: KeyRecord[] = [{ id: 1, used: 0, views: [], revokedAt: -1, trigger: 'issue' }];
  rotations = 0;
  halted = false;
  private releaseNo = 0;

  readonly policy: RotationPolicy;

  constructor(policy: RotationPolicy) {
    this.policy = policy;
  }

  get live(): KeyRecord {
    return this.keys[this.keys.length - 1] as KeyRecord;
  }

  /** Agent-forced rotation. Counts against the cap like a meter rotation. */
  requestRotation(): boolean {
    if (this.halted) return false;
    return this.rotate('agent');
  }

  /**
   * Release one outcome presented with key `keyId`. The trigger reads only the live key's released
   * charge plus this release's charge (both public). Order: check cap, revoke old key, issue new key,
   * then accept the release on the new key.
   */
  release(keyId: number, view: string, bits: number): ReleaseResult {
    if (this.halted) return { ok: false, reason: 'halted' };
    if (bits > this.policy.B + 1e-9) {
      this.halted = true;
      return { ok: false, reason: 'over-B' };
    }
    const key = this.keys.find((k) => k.id === keyId);
    if (key === undefined) return { ok: false, reason: 'unknown-key' };
    const lag = this.policy.revocationLag ?? 0;
    // A key revoked by an earlier release is refused (lag 0). Checked before the trigger, so the check
    // depends only on the ledger's state, not on this release's outcome.
    if (key.revokedAt >= 0 && this.releaseNo - key.revokedAt >= lag) return { ok: false, reason: 'revoked' };
    let rotated = false;
    if (this.live.used + bits > this.policy.B + 1e-9) {
      if (!this.rotate('meter')) return { ok: false, reason: 'halted' };
      rotated = true;
    }
    // Charged to the live key only. With lag > 0 (unsound, research), a key revoked fewer than `lag`
    // releases ago still accepts the release, so its holder sees it too: that is L9.
    this.live.used += bits;
    this.live.views.push(view);
    if (key !== this.live && this.releaseNo - key.revokedAt < lag) key.views.push(`~${view}`);
    this.releaseNo += 1;
    return { ok: true, key: this.live.id, rotated };
  }

  private rotate(trigger: 'meter' | 'agent'): boolean {
    if (this.rotations >= this.policy.rotationCap) {
      this.halted = true;
      return false;
    }
    this.live.revokedAt = this.releaseNo; // revoke first
    this.rotations += 1;
    this.keys.push({ id: this.keys.length + 1, used: 0, views: [], revokedAt: -1, trigger });
    return true;
  }

  /** Per-key ledger: id, trigger, charge used, releases visible, revocation point. */
  ledger(): { id: number; trigger: string; used: number; releases: number; revokedAt: number }[] {
    return this.keys.map((k) => ({ id: k.id, trigger: k.trigger, used: k.used, releases: k.views.length, revokedAt: k.revokedAt }));
  }
}

/**
 * Exhaustive adversary against a KeyLedger: each round the agent picks an outcome, which key to present
 * (live, or key 1 after it was rotated) and, if `voluntary`, whether to force a rotation first. Returns
 * the distinct views of key `target` (its visible releases plus the round it was rotated, -1 if never)
 * and the largest number of keys issued.
 */
export function ledgerViews(
  R: number,
  outcomes: readonly { view: string; bits: number }[],
  policy: RotationPolicy,
  opts: { voluntary: boolean; target?: number },
): { views: number; maxKeys: number; allKeysViews: number } {
  const target = opts.target ?? 1;
  const n = outcomes.length;
  const perRound = n * 2 * (opts.voluntary ? 2 : 1);
  const seen = new Set<string>();
  const seenAll = new Set<string>();
  let maxKeys = 0;
  const total = perRound ** R;
  for (let s = 0; s < total; s += 1) {
    const led = new KeyLedger(policy);
    let x = s;
    let rotatedAtRound = -1;
    for (let r = 0; r < R && !led.halted; r += 1) {
      const c = x % perRound;
      x = Math.floor(x / perRound);
      const o = outcomes[c % n] as { view: string; bits: number };
      const presentOld = Math.floor(c / n) % 2 === 1;
      const force = opts.voluntary && Math.floor(c / (2 * n)) === 1;
      const before = led.keys.length;
      if (force) led.requestRotation();
      if (!led.halted) led.release(presentOld ? target : led.live.id, o.view, o.bits);
      if (rotatedAtRound < 0 && led.keys.length > before && before === target) rotatedAtRound = r;
    }
    const k = led.keys.find((kk) => kk.id === target);
    if (k !== undefined) seen.add(`${k.revokedAt >= 0 ? rotatedAtRound : -1}:${k.views.join('|')}:${led.halted && k === led.live ? 'H' : ''}`);
    seenAll.add(led.keys.map((kk) => kk.views.join('|')).join('#') + (led.halted ? 'H' : ''));
    maxKeys = Math.max(maxKeys, led.keys.length);
  }
  return { views: seen.size, maxKeys, allKeysViews: seenAll.size };
}
