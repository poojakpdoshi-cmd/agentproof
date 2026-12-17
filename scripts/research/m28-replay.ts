// M28: replay recorded search-agent traces through PlannerSplit with the M22 schedule and the M28
// affordable-set schedule ('afford' mode), to check the TypeScript ledger against M27's Python numbers.
// Usage: MODE=afford|schedule DEPTH=16 node scripts/research/m28-replay.ts tasks.json [k ...]
// (based on m26-replay.ts)
// tasks.json: [{ ev: [['s', query, [docid, ...]] | ['v', docid, []], ...] }, ...] (extracted from
// BrowseComp-Plus traces; no secret exists there). The planner stands in for an untainted planner that
// writes the real queries: candidate 0 is the recorded next query, candidates 1..k-1 are fillers, and
// the agent always picks 0. The provider replays each recorded result list (provider order, cap 4).
// The step code is public and leave-one-task-out: search / visit / stop rates from the OTHER tasks
// (Laplace), silent 1/64, picks uniform over k, visit refs uniform over the cap.
import { readFileSync } from 'node:fs';
import { PlannerSplit, stepCode, type SearchProvider } from '../../src/guard/planner-split.ts';

type Ev = [string, string, string[]];
const B = 103.05;
const CAP = 4;
const tasks: { ev: Ev[] }[] = JSON.parse(readFileSync(process.argv[2] as string, 'utf8'));
const ks = process.argv.slice(3).map(Number);
const H = Number(process.env.DEPTH ?? 16);
const MODE = (process.env.MODE ?? 'afford') as 'afford' | 'schedule';

const counts = tasks.map((t) => ({ s: t.ev.filter((e) => e[0] === 's').length, v: t.ev.filter((e) => e[0] === 'v').length }));
const tot = counts.reduce((a, c) => ({ s: a.s + c.s, v: a.v + c.v }), { s: 0, v: 0 });

function q(xs: number[], p: number): number {
  const s = [...xs].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.floor(p * s.length))] as number;
}

for (const k of ks.length ? ks : [1, 4]) {
  const totals: number[] = [];
  let accepted = 0;
  let underB = 0;
  let olderRef = 0;
  let budgetStops = 0;
  let visits = 0;
  tasks.forEach((t, i) => {
    const c = counts[i] as { s: number; v: number };
    const ns = tot.s - c.s + 1;
    const nv = tot.v - c.v + 1;
    const nt = tasks.length - 1 + 1;
    const z = ns + nv + nt;
    const pSilent = 1 / 64;
    const code = stepCode(k, CAP, { silent: pSilent, stop: ((1 - pSilent) * nt) / z, search: ((1 - pSilent) * ns) / z, visit: ((1 - pSilent) * nv) / z }, H);
    const searches = t.ev.filter((e) => e[0] === 's');
    let n = 0;
    const provider: SearchProvider = { personalised: false, search: () => (searches[n++]?.[2] ?? []).slice(), fetch: (id) => id };
    const split = new PlannerSplit({
      policy: { B, rotationCap: 0, code, mode: MODE },
      k,
      resultCap: CAP,
      visitDepth: H,
      provider,
      planner: (v) => {
        const next = (searches[v.queries.length]?.[1] ?? '') as string;
        return [next, ...Array.from({ length: k - 1 }, (_, j) => `${next} (alt ${j + 1})`)];
      },
    });
    split.readSecret(1);
    let bits = 0;
    let ok = true;
    let stoppedByRef = false;
    for (const e of t.ev) {
      let r;
      if (e[0] === 's') r = split.step(1, { kind: 'search', pick: 0 });
      else {
        visits += 1;
        const lists = split.view().results;
        let back = -1;
        let ref = -1;
        for (let h = 0; h < Math.min(H, lists.length); h += 1) {
          ref = (lists[lists.length - 1 - h] as readonly string[]).indexOf(e[1]);
          if (ref >= 0) {
            back = h;
            break;
          }
        }
        if (back < 0) {
          stoppedByRef = true;
          olderRef += 1; // not a reference into the last H released lists: the split refuses this step
          ok = false;
          break;
        }
        r = split.step(1, { kind: 'visit', ref, back });
      }
      if (r.ok) bits += r.bits;
      else {
        ok = false;
        break;
      }
    }
    if (ok) {
      const r = split.step(1, { kind: 'stop' });
      if (r.ok) bits += r.bits;
      else ok = false;
    }
    if (ok) accepted += 1;
    else if (!stoppedByRef) budgetStops += 1;
    // charged total if every step were accepted (for the plain 'total <= B' comparison with M25)
    const full = searches.length * -Math.log2(((1 - 1 / 64) * (tot.s - c.s + 1)) / (tot.s - c.s + tot.v - c.v + tasks.length + 1) / k)
      + (t.ev.length - searches.length) * -Math.log2(((1 - 1 / 64) * (tot.v - c.v + 1)) / (tot.s - c.s + tot.v - c.v + tasks.length + 1) / CAP)
      + -Math.log2(((1 - 1 / 64) * tasks.length) / (tot.s - c.s + tot.v - c.v + tasks.length + 1));
    void full;
    totals.push(ok ? bits : Infinity);
    if (ok && bits <= B) underB += 1;
  });
  const n = tasks.length;
  console.log(`${MODE} depth ${H} k=${k}: tasks ${n}; median charge of accepted tasks ${q(totals.filter(Number.isFinite), 0.5).toFixed(1)} bits; refused by the budget schedule ${budgetStops}; accepted by the ledger (schedule, no rotation): ${((100 * accepted) / n).toFixed(1)}%; tasks stopped by a visit outside the last ${H} lists: ${olderRef}`);
}
