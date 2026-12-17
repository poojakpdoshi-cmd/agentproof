// M30: replay recorded BrowseComp-Plus traces with g tasks sharing one protected record. Each task is a
// planner-split picker (RecordSplit) with its own released state; all pickers of a group draw on one
// budget B (record ledger S1), and each menu is the M28 affordable set from the shared charge.
// Usage: node scripts/research/m30-replay.ts tasks.json [k ...]   (env: ORDER=rr|seq, SEEDS=3)
// Same step code as m28-replay.ts, with rates left out over the whole group. g = 1 reproduces M28.
// A picker that is refused (budget, or a visit outside its last H lists) publishes the anchor and ends.
import { readFileSync } from 'node:fs';
import { stepCode, type SearchProvider } from '../../src/guard/planner-split.ts';
import { RecordLedger } from '../../src/guard/record-ledger.ts';
import { RecordSplit } from '../../src/guard/record-split.ts';

type Ev = [string, string, string[]];
const B = 103.05;
const CAP = 4;
const H = 16;
const tasks: { ev: Ev[] }[] = JSON.parse(readFileSync(process.argv[2] as string, 'utf8'));
const ks = process.argv.slice(3).map(Number);
const ORDER = process.env.ORDER ?? 'rr';
const SEEDS = Number(process.env.SEEDS ?? 3);
const counts = tasks.map((t) => ({ s: t.ev.filter((e) => e[0] === 's').length, v: t.ev.filter((e) => e[0] === 'v').length }));
const tot = counts.reduce((a, c) => ({ s: a.s + c.s, v: a.v + c.v }), { s: 0, v: 0 });

function rng(seed: number): () => number {
  let x = seed;
  return () => ((x = (x * 1103515245 + 12345) % 2147483648) / 2147483648);
}

function runGroup(idx: number[], k: number): boolean[] {
  const cs = idx.map((i) => counts[i] as { s: number; v: number });
  const ns = tot.s - cs.reduce((a, c) => a + c.s, 0) + 1;
  const nv = tot.v - cs.reduce((a, c) => a + c.v, 0) + 1;
  const nt = tasks.length - idx.length + 1;
  const z = ns + nv + nt;
  const pS = 1 / 64;
  const code = stepCode(k, CAP, { silent: pS, stop: ((1 - pS) * nt) / z, search: ((1 - pS) * ns) / z, visit: ((1 - pS) * nv) / z }, H);
  const led = new RecordLedger({ B, code });
  const key = led.create('r');
  const sp = new RecordSplit(led, { k, resultCap: CAP, visitDepth: H });
  const names = idx.map((i) => `t${i}`);
  const evs = idx.map((i) => (tasks[i] as { ev: Ev[] }).ev);
  idx.forEach((i, g) => {
    const searches = (evs[g] as Ev[]).filter((e) => e[0] === 's');
    let n = 0;
    const provider: SearchProvider = { personalised: false, search: () => (searches[n++]?.[2] ?? []).slice(), fetch: (id) => id };
    const planner = (v: { queries: readonly string[] }) => {
      const next = (searches[v.queries.length]?.[1] ?? '') as string;
      return [next, ...Array.from({ length: k - 1 }, (_, j) => `${next} (alt ${j + 1})`)];
    };
    sp.addPicker(names[g] as string, 'O1', provider, planner);
    sp.read(names[g] as string, key);
  });
  const pos = idx.map(() => 0);
  const done = idx.map(() => false);
  const okv = idx.map(() => false);
  const act = (g: number): void => {
    const nm = names[g] as string;
    const ev = evs[g] as Ev[];
    const p = pos[g] as number;
    let r;
    if (p === ev.length) r = sp.step(nm, { kind: 'stop' });
    else {
      const e = ev[p] as Ev;
      if (e[0] === 's') r = sp.step(nm, { kind: 'search', pick: 0 });
      else {
        const lists = sp.results(nm);
        let back = -1;
        let ref = -1;
        for (let h = 0; h < Math.min(H, lists.length); h += 1) {
          ref = (lists[lists.length - 1 - h] as readonly string[]).indexOf(e[1]);
          if (ref >= 0) {
            back = h;
            break;
          }
        }
        r = back < 0 ? { ok: false as const } : sp.step(nm, { kind: 'visit', ref, back });
      }
    }
    if (!r.ok) {
      sp.anchor(nm); // refused: the runtime publishes the anchor and the picker ends
      done[g] = true;
      return;
    }
    if (p === ev.length) {
      okv[g] = true;
      done[g] = true;
    } else pos[g] = p + 1;
  };
  if (ORDER === 'seq') {
    for (let g = 0; g < idx.length; g += 1) while (!done[g]) act(g);
  } else {
    while (done.some((d) => !d)) for (let g = 0; g < idx.length; g += 1) if (!done[g]) act(g);
  }
  return okv;
}

for (const k of ks.length ? ks : [1, 4]) {
  for (const g of [1, 2, 3]) {
    const seeds = g === 1 ? [0] : [0, ...Array.from({ length: SEEDS - 1 }, (_, s) => s + 1)];
    let tAcc = 0;
    let gAll = 0;
    let gTot = 0;
    for (const seed of seeds) {
      const order = tasks.map((_, i) => i);
      if (seed > 0) {
        const r = rng(1000 + seed);
        for (let i = order.length - 1; i > 0; i -= 1) {
          const j = Math.floor(r() * (i + 1));
          [order[i], order[j]] = [order[j] as number, order[i] as number];
        }
      }
      for (let s = 0; s < order.length; s += g) {
        const res = runGroup(order.slice(s, s + g), k);
        tAcc += res.filter(Boolean).length;
        gAll += res.every(Boolean) ? 1 : 0;
        gTot += 1;
      }
    }
    const n = tasks.length * seeds.length;
    console.log(`k=${k} g=${g} order=${ORDER} groupings=${seeds.length}: tasks accepted ${((100 * tAcc) / n).toFixed(1)}%; groups fully accepted ${((100 * gAll) / gTot).toFixed(1)}% (${gTot} groups)`);
  }
}
