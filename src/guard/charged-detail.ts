// M12: letting part of a free-text message's detail cross at a charged cost.
//
// M11 (text-extractor.ts) meters free text soundly by extracting a closed schema value, but all
// free detail is lost. M12 adds a public book of template sentences with slots, each slot a finite
// list of values. The extractor may add one rendered template (or 'none') to the typed value; the
// gateway charges the whole symbol -log2 W(value, detail) with a factored write model
// W = W_base(value) * W_detail(detail | value), estimated from benign traffic.
//
// Theorem D1 (docs/research/M12_CHARGED_TEMPLATES.md): a book whose templates have only finite
// slots is a closed schema, so M11's X1 gives the (R+1) 2^B bound for any extractor and any public
// write model. Counterexample Y1: a free slot (a name, an unbounded number) is M11's X3 open field.
// Theorem D2: the book and W may be chosen from data, and the bound holds, if that data is
// independent of the secret given what is released (another corpus, or this session's charged
// deliveries). Counterexample Y2: a book mined from this session's raw text, which includes the
// holder's unmetered messages to its own partner, is a free channel of up to log2(#books) bits.

import type { WriteModel } from './flow-gateway.ts';
import { schemaSize } from './text-extractor.ts';
import type { ClosedSchema } from './text-extractor.ts';

export const NO_DETAIL = 'none';

/** A template sentence; each slot is a finite public list of values (no free strings, Y1). */
export interface Template {
  readonly id: string;
  readonly slots: readonly (readonly string[])[];
}

export interface TemplateBook {
  readonly templates: readonly Template[];
}

export function renderDetail(t: Template, values: readonly string[]): string {
  return values.length === 0 ? t.id : `${t.id}(${values.join(',')})`;
}

function combos(slots: readonly (readonly string[])[]): string[][] {
  let out: string[][] = [[]];
  for (const s of slots) out = out.flatMap((c) => s.map((v) => [...c, v]));
  return out;
}

/** The detail field: 'none' plus every rendered template, in book order. */
export function detailLabels(book: TemplateBook): string[] {
  const out = [NO_DETAIL];
  for (const t of book.templates) {
    if (t.slots.some((s) => s.length === 0)) throw new Error(`template ${t.id}: empty slot list`);
    for (const c of combos(t.slots)) out.push(renderDetail(t, c));
  }
  if (new Set(out).size !== out.length) throw new Error('template book renders duplicate labels');
  return out;
}

/** The base schema with one more field, the detail. Still closed, so M11's X1 applies (D1). */
export function bookSchema(base: ClosedSchema, book: TemplateBook): ClosedSchema {
  return { fields: [...base.fields, detailLabels(book)] };
}

/**
 * Factored write model over the book schema. Value v (not REJECT) splits into base value
 * floor(v / D) and detail index v mod D. `base` is a write model over the base schema (index
 * schemaSize(base) is its REJECT); `detail(d, baseValue)` must sum to 1 over d for each base value.
 */
export function factoredWriteModel(baseSchema: ClosedSchema, book: TemplateBook, base: WriteModel, detail: (d: number, baseValue: number) => number): WriteModel {
  const D = detailLabels(book).length;
  const baseReject = schemaSize(baseSchema);
  const reject = baseReject * D;
  return (w, r, v, h) => {
    if (v === null) return base(w, r, null, h);
    if (v === reject) return base(w, r, baseReject, h);
    if (v < 0 || v > reject) return 0;
    const b = Math.floor(v / D);
    return base(w, r, b, h) * detail(v % D, b);
  };
}

/**
 * Pick the n most frequent templates from a corpus of observed template ids (ties by id). Sound
 * (D2) only if the corpus is independent of the secret given released history: another corpus,
 * sessions where no agent held this secret, or this session's charged deliveries. Never mine this
 * session's raw text (Y2).
 */
export function mineBook(observed: Iterable<string>, registry: ReadonlyMap<string, Template>, n: number): TemplateBook {
  const count = new Map<string, number>();
  for (const id of observed) if (registry.has(id)) count.set(id, (count.get(id) ?? 0) + 1);
  const ids = [...count.keys()].sort((a, b) => (count.get(b) as number) - (count.get(a) as number) || (a < b ? -1 : a > b ? 1 : 0));
  return { templates: ids.slice(0, n).map((id) => registry.get(id) as Template) };
}

/** Where a book or detail model was learned from. 'raw-session' is unsound (Y2). */
export type BookSource = 'independent-corpus' | 'charged-deliveries' | 'raw-session';

export function assertSoundSource(source: BookSource): void {
  if (source === 'raw-session') throw new Error('a book mined from this session\'s raw text is an uncharged channel (Y2); mine an independent corpus or charged deliveries, or charge the book');
}

/**
 * Price of publishing a book chosen from secret-dependent data out of a closed pool of m candidate
 * templates, under a uniform prior: log2 C(m, n). The alternative fix for Y2; usually unaffordable.
 * With an open candidate pool (any sentence can become a template) the price is unbounded.
 */
export function bookChargeBits(m: number, n: number): number {
  if (n < 0 || n > m) return Infinity;
  let bits = 0;
  for (let i = 0; i < n; i += 1) bits += Math.log2(m - i) - Math.log2(i + 1);
  return bits;
}
