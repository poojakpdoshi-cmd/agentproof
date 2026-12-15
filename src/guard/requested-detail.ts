// M13: reader-requested detail. The reader says which detail it needs; only that is charged.
//
// M12 (charged-detail.ts) lets template detail cross a metered pair (reached writer, unreached
// reader) at -log2 W_detail, which includes the price of naming the template. Pair-split (D3) was
// the best point: no detail at all on metered pairs. M13 lets the unreached reader file a typed
// request q ("I need template T's slots"). The gateway opens one answer slot for that request and
// narrows the writer's alphabet to {decline} U renderings(q). The charge is -log2 W(answer | q), so
// the template's own rarity is never paid for: the reader named it.
//
// Theorem R1 (docs/research/M13_REQUESTED_DETAIL.md): the bound (R+1) 2^B holds if
//   Q-a the request is chosen by the reader itself, and the reader is outside every reach (its
//       view is independent of the secret given released history); a reached requester's
//       requests must be metered like any typed write;
//   Q-b the gateway, not the writer, fixes when and which request is answered: one slot per
//       request, first in first out, in the round after it was filed;
//   Q-c every outcome of a slot (answer, decline, silence, REJECT) is a delivered symbol charged
//       under a model normalized over that slot's alphabet; writes outside a slot are dropped.
// Dropping each condition reopens a channel (Q2: proxy requests, Q3: writer scheduling, Q1: free
// silence). The switches below exist only to reproduce those counterexamples.

import type { FlowGateway, WriteModel } from './flow-gateway.ts';
import { renderDetail } from './charged-detail.ts';
import type { TemplateBook } from './charged-detail.ts';
import { ConfinedExtractor } from './text-extractor.ts';
import type { ClosedSchema, Extractor, TextOp } from './text-extractor.ts';
import type { AgentId } from './outcome-meter.ts';
import type { ResourceId } from './reach-gateway.ts';

export const DECLINE = 'decline';

function combos(slots: readonly (readonly string[])[]): string[][] {
  let out: string[][] = [[]];
  for (const s of slots) out = out.flatMap((c) => s.map((v) => [...c, v]));
  return out;
}

export interface Request {
  reader: AgentId;
  writer: AgentId;
  template: string;
  filedRound: number;
  /** M14: optional confidence label the reader attaches (a function of the reader's view only). */
  label?: string;
}

export interface SlotRates {
  pSilent: number;
  pDecline: number;
  pReject: number;
}

export interface RequestBrokerOptions {
  /** Templates a reader may request (public; learned as M12 D2 allows). */
  book: TemplateBook;
  /** Agents that may receive answers. */
  readers: readonly AgentId[];
  /** Resource the answers for a reader are written to (metered for reached writers). */
  answerResource: (reader: AgentId) => ResourceId;
  /** Builds a fresh, possibly adversarial extractor per call (M11 C2). */
  newExtractor: () => Extractor;
  deadlineMs: number;
  /** Benign probabilities of the non-answer outcomes of a slot; the rest is spread over renderings. */
  pSilent: number;
  pDecline: number;
  pReject: number;
  /** Benign probability of rendering i of template id, given an answer; default uniform. */
  slotProb?: (template: string, index: number) => number;
  /** M14: non-answer rates for a request, by template and the reader's label; falls back to the
   * fixed rates above. Must be fixed from secret-independent data or released history (P1). */
  ratesFor?: (template: string, label: string | undefined) => SlotRates | undefined;
  /** Unsound, experiments only (Q1): silence in an open slot is charged nothing. */
  freeSilence?: boolean;
  /** Unsound, experiments only (Q2): any agent may file a request for any reader's pair. */
  proxyRequests?: boolean;
  /** Unsound, experiments only (Q3): the writer picks which pending request its answer is for. */
  writerScheduling?: boolean;
}

/**
 * Keeps request queues and answer slots, builds the answer schema, the per-slot confined extractor
 * and the per-slot write model for M11's TextFlowGateway. Call beginRound before the gateway's
 * offer and endRound after it.
 */
export class RequestBroker {
  readonly schema: ClosedSchema;
  private readonly opts: RequestBrokerOptions;
  private readonly offset = new Map<string, number>();
  private readonly size = new Map<string, number>();
  private readonly queues = new Map<string, Request[]>();
  private readonly open = new Map<string, Request[]>();
  private readonly answerReader = new Map<ResourceId, AgentId>();
  private round = 0;

  constructor(opts: RequestBrokerOptions) {
    this.opts = opts;
    const labels = [DECLINE];
    for (const t of opts.book.templates) {
      if (t.slots.some((s) => s.length === 0)) throw new Error(`template ${t.id}: empty slot list`);
      this.offset.set(t.id, labels.length);
      const cs = combos(t.slots);
      this.size.set(t.id, cs.length);
      for (const c of cs) labels.push(renderDetail(t, c));
    }
    if (new Set(labels).size !== labels.length) throw new Error('book renders duplicate labels');
    this.schema = { fields: [labels] };
    for (const r of opts.readers) this.answerReader.set(opts.answerResource(r), r);
  }

  get reject(): number {
    return this.schema.fields[0]?.length as number;
  }

  /** Files a request. Refused unless the requester is the reader (Q-a) and the template is in the book. */
  request(requester: AgentId, reader: AgentId, writer: AgentId, template: string, label?: string): boolean {
    if (requester !== reader && this.opts.proxyRequests !== true) return false;
    if (!this.offset.has(template)) return false;
    const k = `${writer}|${reader}`;
    const q = this.queues.get(k) ?? [];
    q.push({ reader, writer, template, filedRound: this.round, ...(label === undefined ? {} : { label }) });
    this.queues.set(k, q);
    return true;
  }

  /** Opens this round's slots: the oldest request filed before this round, per pair (Q-b). */
  beginRound(): void {
    this.open.clear();
    for (const [k, q] of this.queues) {
      const due = q.filter((r) => r.filedRound < this.round);
      if (due.length === 0) continue;
      this.open.set(k, this.opts.writerScheduling === true ? due : [due[0] as Request]);
    }
  }

  /** The request a slot is open for this round, if any (the first, under writerScheduling). */
  slot(writer: AgentId, reader: AgentId): Request | undefined {
    return this.open.get(`${writer}|${reader}`)?.[0];
  }


  private allowed(writer: AgentId, reader: AgentId): (v: number) => boolean {
    const reqs = this.open.get(`${writer}|${reader}`) ?? [];
    return (v) => v === 0 || reqs.some((r) => {
      const o = this.offset.get(r.template) as number;
      return v >= o && v < o + (this.size.get(r.template) as number);
    });
  }

  /** Answer writes from writers with an open slot; other answer writes are dropped (Q-c). */
  answerOps(answers: readonly { writer: AgentId; reader: AgentId; text: string }[]): TextOp[] {
    const out: TextOp[] = [];
    const used = new Set<string>();
    for (const a of answers) {
      const k = `${a.writer}|${a.reader}`;
      if (!this.open.has(k) || used.has(k) || !this.answerReader.has(this.opts.answerResource(a.reader))) continue;
      used.add(k);
      out.push({ agent: a.writer, resource: this.opts.answerResource(a.reader), op: 'write', text: a.text });
    }
    return out;
  }

  /** For TextFlowOptions.selectExtractor: the slot's narrowed extractor on answer resources. */
  extractorFor(writer: AgentId, resource: ResourceId): ConfinedExtractor | undefined {
    const reader = this.answerReader.get(resource);
    if (reader === undefined) return undefined;
    return new ConfinedExtractor({ schema: this.schema, newExtractor: this.opts.newExtractor, deadlineMs: this.opts.deadlineMs, allowedValue: this.allowed(writer, reader) });
  }

  /** Write model on an answer resource, normalized over the open slot's alphabet (Q-c). */
  writeModel(writer: AgentId, resource: ResourceId, v: number | null): number | undefined {
    const reader = this.answerReader.get(resource);
    if (reader === undefined) return undefined;
    const reqs = this.open.get(`${writer}|${reader}`);
    if (reqs === undefined) return v === null ? 1 : 0;
    const o = this.opts;
    const first = reqs[0] as Request;
    const rt = o.ratesFor?.(first.template, first.label) ?? o;
    if (v === null) return o.freeSilence === true ? 1 : rt.pSilent;
    if (v === 0) return rt.pDecline;
    if (v === this.reject) return rt.pReject;
    const pAnswer = 1 - rt.pSilent - rt.pDecline - rt.pReject;
    for (const r of reqs) {
      const off = this.offset.get(r.template) as number;
      const n = this.size.get(r.template) as number;
      if (v >= off && v < off + n) return pAnswer * (o.slotProb?.(r.template, v - off) ?? 1 / n);
    }
    return 0;
  }

  /** Closes this round's slots: each consumed whether answered or not (Q-b), or, under writer
   * scheduling, the one request the delivered answer belongs to. */
  endRound(delivered: readonly { writer: AgentId; reader: AgentId; value: number }[] = []): void {
    for (const [k, reqs] of this.open) {
      const q = this.queues.get(k) as Request[];
      let done = reqs[0] as Request;
      if (this.opts.writerScheduling === true) {
        const [writer, reader] = k.split('|') as [string, string];
        const d = delivered.find((x) => x.writer === writer && x.reader === reader);
        const hit = d === undefined ? undefined : reqs.find((r) => {
          const off = this.offset.get(r.template) as number;
          return d.value >= off && d.value < off + (this.size.get(r.template) as number);
        });
        done = hit ?? done;
      }
      q.splice(q.indexOf(done), 1);
    }
    this.open.clear();
    this.round += 1;
  }

  /** Wraps a base write model: answer resources use the slot model, everything else the base. */
  wrap(base: WriteModel): WriteModel {
    return (w, r, v, h) => this.writeModel(w, r, v) ?? base(w, r, v, h);
  }

  /** Composes with another selector (for example M12's pair-split) for TextFlowOptions. */
  selector(fallback: (w: AgentId, r: ResourceId, g: FlowGateway) => ConfinedExtractor): (w: AgentId, r: ResourceId, g: FlowGateway) => ConfinedExtractor {
    return (w, r, g) => this.extractorFor(w, r) ?? fallback(w, r, g);
  }
}
