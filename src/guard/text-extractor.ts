// M11: metering free-text messages through a confined extractor.
//
// M10 (flow-gateway.ts) meters a reached writer's messages only when they are typed values from a
// small alphabet. Agents mostly write free text. M11 puts an extractor between the writer and the
// reader: the gateway maps the text to one value of a closed schema (a product of finite
// enumerations, plus one REJECT value), delivers only that value at round end, and charges it with
// M10's write meter. The extractor may be an LLM that the secret-holding writer can steer.
//
// Theorem X1 (docs/research/M11_FREE_TEXT_EXTRACTOR.md): the bound (R+1) 2^B still holds for ANY
// extractor, adversarial or colluding, provided it is confined:
//   C1 closed output: only a schema value or REJECT reaches the reader; nothing else passes through;
//   C2 no state: a fresh extractor per call, with fresh private randomness, whose inputs are the
//      text and the released history only (no memory, cache, shared RNG or secret inputs);
//   C3 fixed timing: the value is delivered at the end of the round it was written in; a result
//      that misses the deadline, an error, or an invalid output becomes REJECT, which is charged.
// Each condition is necessary in the sense that dropping it breaks the bound (Counterexamples X2,
// X3, X4); the switches below exist only to reproduce those counterexamples.

import { FlowGateway } from './flow-gateway.ts';
import type { FlowDecision, FlowGatewayOptions, FlowOp } from './flow-gateway.ts';
import type { AgentId, Round } from './outcome-meter.ts';
import type { ResourceId } from './reach-gateway.ts';

/** A closed schema: each field is a finite list of labels. Values are mixed-radix indices. */
export interface ClosedSchema {
  readonly fields: readonly (readonly string[])[];
}

export function schemaSize(schema: ClosedSchema): number {
  return schema.fields.reduce((n, f) => n * f.length, 1);
}

/** The extra value delivered when extraction fails, times out or returns something invalid. */
export const rejectValue = (schema: ClosedSchema): number => schemaSize(schema);

export function encodeValue(schema: ClosedSchema, labels: readonly string[]): number | null {
  if (labels.length !== schema.fields.length) return null;
  let v = 0;
  for (let i = 0; i < labels.length; i += 1) {
    const field = schema.fields[i] as readonly string[];
    const j = field.indexOf(labels[i] as string);
    if (j < 0) return null;
    v = v * field.length + j;
  }
  return v;
}

export function decodeValue(schema: ClosedSchema, value: number): string[] | 'REJECT' {
  if (value === rejectValue(schema)) return 'REJECT';
  const out: string[] = [];
  let v = value;
  for (let i = schema.fields.length - 1; i >= 0; i -= 1) {
    const field = schema.fields[i] as readonly string[];
    out.unshift(field[v % field.length] as string);
    v = Math.floor(v / field.length);
  }
  return out;
}

export interface ExtractorOutput {
  /** Labels, one per schema field. Anything not in the schema becomes REJECT. */
  fields?: readonly string[] | null;
  /** Extra free text an open schema would pass through (X3). Dropped under confinement. */
  note?: string;
  /** Time the extraction took (simulated). Over the deadline means REJECT under confinement. */
  elapsedMs?: number;
}

/** An extractor: any function, possibly adversarial and steerable by the text it reads. */
export type Extractor = (text: string, released: readonly Round[]) => ExtractorOutput;

export interface ConfinementOptions {
  schema: ClosedSchema;
  /** Builds a fresh extractor (fresh context, fresh randomness) for every call (C2). */
  newExtractor: () => Extractor;
  deadlineMs: number;
  /** Optional narrower alphabet (M12 D3): a schema value outside it becomes REJECT (still C1). */
  allowedValue?: (value: number) => boolean;
  /** Unsound, experiments only: reuse one extractor instance across calls (breaks C2, X2). */
  reuseInstance?: boolean;
  /** Unsound, experiments only: pass the free-text note to the reader uncharged (breaks C1, X3). */
  passThroughNote?: boolean;
  /** Unsound, experiments only: deliver late results a round later instead of REJECT (breaks C3, X4). */
  deliverWhenReady?: boolean;
}

export interface Delivery {
  value: number;
  /** Rounds after the write round at whose end the value becomes visible (0 under confinement). */
  delay: number;
  note?: string;
}

export class ConfinedExtractor {
  readonly schema: ClosedSchema;
  private readonly opts: ConfinementOptions;
  private shared: Extractor | undefined;

  constructor(opts: ConfinementOptions) {
    if (opts.schema.fields.some((f) => f.length === 0 || new Set(f).size !== f.length)) throw new Error('schema fields must be non-empty lists of distinct labels');
    this.opts = opts;
    this.schema = opts.schema;
  }

  get reject(): number {
    return rejectValue(this.schema);
  }

  extract(text: string, released: readonly Round[]): Delivery {
    const reject: Delivery = { value: this.reject, delay: 0 };
    let ex: Extractor;
    if (this.opts.reuseInstance === true) ex = this.shared ??= this.opts.newExtractor();
    else ex = this.opts.newExtractor();
    let out: ExtractorOutput;
    try {
      out = ex(text, released.slice());
    } catch {
      return reject;
    }
    const late = (out.elapsedMs ?? 0) > this.opts.deadlineMs;
    if (late && this.opts.deliverWhenReady !== true) return reject;
    let v = out.fields ? encodeValue(this.schema, out.fields) : null;
    if (v !== null && this.opts.allowedValue !== undefined && !this.opts.allowedValue(v)) v = null;
    const d: Delivery = { value: v ?? this.reject, delay: late ? 1 : 0 };
    if (this.opts.passThroughNote === true && out.note !== undefined) d.note = out.note;
    return d;
  }
}

/** A gateway op; text writes to a text resource are extracted before metering. */
export interface TextOp extends FlowOp {
  text?: string;
}

export interface TextDelivery {
  from: AgentId;
  resource: ResourceId;
  /** Index of the round at whose end the reader can see it. */
  visibleAfter: number;
  value: number;
  note?: string;
}

export interface TextFlowOptions extends FlowGatewayOptions {
  /** Resources whose writes carry free text and pass through the extractor. */
  textResources: readonly ResourceId[];
  extractor: ConfinedExtractor;
  /**
   * M12 D3: pick the extractor (same schema, possibly a narrower alphabet) per write from public
   * gateway state, for example whether the pair is metered. Must depend only on what W1 counts.
   */
  selectExtractor?: (writer: AgentId, resource: ResourceId, gateway: FlowGateway) => ConfinedExtractor;
}

/**
 * M10's FlowGateway with free-text writes. Every text write to a text resource, by any writer
 * (reached or not), goes through the extractor; only the typed value is metered and delivered.
 */
export class TextFlowGateway {
  readonly inner: FlowGateway;
  private readonly opts: TextFlowOptions;
  private readonly released: Round[] = [];
  private round = 0;

  constructor(opts: TextFlowOptions) {
    this.opts = opts;
    this.inner = new FlowGateway(opts);
  }

  get isHalted(): boolean {
    return this.inner.isHalted;
  }

  spentBits(secret: string): number {
    return this.inner.spentBits(secret);
  }

  offer(round: Round, ops: readonly TextOp[] = []): { decision: FlowDecision; deliveries: TextDelivery[] } {
    const flowOps: FlowOp[] = [];
    const deliveries: TextDelivery[] = [];
    for (const o of ops) {
      const { text, ...rest } = o;
      if (o.op === 'write' && this.opts.textResources.includes(o.resource)) {
        // Text writes always go through the extractor; a typed value supplied by the writer is ignored.
        const ex = this.opts.selectExtractor?.(o.agent, o.resource, this.inner) ?? this.opts.extractor;
        const d = ex.extract(text ?? '', this.released);
        flowOps.push({ ...rest, value: d.value });
        const td: TextDelivery = { from: o.agent, resource: o.resource, visibleAfter: this.round + d.delay, value: d.value };
        if (d.note !== undefined) td.note = d.note;
        deliveries.push(td);
      } else flowOps.push(rest);
    }
    const decision = this.inner.offer(round, flowOps);
    if (decision.halted) return { decision, deliveries: [] };
    this.released.push(decision.released);
    this.round += 1;
    return { decision, deliveries };
  }
}
