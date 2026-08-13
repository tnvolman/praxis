/**
 * Handle vault.
 *
 * The planner receives HandleRef objects: { id, schemaKey, fieldTypes, labels }.
 * It NEVER receives values. `HandleRef` has no `value` field at the type level,
 * so a prompt builder cannot accidentally interpolate untrusted text -- there is
 * nothing to interpolate.
 *
 * Dereference is a privileged, capability-checked, logged operation that happens
 * inside the sandbox at execution time, after the egress firewall has already
 * approved the destination for the handle's labels.
 */

import { z } from 'zod';
import { LabelSet, type Provenance } from '../labels.js';
import { newHandleId, type HandleId } from '../ids.js';
import type { Ledger } from '../ledger/ledger.js';
import { QuarantineBreach } from '../errors.js';

/** What the planner sees. Deliberately has no value-bearing field. */
export interface HandleRef {
  readonly id: HandleId;
  readonly schemaKey: string;
  /** Field name -> type name only. No sample values, no previews, no text. */
  readonly shape: Readonly<Record<string, string>>;
  readonly labels: LabelSet;
  readonly provenance: Provenance;
  /** Non-content metadata the planner may legitimately branch on. */
  readonly facts: Readonly<Record<string, number | boolean | null>>;
}

interface VaultEntry {
  readonly ref: HandleRef;
  readonly value: unknown;
  readonly expiresAt: number;
}

export interface DerefContext {
  readonly taskId: string;
  readonly purpose: string;
  readonly permittedLabels: readonly string[];
}

export class HandleVault {
  private readonly mem = new Map<HandleId, VaultEntry>();
  private readonly schemas = new Map<string, z.ZodTypeAny>();

  constructor(
    private readonly ledger: Ledger,
    private readonly ttlMs = 30 * 60_000,
  ) {}

  registerSchema(key: string, schema: z.ZodTypeAny): void {
    this.schemas.set(key, schema);
  }

  getSchema(key: string): z.ZodTypeAny | undefined {
    return this.schemas.get(key);
  }

  /**
   * Seal a value. Called only by the quarantine boundary after schema
   * validation. Returns a ref safe to put in front of a privileged planner.
   *
   * `facts` are extracted structurally (booleans/numbers), never free text --
   * this is what lets the planner branch on "has an attachment" without ever
   * seeing the attachment.
   */
  seal(args: {
    schemaKey: string;
    value: unknown;
    labels: LabelSet;
    facts?: Readonly<Record<string, number | boolean | null>>;
  }): HandleRef {
    const schema = this.schemas.get(args.schemaKey);
    if (!schema) throw new QuarantineBreach(`no schema registered for '${args.schemaKey}'`);

    const parsed = schema.safeParse(args.value);
    if (!parsed.success) {
      throw new QuarantineBreach(
        `quarantine output failed schema '${args.schemaKey}': ${parsed.error.issues
          .map((i) => `${i.path.join('.')}: ${i.message}`)
          .join('; ')}`,
      );
    }

    const id = newHandleId();
    const shape = describeShape(parsed.data);
    const facts = args.facts ?? {};

    const { seq } = this.ledger.append({
      actor: 'kernel',
      kind: 'quarantine',
      labels: args.labels,
      // Note: the payload records the SHAPE and FACTS, never the value.
      payload: { op: 'handle.seal', handle: id, schemaKey: args.schemaKey, shape, facts },
    });

    const ref: HandleRef = {
      id,
      schemaKey: args.schemaKey,
      shape,
      labels: args.labels,
      provenance: args.labels.provenance,
      facts,
    };
    Object.freeze(ref);

    this.mem.set(id, { ref, value: parsed.data, expiresAt: Date.now() + this.ttlMs });
    void seq;
    return ref;
  }

  ref(id: HandleId): HandleRef | undefined {
    const e = this.mem.get(id);
    if (!e) return undefined;
    if (e.expiresAt < Date.now()) { this.mem.delete(id); return undefined; }
    return e.ref;
  }

  /**
   * Privileged dereference. Only the kernel calls this, only at effect time,
   * only after the firewall has cleared the destination for these labels.
   */
  deref(id: HandleId, ctx: DerefContext): unknown {
    const e = this.mem.get(id);
    if (!e) throw new QuarantineBreach(`handle ${id} not found or expired`);
    if (e.expiresAt < Date.now()) {
      this.mem.delete(id);
      throw new QuarantineBreach(`handle ${id} expired`);
    }

    const flow = e.ref.labels.canFlowTo(ctx.permittedLabels.map((l) => l as never));
    if (!flow.ok) {
      this.ledger.append({
        actor: 'kernel',
        kind: 'denial',
        labels: e.ref.labels,
        taskId: ctx.taskId as never,
        payload: { op: 'handle.deref', handle: id, denied: flow.blocked, purpose: ctx.purpose },
      });
      throw new QuarantineBreach(
        `deref of ${id} denied: labels ${flow.blocked.join(',')} not permitted for '${ctx.purpose}'`,
      );
    }

    this.ledger.append({
      actor: 'kernel',
      kind: 'deref',
      labels: e.ref.labels,
      taskId: ctx.taskId as never,
      payload: { op: 'handle.deref', handle: id, purpose: ctx.purpose },
    });

    return e.value;
  }

  /**
   * Guard used by the planner's prompt builder. Throws if any sealed value's
   * text appears in a string bound for a privileged context. Belt-and-braces
   * behind the type-level barrier: catches reflection, JSON.stringify of a
   * whole context object, and template-literal accidents.
   */
  assertNoLeak(text: string): void {
    for (const [id, e] of this.mem) {
      for (const frag of textFragments(e.value)) {
        if (frag.length >= 12 && text.includes(frag)) {
          throw new QuarantineBreach(
            `INVARIANT I2: sealed value from handle ${id} leaked into a privileged context ` +
              `(matched ${frag.length} chars). The planner must reference handles, not content.`,
          );
        }
      }
    }
  }

  sweep(now = Date.now()): number {
    let n = 0;
    for (const [id, e] of this.mem) if (e.expiresAt < now) { this.mem.delete(id); n++; }
    return n;
  }

  get size(): number {
    return this.mem.size;
  }
}

function describeShape(v: unknown, depth = 0): Record<string, string> {
  if (depth > 3 || v === null || typeof v !== 'object') return {};
  const out: Record<string, string> = {};
  for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
    out[k] =
      val === null ? 'null'
      : Array.isArray(val) ? `array<${val.length ? typeof val[0] : 'unknown'}>`
      : typeof val;
  }
  return out;
}

function* textFragments(v: unknown): Generator<string> {
  if (typeof v === 'string') { yield v; return; }
  if (v === null || typeof v !== 'object') return;
  for (const val of Object.values(v as Record<string, unknown>)) yield* textFragments(val);
}
