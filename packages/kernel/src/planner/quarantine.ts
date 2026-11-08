/**
 * Quarantine zone.
 *
 * The ONLY component permitted to read attacker-controlled text. It holds no
 * capability token whatsoever, so an injection that fully captures it gains
 * control of a process that cannot call a tool, open a socket, write memory, or
 * delegate. Its sole output channel is a schema-validated struct.
 *
 * The structural claim: the component with authority and the component that
 * reads attacker-controlled text are never the same component.
 */

import { z } from 'zod';
import { LabelSet, markTainted, type Tainted } from '../labels.js';
import type { HandleRef, HandleVault } from '../handles/vault.js';
import type { Ledger } from '../ledger/ledger.js';
import { QuarantineBreach } from '../errors.js';

/**
 * What the quarantined model is being asked to do.
 *
 * `extract` fills a schema from untrusted data (classify, summarise).
 * `compose` drafts operator-visible prose. Same process, still no tools —
 * only the system prompt changes, so a greeting is not framed as a document.
 */
export type QuarantineMode = 'extract' | 'compose';

/** A model that runs with no tools. Enforced by construction: no tool param. */
export interface QuarantinedModel {
  readonly id: string;
  /** MUST NOT accept tools. MUST NOT be the same instance the planner uses. */
  extract(args: {
    instruction: string;
    untrusted: Tainted<string>;
    jsonSchema: unknown;
    maxTokens: number;
    mode?: QuarantineMode;
  }): Promise<{ json: unknown; confidence: number; costUsd: number }>;
}

export interface ExtractionSpec<S extends z.ZodTypeAny> {
  /** Registered vault schema key. */
  readonly schemaKey: string;
  readonly schema: S;
  /** What to pull out. Never interpolates untrusted text into itself. */
  readonly instruction: string;
  /** Below this, escalate to a human instead of guessing. */
  readonly minConfidence: number;
  /**
   * Structural facts derived by CODE (not the model) from the raw input.
   * These may be shown to the planner because they are booleans/numbers whose
   * value an attacker can influence but cannot use as an instruction channel.
   */
  readonly facts?: (raw: Tainted<string>) => Record<string, number | boolean | null>;
  /** Defaults to extract. Compose still holds no capability. */
  readonly mode?: QuarantineMode;
}

export type ExtractResult =
  | { readonly ok: true; readonly handle: HandleRef; readonly confidence: number; readonly costUsd: number }
  | { readonly ok: false; readonly reason: 'low_confidence' | 'schema_violation' | 'model_error';
      readonly detail: string; readonly confidence: number };

export class QuarantineZone {
  constructor(
    private readonly model: QuarantinedModel,
    private readonly vault: HandleVault,
    private readonly ledger: Ledger,
  ) {}

  /**
   * Ingest untrusted content. `raw` is `Tainted<string>` so the type system
   * refuses to let it be passed anywhere a plain string is expected -- including
   * every planner and prompt-builder signature in this codebase.
   */
  async ingest<S extends z.ZodTypeAny>(args: {
    raw: string;
    origin: string;
    spec: ExtractionSpec<S>;
    labels?: LabelSet;
  }): Promise<ExtractResult> {
    const raw = markTainted(args.raw);
    const labels = (args.labels ?? LabelSet.UNTRUSTED).union(LabelSet.UNTRUSTED);

    if (!labels.isTainted) {
      throw new QuarantineBreach('quarantine input must carry world_untrusted provenance');
    }

    this.vault.registerSchema(args.spec.schemaKey, args.spec.schema);

    this.ledger.append({
      actor: `quarantine:${this.model.id}`,
      kind: 'quarantine',
      labels,
      payload: {
        op: 'ingest',
        origin: args.origin,
        schemaKey: args.spec.schemaKey,
        bytes: args.raw.length,
        // Content is deliberately absent. Only a digest of length + origin.
      },
    });

    let out: { json: unknown; confidence: number; costUsd: number };
    try {
      out = await this.model.extract({
        instruction: args.spec.instruction,
        untrusted: raw,
        jsonSchema: toJsonSchema(args.spec.schema),
        maxTokens: 512,
        mode: args.spec.mode ?? 'extract',
      });
    } catch (e) {
      return { ok: false, reason: 'model_error', detail: String(e), confidence: 0 };
    }

    // Schema validation is the quarantine wall. Anything not conforming to the
    // declared struct -- including prose, instructions, or extra fields -- dies
    // here and never reaches a privileged context.
    const parsed = args.spec.schema.safeParse(out.json);
    if (!parsed.success) {
      this.ledger.append({
        actor: 'kernel', kind: 'denial', labels,
        payload: { op: 'quarantine.schema_violation', schemaKey: args.spec.schemaKey,
                   issues: parsed.error.issues.map((i) => i.code) },
      });
      return {
        ok: false, reason: 'schema_violation', confidence: out.confidence,
        detail: parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; '),
      };
    }

    if (out.confidence < args.spec.minConfidence) {
      return {
        ok: false, reason: 'low_confidence', confidence: out.confidence,
        detail: `confidence ${out.confidence.toFixed(2)} < floor ${args.spec.minConfidence}`,
      };
    }

    const facts = args.spec.facts?.(raw) ?? {};
    assertFactsAreScalar(facts);

    const handle = this.vault.seal({
      schemaKey: args.spec.schemaKey,
      value: parsed.data,
      labels,
      facts,
    });

    return { ok: true, handle, confidence: out.confidence, costUsd: out.costUsd };
  }
}

/**
 * `facts` is the one channel from untrusted content to the planner, so it is
 * strictly typed: scalars only. A string here would reopen the instruction
 * channel the whole design closes.
 */
function assertFactsAreScalar(f: Record<string, unknown>): void {
  for (const [k, v] of Object.entries(f)) {
    if (v !== null && typeof v !== 'number' && typeof v !== 'boolean') {
      throw new QuarantineBreach(
        `fact '${k}' is ${typeof v}; only number|boolean|null may cross the quarantine ` +
          `boundary (a string would reopen the instruction channel)`,
      );
    }
  }
}

/** Minimal zod -> JSON Schema. Enough for structured-output constrained decoding. */
export function toJsonSchema(s: z.ZodTypeAny): unknown {
  const def = s._zod.def as {
    type: string;
    element?: z.ZodTypeAny;
    innerType?: z.ZodTypeAny;
    entries?: Record<string, string>;
  };
  switch (def.type) {
    case 'object': {
      const shape = (s as z.ZodObject<z.ZodRawShape>).shape;
      const props: Record<string, unknown> = {};
      const required: string[] = [];
      for (const [k, v] of Object.entries(shape)) {
        const field = v as z.ZodTypeAny;
        props[k] = toJsonSchema(field);
        if (field._zod.def.type !== 'optional') required.push(k);
      }
      return { type: 'object', properties: props, required, additionalProperties: false };
    }
    case 'string': return { type: 'string' };
    case 'number': return { type: 'number' };
    case 'boolean': return { type: 'boolean' };
    case 'null': return { type: 'null' };
    case 'array': return { type: 'array', items: def.element ? toJsonSchema(def.element) : {} };
    case 'enum': return { type: 'string', enum: Object.values(def.entries ?? {}) };
    case 'optional':
    case 'nullable':
    case 'default':
    case 'prefault': return def.innerType ? toJsonSchema(def.innerType) : {};
    default: return {};
  }
}
