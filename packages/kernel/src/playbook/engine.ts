/**
 * Playbook engine.
 *
 * Deterministic control flow; the model appears only in `quarantined_llm` steps,
 * which hold no capability. This is the reliability workhorse: known task shapes
 * execute the same way every run and can be unit-tested, so their variance is
 * designed out rather than tolerated forever.
 */

import { z } from 'zod';
import { parse as parseYaml } from 'yaml';
import { blake3 } from '@noble/hashes/blake3';
import { bytesToHex } from '@noble/hashes/utils';
import type { Kernel } from '../kernel.js';
import { handleRef } from '../kernel.js';
import type { QuarantineZone } from '../planner/quarantine.js';
import type { Capability } from '../warden/capability.js';
import type { Principal } from '../warden/warden.js';
import { LabelSet, markTainted } from '../labels.js';
import { Saga } from '../saga/saga.js';
import { canonicalJson } from '../ledger/ledger.js';
import { EffectDenied } from '../errors.js';

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

const ExtractStep = z.object({
  id: z.string(),
  kind: z.literal('quarantined_llm'),
  model_class: z.enum(['triage', 'extraction']).default('extraction'),
  input: z.string(),
  schema_key: z.string(),
  output_schema: z.record(z.string(), z.object({ type: z.string(), optional: z.boolean().default(false) })),
  instruction: z.string(),
  min_confidence: z.number().min(0).max(1).default(0.8),
  on_low_confidence: z.enum(['escalate', 'halt', 'continue']).default('escalate'),
});

const DeterministicStep = z.object({
  id: z.string(),
  kind: z.literal('deterministic'),
  fn: z.string(),
  args: z.record(z.string(), z.unknown()).default({}),
});

const QueryStep = z.object({
  id: z.string(),
  kind: z.literal('query'),
  sql: z.string(),
  args: z.record(z.string(), z.unknown()).default({}),
  on_hit: z.object({ action: z.enum(['halt', 'continue']), notify: z.string().optional() }).optional(),
});

const ToolStep = z.object({
  id: z.string(),
  kind: z.literal('tool'),
  tool: z.string(),
  resource: z.string(),
  args: z.record(z.string(), z.unknown()).default({}),
  when: z.string().optional(),
  reversible: z.boolean().default(false),
  monetary_usd: z.number().default(0),
});

const ProposeStep = z.object({
  id: z.string(),
  kind: z.literal('propose'),
  to: z.literal('user'),
  when: z.string().optional(),
  summary: z.string(),
  risk_floor: z.enum(['approve_inline', 'approve_reauth', 'delayed_confirm']).default('approve_inline'),
});

export const PlaybookStep = z.discriminatedUnion('kind', [
  ExtractStep, DeterministicStep, QueryStep, ToolStep, ProposeStep,
]);
export type PlaybookStep = z.infer<typeof PlaybookStep>;

export const PlaybookDef = z.object({
  playbook: z.string(),
  version: z.number().int().default(1),
  trigger: z.object({ event: z.string(), filter: z.string().optional() }),
  capabilities: z.array(z.string()).default([]),
  steps: z.array(PlaybookStep).min(1),
  verification: z.array(z.string()).default([]),
  on_failure: z.object({
    strategy: z.enum(['compensate_and_escalate', 'abort', 'continue']).default('compensate_and_escalate'),
  }).default({ strategy: 'compensate_and_escalate' }),
});
export type PlaybookDef = z.infer<typeof PlaybookDef>;

export function loadPlaybook(yaml: string): PlaybookDef {
  return PlaybookDef.parse(parseYaml(yaml));
}

// ---------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------

export interface PlaybookRunResult {
  readonly playbook: string;
  readonly outcome: 'success' | 'halted' | 'escalated' | 'failed';
  readonly steps: readonly { id: string; kind: string; ok: boolean; detail?: string }[];
  readonly shapeHash: string;
  readonly durationMs: number;
  readonly costUsd: number;
  readonly capsUsed: readonly string[];
  readonly proposals: readonly { summary: string; riskFloor: string }[];
}

export type DeterministicFn = (
  args: Record<string, unknown>,
  scope: Readonly<Record<string, unknown>>,
) => Promise<unknown> | unknown;

export class PlaybookEngine {
  private readonly fns = new Map<string, DeterministicFn>();

  constructor(
    private readonly kernel: Kernel,
    private readonly quarantine: QuarantineZone,
  ) {}

  registerFn(name: string, fn: DeterministicFn): this {
    this.fns.set(name, fn);
    return this;
  }

  async run(args: {
    def: PlaybookDef;
    trigger: Record<string, unknown>;
    /** Raw untrusted payloads keyed by name. Only quarantine steps may read these. */
    untrusted: Readonly<Record<string, string>>;
    grant: Capability;
    principal: Principal;
    taskId: string;
  }): Promise<PlaybookRunResult> {
    const t0 = performance.now();
    const scope: Record<string, unknown> = { trigger: args.trigger, facts: {} };
    const steps: { id: string; kind: string; ok: boolean; detail?: string }[] = [];
    const capsUsed = new Set<string>();
    const proposals: { summary: string; riskFloor: string }[] = [];
    const shape: string[] = [];
    let costUsd = 0;

    const saga = Saga.begin(this.kernel.db, this.kernel.ledger, args.taskId);

    this.kernel.ledger.append({
      actor: `playbook:${args.def.playbook}`, kind: 'intent', labels: LabelSet.EMPTY,
      taskId: args.taskId as never,
      payload: { op: 'playbook.start', playbook: args.def.playbook, version: args.def.version },
    });

    try {
      for (const step of args.def.steps) {
        shape.push(`${step.kind}:${'tool' in step ? step.tool : 'fn' in step ? step.fn : step.id}`);

        if ('when' in step && step.when && !evalGuard(step.when, scope)) {
          steps.push({ id: step.id, kind: step.kind, ok: true, detail: 'skipped (guard false)' });
          continue;
        }

        switch (step.kind) {
          case 'quarantined_llm': {
            // `input` names the payload indirectly: it resolves through trusted
            // scope (usually the trigger) to a KEY, never to content. The engine
            // itself therefore never holds the untrusted bytes.
            const key = resolveUntrustedKey(step.input, scope);
            const raw = args.untrusted[key];
            if (raw === undefined) {
              throw new Error(
                `playbook '${args.def.playbook}': no untrusted payload named '${key}' ` +
                  `(from ${step.input}); available: [${Object.keys(args.untrusted).join(', ')}]`,
              );
            }
            const res = await this.quarantine.ingest({
              raw,
              origin: `playbook:${args.def.playbook}:${step.id}`,
              spec: {
                schemaKey: step.schema_key,
                schema: buildZod(step.output_schema),
                instruction: step.instruction,
                minConfidence: step.min_confidence,
                facts: (r) => ({ bytes: r.length, has_digits: /\d/.test(r) }),
              },
            });

            if (!res.ok) {
              steps.push({ id: step.id, kind: step.kind, ok: false, detail: `${res.reason}: ${res.detail}` });
              if (step.on_low_confidence === 'halt') {
                return this.finish('halted', args.def, steps, shape, t0, costUsd, capsUsed, proposals, saga);
              }
              if (step.on_low_confidence === 'escalate') {
                return this.finish('escalated', args.def, steps, shape, t0, costUsd, capsUsed, proposals, saga);
              }
              break;
            }

            costUsd += res.costUsd;
            // The step's scope value is a REF, never the value.
            scope[step.id] = { __ref: res.handle.id, shape: res.handle.shape, facts: res.handle.facts };
            (scope['facts'] as Record<string, unknown>)[step.id] = res.handle.facts;
            steps.push({ id: step.id, kind: step.kind, ok: true, detail: `conf=${res.confidence.toFixed(2)}` });
            break;
          }

          case 'deterministic': {
            const fn = this.fns.get(step.fn);
            if (!fn) throw new Error(`unregistered deterministic fn '${step.fn}'`);
            scope[step.id] = await fn(interpolate(step.args, scope) as Record<string, unknown>, scope);
            steps.push({ id: step.id, kind: step.kind, ok: true });
            break;
          }

          case 'query': {
            // A local query is still a sink. Clear it with the firewall, then
            // let the kernel deref any handle-backed bind parameters; the engine
            // never resolves handle content itself.
            const bound = interpolate(step.args, scope) as Record<string, unknown>;
            this.kernel.firewall.enforce({
              sinkId: 'db:local', labels: LabelSet.UNTRUSTED, byteEstimate: 0,
              taskId: args.taskId, purpose: `query ${step.id}`,
            });
            const params = this.kernel.resolveHandleArgs(bound, {
              taskId: args.taskId,
              purpose: `query ${step.id}`,
              permittedLabels: ['public:*', 'personal:*', 'confidential:*', 'secret:*'],
            });
            const rows = this.kernel.db.prepare(step.sql).all(params) as unknown[];
            scope[step.id] = { rows, hit: rows.length > 0 };
            if (rows.length > 0 && step.on_hit?.action === 'halt') {
              steps.push({ id: step.id, kind: step.kind, ok: true, detail: step.on_hit.notify ?? 'halt on hit' });
              saga.commit();
              return this.finish('halted', args.def, steps, shape, t0, costUsd, capsUsed, proposals, saga);
            }
            steps.push({ id: step.id, kind: step.kind, ok: true, detail: `${rows.length} rows` });
            break;
          }

          case 'tool': {
            capsUsed.add(`${step.tool}:${step.resource}`);
            const receipt = await this.kernel.requestEffect({
              intent: {
                tool: step.tool,
                resource: interpolateString(step.resource, scope),
                args: interpolate(step.args, scope) as Record<string, unknown>,
                labels: LabelSet.of(['personal:workspace'], 'system'),
                monetaryUsd: step.monetary_usd,
                planHash: hashOf(args.def),
                autonomyDistance: 1,
              },
              grant: args.grant,
              principal: args.principal,
              taskId: args.taskId,
              saga,
            });
            scope[step.id] = receipt.output;
            steps.push({ id: step.id, kind: step.kind, ok: true, detail: `risk=${receipt.risk.toFixed(2)}` });
            break;
          }

          case 'propose': {
            proposals.push({ summary: interpolateString(step.summary, scope), riskFloor: step.risk_floor });
            this.kernel.ledger.append({
              actor: `playbook:${args.def.playbook}`, kind: 'intent', labels: LabelSet.EMPTY,
              taskId: args.taskId as never,
              payload: { op: 'proposal', step: step.id, riskFloor: step.risk_floor },
            });
            steps.push({ id: step.id, kind: step.kind, ok: true, detail: 'queued for human' });
            break;
          }
        }
      }

      for (const check of args.def.verification) {
        if (!evalGuard(check, scope)) {
          throw new Error(`verification failed: ${check}`);
        }
      }

      saga.commit();
      return this.finish('success', args.def, steps, shape, t0, costUsd, capsUsed, proposals, saga);
    } catch (e) {
      steps.push({ id: '<engine>', kind: 'error', ok: false, detail: String(e) });
      if (args.def.on_failure.strategy === 'compensate_and_escalate') {
        await saga.rollback(String(e));
      }
      if (e instanceof EffectDenied) {
        return this.finish('escalated', args.def, steps, shape, t0, costUsd, capsUsed, proposals, saga);
      }
      return this.finish('failed', args.def, steps, shape, t0, costUsd, capsUsed, proposals, saga);
    }
  }

  private finish(
    outcome: PlaybookRunResult['outcome'],
    def: PlaybookDef,
    steps: PlaybookRunResult['steps'],
    shape: readonly string[],
    t0: number,
    costUsd: number,
    caps: ReadonlySet<string>,
    proposals: PlaybookRunResult['proposals'],
    saga: Saga,
  ): PlaybookRunResult {
    // No run may leave an open saga behind, whatever its outcome.
    if (saga.isOpen) saga.settle(`playbook ${def.playbook} finished as '${outcome}'`);
    return {
      playbook: def.playbook,
      outcome,
      steps,
      shapeHash: bytesToHex(blake3(new TextEncoder().encode(shape.join('|')), { dkLen: 12 })),
      durationMs: performance.now() - t0,
      costUsd,
      capsUsed: [...caps].sort(),
      proposals,
    };
  }
}

// ---------------------------------------------------------------------------
// Interpolation: {{ step.field }}. Handle refs become kernel handle markers,
// so untrusted values still never materialize in the engine's own scope.
// ---------------------------------------------------------------------------

const MUSTACHE = /\{\{\s*([a-zA-Z_][a-zA-Z0-9_.]*)\s*\}\}/;

function interpolate(v: unknown, scope: Readonly<Record<string, unknown>>): unknown {
  if (typeof v === 'string') {
    const m = MUSTACHE.exec(v.trim());
    if (m && m[0] === v.trim()) return resolvePath(m[1]!, scope);
    return interpolateString(v, scope);
  }
  if (Array.isArray(v)) return v.map((x) => interpolate(x, scope));
  if (v !== null && typeof v === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(v as Record<string, unknown>)) out[k] = interpolate(val, scope);
    return out;
  }
  return v;
}

function interpolateString(s: string, scope: Readonly<Record<string, unknown>>): string {
  return s.replace(new RegExp(MUSTACHE, 'g'), (_, path: string) => {
    const v = resolvePath(path, scope);
    if (isRef(v)) {
      throw new EffectDenied(
        `refusing to stringify handle '${v.__ref}': untrusted content cannot be interpolated into a string`,
        'firewall',
      );
    }
    return String(v ?? '');
  });
}

interface Ref { __ref: string }
function isRef(v: unknown): v is Ref {
  return typeof v === 'object' && v !== null && typeof (v as Ref).__ref === 'string';
}

function resolvePath(path: string, scope: Readonly<Record<string, unknown>>): unknown {
  const parts = path.split('.');
  const root = parts[0]!;
  const base = scope[root];

  // A reference into a quarantined extraction becomes a kernel handle marker.
  if (isRef(base) && parts.length > 1) return handleRef(base.__ref, parts.slice(1).join('.'));

  return parts.slice(1).reduce<unknown>(
    (o, k) => (o !== null && typeof o === 'object' ? (o as Record<string, unknown>)[k] : undefined),
    base,
  );
}

/**
 * Resolve a `quarantined_llm` step's `input` to the KEY of an untrusted payload.
 * Must yield a plain string from trusted scope: if it resolves to a handle, a
 * previous extraction is being used to choose the next input, which would let
 * attacker content steer the pipeline.
 */
function resolveUntrustedKey(input: string, scope: Readonly<Record<string, unknown>>): string {
  const m = MUSTACHE.exec(input.trim());
  if (!m) return input;
  const v = resolvePath(m[1]!, scope);
  if (typeof v === 'string') return v;
  if (v === undefined) return m[1]!.replace(/^trigger\./, '');
  throw new EffectDenied(
    `playbook input '${input}' resolved to ${typeof v}, not a payload name; ` +
      `untrusted content may not select the next untrusted input`,
    'firewall',
  );
}

/**
 * Guard evaluator. Deliberately NOT `eval`: a tiny comparison grammar over
 * scope paths and literals. An expression language a compromised playbook could
 * use for computation is an escape hatch.
 */
export function evalGuard(expr: string, scope: Readonly<Record<string, unknown>>): boolean {
  const or = expr.split('||');
  if (or.length > 1) return or.some((c) => evalGuard(c.trim(), scope));
  const and = expr.split('&&');
  if (and.length > 1) return and.every((c) => evalGuard(c.trim(), scope));

  const neg = expr.trim().startsWith('!');
  const body = neg ? expr.trim().slice(1).trim() : expr.trim();

  const cmp = /^(.+?)\s*(===|==|!=|>=|<=|>|<)\s*(.+)$/.exec(body);
  const truth = (b: boolean) => (neg ? !b : b);

  if (!cmp) return truth(Boolean(coerce(body, scope)));

  const lhs = coerce(cmp[1]!.trim(), scope);
  const rhs = coerce(cmp[3]!.trim(), scope);
  switch (cmp[2]) {
    case '===': case '==': return truth(lhs === rhs);
    case '!=': return truth(lhs !== rhs);
    case '>': return truth(Number(lhs) > Number(rhs));
    case '<': return truth(Number(lhs) < Number(rhs));
    case '>=': return truth(Number(lhs) >= Number(rhs));
    case '<=': return truth(Number(lhs) <= Number(rhs));
    default: return false;
  }
}

function coerce(tok: string, scope: Readonly<Record<string, unknown>>): unknown {
  if (/^-?\d+(\.\d+)?$/.test(tok)) return Number(tok);
  if (tok === 'true') return true;
  if (tok === 'false') return false;
  if (tok === 'null') return null;
  if (/^["'].*["']$/.test(tok)) return tok.slice(1, -1);
  const m = MUSTACHE.exec(tok);
  const v = resolvePath(m ? m[1]! : tok, scope);
  if (isRef(v)) {
    throw new EffectDenied(`guard may not branch on handle content ('${tok}')`, 'firewall');
  }
  // Handle markers must not be compared either: that would be a 1-bit oracle
  // over untrusted content evaluated in a privileged context.
  if (typeof v === 'object' && v !== null && '__handle' in v) {
    throw new EffectDenied(`guard may not branch on handle content ('${tok}')`, 'firewall');
  }
  return v;
}

function buildZod(shape: Record<string, { type: string; optional: boolean }>): z.ZodTypeAny {
  const fields: Record<string, z.ZodTypeAny> = {};
  for (const [k, v] of Object.entries(shape)) {
    let t: z.ZodTypeAny;
    switch (v.type) {
      case 'string': t = z.string(); break;
      case 'number': case 'money': t = z.number(); break;
      case 'boolean': t = z.boolean(); break;
      case 'date': t = z.string().regex(/^\d{4}-\d{2}-\d{2}$/); break;
      default: t = z.unknown();
    }
    fields[k] = v.optional ? t.optional() : t;
  }
  return z.object(fields).strict();
}

function hashOf(def: PlaybookDef): string {
  return bytesToHex(blake3(new TextEncoder().encode(canonicalJson(def)), { dkLen: 16 }));
}

export { markTainted };
