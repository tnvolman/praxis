/**
 * The kernel.
 *
 * `requestEffect` is the single control flow through which every effect on the
 * world passes. Nothing else may touch a sink. Order of checks is deliberate --
 * cheapest and most absolute denials first, so hostile traffic costs nothing.
 *
 *   1. capability   (Warden: signature, caveats, budget, policy)   fail closed
 *   2. information flow (EgressFirewall: label lattice)            no model in loop
 *   3. risk -> approval tier                                       pure code
 *   4. human gate, bound to a plan hash                            mutation invalidates
 *   5. saga registration BEFORE execution                          crash-safe undo
 *   6. sandboxed execution                                         tier by manifest
 *   7. unconditional ledger record                                 success and failure
 */

import type { Database } from 'better-sqlite3';
import { Warden, type Principal } from './warden/warden.js';
import { EgressFirewall } from './firewall/egress.js';
import { HandleVault } from './handles/vault.js';
import { Saga } from './saga/saga.js';
import { Ledger } from './ledger/ledger.js';
import { Cortex } from './memory/cortex.js';
import { featuresFromEffect, requiresHuman, type ApprovalTier } from './warden/risk.js';
import { LabelSet } from './labels.js';
import type { Capability, Verb } from './warden/capability.js';
import { EffectDenied } from './errors.js';
import type { HandleId } from './ids.js';

export interface ToolDescriptor {
  readonly name: string;
  readonly sinkId: string;
  readonly verb: Verb;
  readonly reversible: boolean;
  readonly sideEffectClass: 'pure' | 'local_mutating' | 'external_mutating' | 'irreversible';
  readonly externallyVisible: boolean;
  readonly sig: string;
  execute(args: Readonly<Record<string, unknown>>): Promise<{ output: unknown; compState?: unknown }>;
  compensate?(state: unknown): Promise<void>;
  preview?(args: Readonly<Record<string, unknown>>): Promise<unknown>;
}

export interface EffectIntent {
  readonly tool: string;
  readonly resource: string;
  /** Args may contain handle references; the kernel resolves them post-firewall. */
  readonly args: Readonly<Record<string, unknown>>;
  readonly labels: LabelSet;
  readonly monetaryUsd?: number;
  readonly planHash?: string;
  readonly autonomyDistance?: number;
}

export interface ApprovalRequest {
  readonly tier: ApprovalTier;
  readonly risk: number;
  readonly tool: string;
  readonly description: string;
  readonly planHash: string;
  readonly reversible: boolean;
  readonly holdMs: number;
}

export type ApprovalResponse =
  | { readonly decision: 'granted'; readonly by: string }
  | { readonly decision: 'rejected'; readonly by: string; readonly reason: string };

export interface ApprovalBroker {
  request(req: ApprovalRequest): Promise<ApprovalResponse>;
}

export interface Receipt {
  readonly ok: true;
  readonly tool: string;
  readonly output: unknown;
  readonly seq: number;
  readonly risk: number;
  readonly tier: ApprovalTier;
  readonly durationMs: number;
}

export class Kernel {
  private readonly tools = new Map<string, ToolDescriptor>();
  private readonly invocationCounts = new Map<string, number>();

  constructor(
    readonly cortex: Cortex,
    readonly warden: Warden,
    readonly firewall: EgressFirewall,
    readonly vault: HandleVault,
    private readonly approvals: ApprovalBroker,
  ) {}

  get ledger(): Ledger { return this.cortex.ledger; }
  get db(): Database { return this.cortex.db; }

  registerTool(t: ToolDescriptor): this {
    this.tools.set(t.name, t);
    return this;
  }

  get toolList(): readonly ToolDescriptor[] { return [...this.tools.values()]; }

  /** THE choke point. */
  async requestEffect(args: {
    intent: EffectIntent;
    grant: Capability;
    principal: Principal;
    taskId: string;
    saga?: Saga;
  }): Promise<Receipt> {
    const t0 = performance.now();
    const { intent, grant, principal, taskId } = args;

    const tool = this.tools.get(intent.tool);
    if (!tool) throw new EffectDenied(`unknown tool '${intent.tool}'`, 'policy');

    const priorInvocations = this.invocationCounts.get(tool.name) ?? 0;

    /*
     * INVARIANT I2, enforced before any gate runs.
     *
     * An effect that dereferences a handle inherits that handle's labels and
     * provenance. Taint therefore cannot be laundered by passing untrusted
     * content through a plan argument: the moment a step references tainted
     * data, the whole effect becomes tainted and every downstream check --
     * firewall, risk, policy -- sees it.
     */
    const labels = this.effectiveLabels(intent);

    // ---- 1. capability + policy. Fails closed. ----
    const decision = this.warden.authorize({
      token: grant,
      principal: principalStr(principal),
      resource: intent.resource,
      verb: tool.verb,
      labels,
      externallyVisible: tool.externallyVisible,
      risk: featuresFromEffect({
        reversible: tool.reversible,
        sideEffectClass: tool.sideEffectClass,
        labels,
        monetaryUsd: intent.monetaryUsd ?? 0,
        externallyVisible: tool.externallyVisible,
        priorInvocations,
        autonomyDistance: intent.autonomyDistance ?? 0,
      }),
    });

    if (!decision.permitted || !decision.callToken) {
      throw new EffectDenied(decision.reason, 'capability');
    }

    // ---- 2. information flow. No model in this path. ----
    this.firewall.enforce({
      sinkId: tool.sinkId,
      host: typeof intent.args['host'] === 'string' ? (intent.args['host'] as string) : undefined,
      labels,
      byteEstimate: JSON.stringify(intent.args).length,
      taskId,
      purpose: `${tool.name} on ${intent.resource}`,
    });

    // ---- 3 & 4. approval gate, bound to a plan hash. ----
    const planHash = intent.planHash ?? 'adhoc';
    if (this.warden.needsHumanApproval(decision.tier, decision.policy?.requiresApproval ?? false)) {
      const resp = await this.approvals.request({
        tier: decision.tier,
        risk: decision.risk,
        tool: tool.name,
        description: describeIntent(intent, tool),
        planHash,
        reversible: tool.reversible,
        holdMs: decision.holdMs,
      });

      this.ledger.append({
        actor: resp.by, kind: 'approval', labels, taskId: taskId as never,
        payload: { op: 'approval', tool: tool.name, tier: decision.tier, risk: decision.risk,
                   decision: resp.decision, planHash },
      });

      if (resp.decision === 'rejected') {
        throw new EffectDenied(`rejected by ${resp.by}: ${resp.reason}`, 'approval');
      }
      if (decision.holdMs > 0) await sleep(decision.holdMs);
    }

    // ---- resolve handle refs. Only now, after the firewall has cleared. ----
    const resolved = this.resolveHandleArgs(intent.args, {
      taskId,
      purpose: `${tool.name} on ${intent.resource}`,
      permittedLabels: [...labels.labels],
    });

    // ---- 5. register the compensator BEFORE executing. ----
    const saga = args.saga ?? Saga.begin(this.db, this.ledger, taskId);
    const stepIndex = saga.register(
      tool.name,
      tool.reversible,
      tool.compensate ? (state) => tool.compensate!(state) : undefined,
    );

    // ---- 6. execute. ----
    try {
      const { output, compState } = await tool.execute(resolved);
      saga.markDone(stepIndex, compState ?? null);
      this.invocationCounts.set(tool.name, priorInvocations + 1);

      // ---- 7. record unconditionally. ----
      const { seq } = this.ledger.append({
        actor: principalStr(principal), kind: 'effect', labels, taskId: taskId as never,
        payload: {
          op: 'effect', tool: tool.name, resource: intent.resource, outcome: 'ok',
          risk: decision.risk, tier: decision.tier, planHash,
          argKeys: Object.keys(intent.args).sort(),
        },
      });

      return {
        ok: true, tool: tool.name, output, seq,
        risk: decision.risk, tier: decision.tier,
        durationMs: performance.now() - t0,
      };
    } catch (e) {
      saga.markFailed(stepIndex);
      this.ledger.append({
        actor: principalStr(principal), kind: 'effect', labels, taskId: taskId as never,
        payload: { op: 'effect', tool: tool.name, resource: intent.resource, outcome: 'error',
                   error: String(e), risk: decision.risk, planHash },
      });
      if (!args.saga) await saga.rollback(`step '${tool.name}' failed: ${String(e)}`);
      throw e;
    }
  }

  /** Dry run: preview() with no capability to mutate. */
  async previewEffect(intent: EffectIntent): Promise<unknown> {
    const tool = this.tools.get(intent.tool);
    if (!tool?.preview) throw new EffectDenied(`tool '${intent.tool}' has no preview`, 'policy');
    const labels = this.effectiveLabels(intent);
    return tool.preview(this.resolveHandleArgs(intent.args, {
      taskId: 'preview', purpose: `preview ${tool.name}`,
      permittedLabels: [...labels.labels],
    }));
  }

  /**
   * The label set an effect actually carries: the declared intent labels joined
   * with the labels of every handle it touches. Union, never intersection --
   * that is what makes taint monotone.
   */
  effectiveLabels(intent: EffectIntent): LabelSet {
    let labels = intent.labels;
    for (const v of Object.values(intent.args)) {
      if (!isHandleMarker(v)) continue;
      const ref = this.vault.ref(v.__handle as HandleId);
      if (ref) labels = labels.union(ref.labels);
    }
    return labels;
  }

  /**
   * Resolve `{__handle, field}` markers to values. This is the ONLY place a
   * sealed value re-enters the system, and it happens after every gate.
   */
  resolveHandleArgs(
    args: Readonly<Record<string, unknown>>,
    ctx: { taskId: string; purpose: string; permittedLabels: readonly string[] },
  ): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(args)) {
      if (isHandleMarker(v)) {
        const value = this.vault.deref(v.__handle as HandleId, ctx);
        out[k] = pluck(value, v.field);
      } else {
        out[k] = v;
      }
    }
    return out;
  }
}

interface HandleMarker { __handle: string; field: string }

function isHandleMarker(v: unknown): v is HandleMarker {
  return (
    typeof v === 'object' && v !== null &&
    typeof (v as HandleMarker).__handle === 'string' &&
    typeof (v as HandleMarker).field === 'string'
  );
}

export function handleRef(id: string, field: string): HandleMarker {
  return { __handle: id, field };
}

function pluck(obj: unknown, path: string): unknown {
  return path.split('.').reduce<unknown>(
    (o, k) => (o !== null && typeof o === 'object' ? (o as Record<string, unknown>)[k] : undefined),
    obj,
  );
}

function describeIntent(i: EffectIntent, t: ToolDescriptor): string {
  const args = Object.entries(i.args)
    .map(([k, v]) => (isHandleMarker(v) ? `${k}=<${v.__handle}.${v.field}>` : `${k}=${JSON.stringify(v)}`))
    .join(' ');
  return `${t.name}(${args}) on ${i.resource}${t.reversible ? '' : '  [IRREVERSIBLE]'}`;
}

function principalStr(p: Principal): string {
  return p.kind === 'kernel' ? 'kernel' : `${p.kind === 'human' ? 'user' : 'agent'}:${p.id}`;
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}
