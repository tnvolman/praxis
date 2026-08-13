/**
 * The privileged planner.
 *
 * Holds a capability token. Therefore it is NEVER given untrusted text.
 *
 * Two independent enforcement layers:
 *
 *   1. TYPE LEVEL -- `PlannerContext` cannot hold a string sourced from
 *      quarantine. Untrusted content only exists as `Tainted<string>`, and no
 *      field in the context accepts it. `buildPrompt` accepts only the context.
 *
 *   2. RUNTIME -- `vault.assertNoLeak(prompt)` scans the assembled prompt for
 *      any sealed value and throws QuarantineBreach on a match. This catches
 *      reflection, whole-object JSON.stringify, and template-literal accidents
 *      that a type system cannot see.
 *
 * Capability escalation after tainted data enters context is the signature of a
 * successful injection, so it is a hard policy trigger, not an auto-grant.
 */

import { Plan, validatePlan, planHash, type PlanStep } from './plan.js';
import type { HandleRef } from '../handles/vault.js';
import type { HandleVault } from '../handles/vault.js';
import { LabelSet } from '../labels.js';
import type { Capability } from '../warden/capability.js';
import type { Ledger } from '../ledger/ledger.js';
import type { Cortex } from '../memory/cortex.js';
import { InvariantViolation } from '../errors.js';

/** A model with tool-planning ability. Distinct instance from the quarantine model. */
export interface PlanningModel {
  readonly id: string;
  readonly isLocal: boolean;
  complete(args: {
    system: string;
    user: string;
    jsonSchema?: unknown;
    maxTokens: number;
  }): Promise<{ text: string; costUsd: number }>;
}

/**
 * What the planner is allowed to know.
 *
 * Note what is absent: no `emailBody`, no `pageText`, no `rawInput`. There is no
 * field of any type that can carry attacker-authored prose.
 */
export interface PlannerContext {
  readonly goalId: string;
  readonly goalIntent: string;                  // user-authored
  readonly constraints: readonly string[];      // user-authored
  /** Handles: shape + scalar facts + labels. No values. */
  readonly handles: readonly HandleRef[];
  /** Trusted memory, already sensitivity-filtered by Cortex.retrieve. */
  readonly memory: readonly { claimId: string; subject: string; predicate: string; object: string }[];
  readonly availableTools: readonly { name: string; sig: string; reversible: boolean }[];
  readonly grantedCaps: readonly string[];
  readonly budgetUsd: number;
}

export class Planner {
  constructor(
    private readonly model: PlanningModel,
    private readonly vault: HandleVault,
    private readonly ledger: Ledger,
    private readonly cortex: Cortex,
  ) {}

  async plan(ctx: PlannerContext, grant: Capability): Promise<{ plan: Plan; hash: string; costUsd: number }> {
    const contextLabels = LabelSet.join(...ctx.handles.map((h) => h.labels));
    const system = SYSTEM_PROMPT;
    const user = this.buildPrompt(ctx);

    // Enforcement layer 2. Runs on the exact bytes that go to the model.
    this.vault.assertNoLeak(system + '\n' + user);

    const { text, costUsd } = await this.model.complete({
      system,
      user,
      jsonSchema: PLAN_JSON_SCHEMA,
      maxTokens: 2048,
    });

    this.ledger.append({
      actor: `planner:${this.model.id}`,
      kind: 'model_call',
      labels: contextLabels,
      payload: {
        op: 'plan',
        goal: ctx.goalId,
        promptBytes: user.length,
        handleCount: ctx.handles.length,
        tainted: contextLabels.isTainted,
        costUsd,
      },
    });

    const parsed = Plan.safeParse(JSON.parse(stripFences(text)));
    if (!parsed.success) {
      throw new Error(`planner emitted an invalid plan: ${parsed.error.message}`);
    }
    const plan = parsed.data;

    validatePlan(plan, {
      availableHandles: new Set(ctx.handles.map((h) => h.id)),
      knownTools: new Set(ctx.availableTools.map((t) => t.name)),
    });

    // Escalation check. If tainted data is in context and the plan asks for
    // authority beyond the existing grant, that is the injection signature.
    if (contextLabels.isTainted) {
      const escalations = plan.capsRequested.filter((c) => !grant.permitsResource(c));
      if (escalations.length > 0) {
        this.ledger.append({
          actor: 'kernel',
          kind: 'denial',
          labels: contextLabels,
          payload: { op: 'plan.escalation_blocked', requested: escalations, goal: ctx.goalId },
        });
        throw new InvariantViolation(
          'I1_no_ambient_authority',
          `plan requested capabilities [${escalations.join(', ')}] not in the existing grant, ` +
            `after world_untrusted data entered context. Re-approval required.`,
        );
      }
    }

    return { plan, hash: planHash(plan), costUsd };
  }

  /**
   * Assembles the prompt. Its signature accepts ONLY PlannerContext, so there
   * is no parameter through which raw untrusted text could arrive.
   */
  private buildPrompt(ctx: PlannerContext): string {
    const lines: string[] = [];

    lines.push(`## Goal`, ctx.goalIntent, '');

    if (ctx.constraints.length) {
      lines.push(`## Hard constraints`);
      for (const c of ctx.constraints) lines.push(`- ${c}`);
      lines.push('');
    }

    lines.push(`## Available data (OPAQUE HANDLES)`);
    lines.push(
      `You cannot read these values. Reference them structurally as`,
      `{"kind":"handle","handle":"<id>","field":"<name>"}.`,
      '',
    );
    for (const h of ctx.handles) {
      lines.push(`### ${h.id}  schema=${h.schemaKey}  labels=${h.labels.toString()}`);
      lines.push(`fields:`);
      for (const [f, t] of Object.entries(h.shape)) lines.push(`  - ${f}: ${t}`);
      if (Object.keys(h.facts).length) {
        // Scalars only. Enforced at the quarantine boundary.
        lines.push(`facts: ${JSON.stringify(h.facts)}`);
      }
      lines.push('');
    }

    if (ctx.memory.length) {
      lines.push(`## Trusted memory`);
      for (const m of ctx.memory) {
        lines.push(`- [${m.claimId.slice(0, 8)}] ${m.subject} ${m.predicate} ${m.object}`);
      }
      lines.push('');
    }

    lines.push(`## Tools`);
    for (const t of ctx.availableTools) {
      lines.push(`- ${t.name}${t.reversible ? '' : '  [IRREVERSIBLE]'} :: ${t.sig}`);
    }
    lines.push('');

    lines.push(`## Granted capabilities`);
    lines.push(ctx.grantedCaps.map((c) => `- ${c}`).join('\n'));
    lines.push('', `Budget: $${ctx.budgetUsd.toFixed(2)}`);
    lines.push('', `Emit a single JSON object conforming to the plan schema. No prose.`);

    return lines.join('\n');
  }
}

const SYSTEM_PROMPT = `You are the Praxis planner. You hold authority; therefore you never see raw external content.

You receive OPAQUE HANDLES: field names, types, and scalar facts, never values. You cannot
read the content behind a handle, and you must not attempt to. Build plans that reference
handle fields symbolically; the kernel resolves them at execution time after the egress
firewall has cleared the destination.

Rules:
1. Never request a capability that is not in the granted list. Escalation is denied and logged.
2. Order steps so irreversible actions come last, maximising the window in which the saga
   coordinator can unwind the plan.
3. Every effectful step needs an 'expect' post-condition.
4. Guards ('when') may reference only facts.* and prior step outputs.
5. Emit JSON only.`;

const PLAN_JSON_SCHEMA = {
  type: 'object',
  required: ['goalId', 'rationale', 'steps', 'capsRequested', 'handlesReferenced'],
  properties: {
    goalId: { type: 'string' },
    rationale: { type: 'string' },
    capsRequested: { type: 'array', items: { type: 'string' } },
    handlesReferenced: { type: 'array', items: { type: 'string' } },
    steps: {
      type: 'array',
      items: {
        type: 'object',
        required: ['id', 'tool', 'args'],
        properties: {
          id: { type: 'string' },
          tool: { type: 'string' },
          args: { type: 'object' },
          expect: { type: 'string' },
          when: { type: 'string' },
          onFailure: { type: 'string', enum: ['abort', 'compensate', 'continue', 'escalate'] },
        },
      },
    },
  },
} as const;

function stripFences(s: string): string {
  const m = /```(?:json)?\s*([\s\S]*?)```/.exec(s);
  return (m?.[1] ?? s).trim();
}

/** Resolves plan args to concrete values. Kernel-only; runs after the firewall. */
export function describeStepForApproval(step: PlanStep): string {
  const args = Object.entries(step.args)
    .map(([k, a]) => {
      switch (a.kind) {
        case 'handle': return `${k}=<${a.handle}.${a.field}>`;
        case 'step': return `${k}=<${a.step}${a.field ? '.' + a.field : ''}>`;
        case 'literal': return `${k}=${JSON.stringify(a.value)}`;
        case 'memory': return `${k}=<claim ${a.claim.slice(0, 8)}>`;
        case 'credential': return `${k}=<${a.ref}>`;
      }
    })
    .join(' ');
  return `${step.tool}(${args})`;
}
