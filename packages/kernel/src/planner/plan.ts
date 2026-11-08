/**
 * Plan intermediate representation.
 *
 * Argument values are a closed union. There is NO variant carrying free text
 * sourced from untrusted input: a plan can say `{ handle: 'hnd_1f', field: 'amount' }`
 * but it cannot say "pay the amount mentioned in this email body". Untrusted
 * content is therefore unrepresentable as an instruction anywhere in a plan.
 */

import { z } from 'zod';
import { blake3 } from '@noble/hashes/blake3';
import { bytesToHex } from '@noble/hashes/utils';
import { canonicalJson } from '../ledger/ledger.js';

/** A reference into a sealed handle. Resolved by the kernel, not the planner. */
export const HandleArg = z.object({
  kind: z.literal('handle'),
  handle: z.string().regex(/^hnd_[0-9a-f]{16}$/),
  /** Dotted path within the sealed struct. Validated against the schema. */
  field: z.string().regex(/^[a-zA-Z_][a-zA-Z0-9_.]*$/),
});

/** Output of a previous step in this plan. */
export const StepRefArg = z.object({
  kind: z.literal('step'),
  step: z.string(),
  field: z.string().optional(),
});

/** A literal the PLANNER authored. Trusted provenance by construction: it came
 *  from the privileged context, which never saw untrusted text. */
export const LiteralArg = z.object({
  kind: z.literal('literal'),
  value: z.union([z.string(), z.number(), z.boolean(), z.null()]),
});

/** A value from trusted memory, addressed by claim id. */
export const MemoryArg = z.object({
  kind: z.literal('memory'),
  claim: z.string().uuid(),
  field: z.enum(['object', 'subject', 'confidence']).default('object'),
});

/** A credential HANDLE. Never a credential value. Substituted at the boundary. */
export const CredentialArg = z.object({
  kind: z.literal('credential'),
  ref: z.string().regex(/^cred:\/\/[a-z0-9_-]+\/[a-z0-9_-]+$/),
});

export const PlanArg = z.discriminatedUnion('kind', [
  HandleArg, StepRefArg, LiteralArg, MemoryArg, CredentialArg,
]);
export type PlanArg = z.infer<typeof PlanArg>;

export const PlanStep = z.object({
  id: z.string().regex(/^[a-z][a-z0-9_]*$/),
  tool: z.string().regex(/^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$/),
  args: z.record(z.string(), PlanArg),
  /** Post-condition checked by the kernel after execution. */
  expect: z.string().optional(),
  /** Guard: only scalar handle FACTS and step outputs may appear here. */
  when: z.string().optional(),
  onFailure: z.enum(['abort', 'compensate', 'continue', 'escalate']).default('compensate'),
});
export type PlanStep = z.infer<typeof PlanStep>;

export const Plan = z.object({
  goalId: z.string(),
  rationale: z.string().max(2000),
  steps: z.array(PlanStep).min(1).max(64),
  /** Capabilities the planner believes are needed. Warden checks the real set. */
  capsRequested: z.array(z.string()),
  /** Handles this plan touches. Used for the pre-execution firewall check. */
  handlesReferenced: z.array(z.string()),
});
export type Plan = z.infer<typeof Plan>;

export class PlanValidationError extends Error {
  override readonly name = 'PlanValidationError';
  constructor(readonly issues: readonly string[]) {
    super(`plan invalid:\n  - ${issues.join('\n  - ')}`);
  }
}

/**
 * Structural validation. Catches the failure modes that matter:
 *   - references to handles not granted to this plan
 *   - forward/undefined step references (a cycle would let a compromised plan
 *     smuggle data through an unchecked path)
 *   - guards referencing anything other than scalar facts
 */
export function validatePlan(
  plan: Plan,
  ctx: { availableHandles: ReadonlySet<string>; knownTools: ReadonlySet<string> },
): void {
  const issues: string[] = [];
  const seen = new Set<string>();

  for (const [i, step] of plan.steps.entries()) {
    if (seen.has(step.id)) issues.push(`duplicate step id '${step.id}'`);
    seen.add(step.id);

    if (!ctx.knownTools.has(step.tool)) {
      issues.push(`step '${step.id}': unknown tool '${step.tool}'`);
    }

    for (const [name, arg] of Object.entries(step.args)) {
      switch (arg.kind) {
        case 'handle':
          if (!ctx.availableHandles.has(arg.handle)) {
            issues.push(`step '${step.id}'.${name}: handle '${arg.handle}' not available to this plan`);
          }
          break;
        case 'step':
          if (!seen.has(arg.step) || arg.step === step.id) {
            issues.push(`step '${step.id}'.${name}: references '${arg.step}' which is not a prior step`);
          }
          break;
        default:
          break;
      }
    }

    if (step.when !== undefined) {
      const bad = [...step.when.matchAll(/\b([a-z_][a-z0-9_]*)\.([a-z_][a-z0-9_.]*)\b/gi)]
        .filter(([, root]) => root !== 'facts' && !seen.has(root!));
      if (bad.length) {
        issues.push(
          `step '${step.id}'.when: may only reference 'facts.*' or prior step outputs, got ` +
            bad.map((m) => m[0]).join(', '),
        );
      }
      void i;
    }
  }

  if (issues.length) throw new PlanValidationError(issues);
}

/** Approval binds to this hash, so a mutated plan invalidates the approval. */
export function planHash(plan: Plan): string {
  return bytesToHex(blake3(new TextEncoder().encode(canonicalJson(plan)), { dkLen: 32 }));
}
