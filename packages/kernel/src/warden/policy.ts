/**
 * Policy engine. A minimal, total, deterministic evaluator over structural
 * predicates -- deliberately NOT a general-purpose language.
 *
 * `isStricterThan` answers "is policy A strictly no more permissive than B?" by
 * differential testing over the request space, which is what you need to review
 * a policy edit safely.
 */
import { z } from 'zod';
import { globMatch, type Verb } from './capability.js';

export const Rule = z.object({
  id: z.string(),
  effect: z.enum(['permit', 'forbid']),
  principals: z.array(z.string()).default(['*']),
  resources: z.array(z.string()).default(['*']),
  verbs: z.array(z.string()).default(['*']),
  /** Extra structural conditions. All must hold. */
  when: z.object({
    maxSensitivity: z.enum(['public', 'personal', 'confidential', 'secret']).optional(),
    /**
     * Gate a PERMIT rule: `false` means the rule does not apply once the request
     * is tainted, so a permit stops covering it and default-deny takes over.
     *
     * This is the wrong predicate for a FORBID rule. `taintedAllowed: false` on a
     * forbid makes the rule apply only to UNTAINTED requests -- the exact inverse
     * of the intent -- while tainted requests fall through to default-deny. The
     * outcome stays safe, but the rule is dead and a later broad permit would
     * silently unblock it. Use `tainted` below for that.
     */
    taintedAllowed: z.boolean().optional(),
    /**
     * Apply this rule only when the request's taint equals this value.
     *
     * `tainted: true` on a forbid is how you say "never, for untrusted input".
     */
    tainted: z.boolean().optional(),
    maxRisk: z.number().min(0).max(1).optional(),
    requiresApproval: z.boolean().optional(),
    externallyVisible: z.boolean().optional(),
  }).default({}),
  reason: z.string(),
});
export type Rule = z.infer<typeof Rule>;

export const PolicySet = z.object({
  version: z.number().int(),
  /** forbid always wins; an empty match set is a denial (fail closed). */
  rules: z.array(Rule),
});
export type PolicySet = z.infer<typeof PolicySet>;

export interface PolicyRequest {
  principal: string;
  resource: string;
  verb: Verb;
  sensitivity: 'public' | 'personal' | 'confidential' | 'secret';
  tainted: boolean;
  risk: number;
  externallyVisible: boolean;
}

export interface PolicyDecision {
  permitted: boolean;
  matchedRule: string | null;
  reason: string;
  requiresApproval: boolean;
}

const SENS = { public: 0, personal: 1, confidential: 2, secret: 3 } as const;

export class PolicyEngine {
  constructor(private policy: PolicySet) {}

  static from(raw: unknown): PolicyEngine { return new PolicyEngine(PolicySet.parse(raw)); }

  /** Deny-overrides. No match => denied. Fails closed by construction. */
  evaluate(req: PolicyRequest): PolicyDecision {
    let permit: Rule | null = null;
    for (const r of this.policy.rules) {
      if (!this.matches(r, req)) continue;
      if (r.effect === 'forbid') {
        return { permitted: false, matchedRule: r.id, reason: r.reason, requiresApproval: false };
      }
      permit ??= r;
    }
    if (!permit) {
      return {
        permitted: false, matchedRule: null,
        reason: `no rule permits ${req.principal} to ${req.verb} ${req.resource} (default deny)`,
        requiresApproval: false,
      };
    }
    return {
      permitted: true, matchedRule: permit.id, reason: permit.reason,
      requiresApproval: permit.when.requiresApproval ?? false,
    };
  }

  private matches(r: Rule, q: PolicyRequest): boolean {
    if (!r.principals.some((p) => globMatch(p, q.principal))) return false;
    if (!r.resources.some((p) => globMatch(p, q.resource))) return false;
    if (!r.verbs.some((v) => v === '*' || v === q.verb)) return false;
    const w = r.when;
    if (w.maxSensitivity !== undefined && SENS[q.sensitivity] > SENS[w.maxSensitivity]) return false;
    if (w.taintedAllowed === false && q.tainted) return false;
    if (w.tainted !== undefined && q.tainted !== w.tainted) return false;
    if (w.maxRisk !== undefined && q.risk > w.maxRisk) return false;
    if (w.externallyVisible === false && q.externallyVisible) return false;
    return true;
  }

  /**
   * Differential permissiveness check over a sampled request space. Not a proof,
   * but it catches the accidental-widening class of policy regressions in CI.
   */
  isStricterThan(other: PolicyEngine, samples: readonly PolicyRequest[]): { ok: boolean; widened: PolicyRequest[] } {
    const widened = samples.filter(
      (s) => this.evaluate(s).permitted && !other.evaluate(s).permitted,
    );
    return { ok: widened.length === 0, widened };
  }

  get version(): number { return this.policy.version; }
}

export function sampleRequestSpace(): PolicyRequest[] {
  const out: PolicyRequest[] = [];
  const resources = ['mail:work', 'mail:personal', 'fs:write:~/Finance/x', 'calendar:owned:a',
                     'net:https:api.example.com', 'ledger:expenses', 'cred:bank'];
  const verbs: Verb[] = ['read', 'write', 'append', 'send', 'delete', 'execute', 'grant'];
  for (const resource of resources)
    for (const verb of verbs)
      for (const tainted of [true, false])
        for (const sensitivity of ['public', 'personal', 'confidential', 'secret'] as const)
          out.push({ principal: 'agent:worker', resource, verb, sensitivity, tainted,
                     risk: tainted ? 0.7 : 0.2, externallyVisible: resource.startsWith('mail') });
  return out;
}
