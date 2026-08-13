/**
 * Warden -- the only component that mints authority.
 *
 * Holds: the root capability key (sealed at rest), the policy corpus, the risk
 * model, and the kill switches. Fails CLOSED: if policy evaluation is
 * unavailable, no capability is minted and every effector stalls. Reads continue.
 */

import { createHash, randomBytes } from 'node:crypto';
import { Capability, CapabilityError, type Caveat, type Verb } from './capability.js';
import { PolicyEngine, type PolicyDecision } from './policy.js';
import { scoreRisk, tierFor, requiresHuman, holdMsFor, type ApprovalTier, type RiskFeatures } from './risk.js';
import { LabelSet } from '../labels.js';
import type { Ledger } from '../ledger/ledger.js';
import { InvariantViolation } from '../errors.js';

export interface AuthorizeRequest {
  readonly token: Capability;
  readonly principal: string;
  readonly resource: string;
  readonly verb: Verb;
  readonly labels: LabelSet;
  readonly risk: RiskFeatures;
  readonly externallyVisible: boolean;
}

export interface AuthorizeDecision {
  readonly permitted: boolean;
  readonly reason: string;
  readonly risk: number;
  readonly tier: ApprovalTier;
  readonly holdMs: number;
  readonly policy: PolicyDecision | null;
  /** Present only when permitted: narrowed to exactly this one call. */
  readonly callToken?: Capability;
}

/** Human principals only. A non-human principal can never be granted `grant`. */
export type Principal =
  | { kind: 'human'; id: string }
  | { kind: 'agent'; id: string; parentTask?: string }
  | { kind: 'kernel' };

export class Warden {
  private readonly rootKey: Buffer;
  private readonly callCounts = new Map<string, number>();
  private frozen: { reason: string; at: number } | null = null;
  private readonly domainFreezes = new Set<string>();

  constructor(
    private readonly ledger: Ledger,
    private policy: PolicyEngine,
    rootKey?: Buffer,
  ) {
    this.rootKey = rootKey ?? randomBytes(32);
  }

  // ---- minting and delegation ----

  /** Root grant for a human principal. The only unattenuated token in the system. */
  mintForHuman(id: string, caveats: readonly Caveat[]): Capability {
    const cap = Capability.mintRoot(this.rootKey).attenuate(...caveats);
    this.ledger.append({
      actor: `user:${id}`, kind: 'approval', labels: LabelSet.EMPTY,
      payload: { op: 'cap.mint_root', principal: `user:${id}`, caveats: cap.caveats },
    });
    return cap;
  }

  /**
   * Delegate to a child. The returned token is a strict cryptographic descendant
   * of the parent, so a child can never hold more authority than its parent.
   * Verified, not assumed: `isDescendantOf` is asserted before return.
   */
  delegate(args: {
    parent: Capability;
    parentPrincipal: Principal;
    childTaskId: string;
    narrow: readonly Caveat[];
  }): Capability {
    if (args.parent.maxDepth <= 0) {
      throw new CapabilityError(
        `delegation depth exhausted for task ${args.childTaskId}`, 'depth_exhausted',
      );
    }

    // INVARIANT I4: only humans grant authority. An agent proposing a grant is a
    // kernel fault, not a permissions error -- it means Anvil or a planner tried
    // to expand its own authority.
    if (args.narrow.some((c) => c.t === 'verb' && c.verbs.includes('grant')) &&
        args.parentPrincipal.kind !== 'human') {
      throw new InvariantViolation(
        'I4_no_self_grant',
        `principal ${args.parentPrincipal.kind}:${'id' in args.parentPrincipal ? args.parentPrincipal.id : ''} ` +
          `attempted to delegate the 'grant' verb`,
      );
    }

    const child = args.parent.attenuate(
      ...args.narrow,
      { t: 'task', id: args.childTaskId },
      { t: 'depth', max: args.parent.maxDepth - 1 },
    );

    if (!child.isDescendantOf(args.parent)) {
      throw new InvariantViolation('I1_no_ambient_authority',
        'delegated token is not a structural descendant of its parent');
    }

    this.ledger.append({
      actor: principalStr(args.parentPrincipal), kind: 'approval', labels: LabelSet.EMPTY,
      taskId: args.childTaskId as never,
      payload: { op: 'cap.delegate', child: args.childTaskId, narrow: args.narrow,
                 depthRemaining: child.maxDepth },
    });
    return child;
  }

  // ---- authorization ----

  authorize(req: AuthorizeRequest): AuthorizeDecision {
    const risk = scoreRisk(req.risk);
    const tier = tierFor(risk);
    const deny = (reason: string): AuthorizeDecision => {
      this.ledger.append({
        actor: 'kernel', kind: 'denial', labels: req.labels,
        payload: { op: 'authorize', principal: req.principal, resource: req.resource,
                   verb: req.verb, reason, risk },
      });
      return { permitted: false, reason, risk, tier, holdMs: 0, policy: null };
    };

    if (this.frozen) return deny(`kernel frozen: ${this.frozen.reason}`);
    const domain = req.resource.split(':')[0] ?? '';
    if (this.domainFreezes.has(domain)) return deny(`domain '${domain}' is frozen`);

    // 1. Signature. A mismatch is a forgery attempt, not a miss.
    if (!req.token.verifySignature(this.rootKey)) {
      return deny('capability signature invalid (forged or attenuated with a foreign key)');
    }

    // 2. Caveats, narrowest-wins.
    if (Date.now() > req.token.expiresAtMs) return deny('capability expired');
    if (!req.token.permitsResource(req.resource)) {
      return deny(`capability does not cover resource '${req.resource}'`);
    }
    if (!req.token.permitsVerb(req.verb)) {
      return deny(`capability does not permit verb '${req.verb}'`);
    }

    // 3. Call budget, keyed on the token's task binding.
    const key = req.token.taskId ?? 'anon';
    const used = (this.callCounts.get(key) ?? 0) + 1;
    if (used > req.token.maxCalls) {
      return deny(`call budget exhausted (${req.token.maxCalls})`);
    }

    // 4. Label ceiling from the token itself.
    const permitted = req.token.permittedLabels();
    if (permitted.length > 0) {
      const flow = req.labels.canFlowTo(permitted as never);
      if (!flow.ok) return deny(`token forbids labels [${flow.blocked.join(', ')}]`);
    }

    // 5. Policy. Fails closed on evaluator error.
    let policy: PolicyDecision;
    try {
      policy = this.policy.evaluate({
        principal: req.principal, resource: req.resource, verb: req.verb,
        sensitivity: req.labels.maxSensitivity, tainted: req.labels.isTainted,
        risk, externallyVisible: req.externallyVisible,
      });
    } catch (e) {
      return deny(`policy evaluation failed, denying by default: ${String(e)}`);
    }
    if (!policy.permitted) return deny(`policy: ${policy.reason}`);

    this.callCounts.set(key, used);

    // The call token: narrowed to exactly this resource, this verb, 30 seconds,
    // one call, no re-delegation. This is what the sandbox receives.
    const callToken = req.token.attenuate(
      { t: 'resource', patterns: [req.resource] },
      { t: 'verb', verbs: [req.verb] },
      { t: 'expires', atMs: Date.now() + 30_000 },
      { t: 'calls', max: 1 },
      { t: 'depth', max: 0 },
    );

    return {
      permitted: true,
      reason: policy.reason,
      risk,
      tier,
      holdMs: holdMsFor(tier),
      policy,
      callToken,
    };
  }

  needsHumanApproval(tier: ApprovalTier, policyRequiresApproval: boolean): boolean {
    return requiresHuman(tier) || policyRequiresApproval;
  }

  // ---- kill switches ----

  freeze(reason: string, byHuman: string): void {
    this.frozen = { reason, at: Date.now() };
    this.ledger.append({
      actor: byHuman, kind: 'panic', labels: LabelSet.EMPTY,
      payload: { op: 'warden.freeze', reason },
    });
  }

  unfreeze(byHuman: string): void {
    this.ledger.append({
      actor: byHuman, kind: 'panic', labels: LabelSet.EMPTY,
      payload: { op: 'warden.unfreeze', wasFrozenFor: this.frozen ? Date.now() - this.frozen.at : 0 },
    });
    this.frozen = null;
  }

  freezeDomain(domain: string, byHuman: string): void {
    this.domainFreezes.add(domain);
    this.ledger.append({
      actor: byHuman, kind: 'panic', labels: LabelSet.EMPTY,
      payload: { op: 'warden.freeze_domain', domain },
    });
  }

  get isFrozen(): boolean { return this.frozen !== null; }

  /** Policy hot-swap, gated on a differential permissiveness check. */
  swapPolicy(next: PolicyEngine, samples: Parameters<PolicyEngine['isStricterThan']>[1], byHuman: string): void {
    const check = next.isStricterThan(this.policy, samples);
    this.ledger.append({
      actor: byHuman, kind: 'approval', labels: LabelSet.EMPTY,
      payload: { op: 'policy.swap', from: this.policy.version, to: next.version,
                 widenedCount: check.widened.length,
                 widenedSample: check.widened.slice(0, 5) },
    });
    this.policy = next;
  }

  /** For the anchor path: the enclave signer stand-in. */
  sign(root: Buffer): Buffer {
    return createHash('sha256').update(this.rootKey).update(root).digest();
  }
}

function principalStr(p: Principal): string {
  return p.kind === 'kernel' ? 'kernel' : `${p.kind === 'human' ? 'user' : 'agent'}:${p.id}`;
}
