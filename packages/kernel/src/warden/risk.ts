/**
 * Risk scoring -> approval tier.
 *
 * Pure code over structural features. No model in the loop: a risk scorer a
 * model can argue with is not a control.
 */
import type { LabelSet } from '../labels.js';

export interface RiskFeatures {
  /** 0 = fully reversible via compensate(), 1 = cannot be undone. */
  irreversibility: number;
  /** 0 = one file, 1 = all accounts + third parties. */
  blastRadius: number;
  monetaryUsd: number;
  sensitivity: 'public' | 'personal' | 'confidential' | 'secret';
  externallyVisible: boolean;
  /** First time this action class ran in this context? */
  novelty: number;
  /** Did world_untrusted content initiate this? */
  triggeredByTainted: boolean;
  /** Hops from an explicit human instruction. */
  autonomyDistance: number;
}

export const WEIGHTS = {
  irreversibility: 0.24,
  blastRadius: 0.16,
  monetary: 0.18,
  sensitivity: 0.12,
  externalVisibility: 0.10,
  novelty: 0.06,
  tainted: 0.10,
  autonomyDistance: 0.04,
} as const;

const SENS = { public: 0, personal: 0.34, confidential: 0.67, secret: 1 } as const;

export function scoreRisk(f: RiskFeatures): number {
  const monetary = Math.min(1, Math.log10(1 + Math.max(0, f.monetaryUsd)) / 4); // $10k -> 1.0
  const raw =
    WEIGHTS.irreversibility * clamp(f.irreversibility) +
    WEIGHTS.blastRadius * clamp(f.blastRadius) +
    WEIGHTS.monetary * monetary +
    WEIGHTS.sensitivity * SENS[f.sensitivity] +
    WEIGHTS.externalVisibility * (f.externallyVisible ? 1 : 0) +
    WEIGHTS.novelty * clamp(f.novelty) +
    WEIGHTS.tainted * (f.triggeredByTainted ? 1 : 0) +
    WEIGHTS.autonomyDistance * clamp(f.autonomyDistance / 5);

  // Irreversible AND externally visible is superadditive: these are the actions
  // you cannot walk back, so they are pushed toward the hard gates.
  const compound = f.irreversibility > 0.8 && f.externallyVisible ? 0.12 : 0;
  return Math.min(1, raw + compound);
}

export type ApprovalTier =
  | 'auto' | 'notify_after' | 'approve_inline' | 'approve_reauth' | 'delayed_confirm';

export function tierFor(risk: number): ApprovalTier {
  if (risk < 0.15) return 'auto';
  if (risk < 0.35) return 'notify_after';
  if (risk < 0.60) return 'approve_inline';
  if (risk < 0.80) return 'approve_reauth';
  return 'delayed_confirm';
}

export function requiresHuman(t: ApprovalTier): boolean {
  return t === 'approve_inline' || t === 'approve_reauth' || t === 'delayed_confirm';
}

export function holdMsFor(t: ApprovalTier): number {
  return t === 'delayed_confirm' ? 60_000 : 0;
}

export function featuresFromEffect(args: {
  reversible: boolean;
  sideEffectClass: 'pure' | 'local_mutating' | 'external_mutating' | 'irreversible';
  labels: LabelSet;
  monetaryUsd?: number;
  externallyVisible: boolean;
  priorInvocations: number;
  autonomyDistance: number;
}): RiskFeatures {
  const blast = { pure: 0, local_mutating: 0.2, external_mutating: 0.6, irreversible: 0.85 }[
    args.sideEffectClass
  ];
  return {
    irreversibility: args.reversible ? 0.1 : args.sideEffectClass === 'irreversible' ? 1 : 0.7,
    blastRadius: blast,
    monetaryUsd: args.monetaryUsd ?? 0,
    sensitivity: args.labels.maxSensitivity,
    externallyVisible: args.externallyVisible,
    novelty: args.priorInvocations === 0 ? 1 : Math.max(0, 1 - Math.log10(1 + args.priorInvocations) / 2),
    triggeredByTainted: args.labels.isTainted,
    autonomyDistance: args.autonomyDistance,
  };
}

function clamp(n: number): number { return Math.max(0, Math.min(1, n)); }
