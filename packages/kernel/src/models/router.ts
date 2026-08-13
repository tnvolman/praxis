/**
 * Synapse -- model router.
 *
 * Routing is constrained by DATA LABELS first, then latency and cost. Privacy is
 * an enforced property of the payload, not a preference someone can forget:
 * `secret:*` cannot route off-device even when a remote model would be better.
 */

import type { LabelSet } from '../labels.js';
import type { EgressFirewall } from '../firewall/egress.js';
import { EffectDenied } from '../errors.js';

export type ModelClass = 'triage' | 'extraction' | 'execution' | 'planning' | 'critic';

export interface ModelSpec {
  readonly id: string;
  readonly local: boolean;
  readonly classes: readonly ModelClass[];
  readonly usdPerMTokIn: number;
  readonly usdPerMTokOut: number;
  readonly p50LatencyMs: number;
  readonly contextWindow: number;
}

export interface RouteRequest {
  readonly cls: ModelClass;
  readonly labels: LabelSet;
  readonly estTokensIn: number;
  readonly estTokensOut: number;
  readonly maxLatencyMs?: number;
  readonly maxUsd?: number;
}

export interface RouteResult {
  readonly model: ModelSpec;
  readonly estUsd: number;
  readonly reason: string;
  readonly fallbacks: readonly ModelSpec[];
}

interface Outcome { n: number; successes: number; totalMs: number; totalUsd: number }

export class ModelRouter {
  private readonly outcomes = new Map<string, Outcome>();

  constructor(
    private readonly models: readonly ModelSpec[],
    private readonly firewall: EgressFirewall,
  ) {}

  route(req: RouteRequest): RouteResult {
    // Hard privacy gate: may this payload leave the device at all?
    const remoteOk = this.firewall.check({
      sinkId: 'model:remote',
      labels: req.labels,
      byteEstimate: req.estTokensIn * 4,
      purpose: `route:${req.cls}`,
    }).allow;

    const eligible = this.models
      .filter((m) => m.classes.includes(req.cls))
      .filter((m) => m.local || remoteOk)
      .filter((m) => m.contextWindow >= req.estTokensIn + req.estTokensOut)
      .filter((m) => req.maxLatencyMs === undefined || m.p50LatencyMs <= req.maxLatencyMs);

    if (eligible.length === 0) {
      throw new EffectDenied(
        `no model eligible for class '${req.cls}' with labels ${req.labels.toString()}` +
          (remoteOk ? '' : ' (remote routing blocked by label policy)'),
        'firewall',
      );
    }

    const scored = eligible
      .map((m) => {
        const usd = this.cost(m, req);
        const q = this.quality(m.id);
        const util = q / (1 + usd * 40 + m.p50LatencyMs / 4000);
        return { m, usd, util };
      })
      .filter((s) => req.maxUsd === undefined || s.usd <= req.maxUsd)
      .sort((a, b) => b.util - a.util);

    const best = scored[0];
    if (!best) throw new EffectDenied(`all eligible models exceed the $${req.maxUsd} budget`, 'budget');

    return {
      model: best.m,
      estUsd: best.usd,
      reason:
        `class=${req.cls} local=${best.m.local} q=${this.quality(best.m.id).toFixed(2)} ` +
        `remoteAllowed=${remoteOk}`,
      fallbacks: scored.slice(1).map((s) => s.m),
    };
  }

  /** Outcomes feed back from the Ledger; this is what makes routing adaptive. */
  record(modelId: string, ok: boolean, ms: number, usd: number): void {
    const o = this.outcomes.get(modelId) ?? { n: 0, successes: 0, totalMs: 0, totalUsd: 0 };
    o.n++; o.successes += ok ? 1 : 0; o.totalMs += ms; o.totalUsd += usd;
    this.outcomes.set(modelId, o);
  }

  /** Laplace-smoothed success rate. Unknown models start plausible, not certain. */
  private quality(id: string): number {
    const o = this.outcomes.get(id);
    if (!o || o.n === 0) return 0.75;
    return (o.successes + 3) / (o.n + 4);
  }

  private cost(m: ModelSpec, r: RouteRequest): number {
    return (r.estTokensIn / 1e6) * m.usdPerMTokIn + (r.estTokensOut / 1e6) * m.usdPerMTokOut;
  }
}

export const DEFAULT_MODELS: readonly ModelSpec[] = [
  { id: 'local/qwen3-1.7b', local: true, classes: ['triage'],
    usdPerMTokIn: 0, usdPerMTokOut: 0, p50LatencyMs: 60, contextWindow: 32_768 },
  { id: 'local/qwen3-8b', local: true, classes: ['triage', 'extraction', 'critic'],
    usdPerMTokIn: 0, usdPerMTokOut: 0, p50LatencyMs: 400, contextWindow: 128_000 },
  { id: 'local/qwen3-30b-a3b', local: true, classes: ['extraction', 'execution', 'planning', 'critic'],
    usdPerMTokIn: 0, usdPerMTokOut: 0, p50LatencyMs: 1800, contextWindow: 128_000 },
  { id: 'remote/frontier-mid', local: false, classes: ['execution', 'planning', 'critic'],
    usdPerMTokIn: 3, usdPerMTokOut: 15, p50LatencyMs: 2200, contextWindow: 200_000 },
  { id: 'remote/frontier-large', local: false, classes: ['planning'],
    usdPerMTokIn: 15, usdPerMTokOut: 75, p50LatencyMs: 4200, contextWindow: 200_000 },
];
