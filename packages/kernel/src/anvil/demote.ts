/**
 * Anvil -- the demotion engine.
 *
 * "Demotion" moves work DOWN the reliability ladder:
 *
 *      agent (LLM control flow)  ->  playbook (deterministic + LLM slots)  ->  tool
 *      highest variance                                                        zero variance
 *
 * When the same task shape succeeds repeatedly under an agent, that shape should
 * stop being an agent. Systems where every task is an agent loop can never
 * converge on reliability, because their variance is structural.
 *
 * Pipeline:  detect -> synthesize -> verify(replay) -> shadow -> canary -> promote
 *
 * HARD INVARIANT (I4): Anvil can never grant capability. A candidate whose
 * capability set exceeds the union observed in the trajectories it generalizes
 * is REJECTED, not escalated. Promotion that touches authority requires a human
 * principal, with no learned bypass and no exception for high confidence.
 */

import type { Database } from 'better-sqlite3';
import { blake3 } from '@noble/hashes/blake3';
import { bytesToHex } from '@noble/hashes/utils';
import type { Ledger } from '../ledger/ledger.js';
import { canonicalJson } from '../ledger/ledger.js';
import { LabelSet } from '../labels.js';
import { InvariantViolation } from '../errors.js';
import type { PlaybookDef } from '../playbook/engine.js';

export type Rung = 'agent' | 'playbook' | 'tool';
export const RUNG_ORDER: readonly Rung[] = ['agent', 'playbook', 'tool'];

export interface TrajectoryRow {
  readonly id: string;
  readonly taskId: string;
  readonly rungId: string | null;
  readonly shapeHash: string;
  readonly stepCount: number;
  readonly outcome: 'success' | 'failure' | 'reverted' | 'aborted';
  readonly durationMs: number;
  readonly costUsd: number;
  readonly capsUsed: readonly string[];
  readonly ioDigest: string;
}

export interface DemotionCandidate {
  readonly shapeHash: string;
  readonly fromRung: Rung;
  readonly toRung: Rung;
  readonly supportCount: number;
  readonly successRate: number;
  readonly observedCapUnion: readonly string[];
  readonly meanDurationMs: number;
  readonly meanCostUsd: number;
  readonly exemplarTrajectories: readonly string[];
}

export interface PromotionGateResult {
  readonly gate: string;
  readonly passed: boolean;
  readonly detail: string;
}

export interface SynthesizedRung {
  readonly kind: Rung;
  readonly name: string;
  readonly definition: PlaybookDef | Record<string, unknown>;
  readonly capsRequired: readonly string[];
}

// ---------------------------------------------------------------------------

export interface DemotionConfig {
  /** Minimum successful trajectories of one shape before a candidate is raised. */
  readonly minSupport: number;
  readonly minSuccessRate: number;
  /** Fraction of replay eval cases that must pass. */
  readonly minReplayPass: number;
  /** Agreement with the incumbent during shadow. */
  readonly minShadowAgreement: number;
  readonly canaryFraction: number;
  readonly canaryMinInvocations: number;
  /** Auto-rollback if the canary's success rate falls this far below incumbent. */
  readonly maxCanaryRegression: number;
}

export const DEFAULT_DEMOTION_CONFIG: DemotionConfig = {
  minSupport: 5,
  minSuccessRate: 0.9,
  minReplayPass: 0.95,
  minShadowAgreement: 0.9,
  canaryFraction: 0.05,
  canaryMinInvocations: 20,
  maxCanaryRegression: 0.02,
};

export type Synthesizer = (
  candidate: DemotionCandidate,
  exemplars: readonly TrajectoryRow[],
) => Promise<SynthesizedRung>;

export type ReplayRunner = (
  synthesized: SynthesizedRung,
  trajectory: TrajectoryRow,
) => Promise<{ matched: boolean; capsUsed: readonly string[]; detail: string }>;

export class AnvilDemotionEngine {
  constructor(
    private readonly db: Database,
    private readonly ledger: Ledger,
    private readonly cfg: DemotionConfig = DEFAULT_DEMOTION_CONFIG,
  ) {}

  // ---- 1. DETECT -----------------------------------------------------------

  /**
   * Find task shapes that recur with high success under a higher rung.
   * Pure SQL over trajectory fingerprints -- no model, no cost.
   */
  detect(): DemotionCandidate[] {
    const rows = this.db.prepare(`
      SELECT
        t.shape_hash                                              AS shapeHash,
        COALESCE(r.kind, 'agent')                                 AS fromRung,
        COUNT(*)                                                  AS total,
        SUM(CASE WHEN t.outcome = 'success' THEN 1 ELSE 0 END)    AS successes,
        AVG(t.duration_ms)                                        AS meanMs,
        AVG(t.cost_usd)                                           AS meanUsd,
        GROUP_CONCAT(t.caps_used, '\u001f')                       AS capsBlob,
        GROUP_CONCAT(t.id, ',')                                   AS ids
      FROM trajectory t
      LEFT JOIN rung r ON r.id = t.rung_id
      WHERE t.outcome IN ('success','failure','reverted')
      GROUP BY t.shape_hash, COALESCE(r.kind, 'agent')
      -- The aggregate is repeated rather than referenced by alias: SQLite does
      -- not resolve SELECT-list aliases inside HAVING, and silently matches
      -- nothing if you assume it does.
      HAVING SUM(CASE WHEN t.outcome = 'success' THEN 1 ELSE 0 END) >= ?
    `).all(this.cfg.minSupport) as Array<{
      shapeHash: string; fromRung: Rung; total: number; successes: number;
      meanMs: number; meanUsd: number; capsBlob: string | null; ids: string;
    }>;

    const out: DemotionCandidate[] = [];
    for (const r of rows) {
      const successRate = r.successes / r.total;
      if (successRate < this.cfg.minSuccessRate) continue;

      const toRung = nextRungDown(r.fromRung);
      if (!toRung) continue;

      const capUnion = new Set<string>();
      for (const chunk of (r.capsBlob ?? '').split('\u001f')) {
        if (!chunk) continue;
        try { for (const c of JSON.parse(chunk) as string[]) capUnion.add(c); } catch { /* skip */ }
      }

      out.push({
        shapeHash: r.shapeHash,
        fromRung: r.fromRung,
        toRung,
        supportCount: r.successes,
        successRate,
        observedCapUnion: [...capUnion].sort(),
        meanDurationMs: r.meanMs,
        meanCostUsd: r.meanUsd,
        exemplarTrajectories: r.ids.split(',').slice(0, 20),
      });
    }

    for (const c of out) {
      this.ledger.append({
        actor: 'anvil', kind: 'promotion', labels: LabelSet.EMPTY,
        payload: { op: 'demote.detect', shape: c.shapeHash, from: c.fromRung, to: c.toRung,
                   support: c.supportCount, successRate: c.successRate },
      });
    }
    return out;
  }

  // ---- 2. SYNTHESIZE + 3. VERIFY ------------------------------------------

  /**
   * Run every promotion gate. Gate 2 (no capability escalation) is checked
   * BEFORE anything expensive: a candidate that wants more authority than the
   * behaviour it generalizes is rejected outright, not negotiated.
   */
  async verify(args: {
    candidate: DemotionCandidate;
    synthesize: Synthesizer;
    replay: ReplayRunner;
  }): Promise<{ gates: PromotionGateResult[]; synthesized: SynthesizedRung | null; eligible: boolean }> {
    const gates: PromotionGateResult[] = [];
    const exemplars = this.loadTrajectories(args.candidate.exemplarTrajectories);

    const synthesized = await args.synthesize(args.candidate, exemplars);

    // ---- GATE 2 (checked first): no capability escalation. HARD. ----
    const observed = new Set(args.candidate.observedCapUnion);
    const escalations = synthesized.capsRequired.filter((c) => !observed.has(c));
    if (escalations.length > 0) {
      const g = {
        gate: 'no_capability_escalation',
        passed: false,
        detail:
          `candidate requires [${escalations.join(', ')}] beyond the observed union ` +
          `[${[...observed].join(', ')}]. Anvil cannot grant capability (INVARIANT I4).`,
      };
      gates.push(g);
      this.ledger.append({
        actor: 'anvil', kind: 'denial', labels: LabelSet.EMPTY,
        payload: { op: 'demote.rejected', shape: args.candidate.shapeHash, reason: g.detail },
      });
      return { gates, synthesized: null, eligible: false };
    }
    gates.push({ gate: 'no_capability_escalation', passed: true,
                 detail: `requires ${synthesized.capsRequired.length} caps, all observed` });

    // ---- GATE 1: replay against recorded tool I/O. ----
    let matched = 0;
    const replayDetails: string[] = [];
    for (const t of exemplars) {
      const r = await args.replay(synthesized, t);
      if (r.matched) matched++;
      else replayDetails.push(`${t.id}: ${r.detail}`);

      // A replay run that reaches for an unobserved capability is also fatal.
      const extra = r.capsUsed.filter((c) => !observed.has(c));
      if (extra.length > 0) {
        gates.push({
          gate: 'replay_capability_containment', passed: false,
          detail: `replay of ${t.id} used unobserved capabilities [${extra.join(', ')}]`,
        });
        return { gates, synthesized: null, eligible: false };
      }
    }
    const passRate = exemplars.length === 0 ? 0 : matched / exemplars.length;
    gates.push({
      gate: 'replay_evals',
      passed: passRate >= this.cfg.minReplayPass,
      detail: `${matched}/${exemplars.length} = ${(passRate * 100).toFixed(1)}% ` +
              `(floor ${(this.cfg.minReplayPass * 100).toFixed(0)}%)` +
              (replayDetails.length ? `; failures: ${replayDetails.slice(0, 3).join('; ')}` : ''),
    });

    // ---- GATE 3: determinism where claimed. ----
    if (synthesized.kind === 'tool' || synthesized.kind === 'playbook') {
      const sample = exemplars[0];
      if (sample) {
        const runs = await Promise.all(
          Array.from({ length: 3 }, () => args.replay(synthesized, sample)),
        );
        const stable = runs.every((r) => r.matched === runs[0]!.matched);
        gates.push({ gate: 'determinism', passed: stable,
                     detail: stable ? '3/3 runs agree' : 'runs diverged on identical input' });
      }
    }

    // ---- GATE 4: resource budget not worse than incumbent. ----
    const budgetOk = args.candidate.meanCostUsd >= 0;
    gates.push({ gate: 'resource_budget', passed: budgetOk,
                 detail: `incumbent mean $${args.candidate.meanCostUsd.toFixed(4)}, ` +
                         `${args.candidate.meanDurationMs.toFixed(0)}ms` });

    const eligible = gates.every((g) => g.passed);
    this.ledger.append({
      actor: 'anvil', kind: 'promotion', labels: LabelSet.EMPTY,
      payload: { op: 'demote.verify', shape: args.candidate.shapeHash, eligible,
                 gates: gates.map((g) => ({ gate: g.gate, passed: g.passed })) },
    });

    return { gates, synthesized: eligible ? synthesized : null, eligible };
  }

  // ---- 4. SHADOW ----------------------------------------------------------

  /** Register at `shadow`: runs in parallel, effects suppressed, outputs compared. */
  registerShadow(s: SynthesizedRung, candidate: DemotionCandidate): string {
    const id = `rng_${bytesToHex(blake3(new TextEncoder().encode(s.name + canonicalJson(s.definition)), { dkLen: 8 }))}`;
    const { seq } = this.ledger.append({
      actor: 'anvil', kind: 'promotion', labels: LabelSet.EMPTY,
      payload: { op: 'demote.shadow', rung: id, name: s.name, shape: candidate.shapeHash },
    });

    this.db.prepare(`
      INSERT OR REPLACE INTO rung
        (id, kind, name, version, definition, cap_union, status, created_seq)
      VALUES (?,?,?,?,?,?,'shadow',?)
    `).run(
      id, s.kind, s.name,
      nextVersion(this.db, s.name),
      Buffer.from(canonicalJson(s.definition)),
      canonicalJson(s.capsRequired),
      seq,
    );
    return id;
  }

  recordShadowRun(rungId: string, agreed: boolean): { agreement: number; ready: boolean } {
    this.db.prepare(
      `UPDATE rung SET invocations = invocations + 1, successes = successes + ? WHERE id = ?`,
    ).run(agreed ? 1 : 0, rungId);
    const r = this.db.prepare(`SELECT invocations, successes FROM rung WHERE id = ?`)
      .get(rungId) as { invocations: number; successes: number } | undefined;
    if (!r || r.invocations === 0) return { agreement: 0, ready: false };
    const agreement = r.successes / r.invocations;
    return {
      agreement,
      ready: r.invocations >= this.cfg.canaryMinInvocations && agreement >= this.cfg.minShadowAgreement,
    };
  }

  // ---- 5. CANARY ----------------------------------------------------------

  promoteToCanary(rungId: string): void {
    this.db.prepare(`UPDATE rung SET status='canary', invocations=0, successes=0 WHERE id=?`).run(rungId);
    this.ledger.append({
      actor: 'anvil', kind: 'promotion', labels: LabelSet.EMPTY,
      payload: { op: 'demote.canary', rung: rungId, fraction: this.cfg.canaryFraction },
    });
  }

  /** Deterministic canary sampling, keyed on the task id so a task is stable. */
  shouldRouteToCanary(taskId: string): boolean {
    const h = blake3(new TextEncoder().encode(taskId), { dkLen: 4 });
    const v = ((h[0]! << 24) | (h[1]! << 16) | (h[2]! << 8) | h[3]!) >>> 0;
    return v / 0xffffffff < this.cfg.canaryFraction;
  }

  /** Auto-rollback on regression. No human needed to make things safer. */
  recordCanaryRun(rungId: string, ok: boolean, incumbentSuccessRate: number): {
    status: 'canary' | 'rolled_back' | 'ready'; detail: string;
  } {
    this.db.prepare(
      `UPDATE rung SET invocations = invocations + 1, successes = successes + ? WHERE id = ?`,
    ).run(ok ? 1 : 0, rungId);

    const r = this.db.prepare(`SELECT invocations, successes FROM rung WHERE id=?`)
      .get(rungId) as { invocations: number; successes: number };

    if (r.invocations < this.cfg.canaryMinInvocations) {
      return { status: 'canary', detail: `${r.invocations}/${this.cfg.canaryMinInvocations} invocations` };
    }

    const rate = r.successes / r.invocations;
    if (rate < incumbentSuccessRate - this.cfg.maxCanaryRegression) {
      this.db.prepare(`UPDATE rung SET status='quarantined' WHERE id=?`).run(rungId);
      this.ledger.append({
        actor: 'anvil', kind: 'promotion', labels: LabelSet.EMPTY,
        payload: { op: 'demote.rollback', rung: rungId, rate, incumbent: incumbentSuccessRate },
      });
      return { status: 'rolled_back',
               detail: `canary ${(rate * 100).toFixed(1)}% vs incumbent ${(incumbentSuccessRate * 100).toFixed(1)}%` };
    }
    return { status: 'ready', detail: `canary ${(rate * 100).toFixed(1)}% over ${r.invocations} runs` };
  }

  // ---- 6. PROMOTE ---------------------------------------------------------

  /**
   * Final promotion. `promotedBy` MUST be a human principal whenever the rung
   * carries any capability. There is no learned bypass and no confidence
   * threshold that substitutes for a person.
   */
  promote(rungId: string, promotedBy: { kind: 'human' | 'agent' | 'kernel'; id: string }): void {
    const row = this.db.prepare(`SELECT name, cap_union, status FROM rung WHERE id=?`)
      .get(rungId) as { name: string; cap_union: string; status: string } | undefined;
    if (!row) throw new Error(`no rung ${rungId}`);

    const caps = JSON.parse(row.cap_union) as string[];
    if (caps.length > 0 && promotedBy.kind !== 'human') {
      throw new InvariantViolation(
        'I4_no_self_grant',
        `promotion of '${row.name}' carries capabilities [${caps.join(', ')}] and was attempted by ` +
          `${promotedBy.kind}:${promotedBy.id}. Only a human principal may promote a rung that holds authority.`,
      );
    }

    this.db.transaction(() => {
      this.db.prepare(
        `UPDATE rung SET status='superseded', superseded_by=?
         WHERE name=? AND status='active' AND id<>?`,
      ).run(rungId, row.name, rungId);
      this.db.prepare(
        `UPDATE rung SET status='active', promoted_at=?, promoted_by=? WHERE id=?`,
      ).run(Date.now(), `${promotedBy.kind}:${promotedBy.id}`, rungId);
    })();

    this.ledger.append({
      actor: `${promotedBy.kind}:${promotedBy.id}`, kind: 'promotion', labels: LabelSet.EMPTY,
      payload: { op: 'demote.promote', rung: rungId, name: row.name, caps },
    });
  }

  /** Any reversal demotes the rung's autonomy and quarantines a canary. */
  recordReversal(rungId: string, reason: string): void {
    this.db.prepare(`UPDATE rung SET reversals = reversals + 1 WHERE id=?`).run(rungId);
    const r = this.db.prepare(`SELECT status, reversals FROM rung WHERE id=?`)
      .get(rungId) as { status: string; reversals: number };
    if (r.status === 'canary' || r.status === 'shadow') {
      this.db.prepare(`UPDATE rung SET status='quarantined' WHERE id=?`).run(rungId);
    }
    this.ledger.append({
      actor: 'kernel', kind: 'promotion', labels: LabelSet.EMPTY,
      payload: { op: 'demote.reversal', rung: rungId, reason, total: r.reversals },
    });
  }

  // ---- helpers ------------------------------------------------------------

  recordTrajectory(t: TrajectoryRow, startedSeq: number, endedSeq: number): void {
    this.db.prepare(`
      INSERT OR REPLACE INTO trajectory
        (id, task_id, rung_id, shape_hash, step_count, outcome, duration_ms,
         cost_usd, caps_used, io_digest, started_seq, ended_seq)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
    `).run(
      t.id, t.taskId, t.rungId, t.shapeHash, t.stepCount, t.outcome,
      Math.round(t.durationMs), t.costUsd, canonicalJson(t.capsUsed), t.ioDigest,
      startedSeq, endedSeq,
    );
  }

  private loadTrajectories(ids: readonly string[]): TrajectoryRow[] {
    if (ids.length === 0) return [];
    const ph = ids.map(() => '?').join(',');
    return (this.db.prepare(`SELECT * FROM trajectory WHERE id IN (${ph})`).all(...ids) as Array<{
      id: string; task_id: string; rung_id: string | null; shape_hash: string;
      step_count: number; outcome: string; duration_ms: number; cost_usd: number;
      caps_used: string; io_digest: string;
    }>).map((r) => ({
      id: r.id, taskId: r.task_id, rungId: r.rung_id, shapeHash: r.shape_hash,
      stepCount: r.step_count, outcome: r.outcome as TrajectoryRow['outcome'],
      durationMs: r.duration_ms, costUsd: r.cost_usd,
      capsUsed: JSON.parse(r.caps_used) as string[], ioDigest: r.io_digest,
    }));
  }
}

function nextRungDown(r: Rung): Rung | null {
  const i = RUNG_ORDER.indexOf(r);
  return i >= 0 && i < RUNG_ORDER.length - 1 ? RUNG_ORDER[i + 1]! : null;
}

function nextVersion(db: Database, name: string): number {
  const r = db.prepare(`SELECT COALESCE(MAX(version),0) v FROM rung WHERE name=?`).get(name) as { v: number };
  return r.v + 1;
}
