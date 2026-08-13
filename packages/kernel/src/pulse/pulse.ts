/**
 * Pulse: the scheduler.
 *
 * Runs cron jobs, heartbeats, and wake-triggered catch-up.
 *
 * Design points that are easy to get wrong:
 *
 *   SLEEP/WAKE   A laptop that suspends for six hours will not have fired its
 *                jobs. Pulse detects the gap by comparing wall clock to
 *                monotonic elapsed time, then applies each job's own catch-up
 *                policy. Firing six hours of missed minutely jobs at once is
 *                almost never what anyone wants, so the default is `latest`.
 *
 *   OVERLAP      A job still running when its next tick arrives is a real case
 *                and the right answer is per-job. Default is `skip`, because
 *                the usual failure is a slow job stacking copies of itself
 *                until the machine falls over.
 *
 *   ISOLATION    Every job runs in an ISOLATED session with a named baseline
 *                grant. A cron tick never inherits an interactive session's
 *                authority.
 *
 *   BUDGET       Per-job and per-day. A runaway schedule is capped in dollars,
 *                not just in frequency.
 */

import type { Database } from 'better-sqlite3';
import { parseCron, nextFire, firesBetween, type CronSchedule } from './cron.js';
import type { Ledger } from '../ledger/ledger.js';
import { LabelSet } from '../labels.js';
import type { SessionManager, Budget, PartialBudget } from '../session/session.js';
import type { Capability } from '../warden/capability.js';

export type CatchUpPolicy = 'skip' | 'latest' | 'all';
export type OverlapPolicy = 'skip' | 'queue' | 'cancel_previous';

export interface JobDef {
  readonly id: string;
  readonly name: string;
  readonly cron: string;
  readonly timezone?: string | undefined;
  /** Named baseline grant from config. Never an interactive session's grant. */
  readonly baseline: string;
  readonly playbook?: string | undefined;
  readonly prompt?: string | undefined;
  readonly channelId?: string | undefined;
  readonly catchUp?: CatchUpPolicy | undefined;
  readonly overlap?: OverlapPolicy | undefined;
  readonly budget?: PartialBudget | undefined;
  /** Randomised delay to avoid a thundering herd of jobs on the same minute. */
  readonly jitterMs?: number | undefined;
  readonly enabled?: boolean | undefined;
}

export interface Job extends JobDef {
  readonly schedule: CronSchedule;
  readonly budget: Budget;
  readonly catchUp: CatchUpPolicy;
  readonly overlap: OverlapPolicy;
  readonly jitterMs: number;
  readonly enabled: boolean;
}

export interface JobRun {
  readonly jobId: string;
  readonly scheduledFor: number;
  readonly startedAt: number;
  readonly sessionId: string;
}

export type JobExecutor = (job: Job, run: JobRun) => Promise<{ ok: boolean; costUsd: number; detail?: string }>;

export const DEFAULT_JOB_BUDGET: Budget = { usd: 0.25, toolCalls: 40, wallMs: 5 * 60_000 };

export interface PulseOptions {
  readonly tickMs: number;
  /** Wall-clock jump beyond this is treated as sleep/wake, not scheduler lag. */
  readonly wakeThresholdMs: number;
  readonly heartbeatMs: number;
  readonly dailyUsdCap: number;
}

export const DEFAULT_PULSE_OPTIONS: PulseOptions = {
  tickMs: 1000,
  wakeThresholdMs: 90_000,
  heartbeatMs: 60_000,
  dailyUsdCap: 5.0,
};

export class Pulse {
  private readonly jobs = new Map<string, Job>();
  private readonly running = new Map<string, JobRun>();
  private readonly queued = new Map<string, number[]>();
  private timer: NodeJS.Timeout | null = null;

  private lastTickWall = Date.now();
  private lastTickMono = monotonicMs();
  private lastHeartbeat = 0;
  private spentTodayUsd = 0;
  private spendDay = dayKey(Date.now());

  constructor(
    private readonly db: Database,
    private readonly ledger: Ledger,
    private readonly sessions: SessionManager,
    private readonly execute: JobExecutor,
    private readonly baselineGrant: (name: string) => Capability,
    private readonly opts: PulseOptions = DEFAULT_PULSE_OPTIONS,
  ) {
    this.db.exec(PULSE_SCHEMA);
  }

  // ---- registration -----------------------------------------------------

  register(def: JobDef): Job {
    const schedule = parseCron(def.cron, def.timezone ?? 'UTC');
    const job: Job = {
      ...def,
      schedule,
      // Spread would let an explicit `undefined` overwrite the default, so each
      // dimension falls back individually.
      budget: {
        usd: def.budget?.usd ?? DEFAULT_JOB_BUDGET.usd,
        toolCalls: def.budget?.toolCalls ?? DEFAULT_JOB_BUDGET.toolCalls,
        wallMs: def.budget?.wallMs ?? DEFAULT_JOB_BUDGET.wallMs,
      },
      catchUp: def.catchUp ?? 'latest',
      overlap: def.overlap ?? 'skip',
      jitterMs: def.jitterMs ?? 0,
      enabled: def.enabled ?? true,
    };
    this.jobs.set(job.id, job);

    const next = nextFire(schedule);
    this.db.prepare(
      `INSERT INTO job (id, name, cron, timezone, baseline, definition_json, enabled, next_fire_at)
       VALUES (?,?,?,?,?,?,?,?)
       ON CONFLICT(id) DO UPDATE SET
         name=excluded.name, cron=excluded.cron, timezone=excluded.timezone,
         baseline=excluded.baseline, definition_json=excluded.definition_json,
         enabled=excluded.enabled, next_fire_at=excluded.next_fire_at`,
    ).run(job.id, job.name, job.cron, schedule.timezone, job.baseline,
          JSON.stringify(def), job.enabled ? 1 : 0, next?.getTime() ?? null);

    this.ledger.append({
      actor: 'pulse', kind: 'intent', labels: LabelSet.EMPTY,
      payload: { op: 'job.register', job: job.id, cron: job.cron, tz: schedule.timezone,
                 next: next?.toISOString() ?? null },
    });
    return job;
  }

  unregister(jobId: string): void {
    this.jobs.delete(jobId);
    this.db.prepare(`UPDATE job SET enabled=0 WHERE id=?`).run(jobId);
  }

  setEnabled(jobId: string, enabled: boolean): void {
    const j = this.jobs.get(jobId);
    if (j) this.jobs.set(jobId, { ...j, enabled });
    this.db.prepare(`UPDATE job SET enabled=? WHERE id=?`).run(enabled ? 1 : 0, jobId);
  }

  list(): Job[] { return [...this.jobs.values()]; }

  nextFireFor(jobId: string): Date | null {
    const j = this.jobs.get(jobId);
    return j ? nextFire(j.schedule) : null;
  }

  // ---- the loop ---------------------------------------------------------

  start(): void {
    if (this.timer) return;
    this.lastTickWall = Date.now();
    this.lastTickMono = monotonicMs();
    this.timer = setInterval(() => { void this.tick(); }, this.opts.tickMs);
    this.timer.unref?.();
    this.ledger.append({
      actor: 'pulse', kind: 'intent', labels: LabelSet.EMPTY,
      payload: { op: 'pulse.start', jobs: this.jobs.size, tickMs: this.opts.tickMs },
    });
  }

  stop(): void {
    if (this.timer) { clearInterval(this.timer); this.timer = null; }
  }

  async tick(now = Date.now()): Promise<{ fired: number; skipped: number; caughtUp: number }> {
    const monoNow = monotonicMs();
    const wallDelta = now - this.lastTickWall;
    const monoDelta = monoNow - this.lastTickMono;

    // Wall clock jumped much further than elapsed monotonic time: the machine
    // was asleep, or someone changed the clock. Either way the jobs in that
    // window did not run.
    const slept = wallDelta - monoDelta > this.opts.wakeThresholdMs;
    const windowStart = this.lastTickWall;

    this.lastTickWall = now;
    this.lastTickMono = monoNow;

    this.rollDailyBudget(now);

    let fired = 0, skipped = 0, caughtUp = 0;

    if (slept) {
      this.ledger.append({
        actor: 'pulse', kind: 'intent', labels: LabelSet.EMPTY,
        payload: { op: 'pulse.wake', sleptMs: wallDelta - monoDelta,
                   windowStart: new Date(windowStart).toISOString(),
                   windowEnd: new Date(now).toISOString() },
      });
      caughtUp = await this.catchUp(new Date(windowStart), new Date(now));
    }

    for (const job of this.jobs.values()) {
      if (!job.enabled) continue;
      const due = this.dueTimes(job, windowStart, now, slept);
      for (const at of due) {
        const outcome = await this.fire(job, at);
        if (outcome === 'fired') fired++; else skipped++;
      }
    }

    if (now - this.lastHeartbeat >= this.opts.heartbeatMs) {
      this.heartbeat(now);
      this.lastHeartbeat = now;
    }

    return { fired, skipped, caughtUp };
  }

  private dueTimes(job: Job, from: number, to: number, slept: boolean): number[] {
    // During a sleep window catch-up already handled the backlog.
    if (slept) return [];
    const q = this.queued.get(job.id);
    if (q && q.length > 0 && !this.running.has(job.id)) {
      this.queued.set(job.id, q.slice(1));
      return [q[0]!];
    }
    return firesBetween(job.schedule, new Date(from), new Date(to), 16).map((d) => d.getTime());
  }

  /** Apply each job's catch-up policy across a downtime window. */
  private async catchUp(from: Date, to: Date): Promise<number> {
    let n = 0;
    for (const job of this.jobs.values()) {
      if (!job.enabled) continue;
      const missed = firesBetween(job.schedule, from, to, 500);
      if (missed.length === 0) continue;

      this.ledger.append({
        actor: 'pulse', kind: 'intent', labels: LabelSet.EMPTY,
        payload: { op: 'job.missed', job: job.id, count: missed.length, policy: job.catchUp },
      });

      switch (job.catchUp) {
        case 'skip':
          break;
        case 'latest':
          // One run, marked as a catch-up so the job can behave differently.
          if (await this.fire(job, missed[missed.length - 1]!.getTime(), true) === 'fired') n++;
          break;
        case 'all':
          for (const m of missed) {
            if (await this.fire(job, m.getTime(), true) === 'fired') n++;
          }
          break;
      }
    }
    return n;
  }

  private async fire(job: Job, scheduledFor: number, isCatchUp = false): Promise<'fired' | 'skipped'> {
    // Idempotence: a given (job, scheduled instant) fires at most once, even if
    // the tick loop re-examines the same window after a restart.
    const already = this.db.prepare(
      `SELECT 1 FROM job_run WHERE job_id=? AND scheduled_for=?`).get(job.id, scheduledFor);
    if (already) return 'skipped';

    if (this.running.has(job.id)) {
      switch (job.overlap) {
        case 'skip':
          this.recordSkip(job, scheduledFor, 'previous run still in flight');
          return 'skipped';
        case 'queue': {
          const q = this.queued.get(job.id) ?? [];
          q.push(scheduledFor);
          this.queued.set(job.id, q.slice(-32));
          return 'skipped';
        }
        case 'cancel_previous': {
          const prev = this.running.get(job.id)!;
          this.sessions.close(prev.sessionId, `superseded by a newer run of ${job.id}`);
          this.running.delete(job.id);
          break;
        }
      }
    }

    if (this.spentTodayUsd + job.budget.usd > this.opts.dailyUsdCap) {
      this.recordSkip(job, scheduledFor,
        `daily scheduler budget would be exceeded ` +
        `($${this.spentTodayUsd.toFixed(2)} + $${job.budget.usd} > $${this.opts.dailyUsdCap})`);
      return 'skipped';
    }

    if (job.jitterMs > 0) await sleep(Math.floor(Math.random() * job.jitterMs));

    const session = this.sessions.openIsolated({
      title: `cron: ${job.name}`,
      reason: 'cron',
      baseline: job.baseline,
      grant: this.baselineGrant(job.baseline),
      budget: job.budget,
      ...(job.channelId ? { channelId: job.channelId } : {}),
    });

    const run: JobRun = { jobId: job.id, scheduledFor, startedAt: Date.now(), sessionId: session.id };
    this.running.set(job.id, run);

    this.db.prepare(
      `INSERT INTO job_run (job_id, scheduled_for, started_at, session_id, status, is_catch_up)
       VALUES (?,?,?,?, 'running', ?)`,
    ).run(job.id, scheduledFor, run.startedAt, session.id, isCatchUp ? 1 : 0);

    this.ledger.append({
      actor: 'pulse', kind: 'intent', labels: LabelSet.EMPTY, taskId: session.id as never,
      payload: { op: 'job.fire', job: job.id, scheduledFor: new Date(scheduledFor).toISOString(),
                 session: session.id, catchUp: isCatchUp },
    });

    try {
      const res = await this.execute(job, run);
      this.spentTodayUsd += res.costUsd;
      this.db.prepare(
        `UPDATE job_run SET status=?, finished_at=?, cost_usd=?, detail=?
         WHERE job_id=? AND scheduled_for=?`,
      ).run(res.ok ? 'success' : 'failure', Date.now(), res.costUsd, res.detail ?? null,
            job.id, scheduledFor);
    } catch (e) {
      this.db.prepare(
        `UPDATE job_run SET status='error', finished_at=?, detail=? WHERE job_id=? AND scheduled_for=?`,
      ).run(Date.now(), String(e), job.id, scheduledFor);
      this.ledger.append({
        actor: 'pulse', kind: 'denial', labels: LabelSet.EMPTY, taskId: session.id as never,
        payload: { op: 'job.error', job: job.id, error: String(e) },
      });
    } finally {
      this.running.delete(job.id);
      this.sessions.close(session.id, 'job complete');
      const next = nextFire(job.schedule);
      this.db.prepare(`UPDATE job SET last_fire_at=?, next_fire_at=? WHERE id=?`)
        .run(scheduledFor, next?.getTime() ?? null, job.id);
    }

    return 'fired';
  }

  private recordSkip(job: Job, scheduledFor: number, reason: string): void {
    this.db.prepare(
      `INSERT OR IGNORE INTO job_run (job_id, scheduled_for, started_at, session_id, status, detail)
       VALUES (?,?,?,?,'skipped',?)`,
    ).run(job.id, scheduledFor, Date.now(), '', reason);
    this.ledger.append({
      actor: 'pulse', kind: 'denial', labels: LabelSet.EMPTY,
      payload: { op: 'job.skipped', job: job.id,
                 scheduledFor: new Date(scheduledFor).toISOString(), reason },
    });
  }

  /** Liveness beacon. Its absence in the ledger is itself the alarm. */
  private heartbeat(now: number): void {
    this.ledger.append({
      actor: 'pulse', kind: 'intent', labels: LabelSet.EMPTY,
      payload: {
        op: 'pulse.heartbeat',
        jobs: this.jobs.size,
        running: this.running.size,
        queued: [...this.queued.values()].reduce((a, b) => a + b.length, 0),
        spentTodayUsd: Number(this.spentTodayUsd.toFixed(4)),
        uptimeMs: monotonicMs(),
      },
    });
    this.db.prepare(
      `INSERT INTO heartbeat (at, jobs, running, spent_usd) VALUES (?,?,?,?)`,
    ).run(now, this.jobs.size, this.running.size, this.spentTodayUsd);
    this.db.prepare(`DELETE FROM heartbeat WHERE at < ?`).run(now - 7 * 86_400_000);
  }

  /** Gaps in the heartbeat record are downtime. Surfaced by `praxis doctor`. */
  gaps(sinceMs: number, thresholdMs = 5 * 60_000): Array<{ from: number; to: number; ms: number }> {
    const rows = this.db.prepare(
      `SELECT at FROM heartbeat WHERE at >= ? ORDER BY at`).all(sinceMs) as Array<{ at: number }>;
    const out: Array<{ from: number; to: number; ms: number }> = [];
    for (let i = 1; i < rows.length; i++) {
      const d = rows[i]!.at - rows[i - 1]!.at;
      if (d > thresholdMs) out.push({ from: rows[i - 1]!.at, to: rows[i]!.at, ms: d });
    }
    return out;
  }

  private rollDailyBudget(now: number): void {
    const today = dayKey(now);
    if (today !== this.spendDay) { this.spendDay = today; this.spentTodayUsd = 0; }
  }

  status(): {
    running: number; jobs: number; enabled: number;
    spentTodayUsd: number; nextFires: Array<{ job: string; at: string | null }>;
  } {
    return {
      running: this.running.size,
      jobs: this.jobs.size,
      enabled: [...this.jobs.values()].filter((j) => j.enabled).length,
      spentTodayUsd: Number(this.spentTodayUsd.toFixed(4)),
      nextFires: [...this.jobs.values()].map((j) => ({
        job: j.id, at: nextFire(j.schedule)?.toISOString() ?? null,
      })),
    };
  }
}

function monotonicMs(): number {
  return Number(process.hrtime.bigint() / 1_000_000n);
}

function dayKey(ms: number): string {
  return new Date(ms).toISOString().slice(0, 10);
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

export const PULSE_SCHEMA = `
CREATE TABLE IF NOT EXISTS job (
  id              TEXT PRIMARY KEY,
  name            TEXT NOT NULL,
  cron            TEXT NOT NULL,
  timezone        TEXT NOT NULL,
  baseline        TEXT NOT NULL,
  definition_json TEXT NOT NULL,
  enabled         INTEGER NOT NULL DEFAULT 1,
  last_fire_at    INTEGER,
  next_fire_at    INTEGER
) STRICT;

CREATE TABLE IF NOT EXISTS job_run (
  job_id        TEXT NOT NULL,
  scheduled_for INTEGER NOT NULL,
  started_at    INTEGER NOT NULL,
  finished_at   INTEGER,
  session_id    TEXT NOT NULL,
  status        TEXT NOT NULL CHECK (status IN ('running','success','failure','error','skipped')),
  cost_usd      REAL NOT NULL DEFAULT 0.0,
  is_catch_up   INTEGER NOT NULL DEFAULT 0,
  detail        TEXT,
  PRIMARY KEY (job_id, scheduled_for)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_job_run_recent ON job_run(started_at DESC);

CREATE TABLE IF NOT EXISTS heartbeat (
  at        INTEGER PRIMARY KEY,
  jobs      INTEGER NOT NULL,
  running   INTEGER NOT NULL,
  spent_usd REAL NOT NULL
) STRICT;
`;
