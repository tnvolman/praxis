/**
 * Saga coordinator.
 *
 * Compensators are registered BEFORE the step executes, so a crash between
 * execute and register still leaves an undo path. Rollback unwinds in reverse.
 */

import type { Database } from 'better-sqlite3';
import { newSagaId, type SagaId } from '../ids.js';
import type { Ledger } from '../ledger/ledger.js';
import { LabelSet } from '../labels.js';

export type Compensator = (state: unknown) => Promise<void>;

export interface StepRecord {
  index: number;
  tool: string;
  reversible: boolean;
  compState: unknown;
  status: 'pending' | 'done' | 'compensated' | 'failed';
}

export class Saga {
  private readonly steps: StepRecord[] = [];
  private readonly comps = new Map<number, Compensator>();
  private settled = false;

  private constructor(
    readonly id: SagaId,
    readonly taskId: string,
    private readonly db: Database,
    private readonly ledger: Ledger,
  ) {}

  static begin(db: Database, ledger: Ledger, taskId: string): Saga {
    const id = newSagaId();
    db.prepare(`INSERT INTO saga (id, task_id, status, created_at) VALUES (?,?,?,?)`)
      .run(id, taskId, 'open', Date.now());
    return new Saga(id, taskId, db, ledger);
  }

  /** Register BEFORE executing. Returns the index used to mark completion. */
  register(tool: string, reversible: boolean, comp?: Compensator): number {
    const index = this.steps.length;
    this.steps.push({ index, tool, reversible, compState: null, status: 'pending' });
    if (comp) this.comps.set(index, comp);
    this.db
      .prepare(
        `INSERT INTO saga_step (saga_id, step_index, tool, reversible, compensator, comp_state, status)
         VALUES (?,?,?,?,?,?,?)`,
      )
      .run(this.id, index, tool, reversible ? 1 : 0, comp ? tool : null, null, 'pending');
    return index;
  }

  markDone(index: number, compState: unknown): void {
    const s = this.steps[index];
    if (!s) throw new Error(`saga ${this.id}: no step ${index}`);
    s.status = 'done';
    s.compState = compState;
    this.db
      .prepare(`UPDATE saga_step SET status='done', comp_state=? WHERE saga_id=? AND step_index=?`)
      .run(JSON.stringify(compState ?? null), this.id, index);
  }

  markFailed(index: number): void {
    const s = this.steps[index];
    if (s) s.status = 'failed';
    this.db
      .prepare(`UPDATE saga_step SET status='failed' WHERE saga_id=? AND step_index=?`)
      .run(this.id, index);
  }

  commit(): void {
    if (this.settled) return;
    this.settled = true;
    this.db.prepare(`UPDATE saga SET status='committed' WHERE id=?`).run(this.id);
    this.ledger.append({
      actor: 'kernel', kind: 'effect', labels: LabelSet.EMPTY, taskId: this.taskId as never,
      payload: { op: 'saga.commit', saga: this.id, steps: this.steps.length },
    });
  }

  /** Unwind in reverse. Irreversible steps are reported as unrecoverable. */
  async rollback(reason: string): Promise<{ compensated: number; unrecoverable: string[] }> {
    if (this.settled) return { compensated: 0, unrecoverable: [] };
    this.settled = true;
    const unrecoverable: string[] = [];
    let compensated = 0;

    for (let i = this.steps.length - 1; i >= 0; i--) {
      const s = this.steps[i]!;
      if (s.status !== 'done') continue;
      const comp = this.comps.get(i);
      if (!s.reversible || !comp) {
        unrecoverable.push(`${i}:${s.tool}`);
        continue;
      }
      try {
        await comp(s.compState);
        s.status = 'compensated';
        compensated++;
        this.db
          .prepare(`UPDATE saga_step SET status='compensated' WHERE saga_id=? AND step_index=?`)
          .run(this.id, i);
      } catch (e) {
        unrecoverable.push(`${i}:${s.tool} (compensator failed: ${String(e)})`);
      }
    }

    this.db.prepare(`UPDATE saga SET status='rolled_back' WHERE id=?`).run(this.id);
    this.ledger.append({
      actor: 'kernel', kind: 'effect', labels: LabelSet.EMPTY, taskId: this.taskId as never,
      payload: { op: 'saga.rollback', saga: this.id, reason, compensated, unrecoverable },
    });
    return { compensated, unrecoverable };
  }

  get stepCount(): number { return this.steps.length; }
  get isOpen(): boolean { return !this.settled; }

  /**
   * Close an open saga on a path that produced no completed effects.
   *
   * Every exit from a run must settle its saga. An `open` saga is unresolved
   * state: the recovery sweep cannot tell whether it is mid-flight or abandoned,
   * so it either blocks forever or unwinds work that actually succeeded.
   */
  settle(reason: string): void {
    if (this.settled) return;
    const completed = this.steps.filter((s) => s.status === 'done');
    if (completed.length > 0) {
      throw new Error(
        `saga ${this.id} has ${completed.length} completed step(s); settle() is only for ` +
          `paths with no effects -- call commit() or rollback() explicitly`,
      );
    }
    this.settled = true;
    this.db.prepare(`UPDATE saga SET status='committed' WHERE id=?`).run(this.id);
    this.ledger.append({
      actor: 'kernel', kind: 'effect', labels: LabelSet.EMPTY, taskId: this.taskId as never,
      payload: { op: 'saga.settle', saga: this.id, reason, steps: 0 },
    });
  }

  /**
   * Topological order that pushes irreversible steps as late as dependencies
   * allow, maximising the window in which the whole plan is still undoable.
   */
  static orderForReversibility<T extends { id: string; reversible: boolean; dependsOn: readonly string[] }>(
    steps: readonly T[],
  ): T[] {
    const done = new Set<string>();
    const out: T[] = [];

    while (out.length < steps.length) {
      const avail = steps.filter((s) => !done.has(s.id) && s.dependsOn.every((d) => done.has(d)));
      if (avail.length === 0) throw new Error('dependency cycle in plan');
      const pick = avail.find((s) => s.reversible) ?? avail[0]!;
      out.push(pick);
      done.add(pick.id);
    }
    return out;
  }
}
