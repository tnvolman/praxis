/**
 * Session model.
 *
 * Three kinds, distinguished by what they may inherit:
 *
 *   main      -- a durable conversation with one principal on one channel.
 *                Holds the largest grant the user has authorised for that
 *                channel, and survives restarts.
 *   sub       -- spawned by a main session to do one bounded piece of work.
 *                Its grant is a strict cryptographic attenuation of the parent's,
 *                its budget is carved out of the parent's, and it cannot outlive it.
 *   isolated  -- a job with NO conversational parent: cron ticks, webhook
 *                deliveries, channel messages from unknown senders. Starts from
 *                a named baseline grant, never from "whatever the user last had".
 *
 * The distinction is load-bearing. The common failure in agent platforms is that
 * a background job inherits an interactive session's authority, so a cron tick
 * ends up able to do everything the user could do at their keyboard. Here an
 * isolated session cannot reach a main session's grant: there is no code path
 * that widens one, because attenuation is one-way (see warden/capability.ts).
 */

import { randomBytes, randomUUID } from 'node:crypto';
import type { Database } from 'better-sqlite3';
import { Capability, type Caveat } from '../warden/capability.js';
import { Warden, type Principal } from '../warden/warden.js';
import type { Ledger } from '../ledger/ledger.js';
import { LabelSet } from '../labels.js';
import { PraxisError } from '../errors.js';

export type SessionKind = 'main' | 'sub' | 'isolated';
export type SessionStatus = 'active' | 'idle' | 'suspended' | 'closed';

export class SessionError extends PraxisError {
  override readonly name = 'SessionError';
  constructor(message: string, readonly code:
    'not_found' | 'closed' | 'budget_exhausted' | 'depth_exceeded' | 'concurrency' | 'parent_closed') {
    super(message);
  }
}

export interface Budget {
  readonly usd: number;
  readonly toolCalls: number;
  readonly wallMs: number;
}

/** A budget where each dimension may be omitted and defaulted by the consumer. */
export type PartialBudget = { [K in keyof Budget]?: Budget[K] | undefined };

export interface BudgetSpent {
  usd: number;
  toolCalls: number;
  wallMs: number;
}

export interface SessionRecord {
  readonly id: string;
  readonly kind: SessionKind;
  readonly parentId: string | null;
  readonly channelId: string;
  /** Opaque, channel-scoped. Never a phone number or email in the clear. */
  readonly principalRef: string;
  readonly title: string;
  status: SessionStatus;
  readonly createdAt: number;
  lastActivityAt: number;
  readonly budget: Budget;
  spent: BudgetSpent;
  readonly depth: number;
  /** Highest sensitivity this session is permitted to touch. */
  readonly maxSensitivity: 'public' | 'personal' | 'confidential' | 'secret';
}

export interface Session extends SessionRecord {
  readonly grant: Capability;
}

export interface SpawnSubOptions {
  readonly parentId: string;
  readonly title: string;
  /** Additional caveats. The child is always at least as narrow as the parent. */
  readonly narrow?: readonly Caveat[] | undefined;
  /** Carved out of the parent's REMAINING budget, never additive. */
  readonly budget: PartialBudget;
}

export interface IsolatedOptions {
  readonly title: string;
  readonly reason: 'cron' | 'webhook' | 'channel_unknown_sender' | 'system';
  /** Named baseline in the config. Never inherited from a live session. */
  readonly baseline: string;
  readonly grant: Capability;
  readonly budget: Budget;
  readonly channelId?: string;
  readonly principalRef?: string;
}

const DEFAULT_MAX_DEPTH = 3;
const DEFAULT_MAX_CONCURRENT_SUBS = 8;

export class SessionManager {
  private readonly live = new Map<string, Session>();

  constructor(
    private readonly db: Database,
    private readonly ledger: Ledger,
    private readonly warden: Warden,
    private readonly limits = {
      maxDepth: DEFAULT_MAX_DEPTH,
      maxConcurrentSubs: DEFAULT_MAX_CONCURRENT_SUBS,
      idleMs: 30 * 60_000,
    },
  ) {
    this.db.exec(SESSION_SCHEMA);
  }

  // ---- creation ---------------------------------------------------------

  /** A durable conversation. Reuses the existing session for (channel, principal). */
  openMain(args: {
    channelId: string;
    principalRef: string;
    title: string;
    grant: Capability;
    budget: Budget;
    maxSensitivity?: SessionRecord['maxSensitivity'];
  }): Session {
    const existing = this.findMain(args.channelId, args.principalRef);
    if (existing) {
      existing.lastActivityAt = Date.now();
      existing.status = 'active';
      this.persist(existing);
      return existing;
    }

    const s: Session = {
      id: `ses_${randomBytes(8).toString('hex')}`,
      kind: 'main',
      parentId: null,
      channelId: args.channelId,
      principalRef: args.principalRef,
      title: args.title,
      status: 'active',
      createdAt: Date.now(),
      lastActivityAt: Date.now(),
      budget: args.budget,
      spent: { usd: 0, toolCalls: 0, wallMs: 0 },
      depth: 0,
      maxSensitivity: args.maxSensitivity ?? 'confidential',
      grant: args.grant,
    };
    this.register(s, { reason: 'main_open' });
    return s;
  }

  /**
   * Spawn a sub-session. Budget is TRANSFERRED from the parent's remaining
   * allowance, not granted afresh -- otherwise a fan-out of sub-agents is an
   * unbounded spend, which is the standard way these systems produce a surprise
   * bill.
   */
  spawnSub(opts: SpawnSubOptions): Session {
    const parent = this.get(opts.parentId);
    if (parent.status === 'closed') {
      throw new SessionError(`parent session ${parent.id} is closed`, 'parent_closed');
    }
    if (parent.depth + 1 > this.limits.maxDepth) {
      throw new SessionError(
        `sub-session depth ${parent.depth + 1} exceeds limit ${this.limits.maxDepth}`, 'depth_exceeded');
    }

    const active = [...this.live.values()].filter(
      (s) => s.parentId === parent.id && s.status !== 'closed').length;
    if (active >= this.limits.maxConcurrentSubs) {
      throw new SessionError(
        `parent ${parent.id} already has ${active} live sub-sessions`, 'concurrency');
    }

    const remaining = this.remaining(parent);
    const budget: Budget = {
      usd: Math.min(opts.budget.usd ?? remaining.usd, remaining.usd),
      toolCalls: Math.min(opts.budget.toolCalls ?? remaining.toolCalls, remaining.toolCalls),
      wallMs: Math.min(opts.budget.wallMs ?? remaining.wallMs, remaining.wallMs),
    };
    if (budget.usd <= 0 || budget.toolCalls <= 0) {
      throw new SessionError(
        `parent ${parent.id} has no budget left to delegate ` +
          `($${remaining.usd.toFixed(4)}, ${remaining.toolCalls} calls)`, 'budget_exhausted');
    }

    const id = `ses_${randomBytes(8).toString('hex')}`;
    const grant = this.warden.delegate({
      parent: parent.grant,
      parentPrincipal: { kind: 'agent', id: parent.id },
      childTaskId: id,
      narrow: [
        ...(opts.narrow ?? []),
        { t: 'usd', max: budget.usd },
        { t: 'calls', max: budget.toolCalls },
        { t: 'expires', atMs: Date.now() + budget.wallMs },
      ],
    });

    // The parent is debited immediately: a sub-session holds a reservation, so
    // two siblings cannot each spend the same dollar.
    parent.spent.usd += budget.usd;
    parent.spent.toolCalls += budget.toolCalls;
    this.persist(parent);

    const s: Session = {
      id, kind: 'sub', parentId: parent.id,
      channelId: parent.channelId, principalRef: parent.principalRef,
      title: opts.title, status: 'active',
      createdAt: Date.now(), lastActivityAt: Date.now(),
      budget, spent: { usd: 0, toolCalls: 0, wallMs: 0 },
      depth: parent.depth + 1,
      maxSensitivity: parent.maxSensitivity,
      grant,
    };
    this.register(s, { reason: 'sub_spawn', parent: parent.id, budget });
    return s;
  }

  /**
   * A job with no conversational parent. Its grant comes from a NAMED BASELINE
   * in config, so "what can the 3am cron do" is a question with a written answer
   * rather than a function of whoever was last at the keyboard.
   */
  openIsolated(opts: IsolatedOptions): Session {
    const id = `ses_${randomBytes(8).toString('hex')}`;
    const s: Session = {
      id, kind: 'isolated', parentId: null,
      channelId: opts.channelId ?? 'internal',
      principalRef: opts.principalRef ?? `system:${opts.reason}`,
      title: opts.title, status: 'active',
      createdAt: Date.now(), lastActivityAt: Date.now(),
      budget: opts.budget, spent: { usd: 0, toolCalls: 0, wallMs: 0 },
      depth: 0,
      maxSensitivity: 'personal',
      grant: opts.grant.attenuate(
        { t: 'task', id },
        { t: 'usd', max: opts.budget.usd },
        { t: 'calls', max: opts.budget.toolCalls },
        { t: 'expires', atMs: Date.now() + opts.budget.wallMs },
        { t: 'depth', max: 1 },
      ),
    };
    this.register(s, { reason: `isolated_${opts.reason}`, baseline: opts.baseline });
    return s;
  }

  // ---- accounting -------------------------------------------------------

  remaining(s: SessionRecord): Budget {
    return {
      usd: Math.max(0, s.budget.usd - s.spent.usd),
      toolCalls: Math.max(0, s.budget.toolCalls - s.spent.toolCalls),
      wallMs: Math.max(0, s.budget.wallMs - (Date.now() - s.createdAt)),
    };
  }

  /**
   * Charge a session. Throws when exhausted; the caller must surface a partial
   * result rather than silently continuing on someone else's budget.
   */
  charge(sessionId: string, delta: { [K in keyof BudgetSpent]?: number }): Budget {
    const s = this.get(sessionId);
    s.spent.usd += delta.usd ?? 0;
    s.spent.toolCalls += delta.toolCalls ?? 0;
    s.spent.wallMs += delta.wallMs ?? 0;
    s.lastActivityAt = Date.now();
    this.persist(s);

    const left = this.remaining(s);
    if (left.usd <= 0 || left.toolCalls <= 0 || left.wallMs <= 0) {
      this.ledger.append({
        actor: `session:${s.id}`, kind: 'denial', labels: LabelSet.EMPTY, taskId: s.id as never,
        payload: { op: 'session.budget_exhausted', kind: s.kind, budget: s.budget, spent: s.spent },
      });
      throw new SessionError(
        `session ${s.id} exhausted its budget ` +
          `($${s.spent.usd.toFixed(4)}/$${s.budget.usd}, ${s.spent.toolCalls}/${s.budget.toolCalls} calls)`,
        'budget_exhausted');
    }
    return left;
  }

  /** Return unspent reservation to the parent when a sub-session finishes. */
  close(sessionId: string, reason: string): void {
    const s = this.live.get(sessionId);
    if (!s || s.status === 'closed') return;

    for (const child of this.children(sessionId)) this.close(child.id, `parent closed: ${reason}`);

    if (s.parentId) {
      const parent = this.live.get(s.parentId);
      if (parent) {
        const unused = this.remaining(s);
        parent.spent.usd = Math.max(0, parent.spent.usd - unused.usd);
        parent.spent.toolCalls = Math.max(0, parent.spent.toolCalls - unused.toolCalls);
        this.persist(parent);
      }
    }

    s.status = 'closed';
    this.persist(s);
    this.ledger.append({
      actor: 'kernel', kind: 'intent', labels: LabelSet.EMPTY, taskId: s.id as never,
      payload: { op: 'session.close', session: s.id, kind: s.kind, reason, spent: s.spent },
    });
    this.live.delete(s.id);
  }

  // ---- lookup -----------------------------------------------------------

  get(id: string): Session {
    const s = this.live.get(id);
    if (!s) throw new SessionError(`no live session ${id}`, 'not_found');
    return s;
  }

  tryGet(id: string): Session | undefined { return this.live.get(id); }

  children(id: string): Session[] {
    return [...this.live.values()].filter((s) => s.parentId === id);
  }

  list(filter?: { kind?: SessionKind; channelId?: string }): SessionRecord[] {
    return [...this.live.values()].filter(
      (s) => (!filter?.kind || s.kind === filter.kind) &&
             (!filter?.channelId || s.channelId === filter.channelId));
  }

  private findMain(channelId: string, principalRef: string): Session | undefined {
    return [...this.live.values()].find(
      (s) => s.kind === 'main' && s.channelId === channelId &&
             s.principalRef === principalRef && s.status !== 'closed');
  }

  /** Idle sessions are suspended, not closed: state survives for resumption. */
  sweep(now = Date.now()): { suspended: number; closed: number } {
    let suspended = 0, closed = 0;
    for (const s of [...this.live.values()]) {
      const idle = now - s.lastActivityAt;
      if (s.status === 'active' && idle > this.limits.idleMs) {
        s.status = 'idle'; this.persist(s); suspended++;
      }
      // Sub-sessions and isolated jobs are bounded; main sessions are durable.
      if (s.kind !== 'main' && now - s.createdAt > s.budget.wallMs) {
        this.close(s.id, 'wall clock budget elapsed'); closed++;
      }
    }
    return { suspended, closed };
  }

  /** Restore durable main sessions after a restart. Sub/isolated do NOT resume. */
  restore(rehydrateGrant: (r: SessionRecord) => Capability): number {
    const rows = this.db.prepare(
      `SELECT * FROM session WHERE kind='main' AND status <> 'closed'`).all() as RawSession[];
    let n = 0;
    for (const r of rows) {
      if (this.live.has(r.id)) continue;
      const rec = hydrate(r);
      this.live.set(r.id, { ...rec, status: 'idle', grant: rehydrateGrant(rec) });
      n++;
    }
    // Anything transient that survived a crash is dead, not resumable: its
    // capability expired and its side effects are already in the saga log.
    this.db.prepare(
      `UPDATE session SET status='closed' WHERE kind IN ('sub','isolated') AND status <> 'closed'`).run();
    return n;
  }

  private register(s: Session, detail: Record<string, unknown>): void {
    this.live.set(s.id, s);
    this.persist(s);
    this.ledger.append({
      actor: 'kernel', kind: 'intent', labels: LabelSet.EMPTY, taskId: s.id as never,
      payload: { op: 'session.open', session: s.id, kind: s.kind, channel: s.channelId,
                 depth: s.depth, ...detail },
    });
  }

  private persist(s: SessionRecord): void {
    this.db.prepare(
      `INSERT INTO session (id, kind, parent_id, channel_id, principal_ref, title, status,
                            created_at, last_activity_at, budget_json, spent_json, depth, max_sensitivity)
       VALUES (@id,@kind,@parentId,@channelId,@principalRef,@title,@status,
               @createdAt,@lastActivityAt,@budget,@spent,@depth,@maxSensitivity)
       ON CONFLICT(id) DO UPDATE SET
         status=@status, last_activity_at=@lastActivityAt, spent_json=@spent`,
    ).run({
      id: s.id, kind: s.kind, parentId: s.parentId, channelId: s.channelId,
      principalRef: s.principalRef, title: s.title, status: s.status,
      createdAt: s.createdAt, lastActivityAt: s.lastActivityAt,
      budget: JSON.stringify(s.budget), spent: JSON.stringify(s.spent),
      depth: s.depth, maxSensitivity: s.maxSensitivity,
    });
  }
}

export function principalOf(s: SessionRecord): Principal {
  return s.kind === 'main' ? { kind: 'agent', id: s.id } : { kind: 'agent', id: s.id };
}

interface RawSession {
  id: string; kind: string; parent_id: string | null; channel_id: string;
  principal_ref: string; title: string; status: string; created_at: number;
  last_activity_at: number; budget_json: string; spent_json: string;
  depth: number; max_sensitivity: string;
}

function hydrate(r: RawSession): SessionRecord {
  return {
    id: r.id, kind: r.kind as SessionKind, parentId: r.parent_id, channelId: r.channel_id,
    principalRef: r.principal_ref, title: r.title, status: r.status as SessionStatus,
    createdAt: r.created_at, lastActivityAt: r.last_activity_at,
    budget: JSON.parse(r.budget_json) as Budget,
    spent: JSON.parse(r.spent_json) as BudgetSpent,
    depth: r.depth, maxSensitivity: r.max_sensitivity as SessionRecord['maxSensitivity'],
  };
}

export const SESSION_SCHEMA = `
CREATE TABLE IF NOT EXISTS session (
  id               TEXT PRIMARY KEY,
  kind             TEXT NOT NULL CHECK (kind IN ('main','sub','isolated')),
  parent_id        TEXT REFERENCES session(id),
  channel_id       TEXT NOT NULL,
  principal_ref    TEXT NOT NULL,
  title            TEXT NOT NULL,
  status           TEXT NOT NULL CHECK (status IN ('active','idle','suspended','closed')),
  created_at       INTEGER NOT NULL,
  last_activity_at INTEGER NOT NULL,
  budget_json      TEXT NOT NULL,
  spent_json       TEXT NOT NULL,
  depth            INTEGER NOT NULL,
  max_sensitivity  TEXT NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_session_main
  ON session(channel_id, principal_ref) WHERE kind='main';
CREATE INDEX IF NOT EXISTS idx_session_parent ON session(parent_id);
CREATE INDEX IF NOT EXISTS idx_session_status ON session(status);
`;

export { randomUUID as newCorrelationId };
