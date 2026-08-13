/**
 * Outbox: reliable delivery of streamed output to channels.
 *
 * Chat transports lose messages. Phones sleep, sockets half-close, Telegram
 * rate-limits, a laptop lid shuts mid-stream. "Fire the websocket frame and hope"
 * produces the failure everyone has seen: the agent did the work, the user never
 * saw the answer, and there is no way to tell which happened.
 *
 * Guarantees:
 *   - DURABLE     a fragment is on disk before any send is attempted
 *   - AT-LEAST-ONCE with idempotency keys, so a retried send is deduped by the
 *                 adapter rather than posting twice
 *   - ORDERED     per session, by monotonically increasing seq
 *   - RESUMABLE   a reconnecting client sends its last seen seq and gets the rest
 *   - BOUNDED     backpressure blocks the producer instead of growing without limit
 *
 * At-least-once plus an idempotency key is the right trade here. Exactly-once
 * delivery to a third-party chat API is not achievable -- the API can apply a
 * write and fail to return -- so the honest design makes the duplicate harmless
 * rather than pretending it cannot occur.
 */

import { createHash } from 'node:crypto';
import type { Database } from 'better-sqlite3';
import type { Ledger } from '../ledger/ledger.js';
import { LabelSet } from '../labels.js';
import { PraxisError } from '../errors.js';

export type FragmentKind = 'text' | 'markdown' | 'tool_call' | 'tool_result' | 'error'
  | 'status' | 'attachment' | 'approval_request' | 'done';

export interface Fragment {
  readonly seq: number;
  readonly sessionId: string;
  readonly kind: FragmentKind;
  readonly body: string;
  /** Stable across retries. Adapters pass it to APIs that support dedupe. */
  readonly idempotencyKey: string;
  readonly createdAt: number;
  /** Final fragment of a turn: adapters may flush a buffered message here. */
  readonly endsTurn: boolean;
}

export type DeliveryState = 'pending' | 'inflight' | 'delivered' | 'failed' | 'dropped';

export interface DeliveryResult {
  readonly ok: boolean;
  /** Transient failures are retried; permanent ones are not. */
  readonly retryable?: boolean;
  readonly detail?: string;
}

export type Deliver = (f: Fragment) => Promise<DeliveryResult>;

export class OutboxFull extends PraxisError {
  override readonly name = 'OutboxFull';
}

export interface OutboxLimits {
  /** Undelivered fragments per session before the producer is blocked. */
  readonly maxQueued: number;
  readonly maxAttempts: number;
  readonly baseBackoffMs: number;
  readonly maxBackoffMs: number;
  /** Delivered fragments are kept this long to serve resume requests. */
  readonly retainMs: number;
}

export const DEFAULT_OUTBOX_LIMITS: OutboxLimits = {
  maxQueued: 512,
  maxAttempts: 6,
  baseBackoffMs: 250,
  maxBackoffMs: 30_000,
  retainMs: 24 * 3600_000,
};

export class Outbox {
  private readonly adapters = new Map<string, Deliver>();
  private readonly pumping = new Set<string>();
  private timer: NodeJS.Timeout | null = null;
  private seqCounter = 0;

  constructor(
    private readonly db: Database,
    private readonly ledger: Ledger,
    private readonly limits: OutboxLimits = DEFAULT_OUTBOX_LIMITS,
  ) {
    this.db.exec(OUTBOX_SCHEMA);
    this.seqCounter = (this.db.prepare(
      `SELECT COALESCE(MAX(seq),0) s FROM outbox`).get() as { s: number }).s;
  }

  /** Register the delivery function for a channel. */
  register(channelId: string, deliver: Deliver): this {
    this.adapters.set(channelId, deliver);
    return this;
  }

  /**
   * Enqueue a fragment. Durable before it returns.
   *
   * Throws OutboxFull rather than buffering without limit: an agent producing
   * faster than a channel drains is a real condition, and the correct response
   * is to stall the producer, not to accumulate megabytes of unsendable text.
   */
  append(args: {
    sessionId: string;
    channelId: string;
    kind: FragmentKind;
    body: string;
    endsTurn?: boolean;
  }): Fragment {
    const queued = (this.db.prepare(
      `SELECT COUNT(*) n FROM outbox WHERE session_id=? AND state IN ('pending','inflight')`,
    ).get(args.sessionId) as { n: number }).n;

    if (queued >= this.limits.maxQueued) {
      throw new OutboxFull(
        `session ${args.sessionId} has ${queued} undelivered fragments ` +
          `(limit ${this.limits.maxQueued}); the channel is not draining`);
    }

    const seq = ++this.seqCounter;
    const f: Fragment = {
      seq,
      sessionId: args.sessionId,
      kind: args.kind,
      body: args.body,
      idempotencyKey: idempotencyKey(args.sessionId, seq, args.body),
      createdAt: Date.now(),
      endsTurn: args.endsTurn ?? false,
    };

    this.db.prepare(
      `INSERT INTO outbox (seq, session_id, channel_id, kind, body, idem_key,
                           created_at, ends_turn, state, attempts, next_attempt_at)
       VALUES (?,?,?,?,?,?,?,?, 'pending', 0, 0)`,
    ).run(seq, f.sessionId, args.channelId, f.kind, f.body, f.idempotencyKey,
          f.createdAt, f.endsTurn ? 1 : 0);

    this.schedulePump(args.channelId);
    return f;
  }

  /** Fragments after `afterSeq`, for a client resuming a dropped connection. */
  resume(sessionId: string, afterSeq: number, limit = 500): Fragment[] {
    return (this.db.prepare(
      `SELECT seq, session_id, kind, body, idem_key, created_at, ends_turn
       FROM outbox WHERE session_id=? AND seq > ? AND state <> 'dropped'
       ORDER BY seq LIMIT ?`,
    ).all(sessionId, afterSeq, limit) as RawFragment[]).map(toFragment);
  }

  /** The highest seq a client can safely resume from. */
  headSeq(sessionId: string): number {
    return (this.db.prepare(
      `SELECT COALESCE(MAX(seq),0) s FROM outbox WHERE session_id=?`,
    ).get(sessionId) as { s: number }).s;
  }

  pending(channelId?: string): number {
    return (this.db.prepare(
      `SELECT COUNT(*) n FROM outbox WHERE state IN ('pending','inflight')
       ${channelId ? 'AND channel_id=?' : ''}`,
    ).get(...(channelId ? [channelId] : [])) as { n: number }).n;
  }

  /**
   * Drain one channel. Stops at the first retryable failure so ordering is
   * preserved: fragment N+1 must not arrive before N.
   */
  async pump(channelId: string): Promise<{ delivered: number; failed: number; deferred: number }> {
    if (this.pumping.has(channelId)) return { delivered: 0, failed: 0, deferred: 0 };
    this.pumping.add(channelId);

    const deliver = this.adapters.get(channelId);
    let delivered = 0, failed = 0, deferred = 0;

    try {
      if (!deliver) return { delivered, failed, deferred };

      const bySession = this.db.prepare(
        `SELECT DISTINCT session_id FROM outbox
         WHERE channel_id=? AND state IN ('pending','failed') AND next_attempt_at <= ?`,
      ).all(channelId, Date.now()) as Array<{ session_id: string }>;

      for (const { session_id } of bySession) {
        const rows = this.db.prepare(
          `SELECT seq, session_id, kind, body, idem_key, created_at, ends_turn, attempts
           FROM outbox
           WHERE channel_id=? AND session_id=? AND state IN ('pending','failed')
             AND next_attempt_at <= ?
           ORDER BY seq`,
        ).all(channelId, session_id, Date.now()) as Array<RawFragment & { attempts: number }>;

        for (const row of rows) {
          const f = toFragment(row);
          this.setState(f.seq, 'inflight');

          let res: DeliveryResult;
          try {
            res = await deliver(f);
          } catch (e) {
            res = { ok: false, retryable: true, detail: String(e) };
          }

          if (res.ok) {
            this.setState(f.seq, 'delivered');
            delivered++;
            continue;
          }

          const attempts = row.attempts + 1;
          const permanent = res.retryable === false || attempts >= this.limits.maxAttempts;

          if (permanent) {
            this.db.prepare(
              `UPDATE outbox SET state='dropped', attempts=?, last_error=? WHERE seq=?`,
            ).run(attempts, res.detail ?? 'permanent failure', f.seq);
            this.ledger.append({
              actor: 'kernel', kind: 'denial', labels: LabelSet.EMPTY, taskId: f.sessionId as never,
              payload: { op: 'outbox.dropped', seq: f.seq, channel: channelId,
                         attempts, reason: res.detail ?? 'permanent failure' },
            });
            failed++;
            continue;
          }

          // Exponential backoff with full jitter: a rate-limited channel must
          // not be hammered by every session retrying on the same schedule.
          const backoff = Math.min(
            this.limits.maxBackoffMs,
            this.limits.baseBackoffMs * 2 ** (attempts - 1));
          const next = Date.now() + Math.floor(Math.random() * backoff);
          this.db.prepare(
            `UPDATE outbox SET state='failed', attempts=?, next_attempt_at=?, last_error=? WHERE seq=?`,
          ).run(attempts, next, res.detail ?? 'retryable', f.seq);
          deferred++;
          break; // preserve order for this session
        }
      }
    } finally {
      this.pumping.delete(channelId);
    }

    return { delivered, failed, deferred };
  }

  async pumpAll(): Promise<void> {
    await Promise.all([...this.adapters.keys()].map((c) => this.pump(c)));
  }

  /** Background drain. Cheap: it only wakes when something is due. */
  start(intervalMs = 250): void {
    if (this.timer) return;
    this.timer = setInterval(() => { void this.pumpAll(); }, intervalMs);
    this.timer.unref?.();
  }

  stop(): void {
    if (this.timer) { clearInterval(this.timer); this.timer = null; }
  }

  /** Drop delivered fragments past the retention window. */
  vacuum(now = Date.now()): number {
    const r = this.db.prepare(
      `DELETE FROM outbox WHERE state='delivered' AND created_at < ?`,
    ).run(now - this.limits.retainMs);
    return r.changes;
  }

  stats(): { pending: number; inflight: number; delivered: number; dropped: number } {
    const rows = this.db.prepare(
      `SELECT state, COUNT(*) n FROM outbox GROUP BY state`).all() as Array<{ state: string; n: number }>;
    const get = (s: string) => rows.find((r) => r.state === s)?.n ?? 0;
    return { pending: get('pending') + get('failed'), inflight: get('inflight'),
             delivered: get('delivered'), dropped: get('dropped') };
  }

  private setState(seq: number, state: DeliveryState): void {
    this.db.prepare(`UPDATE outbox SET state=? WHERE seq=?`).run(state, seq);
  }

  private schedulePump(channelId: string): void {
    queueMicrotask(() => { void this.pump(channelId); });
  }
}

interface RawFragment {
  seq: number; session_id: string; kind: string; body: string;
  idem_key: string; created_at: number; ends_turn: number;
}

function toFragment(r: RawFragment): Fragment {
  return {
    seq: r.seq, sessionId: r.session_id, kind: r.kind as FragmentKind, body: r.body,
    idempotencyKey: r.idem_key, createdAt: r.created_at, endsTurn: r.ends_turn === 1,
  };
}

/** Deterministic in the content, so a retry of the same fragment dedupes. */
function idempotencyKey(sessionId: string, seq: number, body: string): string {
  return createHash('sha256')
    .update(sessionId).update('\u0000').update(String(seq)).update('\u0000').update(body)
    .digest('base64url').slice(0, 32);
}

export const OUTBOX_SCHEMA = `
CREATE TABLE IF NOT EXISTS outbox (
  seq             INTEGER PRIMARY KEY,
  session_id      TEXT NOT NULL,
  channel_id      TEXT NOT NULL,
  kind            TEXT NOT NULL,
  body            TEXT NOT NULL,
  idem_key        TEXT NOT NULL,
  created_at      INTEGER NOT NULL,
  ends_turn       INTEGER NOT NULL DEFAULT 0,
  state           TEXT NOT NULL CHECK (state IN ('pending','inflight','delivered','failed','dropped')),
  attempts        INTEGER NOT NULL DEFAULT 0,
  next_attempt_at INTEGER NOT NULL DEFAULT 0,
  last_error      TEXT
) STRICT;

CREATE INDEX IF NOT EXISTS idx_outbox_drain
  ON outbox(channel_id, state, next_attempt_at);
CREATE INDEX IF NOT EXISTS idx_outbox_session ON outbox(session_id, seq);
`;
