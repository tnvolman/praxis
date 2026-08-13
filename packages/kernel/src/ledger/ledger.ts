/**
 * Append-only, hash-chained trajectory ledger.
 *
 * Not an audit artifact bolted on the side -- three load-bearing roles:
 *   1. replay substrate  (record/replay of tool I/O => deterministic debugging)
 *   2. eval corpus       (history becomes the regression suite, for free)
 *   3. memory source of truth (every derived tier is rebuildable by replay)
 */

import type { Database } from 'better-sqlite3';
import { blake3 } from '@noble/hashes/blake3';
import { bytesToHex } from '@noble/hashes/utils';
import { LabelSet } from '../labels.js';
import type { TaskId } from '../ids.js';

export type EventKind =
  | 'intent'
  | 'model_call'
  | 'effect'
  | 'denial'
  | 'delta'
  | 'approval'
  | 'promotion'
  | 'quarantine'
  | 'deref'
  | 'panic';

export interface LedgerEvent {
  readonly actor: string;
  readonly kind: EventKind;
  readonly payload: Readonly<Record<string, unknown>>;
  readonly labels: LabelSet;
  readonly taskId?: TaskId | undefined;
}

export interface LedgerRow {
  readonly seq: number;
  readonly ts: number;
  readonly actor: string;
  readonly kind: EventKind;
  readonly payload: Record<string, unknown>;
  readonly labels: LabelSet;
  readonly taskId: string | null;
  readonly hash: string;
  readonly prevHash: string;
}

const GENESIS = Buffer.alloc(32, 0);

/** Deterministic JSON: object keys sorted recursively, so hashes are stable. */
export function canonicalJson(v: unknown): string {
  return JSON.stringify(sortKeys(v));
}

function sortKeys(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (v !== null && typeof v === 'object') {
    const src = v as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(src).sort()) out[k] = sortKeys(src[k]);
    return out;
  }
  return v;
}

export function hashPayload(prev: Buffer, payload: unknown): Buffer {
  const h = blake3.create({ dkLen: 32 });
  h.update(prev);
  h.update(new TextEncoder().encode(canonicalJson(payload)));
  return Buffer.from(h.digest());
}

export class Ledger {
  private readonly insert;
  private readonly tail;
  private readonly byRange;
  private readonly byTask;
  private readonly byKind;
  private tip: Buffer;

  constructor(private readonly db: Database) {
    this.insert = db.prepare<[number, string, string, Buffer, string, string | null, Buffer, Buffer]>(
      `INSERT INTO ledger (ts, actor, kind, payload, labels, task_id, prev_hash, hash)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    this.tail = db.prepare(`SELECT hash FROM ledger ORDER BY seq DESC LIMIT 1`);
    this.byRange = db.prepare(`SELECT * FROM ledger WHERE seq > ? AND seq <= ? ORDER BY seq`);
    this.byTask = db.prepare(`SELECT * FROM ledger WHERE task_id = ? ORDER BY seq`);
    this.byKind = db.prepare(`SELECT * FROM ledger WHERE kind = ? AND ts >= ? ORDER BY seq`);

    const t = this.tail.get() as { hash: Buffer } | undefined;
    this.tip = t?.hash ?? GENESIS;
  }

  /** Synchronous by design: a ledger write must not be interleaved or lost. */
  append(ev: LedgerEvent): { seq: number; hash: string } {
    const ts = Date.now();
    const payload = { ...ev.payload, _actor: ev.actor, _kind: ev.kind, _ts: ts };
    const hash = hashPayload(this.tip, payload);

    const info = this.insert.run(
      ts,
      ev.actor,
      ev.kind,
      Buffer.from(canonicalJson(payload)),
      canonicalJson(ev.labels.toJSON()),
      ev.taskId ?? null,
      this.tip,
      hash,
    );

    this.tip = hash;
    return { seq: Number(info.lastInsertRowid), hash: bytesToHex(hash) };
  }

  get headHash(): string {
    return bytesToHex(this.tip);
  }

  get headSeq(): number {
    return (this.db.prepare(`SELECT COALESCE(MAX(seq),0) s FROM ledger`).get() as { s: number }).s;
  }

  /**
   * Recompute the chain and report the first divergence.
   * A tamper anywhere in history invalidates every subsequent hash.
   */
  verifyChain(fromSeq = 0): { ok: true; checked: number } | { ok: false; brokenAt: number } {
    const rows = this.byRange.all(fromSeq, Number.MAX_SAFE_INTEGER) as Array<{
      seq: number;
      payload: Buffer;
      prev_hash: Buffer;
      hash: Buffer;
    }>;

    let prev = fromSeq === 0 ? GENESIS : (this.db
      .prepare(`SELECT hash FROM ledger WHERE seq = ?`)
      .get(fromSeq) as { hash: Buffer } | undefined)?.hash ?? GENESIS;

    for (const r of rows) {
      if (!r.prev_hash.equals(prev)) return { ok: false, brokenAt: r.seq };
      const expect = hashPayload(prev, JSON.parse(r.payload.toString()));
      if (!expect.equals(r.hash)) return { ok: false, brokenAt: r.seq };
      prev = r.hash;
    }
    return { ok: true, checked: rows.length };
  }

  /** Sign a Merkle root over [lastAnchor, headSeq]. Key lives in TPM/enclave. */
  anchor(sign: (root: Buffer) => Buffer): { throughSeq: number; root: string } | null {
    const head = this.headSeq;
    const last = (this.db.prepare(`SELECT COALESCE(MAX(through_seq),0) s FROM ledger_anchor`).get() as {
      s: number;
    }).s;
    if (head <= last) return null;

    const hashes = (this.byRange.all(last, head) as Array<{ hash: Buffer }>).map((r) => r.hash);
    const root = merkleRoot(hashes);
    this.db
      .prepare(`INSERT INTO ledger_anchor (through_seq, root, signature, signed_at) VALUES (?,?,?,?)`)
      .run(head, root, sign(root), Date.now());
    return { throughSeq: head, root: bytesToHex(root) };
  }

  read(fromSeq: number, toSeq: number = Number.MAX_SAFE_INTEGER): LedgerRow[] {
    return (this.byRange.all(fromSeq, toSeq) as RawRow[]).map(hydrate);
  }

  readTask(taskId: string): LedgerRow[] {
    return (this.byTask.all(taskId) as RawRow[]).map(hydrate);
  }

  readKind(kind: EventKind, sinceMs = 0): LedgerRow[] {
    return (this.byKind.all(kind, sinceMs) as RawRow[]).map(hydrate);
  }
}

interface RawRow {
  seq: number;
  ts: number;
  actor: string;
  kind: string;
  payload: Buffer;
  labels: string;
  task_id: string | null;
  hash: Buffer;
  prev_hash: Buffer;
}

function hydrate(r: RawRow): LedgerRow {
  const l = JSON.parse(r.labels) as { labels: string[]; provenance: string };
  return {
    seq: r.seq,
    ts: r.ts,
    actor: r.actor,
    kind: r.kind as EventKind,
    payload: JSON.parse(r.payload.toString()) as Record<string, unknown>,
    labels: LabelSet.of(l.labels, l.provenance as 'user_direct' | 'system' | 'world_untrusted'),
    taskId: r.task_id,
    hash: bytesToHex(r.hash),
    prevHash: bytesToHex(r.prev_hash),
  };
}

function merkleRoot(leaves: readonly Buffer[]): Buffer {
  if (leaves.length === 0) return Buffer.alloc(32, 0);
  let level = leaves.slice();
  while (level.length > 1) {
    const next: Buffer[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const a = level[i]!;
      const b = level[i + 1] ?? a;
      next.push(Buffer.from(blake3(Buffer.concat([a, b]), { dkLen: 32 })));
    }
    level = next;
  }
  return level[0]!;
}
