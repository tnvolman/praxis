/**
 * Cortex -- the memory fabric.
 *
 * The load-bearing property is BITEMPORALITY. Every claim carries four
 * timestamps so the system can answer both:
 *
 *   "Where does she live?"                       -> world time
 *   "Where did you THINK she lived on 3 March,   -> belief time
 *    and why did you ship the package there?"
 *
 * Updates never destroy. `supersede` closes belief on the old row and links a
 * new one. A Markdown file edited in place cannot answer the second question,
 * and the second question is the one you need to debug a year-old autonomous
 * mistake.
 */

import Database from 'better-sqlite3';
import type { Database as Db } from 'better-sqlite3';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';
import { blake3 } from '@noble/hashes/blake3';
import { bytesToHex } from '@noble/hashes/utils';
import { LabelSet, type Provenance } from '../labels.js';
import { Ledger, canonicalJson } from '../ledger/ledger.js';

export interface Claim {
  readonly id: string;
  readonly subject: string;
  readonly predicate: string;
  readonly object: string;
  readonly objectType: 'literal' | 'entity' | 'money' | 'date';
  readonly confidence: number;
  readonly validFrom: number;
  readonly validTo: number | null;
  readonly recordedAt: number;
  readonly supersededAt: number | null;
  readonly supersedes: string | null;
  readonly sourceSeq: number;
  readonly labels: LabelSet;
  readonly provenance: Provenance;
  readonly derivedFrom: string | null;
}

export interface AssertClaim {
  subject: string;
  predicate: string;
  object: string;
  objectType?: 'literal' | 'entity' | 'money' | 'date';
  confidence: number;
  validFrom?: number;
  validTo?: number | null;
  labels: LabelSet;
  derivedFrom?: readonly string[];
}

export interface AsOf {
  /** Belief time: "what did the system believe at this instant?" */
  believedAt?: number;
  /** World time: "what was true at this instant?" */
  validAt?: number;
}

export interface RetrievalHit {
  readonly claim: Claim;
  readonly score: number;
  readonly via: readonly ('lexical' | 'dense' | 'graph' | 'structured')[];
}

export class Cortex {
  readonly db: Db;
  readonly ledger: Ledger;

  private readonly stmts: {
    insertClaim: Database.Statement;
    supersede: Database.Statement;
    liveClaims: Database.Statement;
    asOfBelief: Database.Statement;
    asOfWorld: Database.Statement;
    insertFts: Database.Statement;
    upsertEntity: Database.Statement;
    insertEdge: Database.Statement;
    neighbours: Database.Statement;
    ftsSearch: Database.Statement;
    history: Database.Statement;
  };

  constructor(path = '.praxis/praxis.db') {
    this.db = new Database(path);
    this.db.pragma('journal_mode = WAL');
    this.db.pragma('foreign_keys = ON');
    this.db.exec(loadSchema());
    this.ledger = new Ledger(this.db);

    this.stmts = {
      insertClaim: this.db.prepare(
        `INSERT INTO claim (id,subject,predicate,object,object_type,confidence,
           valid_from,valid_to,recorded_at,superseded_at,supersedes,
           source_seq,labels,provenance,derived_from)
         VALUES (@id,@subject,@predicate,@object,@objectType,@confidence,
           @validFrom,@validTo,@recordedAt,NULL,@supersedes,
           @sourceSeq,@labels,@provenance,@derivedFrom)`,
      ),
      supersede: this.db.prepare(
        `UPDATE claim SET superseded_at = ?
         WHERE subject = ? AND predicate = ? AND superseded_at IS NULL`,
      ),
      liveClaims: this.db.prepare(
        `SELECT * FROM claim
         WHERE subject = ? AND (? IS NULL OR predicate = ?)
           AND superseded_at IS NULL AND valid_to IS NULL
         ORDER BY confidence DESC, recorded_at DESC, source_seq DESC`,
      ),
      asOfBelief: this.db.prepare(
        `SELECT * FROM claim
         WHERE subject = ? AND (? IS NULL OR predicate = ?)
           AND recorded_at <= ?
           AND (superseded_at IS NULL OR superseded_at > ?)
         ORDER BY confidence DESC, recorded_at DESC, source_seq DESC`,
      ),
      asOfWorld: this.db.prepare(
        `SELECT * FROM claim
         WHERE subject = ? AND (? IS NULL OR predicate = ?)
           AND valid_from <= ?
           AND (valid_to IS NULL OR valid_to > ?)
           AND recorded_at <= ?
           AND (superseded_at IS NULL OR superseded_at > ?)
         ORDER BY confidence DESC, recorded_at DESC, source_seq DESC`,
      ),
      insertFts: this.db.prepare(`INSERT INTO claim_fts (text, claim_id) VALUES (?, ?)`),
      upsertEntity: this.db.prepare(
        `INSERT INTO entity (id,kind,canonical_name,aliases,salience,labels,created_seq)
         VALUES (@id,@kind,@name,@aliases,@salience,@labels,@seq)
         ON CONFLICT(kind,canonical_name) DO UPDATE SET salience = salience + 0.1`,
      ),
      insertEdge: this.db.prepare(
        `INSERT OR IGNORE INTO edge (src,dst,rel,weight,valid_from,valid_to,source_seq)
         VALUES (?,?,?,?,?,NULL,?)`,
      ),
      neighbours: this.db.prepare(
        `SELECT dst AS id, rel, weight FROM edge WHERE src = ? AND valid_to IS NULL
         UNION ALL
         SELECT src AS id, rel, weight FROM edge WHERE dst = ? AND valid_to IS NULL`,
      ),
      ftsSearch: this.db.prepare(
        `SELECT claim_id, rank FROM claim_fts WHERE claim_fts MATCH ? ORDER BY rank LIMIT ?`,
      ),
      history: this.db.prepare(
        `SELECT * FROM claim WHERE subject = ? AND predicate = ?
         ORDER BY recorded_at ASC, source_seq ASC`,
      ),
    };
  }

  /**
   * Assert a claim. If a live claim exists for (subject, predicate) it is
   * SUPERSEDED, not overwritten -- the old row stays queryable forever.
   */
  assert(a: AssertClaim, actor: string): Claim {
    const { seq } = this.ledger.append({
      actor,
      kind: 'delta',
      labels: a.labels,
      payload: { op: 'claim.assert', subject: a.subject, predicate: a.predicate, confidence: a.confidence },
    });

    const prior = this.liveOne(a.subject, a.predicate);

    /*
     * Belief time must be STRICTLY MONOTONIC per (subject, predicate).
     *
     * Date.now() has millisecond resolution, so two asserts about the same fact
     * inside one millisecond would share a recorded_at. That makes the ordering
     * of beliefs ambiguous and, worse, breaks `asOf`: the boundary predicate
     * `recorded_at <= T AND superseded_at > T` cannot separate two claims that
     * share a timestamp, so a point-in-time query could return both or neither.
     *
     * Advancing by one millisecond past the prior belief keeps wall-clock
     * semantics while guaranteeing a total order over beliefs about a fact.
     */
    const wall = Date.now();
    const now = prior ? Math.max(wall, prior.recordedAt + 1) : wall;

    const id = randomUUID();
    const derivedFrom = a.derivedFrom?.length
      ? bytesToHex(blake3(new TextEncoder().encode(canonicalJson([...a.derivedFrom].sort())), { dkLen: 16 }))
      : null;

    const row = {
      id,
      subject: a.subject,
      predicate: a.predicate,
      object: a.object,
      objectType: a.objectType ?? 'literal',
      confidence: a.confidence,
      validFrom: a.validFrom ?? now,
      validTo: a.validTo ?? null,
      recordedAt: now,
      supersedes: prior?.id ?? null,
      sourceSeq: seq,
      labels: canonicalJson(a.labels.toJSON()),
      provenance: a.labels.provenance,
      derivedFrom,
    };

    this.db.transaction(() => {
      if (prior) this.stmts.supersede.run(now, a.subject, a.predicate);
      this.stmts.insertClaim.run(row);
      this.stmts.insertFts.run(`${a.subject} ${a.predicate} ${a.object}`, id);
    })();

    return this.hydrate({ ...row, superseded_at: null, ...snakeify(row) } as never) ?? this.byId(id)!;
  }

  /** Retract: close belief without asserting a replacement. */
  retract(subject: string, predicate: string, actor: string, reason: string): void {
    const now = Date.now();
    this.ledger.append({
      actor,
      kind: 'delta',
      labels: LabelSet.EMPTY,
      payload: { op: 'claim.retract', subject, predicate, reason },
    });
    this.stmts.supersede.run(now, subject, predicate);
  }

  byId(id: string): Claim | undefined {
    const r = this.db.prepare(`SELECT * FROM claim WHERE id = ?`).get(id) as RawClaim | undefined;
    return r ? this.hydrate(r) : undefined;
  }

  liveOne(subject: string, predicate: string): Claim | undefined {
    const r = this.stmts.liveClaims.get(subject, predicate, predicate) as RawClaim | undefined;
    return r ? this.hydrate(r) : undefined;
  }

  live(subject: string, predicate?: string): Claim[] {
    const p = predicate ?? null;
    return (this.stmts.liveClaims.all(subject, p, p) as RawClaim[]).map((r) => this.hydrate(r));
  }

  /**
   * The bitemporal query. This is the whole point of the schema.
   *
   *   asOf(s, p, { believedAt: T })            -> what did we believe at T
   *   asOf(s, p, { validAt: T })               -> what was true at T (current belief)
   *   asOf(s, p, { believedAt: T, validAt: U })-> at T, what did we believe about U
   */
  asOf(subject: string, predicate: string | undefined, when: AsOf): Claim[] {
    const p = predicate ?? null;
    const believed = when.believedAt ?? Date.now();

    if (when.validAt !== undefined) {
      return (
        this.stmts.asOfWorld.all(
          subject, p, p, when.validAt, when.validAt, believed, believed,
        ) as RawClaim[]
      ).map((r) => this.hydrate(r));
    }
    return (
      this.stmts.asOfBelief.all(subject, p, p, believed, believed) as RawClaim[]
    ).map((r) => this.hydrate(r));
  }

  /** Full belief history for a (subject, predicate) pair, oldest first. */
  history(subject: string, predicate: string): Claim[] {
    return (this.stmts.history.all(subject, predicate) as RawClaim[]).map((r) => this.hydrate(r));
  }

  // ---- entity graph ----

  upsertEntity(kind: string, name: string, labels: LabelSet, seq: number): string {
    const id = `ent_${bytesToHex(blake3(new TextEncoder().encode(`${kind}:${name}`), { dkLen: 8 }))}`;
    this.stmts.upsertEntity.run({
      id, kind, name, aliases: '[]', salience: 0.1,
      labels: canonicalJson(labels.toJSON()), seq,
    });
    return (
      this.db.prepare(`SELECT id FROM entity WHERE kind=? AND canonical_name=?`).get(kind, name) as {
        id: string;
      }
    ).id;
  }

  link(src: string, rel: string, dst: string, seq: number, weight = 1.0): void {
    this.stmts.insertEdge.run(src, dst, rel, weight, Date.now(), seq);
  }

  /** k-hop expansion, used by the graph leg of hybrid retrieval. */
  expand(entityId: string, hops = 2): Set<string> {
    const seen = new Set<string>([entityId]);
    let frontier = [entityId];
    for (let h = 0; h < hops; h++) {
      const next: string[] = [];
      for (const id of frontier) {
        for (const n of this.stmts.neighbours.all(id, id) as Array<{ id: string }>) {
          if (!seen.has(n.id)) { seen.add(n.id); next.push(n.id); }
        }
      }
      frontier = next;
      if (frontier.length === 0) break;
    }
    return seen;
  }

  // ---- hybrid retrieval ----

  /**
   * Reciprocal-rank fusion over lexical + dense + graph legs.
   * Every hit carries its labels and provenance; dropping them is a kernel
   * fault, not a soft error (see INVARIANT I2).
   */
  retrieve(opts: {
    query: string;
    embedding?: Float32Array;
    entityAnchors?: readonly string[];
    limit?: number;
    maxSensitivity?: 'public' | 'personal' | 'confidential' | 'secret';
  }): RetrievalHit[] {
    const limit = opts.limit ?? 12;
    const k = 60; // RRF damping
    const scores = new Map<string, { s: number; via: Set<RetrievalHit['via'][number]> }>();

    const bump = (id: string, rank: number, via: RetrievalHit['via'][number]) => {
      const cur = scores.get(id) ?? { s: 0, via: new Set<RetrievalHit['via'][number]>() };
      cur.s += 1 / (k + rank);
      cur.via.add(via);
      scores.set(id, cur);
    };

    // leg 1: lexical
    const terms = opts.query.replace(/["*]/g, ' ').trim().split(/\s+/).filter(Boolean);
    if (terms.length) {
      const match = terms.map((t) => `"${t}"`).join(' OR ');
      try {
        (this.stmts.ftsSearch.all(match, limit * 4) as Array<{ claim_id: string }>).forEach((r, i) =>
          bump(r.claim_id, i, 'lexical'),
        );
      } catch { /* malformed FTS expression: degrade, never throw */ }
    }

    // leg 2: dense
    if (opts.embedding) {
      const rows = this.db
        .prepare(`SELECT claim_id, embedding, dim FROM claim_vec`)
        .all() as Array<{ claim_id: string; embedding: Buffer; dim: number }>;
      rows
        .map((r) => ({ id: r.claim_id, sim: cosine(opts.embedding!, toF32(r.embedding)) }))
        .sort((a, b) => b.sim - a.sim)
        .slice(0, limit * 4)
        .forEach((r, i) => bump(r.id, i, 'dense'));
    }

    // leg 3: graph
    for (const anchor of opts.entityAnchors ?? []) {
      const ids = [...this.expand(anchor, 2)];
      if (ids.length === 0) continue;
      const ph = ids.map(() => '?').join(',');
      (
        this.db
          .prepare(`SELECT id FROM claim WHERE subject IN (${ph}) AND superseded_at IS NULL LIMIT ?`)
          .all(...ids, limit * 2) as Array<{ id: string }>
      ).forEach((r, i) => bump(r.id, i, 'graph'));
    }

    const rank = { public: 0, personal: 1, confidential: 2, secret: 3 } as const;
    const ceiling = rank[opts.maxSensitivity ?? 'secret'];

    const hits: RetrievalHit[] = [];
    for (const [id, v] of scores) {
      const claim = this.byId(id);
      // A hit whose claim vanished mid-query, or whose sensitivity exceeds the
      // caller's ceiling, is dropped rather than downgraded.
      if (!claim) continue;
      if (rank[claim.labels.maxSensitivity] > ceiling) continue;
      hits.push({ claim, score: v.s, via: [...v.via] });
    }

    return hits.sort((a, b) => b.score - a.score).slice(0, limit);
  }

  putEmbedding(claimId: string, e: Float32Array): void {
    this.db
      .prepare(`INSERT OR REPLACE INTO claim_vec (claim_id, dim, embedding) VALUES (?,?,?)`)
      .run(claimId, e.length, Buffer.from(e.buffer, e.byteOffset, e.byteLength));
  }

  close(): void {
    this.db.close();
  }

  private hydrate(r: RawClaim): Claim {
    const l = JSON.parse(r.labels) as { labels: string[]; provenance: Provenance };
    return {
      id: r.id,
      subject: r.subject,
      predicate: r.predicate,
      object: r.object,
      objectType: r.object_type as Claim['objectType'],
      confidence: r.confidence,
      validFrom: r.valid_from,
      validTo: r.valid_to,
      recordedAt: r.recorded_at,
      supersededAt: r.superseded_at,
      supersedes: r.supersedes,
      sourceSeq: r.source_seq,
      labels: LabelSet.of(l.labels, l.provenance),
      provenance: r.provenance as Provenance,
      derivedFrom: r.derived_from,
    };
  }
}

interface RawClaim {
  id: string; subject: string; predicate: string; object: string; object_type: string;
  confidence: number; valid_from: number; valid_to: number | null; recorded_at: number;
  superseded_at: number | null; supersedes: string | null; source_seq: number;
  labels: string; provenance: string; derived_from: string | null;
}

function snakeify(r: Record<string, unknown>): Record<string, unknown> {
  return {
    object_type: r['objectType'], valid_from: r['validFrom'], valid_to: r['validTo'],
    recorded_at: r['recordedAt'], source_seq: r['sourceSeq'], derived_from: r['derivedFrom'],
  };
}

function loadSchema(): string {
  return readFileSync(fileURLToPath(new URL('./schema.sql', import.meta.url)), 'utf8');
}

function toF32(b: Buffer): Float32Array {
  return new Float32Array(b.buffer, b.byteOffset, b.byteLength / 4);
}

function cosine(a: Float32Array, b: Float32Array): number {
  const n = Math.min(a.length, b.length);
  let dot = 0, na = 0, nb = 0;
  for (let i = 0; i < n; i++) { dot += a[i]! * b[i]!; na += a[i]! ** 2; nb += b[i]! ** 2; }
  return dot / (Math.sqrt(na) * Math.sqrt(nb) + 1e-9);
}
