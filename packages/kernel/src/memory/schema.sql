-- ============================================================================
-- PRAXIS storage schema.  SQLite, STRICT tables, WAL.
--
-- `ledger` is the sole source of truth and is append-only + hash-chained.
-- Every other table is a materialized view over it and can be rebuilt by replay.
-- ============================================================================

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;

-- ---------------------------------------------------------------------------
-- LEDGER (INVARIANT I3: every effect replayable)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ledger (
  seq         INTEGER PRIMARY KEY AUTOINCREMENT,
  ts          INTEGER NOT NULL,
  actor       TEXT    NOT NULL,          -- 'user:alice' | 'agent:wrk_7f3a' | 'kernel'
  kind        TEXT    NOT NULL,          -- intent|model_call|effect|denial|delta|approval|promotion
  payload     BLOB    NOT NULL,          -- canonical JSON
  labels      TEXT    NOT NULL,          -- LabelSet.toJSON()
  task_id     TEXT,
  prev_hash   BLOB    NOT NULL,
  hash        BLOB    NOT NULL           -- blake3(prev_hash || canonical(payload))
) STRICT;

CREATE INDEX IF NOT EXISTS idx_ledger_ts      ON ledger(ts);
CREATE INDEX IF NOT EXISTS idx_ledger_kind_ts ON ledger(kind, ts);
CREATE INDEX IF NOT EXISTS idx_ledger_task    ON ledger(task_id) WHERE task_id IS NOT NULL;

-- Append-only enforcement at the storage layer, not just in application code.
CREATE TRIGGER IF NOT EXISTS ledger_no_update
BEFORE UPDATE ON ledger
BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END;

CREATE TRIGGER IF NOT EXISTS ledger_no_delete
BEFORE DELETE ON ledger
BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END;

-- Hourly Merkle anchors, signed by an enclave-held key. Makes post-hoc
-- tampering detectable even by an adversary with local root.
CREATE TABLE IF NOT EXISTS ledger_anchor (
  through_seq INTEGER PRIMARY KEY REFERENCES ledger(seq),
  root        BLOB NOT NULL,
  signature   BLOB NOT NULL,
  signed_at   INTEGER NOT NULL
) STRICT;

-- ---------------------------------------------------------------------------
-- L2 SEMANTIC: bitemporal claims.
--
--   valid_from / valid_to        -- when the fact was true IN THE WORLD
--   recorded_at / superseded_at  -- when the system BELIEVED it
--
-- Updates never destroy. A changed fact supersedes; the old row stays queryable
-- so "what did you believe on 3 March, and why did you act on it?" is answerable.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS claim (
  id            TEXT    PRIMARY KEY,
  subject       TEXT    NOT NULL,
  predicate     TEXT    NOT NULL,
  object        TEXT    NOT NULL,
  object_type   TEXT    NOT NULL DEFAULT 'literal',   -- literal|entity|money|date
  confidence    REAL    NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),

  valid_from    INTEGER NOT NULL,
  valid_to      INTEGER,                 -- NULL = still true in the world
  recorded_at   INTEGER NOT NULL,
  superseded_at INTEGER,                 -- NULL = still believed
  supersedes    TEXT    REFERENCES claim(id),

  source_seq    INTEGER NOT NULL REFERENCES ledger(seq),
  labels        TEXT    NOT NULL,
  provenance    TEXT    NOT NULL CHECK (provenance IN ('user_direct','system','world_untrusted')),

  -- Content-addressed lineage. Lets you prove which inputs produced this belief.
  derived_from  TEXT
) STRICT;

-- The index that makes belief-time ("as of") queries fast.
CREATE INDEX IF NOT EXISTS idx_claim_bitemporal
  ON claim(subject, predicate, recorded_at, superseded_at);
CREATE INDEX IF NOT EXISTS idx_claim_world
  ON claim(subject, predicate, valid_from, valid_to);
CREATE INDEX IF NOT EXISTS idx_claim_live
  ON claim(subject, predicate) WHERE superseded_at IS NULL AND valid_to IS NULL;
CREATE INDEX IF NOT EXISTS idx_claim_tainted
  ON claim(provenance) WHERE provenance = 'world_untrusted';

-- ---------------------------------------------------------------------------
-- L3 ENTITY GRAPH
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS entity (
  id             TEXT PRIMARY KEY,
  kind           TEXT NOT NULL,          -- person|org|project|device|account|file
  canonical_name TEXT NOT NULL,
  aliases        TEXT NOT NULL DEFAULT '[]',
  salience       REAL NOT NULL DEFAULT 0.0,
  labels         TEXT NOT NULL,
  created_seq    INTEGER NOT NULL REFERENCES ledger(seq)
) STRICT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_entity_name ON entity(kind, canonical_name);

CREATE TABLE IF NOT EXISTS edge (
  src        TEXT NOT NULL REFERENCES entity(id),
  dst        TEXT NOT NULL REFERENCES entity(id),
  rel        TEXT NOT NULL,
  weight     REAL NOT NULL DEFAULT 1.0,
  valid_from INTEGER NOT NULL,
  valid_to   INTEGER,
  source_seq INTEGER NOT NULL REFERENCES ledger(seq),
  PRIMARY KEY (src, rel, dst, valid_from)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_edge_dst ON edge(dst, rel);

-- ---------------------------------------------------------------------------
-- Hybrid retrieval: lexical + dense. Fused by reciprocal rank in queries.ts.
-- ---------------------------------------------------------------------------
CREATE VIRTUAL TABLE IF NOT EXISTS claim_fts USING fts5(
  text,
  claim_id UNINDEXED,
  tokenize = 'porter unicode61'
);

-- sqlite-vec is optional at runtime; a flat float32 blob + cosine in SQL keeps
-- the schema portable to mobile nodes where the extension may be unavailable.
CREATE TABLE IF NOT EXISTS claim_vec (
  claim_id  TEXT PRIMARY KEY REFERENCES claim(id),
  dim       INTEGER NOT NULL,
  embedding BLOB NOT NULL
) STRICT;

-- ---------------------------------------------------------------------------
-- L4 PROCEDURAL: the ladder (agent -> playbook -> tool) and its statistics.
-- These counters are the input to Anvil demotion and to the P(success) term
-- in expected-value gating. Not analytics -- control signal.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS rung (
  id             TEXT    PRIMARY KEY,
  kind           TEXT    NOT NULL CHECK (kind IN ('agent','playbook','tool')),
  name           TEXT    NOT NULL,
  version        INTEGER NOT NULL DEFAULT 1,
  definition     BLOB    NOT NULL,
  cap_union      TEXT    NOT NULL,       -- capabilities observed/required (JSON)

  invocations    INTEGER NOT NULL DEFAULT 0,
  successes      INTEGER NOT NULL DEFAULT 0,
  reversals      INTEGER NOT NULL DEFAULT 0,   -- user pressed undo
  critic_fails   INTEGER NOT NULL DEFAULT 0,
  p50_ms         INTEGER,
  p95_ms         INTEGER,
  mean_cost_usd  REAL NOT NULL DEFAULT 0.0,

  status         TEXT    NOT NULL DEFAULT 'active'
                 CHECK (status IN ('candidate','shadow','canary','active','quarantined','superseded')),
  promoted_at    INTEGER,
  promoted_by    TEXT,                   -- MUST be a human principal for cap grants
  superseded_by  TEXT REFERENCES rung(id),
  created_seq    INTEGER NOT NULL REFERENCES ledger(seq)
) STRICT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_rung_name_ver ON rung(name, version);
CREATE INDEX IF NOT EXISTS idx_rung_status ON rung(status);

-- Trajectory fingerprints: how Anvil detects that a task shape recurs.
CREATE TABLE IF NOT EXISTS trajectory (
  id           TEXT    PRIMARY KEY,
  task_id      TEXT    NOT NULL,
  rung_id      TEXT    REFERENCES rung(id),
  shape_hash   TEXT    NOT NULL,         -- hash of the ordered tool-call signature
  step_count   INTEGER NOT NULL,
  outcome      TEXT    NOT NULL CHECK (outcome IN ('success','failure','reverted','aborted')),
  duration_ms  INTEGER NOT NULL,
  cost_usd     REAL    NOT NULL,
  caps_used    TEXT    NOT NULL,         -- JSON array, the escalation check basis
  io_digest    TEXT    NOT NULL,         -- content hash of recorded tool I/O for replay
  started_seq  INTEGER NOT NULL REFERENCES ledger(seq),
  ended_seq    INTEGER NOT NULL REFERENCES ledger(seq)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_traj_shape ON trajectory(shape_hash, outcome);

-- Recorded tool I/O. Doubles as the eval corpus: history becomes the test suite.
CREATE TABLE IF NOT EXISTS io_record (
  id           TEXT    PRIMARY KEY,
  trajectory_id TEXT   NOT NULL REFERENCES trajectory(id),
  step_index   INTEGER NOT NULL,
  tool         TEXT    NOT NULL,
  input_json   TEXT    NOT NULL,
  output_json  TEXT    NOT NULL,
  input_hash   TEXT    NOT NULL,
  output_hash  TEXT    NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_io_traj ON io_record(trajectory_id, step_index);

-- ---------------------------------------------------------------------------
-- L5 REFLECTIVE: learned failure patterns and per-action-class autonomy state.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS autonomy (
  domain        TEXT NOT NULL,
  action_class  TEXT NOT NULL,
  dial          TEXT NOT NULL CHECK (dial IN ('never','observe','suggest','ask','act_with_notice','act_silently')),
  approvals     INTEGER NOT NULL DEFAULT 0,
  reversals     INTEGER NOT NULL DEFAULT 0,
  probation_until INTEGER,
  updated_at    INTEGER NOT NULL,
  PRIMARY KEY (domain, action_class)
) STRICT;

CREATE TABLE IF NOT EXISTS failure_pattern (
  id          TEXT PRIMARY KEY,
  signature   TEXT NOT NULL UNIQUE,
  occurrences INTEGER NOT NULL DEFAULT 1,
  description TEXT NOT NULL,
  mitigation  TEXT,
  last_seen   INTEGER NOT NULL
) STRICT;

-- ---------------------------------------------------------------------------
-- Sagas: compensators registered BEFORE execution so a crash between execute
-- and register still leaves an undo path.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS saga (
  id         TEXT PRIMARY KEY,
  task_id    TEXT NOT NULL,
  status     TEXT NOT NULL CHECK (status IN ('open','committed','rolled_back','failed')),
  created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS saga_step (
  saga_id      TEXT    NOT NULL REFERENCES saga(id),
  step_index   INTEGER NOT NULL,
  tool         TEXT    NOT NULL,
  reversible   INTEGER NOT NULL,
  compensator  TEXT,
  comp_state   TEXT,
  status       TEXT    NOT NULL CHECK (status IN ('pending','done','compensated','failed')),
  PRIMARY KEY (saga_id, step_index)
) STRICT;

-- ---------------------------------------------------------------------------
-- Handle vault: opaque references handed to the planner in place of raw
-- untrusted text. Values are never serialized into any prompt.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS handle (
  id           TEXT PRIMARY KEY,
  schema_key   TEXT NOT NULL,
  value_json   TEXT NOT NULL,
  labels       TEXT NOT NULL,
  provenance   TEXT NOT NULL,
  created_at   INTEGER NOT NULL,
  expires_at   INTEGER NOT NULL,
  deref_count  INTEGER NOT NULL DEFAULT 0,
  source_seq   INTEGER NOT NULL REFERENCES ledger(seq)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_handle_expiry ON handle(expires_at);

-- ---------------------------------------------------------------------------
-- Installed skills: manifest + the statically verified import set.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS skill (
  id            TEXT PRIMARY KEY,
  name          TEXT NOT NULL,
  version       TEXT NOT NULL,
  publisher     TEXT NOT NULL,
  trust         TEXT NOT NULL CHECK (trust IN ('first_party','verified','community','local_dev')),
  content_hash  TEXT NOT NULL,
  manifest_json TEXT NOT NULL,
  imports_json  TEXT NOT NULL,           -- enumerated from the wasm binary at install
  granted_json  TEXT NOT NULL,           -- what the USER granted (subset of requested)
  tier          INTEGER NOT NULL,        -- sandbox tier 0..4
  installed_at  INTEGER NOT NULL,
  status        TEXT NOT NULL CHECK (status IN ('active','quarantined','revoked'))
) STRICT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_skill_nv ON skill(name, version);

-- ---------------------------------------------------------------------------
-- Goals: first-class, persistent, with budgets and their own autonomy dial.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS goal (
  id                  TEXT PRIMARY KEY,
  intent              TEXT NOT NULL,
  success_criteria    TEXT NOT NULL,
  constraints         TEXT NOT NULL DEFAULT '[]',
  horizon             INTEGER,
  review_cadence      TEXT NOT NULL DEFAULT 'weekly',
  budget_json         TEXT NOT NULL,
  autonomy_json       TEXT NOT NULL,
  interruption_budget INTEGER NOT NULL DEFAULT 3,
  status              TEXT NOT NULL CHECK (status IN ('active','dormant','achieved','abandoned')),
  spent_usd_today     REAL NOT NULL DEFAULT 0.0,
  interruptions_today INTEGER NOT NULL DEFAULT 0,
  created_seq         INTEGER NOT NULL REFERENCES ledger(seq)
) STRICT;
