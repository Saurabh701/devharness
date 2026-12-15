/**
 * Forward-only schema migrations. Never edit a released migration; add a new one.
 * No column in this schema may hold a credential, token or secret value.
 */
export interface Migration {
  version: number;
  sql: string;
}

export const MIGRATIONS: Migration[] = [
  {
    version: 1,
    sql: `
CREATE TABLE meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

-- Account registry lives in config.yaml; this table holds non-secret activity only.
CREATE TABLE account_activity (
  account_id         TEXT PRIMARY KEY,
  last_used_at       TEXT,
  last_status_at     TEXT,
  last_logged_in     INTEGER,
  last_auth_method   TEXT
);

CREATE TABLE projects (
  id                   TEXT PRIMARY KEY,
  path                 TEXT NOT NULL UNIQUE,
  preferred_account    TEXT,
  created_at           TEXT NOT NULL,
  last_activity_at     TEXT,
  settings_trust_hash  TEXT,
  settings_trusted_at  TEXT
);

CREATE TABLE worktrees (
  id          TEXT PRIMARY KEY,
  project_id  TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  name        TEXT NOT NULL,
  path        TEXT NOT NULL UNIQUE,
  branch      TEXT NOT NULL,
  base_ref    TEXT,
  created_at  TEXT NOT NULL,
  removed_at  TEXT,
  UNIQUE (project_id, name)
);

CREATE TABLE sessions (
  id                  TEXT PRIMARY KEY,
  project_id          TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  account_id          TEXT NOT NULL,
  provider            TEXT NOT NULL,
  kind                TEXT NOT NULL CHECK (kind IN ('new','resume','handoff')),
  native_session_id   TEXT,
  parent_session_id   TEXT,
  handoff_id          TEXT,
  worktree_id         TEXT,
  cwd                 TEXT NOT NULL,
  branch              TEXT,
  head_start          TEXT,
  head_end            TEXT,
  supervisor_pid      INTEGER,
  supervisor_started  TEXT,
  child_pid           INTEGER,
  child_started       TEXT,
  status              TEXT NOT NULL CHECK (status IN ('starting','running','paused','exited','failed','stopped','lost')),
  started_at          TEXT NOT NULL,
  ended_at            TEXT,
  exit_code           INTEGER,
  signal              TEXT,
  settings_isolated   INTEGER NOT NULL DEFAULT 0,
  context_primed      INTEGER NOT NULL DEFAULT 0,
  usage_limit_seen    INTEGER NOT NULL DEFAULT 0,
  executable          TEXT,
  executable_version  TEXT
);
CREATE INDEX sessions_status ON sessions(status);
CREATE INDEX sessions_project ON sessions(project_id);

CREATE TABLE handoffs (
  id               TEXT PRIMARY KEY,
  project_id       TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  from_session_id  TEXT,
  from_account_id  TEXT,
  path             TEXT NOT NULL,
  sha256           TEXT NOT NULL,
  created_at       TEXT NOT NULL
);

CREATE TABLE handoff_applications (
  id               TEXT PRIMARY KEY,
  handoff_id       TEXT NOT NULL REFERENCES handoffs(id) ON DELETE CASCADE,
  session_id       TEXT,
  account_id       TEXT NOT NULL,
  sha256_at_apply  TEXT NOT NULL,
  edited           INTEGER NOT NULL,
  applied_at       TEXT NOT NULL
);

CREATE TABLE context_files (
  project_id  TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  name        TEXT NOT NULL,
  sha256      TEXT NOT NULL,
  updated_at  TEXT NOT NULL,
  PRIMARY KEY (project_id, name)
);

-- Hash-chained mirror of logs/audit.jsonl.
CREATE TABLE audit_events (
  seq        INTEGER PRIMARY KEY,
  ts         TEXT NOT NULL,
  event      TEXT NOT NULL,
  data_json  TEXT NOT NULL,
  prev_hash  TEXT NOT NULL,
  hash       TEXT NOT NULL
);

CREATE TABLE security_events (
  id            TEXT PRIMARY KEY,
  ts            TEXT NOT NULL,
  severity      TEXT NOT NULL CHECK (severity IN ('info','low','medium','high','critical')),
  type          TEXT NOT NULL,
  summary       TEXT NOT NULL,
  details_json  TEXT NOT NULL,
  project_id    TEXT,
  session_id    TEXT,
  account_id    TEXT,
  evidence_dir  TEXT,
  status        TEXT NOT NULL CHECK (status IN ('open','acknowledged')),
  is_test       INTEGER NOT NULL DEFAULT 0,
  acknowledged_at TEXT,
  resolution    TEXT
);
CREATE INDEX security_events_status ON security_events(status);

CREATE TABLE canaries (
  id          TEXT PRIMARY KEY,
  path        TEXT NOT NULL UNIQUE,
  marker      TEXT NOT NULL,
  baseline    TEXT NOT NULL,
  created_at  TEXT NOT NULL
);
`,
  },
  {
    // Context files that already existed when DevHarness first saw a project
    // came with the repository; they are reported as such until edited through
    // DevHarness.
    version: 2,
    sql: `ALTER TABLE context_files ADD COLUMN origin TEXT NOT NULL DEFAULT 'devharness';`,
  },
];
