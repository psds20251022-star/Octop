-- Schema v29: multi-user session/resource isolation.
-- SQLite applies this through idempotent ensure helpers in migrate.py.

ALTER TABLE threads ADD COLUMN title_turn_id TEXT;

ALTER TABLE thread_shares ADD COLUMN scope TEXT NOT NULL DEFAULT 'personal';
UPDATE thread_shares SET scope = 'project'
 WHERE thread_id IN (
   SELECT t.thread_id FROM threads t
   JOIN agents a ON a.agent_id = t.agent_id
   WHERE a.kind = 'project'
 );
UPDATE thread_shares SET scope = 'shared_expert'
 WHERE scope = 'personal'
   AND thread_id IN (SELECT thread_id FROM threads WHERE contributed = 1);

ALTER TABLE thread_messages ADD COLUMN turn_id TEXT NOT NULL DEFAULT '';
ALTER TABLE thread_messages ADD COLUMN resource_scope TEXT NOT NULL DEFAULT 'legacy';
CREATE INDEX IF NOT EXISTS idx_thread_messages_thread_turn
  ON thread_messages(thread_id, turn_id);

CREATE INDEX IF NOT EXISTS idx_threads_agent_user_active
  ON threads(agent_id, user_id, last_active DESC);

CREATE TABLE IF NOT EXISTS thread_turn_resources (
  thread_id      TEXT NOT NULL REFERENCES threads(thread_id) ON DELETE CASCADE,
  turn_id        TEXT NOT NULL,
  actor_user_id  INTEGER NOT NULL,
  layer          TEXT NOT NULL CHECK (layer IN ('none','project_default','personal','mixed')),
  has_personal   INTEGER NOT NULL DEFAULT 0,
  sources_json   TEXT NOT NULL DEFAULT '{}',
  created_at     INTEGER NOT NULL,
  PRIMARY KEY (thread_id, turn_id)
);
CREATE INDEX IF NOT EXISTS idx_turn_resources_thread_personal
  ON thread_turn_resources(thread_id, has_personal);

CREATE TABLE IF NOT EXISTS workspace_objects (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  agent_id          TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
  rel_path          TEXT NOT NULL,
  scope             TEXT NOT NULL CHECK (scope IN ('agent','project','user','thread')),
  scope_key         TEXT NOT NULL,
  owner_user_id     INTEGER,
  thread_id         TEXT REFERENCES threads(thread_id) ON DELETE CASCADE,
  kind              TEXT NOT NULL,
  source_turn_id    TEXT NOT NULL DEFAULT '',
  source_message_id TEXT NOT NULL DEFAULT '',
  created_at        INTEGER NOT NULL,
  updated_at        INTEGER NOT NULL,
  UNIQUE(agent_id, rel_path, scope_key)
);
CREATE INDEX IF NOT EXISTS idx_workspace_objects_agent_thread
  ON workspace_objects(agent_id, thread_id);
CREATE INDEX IF NOT EXISTS idx_workspace_objects_agent_owner
  ON workspace_objects(agent_id, owner_user_id, scope);

UPDATE _schema_version SET version = 29;
