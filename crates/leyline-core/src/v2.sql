-- A checkout or editor can preserve mtime while changing the contents.
ALTER TABLE files ADD COLUMN ctime_ns INTEGER;
CREATE INDEX idx_refs_src ON refs(src);
CREATE TABLE visited(task_id TEXT, symbol_id TEXT, PRIMARY KEY(task_id,symbol_id));
PRAGMA user_version=2;
