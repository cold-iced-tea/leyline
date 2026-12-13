-- Index symbol bodies separately so header/name/signature/doc hits always rank above body-only matches.
CREATE TABLE node_bodies(node_id TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,body TEXT NOT NULL);
CREATE VIRTUAL TABLE nodes_body_fts USING fts5(node_id UNINDEXED,body,content='node_bodies',content_rowid='rowid',tokenize='unicode61 tokenchars ''_''');
CREATE TRIGGER add_body_fts AFTER INSERT ON node_bodies BEGIN
INSERT INTO nodes_body_fts(rowid,node_id,body) VALUES(new.rowid,new.node_id,new.body);
END;
CREATE TRIGGER del_body_fts AFTER DELETE ON node_bodies BEGIN
INSERT INTO nodes_body_fts(nodes_body_fts,rowid,node_id,body) VALUES('delete',old.rowid,old.node_id,old.body);
END;
CREATE TRIGGER upd_body_fts AFTER UPDATE ON node_bodies BEGIN
INSERT INTO nodes_body_fts(nodes_body_fts,rowid,node_id,body) VALUES('delete',old.rowid,old.node_id,old.body);
INSERT INTO nodes_body_fts(rowid,node_id,body) VALUES(new.rowid,new.node_id,new.body);
END;
UPDATE files SET ctime_ns=NULL;
PRAGMA user_version=3;
