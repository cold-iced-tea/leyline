CREATE TABLE files(file_path TEXT PRIMARY KEY,language TEXT NOT NULL CHECK(language IN ('rust','python')),mtime_ns INTEGER NOT NULL,sha256 TEXT NOT NULL,line_count INTEGER NOT NULL,last_indexed_at INTEGER NOT NULL);
CREATE TABLE nodes(id TEXT PRIMARY KEY,kind TEXT NOT NULL CHECK(kind IN ('file','module','class','struct','trait','function','method','type','interface','test')),name TEXT NOT NULL,file_path TEXT NOT NULL REFERENCES files ON DELETE CASCADE,start_line INTEGER NOT NULL,end_line INTEGER NOT NULL,signature TEXT,signature_hash TEXT NOT NULL,body_hash TEXT NOT NULL,doc_hash TEXT NOT NULL,quarantined INTEGER NOT NULL DEFAULT 0,is_test INTEGER NOT NULL DEFAULT 0,start_byte INTEGER NOT NULL,end_byte INTEGER NOT NULL);
CREATE INDEX idx_nodes_file ON nodes(file_path);
CREATE INDEX idx_nodes_name ON nodes(name);
CREATE TABLE identifier_scope_register(symbol_id TEXT NOT NULL REFERENCES nodes ON DELETE CASCADE,debruijn_slot TEXT NOT NULL,ident_name TEXT NOT NULL,PRIMARY KEY(symbol_id,debruijn_slot,ident_name));
CREATE TABLE edges(id INTEGER PRIMARY KEY AUTOINCREMENT,src_id TEXT NOT NULL REFERENCES nodes ON DELETE CASCADE,dst_id TEXT NOT NULL,kind TEXT NOT NULL CHECK(kind IN ('CONTAINS','IMPORTS','CALLS','INHERITS_OR_IMPLEMENTS','USES_TYPE','TESTS','CO_CHANGES_WITH')),src_file TEXT NOT NULL REFERENCES files ON DELETE CASCADE,confidence TEXT NOT NULL DEFAULT 'static_exact' CHECK(confidence IN ('static_exact','static_heuristic','git_cochange','dynamic_cov')),metadata_json TEXT);
CREATE INDEX idx_edges_src ON edges(src_id,kind);
CREATE INDEX idx_edges_dst ON edges(dst_id,kind);
CREATE INDEX idx_edges_src_file ON edges(src_file);
CREATE TABLE refs(src TEXT REFERENCES nodes ON DELETE CASCADE,target TEXT,kind TEXT,line INTEGER);
CREATE TABLE arches(a TEXT,b TEXT,weight INTEGER,PRIMARY KEY(a,b));
CREATE VIRTUAL TABLE nodes_fts USING fts5(id,name,signature,file_path,content='nodes',content_rowid='rowid',tokenize='unicode61 tokenchars ''_:''');
CREATE TRIGGER add_fts AFTER INSERT ON nodes BEGIN
INSERT INTO nodes_fts(rowid,id,name,signature,file_path) VALUES(new.rowid,new.id,new.name,new.signature,new.file_path);
END;
CREATE TRIGGER del_fts AFTER DELETE ON nodes BEGIN
INSERT INTO nodes_fts(nodes_fts,rowid,id,name,signature,file_path) VALUES('delete',old.rowid,old.id,old.name,old.signature,old.file_path);
END;
CREATE TABLE claim_anchors(claim_id TEXT PRIMARY KEY,run_id TEXT NOT NULL,symbol_id TEXT NOT NULL,tier TEXT NOT NULL CHECK(tier IN ('interface','impl','doc','ident')),bound_ident TEXT,anchored_sig_hash TEXT NOT NULL,anchored_body_hash TEXT NOT NULL,anchored_doc_hash TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN ('TRUE','FALSE','UNKNOWN','DIRTY_SUSPENDED')),updated_at INTEGER NOT NULL,verdict TEXT NOT NULL CHECK(verdict IN ('TRUE','FALSE')),CHECK(tier!='ident' OR bound_ident IS NOT NULL));
CREATE INDEX idx_claims_symbol ON claim_anchors(symbol_id,status);
CREATE TABLE query_frontier(id INTEGER PRIMARY KEY AUTOINCREMENT,task_id TEXT NOT NULL,symbol_id TEXT NOT NULL,query_type TEXT NOT NULL,query_norm TEXT NOT NULL,hit_count INTEGER NOT NULL DEFAULT 1,last_queried_at INTEGER NOT NULL,raw TEXT NOT NULL,UNIQUE(task_id,symbol_id,query_type,query_norm));
CREATE INDEX idx_frontier_task ON query_frontier(task_id,last_queried_at);
PRAGMA user_version=1;
