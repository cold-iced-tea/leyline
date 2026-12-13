use super::*;
use rusqlite::TransactionBehavior::Immediate;
use sha2::{Digest, Sha256};
use std::io::Read;
/// Current SQLite cache schema version supported by this build of Leyline.
pub const CURRENT_SCHEMA_VERSION: i64 = 3;
/// Hard cap on source file bytes read during `refresh()` indexing to prevent OOM on huge/sparse files.
pub const MAX_INDEX_FILE_BYTES: usize = 16 * 1024 * 1024;
/// Hard cap on the number of co-change arches accepted from a single Scry digest.
pub const MAX_SCRY_ARCHES: usize = 65_536;

pub struct Engine {
    pub(crate) db: Connection,
    pub(crate) root: PathBuf,
    rebuilt_from_schema: Option<i64>,
}
pub(crate) fn sha_bytes(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}
pub(crate) fn sha(s: &str) -> String {
    sha_bytes(s.as_bytes())
}

fn init_fresh_schema(tx: &rusqlite::Transaction<'_>, root: &Path) -> Result<()> {
    tx.execute_batch(include_str!("schema.sql"))?;
    tx.execute("CREATE TABLE project(root TEXT PRIMARY KEY)", [])?;
    tx.execute(
        "INSERT INTO project VALUES(?)",
        [root.to_str().context("non UTF-8 root")?],
    )?;
    tx.execute_batch(include_str!("v2.sql"))?;
    tx.execute_batch(include_str!("v3.sql"))?;
    Ok(())
}

fn ensure_safe_sqlite_paths(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        let mut walk = PathBuf::new();
        for comp in parent.components() {
            match comp {
                std::path::Component::RootDir => walk.push(comp.as_os_str()),
                std::path::Component::Prefix(p) => walk.push(p.as_os_str()),
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => walk.push(comp.as_os_str()),
                std::path::Component::Normal(part) => {
                    walk.push(part);
                    match fs::symlink_metadata(&walk) {
                        Ok(meta) => {
                            ensure!(
                                !meta.file_type().is_symlink(),
                                "refusing to open SQLite database beneath symlinked directory {}",
                                walk.display()
                            );
                            ensure!(
                                meta.file_type().is_dir(),
                                "refusing to open SQLite database beneath non-directory {}",
                                walk.display()
                            );
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!("inspecting SQLite ancestor directory {}", walk.display())
                            });
                        }
                    }
                }
            }
        }
    }
    for suffix in ["", "-wal", "-shm"] {
        let mut os = path.as_os_str().to_os_string();
        os.push(suffix);
        let candidate = PathBuf::from(os);
        match fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                ensure!(
                    !meta.file_type().is_symlink(),
                    "refusing to open symlinked SQLite file {}",
                    candidate.display()
                );
                ensure!(
                    meta.file_type().is_file(),
                    "refusing to open non-regular SQLite path {}",
                    candidate.display()
                );
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("inspecting SQLite path {}", candidate.display()));
            }
        }
    }
    Ok(())
}

/// Inspect an existing non-empty SQLite database in read-only mode BEFORE opening read-write
/// or issuing mutating PRAGMAs (such as `PRAGMA journal_mode=WAL`), so foreign or other-project
/// databases remain byte-for-byte untouched on disk.
fn preflight_verify_existing_db(root: &Path, path: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(e).with_context(|| format!("inspecting SQLite path {}", path.display()));
        }
    };
    if meta.len() == 0 {
        return Ok(());
    }
    let ro = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    ro.busy_timeout(std::time::Duration::from_secs(30))?;
    retry_sqlite_busy(|| {
        let version: i64 = ro.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version == 0 {
            let existing_objects: i64 = ro.query_row(
                "SELECT count(*) FROM sqlite_master WHERE type IN ('table', 'index', 'trigger', 'view')",
                [],
                |r| r.get(0),
            )?;
            ensure!(
                existing_objects == 0,
                "refusing to initialize non-empty foreign database at {}",
                path.display()
            );
            return Ok(());
        }
        let existing_root: String = ro
            .query_row("SELECT root FROM project", [], |r| r.get::<_, String>(0))
            .context(
                "refusing to open unrecognized database without a valid leyline project table",
            )?;
        ensure!(
            Path::new(&existing_root) == root,
            "database belongs to another project"
        );
        Ok(())
    })
}

fn drop_all_user_objects(tx: &Connection) -> Result<()> {
    let mut stmt = tx.prepare(
        "SELECT type, name FROM sqlite_master WHERE type IN ('trigger', 'view', 'table') AND name NOT LIKE 'sqlite_%'",
    )?;
    let objects: Vec<(String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(stmt);
    for kind in ["trigger", "view", "table"] {
        let sql_kind = match kind {
            "trigger" => "TRIGGER",
            "view" => "VIEW",
            _ => "TABLE",
        };
        for (obj_type, name) in &objects {
            if obj_type == kind {
                let escaped = name.replace('"', "\"\"");
                tx.execute(&format!("DROP {sql_kind} IF EXISTS \"{escaped}\""), [])?;
            }
        }
    }
    Ok(())
}

fn system_time_to_unix_nanos(t: std::time::SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_nanos()).unwrap_or(i64::MAX),
        Err(e) => {
            let neg = i128::try_from(e.duration().as_nanos()).unwrap_or(i128::MAX);
            i64::try_from(-neg).unwrap_or(i64::MIN)
        }
    }
}

fn is_sqlite_busy_or_locked(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<rusqlite::Error>(),
            Some(rusqlite::Error::SqliteFailure(e, _))
                if matches!(
                    e.code,
                    rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                )
        )
    })
}

pub(crate) fn retry_sqlite_busy<T, F>(mut f: F) -> Result<T>
where
    F: FnMut() -> Result<T>,
{
    const MAX_RETRIES: u32 = 64;
    let mut backoff_ms = 5u64;
    for attempt in 0..=MAX_RETRIES {
        match f() {
            Ok(v) => return Ok(v),
            Err(err) if attempt < MAX_RETRIES && is_sqlite_busy_or_locked(&err) => {
                // Deterministic lightweight jitter mixed with attempt + thread id to break lockstep retries.
                let tid = format!("{:?}", std::thread::current().id());
                let jitter = tid.bytes().fold(attempt as u64, |acc, b| {
                    acc.wrapping_mul(31).wrapping_add(u64::from(b))
                }) % 17;
                std::thread::sleep(std::time::Duration::from_millis(backoff_ms + jitter));
                backoff_ms = (backoff_ms.saturating_mul(2)).min(250);
            }
            Err(err) => return Err(err),
        }
    }
    unreachable!("retry loop always returns on final attempt")
}

impl Engine {
    pub fn open(root: &Path, path: &Path) -> Result<Self> {
        let root = root.canonicalize()?;
        ensure!(root.is_dir(), "invalid root");
        ensure_safe_sqlite_paths(path)?;
        preflight_verify_existing_db(&root, path)?;
        let is_new_file = !path.exists();
        let mut db = Connection::open(path)?;
        db.busy_timeout(std::time::Duration::from_secs(30))?;
        if is_new_file {
            let _ = db.execute_batch("PRAGMA page_size=16384;");
        }
        retry_sqlite_busy(|| {
            db.execute_batch(if is_new_file {
                "PRAGMA busy_timeout=30000; PRAGMA journal_mode=WAL; PRAGMA synchronous=OFF; PRAGMA wal_autocheckpoint=16000; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-64000; PRAGMA mmap_size=67108864; PRAGMA foreign_keys=OFF;"
            } else {
                "PRAGMA busy_timeout=30000; PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA wal_autocheckpoint=16000; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-64000; PRAGMA mmap_size=67108864; PRAGMA foreign_keys=OFF;"
            })?;
            Ok(())
        })?;
        // Fast path: if the DB is already initialized at CURRENT_SCHEMA_VERSION for this root,
        // avoid acquiring an IMMEDIATE write lock just to open the handle.
        let fast_check: Option<String> = retry_sqlite_busy(|| {
            let fast_ver: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
            if fast_ver == CURRENT_SCHEMA_VERSION {
                match db.query_row("SELECT root FROM project", [], |r| r.get::<_, String>(0)) {
                    Ok(existing_root) => Ok(Some(existing_root)),
                    Err(rusqlite::Error::SqliteFailure(e, _))
                        if matches!(
                            e.code,
                            rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                        ) =>
                    {
                        Err(anyhow::Error::new(rusqlite::Error::SqliteFailure(e, None)))
                    }
                    Err(_) => Ok(None),
                }
            } else {
                Ok(None)
            }
        })?;
        if let Some(existing_root) = fast_check {
            ensure!(
                Path::new(&existing_root) == root,
                "database belongs to another project"
            );
            retry_sqlite_busy(|| {
                db.execute_batch("PRAGMA foreign_keys=ON;")?;
                Ok(())
            })?;
            return Ok(Self {
                db,
                root,
                rebuilt_from_schema: None,
            });
        }
        let rebuilt_from_schema = retry_sqlite_busy(|| {
            let tx = db.transaction_with_behavior(Immediate)?;
            let version = tx.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?;

            if version == 0 {
                let existing_objects: i64 = tx.query_row(
                    "SELECT count(*) FROM sqlite_master WHERE type IN ('table', 'index', 'trigger', 'view')",
                    [],
                    |r| r.get(0),
                )?;
                ensure!(
                    existing_objects == 0,
                    "refusing to initialize non-empty foreign database at {}",
                    path.display()
                );
                init_fresh_schema(&tx, &root)?;
                tx.commit()?;
                return Ok(None);
            }

            if !(1..=CURRENT_SCHEMA_VERSION).contains(&version) {
                // Threat 5 / Track D3 guard: if the cache DB was written by an incompatible schema
                // version, require a valid leyline `project` table belonging to this root before
                // rebuilding in-place under the active IMMEDIATE transaction lock.
                let existing_root: String = tx
                    .query_row("SELECT root FROM project", [], |r| r.get::<_, String>(0))
                    .context(
                        "refusing to rebuild unrecognized database without a valid leyline project table",
                    )?;
                ensure!(
                    Path::new(&existing_root) == root,
                    "database belongs to another project"
                );
                eprintln!(
                    "leyline: cache schema version mismatch (found {version}, expected {CURRENT_SCHEMA_VERSION}); rebuilding cache at {} (prior anchored claims invalidated; claim-check remains fail-closed)",
                    path.display()
                );
                drop_all_user_objects(&tx)?;
                init_fresh_schema(&tx, &root)?;
                tx.commit()?;
                return Ok(Some(version));
            }

            ensure!(
                Path::new(
                    &tx.query_row("SELECT root FROM project", [], |r| r.get::<_, String>(0))?
                ) == root,
                "database belongs to another project"
            );
            if version == 1 {
                tx.execute_batch(include_str!("v2.sql"))?;
            }
            if version < 3 {
                tx.execute_batch(include_str!("v3.sql"))?;
            }
            tx.commit()?;
            Ok(None)
        })?;
        retry_sqlite_busy(|| {
            db.execute_batch(if is_new_file {
                "PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;"
            } else {
                "PRAGMA foreign_keys=ON;"
            })?;
            Ok(())
        })?;
        Ok(Self {
            db,
            root,
            rebuilt_from_schema,
        })
    }

    /// Returns `Some(previous_version)` if opening the cache triggered a schema-mismatch rebuild.
    pub fn rebuilt_from_schema(&self) -> Option<i64> {
        self.rebuilt_from_schema
    }

    pub(crate) fn quarantined_count(&self) -> Result<u64> {
        retry_sqlite_busy(|| {
            let count: i64 = self.db.query_row(
                "SELECT count(*) FROM nodes WHERE quarantined != 0",
                [],
                |r| r.get(0),
            )?;
            Ok(count.max(0) as u64)
        })
    }
    pub fn run(&mut self, tool: &str, args: &V) -> Result<V> {
        retry_sqlite_busy(|| {
            // On a verified-empty cold DB, temporarily disable foreign-key checks and bypass
            // double-writing 50+ MB through WAL + close-time checkpoint by writing directly to
            // the main DB file under an in-memory rollback journal, then restoring WAL + NORMAL + FK.
            // If another connection is concurrently attached, SQLite keeps WAL safely.
            let mut cold_bulk = tool != "ingest-scry"
                && self
                    .db
                    .query_row("SELECT NOT EXISTS(SELECT 1 FROM files LIMIT 1)", [], |r| {
                        r.get::<_, bool>(0)
                    })
                    .unwrap_or(false);
            let mut switched_journal = false;
            if cold_bulk {
                // Keep PRAGMA foreign_keys=ON at all times so concurrent writers can never
                // execute cascade deletes with foreign keys disabled. Only relax synchronous
                // and journal_mode for verified single-writer cold bulk indexing, and re-verify
                // emptiness inside the Immediate transaction lock below before mutating.
                self.db.execute_batch("PRAGMA synchronous=OFF;")?;
                let _ = self.db.execute_batch("PRAGMA busy_timeout=0;");
                switched_journal = self
                    .db
                    .query_row("PRAGMA journal_mode=MEMORY", [], |r| r.get::<_, String>(0))
                    .is_ok_and(|m| m.eq_ignore_ascii_case("memory"));
                self.db.execute_batch("PRAGMA busy_timeout=30000;")?;
            }
            let res = (|| -> Result<V> {
                let tx = loop {
                    let tx = self.db.transaction_with_behavior(Immediate)?;
                    if cold_bulk {
                        let still_cold: bool = tx.query_row(
                            "SELECT NOT EXISTS(SELECT 1 FROM files LIMIT 1)",
                            [],
                            |r| r.get(0),
                        )?;
                        if !still_cold {
                            // Another writer populated the DB while we waited for Immediate.
                            // Drop tx without mutating, restore WAL + NORMAL, and re-acquire.
                            drop(tx);
                            if switched_journal {
                                let _ = self.db.execute_batch("PRAGMA journal_mode=WAL;");
                                switched_journal = false;
                            }
                            self.db.execute_batch("PRAGMA synchronous=NORMAL;")?;
                            cold_bulk = false;
                            continue;
                        }
                    }
                    break tx;
                };
                let task = args["task_id"].as_str().unwrap_or("cli");
                let (changed, is_cold, cold_processed) = refresh(&tx, &self.root)?;
                let updated = changed.files.len();
                if tool == "ingest-scry" {
                    ingest(&tx, args)?;
                }
                if updated > 0 || tool == "ingest-scry" {
                    if is_cold && tool != "ingest-scry" && !cold_processed.is_empty() {
                        link_cold(&tx, &cold_processed)?;
                    } else {
                        link(&tx, &changed, is_cold && tool != "ingest-scry")?;
                    }
                }
                if is_cold && updated > 0 {
                    tx.execute_batch(
                        "CREATE INDEX IF NOT EXISTS idx_nodes_file ON nodes(file_path);
                         CREATE INDEX IF NOT EXISTS idx_nodes_name ON nodes(name);
                         CREATE INDEX IF NOT EXISTS idx_refs_src ON refs(src);
                         CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(src_id,kind);
                         CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst_id,kind);
                         CREATE INDEX IF NOT EXISTS idx_edges_src_file ON edges(src_file);
                         INSERT INTO nodes_fts(nodes_fts) VALUES('rebuild');
                         INSERT INTO nodes_body_fts(nodes_body_fts) VALUES('rebuild');
                         CREATE TRIGGER IF NOT EXISTS add_fts AFTER INSERT ON nodes BEGIN
                             INSERT INTO nodes_fts(rowid,id,name,signature,file_path) VALUES(new.rowid,new.id,new.name,new.signature,new.file_path);
                         END;
                         CREATE TRIGGER IF NOT EXISTS add_body_fts AFTER INSERT ON node_bodies BEGIN
                             INSERT INTO nodes_body_fts(rowid,node_id,body) VALUES(new.rowid,new.node_id,new.body);
                         END;",
                    )?;
                }
                let invalid = query::sweep(&tx, args["finalize"].as_bool() == Some(true))?;
                let dirty = tx
                    .prepare_cached("SELECT id FROM nodes WHERE quarantined ORDER BY id")?
                    .query_map([], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let mut result = match tool {
                    "index" | "ingest-scry" => {
                        let count = |table: &str| {
                            tx.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| {
                                r.get::<_, i64>(0)
                            })
                        };
                        json!({"status":"ok","files":count("files")?,"nodes":count("nodes")?,"edges":count("edges")?})
                    }
                    "find" => query::find(&tx, &self.root, args)?,
                    "read" => query::read(
                        &tx,
                        &self.root,
                        required(args, "symbol_id")?,
                        args["include_imports"] == true,
                    )?,
                    "deps" => query::deps(&tx, args)?,
                    "claim-check" => query::claims(&tx, args, task)?,
                    "graph-check" => graph::check(&tx, &self.root, args)?,
                    _ => anyhow::bail!("unknown tool"),
                };
                let signal = if matches!(tool, "index" | "ingest-scry" | "graph-check") {
                    json!({"action":"ok","hit_count":0,"repeated_exact":false,"near_duplicate_score":0.0})
                } else {
                    query::frontier(&tx, task, tool, args, &result)?
                };
                result["_meta"] = json!({"task_id":task,"indexed_files_updated":updated,"invalidated_claims":invalid,"quarantined_symbols":dirty,"loop_signal":signal});
                tx.commit()?;
                Ok(result)
            })();
            if cold_bulk {
                if switched_journal {
                    let _ = self.db.execute_batch("PRAGMA journal_mode=WAL;");
                }
                let _ = self
                    .db
                    .execute_batch("PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;");
            }
            res
        })
    }
}
#[derive(Default)]
struct Changed {
    files: HashSet<String>,
    names: HashSet<String>,
}
impl Changed {
    fn definitions(&mut self, db: &Connection, path: &str) -> Result<()> {
        self.files.insert(path.into());
        let mut stmt =
            db.prepare_cached("SELECT name FROM nodes WHERE file_path=? AND kind!='file'")?;
        for name in stmt.query_map([path], |r| r.get::<_, String>(0))? {
            self.names.insert(name?);
        }
        Ok(())
    }
}
fn is_ignored_build_dir(e: &ignore::DirEntry) -> bool {
    if !e.file_type().is_some_and(|t| t.is_dir()) {
        return false;
    }
    match e.file_name().to_str() {
        Some("target") => {
            e.depth() == 1
                || e.path()
                    .parent()
                    .is_some_and(|p| p.join("Cargo.toml").is_file())
                || e.path().join("CACHEDIR.TAG").is_file()
        }
        Some("node_modules") => {
            e.depth() == 1
                || e.path()
                    .parent()
                    .is_some_and(|p| p.join("package.json").is_file())
        }
        Some("venv") => e.depth() == 1 || e.path().join("pyvenv.cfg").is_file(),
        Some("__pycache__") => true,
        _ => false,
    }
}

fn quarantine_indexed_file(
    db: &Connection,
    changed: &mut Changed,
    path: &str,
    rust: bool,
    time: i64,
    hash: &str,
    ctime: i64,
) -> Result<()> {
    db.execute(
        "INSERT INTO files VALUES(?,?,?,?,?,?,?) ON CONFLICT(file_path) DO UPDATE SET mtime_ns=excluded.mtime_ns,sha256=excluded.sha256,line_count=excluded.line_count,last_indexed_at=excluded.last_indexed_at,ctime_ns=excluded.ctime_ns",
        params![
            path,
            if rust { "rust" } else { "python" },
            time,
            hash,
            0usize,
            now(),
            ctime
        ],
    )?;
    changed.definitions(db, path)?;
    db.execute(
        "DELETE FROM refs WHERE src IN (SELECT id FROM nodes WHERE file_path=?)",
        [path],
    )?;
    db.execute(
        "DELETE FROM node_bodies WHERE node_id IN (SELECT id FROM nodes WHERE file_path=?)",
        [path],
    )?;
    db.execute(
        "DELETE FROM identifier_scope_register WHERE symbol_id IN (SELECT id FROM nodes WHERE file_path=?)",
        [path],
    )?;
    db.execute("DELETE FROM edges WHERE src_file=?", [path])?;
    db.execute(
        "UPDATE nodes SET quarantined=1, signature_hash='', body_hash='', doc_hash='' WHERE file_path=?",
        [path],
    )?;
    let name = path.rsplit('/').next().unwrap_or(path);
    db.execute(
        "INSERT OR IGNORE INTO nodes VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        params![
            path, "file", name, path, 1usize, 1usize, "", "", "", "", true, false, 0usize, 0usize
        ],
    )?;
    changed.definitions(db, path)?;
    Ok(())
}

struct PendingFile {
    full_path: PathBuf,
    rel_path: String,
    rust: bool,
    time: i64,
    ctime: i64,
    meta_len: u64,
    prev: Option<(i64, String, Option<i64>)>,
}

enum ProcessedFile {
    UnchangedContent {
        rel_path: String,
        time: i64,
        ctime: i64,
    },
    Quarantined {
        rel_path: String,
        rust: bool,
        time: i64,
        hash: String,
        ctime: i64,
    },
    Parsed {
        rel_path: String,
        rust: bool,
        time: i64,
        hash: String,
        line_count: usize,
        ctime: i64,
        has_existing: bool,
        extracted: parse::ExtractedFile,
    },
}

enum OpenRegularOutcome {
    File(fs::File),
    NonRegular,
}

fn open_regular_nofollow(path: &Path) -> std::io::Result<OpenRegularOutcome> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;

        #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
        const O_NOFOLLOW: i32 = 0o400000;
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        const O_NOFOLLOW: i32 = 0o100000;
        #[cfg(target_os = "linux")]
        const O_NONBLOCK: i32 = 0o4000;
        #[cfg(target_os = "linux")]
        const ELOOP_ERRNO: i32 = 40;

        #[cfg(target_os = "macos")]
        const O_NOFOLLOW: i32 = 0x0100;
        #[cfg(target_os = "macos")]
        const O_NONBLOCK: i32 = 0x0004;
        #[cfg(target_os = "macos")]
        const ELOOP_ERRNO: i32 = 62;

        match fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK)
            .open(path)
        {
            Ok(f) => f,
            Err(e) if e.raw_os_error() == Some(ELOOP_ERRNO) => {
                return Ok(OpenRegularOutcome::NonRegular);
            }
            Err(e) => return Err(e),
        }
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let file = {
        if fs::symlink_metadata(path)?.file_type().is_symlink() {
            return Ok(OpenRegularOutcome::NonRegular);
        }
        fs::File::open(path)?
    };
    if !file.metadata()?.file_type().is_file() {
        return Ok(OpenRegularOutcome::NonRegular);
    }
    Ok(OpenRegularOutcome::File(file))
}

fn process_pending_file(parsers: &mut parse::Parsers, item: &PendingFile) -> Result<ProcessedFile> {
    let cap = (item.meta_len as usize)
        .min(MAX_INDEX_FILE_BYTES)
        .saturating_add(1);
    let mut raw = Vec::with_capacity(cap);
    let file =
        match open_regular_nofollow(&item.full_path).with_context(|| item.rel_path.clone())? {
            OpenRegularOutcome::File(f) => f,
            OpenRegularOutcome::NonRegular => {
                return Ok(ProcessedFile::Quarantined {
                    rel_path: item.rel_path.clone(),
                    rust: item.rust,
                    time: item.time,
                    hash: format!("nonregular:{}", item.time),
                    ctime: item.ctime,
                });
            }
        };
    file.take(MAX_INDEX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .with_context(|| item.rel_path.clone())?;
    if raw.len() > MAX_INDEX_FILE_BYTES {
        // Isolate oversized source files by quarantining only the offending file
        // without reading unbounded bytes into memory.
        let hash = format!("oversized:{}:{}", item.meta_len, sha_bytes(&raw));
        if item
            .prev
            .as_ref()
            .is_some_and(|(_, h, c)| c.is_some() && *h == hash)
        {
            return Ok(ProcessedFile::UnchangedContent {
                rel_path: item.rel_path.clone(),
                time: item.time,
                ctime: item.ctime,
            });
        }
        return Ok(ProcessedFile::Quarantined {
            rel_path: item.rel_path.clone(),
            rust: item.rust,
            time: item.time,
            hash,
            ctime: item.ctime,
        });
    }
    let hash = sha_bytes(&raw);
    if item
        .prev
        .as_ref()
        .is_some_and(|(_, h, c)| c.is_some() && *h == hash)
    {
        return Ok(ProcessedFile::UnchangedContent {
            rel_path: item.rel_path.clone(),
            time: item.time,
            ctime: item.ctime,
        });
    }
    match String::from_utf8(raw) {
        Ok(s) => {
            let line_count = s.lines().count();
            let extracted = parse::extract_file(parsers, &item.rel_path, &s, item.rust)
                .with_context(|| item.rel_path.clone())?;
            Ok(ProcessedFile::Parsed {
                rel_path: item.rel_path.clone(),
                rust: item.rust,
                time: item.time,
                hash,
                line_count,
                ctime: item.ctime,
                has_existing: item.prev.is_some(),
                extracted,
            })
        }
        Err(_) => {
            // Isolate non-UTF-8 source files by quarantining only the offending file
            // instead of aborting indexing for the entire repository.
            Ok(ProcessedFile::Quarantined {
                rel_path: item.rel_path.clone(),
                rust: item.rust,
                time: item.time,
                hash,
                ctime: item.ctime,
            })
        }
    }
}

fn refresh(db: &Connection, root: &Path) -> Result<(Changed, bool, Vec<ProcessedFile>)> {
    let mut old = db
        .prepare_cached("SELECT file_path,mtime_ns,sha256,ctime_ns FROM files")?
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                (
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                ),
            ))
        })?
        .collect::<rusqlite::Result<HashMap<_, _>>>()?;
    let is_cold = old.is_empty();
    let mut pending = Vec::new();
    for entry in ignore::WalkBuilder::new(root)
        .require_git(false)
        .filter_entry(|e| !is_ignored_build_dir(e))
        .build()
    {
        let entry = entry?;
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let p = entry.path();
        let rust = match p.extension().and_then(|e| e.to_str()) {
            Some("rs") => true,
            Some("py") => false,
            _ => continue,
        };
        let Some(path) = p.strip_prefix(root)?.to_str() else {
            continue;
        };
        let metadata = entry.metadata()?;
        #[cfg(unix)]
        let ctime = {
            use std::os::unix::fs::MetadataExt;
            metadata
                .ctime()
                .saturating_mul(1_000_000_000)
                .saturating_add(metadata.ctime_nsec())
        };
        #[cfg(not(unix))]
        let ctime = 0i64;
        let time = system_time_to_unix_nanos(metadata.modified()?);
        let prev = old.remove(path);
        if prev
            .as_ref()
            .is_some_and(|(m, _, c)| *m == time && *c == Some(ctime))
        {
            continue;
        }
        pending.push(PendingFile {
            full_path: p.to_path_buf(),
            rel_path: path.to_owned(),
            rust,
            time,
            ctime,
            meta_len: metadata.len(),
            prev,
        });
    }

    pending.sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let mut changed = Changed::default();
    let indexed_at = now();
    let mut unwrapped: Vec<ProcessedFile> = if is_cold {
        Vec::with_capacity(pending.len())
    } else {
        Vec::new()
    };

    let apply_item = |db: &Connection, changed: &mut Changed, item: &ProcessedFile| -> Result<()> {
        match item {
            ProcessedFile::UnchangedContent {
                rel_path,
                time,
                ctime,
            } => {
                db.prepare_cached("UPDATE files SET mtime_ns=?,ctime_ns=? WHERE file_path=?")?
                    .execute(params![time, ctime, rel_path])?;
            }
            ProcessedFile::Quarantined {
                rel_path,
                rust,
                time,
                hash,
                ctime,
            } => {
                quarantine_indexed_file(db, changed, rel_path, *rust, *time, hash, *ctime)?;
            }
            ProcessedFile::Parsed {
                rel_path,
                rust,
                time,
                hash,
                line_count,
                ctime,
                has_existing,
                extracted,
            } => {
                db.prepare_cached("INSERT INTO files VALUES(?,?,?,?,?,?,?) ON CONFLICT(file_path) DO UPDATE SET mtime_ns=excluded.mtime_ns,sha256=excluded.sha256,line_count=excluded.line_count,last_indexed_at=excluded.last_indexed_at,ctime_ns=excluded.ctime_ns")?
                    .execute(params![rel_path, if *rust { "rust" } else { "python" }, time, hash, line_count, indexed_at, ctime])?;
                if *has_existing {
                    changed.definitions(db, rel_path)?;
                } else {
                    changed.files.insert(rel_path.clone());
                }
                parse::apply_extracted(db, rel_path, extracted, *has_existing)
                    .with_context(|| rel_path.clone())?;
                if *has_existing {
                    changed.definitions(db, rel_path)?;
                } else if !is_cold {
                    for n in &extracted.nodes {
                        if n.kind != "file" {
                            changed.names.insert(n.name.clone());
                        }
                    }
                }
            }
        }
        Ok(())
    };

    if is_cold && !pending.is_empty() {
        db.execute_batch(
            "DROP TRIGGER IF EXISTS add_fts;
             DROP TRIGGER IF EXISTS add_body_fts;
             DROP INDEX IF EXISTS idx_nodes_file;
             DROP INDEX IF EXISTS idx_nodes_name;
             DROP INDEX IF EXISTS idx_refs_src;
             DROP INDEX IF EXISTS idx_edges_src;
             DROP INDEX IF EXISTS idx_edges_dst;
             DROP INDEX IF EXISTS idx_edges_src_file;",
        )?;
    }

    if pending.len() >= 4 {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let workers = std::thread::available_parallelism()
            .map_or(1, |n| n.get())
            .min(16)
            .min(pending.len());
        let next_idx = AtomicUsize::new(0);
        let (tx, rx) = std::sync::mpsc::channel::<(usize, Result<ProcessedFile>)>();
        let mut ready: Vec<Option<ProcessedFile>> = (0..pending.len()).map(|_| None).collect();
        let mut next_apply = 0usize;
        let mut first_err: Option<anyhow::Error> = None;

        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let next_ref = &next_idx;
                let pending_ref = &pending;
                let tx_w = tx.clone();
                handles.push(scope.spawn(move || {
                    let mut parsers = parse::Parsers::new();
                    loop {
                        let orig_idx = next_ref.fetch_add(1, Ordering::Relaxed);
                        if orig_idx >= pending_ref.len() {
                            break;
                        }
                        let res = process_pending_file(&mut parsers, &pending_ref[orig_idx]);
                        if tx_w.send((orig_idx, res)).is_err() {
                            break;
                        }
                    }
                }));
            }
            drop(tx);
            for (orig_idx, res) in rx {
                if first_err.is_some() {
                    continue;
                }
                match res {
                    Ok(item) => {
                        ready[orig_idx] = Some(item);
                        while next_apply < ready.len() {
                            let Some(item) = ready[next_apply].take() else {
                                break;
                            };
                            if let Err(e) = apply_item(db, &mut changed, &item) {
                                first_err = Some(e);
                                break;
                            }
                            if is_cold {
                                unwrapped.push(item);
                            }
                            next_apply += 1;
                        }
                    }
                    Err(e) => {
                        first_err = Some(e);
                    }
                }
            }
            for h in handles {
                if let Err(payload) = h.join() {
                    std::panic::resume_unwind(payload);
                }
            }
        });
        if let Some(e) = first_err {
            return Err(e);
        }
    } else {
        let mut parsers = parse::Parsers::new();
        for item in &pending {
            let proc_item = process_pending_file(&mut parsers, item)?;
            apply_item(db, &mut changed, &proc_item)?;
            if is_cold {
                unwrapped.push(proc_item);
            }
        }
    }
    for path in old.keys() {
        changed.definitions(db, path)?;
        db.execute("DELETE FROM files WHERE file_path=?", [path])?;
    }
    Ok((
        changed,
        is_cold,
        if is_cold { unwrapped } else { Vec::new() },
    ))
}
fn validate_scry_endpoint(raw: &str) -> Result<String> {
    ensure!(
        !raw.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{00AD}'
                        | '\u{034F}'
                        | '\u{061C}'
                        | '\u{115F}'..='\u{1160}'
                        | '\u{180B}'..='\u{180E}'
                        | '\u{200B}'..='\u{200F}'
                        | '\u{2028}'..='\u{202E}'
                        | '\u{2060}'..='\u{206F}'
                        | '\u{2800}'
                        | '\u{3164}'
                        | '\u{FE00}'..='\u{FE0F}'
                        | '\u{FEFF}'
                        | '\u{FFA0}'
                        | '\u{FFF9}'..='\u{FFFB}'
                        | '\u{E0000}'..='\u{E007F}'
                        | '\u{E0100}'..='\u{E01EF}'
                )
        }),
        "invalid scry endpoint `{raw}`: control, format, zero-width, and bidi characters are not allowed"
    );
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "invalid scry endpoint `{raw}`: empty");
    ensure!(
        trimmed == raw,
        "invalid scry endpoint `{raw}`: leading or trailing whitespace is not allowed"
    );
    if trimmed == "(root)" {
        return Ok(trimmed.to_owned());
    }
    let normalized = trimmed.replace('\\', "/");
    ensure!(
        !normalized.starts_with('/') && !Path::new(&normalized).is_absolute(),
        "invalid scry endpoint `{raw}`: absolute paths are not allowed"
    );
    if normalized.as_bytes().get(1) == Some(&b':') && normalized.as_bytes()[0].is_ascii_alphabetic()
    {
        anyhow::bail!("invalid scry endpoint `{raw}`: drive-prefixed paths are not allowed");
    }
    let mut parts = Vec::new();
    for seg in normalized.split('/') {
        ensure!(
            !seg.is_empty(),
            "invalid scry endpoint `{raw}`: empty path segments and trailing slashes are not allowed"
        );
        ensure!(
            seg != "..",
            "invalid scry endpoint `{raw}`: path traversal (`..`) is not allowed"
        );
        if seg == "." {
            continue;
        }
        parts.push(seg);
    }
    ensure!(
        !parts.is_empty(),
        "invalid scry endpoint `{raw}`: empty path after normalization"
    );
    Ok(parts.join("/"))
}
fn ingest(db: &Connection, v: &V) -> Result<()> {
    let d = v.get("data").unwrap_or(v);
    let arches = d["co_change_ghost_arches"]
        .as_array()
        .or_else(|| d["file_co_changes"].as_array())
        .context("expected Scry repo digest")?;
    let focused_arches = d["focused"]["file_co_changes"].as_array();
    let total_arches = arches.len() + focused_arches.map_or(0, Vec::len);
    ensure!(
        total_arches <= MAX_SCRY_ARCHES,
        "scry digest exceeds maximum arch count ({total_arches} > {MAX_SCRY_ARCHES})"
    );
    let mut validated: std::collections::BTreeMap<(String, String), u64> =
        std::collections::BTreeMap::new();
    for a in arches.iter().chain(focused_arches.into_iter().flatten()) {
        let endpoint_a = validate_scry_endpoint(required(a, "a")?)?;
        let endpoint_b = validate_scry_endpoint(required(a, "b")?)?;
        ensure!(
            endpoint_a != endpoint_b,
            "invalid scry arch: self-loop `{endpoint_a}` is not allowed"
        );
        let weight = a["co_commits"].as_u64().context("missing co_commits")?;
        ensure!(
            weight >= 1,
            "invalid scry arch `{endpoint_a}` <-> `{endpoint_b}`: co_commits must be >= 1"
        );
        let pair = if endpoint_a <= endpoint_b {
            (endpoint_a, endpoint_b)
        } else {
            (endpoint_b, endpoint_a)
        };
        let entry = validated.entry(pair).or_insert(0);
        *entry = (*entry).max(weight);
    }
    db.execute("DELETE FROM arches", [])?;
    for ((endpoint_a, endpoint_b), weight) in validated {
        db.execute(
            "INSERT OR REPLACE INTO arches VALUES(?,?,?)",
            params![endpoint_a, endpoint_b, weight],
        )?;
    }
    Ok(())
}
fn rust_crate_src_dir(path: &str) -> Option<&str> {
    if path.starts_with("src/") {
        return Some("src");
    }
    if let Some(pos) = path.rfind("/src/") {
        return Some(&path[..pos + 4]);
    }
    None
}

fn rust_super_module_dir(path: &str, hops: usize) -> Option<String> {
    if hops == 0 {
        return None;
    }
    let mut dir = path.rsplit_once('/').map(|(d, _)| d)?;
    let extra_pops = if path.ends_with("/mod.rs") {
        hops
    } else {
        hops - 1
    };
    for _ in 0..extra_pops {
        dir = dir.rsplit_once('/').map(|(d, _)| d)?;
    }
    Some(dir.to_owned())
}

fn candidate_file_matches_dir_module(cand_file: &str, dir: &str) -> bool {
    if dir.is_empty() {
        return cand_file == "lib.rs" || cand_file == "main.rs";
    }
    let matches_mod_or_file = cand_file
        .strip_prefix(dir)
        .is_some_and(|rest| rest == "/mod.rs" || rest == ".rs");
    if matches_mod_or_file {
        return true;
    }
    if dir == "src" || dir.ends_with("/src") {
        return cand_file
            .strip_prefix(dir)
            .is_some_and(|rest| rest == "/lib.rs" || rest == "/main.rs");
    }
    false
}

fn rust_enclosing_self_owners(src: &str) -> Option<(&str, &str)> {
    let (_, sym) = src.split_once(':')?;
    let (owner, _) = sym.rsplit_once("::")?;
    let base_path = owner.split_once(" as ").map_or(owner, |(ty, _)| ty);
    let type_name = base_path.rsplit("::").next().unwrap_or(base_path);
    if type_name.is_empty() {
        return None;
    }
    Some((owner, type_name))
}

fn candidate_matches_self_type(id: &str, owner: &str, type_name: &str, simple: &str) -> bool {
    let Some((_, cand_sym)) = id.split_once(':') else {
        return false;
    };
    let Some((cand_owner, cand_member)) = cand_sym.rsplit_once("::") else {
        return false;
    };
    if cand_member != simple {
        return false;
    }
    cand_owner == owner
        || cand_owner == type_name
        || cand_owner
            .strip_suffix(type_name)
            .is_some_and(|prefix| prefix.ends_with("::"))
}

struct RustReexport {
    reexport_file: String,
    reexport_dir: String,
    mod_name: String,
    target_stem: String,
    orig_name: String,
}

struct PyRelImport {
    target_stem: String,
    orig_name: String,
}

fn rust_anchored_path<'a>(path: &str, target: &'a str) -> Option<(String, &'a str)> {
    if let Some(rest) = target.strip_prefix("crate::") {
        if rest.is_empty() {
            return None;
        }
        let base = rust_crate_src_dir(path)?;
        return Some((base.to_owned(), rest));
    }
    if target.starts_with("super::") {
        let mut rest = target;
        let mut hops = 0usize;
        while let Some(next) = rest.strip_prefix("super::") {
            hops += 1;
            rest = next;
        }
        if rest.is_empty() {
            return None;
        }
        let base = rust_super_module_dir(path, hops)?;
        return Some((base, rest));
    }
    None
}

fn candidate_matches_anchored_rust_path(id: &str, base_dir: &str, rest: &str) -> bool {
    let Some((cand_file, cand_sym)) = id.split_once(':') else {
        return false;
    };
    if cand_sym == rest && candidate_file_matches_dir_module(cand_file, base_dir) {
        return true;
    }
    if let Some(prefix_with_sep) = rest.strip_suffix(cand_sym)
        && let Some(mod_prefix) = prefix_with_sep.strip_suffix("::")
        && !mod_prefix.is_empty()
    {
        let mod_path = mod_prefix.replace("::", "/");
        let full_dir = if base_dir.is_empty() {
            mod_path
        } else {
            format!("{base_dir}/{mod_path}")
        };
        return candidate_file_matches_dir_module(cand_file, &full_dir);
    }
    false
}

fn rust_reexport_matches_qualifier(
    re: &RustReexport,
    path: &str,
    has_sep: bool,
    mod_tail: Option<&str>,
    anchored: Option<&(String, &str)>,
    simple: &str,
) -> bool {
    if let Some((base_dir, rest)) = anchored {
        let qual_dir = if *rest == simple {
            base_dir.clone()
        } else if let Some((mod_prefix, _)) = rest.rsplit_once("::") {
            let mod_path = mod_prefix.replace("::", "/");
            if base_dir.is_empty() {
                mod_path
            } else {
                format!("{base_dir}/{mod_path}")
            }
        } else {
            return false;
        };
        return re.reexport_dir == qual_dir;
    }
    if has_sep {
        return mod_tail == Some(re.mod_name.as_str());
    }
    re.reexport_file == path
}

fn parse_alias_item(raw_item: &str) -> Option<(&str, &str)> {
    let item = raw_item.trim();
    if item.is_empty() || item == "*" || item == "self" {
        return None;
    }
    let mut parts = item.split_whitespace();
    let first = parts.next()?;
    match parts.next() {
        None => Some((first, first)),
        Some("as") => {
            let alias = parts.next()?;
            if parts.next().is_none() && !first.is_empty() && !alias.is_empty() {
                Some((first, alias))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn strip_rust_comments(input: &str) -> String {
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0usize;
    let mut block_depth = 0usize;
    while i < n {
        if block_depth > 0 {
            if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
            } else if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
                if block_depth == 0 {
                    out.push(' ');
                }
            } else {
                i += 1;
            }
        } else if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            block_depth = 1;
            i += 2;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn parse_rust_pub_use_reexports(
    file_path: &str,
    stmt: &str,
    out: &mut HashMap<String, Vec<RustReexport>>,
) {
    if !file_path.ends_with(".rs") {
        return;
    }
    let cleaned_stmt = strip_rust_comments(stmt);
    let Some(rest) = cleaned_stmt.trim().strip_prefix("pub use ") else {
        return;
    };
    let rest = rest.trim().trim_end_matches(';').trim();

    let (reexport_dir, mod_name) = if let Some(dir) = file_path.strip_suffix("/mod.rs") {
        (
            dir.to_owned(),
            dir.rsplit('/').next().unwrap_or(dir).to_owned(),
        )
    } else if file_path.ends_with("/lib.rs")
        || file_path.ends_with("/main.rs")
        || file_path == "lib.rs"
        || file_path == "main.rs"
    {
        let dir = file_path.rsplit_once('/').map_or("", |(d, _)| d);
        (dir.to_owned(), "crate".to_owned())
    } else if let Some(stem) = file_path.strip_suffix(".rs") {
        (
            stem.to_owned(),
            stem.rsplit('/').next().unwrap_or(stem).to_owned(),
        )
    } else {
        return;
    };

    let resolve_prefix = |raw_prefix: &str| -> Option<String> {
        let p = raw_prefix.trim();
        let (base, sub) = if let Some(after) = p.strip_prefix("self::") {
            (reexport_dir.clone(), after)
        } else if p == "self" {
            (reexport_dir.clone(), "")
        } else if let Some(after) = p.strip_prefix("crate::") {
            let csrc = rust_crate_src_dir(file_path).unwrap_or("");
            (csrc.to_owned(), after)
        } else if p == "crate" {
            let csrc = rust_crate_src_dir(file_path).unwrap_or("");
            (csrc.to_owned(), "")
        } else if p.starts_with("super::") || p == "super" {
            let mut r = p;
            let mut hops = 0usize;
            while let Some(next) = r.strip_prefix("super::") {
                hops += 1;
                r = next;
            }
            if r == "super" {
                hops += 1;
                r = "";
            }
            let sdir = rust_super_module_dir(file_path, hops)?;
            (sdir, r)
        } else {
            (reexport_dir.clone(), p)
        };
        let sub_path = sub.trim().replace("::", "/");
        if base.is_empty() && sub_path.is_empty() {
            return None;
        }
        Some(if base.is_empty() {
            sub_path
        } else if sub_path.is_empty() {
            base
        } else {
            format!("{base}/{sub_path}")
        })
    };

    let mut push_item = |target_stem: &str, raw_item: &str| {
        let Some((orig, alias)) = parse_alias_item(raw_item) else {
            return;
        };
        out.entry(alias.to_owned()).or_default().push(RustReexport {
            reexport_file: file_path.to_owned(),
            reexport_dir: reexport_dir.clone(),
            mod_name: mod_name.clone(),
            target_stem: target_stem.to_owned(),
            orig_name: orig.to_owned(),
        });
    };

    if let Some((prefix, group)) = rest.split_once("::{") {
        let Some(inner) = group.strip_suffix('}') else {
            return;
        };
        let Some(target_stem) = resolve_prefix(prefix) else {
            return;
        };
        for raw_item in inner.split(',') {
            push_item(&target_stem, raw_item);
        }
    } else if let Some((prefix, last)) = rest.rsplit_once("::") {
        let Some(target_stem) = resolve_prefix(prefix) else {
            return;
        };
        push_item(&target_stem, last);
    }
}

fn parse_py_relative_import(
    caller_path: &str,
    stmt: &str,
    out: &mut HashMap<String, HashMap<String, Vec<PyRelImport>>>,
) {
    let trimmed = stmt.trim();
    let Some(after_from) = trimmed.strip_prefix("from ") else {
        return;
    };
    let Some((mod_spec, import_list)) = after_from.split_once(" import ") else {
        return;
    };
    let mod_spec = mod_spec.trim();
    let dots = mod_spec.bytes().take_while(|&b| b == b'.').count();
    if dots == 0 {
        return;
    }
    let mut base_dir = caller_path.rsplit_once('/').map_or("", |(d, _)| d);
    for _ in 1..dots {
        let Some((parent, _)) = base_dir.rsplit_once('/') else {
            base_dir = "";
            break;
        };
        base_dir = parent;
    }
    let rel_mod = &mod_spec[dots..];
    let target_stem = if rel_mod.is_empty() {
        base_dir.to_owned()
    } else {
        let rel_path = rel_mod.replace('.', "/");
        if base_dir.is_empty() {
            rel_path
        } else {
            format!("{base_dir}/{rel_path}")
        }
    };
    if target_stem.is_empty() {
        return;
    }
    let mut uncommented = String::with_capacity(import_list.len());
    for line in import_list.lines() {
        let code = line.split_once('#').map_or(line, |(before, _)| before);
        uncommented.push_str(code);
        uncommented.push('\n');
    }
    let cleaned = uncommented
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')');
    let file_map = out.entry(caller_path.to_owned()).or_default();
    for raw_item in cleaned.split(',') {
        let Some((orig, alias)) = parse_alias_item(raw_item) else {
            continue;
        };
        file_map
            .entry(alias.to_owned())
            .or_default()
            .push(PyRelImport {
                target_stem: target_stem.clone(),
                orig_name: orig.to_owned(),
            });
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_ref_target<'a, S, K, F>(
    src: &str,
    path: &str,
    target: &str,
    k: &str,
    rust_reexports: &HashMap<String, Vec<RustReexport>>,
    py_file_imports: Option<&HashMap<String, Vec<PyRelImport>>>,
    lookup_name: F,
    candidates: &mut Vec<&'a str>,
) -> Option<&'a str>
where
    S: AsRef<str> + 'a,
    K: AsRef<str> + 'a,
    F: Fn(&str) -> Option<&'a [(S, K)]>,
{
    let simple = target.rsplit("::").next().unwrap();
    let mod_tail = target
        .rsplit_once("::")
        .map(|(m, _)| m.rsplit("::").next().unwrap());
    let has_sep = mod_tail.is_some();
    let is_rust_path = path.ends_with(".rs");
    let is_py_path = path.ends_with(".py");
    let anchored_rust = if is_rust_path && has_sep {
        rust_anchored_path(path, target)
    } else {
        None
    };
    let is_self_local =
        is_rust_path && mod_tail == Some("self") && target.strip_prefix("self::") == Some(simple);
    let self_type_owners = if is_rust_path
        && mod_tail == Some("Self")
        && target.strip_prefix("Self::") == Some(simple)
    {
        rust_enclosing_self_owners(src)
    } else {
        None
    };

    candidates.clear();
    if let Some(opts) = lookup_name(simple) {
        for (id_ref, node_kind_ref) in opts {
            let id = id_ref.as_ref();
            let node_kind = node_kind_ref.as_ref();
            if k == "CALLS" && node_kind == "type" {
                continue;
            }
            if has_sep {
                let matches_colon = id.len() > target.len()
                    && id.ends_with(target)
                    && id.as_bytes()[id.len() - target.len() - 1] == b':';
                let cand_file = id.split_once(':').map(|(f, _)| f);
                let matches_relative_anchor = !matches_colon
                    && (if is_self_local {
                        cand_file == Some(path)
                    } else if let Some((owner, type_name)) = self_type_owners {
                        candidate_matches_self_type(id, owner, type_name, simple)
                    } else if let Some((ref base_dir, rest)) = anchored_rust {
                        candidate_matches_anchored_rust_path(id, base_dir, rest)
                    } else {
                        false
                    });
                let matches_mod = !matches_colon
                    && !matches_relative_anchor
                    && anchored_rust.is_none()
                    && mod_tail.is_some_and(|m_last| {
                        id.strip_suffix(simple)
                            .and_then(|p| {
                                p.strip_suffix("/mod.rs:")
                                    .or_else(|| p.strip_suffix(".rs:"))
                                    .or_else(|| p.strip_suffix("/__init__.py:"))
                                    .or_else(|| p.strip_suffix(".py:"))
                            })
                            .is_some_and(|p| {
                                p == m_last
                                    || p.strip_suffix(m_last)
                                        .is_some_and(|rest| rest.ends_with('/'))
                            })
                    });
                if !matches_colon && !matches_relative_anchor && !matches_mod {
                    continue;
                }
            }
            candidates.push(id);
        }
    }

    if is_rust_path && let Some(entries) = rust_reexports.get(simple) {
        for re in entries {
            if !rust_reexport_matches_qualifier(
                re,
                path,
                has_sep,
                mod_tail,
                anchored_rust.as_ref(),
                simple,
            ) {
                continue;
            }
            if let Some(orig_opts) = lookup_name(re.orig_name.as_str()) {
                for (id_ref, node_kind_ref) in orig_opts {
                    let id = id_ref.as_ref();
                    let node_kind = node_kind_ref.as_ref();
                    if k == "CALLS" && node_kind == "type" {
                        continue;
                    }
                    if let Some((cand_file, cand_sym)) = id.split_once(':')
                        && cand_sym == re.orig_name
                        && candidate_file_matches_dir_module(cand_file, &re.target_stem)
                        && !candidates.contains(&id)
                    {
                        candidates.push(id);
                    }
                }
            }
        }
    }

    if is_py_path
        && !has_sep
        && let Some(imports) = py_file_imports.and_then(|m| m.get(simple))
    {
        let mut narrowed: Vec<&'a str> = Vec::new();
        for imp in imports {
            if let Some(orig_opts) = lookup_name(imp.orig_name.as_str()) {
                for (id_ref, node_kind_ref) in orig_opts {
                    let id = id_ref.as_ref();
                    let node_kind = node_kind_ref.as_ref();
                    if k == "CALLS" && node_kind == "type" {
                        continue;
                    }
                    if id
                        .strip_suffix(imp.orig_name.as_str())
                        .and_then(|p| {
                            p.strip_suffix("/__init__.py:")
                                .or_else(|| p.strip_suffix(".py:"))
                        })
                        .is_some_and(|stem| stem == imp.target_stem)
                        && !narrowed.contains(&id)
                    {
                        narrowed.push(id);
                    }
                }
            }
        }
        if narrowed.len() == 1 {
            *candidates = narrowed;
        }
    }

    if candidates.len() > 1 {
        candidates.retain(|id| id.split_once(':').is_some_and(|(p, _)| p == path));
    }
    if candidates.len() == 1 {
        Some(candidates[0])
    } else {
        None
    }
}

fn register_file_module(
    id: &str,
    name: &str,
    files: &mut HashSet<String>,
    modules: &mut HashMap<String, String>,
) {
    files.insert(id.to_owned());
    let parts = id.split('/').collect::<Vec<_>>();
    let module = match parts.as_slice() {
        ["crates" | "panels", _, ..] | ["src", _, _, ..] => parts[..2].join("/"),
        [top, _, ..] => top.to_string(),
        _ => "(root)".to_owned(),
    };
    if id == format!("{module}/src/lib.rs")
        || id == format!("{module}/mod.rs")
        || id == format!("{module}/main.rs")
    {
        modules.insert(module, id.to_owned());
    } else {
        modules.entry(module).or_insert_with(|| id.to_owned());
    }
    if let Some(dir) = id
        .strip_suffix("/src/lib.rs")
        .or_else(|| id.strip_suffix("/src/main.rs"))
    {
        modules
            .entry(dir.rsplit('/').next().unwrap().to_owned())
            .or_insert_with(|| id.to_owned());
    }
    modules
        .entry(name.split('.').next().unwrap().to_owned())
        .or_insert_with(|| id.to_owned());
}

fn link_arches(
    db: &Connection,
    files: &HashSet<String>,
    modules: &HashMap<String, String>,
    insert: &mut rusqlite::CachedStatement<'_>,
) -> Result<()> {
    let resolve = |p: String| {
        if files.contains(&p) {
            Some(p)
        } else {
            modules.get(&p).cloned()
        }
    };
    let mut arches = db.prepare_cached("SELECT a,b,weight FROM arches")?;
    let mut rows = arches.query([])?;
    let mut emitted: HashSet<(String, String)> = HashSet::new();
    while let Some(r) = rows.next()? {
        let weight = r.get::<_, i64>(2)?;
        if weight < 1 {
            continue;
        }
        if let (Some(a), Some(b)) = (resolve(r.get(0)?), resolve(r.get(1)?)) {
            if a == b {
                continue;
            }
            let pair = if a <= b {
                (a.clone(), b.clone())
            } else {
                (b.clone(), a.clone())
            };
            if !emitted.insert(pair) {
                continue;
            }
            let meta = json!({"co_commits":weight}).to_string();
            for (x, y) in [(&a, &b), (&b, &a)] {
                insert.execute(params![x, y, "CO_CHANGES_WITH", x, "git_cochange", meta])?;
            }
        }
    }
    Ok(())
}

fn link_cold(db: &Connection, processed: &[ProcessedFile]) -> Result<()> {
    let mut names: HashMap<&str, Vec<(&str, &str)>> = HashMap::with_capacity(4096);
    let mut node_is_test: HashMap<&str, bool> = HashMap::with_capacity(8192);
    let mut file_nodes: Vec<(&str, &str)> = Vec::new();
    let mut rust_reexports: HashMap<String, Vec<RustReexport>> = HashMap::new();
    let mut py_rel_imports: HashMap<String, HashMap<String, Vec<PyRelImport>>> = HashMap::new();

    for item in processed {
        let ProcessedFile::Parsed {
            rel_path,
            extracted,
            ..
        } = item
        else {
            continue;
        };
        if extracted.has_error {
            continue;
        }
        let mut seen_ids: HashSet<&str> = HashSet::with_capacity(extracted.nodes.len());
        for node in &extracted.nodes {
            if !seen_ids.insert(node.id.as_str()) {
                continue;
            }
            node_is_test.insert(node.id.as_str(), node.callable_test);
            if node.dirty {
                continue;
            }
            if node.kind == "file" {
                file_nodes.push((node.id.as_str(), node.name.as_str()));
            } else {
                names
                    .entry(node.name.as_str())
                    .or_default()
                    .push((node.id.as_str(), node.kind));
            }
        }
        let is_rs = rel_path.ends_with(".rs");
        let is_py = rel_path.ends_with(".py");
        if is_rs || is_py {
            for r in &extracted.refs {
                if r.kind == "IMPORTS" {
                    if is_rs && r.target.trim_start().starts_with("pub use ") {
                        parse_rust_pub_use_reexports(rel_path, &r.target, &mut rust_reexports);
                    } else if is_py && r.target.trim_start().starts_with("from .") {
                        parse_py_relative_import(rel_path, &r.target, &mut py_rel_imports);
                    }
                }
            }
        }
    }

    let mut insert = db.prepare_cached(
        "INSERT INTO edges(src_id,dst_id,kind,src_file,confidence,metadata_json) VALUES(?,?,?,?,?,?)",
    )?;
    let mut insert_batch = db.prepare_cached(
        "INSERT INTO edges(src_id,dst_id,kind,src_file,confidence,metadata_json) VALUES(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?)",
    )?;
    let mut meta_pool: [String; 16] = std::array::from_fn(|_| String::with_capacity(24));
    let mut edge_buf: Vec<(&str, &str, &str, &str, &'static str)> = Vec::with_capacity(16);
    let mut candidates: Vec<&str> = Vec::with_capacity(8);

    macro_rules! push_edge {
        ($src:expr, $dst:expr, $k:expr, $path:expr, $conf:expr, $line:expr) => {{
            use std::fmt::Write;
            let idx = edge_buf.len();
            meta_pool[idx].clear();
            let _ = write!(meta_pool[idx], "{{\"line\":{}}}", $line);
            edge_buf.push(($src, $dst, $k, $path, $conf));
            if edge_buf.len() == 16 {
                insert_batch.execute(params![
                    edge_buf[0].0,
                    edge_buf[0].1,
                    edge_buf[0].2,
                    edge_buf[0].3,
                    edge_buf[0].4,
                    meta_pool[0],
                    edge_buf[1].0,
                    edge_buf[1].1,
                    edge_buf[1].2,
                    edge_buf[1].3,
                    edge_buf[1].4,
                    meta_pool[1],
                    edge_buf[2].0,
                    edge_buf[2].1,
                    edge_buf[2].2,
                    edge_buf[2].3,
                    edge_buf[2].4,
                    meta_pool[2],
                    edge_buf[3].0,
                    edge_buf[3].1,
                    edge_buf[3].2,
                    edge_buf[3].3,
                    edge_buf[3].4,
                    meta_pool[3],
                    edge_buf[4].0,
                    edge_buf[4].1,
                    edge_buf[4].2,
                    edge_buf[4].3,
                    edge_buf[4].4,
                    meta_pool[4],
                    edge_buf[5].0,
                    edge_buf[5].1,
                    edge_buf[5].2,
                    edge_buf[5].3,
                    edge_buf[5].4,
                    meta_pool[5],
                    edge_buf[6].0,
                    edge_buf[6].1,
                    edge_buf[6].2,
                    edge_buf[6].3,
                    edge_buf[6].4,
                    meta_pool[6],
                    edge_buf[7].0,
                    edge_buf[7].1,
                    edge_buf[7].2,
                    edge_buf[7].3,
                    edge_buf[7].4,
                    meta_pool[7],
                    edge_buf[8].0,
                    edge_buf[8].1,
                    edge_buf[8].2,
                    edge_buf[8].3,
                    edge_buf[8].4,
                    meta_pool[8],
                    edge_buf[9].0,
                    edge_buf[9].1,
                    edge_buf[9].2,
                    edge_buf[9].3,
                    edge_buf[9].4,
                    meta_pool[9],
                    edge_buf[10].0,
                    edge_buf[10].1,
                    edge_buf[10].2,
                    edge_buf[10].3,
                    edge_buf[10].4,
                    meta_pool[10],
                    edge_buf[11].0,
                    edge_buf[11].1,
                    edge_buf[11].2,
                    edge_buf[11].3,
                    edge_buf[11].4,
                    meta_pool[11],
                    edge_buf[12].0,
                    edge_buf[12].1,
                    edge_buf[12].2,
                    edge_buf[12].3,
                    edge_buf[12].4,
                    meta_pool[12],
                    edge_buf[13].0,
                    edge_buf[13].1,
                    edge_buf[13].2,
                    edge_buf[13].3,
                    edge_buf[13].4,
                    meta_pool[13],
                    edge_buf[14].0,
                    edge_buf[14].1,
                    edge_buf[14].2,
                    edge_buf[14].3,
                    edge_buf[14].4,
                    meta_pool[14],
                    edge_buf[15].0,
                    edge_buf[15].1,
                    edge_buf[15].2,
                    edge_buf[15].3,
                    edge_buf[15].4,
                    meta_pool[15],
                ])?;
                edge_buf.clear();
            }
        }};
    }

    type ColdEdge<'a> = (&'a str, &'a str, &'static str, &'a str, &'static str, usize);
    fn resolve_cold_item<'a>(
        item: &'a ProcessedFile,
        names: &'a HashMap<&'a str, Vec<(&'a str, &'a str)>>,
        node_is_test: &HashMap<&'a str, bool>,
        rust_reexports: &HashMap<String, Vec<RustReexport>>,
        py_rel_imports: &HashMap<String, HashMap<String, Vec<PyRelImport>>>,
        candidates: &mut Vec<&'a str>,
        out: &mut Vec<ColdEdge<'a>>,
    ) {
        let ProcessedFile::Parsed {
            rel_path,
            extracted,
            ..
        } = item
        else {
            return;
        };
        if extracted.has_error {
            return;
        }
        let path = rel_path.as_str();
        let py_file_imports = if path.ends_with(".py") {
            py_rel_imports.get(path)
        } else {
            None
        };
        for r in &extracted.refs {
            let src = r.src.as_str();
            let Some(&test) = node_is_test.get(src) else {
                continue;
            };
            let target = r.target.as_str();
            let k = r.kind;
            let mut dst = target;
            let mut confidence = "static_exact";
            if !matches!(k, "IMPORTS" | "CONTAINS") {
                let Some(resolved) = resolve_ref_target(
                    src,
                    path,
                    target,
                    k,
                    rust_reexports,
                    py_file_imports,
                    |name| names.get(name).map(Vec::as_slice),
                    candidates,
                ) else {
                    continue;
                };
                dst = resolved;
                confidence = "static_heuristic";
            }
            out.push((src, dst, k, path, confidence, r.line));
            if test && k == "CALLS" {
                out.push((src, dst, "TESTS", path, confidence, r.line));
            }
        }
    }

    if processed.len() >= 16 {
        let workers = std::thread::available_parallelism()
            .map_or(1, |n| n.get())
            .min(8)
            .min(processed.len());
        let chunk_size = processed.len().div_ceil(workers);
        let names_ref = &names;
        let test_ref = &node_is_test;
        let reexp_ref = &rust_reexports;
        let py_ref = &py_rel_imports;
        let chunks: Vec<Vec<ColdEdge<'_>>> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for slice in processed.chunks(chunk_size) {
                handles.push(scope.spawn(move || {
                    let mut cands = Vec::with_capacity(8);
                    let mut local = Vec::new();
                    for item in slice {
                        resolve_cold_item(
                            item, names_ref, test_ref, reexp_ref, py_ref, &mut cands, &mut local,
                        );
                    }
                    local
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("link_cold worker panicked"))
                .collect()
        });
        for chunk in chunks {
            for (src, dst, k, path, confidence, line) in chunk {
                push_edge!(src, dst, k, path, confidence, line);
            }
        }
    } else {
        let mut local = Vec::new();
        for item in processed {
            local.clear();
            resolve_cold_item(
                item,
                &names,
                &node_is_test,
                &rust_reexports,
                &py_rel_imports,
                &mut candidates,
                &mut local,
            );
            for &(src, dst, k, path, confidence, line) in &local {
                push_edge!(src, dst, k, path, confidence, line);
            }
        }
    }
    for (idx, e) in edge_buf.iter().enumerate() {
        insert.execute(params![e.0, e.1, e.2, e.3, e.4, meta_pool[idx]])?;
    }
    file_nodes.sort_unstable_by(|a, b| a.0.cmp(b.0));
    let mut files: HashSet<String> = HashSet::with_capacity(file_nodes.len());
    let mut modules: HashMap<String, String> = HashMap::new();
    for (id, name) in file_nodes {
        register_file_module(id, name, &mut files, &mut modules);
    }
    link_arches(db, &files, &modules, &mut insert)?;
    Ok(())
}

// Keep unresolved references so adding a new candidate also fixes unchanged callers.
fn link(db: &Connection, changed: &Changed, is_cold: bool) -> Result<()> {
    let mut rust_reexports: HashMap<String, Vec<RustReexport>> = HashMap::new();
    let mut py_rel_imports: HashMap<String, HashMap<String, Vec<PyRelImport>>> = HashMap::new();
    {
        let mut imp_stmt = db.prepare_cached("SELECT src,target FROM refs WHERE kind='IMPORTS'")?;
        let mut imp_rows = imp_stmt.query([])?;
        while let Some(r) = imp_rows.next()? {
            let src = r.get_ref(0)?.as_str()?;
            let target = r.get_ref(1)?.as_str()?;
            let file_path = src.split_once(':').map_or(src, |(f, _)| f);
            if file_path.ends_with(".rs") && target.trim_start().starts_with("pub use ") {
                parse_rust_pub_use_reexports(file_path, target, &mut rust_reexports);
            } else if file_path.ends_with(".py") && target.trim_start().starts_with("from .") {
                parse_py_relative_import(file_path, target, &mut py_rel_imports);
            }
        }
    }
    let mut relink = HashSet::new();
    if !is_cold {
        db.execute("DELETE FROM edges WHERE kind='CO_CHANGES_WITH'", [])?;
        let mut del_file = db.prepare_cached("DELETE FROM edges WHERE src_file=?")?;
        for path in &changed.files {
            del_file.execute([path])?;
        }
        let mut changed_rust_mods: HashSet<String> = HashSet::new();
        for f in &changed.files {
            if let Some(dir) = f.strip_suffix("/mod.rs") {
                changed_rust_mods.insert(dir.rsplit('/').next().unwrap_or(dir).to_owned());
            } else if f.ends_with("/lib.rs")
                || f.ends_with("/main.rs")
                || f == "lib.rs"
                || f == "main.rs"
            {
                changed_rust_mods.insert("crate".to_owned());
                changed_rust_mods.insert("super".to_owned());
            } else if let Some(stem) = f.strip_suffix(".rs") {
                changed_rust_mods.insert(stem.rsplit('/').next().unwrap_or(stem).to_owned());
            }
        }
        // Resolve all references from a caller if any candidate for one of its names
        // (or an aliased re-export / relative import target) changed.
        let mut stmt = db.prepare_cached(
            "SELECT src,target FROM refs WHERE kind NOT IN ('IMPORTS','CONTAINS')",
        )?;
        let mut pending = stmt.query([])?;
        while let Some(row) = pending.next()? {
            let src: String = row.get(0)?;
            let target: String = row.get(1)?;
            let simple = target.rsplit("::").next().unwrap();
            let src_file = src.split_once(':').map_or(src.as_str(), |(f, _)| f);
            let direct_hit = changed.names.contains(simple);
            let reexport_hit = rust_reexports.get(simple).is_some_and(|entries| {
                entries.iter().any(|re| {
                    changed.names.contains(&re.orig_name)
                        || changed.files.contains(&re.reexport_file)
                })
            });
            let py_import_hit = py_rel_imports
                .get(src_file)
                .and_then(|m| m.get(simple))
                .is_some_and(|entries| {
                    entries
                        .iter()
                        .any(|imp| changed.names.contains(&imp.orig_name))
                });
            let mod_hit = !changed_rust_mods.is_empty()
                && target.rsplit_once("::").is_some_and(|(m, _)| {
                    let mt = m.rsplit("::").next().unwrap();
                    changed_rust_mods.contains(mt) || mt == "super" || mt == "crate"
                });
            if direct_hit || reexport_hit || py_import_hit || mod_hit {
                relink.insert(src);
            }
        }
        let mut delete = db.prepare_cached("DELETE FROM edges WHERE src_id=?")?;
        for src in &relink {
            delete.execute([src])?;
        }
    }

    let mut names: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut modules = HashMap::new();
    let mut files = HashSet::new();
    let mut node_meta: HashMap<String, (String, bool)> = HashMap::new();
    let mut nodes = db.prepare_cached(
        "SELECT id,name,kind,file_path,is_test,quarantined FROM nodes ORDER BY id",
    )?;
    let mut rows = nodes.query([])?;
    while let Some(r) = rows.next()? {
        let id: String = r.get(0)?;
        let name: String = r.get(1)?;
        let node_kind: String = r.get(2)?;
        let file_path: String = r.get(3)?;
        let is_test: bool = r.get(4)?;
        let quarantined: bool = r.get(5)?;
        node_meta.insert(id.clone(), (file_path, is_test));
        if quarantined {
            continue;
        }
        if node_kind == "file" {
            register_file_module(&id, &name, &mut files, &mut modules);
        } else {
            names.entry(name).or_default().push((id, node_kind));
        }
    }
    let mut insert = db.prepare_cached(
        "INSERT INTO edges(src_id,dst_id,kind,src_file,confidence,metadata_json) VALUES(?,?,?,?,?,?)",
    )?;
    let mut insert_batch = db.prepare_cached(
        "INSERT INTO edges(src_id,dst_id,kind,src_file,confidence,metadata_json) VALUES(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?)",
    )?;
    let mut edge_buf: Vec<(String, String, String, String, &'static str, String)> =
        Vec::with_capacity(16);
    let flush_edges = |buf: &mut Vec<(String, String, String, String, &'static str, String)>,
                       batch_stmt: &mut rusqlite::CachedStatement<'_>,
                       single_stmt: &mut rusqlite::CachedStatement<'_>|
     -> Result<()> {
        if buf.len() == 16 {
            batch_stmt.execute(params![
                buf[0].0, buf[0].1, buf[0].2, buf[0].3, buf[0].4, buf[0].5, buf[1].0, buf[1].1,
                buf[1].2, buf[1].3, buf[1].4, buf[1].5, buf[2].0, buf[2].1, buf[2].2, buf[2].3,
                buf[2].4, buf[2].5, buf[3].0, buf[3].1, buf[3].2, buf[3].3, buf[3].4, buf[3].5,
                buf[4].0, buf[4].1, buf[4].2, buf[4].3, buf[4].4, buf[4].5, buf[5].0, buf[5].1,
                buf[5].2, buf[5].3, buf[5].4, buf[5].5, buf[6].0, buf[6].1, buf[6].2, buf[6].3,
                buf[6].4, buf[6].5, buf[7].0, buf[7].1, buf[7].2, buf[7].3, buf[7].4, buf[7].5,
                buf[8].0, buf[8].1, buf[8].2, buf[8].3, buf[8].4, buf[8].5, buf[9].0, buf[9].1,
                buf[9].2, buf[9].3, buf[9].4, buf[9].5, buf[10].0, buf[10].1, buf[10].2, buf[10].3,
                buf[10].4, buf[10].5, buf[11].0, buf[11].1, buf[11].2, buf[11].3, buf[11].4,
                buf[11].5, buf[12].0, buf[12].1, buf[12].2, buf[12].3, buf[12].4, buf[12].5,
                buf[13].0, buf[13].1, buf[13].2, buf[13].3, buf[13].4, buf[13].5, buf[14].0,
                buf[14].1, buf[14].2, buf[14].3, buf[14].4, buf[14].5, buf[15].0, buf[15].1,
                buf[15].2, buf[15].3, buf[15].4, buf[15].5,
            ])?;
        } else {
            for e in buf.iter() {
                single_stmt.execute(params![e.0, e.1, e.2, e.3, e.4, e.5])?;
            }
        }
        buf.clear();
        Ok(())
    };
    let mut refs = db.prepare_cached("SELECT src,target,kind,line FROM refs")?;
    let mut rows = refs.query([])?;
    let mut candidates: Vec<&str> = Vec::with_capacity(8);
    while let Some(r) = rows.next()? {
        let src = r.get_ref(0)?.as_str()?;
        let target = r.get_ref(1)?.as_str()?;
        let k = r.get_ref(2)?.as_str()?;
        let Some((path_str, test)) = node_meta.get(src) else {
            continue;
        };
        let path = path_str.as_str();
        let test = *test;
        if !is_cold && !changed.files.contains(path) && !relink.contains(src) {
            continue;
        }
        let mut dst = target;
        let mut confidence = "static_exact";
        if !matches!(k, "IMPORTS" | "CONTAINS") {
            let py_file_imports = if path.ends_with(".py") {
                py_rel_imports.get(path)
            } else {
                None
            };
            let Some(resolved) = resolve_ref_target(
                src,
                path,
                target,
                k,
                &rust_reexports,
                py_file_imports,
                |name| names.get(name).map(Vec::as_slice),
                &mut candidates,
            ) else {
                continue;
            };
            dst = resolved;
            confidence = "static_heuristic";
        }
        let line: i64 = r.get(3)?;
        let meta = format!("{{\"line\":{line}}}");
        edge_buf.push((
            src.to_owned(),
            dst.to_owned(),
            k.to_owned(),
            path.to_owned(),
            confidence,
            meta.clone(),
        ));
        if edge_buf.len() == 16 {
            flush_edges(&mut edge_buf, &mut insert_batch, &mut insert)?;
        }
        if test && k == "CALLS" {
            edge_buf.push((
                src.to_owned(),
                dst.to_owned(),
                "TESTS".to_owned(),
                path.to_owned(),
                confidence,
                meta,
            ));
            if edge_buf.len() == 16 {
                flush_edges(&mut edge_buf, &mut insert_batch, &mut insert)?;
            }
        }
    }
    if !edge_buf.is_empty() {
        flush_edges(&mut edge_buf, &mut insert_batch, &mut insert)?;
    }
    link_arches(db, &files, &modules, &mut insert)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_scry_endpoint_rejects_invisible_unicode_format_zwsp_and_bidi() {
        for bad in [
            "\u{200b}src/lib.rs",
            "src/\u{200b}lib.rs",
            "src/\u{200c}lib.rs",
            "src/\u{200d}lib.rs",
            "src/\u{200e}lib.rs",
            "src/\u{200f}lib.rs",
            "src/\u{202a}lib.rs",
            "src/\u{202e}lib.rs",
            "src/\u{2060}lib.rs",
            "src/\u{2066}lib.rs",
            "src/\u{2069}lib.rs",
            "src/\u{206f}lib.rs",
            "\u{feff}src/lib.rs",
            "src/\u{feff}lib.rs",
            "src/lib\u{00ad}.rs",
            "src/lib\u{061c}.rs",
            "src/lib\u{180e}.rs",
            "src/lib\u{fff9}.rs",
            "src/lib\u{fffb}.rs",
            "src/lib\u{e0000}.rs",
            "src/lib\u{e0041}.rs",
            "src/lib\u{e007f}.rs",
        ] {
            assert!(
                validate_scry_endpoint(bad).is_err(),
                "must reject invisible Unicode Cf/ZWSP/bidi endpoint: {bad:?}"
            );
        }
        assert_eq!(validate_scry_endpoint("src/lib.rs").unwrap(), "src/lib.rs");
        assert_eq!(validate_scry_endpoint("(root)").unwrap(), "(root)");
    }

    #[test]
    fn db_open_root_guard_foreign_db_quarantine_and_scry_module_resolution() {
        let dir = tempfile::tempdir().unwrap();
        let other_dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("leyline.db");

        // Pre-existing foreign SQLite db without leyline schema fails closed (kills 26e9e419).
        let foreign_db = dir.path().join("foreign.db");
        {
            let conn = Connection::open(&foreign_db).unwrap();
            conn.execute("CREATE TABLE other(x INT)", []).unwrap();
        }
        assert!(Engine::open(dir.path(), &foreign_db).is_err());

        // Create files testing module entry resolution (src/lib.rs, mod.rs, main.rs preferred over aaa.rs)
        // and linking (same-file disambiguation, qualified ::, USES_TYPE vs CALLS, TESTS).
        fs::create_dir_all(dir.path().join("crate_a/src")).unwrap();
        fs::create_dir_all(dir.path().join("mod_b")).unwrap();
        fs::create_dir_all(dir.path().join("app_c")).unwrap();
        fs::write(
            dir.path().join("crate_a/src/aaa.rs"),
            "pub fn a_other() {}\n",
        )
        .unwrap();
        fs::write(dir.path().join("mod_b/aaa.rs"), "pub fn b_other() {}\n").unwrap();
        fs::write(dir.path().join("app_c/aaa.rs"), "pub fn c_other() {}\n").unwrap();
        fs::write(
            dir.path().join("crate_a/src/lib.rs"),
            "pub struct Widget;\nimpl Widget { pub fn build() -> Self { Self } }\npub fn dup() -> i32 { 1 }\npub fn caller() -> Widget {\n    let _ = dup();\n    Widget::build()\n}\n#[test]\nfn test_caller() {\n    let _ = caller();\n}\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("mod_b/mod.rs"),
            "pub fn dup() -> i32 { 2 }\npub fn helper() -> i32 { dup() }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("app_c/main.rs"),
            "use crate_a::caller;\nfn main() { let _ = caller(); }\n",
        )
        .unwrap();

        // Fresh open (kills 349566b7) and reopen same root (kills 2e7f2aa2, 9456474b, 887f2d1b).
        let engine = Engine::open(dir.path(), &db_path).unwrap();
        drop(engine);
        assert!(Engine::open(other_dir.path(), &db_path).is_err());
        let mut engine = Engine::open(dir.path(), &db_path).unwrap();

        // Initial index + quarantined_count == 0 (kills 928fdc07).
        let idx1 = engine.run("index", &json!({"finalize": false})).unwrap();
        assert!(idx1["_meta"]["indexed_files_updated"].as_u64().unwrap() >= 6);
        assert_eq!(engine.quarantined_count().unwrap(), 0);
        let edges_before_scry = idx1["edges"].as_i64().unwrap();

        // Second index without edits hits mtime/ctime cache -> 0 updated (kills 94253f6a).
        let idx2 = engine.run("index", &json!({"finalize": false})).unwrap();
        assert_eq!(idx2["_meta"]["indexed_files_updated"].as_u64().unwrap(), 0);

        // Verify deps & read with include_imports=true vs false (kills 119fb215)
        // and verify TESTS edge created for #[test] calling caller (kills 0795bd69)
        // and qualified :: call + same-file disambiguation (kills cf15c62d, e2b83e70, 29cade34, b80f834a, 0bb0fea8, ec16177d).
        let deps_caller = engine
            .run("deps", &json!({"symbol_id": "crate_a/src/lib.rs:caller"}))
            .unwrap();
        let edges_str = deps_caller.to_string();
        assert!(edges_str.contains("crate_a/src/lib.rs:dup"));
        assert!(edges_str.contains("crate_a/src/lib.rs:Widget::build"));
        assert!(edges_str.contains("TESTS"));
        assert!(edges_str.contains("USES_TYPE"));

        let read_no_imp = engine
            .run(
                "read",
                &json!({"symbol_id": "app_c/main.rs:main", "include_imports": false}),
            )
            .unwrap();
        let read_with_imp = engine
            .run(
                "read",
                &json!({"symbol_id": "app_c/main.rs:main", "include_imports": true}),
            )
            .unwrap();
        assert!(!read_no_imp.to_string().contains("use crate_a::caller"));
        assert!(read_with_imp.to_string().contains("use crate_a::caller"));

        // Ingest Scry digest linking modules crate_a, mod_b, app_c (kills dc671ee1, 6d8cdec3, a09ebaa9, 2469fbfe, 075684eb, d8d19a3e).
        let scry_digest = json!({
            "co_change_ghost_arches": [
                {"a": "crate_a", "b": "mod_b", "co_commits": 5},
                {"a": "mod_b", "b": "app_c", "co_commits": 3}
            ]
        });
        let ing = engine.run("ingest-scry", &scry_digest).unwrap();
        assert!(
            ing["edges"].as_i64().unwrap() > edges_before_scry,
            "ingest-scry must link CO_CHANGES_WITH edges immediately even when updated==0"
        );
        let co_a = engine
            .run("deps", &json!({"symbol_id": "crate_a/src/lib.rs"}))
            .unwrap();
        assert!(co_a.to_string().contains("mod_b/mod.rs"));
        let co_b = engine
            .run("deps", &json!({"symbol_id": "mod_b/mod.rs"}))
            .unwrap();
        assert!(co_b.to_string().contains("app_c/main.rs"));

        // Anchor a claim on caller, edit crate_a/src/lib.rs to trigger quarantine,
        // then verify finalize=false keeps quarantined while finalize=true sweeps/invalidates (kills 62263913, d97e8e79).
        let found = engine
            .run("find", &json!({"query": "caller", "detail": "preview"}))
            .unwrap();
        let node = found["matches"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["symbol_id"] == "crate_a/src/lib.rs:caller")
            .unwrap();
        let _ = engine
            .run(
                "claim-check",
                &json!({
                    "action": "anchor",
                    "claims": [{
                        "claim_id": "c1",
                        "tier": "impl",
                        "status": "TRUE",
                        "symbol_id": node["symbol_id"],
                        "expected_sig_hash": node["signature_hash"],
                        "expected_body_hash": node["body_hash"],
                        "expected_doc_hash": node["doc_hash"]
                    }]
                }),
            )
            .unwrap();
        // Force mtime mismatch with unchanged content -> content hash match keeps updated == 0 (kills d97e8e79).
        engine
            .db
            .execute(
                "UPDATE files SET mtime_ns = 0 WHERE file_path = 'crate_a/src/lib.rs'",
                [],
            )
            .unwrap();
        let same_hash = engine.run("index", &json!({"finalize": false})).unwrap();
        assert_eq!(
            same_hash["_meta"]["indexed_files_updated"]
                .as_u64()
                .unwrap(),
            0
        );

        // Write invalid syntax to trigger quarantine (DIRTY_SUSPENDED):
        // finalize=false keeps quarantined & not invalidated; finalize=true sweeps it (kills 62263913).
        fs::write(
            dir.path().join("crate_a/src/lib.rs"),
            "pub fn caller( { broken syntax\n",
        )
        .unwrap();
        engine
            .db
            .execute(
                "UPDATE files SET mtime_ns = 0 WHERE file_path = 'crate_a/src/lib.rs'",
                [],
            )
            .unwrap();
        let no_fin = engine.run("index", &json!({"finalize": false})).unwrap();
        assert_eq!(
            no_fin["_meta"]["indexed_files_updated"].as_u64().unwrap(),
            1
        );
        assert!(engine.quarantined_count().unwrap() >= 1);
        assert!(
            no_fin["_meta"]["invalidated_claims"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        let with_fin = engine.run("index", &json!({"finalize": true})).unwrap();
        assert!(
            !with_fin["_meta"]["invalidated_claims"]
                .as_array()
                .unwrap()
                .is_empty(),
            "finalize=true must sweep quarantined claims: {with_fin}"
        );
    }

    #[test]
    fn whet_r6_lib_survivor_kills_db() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::create_dir_all(dir.path().join("pkg")).unwrap();
        fs::create_dir_all(dir.path().join("crates/foo/src")).unwrap();
        fs::write(
            dir.path().join("src/a.rs"),
            "pub fn caller() -> i32 { foo::bar() }\n",
        )
        .unwrap();
        fs::write(dir.path().join("src/foo.rs"), "pub fn bar() -> i32 { 7 }\n").unwrap();
        fs::write(dir.path().join("pkg/mod.rs"), "pub fn pkg_root() {}\n").unwrap();
        fs::write(dir.path().join("pkg/zzz.rs"), "pub fn pkg_leaf() {}\n").unwrap();
        fs::write(
            dir.path().join("crates/foo/src/lib.rs"),
            "pub fn crate_root() {}\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("crates/foo/src/zzz.rs"),
            "pub fn crate_leaf() {}\n",
        )
        .unwrap();

        let db = dir.path().join("ley.sqlite");
        let mut engine = Engine::open(dir.path(), &db).unwrap();
        engine.run("index", &json!({})).unwrap();

        // Kills foil-leyline-6e0c046f (db.rs:507): qualified `foo::bar()` -> `src/foo.rs:bar`.
        let deps_caller = engine
            .run("deps", &json!({"symbol_id": "src/a.rs:caller"}))
            .unwrap();
        assert!(
            deps_caller["edges"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["kind"] == "CALLS" && e["dst_id"] == "src/foo.rs:bar")
        );

        // Kills foil-leyline-075684eb, foil-leyline-2469fbfe, and foil-leyline-6d8cdec3:
        // ingest-scry with updated==0 links CO_CHANGES_WITH and prefers mod.rs / src/lib.rs over zzz.rs.
        engine
            .run(
                "ingest-scry",
                &json!({
                    "data": {
                        "co_change_ghost_arches": [
                            {"a": "pkg", "b": "src/a.rs", "co_commits": 4},
                            {"a": "crates/foo", "b": "src/a.rs", "co_commits": 5}
                        ]
                    }
                }),
            )
            .unwrap();
        let deps_a = engine
            .run("deps", &json!({"symbol_id": "src/a.rs"}))
            .unwrap();
        let edges = deps_a["edges"].as_array().unwrap();
        assert!(
            edges
                .iter()
                .any(|e| e["kind"] == "CO_CHANGES_WITH" && e["dst_id"] == "pkg/mod.rs")
        );
        assert!(
            edges
                .iter()
                .any(|e| e["kind"] == "CO_CHANGES_WITH" && e["dst_id"] == "crates/foo/src/lib.rs")
        );

        // Kills foil-leyline-94253f6a (db.rs:303): changed mtime_ns with matching ctime_ns must re-index.
        let foo_path = dir.path().join("src/foo.rs");
        fs::write(&foo_path, "pub fn bar_v2() -> i32 { 42 }\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::metadata(&foo_path).unwrap();
            let disk_ctime = meta
                .ctime()
                .saturating_mul(1_000_000_000)
                .saturating_add(meta.ctime_nsec());
            engine
                .db
                .execute(
                    "UPDATE files SET mtime_ns = 1, ctime_ns = ?1 WHERE file_path = 'src/foo.rs'",
                    [disk_ctime],
                )
                .unwrap();
        }
        let idx = engine.run("index", &json!({})).unwrap();
        assert_eq!(idx["_meta"]["indexed_files_updated"], 1);
    }

    #[test]
    fn bandit_bob_r5_0001_nested_src_target_indexed_and_oversized_quarantined() {
        let dir = tempfile::tempdir().unwrap();
        // Legitimate nested source module under src/target/mod.rs must be indexed.
        fs::create_dir_all(dir.path().join("src/target")).unwrap();
        fs::write(
            dir.path().join("src/target/mod.rs"),
            "pub fn visible_target_fn() -> u32 { 7 }\n",
        )
        .unwrap();
        // Top-level Cargo build output target/ must still be skipped.
        fs::create_dir_all(dir.path().join("target/debug")).unwrap();
        fs::write(
            dir.path().join("target/debug/generated.rs"),
            "pub fn hidden_root_target_fn() {}\n",
        )
        .unwrap();
        // Nested Cargo crate target/ (sibling to Cargo.toml) must still be skipped.
        fs::create_dir_all(dir.path().join("subcrate/target")).unwrap();
        fs::write(
            dir.path().join("subcrate/Cargo.toml"),
            "[package]\nname = \"subcrate\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("subcrate/target/generated.rs"),
            "pub fn hidden_subcrate_target_fn() {}\n",
        )
        .unwrap();
        // Oversized .rs file (> MAX_INDEX_FILE_BYTES) must be quarantined cleanly without aborting indexing.
        let mut big = String::with_capacity(MAX_INDEX_FILE_BYTES + 128);
        big.push_str("// ");
        big.extend(std::iter::repeat_n('a', MAX_INDEX_FILE_BYTES + 32));
        big.push_str("\npub fn huge_fn() {}\n");
        fs::write(dir.path().join("src/huge.rs"), big).unwrap();

        let db = dir.path().join("ley.sqlite");
        let mut engine = Engine::open(dir.path(), &db).unwrap();
        let idx = engine.run("index", &json!({})).unwrap();
        assert_eq!(idx["status"], "ok");

        // src/target/mod.rs:visible_target_fn is indexed and searchable.
        let found = engine
            .run("find", &json!({"query": "visible_target_fn"}))
            .unwrap();
        assert!(
            found["matches"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["symbol_id"] == "src/target/mod.rs:visible_target_fn"),
            "src/target/mod.rs must be indexed: {found}"
        );

        // Root target/ and subcrate/target/ remain skipped.
        let hidden_root = engine
            .run("find", &json!({"query": "hidden_root_target_fn"}))
            .unwrap();
        assert_eq!(hidden_root["status"], "not_found");
        let hidden_sub = engine
            .run("find", &json!({"query": "hidden_subcrate_target_fn"}))
            .unwrap();
        assert_eq!(hidden_sub["status"], "not_found");

        // Oversized file is quarantined cleanly.
        assert_eq!(engine.quarantined_count().unwrap(), 1);
        let q: i64 = engine
            .db
            .query_row(
                "SELECT quarantined FROM nodes WHERE id = 'src/huge.rs'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(q, 1);
    }

    /// Regression for leyline-wave3-bb-r10-0002:
    /// `db::link` `matches_mod` must enforce `/` path-segment boundaries and handle
    /// `/mod.rs:` and `.py:`/`/__init__.py:` without falsely linking suffix-colliding
    /// filenames like `src/unauth.rs` for `auth::verify()`.
    #[test]
    fn r13_bb_r10_0002_matches_mod_segment_boundary_and_mod_rs_py() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src/auth")).unwrap();
        fs::write(dir.path().join("src/unauth.rs"), "pub fn verify() {}\n").unwrap();
        fs::write(dir.path().join("src/auth/mod.rs"), "pub fn check() {}\n").unwrap();
        fs::write(
            dir.path().join("src/main.rs"),
            "fn main() {\n    auth::verify();\n    auth::check();\n}\n",
        )
        .unwrap();

        let db = dir.path().join("ley.sqlite");
        let mut engine = Engine::open(dir.path(), &db).unwrap();
        let idx = engine.run("index", &json!({})).unwrap();
        assert_eq!(idx["status"], "ok");

        let deps = engine
            .run(
                "deps",
                &json!({
                    "symbol_id": "src/main.rs:main",
                    "direction": "out",
                    "edge_kinds": ["CALLS"]
                }),
            )
            .unwrap();
        let edges = deps["edges"].as_array().unwrap();
        let targets: Vec<&str> = edges.iter().filter_map(|e| e["dst_id"].as_str()).collect();
        assert!(
            !targets.contains(&"src/unauth.rs:verify"),
            "auth::verify() must NOT falsely link to src/unauth.rs:verify; got {targets:?}"
        );
        assert!(
            targets.contains(&"src/auth/mod.rs:check"),
            "auth::check() must link to src/auth/mod.rs:check; got {targets:?}"
        );
    }

    /// Tycho Phase 18 Whet survivor kills in `db.rs`:
    /// - foil-leyline-eec0e5ae (`node_modules` depth==1 vs depth>1 without package.json)
    /// - foil-leyline-e15d5be9 (`venv` depth==1 vs depth>1 without pyvenv.cfg)
    /// - foil-leyline-f614463e (exact `MAX_INDEX_FILE_BYTES` file parsed, not quarantined)
    /// - foil-leyline-cc3938fb (oversized file unchanged-hash skip vs changed-hash update)
    /// - foil-leyline-22f3765f (parallel indexing `>= 4` pending files loop bound `slot >= len`)
    /// - foil-leyline-decc6bd9 (`id.len() > target.len()` guard against underflow when `target == id`)
    #[test]
    fn r15_whet_r18_db_survivor_kills() {
        let dir = tempfile::tempdir().unwrap();
        // 1. node_modules & venv depth==1 (ignored) vs depth==2 without marker (indexed)
        //    + 4+ total files to exercise parallel worker path (`pending.len() >= 4`).
        fs::create_dir_all(dir.path().join("node_modules")).unwrap();
        fs::create_dir_all(dir.path().join("pkg/node_modules")).unwrap();
        fs::create_dir_all(dir.path().join("venv")).unwrap();
        fs::create_dir_all(dir.path().join("pkg/venv")).unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();

        fs::write(
            dir.path().join("node_modules/top_nm.rs"),
            "pub fn top_nm_hidden() {}\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("pkg/node_modules/nested_nm.rs"),
            "pub fn nested_nm_visible() {}\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("venv/top_venv.py"),
            "def top_venv_hidden():\n    return 1\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("pkg/venv/nested_venv.py"),
            "def nested_venv_visible():\n    return 2\n",
        )
        .unwrap();
        fs::write(dir.path().join("src/a.rs"), "pub fn fa() {}\n").unwrap();
        fs::write(dir.path().join("src/b.rs"), "pub fn fb() {}\n").unwrap();

        // 2. Exact MAX_INDEX_FILE_BYTES file must be parsed (not quarantined).
        let header = "pub fn exact_limit_ok() {}\n// ";
        let mut exact = String::with_capacity(MAX_INDEX_FILE_BYTES);
        exact.push_str(header);
        exact.extend(std::iter::repeat_n(
            'x',
            MAX_INDEX_FILE_BYTES - header.len(),
        ));
        assert_eq!(exact.len(), MAX_INDEX_FILE_BYTES);
        fs::write(dir.path().join("src/exact.rs"), &exact).unwrap();

        // 3. Oversized file (> MAX_INDEX_FILE_BYTES) for hash-equality check on refresh.
        let mut over = String::with_capacity(MAX_INDEX_FILE_BYTES + 16);
        over.push_str("// ");
        over.extend(std::iter::repeat_n('a', MAX_INDEX_FILE_BYTES + 13));
        fs::write(dir.path().join("src/over.rs"), &over).unwrap();

        let db_path = dir.path().join("ley.sqlite");
        let mut engine = Engine::open(dir.path(), &db_path).unwrap();
        let idx = engine.run("index", &json!({})).unwrap();
        assert_eq!(idx["status"], "ok");

        // Verify node_modules and venv depth==1 vs depth==2.
        assert_eq!(
            engine
                .run("find", &json!({"query": "top_nm_hidden"}))
                .unwrap()["status"],
            "not_found"
        );
        assert_eq!(
            engine
                .run("find", &json!({"query": "nested_nm_visible"}))
                .unwrap()["status"],
            "ok"
        );
        assert_eq!(
            engine
                .run("find", &json!({"query": "top_venv_hidden"}))
                .unwrap()["status"],
            "not_found"
        );
        assert_eq!(
            engine
                .run("find", &json!({"query": "nested_venv_visible"}))
                .unwrap()["status"],
            "ok"
        );

        // Verify exact MAX_INDEX_FILE_BYTES file was indexed and NOT quarantined.
        assert_eq!(
            engine
                .run("find", &json!({"query": "exact_limit_ok"}))
                .unwrap()["status"],
            "ok"
        );
        assert_eq!(engine.quarantined_count().unwrap(), 1);

        // 4. Touch mtime_ns in DB so refresh re-reads `src/over.rs` with IDENTICAL content:
        //    `*h == hash` must take UnchangedContent (`indexed_files_updated == 0`).
        let old_sha: String = engine
            .db
            .query_row(
                "SELECT sha256 FROM files WHERE file_path = 'src/over.rs'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        engine
            .db
            .execute(
                "UPDATE files SET mtime_ns = mtime_ns - 1000 WHERE file_path = 'src/over.rs'",
                [],
            )
            .unwrap();
        let refresh_same = engine.run("index", &json!({})).unwrap();
        assert_eq!(
            refresh_same["_meta"]["indexed_files_updated"], 0,
            "unchanged oversized file must not be re-quarantined: {refresh_same}"
        );

        // Now modify `src/over.rs` content (different oversized hash) and bump mtime/ctime:
        // `*h == hash` is false -> must re-quarantine and update sha256.
        let mut over2 = String::with_capacity(MAX_INDEX_FILE_BYTES + 16);
        over2.push_str("// ");
        over2.extend(std::iter::repeat_n('b', MAX_INDEX_FILE_BYTES + 13));
        fs::write(dir.path().join("src/over.rs"), &over2).unwrap();
        engine
            .db
            .execute(
                "UPDATE files SET mtime_ns = mtime_ns - 2000 WHERE file_path = 'src/over.rs'",
                [],
            )
            .unwrap();
        let refresh_diff = engine.run("index", &json!({})).unwrap();
        assert_eq!(
            refresh_diff["_meta"]["indexed_files_updated"], 1,
            "changed oversized file must update quarantine record: {refresh_diff}"
        );
        let new_sha: String = engine
            .db
            .query_row(
                "SELECT sha256 FROM files WHERE file_path = 'src/over.rs'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_ne!(old_sha, new_sha);

        // 5. Direct `link()` test where `raw_refs.target == nodes.id` (contains `::`):
        //    `id.len() > target.len()` must prevent usize underflow in `id.len() - target.len() - 1`.
        let tx = engine.db.transaction().unwrap();
        tx.execute(
            "INSERT INTO nodes (id, file_path, kind, name, signature_hash, body_hash, doc_hash, start_line, end_line, is_test, quarantined, start_byte, end_byte) \
             VALUES ('src/a.rs:M::f', 'src/a.rs', 'function', 'f', 's', 'b', 'd', 1, 1, 0, 0, 0, 1)",
            [],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO refs (src, target, kind, line) \
             VALUES ('src/a.rs:fa', 'src/a.rs:M::f', 'CALLS', 1)",
            [],
        )
        .unwrap();
        let mut changed = Changed::default();
        changed.files.insert("src/a.rs".to_owned());
        changed.names.insert("f".to_owned());
        link(&tx, &changed, false).unwrap();
        tx.rollback().unwrap();
    }

    /// Tycho Phase 22 surgical kill for `foil-leyline-22f3765f`:
    /// Indexes >= 5 files simultaneously through the parallel worker path (`pending.len() >= 4`)
    /// so mutating `if slot >= order_ref.len()` to `>` panics OOB and unwinds through `h.join()`.
    #[test]
    fn tycho_p22_kill_22f3765f_parallel_slot_bound() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        for i in 0..5 {
            fs::write(
                dir.path().join(format!("src/f{i}.rs")),
                format!("pub fn func_{i}(x: i32) -> i32 {{ x + {i} }}\n"),
            )
            .unwrap();
        }
        let db_path = dir.path().join("ley.sqlite");
        let mut engine = Engine::open(dir.path(), &db_path).unwrap();
        let res = engine.run("index", &json!({})).unwrap();
        assert_eq!(res["status"], "ok");
        assert_eq!(res["_meta"]["indexed_files_updated"], 5);
    }

    /// Tycho Phase 22 surgical kill for `foil-leyline-decc6bd9`:
    /// Directly exercises `resolve_ref_target` with `has_sep == true` and `id == target`,
    /// so mutating `id.len() > target.len()` to `>=` triggers usize underflow panic in
    /// `id.len() - target.len() - 1`.
    #[test]
    fn tycho_p22_kill_decc6bd9_ref_target_equal_id_len() {
        let rust_reexports = HashMap::new();
        let opts: [(&str, &str); 1] = [("src/a.rs:M::f", "function")];
        let mut candidates = Vec::new();
        let resolved = resolve_ref_target(
            "src/a.rs:caller",
            "src/a.rs",
            "src/a.rs:M::f",
            "CALLS",
            &rust_reexports,
            None,
            |name| (name == "f").then_some(opts.as_slice()),
            &mut candidates,
        );
        assert!(resolved.is_none());
    }

    #[test]
    fn regression_bb_r20_0013_cold_bulk_fk_non_utf8_filename_toctou_and_quarantine_purge() {
        // 1. Non-UTF-8 filename is skipped cleanly instead of aborting repository indexing.
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("src/lib.rs"),
            "pub fn alpha() -> i32 { let unique_body_token_r20 = 42; unique_body_token_r20 }\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            let bad_name = OsStr::from_bytes(b"bad_\xff.rs");
            fs::write(dir.path().join("src").join(bad_name), "pub fn nope() {}\n").unwrap();
        }
        let db_path = dir.path().join("ley.sqlite");
        let mut engine = Engine::open(dir.path(), &db_path).unwrap();
        let res = engine.run("index", &json!({})).unwrap();
        assert_eq!(res["status"], "ok");
        let fk_on: i64 = engine
            .db
            .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            fk_on, 1,
            "PRAGMA foreign_keys must remain ON after cold index"
        );

        // 2. Concurrent cold opens never leave foreign_keys=OFF or orphaned rows.
        let dir_conc = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir_conc.path().join("src")).unwrap();
        fs::write(dir_conc.path().join("src/a.rs"), "pub fn fa() {}\n").unwrap();
        fs::write(dir_conc.path().join("src/b.rs"), "pub fn fb() {}\n").unwrap();
        let conc_db = dir_conc.path().join("conc.sqlite");
        let root_c = dir_conc.path().to_path_buf();
        std::thread::scope(|s| {
            let h1 = s.spawn(|| {
                let mut e = Engine::open(&root_c, &conc_db).unwrap();
                e.run("index", &json!({})).unwrap()
            });
            let h2 = s.spawn(|| {
                let mut e = Engine::open(&root_c, &conc_db).unwrap();
                e.run("index", &json!({})).unwrap()
            });
            assert_eq!(h1.join().unwrap()["status"], "ok");
            assert_eq!(h2.join().unwrap()["status"], "ok");
        });
        let check_conn = Connection::open(&conc_db).unwrap();
        let fk_violations: Vec<String> = check_conn
            .prepare("PRAGMA foreign_key_check")
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert!(fk_violations.is_empty(), "fk violations: {fk_violations:?}");

        // 3. process_pending_file refuses symlinks/non-regular files via O_NOFOLLOW + fstat.
        #[cfg(unix)]
        {
            let target = dir.path().join("secret.txt");
            fs::write(&target, "TOP_SECRET_DATA").unwrap();
            let link_path = dir.path().join("src/symlinked.rs");
            std::os::unix::fs::symlink(&target, &link_path).unwrap();
            assert!(matches!(
                open_regular_nofollow(&link_path).unwrap(),
                OpenRegularOutcome::NonRegular
            ));
            assert!(matches!(
                open_regular_nofollow(&dir.path().join("src")).unwrap(),
                OpenRegularOutcome::NonRegular
            ));
            let mut parsers = parse::Parsers::new();
            let pending = PendingFile {
                full_path: link_path,
                rel_path: "src/symlinked.rs".to_owned(),
                rust: true,
                time: 100,
                ctime: 100,
                meta_len: 15,
                prev: None,
            };
            let outcome = process_pending_file(&mut parsers, &pending).unwrap();
            assert!(matches!(outcome, ProcessedFile::Quarantined { .. }));
        }

        // 4. quarantine_indexed_file purges stale node_bodies, FTS, scope register, edges, and hashes.
        let body_before: i64 = engine
            .db
            .query_row(
                "SELECT count(*) FROM node_bodies WHERE node_id = 'src/lib.rs:alpha'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(body_before, 1);
        fs::write(dir.path().join("src/lib.rs"), [0xffu8, 0xfe, 0x00, 0xfd]).unwrap();
        engine
            .db
            .execute(
                "UPDATE files SET mtime_ns = mtime_ns - 5000 WHERE file_path = 'src/lib.rs'",
                [],
            )
            .unwrap();
        let q_res = engine.run("index", &json!({})).unwrap();
        assert_eq!(q_res["status"], "ok");
        let body_after: i64 = engine
            .db
            .query_row(
                "SELECT count(*) FROM node_bodies WHERE node_id IN (SELECT id FROM nodes WHERE file_path = 'src/lib.rs')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            body_after, 0,
            "stale node_bodies must be purged on quarantine"
        );
        let fts_after: i64 = engine
            .db
            .query_row(
                "SELECT count(*) FROM nodes_body_fts WHERE nodes_body_fts MATCH 'unique_body_token_r20'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            fts_after, 0,
            "stale nodes_body_fts must be purged on quarantine"
        );
        let scope_after: i64 = engine
            .db
            .query_row(
                "SELECT count(*) FROM identifier_scope_register WHERE symbol_id IN (SELECT id FROM nodes WHERE file_path = 'src/lib.rs')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            scope_after, 0,
            "stale scope register must be purged on quarantine"
        );
        let (sig_h, body_h, doc_h, quar): (String, String, String, i64) = engine
            .db
            .query_row(
                "SELECT signature_hash, body_hash, doc_hash, quarantined FROM nodes WHERE id = 'src/lib.rs:alpha'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(quar, 1);
        assert!(sig_h.is_empty() && body_h.is_empty() && doc_h.is_empty());
    }

    #[test]
    fn regression_bb_r20_0014_rust_inherits_cfg_test_inner_any_and_unnamed_quarantine() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("src/lib.rs"),
            r#"
pub trait Super {}
pub trait Sub: Super {}
pub trait Alpha {
    fn a(&self);
}
pub struct Beta;
impl Alpha for Beta {
    fn a(&self) {}
}
#[cfg(test)]
impl Beta {
    pub fn test_only_helper() {}
}
#[cfg(any(test, feature = "testing"))]
pub fn any_test_fn() {}
#[cfg(not(test))]
pub fn prod_only_fn() {}
"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("src/inner_test.rs"),
            "#![cfg(test)]\npub fn inner_cfg_test_fn() {}\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/unnamed.rs"),
            "fn () {}\npub fn after_unnamed() {}\n",
        )
        .unwrap();

        let db_path = dir.path().join("ley.sqlite");
        let mut engine = Engine::open(dir.path(), &db_path).unwrap();
        let res = engine.run("index", &json!({})).unwrap();
        assert_eq!(res["status"], "ok");

        // 1. Rust INHERITS_OR_IMPLEMENTS edges for impl Trait for Type and trait supertraits.
        let inherits: Vec<(String, String)> = engine
            .db
            .prepare("SELECT src_id, dst_id FROM edges WHERE kind = 'INHERITS_OR_IMPLEMENTS' ORDER BY src_id, dst_id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert!(
            inherits.contains(&("src/lib.rs".to_owned(), "src/lib.rs:Alpha".to_owned())),
            "missing impl Alpha for Beta edge: {inherits:?}"
        );
        assert!(
            inherits.contains(&("src/lib.rs:Sub".to_owned(), "src/lib.rs:Super".to_owned())),
            "missing trait Sub: Super edge: {inherits:?}"
        );

        // 2. #[cfg(test)] impl, #![cfg(test)], #[cfg(any(test, ...))], and #[cfg(not(test))].
        let node_kind = |id: &str| -> (String, i64) {
            engine
                .db
                .query_row("SELECT kind, is_test FROM nodes WHERE id = ?", [id], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .unwrap()
        };
        assert_eq!(
            node_kind("src/lib.rs:Beta::test_only_helper"),
            ("test".to_owned(), 1)
        );
        assert_eq!(
            node_kind("src/inner_test.rs:inner_cfg_test_fn"),
            ("test".to_owned(), 1)
        );
        assert_eq!(node_kind("src/lib.rs:any_test_fn"), ("test".to_owned(), 1));
        assert_eq!(
            node_kind("src/lib.rs:prod_only_fn"),
            ("function".to_owned(), 0)
        );

        // 3. Syntax-errored file with unnamed `fn () {}` is quarantined (not silently clean).
        let unnamed_rows: Vec<(String, i64)> = engine
            .db
            .prepare(
                "SELECT id, quarantined FROM nodes WHERE file_path = 'src/unnamed.rs' ORDER BY id",
            )
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert!(!unnamed_rows.is_empty());
        assert!(
            unnamed_rows.iter().all(|(_, q)| *q == 1),
            "all nodes in syntax-errored unnamed file must be quarantined, got {unnamed_rows:?}"
        );
    }

    #[test]
    fn regression_bb_r20_0016_validate_scry_endpoint_rejects_hangul_braille_cgj_and_vs() {
        for bad in [
            "src/\u{3164}lib.rs",
            "src/\u{034F}lib.rs",
            "src/\u{FE00}lib.rs",
            "src/\u{FE0F}lib.rs",
            "src/\u{2800}lib.rs",
            "src/\u{115F}lib.rs",
            "src/\u{1160}lib.rs",
            "src/\u{FFA0}lib.rs",
            "src/\u{E0100}lib.rs",
            "src/\u{E01EF}lib.rs",
        ] {
            assert!(
                validate_scry_endpoint(bad).is_err(),
                "validate_scry_endpoint must reject invisible char in {bad:?}"
            );
        }
    }
}
