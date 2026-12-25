mod index;
mod link;

#[cfg(test)]
mod tests;

use super::*;
use rusqlite::TransactionBehavior::Immediate;
use sha2::{Digest, Sha256};

use index::{ingest, refresh};
use link::{link, link_cold};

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
    tx.execute_batch(include_str!("../schema.sql"))?;
    tx.execute("CREATE TABLE project(root TEXT PRIMARY KEY)", [])?;
    tx.execute(
        "INSERT INTO project VALUES(?)",
        [root.to_str().context("non UTF-8 root")?],
    )?;
    tx.execute_batch(include_str!("../v2.sql"))?;
    tx.execute_batch(include_str!("../v3.sql"))?;
    Ok(())
}

const SQLITE_SIDECAR_SUFFIXES: [&str; 4] = ["", "-wal", "-shm", "-journal"];

#[cfg(unix)]
#[derive(Clone, Copy)]
struct ExistingSqliteLeaf {
    len: u64,
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
struct SqlitePathGuard {
    parent_fd: std::os::fd::OwnedFd,
    file_name: std::ffi::OsString,
    open_path: PathBuf,
    existing_main: Option<ExistingSqliteLeaf>,
}

#[cfg(not(unix))]
struct SqlitePathGuard {
    open_path: PathBuf,
    existing_len: Option<u64>,
}

impl SqlitePathGuard {
    fn open_path(&self) -> &Path {
        &self.open_path
    }

    fn existing_len(&self) -> Option<u64> {
        #[cfg(unix)]
        {
            self.existing_main.map(|m| m.len)
        }
        #[cfg(not(unix))]
        {
            self.existing_len
        }
    }

    fn verify_post_open(&self, path: &Path) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let main_after =
                inspect_sqlite_leaf_at(self.parent_fd.as_raw_fd(), &self.file_name, path)?
                    .with_context(|| {
                        format!(
                            "SQLite database path vanished during open: {}",
                            path.display()
                        )
                    })?;
            if let Some(before) = self.existing_main {
                ensure!(
                    (main_after.dev, main_after.ino) == (before.dev, before.ino),
                    "refusing SQLite database replaced during open: {}",
                    path.display()
                );
            }
            for suffix in &SQLITE_SIDECAR_SUFFIXES[1..] {
                let mut leaf = self.file_name.clone();
                leaf.push(suffix);
                let mut disp = path.as_os_str().to_os_string();
                disp.push(suffix);
                let _ =
                    inspect_sqlite_leaf_at(self.parent_fd.as_raw_fd(), &leaf, Path::new(&disp))?;
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Ok(())
        }
    }
}

/// Inspect a SQLite database file or sidecar relative to a pinned parent directory descriptor
/// via `fstatat(..., AT_SYMLINK_NOFOLLOW)`. This avoids opening and closing any file descriptor
/// on the database or sidecar, which on POSIX would release active process-wide `fcntl` locks
/// held by another live SQLite connection in the same process.
#[cfg(unix)]
fn inspect_sqlite_leaf_at(
    dir_fd: std::os::fd::RawFd,
    leaf: &std::ffi::OsStr,
    display_path: &Path,
) -> Result<Option<ExistingSqliteLeaf>> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_leaf = CString::new(leaf.as_bytes())
        .with_context(|| format!("invalid SQLite filename {}", display_path.display()))?;
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `dir_fd` is a live directory fd, `c_leaf` is NUL-terminated, and `st` is valid for writes.
    let rc = unsafe {
        libc::fstatat(
            dir_fd,
            c_leaf.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(err)
            .with_context(|| format!("inspecting SQLite path {}", display_path.display()));
    }
    // SAFETY: `fstatat` succeeded (returned 0), so `st` is initialized.
    let st = unsafe { st.assume_init() };
    let file_type = st.st_mode & libc::S_IFMT;
    ensure!(
        file_type != libc::S_IFLNK,
        "refusing to open symlinked SQLite file {}",
        display_path.display()
    );
    ensure!(
        file_type == libc::S_IFREG,
        "refusing to open non-regular SQLite path {}",
        display_path.display()
    );
    #[allow(clippy::unnecessary_cast)]
    Ok(Some(ExistingSqliteLeaf {
        len: u64::try_from(st.st_size).unwrap_or(0),
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
    }))
}

fn inspect_and_pin_sqlite_paths(path: &Path) -> Result<SqlitePathGuard> {
    let file_name = path
        .file_name()
        .context("refusing SQLite database path without a filename")?;
    ensure!(
        file_name != "." && file_name != "..",
        "refusing invalid SQLite database filename {}",
        path.display()
    );

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;

        // Use search-only directory descriptors (`O_PATH` on Linux, `O_SEARCH` on macOS) so
        // execute-only (mode 0111) ancestor directories can be traversed without read permission.
        #[cfg(target_os = "linux")]
        const DIR_TRAVERSE_FLAGS: libc::c_int =
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        #[cfg(target_os = "macos")]
        const DIR_TRAVERSE_FLAGS: libc::c_int =
            libc::O_SEARCH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        const DIR_TRAVERSE_FLAGS: libc::c_int =
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

        let abs_path = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()?.join(path)
        };
        let parent = abs_path
            .parent()
            .context("refusing SQLite database path without a parent directory")?;

        // SAFETY: `c"/"` is a static NUL-terminated path and flags open a directory fd.
        let root_fd = unsafe { libc::open(c"/".as_ptr(), DIR_TRAVERSE_FLAGS & !libc::O_NOFOLLOW) };
        if root_fd < 0 {
            return Err(std::io::Error::last_os_error())
                .context("opening filesystem root for SQLite path validation");
        }
        // SAFETY: `root_fd` is a newly opened non-negative file descriptor owned by this scope.
        let mut dir_fd = unsafe { OwnedFd::from_raw_fd(root_fd) };
        let mut walk = PathBuf::from("/");

        for comp in parent.components() {
            match comp {
                std::path::Component::RootDir | std::path::Component::CurDir => {}
                std::path::Component::Prefix(_) => {}
                std::path::Component::ParentDir => {
                    walk.push("..");
                    // SAFETY: `dir_fd` is a live directory fd and `c".."` is NUL-terminated.
                    let fd = unsafe {
                        libc::openat(dir_fd.as_raw_fd(), c"..".as_ptr(), DIR_TRAVERSE_FLAGS)
                    };
                    if fd < 0 {
                        let err = std::io::Error::last_os_error();
                        return Err(err).with_context(|| {
                            format!("inspecting SQLite ancestor directory {}", walk.display())
                        });
                    }
                    // SAFETY: `fd` is a newly opened non-negative file descriptor owned by this scope.
                    dir_fd = unsafe { OwnedFd::from_raw_fd(fd) };
                }
                std::path::Component::Normal(part) => {
                    walk.push(part);
                    let c_part = CString::new(part.as_bytes()).with_context(|| {
                        format!("invalid SQLite ancestor directory {}", walk.display())
                    })?;
                    // SAFETY: `dir_fd` is a live directory fd and `c_part` is a NUL-terminated component.
                    let fd = unsafe {
                        libc::openat(dir_fd.as_raw_fd(), c_part.as_ptr(), DIR_TRAVERSE_FLAGS)
                    };
                    if fd < 0 {
                        let err = std::io::Error::last_os_error();
                        if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
                            anyhow::bail!(
                                "refusing to open SQLite database beneath symlinked directory or non-directory {}",
                                walk.display()
                            );
                        }
                        return Err(err).with_context(|| {
                            format!("inspecting SQLite ancestor directory {}", walk.display())
                        });
                    }
                    // SAFETY: `fd` is a newly opened non-negative file descriptor owned by this scope.
                    dir_fd = unsafe { OwnedFd::from_raw_fd(fd) };
                }
            }
        }

        let mut existing_main = None;
        for suffix in SQLITE_SIDECAR_SUFFIXES {
            let mut leaf = file_name.to_os_string();
            leaf.push(suffix);
            let mut disp = path.as_os_str().to_os_string();
            disp.push(suffix);
            let stat = inspect_sqlite_leaf_at(dir_fd.as_raw_fd(), &leaf, Path::new(&disp))?;
            if suffix.is_empty() {
                existing_main = stat;
            }
        }

        Ok(SqlitePathGuard {
            parent_fd: dir_fd,
            file_name: file_name.to_os_string(),
            open_path: abs_path,
            existing_main,
        })
    }

    #[cfg(not(unix))]
    {
        ensure!(
            !path.to_string_lossy().starts_with("file:"),
            "refusing SQLite URI path {}",
            path.display()
        );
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
                                    format!(
                                        "inspecting SQLite ancestor directory {}",
                                        walk.display()
                                    )
                                });
                            }
                        }
                    }
                }
            }
        }
        let mut existing_len = None;
        for suffix in SQLITE_SIDECAR_SUFFIXES {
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
                    if suffix.is_empty() {
                        existing_len = Some(meta.len());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("inspecting SQLite path {}", candidate.display())
                    });
                }
            }
        }
        Ok(SqlitePathGuard {
            open_path: path.to_path_buf(),
            existing_len,
        })
    }
}

/// Inspect an existing non-empty SQLite database in read-only mode BEFORE opening read-write
/// or issuing mutating PRAGMAs (such as `PRAGMA journal_mode=WAL`), so foreign or other-project
/// databases remain byte-for-byte untouched on disk.
fn preflight_verify_existing_db(root: &Path, path: &Path, existing_len: Option<u64>) -> Result<()> {
    if existing_len.is_none_or(|len| len == 0) {
        return Ok(());
    }
    let ro = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
            | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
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

pub(super) fn system_time_to_unix_nanos(t: std::time::SystemTime) -> i64 {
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
        let (is_new_file, mut db) = if path == Path::new(":memory:") {
            let db = Connection::open_in_memory_with_flags(
                rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                    | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            (true, db)
        } else {
            let guard = inspect_and_pin_sqlite_paths(path)?;
            let open_path = guard.open_path();
            preflight_verify_existing_db(&root, open_path, guard.existing_len())?;
            let is_new_file = guard.existing_len().is_none();
            let db = Connection::open_with_flags(
                open_path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                    | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
                    | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )?;
            guard.verify_post_open(open_path)?;
            (is_new_file, db)
        };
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
                tx.execute_batch(include_str!("../v2.sql"))?;
            }
            if version < 3 {
                tx.execute_batch(include_str!("../v3.sql"))?;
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
