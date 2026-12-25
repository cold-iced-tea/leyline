use super::super::*;
use super::{MAX_INDEX_FILE_BYTES, MAX_SCRY_ARCHES, sha_bytes, system_time_to_unix_nanos};
use std::io::Read;

#[derive(Default)]
pub(super) struct Changed {
    pub(super) files: HashSet<String>,
    pub(super) names: HashSet<String>,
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
            0i64,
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
            path, "file", name, path, 1i64, 1i64, "", "", "", "", true, false, 0i64, 0i64
        ],
    )?;
    changed.definitions(db, path)?;
    Ok(())
}

pub(super) struct PendingFile {
    pub(super) full_path: PathBuf,
    pub(super) rel_path: String,
    pub(super) rust: bool,
    pub(super) time: i64,
    pub(super) ctime: i64,
    pub(super) meta_len: u64,
    pub(super) prev: Option<(i64, String, Option<i64>)>,
}

pub(super) enum ProcessedFile {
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

pub(super) enum OpenRegularOutcome {
    File(fs::File),
    NonRegular,
}

pub(super) fn open_regular_nofollow(path: &Path) -> std::io::Result<OpenRegularOutcome> {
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

pub(super) fn process_pending_file(
    parsers: &mut parse::Parsers,
    item: &PendingFile,
) -> Result<ProcessedFile> {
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

pub(super) fn refresh(db: &Connection, root: &Path) -> Result<(Changed, bool, Vec<ProcessedFile>)> {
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
                    .execute(params![rel_path, if *rust { "rust" } else { "python" }, time, hash, i64::try_from(*line_count)?, indexed_at, ctime])?;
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
pub(super) fn validate_scry_endpoint(raw: &str) -> Result<String> {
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
pub(super) fn ingest(db: &Connection, v: &V) -> Result<()> {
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
            params![endpoint_a, endpoint_b, i64::try_from(weight)?],
        )?;
    }
    Ok(())
}
