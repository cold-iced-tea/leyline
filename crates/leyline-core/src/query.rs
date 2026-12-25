use super::*;
use std::io::Read;

/// Hard cap on source file bytes read by `query::read` (4 MiB).
pub const MAX_READ_FILE_BYTES: usize = 4 * 1024 * 1024;
/// Hard cap on claims processed in a single `claim-check` batch.
pub const MAX_CLAIMS_BATCH: usize = 1024;

pub(crate) fn open_confined_regular_file(root: &Path, norm: &str) -> Result<fs::File> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::OpenOptionsExt;

        #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
        const O_DIRECTORY: i32 = 0o200000;
        #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
        const O_NOFOLLOW: i32 = 0o400000;
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        const O_DIRECTORY: i32 = 0o40000;
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        const O_NOFOLLOW: i32 = 0o100000;
        #[cfg(target_os = "linux")]
        const O_RDONLY: i32 = 0;
        #[cfg(target_os = "linux")]
        const O_CLOEXEC: i32 = 0o2000000;
        #[cfg(target_os = "linux")]
        const O_NONBLOCK: i32 = 0o4000;
        #[cfg(target_os = "linux")]
        const ELOOP_ERRNO: i32 = 40;
        #[cfg(target_os = "linux")]
        const ENOTDIR_ERRNO: i32 = 20;

        #[cfg(target_os = "macos")]
        const O_RDONLY: i32 = 0;
        #[cfg(target_os = "macos")]
        const O_DIRECTORY: i32 = 0x100000;
        #[cfg(target_os = "macos")]
        const O_NOFOLLOW: i32 = 0x0100;
        #[cfg(target_os = "macos")]
        const O_CLOEXEC: i32 = 0x1000000;
        #[cfg(target_os = "macos")]
        const O_NONBLOCK: i32 = 0x0004;
        #[cfg(target_os = "macos")]
        const ELOOP_ERRNO: i32 = 62;
        #[cfg(target_os = "macos")]
        const ENOTDIR_ERRNO: i32 = 20;

        unsafe extern "C" {
            fn openat(dirfd: i32, pathname: *const std::ffi::c_char, flags: i32, ...) -> i32;
        }

        let comps: Vec<&std::ffi::OsStr> = Path::new(norm)
            .components()
            .map(|c| c.as_os_str())
            .collect();
        ensure!(
            !comps.is_empty(),
            "refusing invalid or root-escaping path `{norm}`"
        );

        let root_file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            .open(root)
            .map_err(|err| {
                if matches!(err.raw_os_error(), Some(ELOOP_ERRNO) | Some(ENOTDIR_ERRNO)) {
                    anyhow::anyhow!(
                        "refusing symlink or non-directory repo root `{}`: {err}",
                        root.display()
                    )
                } else {
                    anyhow::Error::new(err)
                        .context(format!("opening repo root `{}`", root.display()))
                }
            })?;
        let mut dir_fd: OwnedFd = root_file.into();

        for comp in &comps[..comps.len() - 1] {
            let c_comp = CString::new(comp.as_bytes())
                .with_context(|| format!("invalid path component in `{norm}`"))?;
            // SAFETY: `dir_fd` is a live directory fd and `c_comp` is a NUL-terminated path component.
            let fd = unsafe {
                openat(
                    dir_fd.as_raw_fd(),
                    c_comp.as_ptr(),
                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
                )
            };
            if fd < 0 {
                let err = std::io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(ELOOP_ERRNO) | Some(ENOTDIR_ERRNO)) {
                    anyhow::bail!("refusing symlink in repo path `{norm}`: {err}");
                }
                return Err(err).with_context(|| format!("inspecting repo file `{norm}`"));
            }
            // SAFETY: `fd` is a newly opened non-negative file descriptor owned by this scope.
            dir_fd = unsafe { OwnedFd::from_raw_fd(fd) };
        }

        let leaf = comps[comps.len() - 1];
        let c_leaf = CString::new(leaf.as_bytes())
            .with_context(|| format!("invalid path component in `{norm}`"))?;
        // SAFETY: `dir_fd` is a live directory fd and `c_leaf` is a NUL-terminated filename.
        let fd = unsafe {
            openat(
                dir_fd.as_raw_fd(),
                c_leaf.as_ptr(),
                O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ELOOP_ERRNO) {
                anyhow::bail!("refusing symlink in repo path `{norm}`: {err}");
            }
            return Err(err).with_context(|| format!("opening repo file `{norm}`"));
        }
        // SAFETY: `fd` is a newly opened non-negative file descriptor owned by this `File`.
        let file = unsafe { fs::File::from_raw_fd(fd) };
        ensure!(
            file.metadata()?.file_type().is_file(),
            "refusing non-regular repo file `{norm}`"
        );
        Ok(file)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let mut cur = root.to_path_buf();
        for comp in Path::new(norm).components() {
            cur.push(comp.as_os_str());
            let meta = fs::symlink_metadata(&cur)
                .with_context(|| format!("inspecting repo file `{norm}`"))?;
            ensure!(
                !meta.file_type().is_symlink(),
                "refusing symlink in repo path `{norm}`"
            );
        }
        let meta =
            fs::symlink_metadata(&cur).with_context(|| format!("inspecting repo file `{norm}`"))?;
        ensure!(
            meta.file_type().is_file(),
            "refusing non-regular repo file `{norm}`"
        );
        let canon_root = root.canonicalize()?;
        let canon_file = cur.canonicalize()?;
        ensure!(
            canon_file.starts_with(&canon_root),
            "refusing repo file outside root `{norm}`"
        );
        let file = fs::File::open(&cur).with_context(|| format!("opening repo file `{norm}`"))?;
        ensure!(
            file.metadata()?.file_type().is_file(),
            "refusing non-regular repo file `{norm}`"
        );
        Ok(file)
    }
}

fn read_confined_regular_file(root: &Path, rel: &str) -> Result<String> {
    let norm = crate::aspect::normalize_rel_path(rel)
        .with_context(|| format!("refusing invalid or root-escaping path `{rel}`"))?;
    let file = open_confined_regular_file(root, &norm)?;
    let mut buf = Vec::new();
    file.take(MAX_READ_FILE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("reading repo file `{norm}`"))?;
    ensure!(
        buf.len() <= MAX_READ_FILE_BYTES,
        "repo file `{norm}` exceeds {MAX_READ_FILE_BYTES} bytes"
    );
    String::from_utf8(buf).with_context(|| format!("invalid UTF-8 in repo file `{norm}`"))
}
fn miss() -> V {
    json!({"status":"not_found","do_not_infer":true,"note":"Try an exact symbol ID (path:scope::name) or repository-relative file path."})
}
const READ_SQL: &str = "SELECT n.id,n.start_line,n.end_line,n.kind,n.signature,n.signature_hash,n.body_hash,n.doc_hash,n.quarantined,n.file_path,n.start_byte,n.end_byte,sha256 FROM nodes n JOIN files USING(file_path) WHERE n.id=?";
const FIND_EXACT_QUARANTINED_SQL: &str = "SELECT n.id,n.start_line,n.end_line,n.kind,n.signature,n.signature_hash,n.body_hash,n.doc_hash,n.quarantined,n.file_path,n.start_byte,n.end_byte FROM nodes n
WHERE n.quarantined!=0 AND (?1 IS NULL OR n.kind=?1) AND n.id=?2
LIMIT ?3";
const FIND_SQL: &str = "WITH hits AS MATERIALIZED (SELECT rowid,rank FROM nodes_fts WHERE nodes_fts MATCH ?1)
SELECT n.id,n.start_line,n.end_line,n.kind,n.signature,n.signature_hash,n.body_hash,n.doc_hash,n.quarantined,n.file_path,n.start_byte,n.end_byte,n.is_test,n.name FROM nodes n LEFT JOIN hits h ON h.rowid=n.rowid
WHERE ((?5=0 AND n.quarantined=0) OR (?5!=0 AND n.quarantined!=0)) AND (?2 IS NULL OR n.kind=?2) AND (n.id=?3 OR n.name=?3 OR h.rowid IS NOT NULL OR instr(n.file_path,?3)>0)
ORDER BY n.id=?3 DESC,n.name=?3 DESC,h.rank IS NULL,h.rank,n.id LIMIT ?4";
const BODY_FTS_SQL: &str = "WITH body_hits AS MATERIALIZED (SELECT nb.node_id,f.rank FROM nodes_body_fts f JOIN node_bodies nb ON nb.rowid=f.rowid WHERE nodes_body_fts MATCH ?1)
SELECT n.id,n.start_line,n.end_line,n.kind,n.signature,n.signature_hash,n.body_hash,n.doc_hash,n.quarantined,n.file_path,n.start_byte,n.end_byte,n.is_test FROM nodes n JOIN body_hits b ON b.node_id=n.id
WHERE ((?4=0 AND n.quarantined=0) OR (?4!=0 AND n.quarantined!=0)) AND (?2 IS NULL OR n.kind=?2)
ORDER BY (n.kind IN ('module','class','trait')),b.rank,n.id LIMIT ?3";
const RELAXED_HEADER_SQL: &str = "WITH relaxed_header AS MATERIALIZED (SELECT rowid,bm25(nodes_fts) AS rank FROM nodes_fts WHERE nodes_fts MATCH ?1)
SELECT n.id,n.start_line,n.end_line,n.kind,n.signature,n.signature_hash,n.body_hash,n.doc_hash,n.quarantined,n.file_path,n.start_byte,n.end_byte,n.is_test FROM nodes n JOIN relaxed_header h ON h.rowid=n.rowid
WHERE ((?4=0 AND n.quarantined=0) OR (?4!=0 AND n.quarantined!=0)) AND n.kind!='file' AND (?2 IS NULL OR n.kind=?2)
ORDER BY h.rank,n.id LIMIT ?3";
const RELAXED_BODY_SQL: &str = "WITH relaxed_body AS MATERIALIZED (SELECT nb.node_id,bm25(nodes_body_fts) AS rank FROM nodes_body_fts f JOIN node_bodies nb ON nb.rowid=f.rowid WHERE nodes_body_fts MATCH ?1)
SELECT n.id,n.start_line,n.end_line,n.kind,n.signature,n.signature_hash,n.body_hash,n.doc_hash,n.quarantined,n.file_path,n.start_byte,n.end_byte,n.is_test FROM nodes n JOIN relaxed_body b ON b.node_id=n.id
WHERE ((?4=0 AND n.quarantined=0) OR (?4!=0 AND n.quarantined!=0)) AND n.kind!='file' AND (?2 IS NULL OR n.kind=?2)
ORDER BY (n.kind IN ('module','class','trait')),b.rank,n.id LIMIT ?3";
const NODE_BY_ID_SQL: &str = "SELECT n.id,n.start_line,n.end_line,n.kind,n.signature,n.signature_hash,n.body_hash,n.doc_hash,n.quarantined,n.file_path,n.start_byte,n.end_byte FROM nodes n WHERE n.id=?1";

fn row_usize(r: &rusqlite::Row, idx: usize) -> rusqlite::Result<usize> {
    let v = r.get::<_, i64>(idx)?;
    usize::try_from(v).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(idx, rusqlite::types::Type::Integer, Box::new(e))
    })
}

fn node(r: &rusqlite::Row, fold: bool) -> rusqlite::Result<V> {
    let t = |i: usize| r.get::<_, String>(i);
    let i = |j: usize| row_usize(r, j);
    if fold {
        Ok(json!({
            "symbol_id": t(0)?,
            "start_line": i(1)?,
            "end_line": i(2)?,
            "quarantined": i(8)? != 0
        }))
    } else {
        Ok(json!({
            "symbol_id": t(0)?,
            "start_line": i(1)?,
            "end_line": i(2)?,
            "kind": t(3)?,
            "signature": t(4)?,
            "signature_hash": t(5)?,
            "body_hash": t(6)?,
            "doc_hash": t(7)?,
            "quarantined": i(8)? != 0,
            "file_path": t(9)?
        }))
    }
}
pub fn read(db: &Connection, root: &Path, id: &str, imports: bool) -> Result<V> {
    let Some((mut v, start, end, hash)) = db
        .prepare_cached(READ_SQL)?
        .query_row([id], |r| {
            Ok((
                node(r, false)?,
                row_usize(r, 10)?,
                row_usize(r, 11)?,
                r.get::<_, String>(12)?,
            ))
        })
        .optional()?
    else {
        return Ok(miss());
    };
    if v["quarantined"] == true {
        v["status"] = json!("quarantined");
        return Ok(v);
    }
    let path = required(&v, "file_path")?;
    let source = read_confined_regular_file(root, path)?;
    ensure!(
        db::sha(&source) == hash,
        "source changed during query, retry"
    );
    let header = if imports {
        Some(
            db.prepare("SELECT dst_id FROM edges WHERE src_file=? AND kind='IMPORTS' ORDER BY id")?
                .query_map([path], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?,
        )
    } else {
        None
    };
    v["source"] = json!(source.get(start..end).context("invalid span")?);
    v["status"] = json!("ok");
    if let Some(h) = header {
        v["imports"] = json!(h)
    }
    Ok(v)
}
use crate::evidence::{
    self, CandidateInput, CandidateRankKey, QueryModel, is_stopword, is_stub_callable,
    is_token_char, normalize_prose, split_lexical_tokens, strip_combining_marks,
};

fn query_tokens_with_fallback(q: &str, keep_colon: bool) -> (Vec<&str>, bool) {
    let raw: Vec<&str> = q
        .split(|c: char| !is_token_char(c, keep_colon))
        .filter(|s| !s.is_empty())
        .collect();
    if !q.contains(' ') {
        return (raw, false);
    }
    let filtered: Vec<&str> = raw
        .iter()
        .copied()
        .filter(|s| {
            !matches!(
                normalize_prose(s).as_str(),
                "find" | "show" | "me" | "the" | "please" | "function" | "where" | "is"
            )
        })
        .collect();
    if filtered.is_empty() {
        (raw, true)
    } else {
        (filtered, false)
    }
}
fn query_tokens(q: &str, keep_colon: bool) -> Vec<&str> {
    query_tokens_with_fallback(q, keep_colon).0
}
fn fts_terms(tokens: &[&str], prefix: bool, op: &str) -> String {
    tokens
        .iter()
        .map(|s| {
            let clean = strip_combining_marks(s);
            if prefix {
                format!("\"{clean}\"*")
            } else {
                format!("\"{clean}\"")
            }
        })
        .collect::<Vec<_>>()
        .join(op)
}
fn relaxed_tokens(q: &str) -> Vec<&str> {
    let mut seen = HashSet::new();
    let mut out = vec![];
    for tok in split_lexical_tokens(q) {
        if tok.len() < 3 {
            continue;
        }
        let norm = normalize_prose(tok);
        if is_stopword(&norm) || !seen.insert(norm) {
            continue;
        }
        out.push(tok);
    }
    out
}
/// How many relaxed (OR) candidates to read before the confidence filter keeps `limit`.
fn relaxed_pool(limit: u64) -> u64 {
    limit.saturating_mul(4).clamp(20, 200)
}

type SourceCache = std::collections::HashMap<String, Option<String>>;

/// Recover the original newline-preserving signature slice from disk when a single-line
/// stored signature contains an interior line comment (`//` in Rust, `#` in Python), so
/// line-comment masking does not swallow real parameters or struct fields that followed on
/// later lines. Falls back to the stored signature if the file is unavailable or modified.
fn unflattened_signature<'a>(
    db: &Connection,
    root: &Path,
    src_cache: &mut SourceCache,
    path: &str,
    (start_byte, end_byte): (usize, usize),
    sig: &'a str,
    body: &str,
) -> std::borrow::Cow<'a, str> {
    if sig.contains('\n') || end_byte <= start_byte {
        return std::borrow::Cow::Borrowed(sig);
    }
    let needs_raw = if path.ends_with(".py") {
        sig.contains('#')
    } else {
        let stripped = crate::marain::strip_docstrings_from_signature(sig.trim());
        stripped.contains("//") || (stripped.is_empty() && !sig.trim().is_empty())
    };
    if !needs_raw {
        return std::borrow::Cow::Borrowed(sig);
    }
    if !src_cache.contains_key(path) {
        let loaded = (|| -> Option<String> {
            let expected_sha: String = db
                .prepare_cached("SELECT sha256 FROM files WHERE file_path=?")
                .ok()?
                .query_row([path], |r| r.get(0))
                .optional()
                .ok()??;
            let src = read_confined_regular_file(root, path).ok()?;
            if db::sha(&src) == expected_sha {
                Some(src)
            } else {
                None
            }
        })();
        src_cache.insert(path.to_owned(), loaded);
    }
    let Some(Some(src)) = src_cache.get(path) else {
        return std::borrow::Cow::Borrowed(sig);
    };
    let Some(node_src) = src.get(start_byte..end_byte) else {
        return std::borrow::Cow::Borrowed(sig);
    };
    let raw_sig = if body.is_empty() {
        node_src
    } else if let Some(pos) = node_src.rfind(body) {
        &node_src[..pos]
    } else {
        return std::borrow::Cow::Borrowed(sig);
    };
    std::borrow::Cow::Owned(raw_sig.to_owned())
}

fn evaluate_node_by_id(
    db: &Connection,
    root: &Path,
    src_cache: &mut SourceCache,
    id: &str,
    qmodel: &QueryModel,
) -> Result<Option<(String, evidence::CandidateEvidence)>> {
    let Some((name, kind, path, start_byte, end_byte, sig, body)) = db
        .prepare_cached(
            "SELECT n.name,n.kind,n.file_path,n.start_byte,n.end_byte,coalesce(n.signature,''),coalesce(b.body,'') FROM nodes n LEFT JOIN node_bodies b ON b.node_id=n.id WHERE n.id=?",
        )?
        .query_row([id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                row_usize(r, 3)?,
                row_usize(r, 4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
            ))
        })
        .optional()?
    else {
        return Ok(None);
    };
    let sig_for_ev = unflattened_signature(
        db,
        root,
        src_cache,
        &path,
        (start_byte, end_byte),
        &sig,
        &body,
    );
    let cand = CandidateInput {
        id,
        name: &name,
        kind: &kind,
        path: &path,
        sig: sig_for_ev.as_ref(),
        body: &body,
    };
    let ev = evidence::evaluate_candidate(qmodel, &cand);
    Ok(Some((name, ev)))
}

/// Veto non-identity prose header/body hits whose symbol asserts the opposite polarity of the
/// query (`disable_cache` for `enable cache`, `deny_access` for `allow access`,
/// `export_without_compression` for `export with compression`) or lacks code-backed evidence
/// for an explicit requested polarity action (words found only in documentation cannot back the
/// requested action). Exact symbol IDs and exact bare names are never vetoed.
fn veto_opposite_polarity(
    db: &Connection,
    root: &Path,
    src_cache: &mut SourceCache,
    q: &str,
    qmodel: &QueryModel,
    id: &str,
) -> Result<bool> {
    if !q.contains(char::is_whitespace) || q.contains("::") || id == q {
        return Ok(false);
    }
    let Some((name, ev)) = evaluate_node_by_id(db, root, src_cache, id, qmodel)? else {
        return Ok(false);
    };
    Ok(name != q && (ev.opposite_polarity || ev.missing_polarity_action))
}

/// Evaluate one relaxed (any-word) candidate through the shared evidence model.
fn relaxed_hit_is_confident(
    db: &Connection,
    root: &Path,
    src_cache: &mut SourceCache,
    id: &str,
    qmodel: &QueryModel,
) -> Result<bool> {
    if qmodel.concepts.is_empty() && qmodel.verbatim_code_tokens.is_empty() {
        return Ok(false);
    }
    Ok(evaluate_node_by_id(db, root, src_cache, id, qmodel)?
        .is_some_and(|(_, ev)| ev.qualifies_relaxed(qmodel)))
}

/// Whether a symbol lives in test code: a test node, or a file under a test directory or named
/// like a test module.
fn is_test_path(path: &str) -> bool {
    path.split('/').any(|seg| {
        let stem = seg.split('.').next().unwrap_or(seg);
        matches!(stem, "test" | "tests" | "testing" | "conftest")
            || stem.starts_with("test_")
            || stem.ends_with("_test")
            || stem.ends_with("_tests")
    })
}

fn node_with_test(r: &rusqlite::Row, fold: bool) -> rusqlite::Result<(V, bool)> {
    let v = node(r, fold)?;
    let path = r.get_ref(9)?.as_str()?;
    let test = r.get::<_, i64>(12)? != 0 || is_test_path(path);
    Ok((v, test))
}

#[allow(clippy::too_many_arguments)]
fn header_candidates(
    db: &Connection,
    root: &Path,
    src_cache: &mut SourceCache,
    q: &str,
    qmodel: &QueryModel,
    detail: &str,
    kind: Option<&str>,
    limit: u64,
    terms: &str,
    q_flag: i64,
) -> Result<Vec<V>> {
    let wants_test = qmodel.wants_test;
    let prose = q.contains(char::is_whitespace) && !q.contains("::");
    let pool = if prose || !wants_test {
        relaxed_pool(limit)
    } else {
        limit
    };
    let pool_i64 = i64::try_from(pool)?;
    let mut rows = db
        .prepare_cached(FIND_SQL)?
        .query_map(params![terms, kind, q, pool_i64, q_flag], |r| {
            let (v, test) = node_with_test(r, detail == "fold")?;
            let id = r.get_ref(0)?.as_str()?;
            let name = r.get_ref(13)?.as_str()?;
            let tier: u8 = if id == q {
                0
            } else if name == q {
                1
            } else {
                2
            };
            let penalize_test = tier > 0 && !wants_test && test;
            Ok((tier, penalize_test, v))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if !wants_test {
        rows.sort_by_key(|(tier, penalize_test, _)| (*tier, *penalize_test));
    }
    let mut out = Vec::with_capacity(limit as usize);
    for (_, _, row) in rows {
        if prose
            && let Some(id) = row["symbol_id"].as_str()
            && veto_opposite_polarity(db, root, src_cache, q, qmodel, id)?
        {
            continue;
        }
        out.push(row);
        if out.len() >= limit as usize {
            break;
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn find_candidates(
    db: &Connection,
    root: &Path,
    src_cache: &mut SourceCache,
    q: &str,
    qmodel: &QueryModel,
    detail: &str,
    kind: Option<&str>,
    limit: u64,
    terms: &str,
    tokens_fell_back: bool,
    quarantined: bool,
    initial: Option<Vec<V>>,
) -> Result<Vec<V>> {
    let q_flag: i64 = i64::from(quarantined);
    let wants_test = qmodel.wants_test;
    let mut matches = match initial {
        Some(rows) => rows,
        None => header_candidates(
            db, root, src_cache, q, qmodel, detail, kind, limit, terms, q_flag,
        )?,
    };
    if matches.len() < limit as usize && !q.contains("::") {
        let body_tokens = query_tokens(q, false);
        if body_tokens.iter().any(|t| t.len() >= 3) {
            let body_terms = fts_terms(&body_tokens, false, " AND ");
            let seen: HashSet<String> = matches
                .iter()
                .filter_map(|v| v["symbol_id"].as_str().map(str::to_owned))
                .collect();
            let prose = q.contains(char::is_whitespace);
            let pool = if prose || !wants_test {
                relaxed_pool(limit)
            } else {
                limit
            };
            let pool_i64 = i64::try_from(pool)?;
            let mut body_matches = db
                .prepare_cached(BODY_FTS_SQL)?
                .query_map(params![body_terms, kind, pool_i64, q_flag], |r| {
                    node_with_test(r, detail == "fold")
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if !wants_test {
                body_matches.sort_by_key(|(_, test)| *test);
            }
            for (mut row, _) in body_matches {
                let Some(id) = row["symbol_id"].as_str().map(str::to_owned) else {
                    continue;
                };
                if seen.contains(&id)
                    || (prose && veto_opposite_polarity(db, root, src_cache, q, qmodel, &id)?)
                {
                    continue;
                }
                row["match_kind"] = json!("body");
                matches.push(row);
                if matches.len() >= limit as usize {
                    break;
                }
            }
        }
    }
    if matches.is_empty() && q.contains(char::is_whitespace) {
        let relaxed = relaxed_tokens(q);
        let fallback_tokens: Vec<&str> = if relaxed.len() >= 2 {
            relaxed
        } else if tokens_fell_back {
            if !relaxed.is_empty() {
                relaxed
            } else {
                query_tokens(q, false)
            }
        } else {
            Vec::new()
        };
        if !fallback_tokens.is_empty() {
            let or_terms = fts_terms(&fallback_tokens, false, " OR ");
            let pool = relaxed_pool(limit);
            let pool_i64 = i64::try_from(pool)?;
            let mut seen = HashSet::new();
            let mut confident: Vec<(bool, V)> = Vec::new();
            let mut non_test_count = 0usize;
            for sql in [RELAXED_HEADER_SQL, RELAXED_BODY_SQL] {
                if non_test_count >= limit as usize {
                    break;
                }
                let rows = db
                    .prepare_cached(sql)?
                    .query_map(params![or_terms, kind, pool_i64, q_flag], |r| {
                        node_with_test(r, detail == "fold")
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                for (mut row, test) in rows {
                    let Some(id) = row["symbol_id"].as_str().map(str::to_owned) else {
                        continue;
                    };
                    if !seen.insert(id.clone())
                        || !relaxed_hit_is_confident(db, root, src_cache, &id, qmodel)?
                    {
                        continue;
                    }
                    let penalize_test = !wants_test && test;
                    row["match_kind"] = json!("relaxed");
                    if !penalize_test {
                        non_test_count += 1;
                    }
                    confident.push((penalize_test, row));
                    if non_test_count >= limit as usize {
                        break;
                    }
                }
            }
            if !wants_test {
                confident.sort_by_key(|(penalize_test, _)| *penalize_test);
            }
            matches.extend(confident.into_iter().take(limit as usize).map(|(_, v)| v));
        }
    }
    Ok(matches)
}

fn is_test_symbol(db: &Connection, id: &str) -> Result<bool> {
    let row = db
        .prepare_cached("SELECT is_test,file_path FROM nodes WHERE id=?1")?
        .query_row([id], |r| {
            Ok((r.get::<_, i64>(0)? != 0, r.get::<_, String>(1)?))
        })
        .optional()?;
    Ok(row.is_some_and(|(is_test, path)| is_test || is_test_path(&path)))
}

fn is_stub_symbol(db: &Connection, id: &str) -> Result<bool> {
    let row = db
        .prepare_cached(
            "SELECT n.kind,n.file_path,coalesce(b.body,'') FROM nodes n LEFT JOIN node_bodies b ON b.node_id=n.id WHERE n.id=?1",
        )?
        .query_row([id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })
        .optional()?;
    Ok(row.is_some_and(|(kind, path, body)| is_stub_callable(&kind, &path, &body)))
}

/// Re-rank a prose query's candidates using the shared tiered evidence model.
///
/// Scans healthy non-file symbols whose normalized name overlaps at least one query concept
/// (plus existing FTS hits so they are compared together), evaluates each with
/// `evidence::evaluate_candidate` using unflattened signatures when needed, discounts
/// `ExecCode` evidence supplied solely by calling or referencing a stronger matching definition,
/// enforces the shared code-backed qualification, polarity, and stub rules, and orders qualified
/// symbols by `CandidateRankKey`. Every promoted hit stays graded `"relaxed"`.
#[allow(clippy::too_many_arguments)]
fn rank_by_evidence(
    db: &Connection,
    root: &Path,
    src_cache: &mut SourceCache,
    qmodel: &QueryModel,
    detail: &str,
    kind: Option<&str>,
    limit: u64,
    matches: Vec<V>,
) -> Result<Vec<V>> {
    if qmodel.concepts.is_empty() {
        return Ok(matches);
    }
    let has_and_hit = matches
        .iter()
        .any(|m| m.get("match_kind").is_none() || m["match_kind"] == "body");
    let existing_ids: HashSet<String> = matches
        .iter()
        .filter_map(|m| m["symbol_id"].as_str().map(str::to_owned))
        .collect();
    let wants_test = qmodel.wants_test;
    let mut has_non_test_match = false;
    let mut has_non_stub_match = false;
    for m in &matches {
        let Some(id) = m["symbol_id"].as_str() else {
            continue;
        };
        if !wants_test && !has_non_test_match && !is_test_symbol(db, id)? {
            has_non_test_match = true;
        }
        if !has_non_stub_match && !is_stub_symbol(db, id)? {
            has_non_stub_match = true;
        }
    }

    let n = qmodel.concepts.len();
    let qualifies = |ev: &evidence::CandidateEvidence| -> bool {
        if ev.name_cov == 0 || ev.opposite_polarity || ev.missing_polarity_action {
            return false;
        }
        if has_and_hit {
            ev.code_cov == n
        } else if matches.is_empty() {
            ev.code_cov == n
                || (ev.is_callable && ev.code_cov > 0 && ev.code_cov + ev.prefix_unmatched_cov == n)
        } else {
            ev.qualifies_relaxed(qmodel)
        }
    };

    struct QualifiedCand {
        id: String,
        name: String,
        kind: String,
        path: String,
        sig: String,
        body: String,
        penalize_test: bool,
        is_existing: bool,
        ev: evidence::CandidateEvidence,
    }

    struct StrongDef {
        id: String,
        name: String,
        path: String,
        ident_sig_cov: usize,
        name_cov: usize,
        penalize_test: bool,
    }

    let mut stmt = db.prepare_cached(
        "SELECT n.id,n.name,n.kind,n.file_path,n.is_test,n.start_byte,n.end_byte,coalesce(n.signature,''),coalesce(b.body,'') FROM nodes n LEFT JOIN node_bodies b ON b.node_id=n.id WHERE n.quarantined=0 AND n.kind!='file' AND (?1 IS NULL OR n.kind=?1)",
    )?;
    let mut rows = stmt.query(params![kind])?;
    let mut qualified: Vec<QualifiedCand> = Vec::new();
    let mut strong_defs: Vec<StrongDef> = Vec::new();
    while let Some(r) = rows.next()? {
        let id = r.get_ref(0)?.as_str()?;
        let is_existing = existing_ids.contains(id);
        let name = r.get_ref(1)?.as_str()?;
        if !is_existing {
            let norm_name = normalize_prose(name);
            if !qmodel.name_might_match(&norm_name) {
                continue;
            }
        }
        let path = r.get_ref(3)?.as_str()?;
        let test = r.get::<_, i64>(4)? != 0 || is_test_path(path);
        let penalize_test = !wants_test && test;
        if !is_existing && (has_and_hit || has_non_test_match) && penalize_test {
            continue;
        }
        let sym_kind = r.get_ref(2)?.as_str()?;
        let start_byte = row_usize(r, 5)?;
        let end_byte = row_usize(r, 6)?;
        let sig = r.get_ref(7)?.as_str()?;
        let body = r.get_ref(8)?.as_str()?;
        let sig_for_ev =
            unflattened_signature(db, root, src_cache, path, (start_byte, end_byte), sig, body);
        let cand = CandidateInput {
            id,
            name,
            kind: sym_kind,
            path,
            sig: sig_for_ev.as_ref(),
            body,
        };
        let ev = evidence::evaluate_candidate(qmodel, &cand);
        if ev.opposite_polarity {
            continue;
        }
        let passes = qualifies(&ev) && !(has_non_stub_match && ev.is_stub);
        let is_strong_def = !ev.is_stub
            && !ev.missing_polarity_action
            && ev.name_cov > 0
            && (passes || is_existing || ev.qualifies_relaxed(qmodel));
        if is_strong_def {
            strong_defs.push(StrongDef {
                id: id.to_owned(),
                name: name.to_owned(),
                path: path.to_owned(),
                ident_sig_cov: ev.ident_sig_cov,
                name_cov: ev.name_cov,
                penalize_test,
            });
        }
        if passes {
            qualified.push(QualifiedCand {
                id: id.to_owned(),
                name: name.to_owned(),
                kind: sym_kind.to_owned(),
                path: path.to_owned(),
                sig: sig_for_ev.into_owned(),
                body: body.to_owned(),
                penalize_test,
                is_existing,
                ev,
            });
        }
    }
    if qualified.is_empty() {
        return Ok(matches);
    }

    // Discount `ExecCode` evidence supplied solely by calling or referencing a stronger
    // matching definition, so a caller does not displace the defining routine.
    let mut scored: Vec<CandidateRankKey> = Vec::with_capacity(qualified.len());
    for mut qcand in qualified {
        if !qcand.body.is_empty() && !strong_defs.is_empty() {
            let body_tokens = evidence::executable_body_tokens(&qcand.path, &qcand.body);
            let mut calls_targets: Option<HashSet<String>> = None;
            let mut excluded: HashSet<&str> = HashSet::new();
            for def in &strong_defs {
                if def.id == qcand.id || def.name == qcand.name {
                    continue;
                }
                if def.penalize_test && !qcand.penalize_test {
                    continue;
                }
                if (def.ident_sig_cov, def.name_cov) <= (qcand.ev.ident_sig_cov, qcand.ev.name_cov)
                    || def.name_cov < qcand.ev.name_cov
                {
                    continue;
                }
                if !body_tokens.contains(def.name.as_str()) {
                    continue;
                }
                let linked = if def.path == qcand.path || def.name_cov >= 2 {
                    true
                } else {
                    let targets = match calls_targets.as_ref() {
                        Some(t) => t,
                        None => {
                            let set = db
                                .prepare_cached(
                                    "SELECT dst_id FROM edges WHERE src_id=?1 AND kind='CALLS'",
                                )?
                                .query_map([&qcand.id], |r| r.get::<_, String>(0))?
                                .collect::<rusqlite::Result<HashSet<_>>>()?;
                            calls_targets.insert(set)
                        }
                    };
                    targets.contains(def.id.as_str())
                };
                if linked {
                    excluded.insert(def.name.as_str());
                }
            }
            if !excluded.is_empty() {
                let cand_input = CandidateInput {
                    id: &qcand.id,
                    name: &qcand.name,
                    kind: &qcand.kind,
                    path: &qcand.path,
                    sig: &qcand.sig,
                    body: &qcand.body,
                };
                qcand.ev =
                    evidence::evaluate_candidate_excluding_callees(qmodel, &cand_input, &excluded);
                if !qualifies(&qcand.ev) {
                    continue;
                }
            }
        }
        scored.push(
            qcand
                .ev
                .rank_key(qcand.penalize_test, !qcand.is_existing, qcand.id),
        );
    }
    if scored.is_empty() {
        return Ok(matches);
    }
    scored.sort();
    let mut out = Vec::with_capacity(limit as usize);
    let mut seen = HashSet::new();
    for key in scored.into_iter().take(limit as usize) {
        let Some(mut row) = db
            .prepare_cached(NODE_BY_ID_SQL)?
            .query_row([&key.id], |r| node(r, detail == "fold"))
            .optional()?
        else {
            continue;
        };
        row["match_kind"] = json!("relaxed");
        seen.insert(key.id);
        out.push(row);
    }
    for row in matches {
        if out.len() >= limit as usize {
            break;
        }
        if row["symbol_id"]
            .as_str()
            .is_some_and(|id| seen.contains(id))
        {
            continue;
        }
        out.push(row);
    }
    Ok(out)
}

fn hydrate_full_matches(db: &Connection, root: &Path, matches: &mut [V]) -> Result<()> {
    for v in matches {
        let match_kind = v.get("match_kind").cloned();
        *v = read(db, root, required(v, "symbol_id")?, false)?;
        if let Some(mk) = match_kind {
            v["match_kind"] = mk;
        }
    }
    Ok(())
}

/// Single exit point for every `find` reply that emits `matches`.
///
/// Any hit without a `match_kind` is read by JSON consumers (and Marain's default `conf=exact`)
/// as exact, so every exit path funnels through here: only the single `proven_exact` symbol ID
/// (if any) may stay unmarked; every other ungraded hit gets `"relaxed"`, while existing
/// `"body"` / `"relaxed"` grades, ordering, and quarantine flags are preserved.
fn emit_find_reply(
    db: &Connection,
    root: &Path,
    detail: &str,
    mut matches: Vec<V>,
    proven_exact: Option<&str>,
    quarantined: bool,
) -> Result<V> {
    for m in &mut matches {
        if m.get("match_kind").is_some() {
            continue;
        }
        if proven_exact.is_none() || m["symbol_id"].as_str() != proven_exact {
            m["match_kind"] = json!("relaxed");
        }
    }
    if detail == "full" {
        hydrate_full_matches(db, root, &mut matches)?;
    }
    if quarantined {
        Ok(json!({"status":"quarantined","quarantined":true,"do_not_infer":true,"matches":matches}))
    } else {
        Ok(json!({"status":"ok","matches":matches}))
    }
}
pub fn find(db: &Connection, root: &Path, a: &V) -> Result<V> {
    let q = required(a, "query")?.trim();
    let detail = match a.get("detail") {
        None | Some(V::Null) => "preview",
        Some(v) => v.as_str().context("detail must be a string")?,
    };
    ensure!(
        matches!(detail, "full" | "preview" | "fold"),
        "invalid detail"
    );
    let kind = match a.get("kind") {
        None | Some(V::Null) => None,
        Some(v) => Some(v.as_str().context("kind must be a string")?),
    };
    let raw_limit = match a.get("limit") {
        None | Some(V::Null) => 10,
        Some(v) => v.as_u64().context("limit must be a positive integer")?,
    };
    ensure!(raw_limit >= 1, "limit must be >= 1");
    let limit = raw_limit.min(if detail == "full" { 3 } else { 100 });
    let (header_tokens, tokens_fell_back) = query_tokens_with_fallback(q, true);
    let terms = fts_terms(&header_tokens, true, " AND ");
    if terms.is_empty() {
        return Ok(miss());
    }
    let qmodel = QueryModel::from_query(q);
    let mut src_cache = SourceCache::new();
    let healthy_header = header_candidates(
        db,
        root,
        &mut src_cache,
        q,
        &qmodel,
        detail,
        kind,
        limit,
        &terms,
        0,
    )?;
    if healthy_header.is_empty() {
        let limit_i64 = i64::try_from(limit)?;
        let exact_quarantined = db
            .prepare_cached(FIND_EXACT_QUARANTINED_SQL)?
            .query_map(params![kind, q, limit_i64], |r| node(r, detail == "fold"))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if !exact_quarantined.is_empty() {
            return emit_find_reply(db, root, detail, exact_quarantined, Some(q), true);
        }
    }
    let mut matches = find_candidates(
        db,
        root,
        &mut src_cache,
        q,
        &qmodel,
        detail,
        kind,
        limit,
        &terms,
        tokens_fell_back,
        false,
        Some(healthy_header),
    )?;
    let exact_full_id = matches
        .iter()
        .any(|m| m.get("match_kind").is_none() && m["symbol_id"].as_str() == Some(q));
    if q.contains(char::is_whitespace) && !exact_full_id && !q.contains("::") {
        matches = rank_by_evidence(
            db,
            root,
            &mut src_cache,
            &qmodel,
            detail,
            kind,
            limit,
            matches,
        )?;
    }
    if matches.is_empty() {
        let quarantined_matches = find_candidates(
            db,
            root,
            &mut src_cache,
            q,
            &qmodel,
            detail,
            kind,
            limit,
            &terms,
            tokens_fell_back,
            true,
            None,
        )?;
        if !quarantined_matches.is_empty() {
            return emit_find_reply(db, root, detail, quarantined_matches, None, true);
        }
        return Ok(miss());
    }
    let proven = if matches.iter().any(|m| m.get("match_kind").is_none()) {
        proven_exact_id(db, q, kind)?
    } else {
        None
    };
    emit_find_reply(db, root, detail, matches, proven.as_deref(), false)
}

/// The one healthy symbol a query names with proof, if any.
///
/// A `find` hit without a `match_kind` is read as exact (JSON consumers and Marain's default
/// `conf=exact`), so only identity may stay unmarked: the query is the hit's full symbol ID, or
/// it is a bare name that exactly one healthy symbol (of the requested kind) carries. A name
/// shared by symbols in different modules, files, impls or test helpers proves none of them.
fn proven_exact_id(db: &Connection, q: &str, kind: Option<&str>) -> Result<Option<String>> {
    let by_id = db
        .prepare_cached(
            "SELECT id FROM nodes WHERE id=?1 AND quarantined=0 AND (?2 IS NULL OR kind=?2)",
        )?
        .query_row(params![q, kind], |r| r.get::<_, String>(0))
        .optional()?;
    if by_id.is_some() {
        return Ok(by_id);
    }
    let mut stmt = db.prepare_cached(
        "SELECT id FROM nodes WHERE name=?1 AND quarantined=0 AND (?2 IS NULL OR kind=?2) LIMIT 2",
    )?;
    let named = stmt
        .query_map(params![q, kind], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(match <[String; 1]>::try_from(named) {
        Ok([only]) => Some(only),
        Err(_) => None,
    })
}
pub fn deps(db: &Connection, a: &V) -> Result<V> {
    let id = required(a, "symbol_id")?;
    let dir = match a.get("direction") {
        None | Some(V::Null) => "both",
        Some(v) => v.as_str().context("direction must be a string")?,
    };
    let hops = match a.get("hops") {
        None | Some(V::Null) => 1,
        Some(v) => v.as_u64().context("hops must be 1")?,
    };
    ensure!(
        matches!(dir, "in" | "out" | "both") && hops == 1,
        "expected one hop and in/out/both"
    );
    let edge_kinds_filter: Option<Vec<&str>> = match a.get("edge_kinds") {
        None | Some(V::Null) => None,
        Some(v) => {
            let arr = v
                .as_array()
                .context("edge_kinds must be an array of strings")?;
            let mut kinds = Vec::with_capacity(arr.len());
            for item in arr {
                kinds.push(
                    item.as_str()
                        .context("edge_kinds entries must be strings")?,
                );
            }
            Some(kinds)
        }
    };
    let Some((quarantined, sig_hash, body_hash)) = db
        .query_row(
            "SELECT quarantined, signature_hash, body_hash FROM nodes WHERE id=?",
            [id],
            |r| {
                Ok((
                    r.get::<_, i64>(0)? != 0,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            },
        )
        .optional()?
    else {
        return Ok(miss());
    };
    if quarantined {
        return Ok(json!({
            "status": "quarantined",
            "symbol_id": id,
            "quarantined": true,
            "signature_hash": sig_hash,
            "body_hash": body_hash,
            "edges": []
        }));
    }
    let mut edges = vec![];
    let mut tree = id.to_string();
    let mut stmt = match dir {
        "out" => db.prepare_cached(
            "SELECT src_id,dst_id,kind,confidence,metadata_json FROM edges WHERE src_id=?1 ORDER BY kind,src_id,dst_id,id",
        )?,
        "in" => db.prepare_cached(
            "SELECT src_id,dst_id,kind,confidence,metadata_json FROM edges WHERE dst_id=?1 ORDER BY kind,src_id,dst_id,id",
        )?,
        _ => db.prepare_cached(
            "SELECT src_id,dst_id,kind,confidence,metadata_json FROM edges WHERE src_id=?1 OR dst_id=?1 ORDER BY kind,src_id,dst_id,id",
        )?,
    };
    let mut rows = stmt.query([id])?;
    while let Some(r) = rows.next()? {
        let src = r.get_ref(0)?.as_str()?;
        let dst = r.get_ref(1)?.as_str()?;
        let k = r.get_ref(2)?.as_str()?;
        if edge_kinds_filter
            .as_ref()
            .is_some_and(|kinds| !kinds.contains(&k))
        {
            continue;
        }
        let (arrow, other) = if src == id && dir != "in" {
            ("->", dst)
        } else {
            ("<-", src)
        };
        use std::fmt::Write;
        let _ = write!(tree, "\n  {arrow} {k} {other}");
        let conf = r.get_ref(3)?.as_str()?;
        let meta = r.get_ref(4)?.as_str()?;
        edges.push(json!({"src_id":src,"dst_id":dst,"kind":k,"confidence":conf,"metadata":serde_json::from_str::<V>(meta)?}));
    }
    Ok(json!({"status":"ok","tree":tree,"edges":edges}))
}
pub fn sweep(db: &Connection, finalize: bool) -> Result<Vec<String>> {
    let mut stmt=db.prepare_cached("SELECT claim_id,status,CASE
WHEN n.id IS NULL THEN 'UNKNOWN'
WHEN n.quarantined THEN CASE WHEN ? THEN 'UNKNOWN' ELSE 'DIRTY_SUSPENDED' END
WHEN tier!='doc' AND anchored_sig_hash!=signature_hash THEN 'UNKNOWN'
WHEN tier IN ('impl','ident') AND anchored_body_hash!=body_hash THEN 'UNKNOWN'
WHEN tier='doc' AND anchored_doc_hash!=doc_hash THEN 'UNKNOWN'
WHEN tier='ident' AND NOT EXISTS(SELECT 1 FROM identifier_scope_register WHERE symbol_id=n.id AND ident_name=c.bound_ident) THEN 'UNKNOWN'
ELSE verdict END FROM claim_anchors c LEFT JOIN nodes n ON c.symbol_id=n.id WHERE status!='UNKNOWN' ORDER BY claim_id")?;
    let mut invalid = vec![];
    let changes = stmt
        .query_map([finalize], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (id, old, new) in changes {
        if old != new {
            db.execute(
                "UPDATE claim_anchors SET status=?,updated_at=? WHERE claim_id=?",
                params![new, now(), id],
            )?;
            if new == "UNKNOWN" {
                invalid.push(id)
            }
        }
    }
    Ok(invalid)
}
fn normalize_claim_id(raw: &str) -> Result<&str> {
    ensure!(
        !raw.chars()
            .any(|c| c.is_control() || ::marain::atom::is_invisible_or_bidi_format(c)),
        "claim_id must not contain control or invisible characters"
    );
    let claim = raw.trim();
    ensure!(
        !claim.is_empty() && !::marain::atom::is_blank_or_invisible(claim),
        "claim_id must not be blank or invisible"
    );
    Ok(claim)
}

fn opt_str<'a>(item: &'a V, key: &str) -> Result<Option<&'a str>> {
    match item.get(key) {
        None | Some(V::Null) => Ok(None),
        Some(v) => Ok(Some(
            v.as_str()
                .with_context(|| format!("{key} must be a string"))?,
        )),
    }
}

fn anchor(db: &Connection, task: &str, item: &V) -> Result<String> {
    let claim = normalize_claim_id(required(item, "claim_id")?)?;
    let id = required(item, "symbol_id")?;
    let tier = required(item, "tier")?;
    let verdict = opt_str(item, "status")?.unwrap_or("TRUE");
    let sig = required(item, "expected_sig_hash")?;
    let body = required(item, "expected_body_hash")?;
    let ident = if tier == "ident" {
        Some(required(item, "bound_ident")?)
    } else {
        ensure!(
            item.get("bound_ident").is_none_or(V::is_null),
            "bound_ident is only allowed for tier `ident`"
        );
        None
    };
    let expected_doc = opt_str(item, "expected_doc_hash")?;
    ensure!(matches!(verdict, "TRUE" | "FALSE"), "invalid verdict");
    ensure!(
        matches!(tier, "interface" | "impl" | "ident" | "doc"),
        "invalid tier"
    );
    let live = db
        .query_row(
            "SELECT signature_hash,body_hash,doc_hash,quarantined FROM nodes WHERE id=?",
            [id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, bool>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((s, b, d, q)) = live else {
        return Ok("UNKNOWN".into());
    };
    if q {
        return Ok("DIRTY_SUSPENDED".into());
    }
    if sig != s
        || body != b
        || expected_doc.is_some_and(|h| h != d)
        || (tier == "doc" && expected_doc.is_none_or(|h| h.is_empty() || h != d))
    {
        return Ok("UNKNOWN".into());
    }
    if let Some(bound) = ident {
        let present:bool=db.query_row(
            "SELECT EXISTS(SELECT 1 FROM identifier_scope_register WHERE symbol_id=? AND ident_name=?)",
            params![id,bound],|r|r.get(0))?;
        if !present {
            return Ok("UNKNOWN".into());
        }
    }
    // A retry may repeat the same assertion, but never retarget a held petition's claim.
    db.execute(
        "INSERT INTO claim_anchors VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(claim_id) DO NOTHING",
        params![
            claim,
            task,
            id,
            tier,
            ident,
            s,
            b,
            d,
            verdict,
            now(),
            verdict
        ],
    )?;
    let matches: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM claim_anchors WHERE claim_id=? AND run_id=? AND symbol_id=?
          AND tier=? AND bound_ident IS ? AND status=? AND anchored_sig_hash=?
          AND anchored_body_hash=? AND anchored_doc_hash=?)",
        params![claim, task, id, tier, ident, verdict, s, b, d],
        |r| r.get(0),
    )?;
    Ok(if matches { verdict } else { "UNKNOWN" }.into())
}
fn verify(db: &Connection, item: &V, symbol: &mut String) -> Result<String> {
    let claim = normalize_claim_id(required(item, "claim_id")?)?;
    let req_symbol = opt_str(item, "symbol_id")?;
    let req_tier = opt_str(item, "tier")?;
    let req_bound = opt_str(item, "bound_ident")?;
    let req_sig = opt_str(item, "expected_sig_hash")?;
    let req_body = opt_str(item, "expected_body_hash")?;
    let req_doc = opt_str(item, "expected_doc_hash")?;
    let req_status = opt_str(item, "status")?;
    let row=db.query_row(
        "SELECT symbol_id,tier,bound_ident,anchored_sig_hash,anchored_body_hash,anchored_doc_hash,status
         FROM claim_anchors WHERE claim_id=?",[claim],|r|{
            let t=|i:usize|r.get::<_,String>(i);
            Ok((t(0)?,t(1)?,r.get::<_,Option<String>>(2)?,t(3)?,t(4)?,t(5)?,t(6)?))
         }).optional()?;
    let Some((id, tier, bound, s, b, d, state)) = row else {
        return Ok("UNKNOWN".into());
    };
    let bound_differs = req_bound.is_some_and(|v| bound.as_deref() != Some(v));
    if req_symbol.is_some_and(|v| v != id)
        || req_tier.is_some_and(|v| v != tier)
        || bound_differs
        || req_sig.is_some_and(|v| v != s)
        || req_body.is_some_and(|v| v != b)
        || req_doc.is_some_and(|v| v != d)
        || req_status.is_some_and(|v| v != state)
    {
        return Ok("UNKNOWN".into());
    }
    *symbol = id;
    Ok(state)
}
pub fn claims(db: &Connection, a: &V, task: &str) -> Result<V> {
    let action = required(a, "action")?;
    ensure!(matches!(action, "anchor" | "verify"), "invalid action");
    let items = a["claims"].as_array().context("missing claims")?;
    ensure!(!items.is_empty(), "empty claims");
    ensure!(
        items.len() <= MAX_CLAIMS_BATCH,
        "claims batch exceeds maximum size ({} > {MAX_CLAIMS_BATCH})",
        items.len()
    );
    let mut nodes = vec![];
    let mut seen = HashSet::new();
    let mut stale = false;
    let mut dirty = false;
    for item in items {
        let claim = normalize_claim_id(required(item, "claim_id")?)?;
        ensure!(seen.insert(claim), "duplicate claim");
        let mut symbol = opt_str(item, "symbol_id")?.unwrap_or("").to_owned();
        let status = if action == "anchor" {
            anchor(db, task, item)?
        } else {
            verify(db, item, &mut symbol)?
        };
        dirty |= status == "DIRTY_SUSPENDED";
        stale |= status == "UNKNOWN";
        nodes.push(json!({"id":claim,"label":symbol,"status":status,"meta":{"truth":if status=="DIRTY_SUSPENDED"{"unknown".into()}else{status.to_lowercase()}}}));
    }
    Ok(
        json!({"format":"scry-trace/1","nodes":nodes,"links":[],"status":if stale{"stale_detected"}else if dirty{"quarantined"}else{"ok"}}),
    )
}
pub fn frontier(db: &Connection, task: &str, tool: &str, a: &V, result: &V) -> Result<V> {
    const SCOPE_SEP: char = '\u{1f}';
    let is_text_query = a.get("query").and_then(V::as_str).is_some();
    let raw = a["query"]
        .as_str()
        .map(String::from)
        .unwrap_or_else(|| a.to_string());
    let words = |s: &str| {
        let raw_words: std::collections::BTreeSet<String> = s
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
            .map(str::to_lowercase)
            .collect();
        let filtered: std::collections::BTreeSet<String> = raw_words
            .iter()
            .filter(|w| {
                !matches!(
                    w.as_str(),
                    "find" | "show" | "me" | "the" | "please" | "function" | "where" | "is"
                )
            })
            .cloned()
            .collect();
        if filtered.is_empty() {
            raw_words
        } else {
            filtered
        }
    };
    let text_scope = if is_text_query {
        let detail = a.get("detail").and_then(V::as_str).unwrap_or("preview");
        let kind = a.get("kind").and_then(V::as_str).unwrap_or("");
        let limit = a.get("limit").and_then(V::as_u64).unwrap_or(10);
        format!("detail={detail}|kind={kind}|limit={limit}")
    } else {
        String::new()
    };
    let tokens = words(&raw);
    let norm = if is_text_query {
        let joined = tokens.iter().cloned().collect::<Vec<_>>().join(" ");
        let base = if joined.is_empty() {
            let trimmed = raw.trim().to_lowercase();
            if trimmed.is_empty() {
                raw.clone()
            } else {
                trimmed
            }
        } else {
            joined
        };
        format!("{text_scope}{SCOPE_SEP}{base}")
    } else {
        raw.clone()
    };
    let text_similarity = |prev: &str| -> f64 {
        if prev == norm {
            return 1.0;
        }
        if !is_text_query {
            return 0.0;
        }
        let (prev_scope, prev_text) = prev.split_once(SCOPE_SEP).unwrap_or(("", prev));
        if prev_scope != text_scope {
            return 0.0;
        }
        let set = words(prev_text);
        tokens.intersection(&set).count() as f64 / tokens.union(&set).count().max(1) as f64
    };
    // Key history deterministically on explicit symbol_id (or query scope for text queries)
    // rather than unstable top-1 match ordering in `result["matches"][0]`.
    let key: &str = if let Some(sym) = a["symbol_id"].as_str() {
        sym
    } else if is_text_query {
        &text_scope
    } else {
        &norm
    };
    // Reset this query's streak (and any near-duplicate rows in the same scope) when it reaches
    // new graph nodes, without wiping unrelated loop history for the task.
    let mut expanded = false;
    let mut visit = db.prepare_cached("INSERT OR IGNORE INTO visited VALUES(?,?)")?;
    let mut mark = |id: &V| -> Result<()> {
        if let Some(name) = id.as_str().filter(|s| !s.is_empty()) {
            expanded |= visit.execute([task, name])? > 0;
        }
        Ok(())
    };
    mark(&result["symbol_id"])?;
    for hit in result["matches"].as_array().into_iter().flatten() {
        mark(&hit["symbol_id"])?;
    }
    for edge in result["edges"].as_array().into_iter().flatten() {
        mark(&edge["src_id"])?;
        mark(&edge["dst_id"])?;
    }
    for node in result["nodes"].as_array().into_iter().flatten() {
        mark(&node["label"])?;
    }
    if expanded {
        if is_text_query {
            let mut to_delete = vec![norm.clone()];
            {
                let mut existing = db.prepare_cached(
                    "SELECT query_norm FROM query_frontier WHERE task_id=? AND symbol_id=? AND query_type=?",
                )?;
                let mut rows = existing.query(params![task, key, tool])?;
                while let Some(r) = rows.next()? {
                    let prev = r.get::<_, String>(0)?;
                    if prev != norm && text_similarity(&prev) > 0.8 {
                        to_delete.push(prev);
                    }
                }
            }
            let mut del = db.prepare_cached(
                "DELETE FROM query_frontier WHERE task_id=? AND symbol_id=? AND query_type=? AND query_norm=?",
            )?;
            for qn in to_delete {
                del.execute(params![task, key, tool, qn])?;
            }
        } else {
            db.execute(
                "DELETE FROM query_frontier WHERE task_id=? AND symbol_id=? AND query_type=? AND query_norm=?",
                params![task, key, tool, norm],
            )?;
        }
    }
    let mut hits = 1;
    let mut repeated = false;
    let mut score = 0.0_f64;
    if !expanded {
        let mut previous = db.prepare_cached(
            "SELECT query_norm,raw,hit_count FROM query_frontier WHERE task_id=? AND symbol_id=? AND query_type=?",
        )?;
        let mut rows = previous.query(params![task, key, tool])?;
        while let Some(r) = rows.next()? {
            let prev = r.get::<_, String>(0)?;
            let similarity = text_similarity(&prev);
            if prev == norm || (is_text_query && similarity > 0.8) {
                score = score.max(similarity);
                hits += r.get::<_, i64>(2)?;
                repeated |= prev == norm && r.get::<_, String>(1)? == raw;
            }
        }
    }
    db.prepare_cached("INSERT INTO query_frontier(task_id,symbol_id,query_type,query_norm,last_queried_at,raw) VALUES(?,?,?,?,?,?) ON CONFLICT(task_id,symbol_id,query_type,query_norm) DO UPDATE SET hit_count=hit_count+1,last_queried_at=excluded.last_queried_at,raw=excluded.raw")?
        .execute(params![task,key,tool,norm,now(),raw])?;
    Ok(
        json!({"action":if hits>=3{"halt"}else if hits>=2||score>0.8{"warn"}else{"ok"},"repeated_exact":repeated,"near_duplicate_score":score,"hit_count":hits}),
    )
}

#[cfg(test)]
#[path = "query_tests.rs"]
mod tests;
