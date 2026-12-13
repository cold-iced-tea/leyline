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
SELECT n.id,n.start_line,n.end_line,n.kind,n.signature,n.signature_hash,n.body_hash,n.doc_hash,n.quarantined,n.file_path,n.start_byte,n.end_byte FROM nodes n LEFT JOIN hits h ON h.rowid=n.rowid
WHERE ((?5=0 AND n.quarantined=0) OR (?5!=0 AND n.quarantined!=0)) AND (?2 IS NULL OR n.kind=?2) AND (n.id=?3 OR n.name=?3 OR h.rowid IS NOT NULL OR instr(n.file_path,?3)>0)
ORDER BY n.id=?3 DESC,n.name=?3 DESC,h.rank IS NULL,h.rank,n.id LIMIT ?4";
const BODY_FTS_SQL: &str = "WITH body_hits AS MATERIALIZED (SELECT nb.node_id,f.rank FROM nodes_body_fts f JOIN node_bodies nb ON nb.rowid=f.rowid WHERE nodes_body_fts MATCH ?1)
SELECT n.id,n.start_line,n.end_line,n.kind,n.signature,n.signature_hash,n.body_hash,n.doc_hash,n.quarantined,n.file_path,n.start_byte,n.end_byte FROM nodes n JOIN body_hits b ON b.node_id=n.id
WHERE ((?4=0 AND n.quarantined=0) OR (?4!=0 AND n.quarantined!=0)) AND (?2 IS NULL OR n.kind=?2)
ORDER BY (n.kind IN ('module','class','trait')),b.rank,n.id LIMIT ?3";
const RELAXED_HEADER_SQL: &str = "WITH relaxed_header AS MATERIALIZED (SELECT rowid,bm25(nodes_fts) AS rank FROM nodes_fts WHERE nodes_fts MATCH ?1)
SELECT n.id,n.start_line,n.end_line,n.kind,n.signature,n.signature_hash,n.body_hash,n.doc_hash,n.quarantined,n.file_path,n.start_byte,n.end_byte FROM nodes n JOIN relaxed_header h ON h.rowid=n.rowid
WHERE ((?4=0 AND n.quarantined=0) OR (?4!=0 AND n.quarantined!=0)) AND n.kind!='file' AND (?2 IS NULL OR n.kind=?2)
ORDER BY h.rank,n.id LIMIT ?3";
const RELAXED_BODY_SQL: &str = "WITH relaxed_body AS MATERIALIZED (SELECT nb.node_id,bm25(nodes_body_fts) AS rank FROM nodes_body_fts f JOIN node_bodies nb ON nb.rowid=f.rowid WHERE nodes_body_fts MATCH ?1)
SELECT n.id,n.start_line,n.end_line,n.kind,n.signature,n.signature_hash,n.body_hash,n.doc_hash,n.quarantined,n.file_path,n.start_byte,n.end_byte FROM nodes n JOIN relaxed_body b ON b.node_id=n.id
WHERE ((?4=0 AND n.quarantined=0) OR (?4!=0 AND n.quarantined!=0)) AND n.kind!='file' AND (?2 IS NULL OR n.kind=?2)
ORDER BY (n.kind IN ('module','class','trait')),b.rank,n.id LIMIT ?3";

fn node(r: &rusqlite::Row, fold: bool) -> rusqlite::Result<V> {
    let t = |i: usize| r.get::<_, String>(i);
    let i = |j: usize| r.get::<_, usize>(j);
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
                r.get::<_, usize>(10)?,
                r.get::<_, usize>(11)?,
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
fn query_tokens_with_fallback(q: &str, keep_colon: bool) -> (Vec<&str>, bool) {
    let raw: Vec<&str> = q
        .split(|c: char| !c.is_alphanumeric() && c != '_' && (!keep_colon || c != ':'))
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
                s.to_lowercase().as_str(),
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
            if prefix {
                format!("\"{s}\"*")
            } else {
                format!("\"{s}\"")
            }
        })
        .collect::<Vec<_>>()
        .join(op)
}
fn is_stopword(w: &str) -> bool {
    matches!(
        w,
        "a" | "an"
            | "the"
            | "is"
            | "are"
            | "was"
            | "were"
            | "be"
            | "been"
            | "in"
            | "on"
            | "at"
            | "to"
            | "for"
            | "of"
            | "with"
            | "by"
            | "from"
            | "into"
            | "onto"
            | "when"
            | "where"
            | "which"
            | "that"
            | "this"
            | "these"
            | "those"
            | "and"
            | "or"
            | "not"
            | "no"
            | "if"
            | "can"
            | "may"
            | "will"
            | "does"
            | "do"
            | "did"
            | "has"
            | "have"
            | "had"
            | "it"
            | "its"
            | "as"
            | "via"
            | "over"
            | "under"
            | "after"
            | "before"
            | "during"
            | "without"
            | "within"
            | "than"
            | "then"
            | "also"
            | "only"
            | "more"
            | "most"
            | "some"
            | "any"
            | "all"
            | "each"
            | "every"
            | "both"
            | "either"
            | "neither"
            | "but"
            | "so"
            | "yet"
            | "because"
            | "while"
            | "until"
            | "unless"
    )
}
fn relaxed_tokens(q: &str) -> Vec<&str> {
    let mut seen = HashSet::new();
    let mut out = vec![];
    for tok in q.split(|c: char| !c.is_alphanumeric() && c != '_') {
        if tok.len() < 3 {
            continue;
        }
        let lower = tok.to_lowercase();
        if is_stopword(&lower) || !seen.insert(lower) {
            continue;
        }
        out.push(tok);
    }
    out
}
#[allow(clippy::too_many_arguments)]
fn find_candidates(
    db: &Connection,
    q: &str,
    detail: &str,
    kind: Option<&str>,
    limit: u64,
    terms: &str,
    tokens_fell_back: bool,
    quarantined: bool,
    initial: Option<Vec<V>>,
) -> Result<Vec<V>> {
    let q_flag: i64 = i64::from(quarantined);
    let mut matches = match initial {
        Some(rows) => rows,
        None => db
            .prepare_cached(FIND_SQL)?
            .query_map(params![terms, kind, q, limit, q_flag], |r| {
                node(r, detail == "fold")
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?,
    };
    if matches.len() < limit as usize && !q.contains("::") {
        let body_tokens = query_tokens(q, false);
        if body_tokens.iter().any(|t| t.len() >= 3) {
            let body_terms = fts_terms(&body_tokens, false, " AND ");
            let seen: HashSet<String> = matches
                .iter()
                .filter_map(|v| v["symbol_id"].as_str().map(str::to_owned))
                .collect();
            let body_matches = db
                .prepare_cached(BODY_FTS_SQL)?
                .query_map(params![body_terms, kind, limit, q_flag], |r| {
                    node(r, detail == "fold")
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for mut row in body_matches {
                if row["symbol_id"]
                    .as_str()
                    .is_some_and(|id| seen.contains(id))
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
            let mut seen = HashSet::new();
            let header_matches = db
                .prepare_cached(RELAXED_HEADER_SQL)?
                .query_map(params![or_terms, kind, limit, q_flag], |r| {
                    node(r, detail == "fold")
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for mut row in header_matches {
                if let Some(id) = row["symbol_id"].as_str() {
                    seen.insert(id.to_owned());
                }
                row["match_kind"] = json!("relaxed");
                matches.push(row);
                if matches.len() >= limit as usize {
                    break;
                }
            }
            if matches.len() < limit as usize {
                let body_matches = db
                    .prepare_cached(RELAXED_BODY_SQL)?
                    .query_map(params![or_terms, kind, limit, q_flag], |r| {
                        node(r, detail == "fold")
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                for mut row in body_matches {
                    if row["symbol_id"]
                        .as_str()
                        .is_some_and(|id| seen.contains(id))
                    {
                        continue;
                    }
                    row["match_kind"] = json!("relaxed");
                    matches.push(row);
                    if matches.len() >= limit as usize {
                        break;
                    }
                }
            }
        }
    }
    Ok(matches)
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
    let healthy_header = db
        .prepare_cached(FIND_SQL)?
        .query_map(params![terms, kind, q, limit, 0_i64], |r| {
            node(r, detail == "fold")
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if healthy_header.is_empty() {
        let mut exact_quarantined = db
            .prepare_cached(FIND_EXACT_QUARANTINED_SQL)?
            .query_map(params![kind, q, limit], |r| node(r, detail == "fold"))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if !exact_quarantined.is_empty() {
            if detail == "full" {
                hydrate_full_matches(db, root, &mut exact_quarantined)?;
            }
            return Ok(json!({
                "status": "quarantined",
                "quarantined": true,
                "do_not_infer": true,
                "matches": exact_quarantined
            }));
        }
    }
    let mut matches = find_candidates(
        db,
        q,
        detail,
        kind,
        limit,
        &terms,
        tokens_fell_back,
        false,
        Some(healthy_header),
    )?;
    if matches.is_empty() {
        let mut quarantined_matches = find_candidates(
            db,
            q,
            detail,
            kind,
            limit,
            &terms,
            tokens_fell_back,
            true,
            None,
        )?;
        if !quarantined_matches.is_empty() {
            if detail == "full" {
                hydrate_full_matches(db, root, &mut quarantined_matches)?;
            }
            return Ok(json!({
                "status": "quarantined",
                "quarantined": true,
                "do_not_infer": true,
                "matches": quarantined_matches
            }));
        }
        return Ok(miss());
    }
    if detail == "full" {
        hydrate_full_matches(db, root, &mut matches)?;
    }
    Ok(json!({"status":"ok","matches":matches}))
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
mod tests {
    use super::*;

    fn setup_db(root: &Path) -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!("schema.sql")).unwrap();
        conn.execute("CREATE TABLE project(root TEXT PRIMARY KEY)", [])
            .unwrap();
        conn.execute("INSERT INTO project VALUES(?)", [root.to_str().unwrap()])
            .unwrap();
        conn.execute_batch(include_str!("v2.sql")).unwrap();
        conn.execute_batch(include_str!("v3.sql")).unwrap();
        conn
    }

    fn insert_node(conn: &Connection, id: &str, file_path: &str, sha: &str) {
        conn.execute(
            "INSERT OR REPLACE INTO files(file_path,language,mtime_ns,sha256,line_count,last_indexed_at,ctime_ns) VALUES(?1,'rust',0,?2,1,0,0)",
            params![file_path, sha],
        )
        .unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO nodes(id,file_path,name,kind,start_line,end_line,start_byte,end_byte,signature,signature_hash,body_hash,doc_hash,quarantined)
             VALUES(?1,?2,'sym','function',1,1,0,10,'fn sym()','s','b','d',0)",
            params![id, file_path],
        )
        .unwrap();
    }

    #[test]
    fn query_read_rejects_root_escape_symlink_and_oversized_file() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.rs");
        fs::write(&secret, "pub fn secret() {}\n").unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();

        let conn = setup_db(dir.path());

        // 1. Root-escaping path in SQLite cache
        insert_node(&conn, "esc:secret", "../secret.rs", "deadbeef");
        let esc_err = read(&conn, dir.path(), "esc:secret", false)
            .unwrap_err()
            .to_string();
        assert!(
            esc_err.contains("root-escaping") || esc_err.contains("invalid"),
            "expected root-escape error, got: {esc_err}"
        );

        // 2. Direct symlink file and intermediate symlink directory
        #[cfg(unix)]
        {
            let link_file = dir.path().join("src/linked.rs");
            std::os::unix::fs::symlink(&secret, &link_file).unwrap();
            insert_node(&conn, "sym:link", "src/linked.rs", "deadbeef");
            let sym_err = read(&conn, dir.path(), "sym:link", false)
                .unwrap_err()
                .to_string();
            assert!(
                sym_err.contains("refusing symlink"),
                "expected symlink error, got: {sym_err}"
            );

            let link_dir = dir.path().join("src/linkdir");
            std::os::unix::fs::symlink(outside.path(), &link_dir).unwrap();
            insert_node(&conn, "sym:dir", "src/linkdir/secret.rs", "deadbeef");
            let dir_err = read(&conn, dir.path(), "sym:dir", false)
                .unwrap_err()
                .to_string();
            assert!(
                dir_err.contains("refusing symlink"),
                "expected intermediate symlink error, got: {dir_err}"
            );
        }

        // 3. Oversized regular file (> MAX_READ_FILE_BYTES)
        let huge = dir.path().join("src/huge.rs");
        fs::write(
            &huge,
            format!(
                "pub fn big() {{}}\n// {}\n",
                "a".repeat(MAX_READ_FILE_BYTES + 64)
            ),
        )
        .unwrap();
        insert_node(&conn, "sym:huge", "src/huge.rs", "deadbeef");
        let huge_err = read(&conn, dir.path(), "sym:huge", false)
            .unwrap_err()
            .to_string();
        assert!(
            huge_err.contains("exceeds"),
            "expected size-cap error, got: {huge_err}"
        );
    }

    #[test]
    fn regression_bb_r18_0013_frontier_distinct_queries_strict_types_and_confined_open() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("src/lib.rs"),
            "pub fn alpha() { beta(); }\npub fn beta() {}\n",
        )
        .unwrap();

        let mut engine = Engine::open(dir.path(), &dir.path().join("db.sqlite")).unwrap();
        // Visit beta once first so subsequent deps calls do not expand the visited set.
        let _ = engine
            .run(
                "read",
                &json!({"symbol_id": "src/lib.rs:beta", "task_id": "t1"}),
            )
            .unwrap();

        // 1. Distinct deps directions on the same symbol must NOT trigger false-positive warn/halt.
        for dir_arg in ["in", "out", "both"] {
            let res = engine
                .run(
                    "deps",
                    &json!({"symbol_id": "src/lib.rs:alpha", "direction": dir_arg, "task_id": "t1"}),
                )
                .unwrap();
            assert_eq!(
                res["_meta"]["loop_signal"]["action"], "ok",
                "distinct deps direction={dir_arg} must not warn/halt: {res}"
            );
            assert_eq!(res["_meta"]["loop_signal"]["hit_count"], 1);
        }

        // Repeating the exact same deps query MUST warn then halt.
        let repeat2 = engine
            .run(
                "deps",
                &json!({"symbol_id": "src/lib.rs:alpha", "direction": "in", "task_id": "t1"}),
            )
            .unwrap();
        assert_eq!(repeat2["_meta"]["loop_signal"]["action"], "warn");
        assert_eq!(repeat2["_meta"]["loop_signal"]["repeated_exact"], true);

        // Visiting an unrelated new node must NOT wipe alpha's loop streak.
        fs::write(dir.path().join("src/extra.rs"), "pub fn gamma() {}\n").unwrap();
        let novel = engine
            .run(
                "read",
                &json!({"symbol_id": "src/extra.rs:gamma", "task_id": "t1"}),
            )
            .unwrap();
        assert_eq!(novel["_meta"]["loop_signal"]["action"], "ok");

        let repeat3 = engine
            .run(
                "deps",
                &json!({"symbol_id": "src/lib.rs:alpha", "direction": "in", "task_id": "t1"}),
            )
            .unwrap();
        assert_eq!(
            repeat3["_meta"]["loop_signal"]["action"], "halt",
            "unrelated node discovery must not wipe existing loop streak: {repeat3}"
        );

        // 2. Wrong-type JSON params in find and deps must fail closed, not silently coerce.
        let conn = setup_db(dir.path());
        assert!(find(&conn, dir.path(), &json!({"query": "alpha", "detail": 123})).is_err());
        assert!(find(&conn, dir.path(), &json!({"query": "alpha", "kind": 42})).is_err());
        assert!(find(&conn, dir.path(), &json!({"query": "alpha", "limit": "5"})).is_err());
        assert!(
            deps(
                &conn,
                &json!({"symbol_id": "src/lib.rs:alpha", "direction": 1})
            )
            .is_err()
        );
        assert!(
            deps(
                &conn,
                &json!({"symbol_id": "src/lib.rs:alpha", "hops": "2"})
            )
            .is_err()
        );
        assert!(
            deps(
                &conn,
                &json!({"symbol_id": "src/lib.rs:alpha", "edge_kinds": "CALLS"})
            )
            .is_err()
        );
        assert!(
            deps(
                &conn,
                &json!({"symbol_id": "src/lib.rs:alpha", "edge_kinds": [123]})
            )
            .is_err()
        );

        // 3. Regular file read through openat/O_NOFOLLOW succeeds for regular file and rejects directory.
        let ok_src = read_confined_regular_file(dir.path(), "src/lib.rs").unwrap();
        assert!(ok_src.contains("pub fn alpha"));
        assert!(read_confined_regular_file(dir.path(), "src").is_err());

        // Kills foil-leyline-290f233c: exact MAX_READ_FILE_BYTES regular file must succeed (`<=`, not `<`).
        let exact_bytes = vec![b'a'; MAX_READ_FILE_BYTES];
        fs::write(dir.path().join("src/exact.rs"), &exact_bytes).unwrap();
        let exact_src = read_confined_regular_file(dir.path(), "src/exact.rs")
            .expect("exact MAX_READ_FILE_BYTES file must be accepted");
        assert_eq!(exact_src.len(), MAX_READ_FILE_BYTES);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn whet_r30_openat_accepts_fd_zero_for_nested_dir() {
        // Kills foil-leyline-4c47d88a (`if fd < 0` -> `if fd <= 0` in open_repo_file_nofollow).
        // Spawn a single-threaded child of this test binary so closing fd 0 cannot race with
        // other tests in the parent process.
        if std::env::var_os("LEYLINE_WHET_FD0_CHILD").is_some() {
            unsafe extern "C" {
                fn close(fd: i32) -> i32;
            }
            let dir = tempfile::tempdir().unwrap();
            let nested = dir.path().join("a/b");
            fs::create_dir_all(&nested).unwrap();
            fs::write(nested.join("leaf.rs"), "pub fn ok() {}\n").unwrap();
            // Free fd 0: File::open(root) gets fd 0, openat("a") gets fd >= 1 and drops root (freeing fd 0),
            // so openat("b") receives fd == 0.
            // SAFETY: Single-threaded dedicated child process; closing stdin is intentional here.
            unsafe {
                let _ = close(0);
            }
            let src = read_confined_regular_file(dir.path(), "a/b/leaf.rs")
                .expect("openat returning fd == 0 must succeed");
            assert_eq!(src, "pub fn ok() {}\n");
            return;
        }

        let exe = std::env::current_exe().expect("current_exe");
        let output = std::process::Command::new(exe)
            .env("LEYLINE_WHET_FD0_CHILD", "1")
            .args([
                "--exact",
                "query::tests::whet_r30_openat_accepts_fd_zero_for_nested_dir",
                "--test-threads=1",
                "--nocapture",
            ])
            .output()
            .expect("spawn fd0 child test");
        assert!(
            output.status.success(),
            "fd0 child test failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(unix)]
    #[test]
    fn regression_bb_r22_0013_open_confined_regular_file_rejects_symlink_root() {
        let dir = tempfile::tempdir().unwrap();
        let real_root = dir.path().join("real_root");
        fs::create_dir_all(real_root.join("src")).unwrap();
        fs::write(real_root.join("src/a.rs"), "pub fn a() {}\n").unwrap();
        let link_root = dir.path().join("link_root");
        std::os::unix::fs::symlink(&real_root, &link_root).unwrap();

        let err = open_confined_regular_file(&link_root, "src/a.rs").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("refusing symlink or non-directory repo root"),
            "symlinked repo root must fail closed with O_NOFOLLOW, got: {msg}"
        );
        // Real non-symlink root still succeeds.
        assert!(open_confined_regular_file(&real_root, "src/a.rs").is_ok());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn whet_r32_openat_accepts_fd_zero_for_leaf_file() {
        // Kills foil-leyline-f8502657 (`if fd < 0` -> `if fd <= 0` on leaf openat in open_repo_file_nofollow).
        if std::env::var_os("LEYLINE_WHET_R32_LEAF_FD0_CHILD").is_some() {
            unsafe extern "C" {
                fn close(fd: i32) -> i32;
            }
            let dir = tempfile::tempdir().unwrap();
            let sub = dir.path().join("a");
            fs::create_dir_all(&sub).unwrap();
            fs::write(sub.join("leaf.rs"), "pub fn leaf() {}\n").unwrap();
            // Free fd 0: File::open(root) gets fd 0, openat("a") gets fd >= 1 and drops root (freeing fd 0),
            // so the leaf openat("leaf.rs") receives fd == 0.
            // SAFETY: Single-threaded dedicated child process; closing stdin is intentional here.
            unsafe {
                let _ = close(0);
            }
            let src = read_confined_regular_file(dir.path(), "a/leaf.rs")
                .expect("leaf openat returning fd == 0 must succeed");
            assert_eq!(src, "pub fn leaf() {}\n");
            return;
        }

        let exe = std::env::current_exe().expect("current_exe");
        let output = std::process::Command::new(exe)
            .env("LEYLINE_WHET_R32_LEAF_FD0_CHILD", "1")
            .args([
                "--exact",
                "query::tests::whet_r32_openat_accepts_fd_zero_for_leaf_file",
                "--test-threads=1",
                "--nocapture",
            ])
            .output()
            .expect("spawn leaf fd0 child test");
        assert!(
            output.status.success(),
            "leaf fd0 child test failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn bb_r24_0002_ident_claim_invalidates_on_body_rewrite_and_validates_claim_ids_and_types() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("lib.rs");
        fs::write(&file, "pub fn check() -> i32 { let token = 1; token }\n").unwrap();
        let mut engine = Engine::open(dir.path(), &dir.path().join("idx.db")).unwrap();

        let sym = engine
            .run("read", &json!({"symbol_id": "lib.rs:check"}))
            .unwrap();
        assert_eq!(sym["status"], "ok");

        // 1. Anchor tier=ident claim on lib.rs:check with bound_ident=token.
        let anchored = engine
            .run(
                "claim-check",
                &json!({
                    "action": "anchor",
                    "claims": [{
                        "claim_id": " c_ident ",
                        "symbol_id": sym["symbol_id"],
                        "tier": "ident",
                        "bound_ident": "token",
                        "expected_sig_hash": sym["signature_hash"],
                        "expected_body_hash": sym["body_hash"],
                        "expected_doc_hash": sym["doc_hash"],
                        "status": "TRUE"
                    }]
                }),
            )
            .unwrap();
        assert_eq!(anchored["status"], "ok");
        assert_eq!(
            anchored["nodes"][0]["id"], "c_ident",
            "claim_id must be trimmed on anchor"
        );

        // 2. Duplicate trimmed claim_id in same batch must fail closed.
        assert!(
            engine
                .run(
                    "claim-check",
                    &json!({
                        "action": "verify",
                        "claims": [
                            {"claim_id": "c_ident"},
                            {"claim_id": " c_ident "}
                        ]
                    }),
                )
                .is_err()
        );

        // 3. Invisible or control-char claim_ids must fail closed.
        for bad_id in ["\u{200b}", "c1\u{200b}", "c1\x1b", "\x00", "c1\n"] {
            assert!(
                engine
                    .run(
                        "claim-check",
                        &json!({
                            "action": "verify",
                            "claims": [{"claim_id": bad_id}]
                        }),
                    )
                    .is_err(),
                "bad claim_id {bad_id:?} must fail closed"
            );
        }

        // 4. Wrong-typed JSON fields in verify must fail closed (never silently coerced).
        for bad_item in [
            json!({"claim_id": "c_ident", "symbol_id": 123}),
            json!({"claim_id": "c_ident", "tier": true}),
            json!({"claim_id": "c_ident", "bound_ident": 42}),
            json!({"claim_id": "c_ident", "expected_sig_hash": []}),
            json!({"claim_id": "c_ident", "expected_body_hash": {}}),
            json!({"claim_id": "c_ident", "expected_doc_hash": 0}),
            json!({"claim_id": "c_ident", "status": false}),
        ] {
            assert!(
                engine
                    .run(
                        "claim-check",
                        &json!({
                            "action": "verify",
                            "claims": [bad_item]
                        }),
                    )
                    .is_err(),
                "wrong-typed field must fail closed"
            );
        }

        // 5. Completely rewrite body while keeping local `token` (shifting de Bruijn slot $0 -> $2).
        fs::write(
            &file,
            "pub fn check() -> i32 { let a = 100; let b = 200; let token = 99999; a - b - token }\n",
        )
        .unwrap();
        let idx = engine.run("index", &json!({})).unwrap();
        let inv = idx["_meta"]["invalidated_claims"].as_array().unwrap();
        assert!(
            inv.contains(&json!("c_ident")),
            "body rewrite must invalidate tier=ident claim, got: {idx}"
        );
        let verified = engine
            .run(
                "claim-check",
                &json!({
                    "action": "verify",
                    "claims": [{"claim_id": "c_ident"}]
                }),
            )
            .unwrap();
        assert_eq!(
            verified["nodes"][0]["status"], "UNKNOWN",
            "tier=ident claim must verify as UNKNOWN after body rewrite"
        );
    }

    #[test]
    fn regression_bb_r25_0013_find_quarantined_k3_consistent_with_read_and_deps() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("src/broken.rs"),
            "pub fn secret_check() -> i32 { let x = ; 42 }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/healthy.rs"),
            "pub fn healthy_fn() -> i32 { 7 }\n",
        )
        .unwrap();

        let db = dir.path().join("index.db");
        let mut engine = Engine::open(dir.path(), &db).unwrap();
        engine.run("index", &json!({})).unwrap();

        // Confirm read and deps report quarantined.
        let read_res = engine
            .run("read", &json!({"symbol_id": "src/broken.rs:secret_check"}))
            .unwrap();
        assert_eq!(read_res["status"], "quarantined");
        let deps_res = engine
            .run("deps", &json!({"symbol_id": "src/broken.rs:secret_check"}))
            .unwrap();
        assert_eq!(deps_res["status"], "quarantined");

        // Exact symbol_id and bare symbol name must report status=quarantined across all detail levels.
        for q in ["src/broken.rs:secret_check", "secret_check"] {
            for detail in ["fold", "preview", "full"] {
                let res = engine
                    .run("find", &json!({"query": q, "detail": detail}))
                    .unwrap();
                assert_eq!(
                    res["status"], "quarantined",
                    "find({q}, {detail}) must return status=quarantined, not not_found: {res}"
                );
                assert_eq!(res["quarantined"], json!(true));
                let matches = res["matches"].as_array().unwrap();
                assert!(
                    matches
                        .iter()
                        .any(|m| m["symbol_id"] == "src/broken.rs:secret_check"
                            && m["quarantined"] == json!(true)),
                    "find({q}, {detail}) must list quarantined match: {res}"
                );

                // Marain v0.3 projection must emit PETITION and @quarantined (never @not_found).
                let (_json_v03, wire_v03) = engine
                    .run_marain_v03("find", &json!({"query": q, "detail": detail}))
                    .unwrap();
                assert_eq!(
                    crate::marain::parse_v03_illocution(&wire_v03).unwrap(),
                    "PETITION",
                    "Marain find({q}, {detail}) must emit act=PETITION: {wire_v03}"
                );
                assert!(
                    wire_v03.contains("@quarantined sym=src/broken.rs:secret_check"),
                    "Marain find({q}, {detail}) must emit @quarantined: {wire_v03}"
                );
                assert!(
                    !wire_v03.contains("@not_found"),
                    "Marain find({q}, {detail}) must never emit @not_found: {wire_v03}"
                );
            }
        }

        // Genuinely missing symbol still returns not_found.
        let missing = engine
            .run("find", &json!({"query": "totally_absent_symbol_xyz"}))
            .unwrap();
        assert_eq!(missing["status"], "not_found");
        assert_eq!(missing["do_not_infer"], json!(true));
    }

    #[test]
    fn whet_r37_fold_node_quarantined_flag_matches_db() {
        // Kills foil-leyline-53f6963e (`"quarantined": i(8)? != 0` -> `== 0` in fold branch).
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("ok.rs"), "pub fn clean_alpha() -> i32 { 1 }\n").unwrap();

        let mut engine = crate::Engine::open(dir.path(), &dir.path().join("idx.db")).unwrap();
        engine.run("index", &json!({})).unwrap();

        let res = engine
            .run("find", &json!({"query": "clean_alpha", "detail": "fold"}))
            .unwrap();
        let matches = res["matches"].as_array().unwrap();
        let item = matches
            .iter()
            .find(|m| m["symbol_id"] == "src/ok.rs:clean_alpha")
            .expect("clean_alpha must appear in fold results");
        assert_eq!(
            item["quarantined"],
            json!(false),
            "non-quarantined fold node must report quarantined=false"
        );
    }

    #[test]
    fn regression_bb_r26_0013_frontier_refinement_near_dup_reset_and_stable_key() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.join("lib.rs"),
            "pub fn alpha_calc() -> i32 { 1 }\npub struct AlphaStruct;\n",
        )
        .unwrap();

        let mut engine = crate::Engine::open(dir.path(), &dir.path().join("idx.db")).unwrap();
        engine.run("index", &json!({})).unwrap();

        // 1. Progressive refinement (fold -> preview -> full) must NOT trigger warn/halt.
        for detail in ["fold", "preview", "full"] {
            let res = engine
                .run(
                    "find",
                    &json!({"query": "alpha_calc", "detail": detail, "task_id": "t_refine"}),
                )
                .unwrap();
            assert_eq!(
                res["_meta"]["loop_signal"]["action"], "ok",
                "progressive detail={detail} refinement must stay ok: {res}"
            );
            assert_eq!(res["_meta"]["loop_signal"]["hit_count"], 1);
        }

        // Distinct kind and limit parameters must also remain independent scopes.
        let k_fn = engine
            .run(
                "find",
                &json!({"query": "alpha_calc", "kind": "function", "task_id": "t_refine"}),
            )
            .unwrap();
        assert_eq!(k_fn["_meta"]["loop_signal"]["action"], "ok");
        let l_25 = engine
            .run(
                "find",
                &json!({"query": "alpha_calc", "limit": 25, "task_id": "t_refine"}),
            )
            .unwrap();
        assert_eq!(l_25["_meta"]["loop_signal"]["action"], "ok");

        // Repeating the exact same (detail, kind, limit, query) still warns then halts.
        let r2 = engine
            .run(
                "find",
                &json!({"query": "alpha_calc", "detail": "full", "task_id": "t_refine"}),
            )
            .unwrap();
        assert_eq!(r2["_meta"]["loop_signal"]["action"], "warn");
        let r3 = engine
            .run(
                "find",
                &json!({"query": "alpha_calc", "detail": "full", "task_id": "t_refine"}),
            )
            .unwrap();
        assert_eq!(r3["_meta"]["loop_signal"]["action"], "halt");

        // 2. When a near-duplicate text query expands visited nodes, prior near-duplicate rows
        //    must be cleared so the next call does not immediately sum stale hit_counts to halt.
        let conn = setup_db(dir.path());
        let q1 = json!({"query": "one two three four five", "detail": "preview"});
        let q2 = json!({"query": "one two three four five six", "detail": "preview"});
        let res_a = json!({"matches": [{"symbol_id": "src/lib.rs:sym_a"}]});
        let res_b = json!({"matches": [{"symbol_id": "src/lib.rs:sym_b"}]});

        let f1 = frontier(&conn, "t_nd", "find", &q1, &res_a).unwrap();
        assert_eq!(f1["action"], "ok");
        // q2 is >0.8 similar (5/6 = 0.833) AND discovers a new node sym_b (expanded == true).
        let f2 = frontier(&conn, "t_nd", "find", &q2, &res_b).unwrap();
        assert_eq!(f2["action"], "ok");
        // Repeating q2 with no new nodes must warn (hit_count == 2), NOT halt (hit_count == 3)
        // from a stale pre-expansion q1 row.
        let f3 = frontier(&conn, "t_nd", "find", &q2, &res_b).unwrap();
        assert_eq!(f3["action"], "warn");
        assert_eq!(f3["hit_count"], 2);

        // 3. History must not split when matches[0] ordering flips between identical queries.
        let q_order = json!({"query": "alpha_calc", "detail": "preview"});
        let res_ab = json!({"matches": [{"symbol_id": "src/a.rs:x"}, {"symbol_id": "src/b.rs:y"}]});
        let res_ba = json!({"matches": [{"symbol_id": "src/b.rs:y"}, {"symbol_id": "src/a.rs:x"}]});
        let o1 = frontier(&conn, "t_order", "find", &q_order, &res_ab).unwrap();
        assert_eq!(o1["action"], "ok");
        let o2 = frontier(&conn, "t_order", "find", &q_order, &res_ba).unwrap();
        assert_eq!(o2["action"], "warn");
        assert_eq!(o2["hit_count"], 2);
        let o3 = frontier(&conn, "t_order", "find", &q_order, &res_ab).unwrap();
        assert_eq!(o3["action"], "halt");
        assert_eq!(o3["hit_count"], 3);
    }
}
