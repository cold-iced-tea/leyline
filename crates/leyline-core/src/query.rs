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
/// Combining diacritical mark (kept attached to its base letter during tokenization,
/// and dropped during prose normalization to match SQLite FTS5 `unicode61` diacritic folding).
fn is_combining_mark(c: char) -> bool {
    matches!(
        c as u32,
        0x0300..=0x036F
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x20D0..=0x20FF
            | 0xFE20..=0xFE2F
    )
}

fn is_token_char(c: char, keep_colon: bool) -> bool {
    c.is_alphanumeric() || c == '_' || is_combining_mark(c) || (keep_colon && c == ':')
}

fn split_lexical_tokens(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !is_token_char(c, false))
        .filter(|s| !s.is_empty())
}

/// Strip combining marks from a token before quoting it for SQLite FTS5, so NFC (`café`)
/// and NFD (`cafe\u{0301}`) reach `unicode61` identically.
fn strip_combining_marks(s: &str) -> String {
    s.chars().filter(|&c| !is_combining_mark(c)).collect()
}

/// Fold a precomposed accented Latin scalar to its lowercase ASCII base, matching SQLite
/// FTS5 `unicode61` diacritic removal while keeping distinct letters such as Turkish dotless `ı`
/// (`U+0131`) separate from `i`.
fn fold_latin_diacritic(c: char) -> Option<char> {
    match c {
        'À'..='Å' | 'à'..='å' | 'Ā'..='ą' => Some('a'),
        'Ç' | 'ç' | 'Ć'..='č' => Some('c'),
        'Ď'..='đ' => Some('d'),
        'È'..='Ë' | 'è'..='ë' | 'Ē'..='ě' => Some('e'),
        'Ĝ'..='ģ' => Some('g'),
        'Ĥ'..='ħ' => Some('h'),
        'Ì'..='Ï' | 'ì'..='ï' | 'Ĩ'..='İ' => Some('i'),
        'Ĵ' | 'ĵ' => Some('j'),
        'Ķ' | 'ķ' => Some('k'),
        'Ĺ'..='ł' => Some('l'),
        'Ñ' | 'ñ' | 'Ń'..='ň' => Some('n'),
        'Ò'..='Ö' | 'Ø' | 'ò'..='ö' | 'ø' | 'Ō'..='ő' => Some('o'),
        'Ŕ'..='ř' => Some('r'),
        'Ś'..='š' => Some('s'),
        'Ţ'..='ŧ' => Some('t'),
        'Ù'..='Ü' | 'ù'..='ü' | 'Ũ'..='ų' => Some('u'),
        'Ŵ' | 'ŵ' => Some('w'),
        'Ý' | 'ý' | 'ÿ' | 'Ŷ'..='Ÿ' => Some('y'),
        'Ź'..='ž' => Some('z'),
        _ => None,
    }
}

/// Shared prose normalizer: strips combining marks, folds Latin diacritics (matching FTS5
/// `unicode61`), folds German `ß`/`ẞ` to `ss`, and lowercases while dropping combining marks
/// emitted by case conversion (such as `İ` -> `i\u{0307}` -> `i`). Never used for verbatim
/// code-identifier matching.
fn normalize_prose(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, 'ß' | 'ẞ') {
            out.push_str("ss");
        } else if let Some(base) = fold_latin_diacritic(c) {
            out.push(base);
        } else {
            for lc in c.to_lowercase() {
                if !is_combining_mark(lc) {
                    out.push(lc);
                }
            }
        }
    }
    out
}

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

/// A code-shaped query token (`snake_case`, `CamelCase`, `HTTPResponse`, digits inside a word)
/// names one identifier rather than an English word, so finding it verbatim as a standalone
/// identifier in executable code or the symbol name is evidence on its own.
fn is_code_shaped(tok: &str) -> bool {
    let b = tok.as_bytes();
    tok.trim_matches('_').contains('_')
        || b.windows(2).any(|w| {
            (w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())
                || (w[0].is_ascii_alphabetic() && w[1].is_ascii_digit())
        })
        || b.windows(3).any(|w| {
            w[0].is_ascii_uppercase() && w[1].is_ascii_uppercase() && w[2].is_ascii_lowercase()
        })
}

/// Canonical stem grouping English inflectional variants of one concept without breaking
/// final-`e` words: `parse`/`parses`/`parsed`/`parsing` -> `pars`, `file`/`files` -> `fil`,
/// `save`/`saves`/`saved`/`saving` -> `sav`, `query`/`queries`/`queried` -> `query`,
/// `render`/`renders`/`rendering` -> `render`, `pass`/`passes` -> `pass`.
fn canonical_stem(w: &str) -> String {
    if let Some(base) = w.strip_suffix("ies").or_else(|| w.strip_suffix("ied"))
        && base.chars().count() >= 3
    {
        return format!("{base}y");
    }
    for suf in ["ing", "ed", "es", "s"] {
        if let Some(stem) = w.strip_suffix(suf)
            && stem.chars().count() >= 3
        {
            if suf == "s" && (stem.ends_with('s') || stem.ends_with('u')) {
                continue;
            }
            if let Some(no_e) = stem.strip_suffix('e')
                && no_e.chars().count() >= 3
            {
                return no_e.to_owned();
            }
            return stem.to_owned();
        }
    }
    if let Some(no_e) = w.strip_suffix('e')
        && no_e.chars().count() >= 3
    {
        return no_e.to_owned();
    }
    w.to_owned()
}

/// Split one identifier token (`snake_case`, `CamelCase`, `parseHTTPResponse`, `sha256`)
/// into prose-normalized pieces at `_`, camel humps, acronym ends, and letter/digit boundaries.
fn ident_pieces(tok: &str) -> Vec<String> {
    let chars: Vec<char> = tok.chars().filter(|&c| !is_combining_mark(c)).collect();
    let mut pieces = Vec::new();
    let mut cur = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if c == '_' {
            if !cur.is_empty() {
                pieces.push(normalize_prose(&std::mem::take(&mut cur)));
            }
            continue;
        }
        let prev = i.checked_sub(1).map(|j| chars[j]);
        let next = chars.get(i + 1).copied();
        let boundary = prev.is_some_and(|p| {
            p != '_'
                && ((p.is_lowercase() && c.is_uppercase())
                    || (p.is_uppercase()
                        && c.is_uppercase()
                        && next.is_some_and(char::is_lowercase))
                    || (p.is_alphabetic() && c.is_ascii_digit())
                    || (p.is_ascii_digit() && c.is_alphabetic()))
        });
        if boundary && !cur.is_empty() {
            pieces.push(normalize_prose(&std::mem::take(&mut cur)));
        }
        cur.push(c);
    }
    if !cur.is_empty() {
        pieces.push(normalize_prose(&cur));
    }
    pieces
}

/// Insert normalized canonical concepts for every lexical token in `text`, keeping the
/// unsplit token, `_`-delimited segments, and camel/acronym/digit pieces.
fn concept_words(text: &str, out: &mut HashSet<String>) {
    for tok in split_lexical_tokens(text) {
        let norm = normalize_prose(tok);
        if !norm.is_empty() {
            out.insert(canonical_stem(&norm));
        }
        for seg in tok.split('_') {
            if !seg.is_empty() {
                let seg_norm = normalize_prose(seg);
                if !seg_norm.is_empty() {
                    out.insert(canonical_stem(&seg_norm));
                }
            }
        }
        for piece in ident_pieces(tok) {
            if !piece.is_empty() {
                out.insert(canonical_stem(&piece));
            }
        }
    }
}

/// Language-construct nouns that name what kind of symbol is wanted rather than what it does.
fn is_code_meta_word(w: &str) -> bool {
    matches!(
        w,
        "function"
            | "functions"
            | "method"
            | "methods"
            | "class"
            | "classes"
            | "struct"
            | "structs"
            | "trait"
            | "traits"
            | "enum"
            | "type"
            | "types"
            | "interface"
            | "module"
            | "symbol"
            | "code"
            | "helper"
            | "helpers"
            | "routine"
    )
}

/// True when a matched symbol-name concept names an arithmetic operation whose operator
/// appears in the symbol's executable body code (e.g. `add` backed by `+`).
fn has_matching_op(matched_name: &HashSet<&str>, body_code: &str) -> bool {
    let bytes = body_code.as_bytes();
    let has_op = |op: u8| -> bool {
        bytes.iter().enumerate().any(|(i, &b)| {
            if b != op {
                return false;
            }
            let prev = i.checked_sub(1).map(|j| bytes[j]);
            let next = bytes.get(i + 1).copied();
            match op {
                b'-' => next != Some(b'>') && prev != Some(b'-') && next != Some(b'-'),
                b'+' => prev != Some(b'+') && next != Some(b'+'),
                _ => true,
            }
        })
    };
    (matched_name
        .iter()
        .any(|w| matches!(*w, "add" | "sum" | "plus"))
        && has_op(b'+'))
        || (matched_name
            .iter()
            .any(|w| matches!(*w, "sub" | "subtract" | "minus"))
            && has_op(b'-'))
        || (matched_name
            .iter()
            .any(|w| matches!(*w, "mul" | "multiply" | "product"))
            && has_op(b'*'))
        || (matched_name
            .iter()
            .any(|w| matches!(*w, "div" | "divid" | "quotient"))
            && has_op(b'/'))
        || (matched_name
            .iter()
            .any(|w| matches!(*w, "mod" | "modulo" | "remainder"))
            && has_op(b'%'))
}

/// Whether a relaxed (any-word) candidate is a confident answer to the prose query.
///
/// Evidence is separated by source:
/// - **Verbatim code-token escape**: a code-shaped query token (`snake_case`, `CamelCase`,
///   embedded-digit identifier) must appear verbatim (case-preserving, standalone) in the
///   symbol's name, owner scope, or executable code — never as a fragment of another identifier,
///   never in a comment/docstring/string literal, and never only in the filename.
/// - **Prose concept evidence**: query tokens are normalized (shared with FTS5 diacritic
///   handling), stemmed with final-`e` preservation, and deduplicated after stemming so
///   inflectional variants count once. Candidate evidence excludes the filename and requires at
///   least one concept matched in the symbol's name, owner scope, or executable code (so
///   comment-, docstring-, or string-only matches abstain). A candidate passes on a strict
///   majority, or at >= 50% when backed by a multiword name match (`name_cov >= 2`) or a name
///   match plus an executable body operation, or when a matched arithmetic name is backed by its
///   operator in executable code.
fn relaxed_hit_is_confident(db: &Connection, id: &str, tokens: &[&str]) -> Result<bool> {
    if tokens.is_empty() {
        return Ok(false);
    }
    let Some((name, path, sig, body)) = db
        .prepare_cached(
            "SELECT n.name,n.file_path,coalesce(n.signature,''),coalesce(b.body,'') FROM nodes n LEFT JOIN node_bodies b ON b.node_id=n.id WHERE n.id=?",
        )?
        .query_row([id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })
        .optional()?
    else {
        return Ok(false);
    };
    let is_python = path.ends_with(".py");
    let owner_scope = id
        .split_once(':')
        .and_then(|(_, scope)| scope.rsplit_once("::").map(|(owner, _)| owner))
        .unwrap_or("");
    let sig_stripped = crate::marain::strip_docstrings_from_signature(&sig);
    let sig_code = if is_python {
        crate::foil::mask_non_code_per_line(&[sig_stripped.as_str()], true).join("\n")
    } else {
        sig_stripped
    };
    let body_lines: Vec<&str> = body.lines().collect();
    let body_code = crate::foil::mask_non_code_per_line(&body_lines, is_python).join("\n");

    // 1. Standalone, case-preserving verbatim code-token escape (executable code + name only).
    let mut exact_code_idents: HashSet<&str> = HashSet::new();
    for text in [
        name.as_str(),
        owner_scope,
        sig_code.as_str(),
        body_code.as_str(),
    ] {
        for tok in split_lexical_tokens(text) {
            exact_code_idents.insert(tok);
        }
    }
    for &tok in tokens {
        if is_code_shaped(tok) && exact_code_idents.contains(tok) {
            return Ok(true);
        }
    }

    // 2. Deduplicated canonical prose concepts (meta-words dropped unless all are meta).
    let non_meta: Vec<String> = tokens
        .iter()
        .map(|t| normalize_prose(t))
        .filter(|n| !n.is_empty() && !is_code_meta_word(n))
        .collect();
    let base_norms: Vec<String> = if non_meta.is_empty() {
        tokens
            .iter()
            .map(|t| normalize_prose(t))
            .filter(|n| !n.is_empty())
            .collect()
    } else {
        non_meta
    };
    let mut concepts: Vec<String> = Vec::new();
    for norm in base_norms {
        let c = canonical_stem(&norm);
        if !concepts.contains(&c) {
            concepts.push(c);
        }
    }
    if concepts.is_empty() {
        return Ok(false);
    }

    // 3. Candidate evidence channels (filename excluded; comments/strings separated from code).
    let mut name_concepts = HashSet::new();
    concept_words(&name, &mut name_concepts);
    let name_piece_count = ident_pieces(&name)
        .into_iter()
        .filter(|p| !p.is_empty())
        .map(|p| canonical_stem(&p))
        .collect::<HashSet<_>>()
        .len();

    let mut sig_and_owner_concepts = name_concepts.clone();
    concept_words(owner_scope, &mut sig_and_owner_concepts);
    concept_words(&sig_code, &mut sig_and_owner_concepts);

    let mut body_code_concepts = HashSet::new();
    concept_words(&body_code, &mut body_code_concepts);

    let mut all_concepts = sig_and_owner_concepts.clone();
    all_concepts.extend(body_code_concepts.iter().cloned());
    concept_words(&sig, &mut all_concepts);
    concept_words(&body, &mut all_concepts);

    let mut matched_name: HashSet<&str> = HashSet::new();
    let mut code_cov = 0usize;
    let mut body_only_cov = 0usize;
    let mut total_cov = 0usize;
    for c in &concepts {
        let in_name = name_concepts.contains(c);
        let in_sig_or_owner = sig_and_owner_concepts.contains(c);
        let in_body_code = body_code_concepts.contains(c);
        if in_name {
            matched_name.insert(c.as_str());
        }
        if in_sig_or_owner || in_body_code {
            code_cov += 1;
        }
        if in_body_code && !in_sig_or_owner {
            body_only_cov += 1;
        }
        if all_concepts.contains(c) {
            total_cov += 1;
        }
    }
    if code_cov == 0 {
        return Ok(false);
    }
    let n = concepts.len();
    let name_cov = matched_name.len();
    let strong_name = name_piece_count > 0 && name_cov * 2 > name_piece_count;
    if total_cov * 2 > n {
        return Ok(true);
    }
    if strong_name && total_cov * 2 >= n && (name_cov >= 2 || (name_cov >= 1 && body_only_cov >= 1))
    {
        return Ok(true);
    }
    if strong_name
        && name_cov >= 1
        && has_matching_op(&matched_name, &body_code)
        && (total_cov + 1) * 2 > n
    {
        return Ok(true);
    }
    Ok(false)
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
            let pool = relaxed_pool(limit);
            let mut seen = HashSet::new();
            let header_matches = db
                .prepare_cached(RELAXED_HEADER_SQL)?
                .query_map(params![or_terms, kind, pool, q_flag], |r| {
                    node(r, detail == "fold")
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for mut row in header_matches {
                let Some(id) = row["symbol_id"].as_str().map(str::to_owned) else {
                    continue;
                };
                if !seen.insert(id.clone()) || !relaxed_hit_is_confident(db, &id, &fallback_tokens)?
                {
                    continue;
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
                    .query_map(params![or_terms, kind, pool, q_flag], |r| {
                        node(r, detail == "fold")
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                for mut row in body_matches {
                    let Some(id) = row["symbol_id"].as_str().map(str::to_owned) else {
                        continue;
                    };
                    if !seen.insert(id.clone())
                        || !relaxed_hit_is_confident(db, &id, &fallback_tokens)?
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
    let healthy_header = db
        .prepare_cached(FIND_SQL)?
        .query_map(params![terms, kind, q, limit, 0_i64], |r| {
            node(r, detail == "fold")
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if healthy_header.is_empty() {
        let exact_quarantined = db
            .prepare_cached(FIND_EXACT_QUARANTINED_SQL)?
            .query_map(params![kind, q, limit], |r| node(r, detail == "fold"))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if !exact_quarantined.is_empty() {
            return emit_find_reply(db, root, detail, exact_quarantined, Some(q), true);
        }
    }
    let matches = find_candidates(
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
        let quarantined_matches = find_candidates(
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
