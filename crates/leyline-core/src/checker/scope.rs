//! Which files a diff check indexes: the files the diff touches plus their direct neighbours.
//!
//! A neighbour is one hop from a touched file, found lexically (no index of the whole tree):
//!
//! - a callee: it defines a name a touched file calls;
//! - a caller: it calls a name a touched file defines;
//! - an import: its module stem appears in a touched file's `use`/`mod`/`import`/`from`;
//! - an importer: a touched file's module stem appears in its imports.
//!
//! A name or stem shared by more than [`Budget::max_name_fanout`] files is too ambiguous for
//! Leyline's unique-name resolution to link, so it selects no neighbours; the number of such
//! names is reported as an advisory finding, never dropped silently.
//!
//! The walk reads `--root` only: no symlink is followed (the walk does not follow links, and
//! every read goes through a per-component `O_NOFOLLOW` open confined to the root).

use super::contract::Finding;
use super::diff::Deadline;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;

/// Index and walk caps for one check (threat T4). A breach makes the verdict `unknown`.
#[derive(Debug, Clone, Copy)]
pub struct Budget {
    /// Most code files the diff may touch.
    pub max_touched_files: usize,
    /// Most source files walked under `--root` to find neighbours.
    pub max_walk_files: usize,
    /// Largest source file read for the neighbour scan or the index.
    pub max_file_bytes: usize,
    /// Most bytes read across the whole neighbour scan.
    pub max_scan_bytes: usize,
    /// Most files indexed on one side (touched plus neighbours).
    pub max_index_files: usize,
    /// Most bytes copied into one side's scratch tree.
    pub max_index_bytes: usize,
    /// S13: most total reconstructed post-image bytes across all sections in one diff.
    pub max_total_post_bytes: usize,
    /// A name or stem found in more files than this selects no neighbours.
    pub max_name_fanout: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Budget {
            max_touched_files: 256,
            max_walk_files: 50_000,
            max_file_bytes: 4 * 1024 * 1024,
            max_scan_bytes: 256 * 1024 * 1024,
            max_index_files: 768,
            max_index_bytes: 96 * 1024 * 1024,
            max_total_post_bytes: 96 * 1024 * 1024,
            max_name_fanout: 16,
        }
    }
}

/// True for a confined relative path: no absolute path, `..`, `.`, empty segment, backslash,
/// drive prefix, `.git` segment, or control / format / separator character (threat T3).
pub fn is_safe_rel(path: &str) -> bool {
    if path.is_empty() || path.len() > 4096 || path.starts_with('/') || path.contains('\\') {
        return false;
    }
    if path.chars().any(super::contract::is_unsafe_char) {
        return false;
    }
    let mut segments = path.split('/');
    if segments
        .clone()
        .next()
        .is_some_and(|first| first.ends_with(':'))
    {
        return false;
    }
    segments.all(|s| !matches!(s, "" | "." | "..") && !s.eq_ignore_ascii_case(".git"))
}

/// Source language of a path, by extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Rust,
    Python,
}

pub fn lang_of(path: &str) -> Option<Lang> {
    let ext = Path::new(path).extension()?.to_str()?;
    match ext {
        "rs" => Some(Lang::Rust),
        "py" => Some(Lang::Python),
        _ => None,
    }
}

/// Test status from where a file sits (scry PR 7, stage 4 round 2):
///
/// - Rust: only a crate-level `tests/`, `benches/` or `examples/` directory, which cargo builds
///   as separate targets: the first path component, or the component directly under a
///   directory of `root` that holds a `Cargo.toml`. Nothing under `src/` is exempt by path.
/// - Python: `test_*.py` and `*_test.py` under a `tests/` or `test/` directory. `conftest.py`
///   and anything in a `testing/` package are always analysed.
/// - A name with an empty, `.` or `..` component is never a test path (the parser already
///   makes such a section `invalid_path`).
pub fn is_test_path(path: &str, root: Option<&Path>) -> bool {
    let comps: Vec<&str> = path.split('/').collect();
    if comps
        .iter()
        .any(|c| c.is_empty() || *c == "." || *c == "..")
    {
        return false;
    }
    let Some((base, dirs)) = comps.split_last() else {
        return false;
    };
    match lang_of(path) {
        Some(Lang::Rust) => {
            let target_dir = |c: &str| matches!(c, "tests" | "benches" | "examples");
            if dirs.first().is_some_and(|c| target_dir(c)) {
                return true;
            }
            let Some(root) = root else {
                return false;
            };
            dirs.iter().enumerate().skip(1).any(|(i, c)| {
                target_dir(c)
                    && read_confined(
                        root,
                        &format!("{}/Cargo.toml", dirs[..i].join("/")),
                        1 << 20,
                    )
                    .is_ok()
            })
        }
        Some(Lang::Python) => {
            if *base == "conftest.py" || dirs.contains(&"testing") {
                return false;
            }
            let named =
                (base.starts_with("test_") && base.ends_with(".py")) || base.ends_with("_test.py");
            named && dirs.iter().any(|c| matches!(*c, "tests" | "test"))
        }
        None => false,
    }
}

/// Why a confined read failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    Missing,
    TooLarge,
    /// A symlink in any component, a non-regular file, a path outside the root, or an I/O error.
    Refused,
}

/// Read a confined, regular, non-symlinked file under `root`, at most `cap` bytes.
pub fn read_confined(root: &Path, rel: &str, cap: usize) -> Result<Vec<u8>, ReadError> {
    if !is_safe_rel(rel) {
        return Err(ReadError::Refused);
    }
    let file = match crate::query::open_confined_regular_file(root, rel) {
        Ok(f) => f,
        Err(e) => {
            let missing = e.chain().any(|c| {
                c.downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            });
            return Err(if missing {
                ReadError::Missing
            } else {
                ReadError::Refused
            });
        }
    };
    let mut buf = Vec::new();
    file.take(cap as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| ReadError::Refused)?;
    if buf.len() > cap {
        return Err(ReadError::TooLarge);
    }
    Ok(buf)
}

/// Lexical facts of one source text used to pick neighbours.
#[derive(Debug, Default)]
pub struct Lexed {
    pub defs: BTreeSet<String>,
    pub calls: BTreeSet<String>,
    pub imports: BTreeSet<String>,
}

const DEF_KEYWORDS: &[&str] = &[
    "fn", "struct", "enum", "trait", "type", "mod", "union", "def", "class",
];
const NOT_CALLS: &[&str] = &[
    "if", "while", "for", "match", "return", "fn", "def", "class", "in", "not", "and", "or",
    "print", "Some", "Ok", "Err", "None", "self", "Self", "super", "lambda", "yield", "await",
];

/// Tokenize identifiers and record definitions, call-like names and import tokens. Linear in
/// the text length (threat T4).
pub fn lex(text: &str, lang: Lang) -> Lexed {
    let b = text.as_bytes();
    let mut out = Lexed::default();
    let mut i = 0;
    let mut prev_ident: Option<&str> = None;
    let mut prev_was_macro_rules_bang = false;
    let mut line_start = true;
    let mut in_import = false;
    let mut depth: i32 = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_alphabetic() || c == b'_' {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let ident = &text[s..i];
            let starts_import = match lang {
                Lang::Rust => ident == "use" || ident == "mod",
                Lang::Python => line_start && (ident == "import" || ident == "from"),
            };
            if starts_import {
                in_import = true;
                depth = 0;
            } else if in_import {
                out.imports.insert(ident.to_owned());
            }
            if prev_ident.is_some_and(|p| DEF_KEYWORDS.contains(&p))
                || (lang == Lang::Rust && prev_was_macro_rules_bang)
            {
                out.defs.insert(ident.to_owned());
            }
            let mut j = i;
            while j < b.len() && (b[j] == b' ' || b[j] == b'\t') {
                j += 1;
            }
            if j < b.len()
                && (b[j] == b'(' || (lang == Lang::Rust && b[j] == b'!' && ident != "macro_rules"))
                && !NOT_CALLS.contains(&ident)
            {
                out.calls.insert(ident.to_owned());
            }
            prev_ident = Some(ident);
            prev_was_macro_rules_bang = false;
            line_start = false;
            continue;
        }
        match c {
            b'\n' => {
                line_start = true;
                if lang == Lang::Python && depth <= 0 && !ends_with_backslash(b, i) {
                    in_import = false;
                }
            }
            b';' if lang == Lang::Rust => in_import = false,
            b'!' if lang == Lang::Rust && prev_ident == Some("macro_rules") => {
                prev_was_macro_rules_bang = true;
            }
            b'(' | b'{' | b'[' => depth += 1,
            b')' | b'}' | b']' => depth -= 1,
            b' ' | b'\t' | b'\r' => {}
            _ => {
                line_start = false;
            }
        }
        if !matches!(c, b' ' | b'\t' | b'\r') {
            if c != b'!' {
                prev_was_macro_rules_bang = false;
            }
            prev_ident = None;
        }
        i += 1;
    }
    out
}

fn ends_with_backslash(b: &[u8], newline: usize) -> bool {
    newline > 0 && b[newline - 1] == b'\\'
}

/// The module name a file is imported by: its stem, or its directory for `mod.rs`, `lib.rs`,
/// `main.rs`, `__init__.py` and `__main__.py`.
pub fn module_stem(path: &str) -> Option<String> {
    let p = Path::new(path);
    let stem = p.file_stem()?.to_str()?;
    if matches!(stem, "mod" | "lib" | "main" | "__init__" | "__main__") {
        return p
            .parent()
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
            .map(str::to_owned);
    }
    Some(stem.to_owned())
}

/// What the neighbour search found.
#[derive(Debug, Default)]
pub struct Neighbours {
    pub files: BTreeSet<String>,
    /// Names and stems that selected no neighbours because they were too common.
    pub ambiguous: usize,
    /// Source files over the per-file cap that were not scanned for neighbours.
    pub unscanned_large: usize,
    /// `.rs` / `.py` entries the walk could not read: symlinks, special or unreadable files,
    /// names that are not plain paths. Python can still import such a file, so a flow verdict
    /// that never saw it cannot be clear.
    pub skipped: usize,
    pub walked: usize,
}

/// Find the direct neighbours of the touched files. `Err` is an abstention finding.
pub fn find_neighbours(
    root: &Path,
    touched_paths: &BTreeSet<String>,
    touched_texts: &[(String, String)],
    budget: &Budget,
    deadline: &Deadline,
) -> Result<Neighbours, Finding> {
    let mut want_defs: BTreeSet<String> = BTreeSet::new(); // names touched files call
    let mut want_calls: BTreeSet<String> = BTreeSet::new(); // names touched files define
    let mut want_stems: BTreeSet<String> = BTreeSet::new(); // modules touched files import
    let mut touched_stems: BTreeSet<String> = BTreeSet::new();
    for (path, text) in touched_texts {
        let Some(lang) = lang_of(path) else { continue };
        let lx = lex(text, lang);
        want_defs.extend(lx.calls);
        want_calls.extend(lx.defs);
        want_stems.extend(lx.imports);
    }
    for p in touched_paths {
        if let Some(s) = module_stem(p) {
            touched_stems.insert(s);
        }
    }

    // name -> files, per relation
    let mut by_def: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut by_call: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut by_stem: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut by_import: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut out = Neighbours::default();
    let mut scanned_bytes = 0usize;

    let walker = ignore::WalkBuilder::new(root)
        .require_git(false)
        .follow_links(false)
        .filter_entry(|e| !is_build_dir(e))
        .build();
    for entry in walker {
        let Ok(entry) = entry else {
            // An unreadable directory hides callers: not judged.
            return Err(Finding::abstain(
                "",
                0,
                "walk_failed",
                "a directory under the root could not be walked; neighbours unknown",
            ));
        };
        let is_file = entry.file_type().is_some_and(|t| t.is_file());
        let is_dir = entry.file_type().is_some_and(|t| t.is_dir());
        if is_dir {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(root) else {
            continue;
        };
        let Some(rel) = rel.to_str() else {
            if lang_of(&rel.to_string_lossy()).is_some() {
                out.skipped += 1;
            }
            continue;
        };
        let Some(lang) = lang_of(rel) else { continue };
        if !is_file {
            // A symlink or special file named like source: never followed, but counted.
            out.skipped += 1;
            continue;
        }
        out.walked += 1;
        if out.walked > budget.max_walk_files {
            return Err(Finding::abstain(
                "",
                0,
                "index_budget_exceeded",
                "the root holds more source files than the walk cap; neighbours unknown",
            ));
        }
        if out.walked.is_multiple_of(256) && deadline.expired() {
            return Err(Finding::abstain(
                "",
                0,
                "timeout",
                "time budget exhausted while finding neighbours",
            ));
        }
        if touched_paths.contains(rel) {
            continue;
        }
        if !is_safe_rel(rel) {
            out.skipped += 1;
            continue;
        }
        let bytes = match read_confined(root, rel, budget.max_file_bytes) {
            Ok(b) => b,
            Err(ReadError::TooLarge) => {
                out.unscanned_large += 1;
                continue;
            }
            // Symlinks and special files are not read, but they are counted.
            Err(_) => {
                out.skipped += 1;
                continue;
            }
        };
        scanned_bytes = scanned_bytes.saturating_add(bytes.len());
        if scanned_bytes > budget.max_scan_bytes {
            return Err(Finding::abstain(
                "",
                0,
                "index_budget_exceeded",
                "the neighbour scan read more bytes than its cap; neighbours unknown",
            ));
        }
        let text = String::from_utf8_lossy(&bytes);
        let lx = lex(&text, lang);
        for d in lx.defs.intersection(&want_defs) {
            by_def.entry(d.clone()).or_default().insert(rel.to_owned());
        }
        for c in lx.calls.intersection(&want_calls) {
            by_call.entry(c.clone()).or_default().insert(rel.to_owned());
        }
        if let Some(stem) = module_stem(rel)
            && want_stems.contains(&stem)
        {
            by_stem.entry(stem).or_default().insert(rel.to_owned());
        }
        for s in lx.imports.intersection(&touched_stems) {
            by_import
                .entry(s.clone())
                .or_default()
                .insert(rel.to_owned());
        }
    }

    for map in [&by_def, &by_call, &by_stem, &by_import] {
        for files in map.values() {
            if files.len() > budget.max_name_fanout {
                out.ambiguous += 1;
            } else {
                out.files.extend(files.iter().cloned());
            }
        }
    }
    Ok(out)
}

/// The build trees the index skips (kept in step with `db::index::is_ignored_build_dir`).
fn is_build_dir(e: &ignore::DirEntry) -> bool {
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
