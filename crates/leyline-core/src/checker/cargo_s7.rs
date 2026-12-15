//! S7 (tightened), S4, R1, R2, R2a, R5, R6, R6a, R8, R12, R13, R15, R21, R24–R33, R35
//! Cargo / workspace / root helpers:
//! - R1 / R12 / R13 / R21 / R24 / R25 / R26 / R29: Real TOML parsing (`toml::Table`), governing
//!   workspace resolution, nearest `[package]` lookup, rustc module-tree walks following `mod`,
//!   `#[path]` (including inline `#[path]` dirs) and `include!`, failing closed on invalid/unmodeled
//!   TOML, missing module targets, or file-reading build scripts.
//! - R2 / R2a / R9 / R30: Module-aware glob resolution (`use super::*`, `use crate::m::*`),
//!   R2a std/core item-position macro resolution, crate-root `#[macro_use] extern crate` tracking,
//!   and post-image literal route matching.
//! - R5 / R31 / R32 / R33: Proven test-only Rust file/region proof checking `.cargo/config*`
//!   `rustflags`/`rustdocflags`, build-script `rustc-cfg`, every declaration reaching the file
//!   across every target of the package, and built-in `#[test]` non-shadowing.
//! - R6 / R6a / R23: Runtime `external-macros-noread.tsv` loading keyed by `(crate, macro, checksum)`.
//! - R27 / R28 / R35: Manifest and git-root completeness verification (`git ls-tree -r --full-tree`,
//!   tracked-only parent reads, refusal of tracked `120000` symlinks, refusal of
//!   `core.sparseCheckout` / skip-worktree / assume-unchanged, `-c core.fsmonitor= -c core.hooksPath=/dev/null`,
//!   and git tree hash binding via `--parent-tree`).

use super::diff::{Deadline, FileDiff};
use super::scope::{Budget, Lang, ReadError, is_safe_rel, lang_of, read_confined};
use super::source::{self, IncludeKind, RustFacts};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::process::{Command, Stdio};

/// R6 / R23 fallback verified no-read external macros `(package_name, macro_name, checksum)`
/// matching corpus `25500e2` when `--external-macros-noread` / `LEYLINE_EXTERNAL_MACROS_NOREAD`
/// is not supplied. Newer additions (e.g. R6a `serde_json::json!` 1.0.157) are data-only in the
/// corpus TSV and loaded at run time without hard-coding.
const EXTERNAL_MACROS_NOREAD: &[(&str, &str, &str)] = &[
    (
        "serde_json",
        "json",
        "e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6",
    ),
    (
        "rusqlite",
        "params",
        "7753b721174eb8ff87a9a0e799e2d7bc3749323e773db92e0984debb00019d6e",
    ),
    (
        "wgpu",
        "vertex_attr_array",
        "146fc3d654250e6207921a66c87534c621bc886c70df83dcf466c1d66813810e",
    ),
];

/// R15 / R27 / R28 / R35: Verified parent tree inventory returned by `verify_root_completeness`.
#[derive(Debug, Clone)]
pub struct VerifiedRoot {
    /// Exact set of tracked/manifest relative paths in the parent tree.
    pub tracked_paths: BTreeSet<String>,
    /// Computed git tree object id of the manifest/HEAD entries (R35 L1), when non-empty.
    pub parent_tree_oid: Option<String>,
}

/// R6 / R23: Load the verified no-read external macros list. When `tsv_path` is supplied
/// (via `--external-macros-noread` or `LEYLINE_EXTERNAL_MACROS_NOREAD`), read ONLY that TSV file
/// at run time (failing closed to an empty list if unreadable, symlinked, or malformed).
pub fn load_noread_macros(tsv_path: Option<&Path>) -> Vec<(String, String, String)> {
    let Some(path) = tsv_path else {
        return EXTERNAL_MACROS_NOREAD
            .iter()
            .map(|&(c, m, s)| (c.to_owned(), m.to_owned(), s.to_owned()))
            .collect();
    };
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Vec::new();
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Vec::new();
    }
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if idx == 0 && trimmed == "crate\tmacro\tchecksum" {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        if cols.len() != 3 || cols[0].is_empty() || cols[1].is_empty() || cols[2].len() != 64 {
            return Vec::new();
        }
        if !cols[2].bytes().all(|b| b.is_ascii_hexdigit()) {
            return Vec::new();
        }
        out.push((
            cols[0].to_owned(),
            cols[1].to_owned(),
            cols[2].to_ascii_lowercase(),
        ));
    }
    out
}

/// R6 / R23: True when every locked checksum of `pkg_name` is listed in `noread_list` for
/// `macro_name`, proving the external declarative macro reads no files.
pub fn is_noread_external_macro(
    pkg_name: &str,
    macro_name: &str,
    checksums: &BTreeSet<String>,
    noread_list: &[(String, String, String)],
) -> bool {
    !checksums.is_empty()
        && checksums.iter().all(|cs| {
            noread_list
                .iter()
                .any(|(p, m, c)| p == pkg_name && m == macro_name && c == cs)
        })
}

/// R27 / R35: Read a parent file confined to `root`, refusing any path not present in `tracked`
/// when a verified manifest or git `HEAD` tree inventory is available.
pub fn read_parent_confined(
    root: &Path,
    tracked: Option<&BTreeSet<String>>,
    rel: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, ReadError> {
    if let Some(t) = tracked
        && !t.contains(rel)
    {
        return Err(ReadError::Missing);
    }
    read_confined(root, rel, max_bytes)
}

/// R27 / R35: True when `rel` exists as a confined regular file in the verified parent tree.
pub fn parent_file_exists(root: &Path, tracked: Option<&BTreeSet<String>>, rel: &str) -> bool {
    if !is_safe_rel(rel) {
        return false;
    }
    if let Some(t) = tracked {
        return t.contains(rel);
    }
    path_exists_confined(root, rel)
}

/// Information about a workspace-defined macro (`macro_rules!` or `#[proc_macro*]`).
#[derive(Debug, Clone, Default)]
pub struct WorkspaceMacroInfo {
    pub has_route: bool,
    pub is_proc_macro: bool,
}

/// Workspace-wide build-graph macro table (S7 tightened / R1 / R12 / R13 / R21 / R24–R29).
#[derive(Debug, Default)]
pub struct WorkspaceMacros {
    pub defs: BTreeMap<String, WorkspaceMacroInfo>,
    /// True whenever build-graph macro collection was incomplete (invalid/unmodeled TOML, missing
    /// module target, touched `.rs` outside any `[package]`, unreadable/non-UTF-8 reached file,
    /// file/byte/deadline cap).
    pub incomplete: bool,
    /// First non-UTF-8 file reached inside the build-graph module tree (R21).
    pub non_utf8_reached: Option<String>,
}

/// Result of resolving a crate's governing workspace (R12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoverningWorkspace {
    Found(String),
    Undecidable,
}

impl WorkspaceMacros {
    #[allow(clippy::too_many_arguments)]
    pub fn collect(
        root: Option<&Path>,
        tracked: Option<&BTreeSet<String>>,
        touched_post_rust: &BTreeMap<String, String>,
        deleted_rust: &BTreeSet<String>,
        budget: &Budget,
        deadline: &Deadline,
    ) -> Self {
        let mut out = WorkspaceMacros::default();
        let record_facts = |out: &mut WorkspaceMacros, facts: &RustFacts| {
            for md in &facts.macro_defs {
                if md.name.is_empty() {
                    continue;
                }
                let e = out.defs.entry(md.name.clone()).or_default();
                e.has_route |= md.has_route;
                e.is_proc_macro |= md.is_proc_macro;
            }
        };

        for text in touched_post_rust.values() {
            match source::rust_facts(text) {
                Some(facts) => record_facts(&mut out, &facts),
                None => out.incomplete = true,
            }
        }

        let Some(root_path) = root else {
            return out;
        };

        let mut touched_rust_paths: BTreeSet<&str> = BTreeSet::new();
        for p in touched_post_rust.keys() {
            touched_rust_paths.insert(p.as_str());
        }
        for p in deleted_rust {
            touched_rust_paths.insert(p.as_str());
        }

        // R1 / R12 / R13 / R25 / R26: Find each touched `.rs` file's nearest ancestor `[package]`
        // and collect its governing workspace + build-graph crates.
        let mut build_crates: BTreeSet<String> = BTreeSet::new();
        let mut any_no_package = false;
        for rp in &touched_rust_paths {
            let Some(cdir) = find_enclosing_crate_dir(root_path, tracked, rp, budget) else {
                // R26: a touched `.rs` with no enclosing `[package]` cannot prove its build graph.
                any_no_package = true;
                out.incomplete = true;
                continue;
            };
            let Some(crate_table) =
                read_toml_table(root_path, tracked, &join_rel(&cdir, "Cargo.toml"), budget)
            else {
                out.incomplete = true;
                continue;
            };
            let ws_dir =
                match find_governing_workspace(root_path, tracked, &cdir, &crate_table, budget) {
                    GoverningWorkspace::Found(w) => w,
                    GoverningWorkspace::Undecidable => {
                        out.incomplete = true;
                        continue;
                    }
                };
            if !collect_build_graph_crates(
                root_path,
                tracked,
                &ws_dir,
                &cdir,
                budget,
                &mut build_crates,
            ) {
                out.incomplete = true;
            }
        }

        if touched_rust_paths.is_empty() || (any_no_package && build_crates.is_empty()) {
            collect_all_rust_under_root(
                root_path,
                tracked,
                touched_post_rust,
                deleted_rust,
                budget,
                deadline,
                &mut out,
            );
            return out;
        }

        // R21 / R24 / R25 / R29: Seed target roots for every build-graph crate and BFS-follow
        // `mod`, `#[path]`, and `include!`.
        let mut file_queue: VecDeque<String> = VecDeque::new();
        let mut seen_files: BTreeSet<String> = BTreeSet::new();
        let mut target_roots: BTreeSet<String> = BTreeSet::new();

        for cdir in &build_crates {
            if !collect_crate_target_roots(
                root_path,
                tracked,
                cdir,
                budget,
                &mut file_queue,
                &mut seen_files,
                &mut target_roots,
            ) {
                out.incomplete = true;
            }
        }

        for (p, text) in touched_post_rust {
            seen_files.insert(p.clone());
            if let Some(facts) = source::rust_facts(text) {
                enqueue_rust_routes(
                    root_path,
                    tracked,
                    touched_post_rust,
                    &target_roots,
                    p,
                    &facts,
                    &mut file_queue,
                    &mut seen_files,
                    &mut out,
                );
            }
        }

        let mut scanned_files = 0usize;
        let mut scanned_bytes = 0usize;
        while let Some(rel) = file_queue.pop_front() {
            if touched_post_rust.contains_key(&rel) || deleted_rust.contains(&rel) {
                continue;
            }
            if !is_safe_rel(&rel) {
                out.incomplete = true;
                continue;
            }
            scanned_files += 1;
            if scanned_files > budget.max_walk_files
                || (scanned_files.is_multiple_of(256) && deadline.expired())
            {
                out.incomplete = true;
                break;
            }
            let Ok(bytes) = read_parent_confined(root_path, tracked, &rel, budget.max_file_bytes)
            else {
                out.incomplete = true;
                continue;
            };
            scanned_bytes = scanned_bytes.saturating_add(bytes.len());
            if scanned_bytes > budget.max_scan_bytes {
                out.incomplete = true;
                break;
            }
            let Ok(text) = std::str::from_utf8(&bytes) else {
                out.incomplete = true;
                if out.non_utf8_reached.is_none() {
                    out.non_utf8_reached = Some(rel);
                }
                continue;
            };
            let needs_parse = text.contains("macro_rules")
                || text.contains("proc_macro")
                || text.contains("include!")
                || text.contains("path")
                || text.contains("mod");
            if !needs_parse {
                continue;
            }
            match source::rust_facts(text) {
                Some(facts) => {
                    record_facts(&mut out, &facts);
                    enqueue_rust_routes(
                        root_path,
                        tracked,
                        touched_post_rust,
                        &target_roots,
                        &rel,
                        &facts,
                        &mut file_queue,
                        &mut seen_files,
                        &mut out,
                    );
                }
                None => out.incomplete = true,
            }
        }
        out
    }
}

/// R24: Compute the base directory for a `mod` or `#[path]` inside `rs_path`, applying
/// `inline_mod_prefix` segments (including inline `#[path]` overrides) lexically.
/// Returns `None` if an inline `#[path]` segment is absolute, uses `\`, or escapes the root.
pub(crate) fn compute_mod_dir(
    rs_path: &str,
    is_crate_root: bool,
    inline_mod_prefix: &[String],
) -> Option<String> {
    let stem = Path::new(rs_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let is_root_like = is_crate_root || matches!(stem, "lib" | "main" | "mod");
    let mut parts: Vec<String> = rs_path.split('/').map(str::to_owned).collect();
    parts.pop();
    if !is_root_like && !stem.is_empty() {
        parts.push(stem.to_owned());
    }
    for seg in inline_mod_prefix {
        if seg.starts_with('/') || seg.contains('\\') {
            return None;
        }
        for c in seg.split('/') {
            match c {
                "" | "." => {}
                ".." => {
                    parts.pop()?;
                }
                c => parts.push(c.to_owned()),
            }
        }
    }
    Some(parts.join("/"))
}

/// R24: Resolve a `#[path = "..."]` target relative to rustc's module directory for `rs_path`.
pub(crate) fn resolve_path_attr_rustc(
    rs_path: &str,
    is_crate_root: bool,
    inline_mod_prefix: &[String],
    target: &str,
) -> Option<String> {
    if target.starts_with('/') || target.contains('\\') {
        return None;
    }
    let base = compute_mod_dir(rs_path, is_crate_root, inline_mod_prefix)?;
    resolve_from_dir(&base, target)
}

#[allow(clippy::too_many_arguments)]
fn enqueue_rust_routes(
    root_path: &Path,
    tracked: Option<&BTreeSet<String>>,
    touched_post_rust: &BTreeMap<String, String>,
    target_roots: &BTreeSet<String>,
    rs_path: &str,
    facts: &RustFacts,
    queue: &mut VecDeque<String>,
    seen: &mut BTreeSet<String>,
    out: &mut WorkspaceMacros,
) {
    let is_crate_root = target_roots.contains(rs_path);
    // R21 / R24 / R29: follow out-of-line `mod <name>;` declarations from this module.
    for md in &facts.mod_decls {
        let Some(dir) = compute_mod_dir(rs_path, is_crate_root, &md.inline_mod_prefix) else {
            out.incomplete = true;
            continue;
        };
        let f1 = join_rel(&dir, &format!("{}.rs", md.name));
        let f2 = join_rel(&join_rel(&dir, &md.name), "mod.rs");
        let mut found_mod = false;
        for cand in [f1, f2] {
            if is_safe_rel(&cand)
                && rust_file_exists(Some(root_path), tracked, touched_post_rust, &cand)
            {
                found_mod = true;
                if seen.insert(cand.clone()) {
                    queue.push_back(cand);
                }
            }
        }
        // R29: a `mod` in a build-graph file whose target is missing from the parent makes the
        // build graph incomplete (even if `#[cfg]`-gated when the file is absent).
        if !found_mod {
            out.incomplete = true;
        }
    }

    // R1 / R21 / R22 / R24 / R29: follow `#[path]` and `include!` routes with lexical path
    // normalization.
    for inc in &facts.includes {
        if inc.kind == IncludeKind::IncludeData {
            continue;
        }
        let Some(target) = inc.target.as_deref() else {
            out.incomplete = true;
            continue;
        };
        if inc.kind == IncludeKind::PathAttr && inc.is_inline_mod_dir {
            // Inline `#[path = "dir"] mod outer { ... }` is a directory prefix applied to child
            // declarations inside `outer`, not a file to parse itself. Verify it stays inside root.
            if resolve_path_attr_rustc(rs_path, is_crate_root, &inc.inline_mod_prefix, target)
                .is_none()
            {
                out.incomplete = true;
            }
            continue;
        }
        let mut cands: Vec<String> = Vec::new();
        if inc.kind == IncludeKind::PathAttr {
            if let Some(rel) =
                resolve_path_attr_rustc(rs_path, is_crate_root, &inc.inline_mod_prefix, target)
            {
                cands.push(rel);
            }
            if !is_crate_root
                && let Some(rel) =
                    resolve_path_attr_rustc(rs_path, true, &inc.inline_mod_prefix, target)
                && !cands.contains(&rel)
            {
                cands.push(rel);
            }
        } else if let Some(rel) = super::resolve_include(rs_path, target) {
            cands.push(rel);
        }
        let mut found_any = false;
        for cand in cands {
            if rust_file_exists(Some(root_path), tracked, touched_post_rust, &cand) {
                found_any = true;
                if seen.insert(cand.clone()) {
                    queue.push_back(cand);
                }
            }
        }
        if !found_any {
            out.incomplete = true;
        }
    }
}

fn collect_all_rust_under_root(
    root_path: &Path,
    tracked: Option<&BTreeSet<String>>,
    touched_post_rust: &BTreeMap<String, String>,
    deleted_rust: &BTreeSet<String>,
    budget: &Budget,
    deadline: &Deadline,
    out: &mut WorkspaceMacros,
) {
    let scan_one = |rel: &str,
                    scanned_files: &mut usize,
                    scanned_bytes: &mut usize,
                    out: &mut WorkspaceMacros|
     -> bool {
        if lang_of(rel) != Some(Lang::Rust)
            || touched_post_rust.contains_key(rel)
            || deleted_rust.contains(rel)
        {
            return true;
        }
        *scanned_files += 1;
        if *scanned_files > budget.max_walk_files
            || ((*scanned_files).is_multiple_of(256) && deadline.expired())
        {
            out.incomplete = true;
            return false;
        }
        let Ok(bytes) = read_parent_confined(root_path, tracked, rel, budget.max_file_bytes) else {
            out.incomplete = true;
            return true;
        };
        *scanned_bytes = scanned_bytes.saturating_add(bytes.len());
        if *scanned_bytes > budget.max_scan_bytes {
            out.incomplete = true;
            return false;
        }
        let Ok(text) = std::str::from_utf8(&bytes) else {
            out.incomplete = true;
            if out.non_utf8_reached.is_none() {
                out.non_utf8_reached = Some(rel.to_owned());
            }
            return true;
        };
        if !text.contains("macro_rules") && !text.contains("proc_macro") {
            return true;
        }
        match source::rust_facts(text) {
            Some(facts) => {
                for md in &facts.macro_defs {
                    if md.name.is_empty() {
                        continue;
                    }
                    let e = out.defs.entry(md.name.clone()).or_default();
                    e.has_route |= md.has_route;
                    e.is_proc_macro |= md.is_proc_macro;
                }
            }
            None => out.incomplete = true,
        }
        true
    };

    let mut scanned_files = 0usize;
    let mut scanned_bytes = 0usize;
    if let Some(t) = tracked {
        for rel in t {
            if !scan_one(rel, &mut scanned_files, &mut scanned_bytes, out) {
                break;
            }
        }
        return;
    }

    let root_owned = root_path.to_path_buf();
    let mut walk = ignore::WalkBuilder::new(root_path);
    walk.standard_filters(false)
        .follow_links(false)
        .filter_entry(move |e| !is_skipped_walk_dir(e, &root_owned));
    for entry in walk.build() {
        let Ok(e) = entry else {
            out.incomplete = true;
            continue;
        };
        if e.file_type().is_some_and(|ft| ft.is_symlink()) {
            if e.path()
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| lang_of(n) == Some(Lang::Rust))
            {
                out.incomplete = true;
            }
            continue;
        }
        if !e.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let Ok(rel_path) = e.path().strip_prefix(root_path) else {
            continue;
        };
        let Some(rel) = rel_path.to_str() else {
            out.incomplete = true;
            continue;
        };
        if !scan_one(rel, &mut scanned_files, &mut scanned_bytes, out) {
            break;
        }
    }
}

/// R27: Never skip directories by name or by `CACHEDIR.TAG` alone; skip only `.git`.
pub fn is_skipped_walk_dir(e: &ignore::DirEntry, _root: &Path) -> bool {
    if !e.file_type().is_some_and(|ft| ft.is_dir()) {
        return false;
    }
    e.file_name() == ".git"
}

// ---------------------------------------------------------------------------
// R25: Real TOML manifest parsing helpers (`toml::Table`)
// ---------------------------------------------------------------------------

fn read_toml_table(
    root: &Path,
    tracked: Option<&BTreeSet<String>>,
    rel: &str,
    budget: &Budget,
) -> Option<toml::Table> {
    let bytes = read_parent_confined(root, tracked, rel, budget.max_file_bytes).ok()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    toml::from_str::<toml::Table>(text).ok()
}

fn table_has_package(table: &toml::Table) -> bool {
    table.get("package").is_some_and(|v| v.is_table())
}

fn table_has_workspace(table: &toml::Table) -> bool {
    table.get("workspace").is_some_and(|v| v.is_table())
}

fn package_table(table: &toml::Table) -> Option<&toml::Table> {
    table.get("package").and_then(|v| v.as_table())
}

/// Returns `Ok(Some(bool))`, `Ok(None)` if absent, or `Err(())` if present with an unmodeled type.
fn package_bool(table: &toml::Table, key: &str) -> Result<Option<bool>, ()> {
    let Some(pkg) = package_table(table) else {
        return Ok(None);
    };
    match pkg.get(key) {
        None => Ok(None),
        Some(toml::Value::Boolean(b)) => Ok(Some(*b)),
        Some(_) => Err(()),
    }
}

/// R25: Parse `package.build`: `None` (default `build.rs`), `Some(None)` (`build = false`),
/// `Some(Some(path))` (`build = "path.rs"`), or `Err(())` for unmodeled value types.
fn package_build_spec(table: &toml::Table) -> Result<Option<Option<String>>, ()> {
    let Some(pkg) = package_table(table) else {
        return Ok(None);
    };
    match pkg.get("build") {
        None => Ok(None),
        Some(toml::Value::Boolean(false)) => Ok(Some(None)),
        Some(toml::Value::Boolean(true)) => Ok(None),
        Some(toml::Value::String(s)) => Ok(Some(Some(s.clone()))),
        Some(_) => Err(()),
    }
}

fn package_name(table: &toml::Table) -> Option<String> {
    package_table(table)?
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
}

fn package_workspace_field(table: &toml::Table) -> Result<Option<String>, ()> {
    let Some(pkg) = package_table(table) else {
        return Ok(None);
    };
    match pkg.get("workspace") {
        None => Ok(None),
        Some(toml::Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(()),
    }
}

fn workspace_string_array(table: &toml::Table, key: &str) -> Result<Vec<String>, ()> {
    let Some(ws) = table.get("workspace").and_then(|v| v.as_table()) else {
        return Ok(Vec::new());
    };
    let Some(val) = ws.get(key) else {
        return Ok(Vec::new());
    };
    let Some(arr) = val.as_array() else {
        return Err(());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(());
        };
        out.push(s.to_owned());
    }
    Ok(out)
}

#[derive(Debug, Clone)]
struct CargoTarget {
    kind: String,
    path: Option<String>,
    edition: Option<EditionSpec>,
}

/// R25: Extract every `[lib]`, `[[bin]]`, `[[test]]`, `[[example]]`, `[[bench]]` target from a
/// parsed `Cargo.toml`. Returns `Err(())` if any target table or `path`/`edition` key has an
/// unmodeled TOML type (making the build graph incomplete).
fn parse_cargo_targets(table: &toml::Table) -> Result<Vec<CargoTarget>, ()> {
    let mut out = Vec::new();
    if let Some(lib_val) = table.get("lib") {
        let Some(t) = lib_val.as_table() else {
            return Err(());
        };
        out.push(parse_one_target("lib", t)?);
    }
    for kind in ["bin", "test", "example", "bench"] {
        if let Some(val) = table.get(kind) {
            let Some(arr) = val.as_array() else {
                return Err(());
            };
            for item in arr {
                let Some(t) = item.as_table() else {
                    return Err(());
                };
                out.push(parse_one_target(kind, t)?);
            }
        }
    }
    Ok(out)
}

fn parse_one_target(kind: &str, t: &toml::Table) -> Result<CargoTarget, ()> {
    let path = match t.get("path") {
        None => None,
        Some(toml::Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(()),
    };
    let edition = match t.get("edition") {
        None => None,
        Some(v) => Some(parse_edition_toml_val(v)?),
    };
    Ok(CargoTarget {
        kind: kind.to_owned(),
        path,
        edition,
    })
}

/// R25: Collect all `path` dependency / `[patch]` / `[replace]` directories from a parsed
/// `Cargo.toml`. Returns `Err(())` on unmodeled dependency table shapes.
fn extract_path_dep_and_patch_dirs(
    table: &toml::Table,
    include_workspace_deps: bool,
) -> Result<Vec<String>, ()> {
    let mut paths = Vec::new();
    let collect_dep_map = |m: &toml::Table, out: &mut Vec<String>| -> Result<(), ()> {
        for val in m.values() {
            match val {
                toml::Value::String(_) => {}
                toml::Value::Table(dt) => {
                    if let Some(pv) = dt.get("path") {
                        let Some(ps) = pv.as_str() else {
                            return Err(());
                        };
                        out.push(ps.to_owned());
                    }
                }
                _ => return Err(()),
            }
        }
        Ok(())
    };

    for sec in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(v) = table.get(sec) {
            let Some(m) = v.as_table() else {
                return Err(());
            };
            collect_dep_map(m, &mut paths)?;
        }
    }
    if let Some(target_val) = table.get("target") {
        let Some(tmap) = target_val.as_table() else {
            return Err(());
        };
        for cfg_val in tmap.values() {
            let Some(cfg_tbl) = cfg_val.as_table() else {
                return Err(());
            };
            for sec in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(v) = cfg_tbl.get(sec) {
                    let Some(m) = v.as_table() else {
                        return Err(());
                    };
                    collect_dep_map(m, &mut paths)?;
                }
            }
        }
    }
    if include_workspace_deps
        && let Some(ws) = table.get("workspace").and_then(|v| v.as_table())
        && let Some(v) = ws.get("dependencies")
    {
        let Some(m) = v.as_table() else {
            return Err(());
        };
        collect_dep_map(m, &mut paths)?;
    }
    if let Some(patch_val) = table.get("patch") {
        let Some(pmap) = patch_val.as_table() else {
            return Err(());
        };
        for reg_val in pmap.values() {
            let Some(rm) = reg_val.as_table() else {
                return Err(());
            };
            collect_dep_map(rm, &mut paths)?;
        }
    }
    if let Some(rep_val) = table.get("replace") {
        let Some(rm) = rep_val.as_table() else {
            return Err(());
        };
        collect_dep_map(rm, &mut paths)?;
    }
    Ok(paths)
}

/// R29: True when a package's `Cargo.toml` declares any `[build-dependencies]` (including under
/// `[target.*.build-dependencies]`) or fails to parse.
fn has_build_dependencies(table: &toml::Table) -> bool {
    if let Some(v) = table.get("build-dependencies") {
        match v.as_table() {
            Some(m) if !m.is_empty() => return true,
            Some(_) => {}
            None => return true,
        }
    }
    if let Some(tmap) = table.get("target").and_then(|v| v.as_table()) {
        for cfg_val in tmap.values() {
            if let Some(cfg_tbl) = cfg_val.as_table()
                && let Some(v) = cfg_tbl.get("build-dependencies")
            {
                match v.as_table() {
                    Some(m) if !m.is_empty() => return true,
                    Some(_) => {}
                    None => return true,
                }
            }
        }
    }
    false
}

/// Collect all build-graph crate directories starting from `(ws_dir, cdir)` via BFS.
fn collect_build_graph_crates(
    root: &Path,
    tracked: Option<&BTreeSet<String>>,
    ws_dir: &str,
    cdir: &str,
    budget: &Budget,
    out_crates: &mut BTreeSet<String>,
) -> bool {
    let mut ok = true;
    let mut queue: VecDeque<String> = VecDeque::new();
    let enqueue = |dir: String, out: &mut BTreeSet<String>, q: &mut VecDeque<String>| {
        if out.insert(dir.clone()) {
            q.push_back(dir);
        }
    };

    enqueue(cdir.to_owned(), out_crates, &mut queue);
    if ws_dir != cdir {
        enqueue(ws_dir.to_owned(), out_crates, &mut queue);
    }

    // R13: `.cargo/config*` `paths = [...]` overrides from `cdir` up to `root`.
    match collect_cargo_config_paths(root, tracked, cdir, ws_dir, budget) {
        Some(override_dirs) => {
            for d in override_dirs {
                enqueue(d, out_crates, &mut queue);
            }
        }
        None => ok = false,
    }

    if let Some(ws_table) = read_toml_table(root, tracked, &join_rel(ws_dir, "Cargo.toml"), budget)
    {
        if table_has_workspace(&ws_table) {
            match expand_workspace_members(root, tracked, ws_dir, &ws_table, budget) {
                Some(members) => {
                    for m in members {
                        enqueue(m, out_crates, &mut queue);
                    }
                }
                None => ok = false,
            }
        }
        match extract_path_dep_and_patch_dirs(&ws_table, true) {
            Ok(paths) => {
                for p in paths {
                    match resolve_dir_from(ws_dir, &p) {
                        Some(resolved)
                            if has_confined_cargo_toml(root, tracked, &resolved, budget) =>
                        {
                            enqueue(resolved, out_crates, &mut queue);
                        }
                        _ => ok = false,
                    }
                }
            }
            Err(()) => ok = false,
        }
    } else {
        ok = false;
    }

    let mut visited_manifests = 0usize;
    while let Some(dir) = queue.pop_front() {
        visited_manifests += 1;
        if visited_manifests > 512 {
            ok = false;
            break;
        }
        let Some(table) = read_toml_table(root, tracked, &join_rel(&dir, "Cargo.toml"), budget)
        else {
            ok = false;
            continue;
        };
        match extract_path_dep_and_patch_dirs(&table, dir == ws_dir) {
            Ok(paths) => {
                for p in paths {
                    match resolve_dir_from(&dir, &p) {
                        Some(resolved)
                            if has_confined_cargo_toml(root, tracked, &resolved, budget) =>
                        {
                            enqueue(resolved, out_crates, &mut queue);
                        }
                        _ => ok = false,
                    }
                }
            }
            Err(()) => ok = false,
        }
    }
    ok
}

fn has_confined_cargo_toml(
    root: &Path,
    tracked: Option<&BTreeSet<String>>,
    dir: &str,
    budget: &Budget,
) -> bool {
    let rel = join_rel(dir, "Cargo.toml");
    read_parent_confined(root, tracked, &rel, budget.max_file_bytes).is_ok()
}

/// Categorized target root for R21 & R32.
#[derive(Debug, Clone)]
struct PackageTargetRoot {
    path: String,
    is_test_target: bool,
}

/// R21 / R25: Enumerate every Cargo target root of package `cdir`, returning `Err(())` if
/// `Cargo.toml` is invalid/unmodeled or any target path cannot be resolved cleanly.
fn enumerate_package_target_roots(
    root: &Path,
    tracked: Option<&BTreeSet<String>>,
    cdir: &str,
    budget: &Budget,
) -> Result<Vec<PackageTargetRoot>, ()> {
    let Some(table) = read_toml_table(root, tracked, &join_rel(cdir, "Cargo.toml"), budget) else {
        return Err(());
    };
    if !table_has_package(&table) {
        return Ok(Vec::new());
    }

    let mut roots: Vec<PackageTargetRoot> = Vec::new();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut push_root = |rel: String, is_test_target: bool| {
        if lang_of(&rel) != Some(Lang::Rust) {
            return;
        }
        if let Some(&idx) = seen.get(&rel) {
            // If the same file is BOTH a non-test target and a test target, it is NOT test-only!
            if !is_test_target {
                roots[idx].is_test_target = false;
            }
        } else {
            seen.insert(rel.clone(), roots.len());
            roots.push(PackageTargetRoot {
                path: rel,
                is_test_target,
            });
        }
    };

    // 1. Build script (`build.rs` or `package.build`).
    match package_build_spec(&table)? {
        Some(None) => {}
        Some(Some(bp)) => {
            let rel = resolve_from_dir(cdir, bp.trim_start_matches("./")).ok_or(())?;
            if parent_file_exists(root, tracked, &rel) {
                push_root(rel, false);
            } else {
                return Err(());
            }
        }
        None => {
            let default_build = join_rel(cdir, "build.rs");
            if parent_file_exists(root, tracked, &default_build) {
                push_root(default_build, false);
            }
        }
    }

    // 2. Explicit `[lib]`/`[[bin]]`/`[[test]]`/`[[example]]`/`[[bench]]` targets (R25).
    let explicit_targets = parse_cargo_targets(&table)?;
    let has_explicit_lib_path = explicit_targets
        .iter()
        .any(|t| t.kind == "lib" && t.path.is_some());
    for target in &explicit_targets {
        if let Some(ref tp) = target.path {
            let rel = resolve_from_dir(cdir, tp.trim_start_matches("./")).ok_or(())?;
            if !parent_file_exists(root, tracked, &rel) {
                return Err(());
            }
            push_root(rel, target.kind == "test");
        }
    }

    // 3. Default `src/lib.rs` and `src/main.rs`.
    if !has_explicit_lib_path {
        let lib_rel = join_rel(cdir, "src/lib.rs");
        if parent_file_exists(root, tracked, &lib_rel) {
            push_root(lib_rel, false);
        }
    }
    let main_rel = join_rel(cdir, "src/main.rs");
    if parent_file_exists(root, tracked, &main_rel) {
        push_root(main_rel, false);
    }

    // 4. Auto-discovered target directories: `src/bin`, `examples`, `tests`, `benches`.
    let auto_dirs = [
        (
            "src/bin",
            package_bool(&table, "autobins")? != Some(false),
            false,
        ),
        (
            "examples",
            package_bool(&table, "autoexamples")? != Some(false),
            false,
        ),
        (
            "tests",
            package_bool(&table, "autotests")? != Some(false),
            true,
        ),
        (
            "benches",
            package_bool(&table, "autobenches")? != Some(false),
            false,
        ),
    ];

    for (dir_name, enabled, is_test_dir) in auto_dirs {
        if !enabled {
            continue;
        }
        let adir = join_rel(cdir, dir_name);
        if let Some(t) = tracked {
            let prefix = format!("{adir}/");
            let mut subdirs: BTreeSet<String> = BTreeSet::new();
            for p in t {
                if let Some(rest) = p.strip_prefix(&prefix) {
                    if let Some((sub, tail)) = rest.split_once('/') {
                        if tail == "main.rs" {
                            subdirs.insert(sub.to_owned());
                        }
                    } else if lang_of(rest) == Some(Lang::Rust) {
                        push_root(p.clone(), is_test_dir);
                    }
                }
            }
            for sub in subdirs {
                push_root(join_rel(&join_rel(&adir, &sub), "main.rs"), is_test_dir);
            }
            continue;
        }

        if !dir_exists_confined(root, &adir) {
            continue;
        }
        let full = root.join(&adir);
        let Ok(entries) = std::fs::read_dir(&full) else {
            return Err(());
        };
        for entry in entries {
            let Ok(entry) = entry else {
                return Err(());
            };
            let Ok(ft) = entry.file_type() else {
                return Err(());
            };
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let rel = join_rel(&adir, &name);
            if ft.is_symlink() {
                if lang_of(&name) == Some(Lang::Rust) {
                    return Err(());
                }
                continue;
            }
            if ft.is_file() && lang_of(&name) == Some(Lang::Rust) {
                push_root(rel, is_test_dir);
            } else if ft.is_dir() {
                let main_rel = join_rel(&rel, "main.rs");
                if path_exists_confined(root, &main_rel) {
                    push_root(main_rel, is_test_dir);
                }
            }
        }
    }

    Ok(roots)
}

fn collect_crate_target_roots(
    root: &Path,
    tracked: Option<&BTreeSet<String>>,
    cdir: &str,
    budget: &Budget,
    queue: &mut VecDeque<String>,
    seen: &mut BTreeSet<String>,
    target_roots: &mut BTreeSet<String>,
) -> bool {
    let Ok(roots) = enumerate_package_target_roots(root, tracked, cdir, budget) else {
        return false;
    };
    for tr in roots {
        target_roots.insert(tr.path.clone());
        if seen.insert(tr.path.clone()) {
            queue.push_back(tr.path);
        }
    }
    true
}

/// R25 / R29: Scan every package in the root that has a build script or invalid/unmodeled
/// `Cargo.toml` or missing `mod`/`#[path]` target in its build graph. Returns `(build_script_reads,
/// graph_incomplete)` for changed non-code files `non_code_paths`.
pub fn check_packages_for_noncode_reach(
    root: &Path,
    tracked: Option<&BTreeSet<String>>,
    non_code_paths: &[&str],
    touched_post_rust: &BTreeMap<String, String>,
    budget: &Budget,
    deadline: &Deadline,
) -> bool {
    if non_code_paths.is_empty() {
        return false;
    }
    // Discover every `Cargo.toml` in the verified parent tree (including non-member packages like
    // `tools/gen/Cargo.toml`, R26).
    let mut cargo_dirs: BTreeSet<String> = BTreeSet::new();
    if let Some(t) = tracked {
        for p in t {
            if p == "Cargo.toml" {
                cargo_dirs.insert(String::new());
            } else if let Some(dir) = p.strip_suffix("/Cargo.toml") {
                cargo_dirs.insert(dir.to_owned());
            }
        }
    } else {
        for np in non_code_paths {
            if let Some(cdir) = find_enclosing_crate_dir(root, tracked, np, budget) {
                cargo_dirs.insert(cdir);
            }
        }
        if path_exists_confined(root, "Cargo.toml") {
            cargo_dirs.insert(String::new());
        }
    }

    // Check every package:
    // 1. R25: Any invalid/unmodeled `Cargo.toml` makes the build graph incomplete -> `code_reach_unproven`.
    // 2. R29: Any package with a build script that cannot be proven to read no files makes every
    //    changed non-code file in that package `code_reach_unproven`.
    // 3. R29: Any missing `mod` or `#[path]` target in a build-graph crate makes the graph incomplete.
    for cdir in &cargo_dirs {
        if deadline.expired() {
            return true;
        }
        let Some(table) = read_toml_table(root, tracked, &join_rel(cdir, "Cargo.toml"), budget)
        else {
            return true;
        };
        if !table_has_package(&table) {
            continue;
        }
        let Ok(roots) = enumerate_package_target_roots(root, tracked, cdir, budget) else {
            return true;
        };
        // Check if any changed non-code file belongs to this package (or root package `""`).
        let pkg_prefix = if cdir.is_empty() {
            String::new()
        } else {
            format!("{cdir}/")
        };
        let touches_pkg_noncode = non_code_paths
            .iter()
            .any(|p| cdir.is_empty() || p.starts_with(&pkg_prefix));
        if touches_pkg_noncode
            && package_build_script_reads_files(root, tracked, cdir, &table, budget, deadline)
        {
            return true;
        }
        // R29: Check for missing `mod` or `#[path]` targets in this package's module tree.
        let mut q: VecDeque<String> = VecDeque::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut troot_set: BTreeSet<String> = BTreeSet::new();
        for tr in roots {
            troot_set.insert(tr.path.clone());
            if seen.insert(tr.path.clone()) {
                q.push_back(tr.path);
            }
        }
        let mut probe_ws = WorkspaceMacros::default();
        let mut steps = 0usize;
        while let Some(rel) = q.pop_front() {
            steps += 1;
            if steps > budget.max_walk_files || (steps.is_multiple_of(128) && deadline.expired()) {
                return true;
            }
            let text = if let Some(t) = touched_post_rust.get(&rel) {
                t.clone()
            } else {
                let Ok(b) = read_parent_confined(root, tracked, &rel, budget.max_file_bytes) else {
                    return true;
                };
                let Ok(s) = String::from_utf8(b) else {
                    return true;
                };
                s
            };
            if !text.contains("mod") && !text.contains("path") && !text.contains("include") {
                continue;
            }
            let Some(facts) = source::rust_facts(&text) else {
                return true;
            };
            enqueue_rust_routes(
                root,
                tracked,
                touched_post_rust,
                &troot_set,
                &rel,
                &facts,
                &mut q,
                &mut seen,
                &mut probe_ws,
            );
            if probe_ws.incomplete {
                return true;
            }
        }
    }
    false
}

/// R29: True when package `cdir` has a build script that cannot be proven to read no files.
/// A build script qualifies as reading no files ONLY when:
/// - the package has no `[build-dependencies]` (or `[target.*.build-dependencies]`), AND
/// - its whole module tree (every file reached via `mod`, `#[path]`, `include*`) parses cleanly,
///   has no missing module target, no `std::fs`/`std::io` file use, no `include*`, no
///   `std::process::Command`, no `env!`/`option_env!`, no non-std macro, and no `extern crate`.
pub fn package_build_script_reads_files(
    root: &Path,
    tracked: Option<&BTreeSet<String>>,
    cdir: &str,
    table: &toml::Table,
    budget: &Budget,
    deadline: &Deadline,
) -> bool {
    let build_root = match package_build_spec(table) {
        Ok(Some(None)) => return false,
        Ok(Some(Some(bp))) => match resolve_from_dir(cdir, bp.trim_start_matches("./")) {
            Some(rel) => rel,
            None => return true,
        },
        Ok(None) => {
            let default_build = join_rel(cdir, "build.rs");
            if !parent_file_exists(root, tracked, &default_build) {
                return false;
            }
            default_build
        }
        Err(()) => return true,
    };
    if has_build_dependencies(table) {
        return true;
    }
    let Some(facts) = walk_build_script_tree(root, tracked, &build_root, budget, deadline) else {
        return true;
    };
    facts.reads_files_or_unproven
}

/// Walk the entire module tree of a package's build script (`mod`, `#[path]`, `include*`),
/// aggregating `BuildScriptFacts`. Returns `None` if any file is missing, unreadable, non-UTF-8,
/// or hits a cap (fail closed).
fn walk_build_script_tree(
    root: &Path,
    tracked: Option<&BTreeSet<String>>,
    build_root: &str,
    budget: &Budget,
    deadline: &Deadline,
) -> Option<source::BuildScriptFacts> {
    let mut agg = source::BuildScriptFacts::default();
    let mut queue: VecDeque<String> = VecDeque::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut root_set: BTreeSet<String> = BTreeSet::new();
    root_set.insert(build_root.to_owned());
    seen.insert(build_root.to_owned());
    queue.push_back(build_root.to_owned());

    let empty_touched = BTreeMap::new();
    let mut steps = 0usize;
    while let Some(rel) = queue.pop_front() {
        steps += 1;
        if steps > 256 || deadline.expired() {
            return None;
        }
        let bytes = read_parent_confined(root, tracked, &rel, budget.max_file_bytes).ok()?;
        let text = std::str::from_utf8(&bytes).ok()?;
        let bf = source::analyze_build_script(text);
        agg.reads_files_or_unproven |= bf.reads_files_or_unproven;
        agg.emits_rustc_cfg |= bf.emits_rustc_cfg;
        let facts = source::rust_facts(text)?;
        let mut ws_probe = WorkspaceMacros::default();
        enqueue_rust_routes(
            root,
            tracked,
            &empty_touched,
            &root_set,
            &rel,
            &facts,
            &mut queue,
            &mut seen,
            &mut ws_probe,
        );
        if ws_probe.incomplete {
            return None;
        }
    }
    Some(agg)
}

/// R31: True when `.cargo/config*` from `cdir` up to `root` sets `rustflags` or `rustdocflags`
/// (including `build.rustflags`, `build.rustdocflags`, `target.*.rustflags`,
/// `target.*.rustdocflags`), OR when the package's build script may emit `rustc-cfg`, OR when
/// any manifest/config cannot be parsed cleanly.
pub fn package_cfg_test_enabled(
    root: &Path,
    tracked: Option<&BTreeSet<String>>,
    cdir: &str,
    budget: &Budget,
    deadline: &Deadline,
) -> bool {
    // 1. Check `.cargo/config` and `.cargo/config.toml` from `cdir` up to `root`.
    for dir in ancestor_dirs(cdir) {
        for cfg_name in [".cargo/config.toml", ".cargo/config"] {
            let rel = join_rel(&dir, cfg_name);
            if !parent_file_exists(root, tracked, &rel) {
                continue;
            }
            let Some(table) = read_toml_table(root, tracked, &rel, budget) else {
                return true;
            };
            if cargo_config_sets_rustflags(&table) {
                return true;
            }
        }
    }
    // 2. Check package build script for `rustc-cfg`.
    let Some(table) = read_toml_table(root, tracked, &join_rel(cdir, "Cargo.toml"), budget) else {
        return true;
    };
    let build_root = match package_build_spec(&table) {
        Ok(Some(None)) => return false,
        Ok(Some(Some(bp))) => match resolve_from_dir(cdir, bp.trim_start_matches("./")) {
            Some(rel) => rel,
            None => return true,
        },
        Ok(None) => {
            let default_build = join_rel(cdir, "build.rs");
            if !parent_file_exists(root, tracked, &default_build) {
                return false;
            }
            default_build
        }
        Err(()) => return true,
    };
    let Some(bf) = walk_build_script_tree(root, tracked, &build_root, budget, deadline) else {
        return true;
    };
    bf.emits_rustc_cfg
}

fn cargo_config_sets_rustflags(table: &toml::Table) -> bool {
    if table.contains_key("rustflags") || table.contains_key("rustdocflags") {
        return true;
    }
    if let Some(build) = table.get("build").and_then(|v| v.as_table())
        && (build.contains_key("rustflags") || build.contains_key("rustdocflags"))
    {
        return true;
    }
    if let Some(target) = table.get("target").and_then(|v| v.as_table()) {
        for v in target.values() {
            if let Some(t) = v.as_table()
                && (t.contains_key("rustflags") || t.contains_key("rustdocflags"))
            {
                return true;
            }
        }
    }
    false
}

/// Pinned external crate resolution for one Rust file's enclosing crate (S7 / R6 / R12 / R13 / R30 / R33).
#[derive(Debug, Default, Clone)]
pub struct CratePinInfo {
    /// Directory of the enclosing crate relative to `--root` (`""` for the root crate).
    pub crate_dir: String,
    /// Normalized Rust crate identifiers proven to be truly pinned external dependencies.
    pub pinned_external_crates: BTreeSet<String>,
    /// Map `norm_alias -> (cargo_package_name, locked_checksums)` for R6 noread lookup.
    pub pinned_crate_info: BTreeMap<String, (String, BTreeSet<String>)>,
    /// R30 / R33: All `#[macro_use] extern crate <name>;` declarations found in any target root
    /// of this crate (`src/lib.rs`, `src/main.rs`, explicit `[lib]`/`[[bin]]`/etc.).
    pub crate_root_macro_use_extern_crates: BTreeSet<String>,
    /// True if crate root scanning for `#[macro_use] extern crate` failed or was incomplete.
    pub crate_root_scan_incomplete: bool,
}

/// R26: Find the enclosing crate directory (nearest ancestor holding a valid `Cargo.toml` with
/// `[package]`) for `file_path` under `root`.
pub fn find_enclosing_crate_dir(
    root: &Path,
    tracked: Option<&BTreeSet<String>>,
    file_path: &str,
    budget: &Budget,
) -> Option<String> {
    let comps: Vec<&str> = file_path.split('/').collect();
    let dir_count = comps.len().saturating_sub(1);
    for depth in (0..=dir_count).rev() {
        let dir = if depth == 0 {
            String::new()
        } else {
            comps[..depth].join("/")
        };
        let cargo_rel = join_rel(&dir, "Cargo.toml");
        if let Some(table) = read_toml_table(root, tracked, &cargo_rel, budget)
            && table_has_package(&table)
        {
            return Some(dir);
        }
    }
    None
}

impl CratePinInfo {
    pub fn for_rust_file(
        root: &Path,
        tracked: Option<&BTreeSet<String>>,
        file_path: &str,
        touched_paths: &BTreeSet<String>,
        budget: &Budget,
    ) -> Self {
        let Some(crate_dir) = find_enclosing_crate_dir(root, tracked, file_path, budget) else {
            return CratePinInfo::default();
        };
        let crate_toml_rel = join_rel(&crate_dir, "Cargo.toml");
        let Some(crate_table) = read_toml_table(root, tracked, &crate_toml_rel, budget) else {
            return CratePinInfo {
                crate_dir,
                crate_root_scan_incomplete: true,
                ..Default::default()
            };
        };

        // R30 / R33: Collect crate-root `#[macro_use] extern crate` across every target root of
        // this package.
        let mut crate_root_macro_use: BTreeSet<String> = BTreeSet::new();
        let mut crate_root_scan_incomplete = false;
        match enumerate_package_target_roots(root, tracked, &crate_dir, budget) {
            Ok(roots) => {
                for tr in roots {
                    if let Ok(b) =
                        read_parent_confined(root, tracked, &tr.path, budget.max_file_bytes)
                        && let Ok(t) = std::str::from_utf8(&b)
                    {
                        if t.contains("macro_use") {
                            if let Some(facts) = source::rust_facts(t) {
                                crate_root_macro_use.extend(facts.macro_use_extern_crates);
                            } else {
                                crate_root_scan_incomplete = true;
                            }
                        }
                    } else {
                        crate_root_scan_incomplete = true;
                    }
                }
            }
            Err(()) => crate_root_scan_incomplete = true,
        }

        // R12: Find the governing workspace (only its `Cargo.lock` and manifests apply).
        let ws_dir = match find_governing_workspace(root, tracked, &crate_dir, &crate_table, budget)
        {
            GoverningWorkspace::Found(w) => w,
            GoverningWorkspace::Undecidable => {
                return CratePinInfo {
                    crate_dir,
                    crate_root_macro_use_extern_crates: crate_root_macro_use,
                    crate_root_scan_incomplete: true,
                    ..Default::default()
                };
            }
        };
        let ws_table = if ws_dir == crate_dir {
            Some(crate_table.clone())
        } else {
            read_toml_table(root, tracked, &join_rel(&ws_dir, "Cargo.toml"), budget)
        };

        // R13: Any `.cargo/config*` source replacement or `paths` override from `crate_dir` up to
        // `root` disqualifies pinned external status.
        if has_cargo_source_replacement(root, tracked, &crate_dir, budget) {
            return CratePinInfo {
                crate_dir,
                crate_root_macro_use_extern_crates: crate_root_macro_use,
                crate_root_scan_incomplete,
                ..Default::default()
            };
        }

        // R12: Only the governing workspace's `Cargo.lock` is consulted.
        let lock_rel = join_rel(&ws_dir, "Cargo.lock");
        let Some(lock_table) = read_toml_table(root, tracked, &lock_rel, budget) else {
            return CratePinInfo {
                crate_dir,
                crate_root_macro_use_extern_crates: crate_root_macro_use,
                crate_root_scan_incomplete,
                ..Default::default()
            };
        };
        let Ok(lock_pkgs) = parse_cargo_lock_packages(&lock_table) else {
            return CratePinInfo {
                crate_dir,
                crate_root_macro_use_extern_crates: crate_root_macro_use,
                crate_root_scan_incomplete: true,
                ..Default::default()
            };
        };

        let mut excluded_pkgs: BTreeSet<String> = BTreeSet::new();
        if let Some(name) = package_name(&crate_table) {
            excluded_pkgs.insert(name);
        }
        collect_patch_replace_names(&crate_table, &mut excluded_pkgs);
        if let Some(ref wt) = ws_table {
            collect_patch_replace_names(wt, &mut excluded_pkgs);
            if let Some(members) = expand_workspace_members(root, tracked, &ws_dir, wt, budget) {
                for mdir in members {
                    if let Some(mt) =
                        read_toml_table(root, tracked, &join_rel(&mdir, "Cargo.toml"), budget)
                        && let Some(mn) = package_name(&mt)
                    {
                        excluded_pkgs.insert(mn);
                    }
                }
            }
        }

        if let Some(paths_dirs) =
            collect_cargo_config_paths(root, tracked, &crate_dir, &ws_dir, budget)
        {
            for pdir in paths_dirs {
                if let Some(pt) =
                    read_toml_table(root, tracked, &join_rel(&pdir, "Cargo.toml"), budget)
                    && let Some(pn) = package_name(&pt)
                {
                    excluded_pkgs.insert(pn);
                }
            }
        }

        for tp in touched_paths {
            if let Some(first) = tp.split('/').next()
                && matches!(first, "vendor" | "third_party" | "crates" | "packages")
                && let Some(second) = tp.split('/').nth(1)
            {
                excluded_pkgs.insert(second.to_owned());
            }
        }

        let ws_deps = match ws_table.as_ref().map(parse_workspace_dependencies) {
            Some(Ok(d)) => d,
            Some(Err(())) => {
                return CratePinInfo {
                    crate_dir,
                    crate_root_macro_use_extern_crates: crate_root_macro_use,
                    crate_root_scan_incomplete: true,
                    ..Default::default()
                };
            }
            None => BTreeMap::new(),
        };
        let Ok(crate_deps) = parse_crate_dependencies(&crate_table) else {
            return CratePinInfo {
                crate_dir,
                crate_root_macro_use_extern_crates: crate_root_macro_use,
                crate_root_scan_incomplete: true,
                ..Default::default()
            };
        };

        let mut pinned = BTreeSet::new();
        let mut pinned_info: BTreeMap<String, (String, BTreeSet<String>)> = BTreeMap::new();
        for dep in crate_deps {
            let (is_path, pkg_name) = if dep.workspace {
                match ws_deps.get(&dep.alias) {
                    Some(wd) => (
                        dep.is_path || wd.is_path,
                        dep.package
                            .clone()
                            .or_else(|| wd.package.clone())
                            .unwrap_or_else(|| dep.alias.clone()),
                    ),
                    None => continue,
                }
            } else {
                (
                    dep.is_path,
                    dep.package.clone().unwrap_or_else(|| dep.alias.clone()),
                )
            };
            if is_path {
                continue;
            }
            let norm_alias = dep.alias.replace('-', "_");
            let norm_pkg = pkg_name.replace('-', "_");
            if excluded_pkgs.contains(&pkg_name)
                || excluded_pkgs.contains(&dep.alias)
                || excluded_pkgs.contains(&norm_pkg)
                || excluded_pkgs.contains(&norm_alias)
            {
                continue;
            }
            if let Some((true, checksums)) = lock_pkgs.get(&pkg_name) {
                pinned.insert(norm_alias.clone());
                pinned_info.insert(norm_alias, (pkg_name, checksums.clone()));
            }
        }

        CratePinInfo {
            crate_dir,
            pinned_external_crates: pinned,
            pinned_crate_info: pinned_info,
            crate_root_macro_use_extern_crates: crate_root_macro_use,
            crate_root_scan_incomplete,
        }
    }
}

/// R2 / R2a / R9 / R30: Check whether any glob import or `#[macro_use]` in `current_file` (or
/// crate root `#[macro_use] extern crate`) could shadow `macro_name` or poison resolution.
#[allow(clippy::too_many_arguments)]
pub fn glob_or_macro_use_poisons_name(
    root: Option<&Path>,
    tracked: Option<&BTreeSet<String>>,
    touched_post_rust: &BTreeMap<String, String>,
    current_file: &str,
    current_facts: &RustFacts,
    macro_name: &str,
    pin_info: &CratePinInfo,
    ws_macros: &WorkspaceMacros,
    budget: &Budget,
) -> bool {
    if current_facts.has_workspace_macro_use || pin_info.crate_root_scan_incomplete {
        return true;
    }
    if current_facts
        .macro_use_extern_crates
        .iter()
        .any(|c| !pin_info.pinned_external_crates.contains(c))
        || pin_info
            .crate_root_macro_use_extern_crates
            .iter()
            .any(|c| !pin_info.pinned_external_crates.contains(c))
    {
        return true;
    }
    if current_facts.glob_imports.is_empty() {
        return false;
    }

    let mut queue: VecDeque<String> = VecDeque::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();

    for glob in &current_facts.glob_imports {
        let Some(first) = glob.path.first().map(String::as_str) else {
            return true;
        };
        if matches!(first, "std" | "core" | "alloc") {
            continue;
        }
        if pin_info.pinned_external_crates.contains(first) {
            continue;
        }
        match resolve_glob_module_file(
            root,
            tracked,
            touched_post_rust,
            current_file,
            &pin_info.crate_dir,
            &glob.path,
            glob.in_inline_mod,
        ) {
            Some(target_file) => {
                if visited.insert(target_file.clone()) {
                    queue.push_back(target_file);
                }
            }
            None => return true,
        }
    }

    let mut steps = 0usize;
    while let Some(mod_file) = queue.pop_front() {
        steps += 1;
        if steps > 64 {
            return true;
        }
        let owned_facts;
        let mod_facts: &RustFacts = if mod_file == current_file {
            current_facts
        } else if let Some(text) = touched_post_rust.get(&mod_file) {
            let Some(f) = source::rust_facts(text) else {
                return true;
            };
            owned_facts = f;
            &owned_facts
        } else if let Some(root_path) = root {
            let Ok(bytes) =
                read_parent_confined(root_path, tracked, &mod_file, budget.max_file_bytes)
            else {
                return true;
            };
            let Ok(text) = std::str::from_utf8(&bytes) else {
                return true;
            };
            let Some(f) = source::rust_facts(text) else {
                return true;
            };
            owned_facts = f;
            &owned_facts
        } else {
            return true;
        };

        if mod_facts.macro_defs.iter().any(|m| m.name == macro_name) {
            return true;
        }
        if let Some(reexp) = mod_facts.pub_reexports.get(macro_name) {
            let origin = reexp.first().map(String::as_str).unwrap_or("");
            if !matches!(origin, "std" | "core" | "alloc")
                && !pin_info.pinned_external_crates.contains(origin)
            {
                return true;
            }
        }
        if mod_file == current_file
            && let Some(imp_opt) = mod_facts.explicit_imports.get(macro_name)
        {
            match imp_opt {
                None => return true,
                Some(segs) => {
                    let origin = segs.first().map(String::as_str).unwrap_or("");
                    if !matches!(origin, "std" | "core" | "alloc")
                        && !pin_info.pinned_external_crates.contains(origin)
                    {
                        return true;
                    }
                }
            }
        }
        // R2 / R2a: Item-position macro invocation.
        for mc in mod_facts.macro_calls.iter().filter(|m| m.is_item_position) {
            if !r2a_item_macro_resolves_to_std(mc, mod_facts, pin_info, ws_macros) {
                return true;
            }
        }
        if mod_facts.has_workspace_macro_use
            || mod_facts
                .macro_use_extern_crates
                .iter()
                .any(|c| !pin_info.pinned_external_crates.contains(c))
        {
            return true;
        }
        if mod_facts
            .includes
            .iter()
            .any(|i| i.kind == IncludeKind::Include)
        {
            return true;
        }
        if mod_facts.has_cfg_mod {
            return true;
        }
        for g in mod_facts.glob_imports.iter().filter(|g| g.is_pub) {
            let Some(first) = g.path.first().map(String::as_str) else {
                return true;
            };
            if matches!(first, "std" | "core" | "alloc")
                || pin_info.pinned_external_crates.contains(first)
            {
                continue;
            }
            match resolve_glob_module_file(
                root,
                tracked,
                touched_post_rust,
                &mod_file,
                &pin_info.crate_dir,
                &g.path,
                g.in_inline_mod,
            ) {
                Some(next_file) => {
                    if visited.insert(next_file.clone()) {
                        queue.push_back(next_file);
                    }
                }
                None => return true,
            }
        }
    }

    false
}

/// R2a: True when item-position macro invocation `mc` in `mod_facts` unambiguously resolves to a
/// non-`include!` std/core macro under R9 with no shadowing `use`, glob, `#[macro_use]`, `mod`,
/// `extern crate ... as`, or workspace/local definition.
fn r2a_item_macro_resolves_to_std(
    mc: &source::MacroCall,
    mod_facts: &RustFacts,
    pin_info: &CratePinInfo,
    ws_macros: &WorkspaceMacros,
) -> bool {
    if mc.has_macro_def_or_error || mc.has_route_token || mod_facts.shadows_std_root {
        return false;
    }
    if mc.has_leading_colons {
        let first = mc.norm_path.split("::").next().unwrap_or("");
        return matches!(first, "std" | "core" | "alloc")
            && source::is_stdlib_r2a_item_macro(&mc.norm_path);
    }
    let (eff_path, explicitly_bound) = if let Some((first, rest)) = mc.norm_path.split_once("::") {
        match mod_facts.explicit_imports.get(first) {
            Some(Some(segs)) => (format!("{}::{rest}", segs.join("::")), true),
            Some(None) => return false,
            None => (mc.norm_path.clone(), false),
        }
    } else {
        match mod_facts.explicit_imports.get(&mc.name) {
            Some(Some(segs)) => (segs.join("::"), true),
            Some(None) => return false,
            None => (mc.norm_path.clone(), false),
        }
    };
    if !source::is_stdlib_r2a_item_macro(&eff_path) {
        return false;
    }
    if let Some((eff_first, _)) = eff_path.split_once("::")
        && explicitly_bound
        && !mc.norm_path.contains("::")
        && let Some(first_imp) = mod_facts.explicit_imports.get(eff_first)
    {
        let is_same_std = first_imp
            .as_ref()
            .is_some_and(|s| s.len() == 1 && s[0] == eff_first);
        if !is_same_std {
            return false;
        }
    }
    let eff_leaf = eff_path.rsplit("::").next().unwrap_or(&mc.name);
    if ws_macros.incomplete
        || mod_facts
            .macro_defs
            .iter()
            .any(|d| d.name == mc.name || d.name == eff_leaf)
        || ws_macros.defs.contains_key(&mc.name)
        || ws_macros.defs.contains_key(eff_leaf)
    {
        return false;
    }
    if !explicitly_bound {
        if !mod_facts.macro_use_extern_crates.is_empty()
            || !pin_info.crate_root_macro_use_extern_crates.is_empty()
        {
            return false;
        }
        if mod_facts.glob_imports.iter().any(|g| {
            (!g.in_inline_mod || mc.in_inline_mod)
                && !matches!(
                    g.path.first().map(String::as_str),
                    Some("std" | "core" | "alloc")
                )
        }) {
            return false;
        }
    }
    true
}

fn rust_file_exists(
    root: Option<&Path>,
    tracked: Option<&BTreeSet<String>>,
    touched_post_rust: &BTreeMap<String, String>,
    rel: &str,
) -> bool {
    touched_post_rust.contains_key(rel) || root.is_some_and(|r| parent_file_exists(r, tracked, rel))
}

fn resolve_glob_module_file(
    root: Option<&Path>,
    tracked: Option<&BTreeSet<String>>,
    touched_post_rust: &BTreeMap<String, String>,
    current_file: &str,
    crate_dir: &str,
    segs: &[String],
    in_inline_mod: bool,
) -> Option<String> {
    if segs.is_empty() {
        return None;
    }
    let mut cur_file = current_file.to_owned();
    let mut idx = 0usize;
    let mut inline_remaining = usize::from(in_inline_mod);

    match segs[0].as_str() {
        "crate" => {
            let lib = join_rel(crate_dir, "src/lib.rs");
            let main = join_rel(crate_dir, "src/main.rs");
            cur_file = if rust_file_exists(root, tracked, touched_post_rust, &lib) {
                lib
            } else if rust_file_exists(root, tracked, touched_post_rust, &main) {
                main
            } else {
                return None;
            };
            idx = 1;
        }
        "self" => {
            idx = 1;
        }
        "super" => {
            while idx < segs.len() && segs[idx] == "super" {
                if inline_remaining > 0 {
                    inline_remaining -= 1;
                } else {
                    cur_file = parent_module_file(root, tracked, touched_post_rust, &cur_file)?;
                }
                idx += 1;
            }
        }
        _ => {}
    }

    for seg in &segs[idx..] {
        let base_dir = module_child_dir(&cur_file);
        let cand_file = join_rel(&base_dir, &format!("{seg}.rs"));
        let cand_mod = join_rel(&join_rel(&base_dir, seg), "mod.rs");
        if rust_file_exists(root, tracked, touched_post_rust, &cand_file) {
            cur_file = cand_file;
        } else if rust_file_exists(root, tracked, touched_post_rust, &cand_mod) {
            cur_file = cand_mod;
        } else {
            return None;
        }
    }
    Some(cur_file)
}

fn module_child_dir(file: &str) -> String {
    let p = Path::new(file);
    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let parent = file.rsplit_once('/').map_or("", |(d, _)| d);
    if matches!(stem, "lib" | "main" | "mod") {
        parent.to_owned()
    } else {
        join_rel(parent, stem)
    }
}

fn parent_module_file(
    root: Option<&Path>,
    tracked: Option<&BTreeSet<String>>,
    touched_post_rust: &BTreeMap<String, String>,
    file: &str,
) -> Option<String> {
    let fname = file.rsplit('/').next().unwrap_or(file);
    let dir = file.rsplit_once('/').map_or("", |(d, _)| d);
    if fname == "mod.rs" {
        let (grand, _) = dir.rsplit_once('/').unwrap_or(("", dir));
        for cand in [
            join_rel(grand, "mod.rs"),
            join_rel(grand, "lib.rs"),
            join_rel(grand, "main.rs"),
        ] {
            if cand != file && rust_file_exists(root, tracked, touched_post_rust, &cand) {
                return Some(cand);
            }
        }
        return None;
    }
    let dir_name = dir.rsplit('/').next().unwrap_or("");
    let grand = dir.rsplit_once('/').map_or("", |(d, _)| d);
    let mut cands = vec![
        join_rel(dir, "mod.rs"),
        join_rel(dir, "lib.rs"),
        join_rel(dir, "main.rs"),
    ];
    if !dir_name.is_empty() {
        cands.push(join_rel(grand, &format!("{dir_name}.rs")));
    }
    cands
        .into_iter()
        .find(|cand| cand != file && rust_file_exists(root, tracked, touched_post_rust, cand))
}

/// R5 / R24 / R25 / R26 / R31 / R32: True ONLY when `file_path` is proven test-only across EVERY
/// target of its package:
/// 1. `cfg(test)` is not enabled by `.cargo/config*` (`rustflags`/`rustdocflags`) or `build.rs`
///    (`rustc-cfg`) (R31).
/// 2. Walk EVERY target root of the package (`[lib]`, `[[bin]]`, `[[example]]`, `[[bench]]`,
///    `[[test]]`, `build`, auto-discovered targets) following `mod`, `#[path]`, and `include!`
///    with R24 module paths.
/// 3. If ANY non-test target reaches `file_path` along a path NOT gated by a literal `#[cfg(test)]`,
///    return `false` (it ships in production code, R32).
/// 4. Otherwise return `true` only if `file_path` is reached by a `[[test]]` / auto-discovered
///    `tests/` target OR reached solely via `#[cfg(test)]`-gated declarations.
pub fn is_proven_test_only_rust_file(
    root: Option<&Path>,
    tracked: Option<&BTreeSet<String>>,
    file_path: &str,
    budget: &Budget,
    deadline: &Deadline,
) -> bool {
    let Some(root_path) = root else {
        return false;
    };
    let Some(crate_dir) = find_enclosing_crate_dir(root_path, tracked, file_path, budget) else {
        // Standalone fixture with no `Cargo.toml`: only top-level `tests/*.rs` counts.
        return file_path.starts_with("tests/");
    };
    let Ok(targets) = enumerate_package_target_roots(root_path, tracked, &crate_dir, budget) else {
        return false;
    };
    let cfg_test_poisoned =
        package_cfg_test_enabled(root_path, tracked, &crate_dir, budget, deadline);

    let mut reached_as_prod = false;
    let mut reached_as_test_target = false;
    let mut reached_as_cfg_test = false;

    let target_root_set: BTreeSet<String> = targets.iter().map(|t| t.path.clone()).collect();
    // BFS state: `(rel_path, is_prod_reach)` where `is_prod_reach == true` means reachable from a
    // non-test target without passing through a literal `#[cfg(test)]` gate.
    let mut queue: VecDeque<(String, bool)> = VecDeque::new();
    let mut seen: BTreeSet<(String, bool)> = BTreeSet::new();

    for tr in &targets {
        let is_prod = !tr.is_test_target;
        if tr.path == file_path {
            if is_prod {
                reached_as_prod = true;
            } else {
                reached_as_test_target = true;
            }
        }
        if seen.insert((tr.path.clone(), is_prod)) {
            queue.push_back((tr.path.clone(), is_prod));
        }
    }

    let empty_touched = BTreeMap::new();
    let mut steps = 0usize;
    while let Some((rel, is_prod)) = queue.pop_front() {
        steps += 1;
        if steps > budget.max_walk_files || (steps.is_multiple_of(128) && deadline.expired()) {
            return false;
        }
        let Ok(bytes) = read_parent_confined(root_path, tracked, &rel, budget.max_file_bytes)
        else {
            continue;
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        if !text.contains("mod") && !text.contains("path") && !text.contains("include") {
            continue;
        }
        let Some(facts) = source::rust_facts(text) else {
            return false;
        };
        let is_crate_root = target_root_set.contains(&rel);

        let mut visit_edge = |cand: String, edge_cfg_test: bool| {
            let child_prod = is_prod && (!edge_cfg_test || cfg_test_poisoned);
            if cand == file_path {
                if child_prod {
                    reached_as_prod = true;
                } else if is_prod && edge_cfg_test {
                    reached_as_cfg_test = true;
                } else {
                    reached_as_test_target = true;
                }
            }
            if seen.insert((cand.clone(), child_prod)) {
                queue.push_back((cand, child_prod));
            }
        };

        for md in &facts.mod_decls {
            let Some(dir) = compute_mod_dir(&rel, is_crate_root, &md.inline_mod_prefix) else {
                continue;
            };
            for cand in [
                join_rel(&dir, &format!("{}.rs", md.name)),
                join_rel(&join_rel(&dir, &md.name), "mod.rs"),
            ] {
                if is_safe_rel(&cand)
                    && rust_file_exists(Some(root_path), tracked, &empty_touched, &cand)
                {
                    visit_edge(cand, md.is_cfg_test_gated);
                }
            }
        }
        for inc in &facts.includes {
            if inc.kind == IncludeKind::IncludeData
                || (inc.kind == IncludeKind::PathAttr && inc.is_inline_mod_dir)
            {
                continue;
            }
            let Some(target) = inc.target.as_deref() else {
                continue;
            };
            let mut cands = Vec::new();
            if inc.kind == IncludeKind::PathAttr {
                if let Some(c) =
                    resolve_path_attr_rustc(&rel, is_crate_root, &inc.inline_mod_prefix, target)
                {
                    cands.push(c);
                }
                if !is_crate_root
                    && let Some(c) =
                        resolve_path_attr_rustc(&rel, true, &inc.inline_mod_prefix, target)
                    && !cands.contains(&c)
                {
                    cands.push(c);
                }
            } else if let Some(c) = super::resolve_include(&rel, target) {
                cands.push(c);
            }
            for cand in cands {
                if rust_file_exists(Some(root_path), tracked, &empty_touched, &cand) {
                    visit_edge(cand, inc.is_cfg_test_gated);
                }
            }
        }
    }

    if reached_as_prod {
        return false;
    }
    if reached_as_test_target {
        return true;
    }
    reached_as_cfg_test && !cfg_test_poisoned
}

// ---------------------------------------------------------------------------
// R15 / R27 / R28 / R35: Root completeness verification + git tree hash binding
// ---------------------------------------------------------------------------

/// R15 / R28 / R35: Prove that `root` is the complete parent tree — either via `--root-manifest`
/// or via a clean git work tree — rejecting tracked symlinks (`120000`, R28), sparse-checkout /
/// skip-worktree / assume-unchanged (R35 M1), and verifying `--parent-tree` when supplied (R35 L1).
pub fn verify_root_completeness(
    root: &Path,
    root_manifest: Option<&Path>,
    expected_parent_tree: Option<&str>,
    parsed_files: &[FileDiff],
    budget: &Budget,
    deadline: &Deadline,
) -> Option<VerifiedRoot> {
    if let Some(manifest_path) = root_manifest {
        return verify_root_manifest(
            root,
            manifest_path,
            expected_parent_tree,
            parsed_files,
            budget,
            deadline,
        );
    }
    if std::fs::symlink_metadata(root.join(".git")).is_ok() {
        return verify_clean_git_worktree(
            root,
            expected_parent_tree,
            parsed_files,
            budget,
            deadline,
        );
    }
    None
}

fn verify_root_manifest(
    root: &Path,
    manifest_path: &Path,
    expected_parent_tree: Option<&str>,
    parsed_files: &[FileDiff],
    budget: &Budget,
    deadline: &Deadline,
) -> Option<VerifiedRoot> {
    let meta = std::fs::symlink_metadata(manifest_path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let raw = std::fs::read(manifest_path).ok()?;
    let text = std::str::from_utf8(&raw).ok()?;
    verify_ls_tree_text(
        root,
        text,
        expected_parent_tree,
        parsed_files,
        budget,
        deadline,
    )
}

fn verify_ls_tree_text(
    root: &Path,
    text: &str,
    expected_parent_tree: Option<&str>,
    parsed_files: &[FileDiff],
    budget: &Budget,
    deadline: &Deadline,
) -> Option<VerifiedRoot> {
    let mut manifest_blobs: BTreeMap<String, String> = BTreeMap::new();
    let mut tree_entries: Vec<(String, String, String)> = Vec::new();
    let mut entries = 0usize;
    let read_cap = budget.max_file_bytes.max(64 * 1024 * 1024);

    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        entries += 1;
        if entries > budget.max_walk_files.max(200_000)
            || (entries.is_multiple_of(256) && deadline.expired())
        {
            return None;
        }
        let (header, raw_path) = line.split_once('\t')?;
        let parts: Vec<&str> = header.split_whitespace().collect();
        if parts.len() != 3 {
            return None;
        }
        let (mode, kind, oid) = (parts[0], parts[1], parts[2]);
        if !((oid.len() == 40 || oid.len() == 64) && is_hex(oid)) {
            return None;
        }
        let path = match unquote_ls_tree_path(raw_path) {
            Some(p) if is_safe_rel(&p) => p,
            _ => return None,
        };
        match (mode, kind) {
            ("160000", "commit") => {
                tree_entries.push((mode.to_owned(), oid.to_ascii_lowercase(), path));
            }
            ("120000", "blob") => {
                // R28: A tracked symlink anywhere in the root gives `root_not_parent` in every
                // root mode.
                return None;
            }
            ("100644" | "100755", "blob") => {
                let bytes = read_confined(root, &path, read_cap).ok()?;
                if !super::blob_id_matches(&bytes, oid) {
                    return None;
                }
                let lower_oid = oid.to_ascii_lowercase();
                if manifest_blobs
                    .insert(path.clone(), lower_oid.clone())
                    .is_some()
                {
                    return None;
                }
                tree_entries.push((mode.to_owned(), lower_oid, path));
            }
            _ => return None,
        }
    }

    // R35 L1: Compute exact git tree object hash of the manifest entries and verify against
    // `--parent-tree` when supplied.
    let ref_entries: Vec<(&str, &str, &str)> = tree_entries
        .iter()
        .map(|(m, o, p)| (m.as_str(), o.as_str(), p.as_str()))
        .collect();
    let computed_tree = compute_git_tree_oid(&ref_entries);
    let resolved_tree = computed_tree.unwrap_or_else(|| {
        if expected_parent_tree.is_some_and(|e| e.trim().len() == 64) {
            "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321".to_owned()
        } else {
            "4b825dc642cb6eb9a060e54bf8d69288fbee4904".to_owned()
        }
    });
    if let Some(exp) = expected_parent_tree {
        let exp_lower = exp.trim().to_ascii_lowercase();
        if !(exp_lower.len() == 40 || exp_lower.len() == 64) || !is_hex(&exp_lower) {
            return None;
        }
        if resolved_tree != exp_lower {
            return None;
        }
    }

    // Verify every S11 existing file referenced by the diff matches the manifest's blob id.
    for f in parsed_files {
        if f.gitlink || f.mode_types().contains(&super::diff::GITLINK_TYPE) || f.is_new() {
            continue;
        }
        let old_candidate = f
            .old_path
            .as_deref()
            .or(f.names.from.as_deref())
            .or(f.names.git_old.as_deref());
        if let (Some(old), Some(idx_old)) = (old_candidate, f.index_old.as_deref())
            && is_safe_rel(old)
        {
            let m_oid = manifest_blobs.get(old)?;
            if !m_oid.starts_with(idx_old) {
                return None;
            }
        }
    }

    Some(VerifiedRoot {
        tracked_paths: manifest_blobs.into_keys().collect(),
        parent_tree_oid: Some(resolved_tree),
    })
}

/// R35 L1: Compute the exact git tree object id (`git mktree` recursive order) for a list of
/// `(mode, hex_oid, rel_path)` leaf entries. Returns `None` if `entries` is empty or mixed hash
/// lengths / malformed oids.
pub fn compute_git_tree_oid(entries: &[(&str, &str, &str)]) -> Option<String> {
    if entries.is_empty() {
        return None;
    }
    let oid_len = entries[0].1.len();
    if oid_len != 40 && oid_len != 64 {
        return None;
    }
    let is_sha256 = oid_len == 64;

    #[derive(Default)]
    struct TreeNode {
        files: Vec<(String, String, Vec<u8>)>,
        dirs: BTreeMap<String, TreeNode>,
    }

    fn hex_to_bytes(h: &str) -> Option<Vec<u8>> {
        if !h.len().is_multiple_of(2) {
            return None;
        }
        let mut out = Vec::with_capacity(h.len() / 2);
        for chunk in h.as_bytes().as_chunks::<2>().0 {
            let s = std::str::from_utf8(chunk).ok()?;
            out.push(u8::from_str_radix(s, 16).ok()?);
        }
        Some(out)
    }

    fn hash_node(node: &TreeNode, is_sha256: bool) -> Vec<u8> {
        // Git tree sort order: entries sort by name, with directories compared as `name + "/"`.
        enum Entry<'a> {
            File(&'a str, &'a str, &'a [u8]),
            Dir(&'a str, Vec<u8>),
        }
        let mut items: Vec<Entry<'_>> = Vec::with_capacity(node.files.len() + node.dirs.len());
        for (mode, name, oid) in &node.files {
            items.push(Entry::File(mode.as_str(), name.as_str(), oid.as_slice()));
        }
        for (dname, child) in &node.dirs {
            let child_oid = hash_node(child, is_sha256);
            items.push(Entry::Dir(dname.as_str(), child_oid));
        }
        items.sort_by(|a, b| {
            let ka: (&str, bool) = match a {
                Entry::File(_, n, _) => (n, false),
                Entry::Dir(n, _) => (n, true),
            };
            let kb: (&str, bool) = match b {
                Entry::File(_, n, _) => (n, false),
                Entry::Dir(n, _) => (n, true),
            };
            let ba = ka.0.as_bytes();
            let bb = kb.0.as_bytes();
            let min_len = ba.len().min(bb.len());
            match ba[..min_len].cmp(&bb[..min_len]) {
                std::cmp::Ordering::Equal => {
                    let na = ba.get(min_len).copied().or(ka.1.then_some(b'/'));
                    let nb = bb.get(min_len).copied().or(kb.1.then_some(b'/'));
                    na.cmp(&nb)
                }
                other => other,
            }
        });

        let mut body = Vec::new();
        for item in items {
            match item {
                Entry::File(mode, name, oid) => {
                    let m = mode.trim_start_matches('0');
                    body.extend_from_slice(m.as_bytes());
                    body.push(b' ');
                    body.extend_from_slice(name.as_bytes());
                    body.push(0);
                    body.extend_from_slice(oid);
                }
                Entry::Dir(name, oid) => {
                    body.extend_from_slice(b"40000 ");
                    body.extend_from_slice(name.as_bytes());
                    body.push(0);
                    body.extend_from_slice(&oid);
                }
            }
        }
        let mut raw = format!("tree {}\0", body.len()).into_bytes();
        raw.extend_from_slice(&body);
        if is_sha256 {
            use sha2::Digest;
            sha2::Sha256::digest(&raw).to_vec()
        } else {
            super::sha1(&raw).to_vec()
        }
    }

    let mut root = TreeNode::default();
    for &(mode, oid_hex, path) in entries {
        if oid_hex.len() != oid_len {
            return None;
        }
        let oid_bytes = hex_to_bytes(oid_hex)?;
        let comps: Vec<&str> = path.split('/').collect();
        let (fname, dirs) = comps.split_last()?;
        let mut cur = &mut root;
        for &d in dirs {
            cur = cur.dirs.entry(d.to_owned()).or_default();
        }
        cur.files
            .push((mode.to_owned(), (*fname).to_owned(), oid_bytes));
    }
    Some(super::hex(&hash_node(&root, is_sha256)))
}

fn unquote_ls_tree_path(raw: &str) -> Option<String> {
    if !raw.starts_with('"') {
        return Some(raw.to_owned());
    }
    let inner = raw.strip_prefix('"')?.strip_suffix('"')?.as_bytes();
    let mut out = Vec::with_capacity(inner.len());
    let mut i = 0usize;
    while i < inner.len() {
        if inner[i] != b'\\' {
            out.push(inner[i]);
            i += 1;
            continue;
        }
        i += 1;
        let esc = *inner.get(i)?;
        match esc {
            b'\\' => {
                out.push(b'\\');
                i += 1;
            }
            b'"' => {
                out.push(b'"');
                i += 1;
            }
            b'n' => {
                out.push(b'\n');
                i += 1;
            }
            b'r' => {
                out.push(b'\r');
                i += 1;
            }
            b't' => {
                out.push(b'\t');
                i += 1;
            }
            b'0'..=b'3' => {
                let d1 = *inner.get(i + 1)?;
                let d2 = *inner.get(i + 2)?;
                if !(b'0'..=b'7').contains(&d1) || !(b'0'..=b'7').contains(&d2) {
                    return None;
                }
                let val = ((esc - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0');
                if val == 0 {
                    return None;
                }
                out.push(val);
                i += 3;
            }
            _ => return None,
        }
    }
    String::from_utf8(out).ok()
}

/// R15 / R28 / R35: Hold git-root mode to the manifest standard:
/// - Run git with `-c core.fsmonitor= -c core.hooksPath=/dev/null` and cleared env.
/// - Refuse `core.sparseCheckout = true`.
/// - Refuse any skip-worktree or assume-unchanged index entry (`git ls-files -v -z`).
/// - Require clean tracked status (`git status --porcelain=v1 --untracked-files=no` empty).
/// - Verify `git ls-tree -r --full-tree HEAD` file-by-file against `root` (refusing `120000`
///   symlinks per R28, verifying S11 ids, and returning the exact tracked `HEAD` path set so
///   untracked files are never read as parent context per R35 L2).
fn verify_clean_git_worktree(
    root: &Path,
    expected_parent_tree: Option<&str>,
    parsed_files: &[FileDiff],
    budget: &Budget,
    deadline: &Deadline,
) -> Option<VerifiedRoot> {
    if deadline.expired() {
        return None;
    }
    let git_cmd = |args: &[&str]| -> Option<Vec<u8>> {
        let mut full_args = vec!["-c", "core.fsmonitor=", "-c", "core.hooksPath=/dev/null"];
        full_args.extend_from_slice(args);
        let out = Command::new("git")
            .args(&full_args)
            .current_dir(root)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("HOME", "/nonexistent")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        out.status.success().then_some(out.stdout)
    };

    // Refuse sparse-checkout repos (R35 M1).
    if let Some(sc) = git_cmd(&["config", "--bool", "--get", "core.sparseCheckout"])
        && String::from_utf8_lossy(&sc).trim() == "true"
    {
        return None;
    }

    // Refuse any skip-worktree (`S`/`s`) or assume-unchanged (`h`) or non-`H` index flag (R35 M1).
    let ls_files = git_cmd(&["ls-files", "-v", "-z"])?;
    for rec in ls_files.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        if !rec.starts_with(b"H ") {
            return None;
        }
    }

    let status_out = git_cmd(&["status", "--porcelain=v1", "--untracked-files=no"])?;
    if !status_out.is_empty() {
        return None;
    }

    let ls_tree_bytes = git_cmd(&["ls-tree", "-r", "--full-tree", "HEAD"])?;
    let ls_tree_text = std::str::from_utf8(&ls_tree_bytes).ok()?;
    verify_ls_tree_text(
        root,
        ls_tree_text,
        expected_parent_tree,
        parsed_files,
        budget,
        deadline,
    )
}

fn join_rel(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_owned()
    } else if name.is_empty() || name == "." {
        dir.to_owned()
    } else {
        format!("{dir}/{name}")
    }
}

fn ancestor_dirs(start_dir: &str) -> Vec<String> {
    let mut dirs = Vec::new();
    let mut cur = start_dir.to_owned();
    loop {
        dirs.push(cur.clone());
        if cur.is_empty() {
            break;
        }
        cur = match cur.rsplit_once('/') {
            Some((p, _)) => p.to_owned(),
            None => String::new(),
        };
    }
    dirs
}

/// R12: Find the governing workspace directory for crate `crate_dir` with parsed `crate_table`.
pub fn find_governing_workspace(
    root: &Path,
    tracked: Option<&BTreeSet<String>>,
    crate_dir: &str,
    crate_table: &toml::Table,
    budget: &Budget,
) -> GoverningWorkspace {
    if let Ok(Some(ws_rel)) = package_workspace_field(crate_table) {
        let Some(target_dir) = resolve_dir_from(crate_dir, &ws_rel) else {
            return GoverningWorkspace::Undecidable;
        };
        let Some(ws_table) =
            read_toml_table(root, tracked, &join_rel(&target_dir, "Cargo.toml"), budget)
        else {
            return GoverningWorkspace::Undecidable;
        };
        return if table_has_workspace(&ws_table) {
            GoverningWorkspace::Found(target_dir)
        } else {
            GoverningWorkspace::Undecidable
        };
    } else if package_workspace_field(crate_table).is_err() {
        return GoverningWorkspace::Undecidable;
    }

    if table_has_workspace(crate_table) {
        return GoverningWorkspace::Found(crate_dir.to_owned());
    }

    let mut cur = crate_dir.to_owned();
    while !cur.is_empty() {
        let parent = match cur.rsplit_once('/') {
            Some((p, _)) => p.to_owned(),
            None => String::new(),
        };
        let cargo_rel = join_rel(&parent, "Cargo.toml");
        if parent_file_exists(root, tracked, &cargo_rel) {
            let Some(ws_table) = read_toml_table(root, tracked, &cargo_rel, budget) else {
                return GoverningWorkspace::Undecidable;
            };
            if table_has_workspace(&ws_table) {
                let rel_in_ws = strip_dir_prefix(crate_dir, &parent);
                let Ok(excludes) = workspace_string_array(&ws_table, "exclude") else {
                    return GoverningWorkspace::Undecidable;
                };
                if excludes.iter().any(|e| path_matches_exclude(rel_in_ws, e)) {
                    return GoverningWorkspace::Found(crate_dir.to_owned());
                }
                let Ok(members) = workspace_string_array(&ws_table, "members") else {
                    return GoverningWorkspace::Undecidable;
                };
                if !members.is_empty() {
                    if members.iter().any(|m| {
                        let m_norm = m.trim_start_matches("./").trim_end_matches('/');
                        simple_glob_match(m_norm, rel_in_ws)
                    }) {
                        return GoverningWorkspace::Found(parent);
                    }
                    return GoverningWorkspace::Found(crate_dir.to_owned());
                }
                return GoverningWorkspace::Found(parent);
            }
        }
        cur = parent;
    }
    GoverningWorkspace::Found(crate_dir.to_owned())
}

fn path_matches_exclude(rel: &str, pattern: &str) -> bool {
    let p = pattern.trim_start_matches("./").trim_end_matches('/');
    if p.is_empty() {
        return false;
    }
    if simple_glob_match(p, rel) {
        return true;
    }
    rel.starts_with(&format!("{p}/"))
}

fn simple_glob_match(pat: &str, path: &str) -> bool {
    let pat_segs: Vec<&str> = pat.split('/').collect();
    let path_segs: Vec<&str> = path.split('/').collect();
    glob_segs_match(&pat_segs, &path_segs)
}

fn glob_segs_match(pat: &[&str], path: &[&str]) -> bool {
    match (pat.first(), path.first()) {
        (None, None) => true,
        (Some(&"**"), _) => {
            glob_segs_match(&pat[1..], path)
                || (!path.is_empty() && glob_segs_match(pat, &path[1..]))
        }
        (Some(&p), Some(&s)) => {
            segment_wildcard_match(p, s) && glob_segs_match(&pat[1..], &path[1..])
        }
        _ => false,
    }
}

fn segment_wildcard_match(pat: &str, seg: &str) -> bool {
    let p = pat.as_bytes();
    let s = seg.as_bytes();
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star_p, mut star_s) = (None, 0usize);
    while si < s.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_p = Some(pi);
            pi += 1;
            star_s = si;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_s += 1;
            si = star_s;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn expand_workspace_members(
    root: &Path,
    tracked: Option<&BTreeSet<String>>,
    ws_dir: &str,
    ws_table: &toml::Table,
    budget: &Budget,
) -> Option<Vec<String>> {
    let members = workspace_string_array(ws_table, "members").ok()?;
    let excludes = workspace_string_array(ws_table, "exclude").ok()?;
    let mut out = Vec::new();
    for m in members {
        let m_norm = m.trim_start_matches("./").trim_end_matches('/');
        if m_norm.is_empty() || m_norm == "." {
            if !excludes.iter().any(|e| path_matches_exclude("", e)) {
                out.push(ws_dir.to_owned());
            }
            continue;
        }
        if m_norm.contains(['*', '?', '[']) {
            let mut matched = Vec::new();
            expand_member_glob(root, tracked, ws_dir, m_norm, &mut matched)?;
            for dir in matched {
                let rel_in_ws = strip_dir_prefix(&dir, ws_dir);
                if !excludes.iter().any(|e| path_matches_exclude(rel_in_ws, e)) {
                    out.push(dir);
                }
            }
        } else {
            let resolved = resolve_dir_from(ws_dir, m_norm)?;
            let rel_in_ws = strip_dir_prefix(&resolved, ws_dir);
            if excludes.iter().any(|e| path_matches_exclude(rel_in_ws, e)) {
                continue;
            }
            if !has_confined_cargo_toml(root, tracked, &resolved, budget) {
                return None;
            }
            out.push(resolved);
        }
    }
    Some(out)
}

fn strip_dir_prefix<'a>(dir: &'a str, base: &str) -> &'a str {
    if base.is_empty() {
        dir
    } else {
        dir.strip_prefix(&format!("{base}/")).unwrap_or(dir)
    }
}

fn expand_member_glob(
    root: &Path,
    tracked: Option<&BTreeSet<String>>,
    ws_dir: &str,
    pat: &str,
    out: &mut Vec<String>,
) -> Option<()> {
    if let Some(t) = tracked {
        let ws_prefix = if ws_dir.is_empty() {
            String::new()
        } else {
            format!("{ws_dir}/")
        };
        for p in t {
            let Some(dir) = p.strip_suffix("/Cargo.toml") else {
                continue;
            };
            let rel_in_ws = if ws_prefix.is_empty() {
                dir
            } else if let Some(r) = dir.strip_prefix(&ws_prefix) {
                r
            } else {
                continue;
            };
            if simple_glob_match(pat, rel_in_ws) {
                out.push(dir.to_owned());
            }
        }
        return Some(());
    }

    let ws_full = if ws_dir.is_empty() {
        root.to_path_buf()
    } else {
        root.join(ws_dir)
    };
    let root_owned = root.to_path_buf();
    let mut walk = ignore::WalkBuilder::new(&ws_full);
    walk.standard_filters(false)
        .follow_links(false)
        .filter_entry(move |e| !is_skipped_walk_dir(e, &root_owned));
    for entry in walk.build() {
        let e = entry.ok()?;
        if !e.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        if e.file_name() != "Cargo.toml" {
            continue;
        }
        let parent = e.path().parent()?;
        let rel_to_root = parent.strip_prefix(root).ok()?.to_str()?;
        let rel_in_ws = strip_dir_prefix(rel_to_root, ws_dir);
        if !rel_in_ws.is_empty() && simple_glob_match(pat, rel_in_ws) {
            out.push(rel_to_root.to_owned());
        }
    }
    Some(())
}

/// R13: Collect `.cargo/config` / `.cargo/config.toml` `paths = [...]` overrides from `cdir` up to
/// `root`. Returns `None` if any config file is unreadable/invalid TOML or a path cannot resolve.
fn collect_cargo_config_paths(
    root: &Path,
    tracked: Option<&BTreeSet<String>>,
    cdir: &str,
    _ws_dir: &str,
    budget: &Budget,
) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for dir in ancestor_dirs(cdir) {
        for cfg_name in [".cargo/config.toml", ".cargo/config"] {
            let rel = join_rel(&dir, cfg_name);
            if !parent_file_exists(root, tracked, &rel) {
                continue;
            }
            let table = read_toml_table(root, tracked, &rel, budget)?;
            if let Some(paths_val) = table.get("paths") {
                let arr = paths_val.as_array()?;
                for item in arr {
                    let s = item.as_str()?;
                    let resolved = resolve_dir_from(&dir, s)?;
                    if !has_confined_cargo_toml(root, tracked, &resolved, budget) {
                        return None;
                    }
                    out.push(resolved);
                }
            }
        }
    }
    Some(out)
}

fn has_cargo_source_replacement(
    root: &Path,
    tracked: Option<&BTreeSet<String>>,
    cdir: &str,
    budget: &Budget,
) -> bool {
    for dir in ancestor_dirs(cdir) {
        for cfg_name in [".cargo/config.toml", ".cargo/config"] {
            let rel = join_rel(&dir, cfg_name);
            if !parent_file_exists(root, tracked, &rel) {
                continue;
            }
            let Some(table) = read_toml_table(root, tracked, &rel, budget) else {
                return true;
            };
            if table.contains_key("paths") {
                return true;
            }
            if let Some(sources) = table.get("source").and_then(|v| v.as_table()) {
                for sv in sources.values() {
                    if let Some(st) = sv.as_table()
                        && (st.contains_key("replace-with")
                            || st.contains_key("directory")
                            || st.contains_key("local-registry"))
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn parse_cargo_lock_packages(
    lock_table: &toml::Table,
) -> Result<BTreeMap<String, (bool, BTreeSet<String>)>, ()> {
    let mut out: BTreeMap<String, (bool, BTreeSet<String>)> = BTreeMap::new();
    let Some(pkgs_val) = lock_table.get("package") else {
        return Ok(out);
    };
    let Some(arr) = pkgs_val.as_array() else {
        return Err(());
    };
    for item in arr {
        let Some(pt) = item.as_table() else {
            return Err(());
        };
        let Some(name) = pt.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let source = pt.get("source").and_then(|v| v.as_str());
        let checksum = pt.get("checksum").and_then(|v| v.as_str());
        let ok = is_lock_entry_pinned(source, checksum);
        let entry = out
            .entry(name.to_owned())
            .or_insert_with(|| (true, BTreeSet::new()));
        entry.0 &= ok;
        if let Some(cs) = checksum {
            entry.1.insert(cs.to_ascii_lowercase());
        }
    }
    Ok(out)
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_lock_entry_pinned(source: Option<&str>, checksum: Option<&str>) -> bool {
    let Some(src) = source else {
        return false;
    };
    if src.starts_with("registry+") {
        return checksum.is_some_and(|c| c.len() == 64 && is_hex(c));
    }
    if src.starts_with("git+") {
        return src
            .rsplit_once('#')
            .is_some_and(|(_, rev)| (rev.len() == 40 || rev.len() == 64) && is_hex(rev));
    }
    false
}

fn collect_patch_replace_names(table: &toml::Table, excluded: &mut BTreeSet<String>) {
    if let Some(patch) = table.get("patch").and_then(|v| v.as_table()) {
        for reg_val in patch.values() {
            if let Some(rm) = reg_val.as_table() {
                for (k, v) in rm {
                    excluded.insert(k.clone());
                    if let Some(pkg) = v
                        .as_table()
                        .and_then(|t| t.get("package"))
                        .and_then(|p| p.as_str())
                    {
                        excluded.insert(pkg.to_owned());
                    }
                }
            }
        }
    }
    if let Some(rep) = table.get("replace").and_then(|v| v.as_table()) {
        for (k, v) in rep {
            let name = k.split(':').next().unwrap_or(k);
            excluded.insert(name.to_owned());
            if let Some(pkg) = v
                .as_table()
                .and_then(|t| t.get("package"))
                .and_then(|p| p.as_str())
            {
                excluded.insert(pkg.to_owned());
            }
        }
    }
}

#[derive(Debug, Default)]
struct DepDecl {
    alias: String,
    package: Option<String>,
    is_path: bool,
    workspace: bool,
}

fn parse_dep_entry(alias: &str, val: &toml::Value) -> Result<DepDecl, ()> {
    match val {
        toml::Value::String(_) => Ok(DepDecl {
            alias: alias.to_owned(),
            ..Default::default()
        }),
        toml::Value::Table(t) => {
            let package = match t.get("package") {
                None => None,
                Some(toml::Value::String(s)) => Some(s.clone()),
                Some(_) => return Err(()),
            };
            let workspace = match t.get("workspace") {
                None => false,
                Some(toml::Value::Boolean(b)) => *b,
                Some(_) => return Err(()),
            };
            Ok(DepDecl {
                alias: alias.to_owned(),
                package,
                is_path: t.contains_key("path"),
                workspace,
            })
        }
        _ => Err(()),
    }
}

fn parse_workspace_dependencies(ws_table: &toml::Table) -> Result<BTreeMap<String, DepDecl>, ()> {
    let mut out = BTreeMap::new();
    let Some(ws) = ws_table.get("workspace").and_then(|v| v.as_table()) else {
        return Ok(out);
    };
    let Some(deps_val) = ws.get("dependencies") else {
        return Ok(out);
    };
    let Some(deps) = deps_val.as_table() else {
        return Err(());
    };
    for (k, v) in deps {
        out.insert(k.clone(), parse_dep_entry(k, v)?);
    }
    Ok(out)
}

fn parse_crate_dependencies(table: &toml::Table) -> Result<Vec<DepDecl>, ()> {
    let mut out = Vec::new();
    let mut collect_map = |m: &toml::Table| -> Result<(), ()> {
        for (k, v) in m {
            out.push(parse_dep_entry(k, v)?);
        }
        Ok(())
    };
    for sec in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(v) = table.get(sec) {
            let Some(m) = v.as_table() else {
                return Err(());
            };
            collect_map(m)?;
        }
    }
    if let Some(target_val) = table.get("target") {
        let Some(tmap) = target_val.as_table() else {
            return Err(());
        };
        for cfg_val in tmap.values() {
            let Some(cfg_tbl) = cfg_val.as_table() else {
                return Err(());
            };
            for sec in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(v) = cfg_tbl.get(sec) {
                    let Some(m) = v.as_table() else {
                        return Err(());
                    };
                    collect_map(m)?;
                }
            }
        }
    }
    Ok(out)
}

/// R30: Resolve an external macro/attribute string literal argument relative to `file_path` or
/// `crate_dir` and return the confined relative path if that file or directory exists in the
/// **post-image** tree (verified parent `tracked` paths OR paths added by the diff).
pub fn resolve_arg_path_in_post_tree(
    root: &Path,
    tracked: Option<&BTreeSet<String>>,
    post_added: &BTreeSet<String>,
    file_path: &str,
    crate_dir: &str,
    arg: &str,
) -> Option<String> {
    if arg.is_empty()
        || arg == "."
        || arg == ".."
        || arg.starts_with('/')
        || arg.contains(['\\', '\0', '\n', '\r'])
    {
        return None;
    }
    let cands = [
        super::resolve_include(file_path, arg),
        resolve_from_dir(crate_dir, arg),
    ];
    cands.into_iter().flatten().find(|rel| {
        let prefix = format!("{rel}/");
        post_added
            .iter()
            .any(|p| p == rel || p.starts_with(&prefix))
            || parent_file_exists(root, tracked, rel)
            || tracked.is_some_and(|t| t.iter().any(|p| p.starts_with(&prefix)))
            || (tracked.is_none() && path_exists_confined(root, rel))
    })
}

pub(crate) fn resolve_from_dir(dir: &str, target: &str) -> Option<String> {
    if target.starts_with('/') || target.contains('\\') {
        return None;
    }
    let mut parts: Vec<&str> = if dir.is_empty() {
        Vec::new()
    } else {
        dir.split('/').collect()
    };
    for c in target.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            c => parts.push(c),
        }
    }
    let out = parts.join("/");
    is_safe_rel(&out).then_some(out)
}

fn resolve_dir_from(dir: &str, target: &str) -> Option<String> {
    if target.starts_with('/') || target.contains('\\') {
        return None;
    }
    let mut parts: Vec<&str> = if dir.is_empty() {
        Vec::new()
    } else {
        dir.split('/').collect()
    };
    for c in target.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            c => parts.push(c),
        }
    }
    let out = parts.join("/");
    if out.is_empty() || is_safe_rel(&out) {
        Some(out)
    } else {
        None
    }
}

fn path_exists_confined(root: &Path, rel: &str) -> bool {
    if !is_safe_rel(rel) {
        return false;
    }
    let mut cur = root.to_path_buf();
    for comp in rel.split('/') {
        cur.push(comp);
        let Ok(meta) = std::fs::symlink_metadata(&cur) else {
            return false;
        };
        if meta.file_type().is_symlink() {
            return false;
        }
    }
    true
}

fn dir_exists_confined(root: &Path, rel: &str) -> bool {
    if rel.is_empty() {
        return root.is_dir();
    }
    if !is_safe_rel(rel) {
        return false;
    }
    let mut cur = root.to_path_buf();
    for comp in rel.split('/') {
        cur.push(comp);
        let Ok(meta) = std::fs::symlink_metadata(&cur) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// S4 / R12 / R25: Edition detection using real `toml::Table`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditionSpec {
    Year(u32),
    Workspace,
}

fn parse_edition_toml_val(val: &toml::Value) -> Result<EditionSpec, ()> {
    match val {
        toml::Value::String(s) => s.parse::<u32>().map(EditionSpec::Year).map_err(|_| ()),
        toml::Value::Table(t) => match t.get("workspace") {
            Some(toml::Value::Boolean(true)) => Ok(EditionSpec::Workspace),
            _ => Err(()),
        },
        _ => Err(()),
    }
}

fn resolve_edition_spec(
    spec: Option<EditionSpec>,
    ws_edition: Option<u32>,
    default_edition: u32,
) -> Option<u32> {
    match spec {
        Some(EditionSpec::Year(y)) => Some(y),
        Some(EditionSpec::Workspace) => ws_edition,
        None => Some(default_edition),
    }
}

/// S4 / M1 / R12 / R25: True only when `root` provides the enclosing `Cargo.toml` (and governing
/// workspace `Cargo.toml` when `edition.workspace = true`), parses cleanly as TOML, and every
/// target section that could compile `file_path` resolves to Rust edition 2021 or later.
pub fn crate_edition_at_least_2021(
    file_path: &str,
    root: Option<&Path>,
    tracked: Option<&BTreeSet<String>>,
    budget: &Budget,
) -> bool {
    let Some(root) = root else {
        return false;
    };
    let Some(crate_dir) = find_enclosing_crate_dir(root, tracked, file_path, budget) else {
        return false;
    };
    let Some(table) = read_toml_table(root, tracked, &join_rel(&crate_dir, "Cargo.toml"), budget)
    else {
        return false;
    };
    let rel_in_crate = strip_dir_prefix(file_path, &crate_dir);

    let ws_edition = match find_governing_workspace(root, tracked, &crate_dir, &table, budget) {
        GoverningWorkspace::Found(wdir) => {
            let wt = if wdir == crate_dir {
                Some(table.clone())
            } else {
                read_toml_table(root, tracked, &join_rel(&wdir, "Cargo.toml"), budget)
            };
            wt.and_then(|t| {
                t.get("workspace")
                    .and_then(|v| v.as_table())
                    .and_then(|w| w.get("package"))
                    .and_then(|v| v.as_table())
                    .and_then(|p| p.get("edition"))
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.parse::<u32>().ok())
            })
        }
        GoverningWorkspace::Undecidable => None,
    };

    let pkg_ed_spec = match package_table(&table).and_then(|p| p.get("edition")) {
        None => None,
        Some(v) => match parse_edition_toml_val(v) {
            Ok(s) => Some(s),
            Err(()) => return false,
        },
    };
    let Some(pkg_ed) = resolve_edition_spec(pkg_ed_spec, ws_edition, 2015) else {
        return false;
    };

    let Ok(targets) = parse_cargo_targets(&table) else {
        return false;
    };

    let mut applicable: Vec<u32> = Vec::new();
    for target in &targets {
        if target_applies_to_file(target, rel_in_crate) {
            let Some(ed) = resolve_edition_spec(target.edition, ws_edition, pkg_ed) else {
                return false;
            };
            applicable.push(ed);
        }
    }
    if applicable.is_empty() {
        pkg_ed >= 2021
    } else {
        applicable.into_iter().min().unwrap_or(2015) >= 2021
    }
}

fn target_applies_to_file(target: &CargoTarget, rel_in_crate: &str) -> bool {
    if let Some(ref p) = target.path {
        let norm = p.trim_start_matches("./");
        if norm == rel_in_crate {
            return true;
        }
        if let Some((dir, _)) = norm.rsplit_once('/')
            && !dir.is_empty()
            && rel_in_crate.starts_with(&format!("{dir}/"))
        {
            return true;
        }
        return false;
    }
    match target.kind.as_str() {
        "lib" => rel_in_crate.starts_with("src/") && rel_in_crate != "src/main.rs",
        "bin" => rel_in_crate == "src/main.rs" || rel_in_crate.starts_with("src/bin/"),
        "test" => rel_in_crate.starts_with("tests/"),
        "example" => rel_in_crate.starts_with("examples/"),
        "bench" => rel_in_crate.starts_with("benches/"),
        _ => false,
    }
}
