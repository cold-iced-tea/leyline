//! S7 (tightened), S4, R1, R2, R5, R6, R8, R12, R13, and R15 Cargo/workspace/root helpers:
//! - R1 / R12 / R13: Governing workspace resolution (`package.workspace` or nearest ancestor
//!   `[workspace]` whose `members` cover the crate and `exclude` does not), build-graph macro
//!   collection (workspace members + `path` deps + `[patch]`/`[replace]` + `.cargo/config*`
//!   `paths = [...]` + routes from build-graph files), failing closed on incomplete scans inside
//!   the build graph without letting non-member fixtures poison the workspace.
//! - R2 / R9: Module-aware glob resolution (`use super::*`, `use crate::m::*`) following `pub use`
//!   re-exports and nested globs while failing closed on item-position non-benign macros,
//!   workspace `#[macro_use]`, `include!`, or non-test `#[cfg]` modules.
//! - R5: Auto-discovered `tests/` target proof against `[lib]`/`[[bin]]`/`[[example]]`/`[[bench]]`
//!   and `autotests = false`.
//! - R6: Verified `external-macros-noread` allowlist keyed by `(crate, macro, lockfile_checksum)`.
//! - R8: Never skip a directory by name; skip `target` only when proven to be a Cargo build output
//!   (`Cargo.toml` sibling + `CACHEDIR.TAG` + no `[build] target-dir` override).
//! - R15: Root completeness proof via `--root-manifest` (`git ls-tree -r --full-tree`) or clean
//!   git work tree (`git status --porcelain=v1 --untracked-files=no` empty + `HEAD` blob parity).

use super::diff::{Deadline, FileDiff};
use super::scope::{Budget, Lang, is_safe_rel, lang_of, read_confined};
use super::source::{self, IncludeKind, RustFacts};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::process::{Command, Stdio};

/// R6 verified no-read external macros `(package_name, macro_name, cargo_lock_sha256_checksum)`.
/// Each entry is a declarative macro whose body at that exact checksum was verified to expand to
/// no `include*` and no proc-macro.
const EXTERNAL_MACROS_NOREAD: &[(&str, &str, &str)] = &[
    // serde_json 1.0.154 (corpus & summonr Cargo.lock)
    (
        "serde_json",
        "json",
        "e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6",
    ),
    // serde_json 1.0.157 (leyline Cargo.lock)
    (
        "serde_json",
        "json",
        "debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc",
    ),
    // R23: rusqlite 0.32.1 `params!` (audited: pure `&[&dyn ToSql]` slice macro, no include/proc-macro)
    (
        "rusqlite",
        "params",
        "7753b721174eb8ff87a9a0e799e2d7bc3749323e773db92e0984debb00019d6e",
    ),
    // R23: wgpu 30.0.2 `vertex_attr_array!` (audited: pure `VertexAttribute` array macro, no include/proc-macro)
    (
        "wgpu",
        "vertex_attr_array",
        "146fc3d654250e6207921a66c87534c621bc886c70df83dcf466c1d66813810e",
    ),
];

/// R6 / R23: Load the verified no-read external macros list. When `tsv_path` is supplied
/// (via `--external-macros-noread` or `LEYLINE_EXTERNAL_MACROS_NOREAD`), read ONLY that TSV file
/// at run time (failing closed to an empty list if unreadable, symlinked, or malformed). When
/// `None`, use the built-in audited table matching the canonical `external-macros-noread.tsv`.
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

/// Information about a workspace-defined macro (`macro_rules!` or `#[proc_macro*]`).
#[derive(Debug, Clone, Default)]
pub struct WorkspaceMacroInfo {
    /// True if any workspace definition of this name has a route (`include*`, `#[path]`,
    /// fragment attribute, or fragment macro).
    pub has_route: bool,
    /// True if any workspace definition of this name is a proc-macro.
    pub is_proc_macro: bool,
}

/// Build-graph macro index collected across the governing workspace build graph and touched
/// post-images (S7 / R1 / R12 / R13).
#[derive(Debug, Default)]
pub struct WorkspaceMacros {
    pub defs: BTreeMap<String, WorkspaceMacroInfo>,
    /// True whenever the build-graph macro scan could not read every `.rs` file in scope (or
    /// workspace/member expansion was undecidable). When true, every macro invocation on an added
    /// line (including stdlib-named macros) fails closed with `macro_unverified`.
    pub incomplete: bool,
    /// R21: Relative path of the first build-graph `.rs` file reached from Cargo target roots that
    /// could not be decoded as valid UTF-8 (always gives `encoding_unverified`, even if the diff
    /// invokes no macros).
    pub non_utf8_reached: Option<String>,
}

/// Result of governing workspace resolution (R12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoverningWorkspace {
    Found(String),
    Undecidable,
}

impl WorkspaceMacros {
    pub fn collect(
        root: Option<&Path>,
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

        // Determine build-graph crates for every touched Rust file (R1 / R12 / R13).
        // If any touched Rust file has no enclosing `Cargo.toml` (standalone non-Cargo fixture),
        // fall back to scanning all `.rs` files under `root_path` (respecting R8).
        let mut touched_rust_paths: BTreeSet<&str> = BTreeSet::new();
        for p in touched_post_rust.keys() {
            touched_rust_paths.insert(p.as_str());
        }
        for p in deleted_rust {
            touched_rust_paths.insert(p.as_str());
        }

        let mut build_crates: BTreeSet<String> = BTreeSet::new();
        let mut fallback_all = touched_rust_paths.is_empty();
        for rp in &touched_rust_paths {
            let Some(cdir) = find_enclosing_crate_dir(root_path, rp, budget) else {
                fallback_all = true;
                break;
            };
            let crate_toml = match read_confined(
                root_path,
                &join_rel(&cdir, "Cargo.toml"),
                budget.max_file_bytes,
            )
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            {
                Some(t) => t,
                None => {
                    out.incomplete = true;
                    continue;
                }
            };
            let ws_dir = match find_governing_workspace(root_path, &cdir, &crate_toml, budget) {
                GoverningWorkspace::Found(w) => w,
                GoverningWorkspace::Undecidable => {
                    out.incomplete = true;
                    continue;
                }
            };
            if !collect_build_graph_crates(root_path, &ws_dir, &cdir, budget, &mut build_crates) {
                out.incomplete = true;
            }
        }

        if fallback_all {
            collect_all_rust_under_root(
                root_path,
                touched_post_rust,
                deleted_rust,
                budget,
                deadline,
                &mut out,
            );
            return out;
        }

        // Collect target roots belonging to the build-graph crates, then BFS-follow `mod`,
        // `#[path]` and `include!` routes from them (R1 / R21).
        let mut file_queue: VecDeque<String> = VecDeque::new();
        let mut seen_files: BTreeSet<String> = BTreeSet::new();
        let mut target_roots: BTreeSet<String> = BTreeSet::new();

        for cdir in &build_crates {
            if !collect_crate_target_roots(
                root_path,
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
            let Ok(bytes) = read_confined(root_path, &rel, budget.max_file_bytes) else {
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

#[allow(clippy::too_many_arguments)]
fn enqueue_rust_routes(
    root_path: &Path,
    touched_post_rust: &BTreeMap<String, String>,
    target_roots: &BTreeSet<String>,
    rs_path: &str,
    facts: &RustFacts,
    queue: &mut VecDeque<String>,
    seen: &mut BTreeSet<String>,
    out: &mut WorkspaceMacros,
) {
    // R21: follow out-of-line `mod <name>;` declarations from this module.
    let stem = Path::new(rs_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let is_mod_root = target_roots.contains(rs_path) || matches!(stem, "lib" | "main" | "mod");
    let parent_dir = rs_path.rsplit_once('/').map_or("", |(d, _)| d);
    let mod_base_dir = if is_mod_root || stem.is_empty() {
        parent_dir.to_owned()
    } else {
        join_rel(parent_dir, stem)
    };
    for md in &facts.mod_decls {
        let mut dir = mod_base_dir.clone();
        for seg in &md.inline_mod_prefix {
            dir = join_rel(&dir, seg);
        }
        let f1 = join_rel(&dir, &format!("{}.rs", md.name));
        let f2 = join_rel(&join_rel(&dir, &md.name), "mod.rs");
        let mut found_mod = false;
        for cand in [f1, f2] {
            if is_safe_rel(&cand) && rust_file_exists(Some(root_path), touched_post_rust, &cand) {
                found_mod = true;
                if seen.insert(cand.clone()) {
                    queue.push_back(cand);
                }
            }
        }
        if !found_mod && !md.is_cfg_gated {
            // Unconditional `mod foo;` whose target file is missing or symlinked -> incomplete.
            out.incomplete = true;
        }
    }

    // R1 / R21 / R22: follow `#[path]` and `include!` routes with lexical path normalization.
    for inc in &facts.includes {
        if inc.kind == IncludeKind::IncludeData {
            continue;
        }
        let Some(target) = inc.target.as_deref() else {
            // Unresolved `include!` or `#[path]` inside a build-graph crate could pull in a
            // `macro_rules!` definition -> fail closed (R1 / S7).
            out.incomplete = true;
            continue;
        };
        let mut cands: Vec<String> = Vec::new();
        if inc.kind == IncludeKind::PathAttr {
            if let Some(rel) = super::resolve_path_attr(rs_path, &inc.inline_mod_prefix, target) {
                cands.push(rel);
            }
            if let Some(rel) = super::resolve_include(rs_path, target)
                && !cands.contains(&rel)
            {
                cands.push(rel);
            }
            if let Some(sub) = super::resolve_submodule_include(rs_path, target)
                && !cands.contains(&sub)
            {
                cands.push(sub);
            }
        } else if let Some(rel) = super::resolve_include(rs_path, target) {
            cands.push(rel);
        }
        let mut found_any = false;
        for cand in cands {
            if rust_file_exists(Some(root_path), touched_post_rust, &cand) {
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
    touched_post_rust: &BTreeMap<String, String>,
    deleted_rust: &BTreeSet<String>,
    budget: &Budget,
    deadline: &Deadline,
    out: &mut WorkspaceMacros,
) {
    let mut walked = 0usize;
    let mut scanned_bytes = 0usize;
    let root_owned = root_path.to_path_buf();
    let walker = ignore::WalkBuilder::new(root_path)
        .standard_filters(false)
        .follow_links(false)
        .filter_entry(move |e| !is_skipped_walk_dir(e, &root_owned))
        .build();
    for entry in walker {
        let Ok(entry) = entry else {
            out.incomplete = true;
            break;
        };
        if entry.file_type().is_some_and(|t| t.is_dir()) {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(root_path) else {
            continue;
        };
        let Some(rel) = rel.to_str() else {
            if lang_of(&rel.to_string_lossy()) == Some(Lang::Rust) {
                out.incomplete = true;
            }
            continue;
        };
        if lang_of(rel) != Some(Lang::Rust) {
            continue;
        }
        if touched_post_rust.contains_key(rel) || deleted_rust.contains(rel) {
            continue;
        }
        if !entry.file_type().is_some_and(|t| t.is_file()) || !is_safe_rel(rel) {
            out.incomplete = true;
            continue;
        }
        walked += 1;
        if walked > budget.max_walk_files || (walked.is_multiple_of(256) && deadline.expired()) {
            out.incomplete = true;
            break;
        }
        let Ok(bytes) = read_confined(root_path, rel, budget.max_file_bytes) else {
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
            continue;
        };
        if !text.contains("macro_rules") && !text.contains("proc_macro") {
            continue;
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
    }
}

/// R8: Never skip a directory by name (`target`, `vendor`, `node_modules`, `venv`).
/// Only skip `.git` VCS metadata OR a proven Cargo build output directory:
/// named `target`, sibling `Cargo.toml`, `CACHEDIR.TAG` present inside it, and no `[build]
/// target-dir` override in `.cargo/config*`.
pub fn is_skipped_walk_dir(e: &ignore::DirEntry, root: &Path) -> bool {
    if !e.file_type().is_some_and(|t| t.is_dir()) {
        return false;
    }
    let Some(name) = e.file_name().to_str() else {
        return false;
    };
    if name == ".git" {
        return true;
    }
    if name == "target" {
        return is_proven_cargo_target_dir(e.path(), root);
    }
    false
}

/// R8: True only when `dir` is a proven Cargo build output directory:
/// - named `target`
/// - has a sibling regular `Cargo.toml`
/// - contains `CACHEDIR.TAG` (written by Cargo in real build output dirs)
/// - no `.cargo/config` / `.cargo/config.toml` from its parent up to `root` sets `target-dir`.
pub fn is_proven_cargo_target_dir(dir: &Path, root: &Path) -> bool {
    if dir.file_name().and_then(|s| s.to_str()) != Some("target") {
        return false;
    }
    let Some(parent) = dir.parent() else {
        return false;
    };
    let sibling_cargo = parent.join("Cargo.toml");
    if !std::fs::symlink_metadata(&sibling_cargo).is_ok_and(|m| m.file_type().is_file()) {
        return false;
    }
    let cachedir_tag = dir.join("CACHEDIR.TAG");
    if !std::fs::symlink_metadata(&cachedir_tag).is_ok_and(|m| m.file_type().is_file()) {
        return false;
    }
    // Check that no `.cargo/config*` between `parent` and `root` redirects `target-dir`.
    let rel_parent = parent
        .strip_prefix(root)
        .ok()
        .and_then(|p| p.to_str())
        .unwrap_or("");
    !has_cargo_target_dir_override(root, rel_parent)
}

fn has_cargo_target_dir_override(root: &Path, dir: &str) -> bool {
    let mut cur = dir.to_owned();
    loop {
        for cfg in [".cargo/config", ".cargo/config.toml"] {
            let rel = join_rel(&cur, cfg);
            if let Ok(bytes) = read_confined(root, &rel, 1 << 20)
                && let Ok(text) = std::str::from_utf8(&bytes)
            {
                for raw in text.lines() {
                    let line = strip_toml_comment(raw).trim();
                    if let Some((k, _)) = line.split_once('=') {
                        let k = k.trim();
                        if k == "target-dir" || k == "build.target-dir" {
                            return true;
                        }
                    }
                }
            }
        }
        if cur.is_empty() {
            break;
        }
        cur = match cur.rsplit_once('/') {
            Some((p, _)) => p.to_owned(),
            None => String::new(),
        };
    }
    false
}

/// Collect all build-graph crate directories starting from `(ws_dir, cdir)` via BFS:
/// workspace `members` (expanding globs, applying `exclude`), transitive `path` dependencies,
/// `[patch]`/`[replace]` path targets, and `.cargo/config*` `paths = [...]` overrides (R1 / R13).
/// Returns `false` if any manifest, member glob, or path target could not be resolved safely.
fn collect_build_graph_crates(
    root: &Path,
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
    match collect_cargo_config_paths(root, cdir, ws_dir, budget) {
        Some(override_dirs) => {
            for d in override_dirs {
                enqueue(d, out_crates, &mut queue);
            }
        }
        None => ok = false,
    }

    // Expand `[workspace].members` minus `[workspace].exclude` from `ws_dir/Cargo.toml`.
    if let Ok(bytes) = read_confined(root, &join_rel(ws_dir, "Cargo.toml"), budget.max_file_bytes)
        && let Ok(ws_toml) = std::str::from_utf8(&bytes)
    {
        if has_workspace_section(ws_toml) {
            match expand_workspace_members(root, ws_dir, ws_toml, budget) {
                Some(members) => {
                    for m in members {
                        enqueue(m, out_crates, &mut queue);
                    }
                }
                None => ok = false,
            }
        }
        // Workspace-level path dependencies and `[patch]`/`[replace]` path targets.
        for p in extract_path_dep_and_patch_dirs(ws_toml, true) {
            match resolve_dir_from(ws_dir, &p) {
                Some(resolved) if has_confined_cargo_toml(root, &resolved, budget) => {
                    enqueue(resolved, out_crates, &mut queue);
                }
                _ => ok = false,
            }
        }
    } else {
        ok = false;
    }

    // BFS over every build-graph crate's transitive path dependencies and `[patch]`/`[replace]`.
    let mut visited_manifests = 0usize;
    while let Some(dir) = queue.pop_front() {
        visited_manifests += 1;
        if visited_manifests > 512 {
            ok = false;
            break;
        }
        let cargo_rel = join_rel(&dir, "Cargo.toml");
        let Ok(bytes) = read_confined(root, &cargo_rel, budget.max_file_bytes) else {
            ok = false;
            continue;
        };
        let Ok(toml) = std::str::from_utf8(&bytes) else {
            ok = false;
            continue;
        };
        for p in extract_path_dep_and_patch_dirs(toml, dir == ws_dir) {
            match resolve_dir_from(&dir, &p) {
                Some(resolved) if has_confined_cargo_toml(root, &resolved, budget) => {
                    enqueue(resolved, out_crates, &mut queue);
                }
                _ => ok = false,
            }
        }
    }
    ok
}

fn has_confined_cargo_toml(root: &Path, dir: &str, budget: &Budget) -> bool {
    let rel = join_rel(dir, "Cargo.toml");
    read_confined(root, &rel, budget.max_file_bytes).is_ok()
}

/// R21: Seed Cargo target roots for package directory `cdir`:
/// - `src/lib.rs`, `src/main.rs`
/// - `src/bin/*.rs` and `src/bin/*/main.rs` (unless `autobins = false`)
/// - `examples/*.rs` and `examples/*/main.rs` (unless `autoexamples = false`)
/// - `tests/*.rs` and `tests/*/main.rs` (unless `autotests = false`)
/// - `benches/*.rs` and `benches/*/main.rs` (unless `autobenches = false`)
/// - `build.rs` or `package.build` (unless `build = false`)
/// - explicit `[lib]`/`[[bin]]`/`[[example]]`/`[[test]]`/`[[bench]]` `path = ...` targets.
///
/// Files inside the crate directory not reached from these roots via `mod`, `#[path]`, or
/// `include!` (e.g. non-UTF-8 fixtures under `examples/x/fixtures/`) are outside the build graph.
fn collect_crate_target_roots(
    root: &Path,
    cdir: &str,
    budget: &Budget,
    queue: &mut VecDeque<String>,
    seen: &mut BTreeSet<String>,
    target_roots: &mut BTreeSet<String>,
) -> bool {
    let mut ok = true;
    let cargo_rel = join_rel(cdir, "Cargo.toml");
    let Ok(bytes) = read_confined(root, &cargo_rel, budget.max_file_bytes) else {
        return false;
    };
    let Ok(toml) = std::str::from_utf8(&bytes) else {
        return false;
    };
    if !has_toml_section(toml, "package") {
        // Virtual workspace root has no package sources of its own.
        return true;
    }

    let add_root = |rel: String,
                    queue: &mut VecDeque<String>,
                    seen: &mut BTreeSet<String>,
                    target_roots: &mut BTreeSet<String>| {
        if lang_of(&rel) == Some(Lang::Rust) {
            target_roots.insert(rel.clone());
            if seen.insert(rel.clone()) {
                queue.push_back(rel);
            }
        }
    };

    // 1. `build.rs` or explicit `package.build` (unless `build = false`).
    if parse_package_bool(toml, "build") != Some(false) {
        if let Some(build_path) = parse_package_build_path(toml) {
            if let Some(rel) = resolve_from_dir(cdir, &build_path) {
                add_root(rel, queue, seen, target_roots);
            } else {
                ok = false;
            }
        } else {
            let default_build = join_rel(cdir, "build.rs");
            if path_exists_confined(root, &default_build) {
                add_root(default_build, queue, seen, target_roots);
            }
        }
    }

    // 2. Default `src/lib.rs` and `src/main.rs` target roots.
    for std_root in ["src/lib.rs", "src/main.rs"] {
        let rel = join_rel(cdir, std_root);
        if path_exists_confined(root, &rel) {
            add_root(rel, queue, seen, target_roots);
        }
    }

    // 3. Auto-discovered target directories: `src/bin`, `examples`, `tests`, `benches`.
    let auto_dirs = [
        (
            "src/bin",
            parse_package_bool(toml, "autobins") != Some(false),
        ),
        (
            "examples",
            parse_package_bool(toml, "autoexamples") != Some(false),
        ),
        (
            "tests",
            parse_package_bool(toml, "autotests") != Some(false),
        ),
        (
            "benches",
            parse_package_bool(toml, "autobenches") != Some(false),
        ),
    ];
    for (dir_name, enabled) in auto_dirs {
        if !enabled {
            continue;
        }
        let adir = join_rel(cdir, dir_name);
        if !dir_exists_confined(root, &adir) {
            continue;
        }
        let full = root.join(&adir);
        let Ok(entries) = std::fs::read_dir(&full) else {
            ok = false;
            continue;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                ok = false;
                continue;
            };
            let Ok(ft) = entry.file_type() else {
                ok = false;
                continue;
            };
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let rel = join_rel(&adir, &name);
            if ft.is_symlink() {
                if lang_of(&name) == Some(Lang::Rust) {
                    ok = false;
                }
                continue;
            }
            if ft.is_file() && lang_of(&name) == Some(Lang::Rust) {
                add_root(rel, queue, seen, target_roots);
            } else if ft.is_dir() {
                let main_rel = join_rel(&rel, "main.rs");
                if path_exists_confined(root, &main_rel) {
                    add_root(main_rel, queue, seen, target_roots);
                }
            }
        }
    }

    // 4. Explicit `[lib]`/`[[bin]]`/`[[test]]`/`[[example]]`/`[[bench]]` `path = ...` targets.
    for target in parse_cargo_targets(toml) {
        if let Some(ref tp) = target.path {
            if let Some(rel) = resolve_from_dir(cdir, tp.trim_start_matches("./")) {
                add_root(rel, queue, seen, target_roots);
            } else {
                ok = false;
            }
        }
    }

    ok
}

/// Pinned external crate resolution for one Rust file's enclosing crate (S7 / R6 / R12 / R13).
#[derive(Debug, Default, Clone)]
pub struct CratePinInfo {
    /// Directory of the enclosing crate relative to `--root` (`""` for the root crate).
    pub crate_dir: String,
    /// Normalized Rust crate identifiers (`-` replaced by `_`) proven to be truly pinned external
    /// dependencies in the governing `Cargo.lock` (registry with checksum or full-commit git),
    /// with no path dep, no workspace member, no `[patch]`/`[replace]`, no `.cargo/config*`
    /// source replacement or `paths` override, and no touched files under that dependency's dir.
    pub pinned_external_crates: BTreeSet<String>,
    /// Map `norm_alias -> (cargo_package_name, locked_checksums)` for R6 noread lookup.
    pub pinned_crate_info: BTreeMap<String, (String, BTreeSet<String>)>,
}

/// Find the enclosing crate directory (nearest ancestor holding a `Cargo.toml` with `[package]`)
/// for `file_path` under `root`.
pub fn find_enclosing_crate_dir(root: &Path, file_path: &str, budget: &Budget) -> Option<String> {
    let comps: Vec<&str> = file_path.split('/').collect();
    let dir_count = comps.len().saturating_sub(1);
    for depth in (0..=dir_count).rev() {
        let dir = if depth == 0 {
            String::new()
        } else {
            comps[..depth].join("/")
        };
        let cargo_rel = join_rel(&dir, "Cargo.toml");
        if let Ok(bytes) = read_confined(root, &cargo_rel, budget.max_file_bytes)
            && let Ok(text) = std::str::from_utf8(&bytes)
            && has_toml_section(text, "package")
        {
            return Some(dir);
        }
    }
    None
}

impl CratePinInfo {
    pub fn for_rust_file(
        root: &Path,
        file_path: &str,
        touched_paths: &BTreeSet<String>,
        budget: &Budget,
    ) -> Self {
        let Some(crate_dir) = find_enclosing_crate_dir(root, file_path, budget) else {
            return CratePinInfo::default();
        };
        let crate_toml_rel = join_rel(&crate_dir, "Cargo.toml");
        let Ok(crate_bytes) = read_confined(root, &crate_toml_rel, budget.max_file_bytes) else {
            return CratePinInfo {
                crate_dir,
                ..CratePinInfo::default()
            };
        };
        let Ok(crate_toml) = std::str::from_utf8(&crate_bytes) else {
            return CratePinInfo {
                crate_dir,
                ..CratePinInfo::default()
            };
        };

        // R12: resolve the governing workspace the way Cargo does.
        let ws_dir = match find_governing_workspace(root, &crate_dir, crate_toml, budget) {
            GoverningWorkspace::Found(w) => w,
            GoverningWorkspace::Undecidable => {
                return CratePinInfo {
                    crate_dir,
                    ..CratePinInfo::default()
                };
            }
        };
        let ws_toml: Option<String> = if ws_dir == crate_dir {
            Some(crate_toml.to_owned())
        } else {
            let rel = join_rel(&ws_dir, "Cargo.toml");
            read_confined(root, &rel, budget.max_file_bytes)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
        };

        // S7 bullet 2 / R13: if the parent has any source replacement or `paths = [...]` override
        // in `.cargo/config*`, treat all dependencies as workspace code (fail closed).
        if has_cargo_source_replacement(root, &crate_dir, &ws_dir, budget) {
            return CratePinInfo {
                crate_dir,
                ..CratePinInfo::default()
            };
        }

        // R12: read ONLY the governing workspace's `Cargo.lock`. Never fall back to a non-governing
        // outer ancestor's lockfile.
        let lock_rel = join_rel(&ws_dir, "Cargo.lock");
        let Ok(lock_bytes) = read_confined(root, &lock_rel, budget.max_file_bytes) else {
            return CratePinInfo {
                crate_dir,
                ..CratePinInfo::default()
            };
        };
        let Ok(lock_text) = std::str::from_utf8(&lock_bytes) else {
            return CratePinInfo {
                crate_dir,
                ..CratePinInfo::default()
            };
        };
        let lock_pkgs = parse_cargo_lock_packages(lock_text);

        // Collect workspace member package names, `[patch.*]` / `[replace]` overrides, and
        // any package whose directory inside `--root` has a file touched in the diff.
        let mut excluded_pkgs: BTreeSet<String> = BTreeSet::new();
        if let Some(pkg_name) = parse_package_name(crate_toml) {
            excluded_pkgs.insert(pkg_name);
        }
        if let Some(ref wt) = ws_toml {
            if let Some(pkg_name) = parse_package_name(wt) {
                excluded_pkgs.insert(pkg_name);
            }
            collect_patch_replace_names(wt, &mut excluded_pkgs);
            if let Some(members) = expand_workspace_members(root, &ws_dir, wt, budget) {
                for mdir in members {
                    if let Ok(b) =
                        read_confined(root, &join_rel(&mdir, "Cargo.toml"), budget.max_file_bytes)
                        && let Ok(t) = std::str::from_utf8(&b)
                        && let Some(name) = parse_package_name(t)
                    {
                        excluded_pkgs.insert(name);
                    }
                }
            }
        }
        collect_patch_replace_names(crate_toml, &mut excluded_pkgs);

        for tp in touched_paths {
            if let Some(tdir) = find_enclosing_crate_dir(root, tp, budget)
                && tdir != crate_dir
                && let Ok(b) =
                    read_confined(root, &join_rel(&tdir, "Cargo.toml"), budget.max_file_bytes)
                && let Ok(t) = std::str::from_utf8(&b)
                && let Some(name) = parse_package_name(t)
            {
                excluded_pkgs.insert(name);
            }
        }

        let ws_deps = ws_toml
            .as_deref()
            .map(parse_workspace_dependencies)
            .unwrap_or_default();
        let crate_deps = parse_crate_dependencies(crate_toml);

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
        }
    }
}

/// R2 / R9: Check whether any glob import or `#[macro_use]` in `current_file` could bring a
/// workspace definition of `macro_name` into scope or poisons macro resolution.
/// Returns `true` when resolution must fail closed with `macro_unverified`.
#[allow(clippy::too_many_arguments)]
pub fn glob_or_macro_use_poisons_name(
    root: Option<&Path>,
    touched_post_rust: &BTreeMap<String, String>,
    current_file: &str,
    current_facts: &RustFacts,
    macro_name: &str,
    pin_info: &CratePinInfo,
    ws_macros: &WorkspaceMacros,
    budget: &Budget,
) -> bool {
    if current_facts.has_workspace_macro_use {
        return true;
    }
    if current_facts
        .macro_use_extern_crates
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
            // R2: a glob from a pinned external crate can only bring external macros, so it does
            // not poison std names or explicit imports.
            continue;
        }
        if matches!(first, "self" | "super" | "crate") {
            match resolve_glob_module_file(
                root,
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
        } else {
            // Possibly a local sibling/child module path (`use m::*;`).
            match resolve_glob_module_file(
                root,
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
            let Ok(bytes) = read_confined(root_path, &mod_file, budget.max_file_bytes) else {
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

        // 1. Direct `macro_rules!` or `#[proc_macro*]` definition of `macro_name`.
        if mod_facts.macro_defs.iter().any(|m| m.name == macro_name) {
            return true;
        }
        // 2. `pub use ...::<macro_name>` or `pub use ... as <macro_name>` (or any `use` when the
        //    parent module is the same file via inline `mod { use super::*; }`).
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
        // 3. Item-position macro invocation whose definition is not a benign std macro (could emit
        //    a `macro_rules!` definition of `macro_name`).
        for mc in mod_facts.macro_calls.iter().filter(|m| m.is_item_position) {
            if !source::is_stdlib_benign_macro(&mc.norm_path)
                || mc.has_macro_def_or_error
                || ws_macros.defs.contains_key(&mc.name)
            {
                return true;
            }
        }
        // 4. `#[macro_use]` on a workspace `mod` or unpinned `extern crate`.
        if mod_facts.has_workspace_macro_use
            || mod_facts
                .macro_use_extern_crates
                .iter()
                .any(|c| !pin_info.pinned_external_crates.contains(c))
        {
            return true;
        }
        // 5. Any `include!` in the module chain.
        if mod_facts
            .includes
            .iter()
            .any(|i| i.kind == IncludeKind::Include)
        {
            return true;
        }
        // 6. Any non-`#[cfg(test)]` `#[cfg(...)] mod` in the module chain.
        if mod_facts.has_cfg_mod {
            return true;
        }
        // 7. Follow nested `pub use ...::*;` globs in this module.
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

fn rust_file_exists(
    root: Option<&Path>,
    touched_post_rust: &BTreeMap<String, String>,
    rel: &str,
) -> bool {
    touched_post_rust.contains_key(rel) || root.is_some_and(|r| path_exists_confined(r, rel))
}

/// Resolve a Rust module path from `use <segs>::*;` relative to `current_file` and `crate_dir`.
fn resolve_glob_module_file(
    root: Option<&Path>,
    touched_post_rust: &BTreeMap<String, String>,
    current_file: &str,
    crate_dir: &str,
    segs: &[String],
    in_inline_mod: bool,
) -> Option<String> {
    if segs.is_empty() {
        return None;
    }
    let src_root = join_rel(crate_dir, "src");
    let crate_root_file = || -> Option<String> {
        [
            join_rel(&src_root, "lib.rs"),
            join_rel(&src_root, "main.rs"),
        ]
        .into_iter()
        .find(|cand| rust_file_exists(root, touched_post_rust, cand))
    };

    // Determine starting directory and remaining module segments.
    let (mut cur_file, rest): (String, &[String]) = match segs[0].as_str() {
        "self" => (current_file.to_owned(), &segs[1..]),
        "crate" => (crate_root_file()?, &segs[1..]),
        "super" => {
            if in_inline_mod {
                // Inside an inline `mod inner { use super::*; }` in `current_file`, the first
                // `super` points to the enclosing module in `current_file` itself.
                (current_file.to_owned(), &segs[1..])
            } else {
                let parent_file =
                    parent_module_file(root, touched_post_rust, current_file, &src_root)?;
                (parent_file, &segs[1..])
            }
        }
        _ => (current_file.to_owned(), segs),
    };

    for seg in rest {
        if seg == "super" {
            cur_file = parent_module_file(root, touched_post_rust, &cur_file, &src_root)?;
            continue;
        }
        if seg == "self" {
            continue;
        }
        let base_dir = module_child_dir(&cur_file);
        let cand_rs = join_rel(&base_dir, &format!("{seg}.rs"));
        let cand_mod = join_rel(&base_dir, &format!("{seg}/mod.rs"));
        if rust_file_exists(root, touched_post_rust, &cand_rs) {
            cur_file = cand_rs;
        } else if rust_file_exists(root, touched_post_rust, &cand_mod) {
            cur_file = cand_mod;
        } else {
            return None;
        }
    }
    Some(cur_file)
}

fn module_child_dir(file: &str) -> String {
    let (dir, base) = file.rsplit_once('/').unwrap_or(("", file));
    let stem = base.strip_suffix(".rs").unwrap_or(base);
    if matches!(stem, "lib" | "main" | "mod") {
        dir.to_owned()
    } else {
        join_rel(dir, stem)
    }
}

fn parent_module_file(
    root: Option<&Path>,
    touched_post_rust: &BTreeMap<String, String>,
    file: &str,
    src_root: &str,
) -> Option<String> {
    let (dir, base) = file.rsplit_once('/').unwrap_or(("", file));
    let parent_dir = if base == "mod.rs" {
        dir.rsplit_once('/').map_or("", |(p, _)| p)
    } else {
        dir
    };
    if parent_dir == src_root || parent_dir.is_empty() {
        for cand in [
            join_rel(parent_dir, "lib.rs"),
            join_rel(parent_dir, "main.rs"),
        ] {
            if cand != file && rust_file_exists(root, touched_post_rust, &cand) {
                return Some(cand);
            }
        }
        return None;
    }
    let cand_mod = join_rel(parent_dir, "mod.rs");
    if cand_mod != file && rust_file_exists(root, touched_post_rust, &cand_mod) {
        return Some(cand_mod);
    }
    let cand_rs = format!("{parent_dir}.rs");
    if cand_rs != file && rust_file_exists(root, touched_post_rust, &cand_rs) {
        return Some(cand_rs);
    }
    None
}

/// R5: True only when a Rust file under `<crate_dir>/tests/` is proven to be an auto-discovered
/// test-only target (not named by `[lib]`, `[[bin]]`, `[[example]]`, or `[[bench]]`, and
/// `autotests` is not `false` unless an explicit `[[test]]` names it).
pub fn is_proven_auto_test_file(root: Option<&Path>, file_path: &str, budget: &Budget) -> bool {
    let Some(root_path) = root else {
        // Without a root, we cannot verify Cargo.toml target declarations.
        return false;
    };
    let Some(crate_dir) = find_enclosing_crate_dir(root_path, file_path, budget) else {
        // Standalone fixture with no Cargo.toml: top-level `tests/*.rs` counts as test path.
        return file_path.starts_with("tests/");
    };
    let rel_in_crate = if crate_dir.is_empty() {
        file_path
    } else {
        file_path
            .strip_prefix(&format!("{crate_dir}/"))
            .unwrap_or(file_path)
    };
    if !rel_in_crate.starts_with("tests/") {
        return false;
    }
    let cargo_rel = join_rel(&crate_dir, "Cargo.toml");
    let Ok(bytes) = read_confined(root_path, &cargo_rel, budget.max_file_bytes) else {
        return false;
    };
    let Ok(toml) = std::str::from_utf8(&bytes) else {
        return false;
    };
    let targets = parse_cargo_targets(toml);
    let mut explicit_test_match = false;
    for t in &targets {
        if let Some(ref tp) = t.path {
            let norm_tp = tp.trim_start_matches("./");
            let matches_path = norm_tp == rel_in_crate
                || norm_tp.rsplit_once('/').is_some_and(|(d, _)| {
                    !d.is_empty() && rel_in_crate.starts_with(&format!("{d}/"))
                });
            if matches_path {
                if matches!(t.kind.as_str(), "lib" | "bin" | "example" | "bench") {
                    return false;
                }
                if t.kind == "test" {
                    explicit_test_match = true;
                }
            }
        }
    }
    !(parse_package_bool(toml, "autotests") == Some(false) && !explicit_test_match)
}

/// R15: Prove that `root` is the complete parent tree — either via an explicit `--root-manifest`
/// (`git ls-tree -r --full-tree` format) checked file-by-file, or via a clean git work tree
/// (`git status --porcelain=v1 --untracked-files=no` empty + `HEAD` blob parity for every S11
/// existing file). Returns `false` (`root_not_parent`) otherwise.
pub fn verify_root_completeness(
    root: &Path,
    root_manifest: Option<&Path>,
    parsed_files: &[FileDiff],
    budget: &Budget,
    deadline: &Deadline,
) -> bool {
    if let Some(manifest_path) = root_manifest {
        return verify_root_manifest(root, manifest_path, parsed_files, budget, deadline);
    }
    // Check for a git work tree at `root/.git`.
    if std::fs::symlink_metadata(root.join(".git")).is_ok() {
        return verify_clean_git_worktree(root, parsed_files, deadline);
    }
    false
}

fn verify_root_manifest(
    root: &Path,
    manifest_path: &Path,
    parsed_files: &[FileDiff],
    budget: &Budget,
    deadline: &Deadline,
) -> bool {
    // Reject symlinked manifest file or non-regular file (fail closed).
    let Ok(meta) = std::fs::symlink_metadata(manifest_path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    let Ok(raw) = std::fs::read(manifest_path) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&raw) else {
        return false;
    };

    let mut manifest_blobs: BTreeMap<String, String> = BTreeMap::new();
    let mut entries = 0usize;
    // Allow generous single-file cap for manifest verification so large unreachable non-code
    // files (R19) still verify cleanly.
    let read_cap = budget.max_file_bytes.max(64 * 1024 * 1024);

    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        entries += 1;
        if entries > budget.max_walk_files.max(200_000)
            || (entries.is_multiple_of(256) && deadline.expired())
        {
            return false;
        }
        // Format: `<mode> <type> <object_id>\t<path>`
        let Some((header, raw_path)) = line.split_once('\t') else {
            return false;
        };
        let parts: Vec<&str> = header.split_whitespace().collect();
        if parts.len() != 3 {
            return false;
        }
        let (mode, kind, oid) = (parts[0], parts[1], parts[2]);
        if !((oid.len() == 40 || oid.len() == 64) && is_hex(oid)) {
            return false;
        }
        let path = match unquote_ls_tree_path(raw_path) {
            Some(p) if is_safe_rel(&p) => p,
            _ => return false,
        };
        match (mode, kind) {
            ("160000", "commit") => {
                // S10: gitlink commit id is not a blob.
                continue;
            }
            ("120000", "blob") => {
                let full = root.join(&path);
                let Ok(m) = std::fs::symlink_metadata(&full) else {
                    return false;
                };
                if !m.file_type().is_symlink() {
                    return false;
                }
                let Ok(target) = std::fs::read_link(&full) else {
                    return false;
                };
                if !super::blob_id_matches(target.as_os_str().as_encoded_bytes(), oid) {
                    return false;
                }
                manifest_blobs.insert(path, oid.to_owned());
            }
            ("100644" | "100755", "blob") => {
                let Ok(bytes) = read_confined(root, &path, read_cap) else {
                    return false;
                };
                if !super::blob_id_matches(&bytes, oid) {
                    return false;
                }
                manifest_blobs.insert(path, oid.to_owned());
            }
            _ => return false,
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
            let Some(m_oid) = manifest_blobs.get(old) else {
                return false;
            };
            if !m_oid.starts_with(idx_old) {
                return false;
            }
        }
    }

    true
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

fn verify_clean_git_worktree(root: &Path, parsed_files: &[FileDiff], deadline: &Deadline) -> bool {
    if deadline.expired() {
        return false;
    }
    let git_cmd = |args: &[&str]| -> Option<Vec<u8>> {
        let out = Command::new("git")
            .args(args)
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

    let Some(status_out) = git_cmd(&["status", "--porcelain=v1", "--untracked-files=no"]) else {
        return false;
    };
    if !status_out.is_empty() {
        return false;
    }

    for f in parsed_files {
        if f.gitlink || f.mode_types().contains(&super::diff::GITLINK_TYPE) || f.is_new() {
            continue;
        }
        let old_candidate = f
            .old_path
            .as_deref()
            .or(f.names.from.as_deref())
            .or(f.names.git_old.as_deref());
        if let (Some(old), Some(idx_old)) = (old_candidate, f.index_old.as_deref()) {
            let spec = format!("HEAD:{old}");
            let Some(oid_bytes) = git_cmd(&["rev-parse", "--verify", &spec]) else {
                return false;
            };
            let oid = String::from_utf8_lossy(&oid_bytes);
            if !oid.trim().starts_with(idx_old) {
                return false;
            }
        }
    }
    true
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

fn strip_toml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_single && !in_double => return &line[..i],
            _ => {}
        }
    }
    line
}

fn parse_section_header(line: &str) -> Option<(bool, &str)> {
    let t = line.trim();
    if let Some(inner) = t.strip_prefix("[[").and_then(|s| s.strip_suffix("]]")) {
        Some((true, inner.trim()))
    } else if let Some(inner) = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        Some((false, inner.trim()))
    } else {
        None
    }
}

fn has_workspace_section(toml: &str) -> bool {
    toml.lines().any(|raw| {
        let line = strip_toml_comment(raw).trim();
        parse_section_header(line)
            .is_some_and(|(_, sec)| sec == "workspace" || sec.starts_with("workspace."))
    })
}

fn parse_toml_string(v: &str) -> Option<String> {
    let t = v.trim();
    if let Some(inner) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        Some(inner.to_owned())
    } else {
        t.strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
            .map(str::to_owned)
    }
}

fn has_toml_section(toml: &str, name: &str) -> bool {
    toml.lines().any(|raw| {
        let line = strip_toml_comment(raw).trim();
        parse_section_header(line).is_some_and(|(_, sec)| sec == name)
    })
}

fn parse_package_string(toml: &str, key: &str) -> Option<String> {
    let mut in_pkg = false;
    for raw in toml.lines() {
        let line = strip_toml_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if let Some((is_array, sec)) = parse_section_header(line) {
            in_pkg = !is_array && sec == "package";
            continue;
        }
        if in_pkg
            && let Some((k, v)) = line.split_once('=')
            && k.trim() == key
        {
            return parse_toml_string(v);
        }
    }
    None
}

fn parse_package_bool(toml: &str, key: &str) -> Option<bool> {
    let mut in_pkg = false;
    for raw in toml.lines() {
        let line = strip_toml_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if let Some((is_array, sec)) = parse_section_header(line) {
            in_pkg = !is_array && sec == "package";
            continue;
        }
        if in_pkg
            && let Some((k, v)) = line.split_once('=')
            && k.trim() == key
        {
            return match v.trim() {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            };
        }
    }
    None
}

fn parse_package_build_path(toml: &str) -> Option<String> {
    parse_package_string(toml, "build")
}

/// R12: Find the governing workspace the way Cargo does:
/// 1. `package.workspace = "..."` if set;
/// 2. else `crate_dir` if `crate_toml` itself has `[workspace]`;
/// 3. else the nearest ancestor `Cargo.toml` with `[workspace]` whose `members` cover `crate_dir`
///    and whose `exclude` does not (stopping at the nearest `[workspace]` ancestor; if excluded or
///    not covered, `crate_dir` is its own standalone workspace).
pub fn find_governing_workspace(
    root: &Path,
    crate_dir: &str,
    crate_toml: &str,
    budget: &Budget,
) -> GoverningWorkspace {
    // 1. Explicit `package.workspace = "..."`.
    if let Some(ws_rel) = parse_package_string(crate_toml, "workspace") {
        let Some(resolved) = resolve_dir_from(crate_dir, &ws_rel) else {
            return GoverningWorkspace::Undecidable;
        };
        let rel = join_rel(&resolved, "Cargo.toml");
        return match read_confined(root, &rel, budget.max_file_bytes)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
        {
            Some(t) if has_workspace_section(&t) => GoverningWorkspace::Found(resolved),
            _ => GoverningWorkspace::Undecidable,
        };
    }

    // 2. Crate itself declares `[workspace]`.
    if has_workspace_section(crate_toml) {
        return GoverningWorkspace::Found(crate_dir.to_owned());
    }

    if crate_dir.is_empty() {
        return GoverningWorkspace::Found(String::new());
    }

    // 3. Nearest ancestor `Cargo.toml` with `[workspace]`.
    let comps: Vec<&str> = crate_dir.split('/').collect();
    for depth in (0..comps.len()).rev() {
        let anc = if depth == 0 {
            String::new()
        } else {
            comps[..depth].join("/")
        };
        let rel = join_rel(&anc, "Cargo.toml");
        let Ok(bytes) = read_confined(root, &rel, budget.max_file_bytes) else {
            continue;
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            return GoverningWorkspace::Undecidable;
        };
        if !has_workspace_section(text) {
            continue;
        }
        let rel_from_anc = if anc.is_empty() {
            crate_dir
        } else {
            crate_dir
                .strip_prefix(&format!("{anc}/"))
                .unwrap_or(crate_dir)
        };
        let excludes = parse_workspace_array(text, "exclude");
        if excludes
            .iter()
            .any(|ex| path_matches_exclude(rel_from_anc, ex))
        {
            return GoverningWorkspace::Found(crate_dir.to_owned());
        }
        match expand_workspace_members(root, &anc, text, budget) {
            Some(members) => {
                if members.contains(crate_dir) {
                    return GoverningWorkspace::Found(anc);
                }
                // Nearest ancestor `[workspace]` does not list this crate as a member -> crate is
                // standalone; never inherit from an outer `[workspace]`.
                return GoverningWorkspace::Found(crate_dir.to_owned());
            }
            None => return GoverningWorkspace::Undecidable,
        }
    }

    GoverningWorkspace::Found(crate_dir.to_owned())
}

fn parse_workspace_array(ws_toml: &str, key: &str) -> Vec<String> {
    let mut in_ws = false;
    let mut collecting = false;
    let mut buf = String::new();
    for raw in ws_toml.lines() {
        let line = strip_toml_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if let Some((is_array, sec)) = parse_section_header(line) {
            in_ws = !is_array && sec == "workspace";
            collecting = false;
            continue;
        }
        if !in_ws {
            continue;
        }
        if !collecting {
            if let Some((k, v)) = line.split_once('=')
                && k.trim() == key
            {
                buf.push_str(v);
                if !v.contains(']') {
                    collecting = true;
                }
            }
        } else {
            buf.push(' ');
            buf.push_str(line);
            if line.contains(']') {
                collecting = false;
            }
        }
    }
    extract_quoted_strings(&buf)
}

fn path_matches_exclude(rel: &str, pattern: &str) -> bool {
    let pat = pattern.trim_matches('/');
    if pat.is_empty() {
        return false;
    }
    if !pat.contains('*') {
        return rel == pat || rel.starts_with(&format!("{pat}/"));
    }
    simple_glob_match(pat, rel)
}

/// Match a simple Cargo glob pattern (`*` matches one path segment / chars within a segment; `**`
/// matches zero or more path segments).
fn simple_glob_match(pat: &str, path: &str) -> bool {
    let pat_segs: Vec<&str> = pat.split('/').collect();
    let path_segs: Vec<&str> = path.split('/').collect();
    glob_segs_match(&pat_segs, &path_segs)
}

fn glob_segs_match(pat: &[&str], path: &[&str]) -> bool {
    if pat.is_empty() {
        return path.is_empty();
    }
    if pat[0] == "**" {
        return glob_segs_match(&pat[1..], path)
            || (!path.is_empty() && glob_segs_match(pat, &path[1..]));
    }
    if path.is_empty() {
        return false;
    }
    segment_wildcard_match(pat[0], path[0]) && glob_segs_match(&pat[1..], &path[1..])
}

fn segment_wildcard_match(pat: &str, seg: &str) -> bool {
    let pb = pat.as_bytes();
    let sb = seg.as_bytes();
    let (mut pi, mut si) = (0, 0);
    let (mut star_p, mut star_s) = (None, 0);
    while si < sb.len() {
        if pi < pb.len() && pb[pi] == sb[si] {
            pi += 1;
            si += 1;
        } else if pi < pb.len() && pb[pi] == b'*' {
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
    while pi < pb.len() && pb[pi] == b'*' {
        pi += 1;
    }
    pi == pb.len()
}

/// Expand `[workspace].members` (applying `[workspace].exclude`) under `ws_dir`.
/// Returns `None` if any member pattern uses unsupported glob syntax (`?`, `[`, `{`, `..`,
/// absolute path), escapes `--root`, or a literal member is missing a readable `Cargo.toml`.
fn expand_workspace_members(
    root: &Path,
    ws_dir: &str,
    ws_toml: &str,
    budget: &Budget,
) -> Option<BTreeSet<String>> {
    let members = parse_workspace_array(ws_toml, "members");
    let excludes = parse_workspace_array(ws_toml, "exclude");
    let mut out: BTreeSet<String> = BTreeSet::new();

    if has_toml_section(ws_toml, "package") {
        out.insert(ws_dir.to_owned());
    }

    for raw_pat in members {
        let pat = raw_pat.trim().trim_end_matches('/');
        if pat.is_empty() || pat == "." {
            if has_confined_cargo_toml(root, ws_dir, budget) {
                out.insert(ws_dir.to_owned());
                continue;
            }
            return None;
        }
        if pat.starts_with('/')
            || pat.contains(['?', '[', ']', '{', '}', '\\'])
            || pat.split('/').any(|s| s == "..")
        {
            return None;
        }
        if !pat.contains('*') {
            let mdir = resolve_dir_from(ws_dir, pat)?;
            let rel_from_ws = strip_dir_prefix(&mdir, ws_dir);
            if excludes
                .iter()
                .any(|ex| path_matches_exclude(rel_from_ws, ex))
            {
                continue;
            }
            if !has_confined_cargo_toml(root, &mdir, budget) {
                return None;
            }
            out.insert(mdir);
            continue;
        }
        // Glob expansion under `ws_dir` without following symlinks.
        let mut matched = Vec::new();
        expand_member_glob(root, ws_dir, pat, &mut matched)?;
        for mdir in matched {
            let rel_from_ws = strip_dir_prefix(&mdir, ws_dir);
            if excludes
                .iter()
                .any(|ex| path_matches_exclude(rel_from_ws, ex))
            {
                continue;
            }
            if has_confined_cargo_toml(root, &mdir, budget) {
                out.insert(mdir);
            }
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

fn expand_member_glob(root: &Path, ws_dir: &str, pat: &str, out: &mut Vec<String>) -> Option<()> {
    let base = if ws_dir.is_empty() {
        root.to_path_buf()
    } else {
        root.join(ws_dir)
    };
    let mut walked = 0usize;
    let root_owned = root.to_path_buf();
    let walker = ignore::WalkBuilder::new(&base)
        .standard_filters(false)
        .follow_links(false)
        .filter_entry(move |e| !is_skipped_walk_dir(e, &root_owned))
        .build();
    for entry in walker {
        let entry = entry.ok()?;
        if !entry.file_type().is_some_and(|t| t.is_dir()) {
            continue;
        }
        if entry.file_type().is_some_and(|t| t.is_symlink()) {
            return None;
        }
        walked += 1;
        if walked > 10_000 {
            return None;
        }
        let Ok(rel_ws) = entry.path().strip_prefix(&base) else {
            continue;
        };
        let Some(rel_ws_str) = rel_ws.to_str() else {
            continue;
        };
        if rel_ws_str.is_empty() {
            continue;
        }
        if simple_glob_match(pat, rel_ws_str) {
            let full_rel = join_rel(ws_dir, rel_ws_str);
            out.push(full_rel);
        }
    }
    Some(())
}

/// R13: Collect any `paths = [...]` directories declared in `.cargo/config` or `.cargo/config.toml`
/// from `crate_dir` up to `root`. Returns `None` if a config file is unreadable/symlinked or a
/// path entry escapes `--root`.
fn collect_cargo_config_paths(
    root: &Path,
    crate_dir: &str,
    ws_dir: &str,
    budget: &Budget,
) -> Option<Vec<String>> {
    let mut dirs: BTreeSet<String> = BTreeSet::new();
    dirs.insert(String::new());
    dirs.insert(ws_dir.to_owned());
    dirs.insert(crate_dir.to_owned());
    if !crate_dir.is_empty() {
        let comps: Vec<&str> = crate_dir.split('/').collect();
        for i in 1..comps.len() {
            dirs.insert(comps[..i].join("/"));
        }
    }
    let mut out = Vec::new();
    for dir in dirs {
        for cfg in [".cargo/config", ".cargo/config.toml"] {
            let rel = join_rel(&dir, cfg);
            match read_confined(root, &rel, budget.max_file_bytes) {
                Err(super::scope::ReadError::Missing) => continue,
                Err(_) => return None,
                Ok(bytes) => {
                    let text = std::str::from_utf8(&bytes).ok()?;
                    let mut collecting = false;
                    let mut buf = String::new();
                    for raw in text.lines() {
                        let line = strip_toml_comment(raw).trim();
                        if line.is_empty() {
                            continue;
                        }
                        if parse_section_header(line).is_some() {
                            collecting = false;
                            continue;
                        }
                        if !collecting {
                            if let Some((k, v)) = line.split_once('=')
                                && k.trim() == "paths"
                            {
                                buf.push_str(v);
                                if !v.contains(']') {
                                    collecting = true;
                                }
                            }
                        } else {
                            buf.push(' ');
                            buf.push_str(line);
                            if line.contains(']') {
                                collecting = false;
                            }
                        }
                    }
                    for p in extract_quoted_strings(&buf) {
                        let resolved = resolve_dir_from(&dir, &p)?;
                        if !has_confined_cargo_toml(root, &resolved, budget) {
                            return None;
                        }
                        out.push(resolved);
                    }
                }
            }
        }
    }
    Some(out)
}

/// Extract all `path = "..."` values from dependency sections, `[workspace.dependencies]` (when
/// `include_workspace_deps` is true), and `[patch.*]` / `[replace]` sections in `toml`.
fn extract_path_dep_and_patch_dirs(toml: &str, include_workspace_deps: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut active = false;
    for raw in toml.lines() {
        let line = strip_toml_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if let Some((_, sec)) = parse_section_header(line) {
            active = is_dep_section(sec)
                || dep_subtable_alias(sec).is_some()
                || sec == "patch"
                || sec.starts_with("patch.")
                || sec == "replace"
                || sec.starts_with("replace.")
                || (include_workspace_deps
                    && (sec == "workspace.dependencies"
                        || sec.starts_with("workspace.dependencies.")));
            continue;
        }
        if !active {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim();
            if k == "path" || k.ends_with(".path") {
                if let Some(p) = parse_toml_string(v) {
                    out.push(p);
                }
            } else if v.trim().starts_with('{')
                && let Some(p) = inline_table_string(v, "path")
            {
                out.push(p);
            }
        }
    }
    out
}

/// True when `.cargo/config` or `.cargo/config.toml` at `root` or along `ws_dir`..=`crate_dir`
/// declares a source replacement, `paths = [...]` override (R13), `[patch.*]`, or `[replace]`,
/// or exists but cannot be read.
fn has_cargo_source_replacement(
    root: &Path,
    crate_dir: &str,
    ws_dir: &str,
    budget: &Budget,
) -> bool {
    let mut dirs: BTreeSet<String> = BTreeSet::new();
    dirs.insert(String::new());
    dirs.insert(ws_dir.to_owned());
    dirs.insert(crate_dir.to_owned());
    if !crate_dir.is_empty() {
        let comps: Vec<&str> = crate_dir.split('/').collect();
        for i in 1..comps.len() {
            dirs.insert(comps[..i].join("/"));
        }
    }
    for dir in dirs {
        for cfg in [".cargo/config", ".cargo/config.toml"] {
            let rel = join_rel(&dir, cfg);
            match read_confined(root, &rel, budget.max_file_bytes) {
                Err(super::scope::ReadError::Missing) => continue,
                Err(_) => return true,
                Ok(bytes) => {
                    let Ok(text) = std::str::from_utf8(&bytes) else {
                        return true;
                    };
                    for raw in text.lines() {
                        let line = strip_toml_comment(raw).trim();
                        if line.is_empty() {
                            continue;
                        }
                        if let Some((_, sec)) = parse_section_header(line)
                            && (sec == "source"
                                || sec.starts_with("source.")
                                || sec == "patch"
                                || sec.starts_with("patch.")
                                || sec == "replace")
                        {
                            return true;
                        }
                        if let Some((k, _)) = line.split_once('=') {
                            let k = k.trim();
                            if k == "paths"
                                || k == "replace-with"
                                || k.ends_with(".replace-with")
                                || k.starts_with("source.")
                                || k.starts_with("patch.")
                            {
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

/// Parse `[[package]]` entries from `Cargo.lock`. Returns `name -> (all_entries_pinned, checksums)`.
fn parse_cargo_lock_packages(lock: &str) -> BTreeMap<String, (bool, BTreeSet<String>)> {
    let mut out: BTreeMap<String, (bool, BTreeSet<String>)> = BTreeMap::new();
    let mut in_pkg = false;
    let mut name: Option<String> = None;
    let mut source: Option<String> = None;
    let mut checksum: Option<String> = None;

    let flush = |out: &mut BTreeMap<String, (bool, BTreeSet<String>)>,
                 name: &mut Option<String>,
                 source: &mut Option<String>,
                 checksum: &mut Option<String>| {
        if let Some(n) = name.take() {
            let pinned = is_lock_entry_pinned(source.as_deref(), checksum.as_deref());
            let cs = checksum.take();
            let entry = out.entry(n).or_insert_with(|| (true, BTreeSet::new()));
            entry.0 &= pinned;
            if let Some(c) = cs {
                entry.1.insert(c);
            }
        }
        *source = None;
        *checksum = None;
    };

    for raw in lock.lines() {
        let line = strip_toml_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if let Some((is_array, sec)) = parse_section_header(line) {
            if in_pkg {
                flush(&mut out, &mut name, &mut source, &mut checksum);
            }
            in_pkg = is_array && sec == "package";
            continue;
        }
        if !in_pkg {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "name" => name = parse_toml_string(v),
                "source" => source = parse_toml_string(v),
                "checksum" => checksum = parse_toml_string(v),
                _ => {}
            }
        }
    }
    if in_pkg {
        flush(&mut out, &mut name, &mut source, &mut checksum);
    }
    out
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
    if src.starts_with("git+")
        && let Some((_, frag)) = src.rsplit_once('#')
    {
        return (frag.len() == 40 || frag.len() == 64) && is_hex(frag);
    }
    false
}

fn parse_package_name(toml: &str) -> Option<String> {
    parse_package_string(toml, "name")
}

fn collect_patch_replace_names(toml: &str, excluded: &mut BTreeSet<String>) {
    let mut active_sec: Option<String> = None;
    for raw in toml.lines() {
        let line = strip_toml_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if let Some((_, sec)) = parse_section_header(line) {
            let is_override = sec == "replace"
                || sec == "patch"
                || sec.starts_with("patch.")
                || sec.starts_with("replace.");
            if is_override {
                active_sec = Some(sec.to_owned());
                let parts: Vec<&str> = sec.split('.').collect();
                if parts.first() == Some(&"patch") && parts.len() >= 3 {
                    let k = parts[2].trim_matches(['"', '\'']);
                    if !k.is_empty() {
                        excluded.insert(k.to_owned());
                    }
                }
            } else {
                active_sec = None;
            }
            continue;
        }
        let Some(ref sec) = active_sec else {
            continue;
        };
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim().trim_matches(['"', '\'']);
            if sec == "replace" {
                let pkg = k.split(':').next().unwrap_or(k);
                if !pkg.is_empty() {
                    excluded.insert(pkg.to_owned());
                }
            } else if k == "package" {
                if let Some(pkg) = parse_toml_string(v) {
                    excluded.insert(pkg);
                }
            } else if !k.is_empty() {
                excluded.insert(k.to_owned());
                if let Some(pkg) = inline_table_string(v, "package") {
                    excluded.insert(pkg);
                }
            }
        }
    }
}

fn extract_quoted_strings(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let q = bytes[i];
        if q == b'"' || q == b'\'' {
            let start = i + 1;
            i += 1;
            while i < bytes.len() && bytes[i] != q {
                if bytes[i] == b'\\' && q == b'"' {
                    i += 1;
                }
                i += 1;
            }
            if i < bytes.len() {
                out.push(s[start..i].to_owned());
            }
        }
        i += 1;
    }
    out
}

#[derive(Debug, Clone, Default)]
struct DepDecl {
    alias: String,
    package: Option<String>,
    is_path: bool,
    workspace: bool,
}

fn is_dep_section(sec: &str) -> bool {
    matches!(
        sec,
        "dependencies" | "dev-dependencies" | "build-dependencies"
    ) || sec.ends_with(".dependencies")
        || sec.ends_with(".dev-dependencies")
        || sec.ends_with(".build-dependencies")
}

fn dep_subtable_alias(sec: &str) -> Option<&str> {
    for marker in ["dependencies.", "dev-dependencies.", "build-dependencies."] {
        if let Some(rest) = sec.strip_prefix(marker)
            && !rest.contains('.')
            && !rest.is_empty()
        {
            return Some(rest.trim_matches(['"', '\'']));
        }
        let dotted = format!(".{marker}");
        if let Some((_, rest)) = sec.rsplit_once(&dotted)
            && !rest.contains('.')
            && !rest.is_empty()
        {
            return Some(rest.trim_matches(['"', '\'']));
        }
    }
    None
}

fn parse_workspace_dependencies(ws_toml: &str) -> BTreeMap<String, DepDecl> {
    let mut out: BTreeMap<String, DepDecl> = BTreeMap::new();
    let mut in_ws_deps = false;
    let mut sub_alias: Option<String> = None;
    for raw in ws_toml.lines() {
        let line = strip_toml_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if let Some((is_array, sec)) = parse_section_header(line) {
            in_ws_deps = !is_array && sec == "workspace.dependencies";
            sub_alias = if !is_array {
                sec.strip_prefix("workspace.dependencies.")
                    .filter(|s| !s.contains('.') && !s.is_empty())
                    .map(|s| s.trim_matches(['"', '\'']).to_owned())
            } else {
                None
            };
            if let Some(ref a) = sub_alias {
                out.entry(a.clone()).or_insert_with(|| DepDecl {
                    alias: a.clone(),
                    ..DepDecl::default()
                });
            }
            continue;
        }
        if let Some(ref a) = sub_alias {
            if let Some((k, v)) = line.split_once('=') {
                let d = out.get_mut(a).unwrap();
                match k.trim() {
                    "path" => d.is_path = true,
                    "package" => d.package = parse_toml_string(v),
                    _ => {}
                }
            }
            continue;
        }
        if !in_ws_deps {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim();
            if let Some((alias, field)) = k.split_once('.') {
                let alias = alias.trim().trim_matches(['"', '\'']).to_owned();
                let d = out.entry(alias.clone()).or_insert_with(|| DepDecl {
                    alias,
                    ..DepDecl::default()
                });
                match field.trim() {
                    "path" => d.is_path = true,
                    "package" => d.package = parse_toml_string(v),
                    _ => {}
                }
            } else {
                let alias = k.trim_matches(['"', '\'']).to_owned();
                let d = parse_dep_value(&alias, v);
                out.insert(alias, d);
            }
        }
    }
    out
}

fn parse_crate_dependencies(toml: &str) -> Vec<DepDecl> {
    let mut map: BTreeMap<String, DepDecl> = BTreeMap::new();
    let mut in_deps = false;
    let mut sub_alias: Option<String> = None;
    for raw in toml.lines() {
        let line = strip_toml_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if let Some((is_array, sec)) = parse_section_header(line) {
            if !is_array && sec != "workspace.dependencies" && is_dep_section(sec) {
                in_deps = true;
                sub_alias = None;
            } else if !is_array
                && !sec.starts_with("workspace.dependencies.")
                && let Some(alias) = dep_subtable_alias(sec)
            {
                in_deps = false;
                sub_alias = Some(alias.to_owned());
                map.entry(alias.to_owned()).or_insert_with(|| DepDecl {
                    alias: alias.to_owned(),
                    ..DepDecl::default()
                });
            } else {
                in_deps = false;
                sub_alias = None;
            }
            continue;
        }
        if let Some(ref a) = sub_alias {
            if let Some((k, v)) = line.split_once('=') {
                let d = map.get_mut(a).unwrap();
                match k.trim() {
                    "path" => d.is_path = true,
                    "workspace" if v.trim() == "true" => d.workspace = true,
                    "package" => d.package = parse_toml_string(v),
                    _ => {}
                }
            }
            continue;
        }
        if !in_deps {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim();
            if let Some((alias, field)) = k.split_once('.') {
                let alias = alias.trim().trim_matches(['"', '\'']).to_owned();
                let d = map.entry(alias.clone()).or_insert_with(|| DepDecl {
                    alias,
                    ..DepDecl::default()
                });
                match field.trim() {
                    "path" => d.is_path = true,
                    "workspace" if v.trim() == "true" => d.workspace = true,
                    "package" => d.package = parse_toml_string(v),
                    _ => {}
                }
            } else {
                let alias = k.trim_matches(['"', '\'']).to_owned();
                let parsed = parse_dep_value(&alias, v);
                map.entry(alias)
                    .and_modify(|existing| {
                        existing.is_path |= parsed.is_path;
                        existing.workspace |= parsed.workspace;
                        if parsed.package.is_some() {
                            existing.package = parsed.package.clone();
                        }
                    })
                    .or_insert(parsed);
            }
        }
    }
    map.into_values().collect()
}

fn parse_dep_value(alias: &str, val: &str) -> DepDecl {
    let v = val.trim();
    let mut d = DepDecl {
        alias: alias.to_owned(),
        ..DepDecl::default()
    };
    if v.starts_with('{') {
        if inline_table_has_key(v, "path") {
            d.is_path = true;
        }
        if inline_table_bool(v, "workspace") == Some(true) {
            d.workspace = true;
        }
        d.package = inline_table_string(v, "package");
    }
    d
}

fn inline_table_pairs(v: &str) -> Vec<(&str, &str)> {
    let inner = v
        .trim()
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or("");
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut depth = 0usize;
    for (i, ch) in inner.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '[' | '{' if !in_single && !in_double => depth += 1,
            ']' | '}' if !in_single && !in_double => depth = depth.saturating_sub(1),
            ',' if !in_single && !in_double && depth == 0 => {
                if let Some((k, val)) = inner[start..i].split_once('=') {
                    out.push((k.trim(), val.trim()));
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    if let Some((k, val)) = inner[start..].split_once('=') {
        out.push((k.trim(), val.trim()));
    }
    out
}

fn inline_table_has_key(v: &str, key: &str) -> bool {
    inline_table_pairs(v).into_iter().any(|(k, _)| k == key)
}

fn inline_table_bool(v: &str, key: &str) -> Option<bool> {
    inline_table_pairs(v)
        .into_iter()
        .find(|(k, _)| *k == key)
        .and_then(|(_, val)| match val {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        })
}

fn inline_table_string(v: &str, key: &str) -> Option<String> {
    inline_table_pairs(v)
        .into_iter()
        .find(|(k, _)| *k == key)
        .and_then(|(_, val)| parse_toml_string(val))
}

/// Resolve an external macro/attribute string literal argument relative to `file_path` or
/// `crate_dir` and return the confined relative path if that file or directory exists under
/// `root` (S7 bullet 3 / S9).
pub fn resolve_arg_path_in_root(
    root: &Path,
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
    cands
        .into_iter()
        .flatten()
        .find(|rel| path_exists_confined(root, rel))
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

/// Like `resolve_from_dir`, but allows resolving back to root `""` (e.g. `..` from `inner/`).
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
    let segs: Vec<&str> = rel.split('/').collect();
    for (idx, seg) in segs.iter().enumerate() {
        cur.push(seg);
        let Ok(meta) = std::fs::symlink_metadata(&cur) else {
            return false;
        };
        let is_last = idx + 1 == segs.len();
        if is_last {
            return true;
        }
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return false;
        }
    }
    false
}

fn dir_exists_confined(root: &Path, rel: &str) -> bool {
    if rel.is_empty() {
        return true;
    }
    if !is_safe_rel(rel) {
        return false;
    }
    let mut cur = root.to_path_buf();
    for seg in rel.split('/') {
        cur.push(seg);
        let Ok(meta) = std::fs::symlink_metadata(&cur) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return false;
        }
    }
    true
}

/// S4 / R12: True only when `root` holds a `Cargo.toml` enclosing `file_path` whose edition is
/// 2021 or later for EVERY target that can compile `file_path`, reading `edition.workspace` ONLY
/// from the governing workspace (R12).
pub fn crate_edition_at_least_2021(file_path: &str, root: Option<&Path>, budget: &Budget) -> bool {
    let Some(root) = root else {
        return false;
    };
    let Some(crate_dir) = find_enclosing_crate_dir(root, file_path, budget) else {
        return false;
    };
    let cargo_rel = join_rel(&crate_dir, "Cargo.toml");
    let Ok(bytes) = read_confined(root, &cargo_rel, budget.max_file_bytes) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return false;
    };
    let ws_edition = || -> Option<u32> {
        let ws_dir = match find_governing_workspace(root, &crate_dir, text, budget) {
            GoverningWorkspace::Found(w) => w,
            GoverningWorkspace::Undecidable => return None,
        };
        let ws_rel = join_rel(&ws_dir, "Cargo.toml");
        let wb = read_confined(root, &ws_rel, budget.max_file_bytes).ok()?;
        let wt = std::str::from_utf8(&wb).ok()?;
        parse_section_edition(wt, "workspace.package").and_then(|e| match e {
            EditionSpec::Year(y) => Some(y),
            _ => None,
        })
    };

    let pkg_edition = match parse_section_edition(text, "package") {
        Some(EditionSpec::Year(y)) => y,
        Some(EditionSpec::Workspace) => match ws_edition() {
            Some(y) => y,
            None => return false,
        },
        Some(EditionSpec::Invalid) => return false,
        None => 2015,
    };

    let rel_in_crate = if crate_dir.is_empty() {
        file_path
    } else {
        file_path
            .strip_prefix(&format!("{crate_dir}/"))
            .unwrap_or(file_path)
    };

    let mut oldest = pkg_edition;
    for target in parse_cargo_targets(text) {
        if !target_applies_to_file(&target, rel_in_crate) {
            continue;
        }
        if let Some(ed) = target.edition {
            let year = match ed {
                EditionSpec::Year(y) => y,
                EditionSpec::Workspace => match ws_edition() {
                    Some(y) => y,
                    None => return false,
                },
                EditionSpec::Invalid => return false,
            };
            oldest = oldest.min(year);
        }
    }
    oldest >= 2021
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditionSpec {
    Year(u32),
    Workspace,
    Invalid,
}

#[derive(Debug, Clone)]
struct CargoTarget {
    kind: String,
    path: Option<String>,
    edition: Option<EditionSpec>,
}

fn parse_edition_value(k: &str, v: &str) -> Option<EditionSpec> {
    let k = k.trim();
    let v = v.trim();
    if k == "edition.workspace" {
        return Some(if v == "true" {
            EditionSpec::Workspace
        } else {
            EditionSpec::Invalid
        });
    }
    if k == "edition" {
        if v.starts_with('{') {
            return Some(if inline_table_bool(v, "workspace") == Some(true) {
                EditionSpec::Workspace
            } else {
                EditionSpec::Invalid
            });
        }
        return Some(
            match parse_toml_string(v).and_then(|s| s.parse::<u32>().ok()) {
                Some(y) => EditionSpec::Year(y),
                None => EditionSpec::Invalid,
            },
        );
    }
    None
}

fn parse_section_edition(toml: &str, section: &str) -> Option<EditionSpec> {
    let mut active = false;
    for raw in toml.lines() {
        let line = strip_toml_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if let Some((is_array, sec)) = parse_section_header(line) {
            active = !is_array && sec == section;
            continue;
        }
        if !active {
            continue;
        }
        if let Some((k, v)) = line.split_once('=')
            && let Some(spec) = parse_edition_value(k, v)
        {
            return Some(spec);
        }
    }
    None
}

fn parse_cargo_targets(toml: &str) -> Vec<CargoTarget> {
    let mut out: Vec<CargoTarget> = Vec::new();
    let mut cur: Option<CargoTarget> = None;
    for raw in toml.lines() {
        let line = strip_toml_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if let Some((_, sec)) = parse_section_header(line) {
            if let Some(t) = cur.take() {
                out.push(t);
            }
            if matches!(sec, "lib" | "bin" | "test" | "example" | "bench") {
                cur = Some(CargoTarget {
                    kind: sec.to_owned(),
                    path: None,
                    edition: None,
                });
            }
            continue;
        }
        if let Some(ref mut t) = cur
            && let Some((k, v)) = line.split_once('=')
        {
            let k = k.trim();
            if k == "path" {
                t.path = parse_toml_string(v);
            } else if let Some(spec) = parse_edition_value(k, v) {
                t.edition = Some(spec);
            }
        }
    }
    if let Some(t) = cur {
        out.push(t);
    }
    out
}

fn target_applies_to_file(target: &CargoTarget, rel_in_crate: &str) -> bool {
    if let Some(ref tp) = target.path {
        let norm_tp = tp.trim_start_matches("./");
        if norm_tp == rel_in_crate {
            return true;
        }
        if let Some((dir, _)) = norm_tp.rsplit_once('/')
            && !dir.is_empty()
            && rel_in_crate.starts_with(&format!("{dir}/"))
        {
            return true;
        }
    }
    match target.kind.as_str() {
        "lib" | "bin" => rel_in_crate.starts_with("src/") || !rel_in_crate.contains('/'),
        "test" => rel_in_crate.starts_with("tests/"),
        "example" => rel_in_crate.starts_with("examples/"),
        "bench" => rel_in_crate.starts_with("benches/"),
        _ => true,
    }
}
