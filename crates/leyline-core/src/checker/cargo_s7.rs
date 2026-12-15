//! S7 (tightened) and S4 Cargo/workspace resolution helpers:
//! - Workspace-wide Rust `macro_rules!` and proc-macro collection (fails closed on any incomplete
//!   scan, including oversized files, symlinks, walk caps, or parse failures; no fanout cap).
//! - Governing `Cargo.toml` / workspace `Cargo.toml` / `Cargo.lock` / `.cargo/config*` pinning
//!   analysis so only truly pinned registry (with 64-hex checksum) or full-commit git dependencies
//!   count as external.
//! - S4 edition resolution across `[package]`, `[workspace.package]`, and target sections
//!   (`[lib]`, `[[bin]]`, `[[test]]`, `[[example]]`, `[[bench]]`), returning the oldest edition
//!   that can compile a file.

use super::diff::Deadline;
use super::scope::{Budget, Lang, is_safe_rel, lang_of, read_confined};
use super::source;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Information about a workspace-defined macro (`macro_rules!` or `#[proc_macro*]`).
#[derive(Debug, Clone, Default)]
pub struct WorkspaceMacroInfo {
    /// True if any workspace definition of this name has a route (`include*`, `#[path]`,
    /// fragment attribute, or fragment macro).
    pub has_route: bool,
    /// True if any workspace definition of this name is a proc-macro.
    pub is_proc_macro: bool,
}

/// Workspace-wide macro index collected across the parent tree and touched post-images (S7).
#[derive(Debug, Default)]
pub struct WorkspaceMacros {
    pub defs: BTreeMap<String, WorkspaceMacroInfo>,
    /// True whenever the workspace scan could not read every `.rs` file (size cap, walk cap,
    /// byte cap, symlink, unreadable file, non-UTF-8, parse failure, or deadline). When true,
    /// every macro invocation on an added line (including stdlib-named macros) fails closed with
    /// `macro_unverified`.
    pub incomplete: bool,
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
        let mut record_facts = |facts: &source::RustFacts| {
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
                Some(facts) => record_facts(&facts),
                None => out.incomplete = true,
            }
        }

        let Some(root_path) = root else {
            return out;
        };

        let mut walked = 0usize;
        let mut scanned_bytes = 0usize;
        let walker = ignore::WalkBuilder::new(root_path)
            .require_git(false)
            .follow_links(false)
            .filter_entry(|e| !super::is_ignored_walk_dir(e))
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
            if walked > budget.max_walk_files || (walked.is_multiple_of(256) && deadline.expired())
            {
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
            // Fast pre-filter: a Rust file cannot define `macro_rules!` or `#[proc_macro*]`
            // without containing the literal identifier substring `macro_rules` or `proc_macro`.
            if !text.contains("macro_rules") && !text.contains("proc_macro") {
                continue;
            }
            match source::rust_facts(text) {
                Some(facts) => record_facts(&facts),
                None => out.incomplete = true,
            }
        }
        out
    }
}

/// Pinned external crate resolution for one Rust file's enclosing crate (S7 bullet 2).
#[derive(Debug, Default, Clone)]
pub struct CratePinInfo {
    /// Directory of the enclosing crate relative to `--root` (`""` for the root crate).
    pub crate_dir: String,
    /// Normalized Rust crate identifiers (`-` replaced by `_`) proven to be truly pinned external
    /// dependencies in the governing `Cargo.lock` (registry with checksum or full-commit git),
    /// with no path dep, no workspace member, no `[patch]`/`[replace]`, no `.cargo/config*`
    /// source replacement, and no touched files under that dependency's source directory.
    pub pinned_external_crates: BTreeSet<String>,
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
                pinned_external_crates: BTreeSet::new(),
            };
        };
        let Ok(crate_toml) = std::str::from_utf8(&crate_bytes) else {
            return CratePinInfo {
                crate_dir,
                pinned_external_crates: BTreeSet::new(),
            };
        };

        // Locate the governing workspace root (enclosing `Cargo.toml` with `[workspace]`, if any).
        let ws_dir = find_workspace_dir(root, &crate_dir, crate_toml, budget)
            .unwrap_or_else(|| crate_dir.clone());
        let ws_toml: Option<String> = if ws_dir == crate_dir {
            Some(crate_toml.to_owned())
        } else {
            let rel = join_rel(&ws_dir, "Cargo.toml");
            read_confined(root, &rel, budget.max_file_bytes)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
        };

        // S7 bullet 2: if the parent has any source replacement in `.cargo/config*`,
        // treat all dependencies as workspace code (fail closed).
        if has_cargo_source_replacement(root, &crate_dir, &ws_dir, budget) {
            return CratePinInfo {
                crate_dir,
                pinned_external_crates: BTreeSet::new(),
            };
        }

        // Read the governing `Cargo.lock` (workspace root first, else crate dir).
        let lock_rel = join_rel(&ws_dir, "Cargo.lock");
        let lock_bytes = read_confined(root, &lock_rel, budget.max_file_bytes).or_else(|_| {
            if ws_dir != crate_dir {
                read_confined(
                    root,
                    &join_rel(&crate_dir, "Cargo.lock"),
                    budget.max_file_bytes,
                )
            } else {
                Err(super::scope::ReadError::Missing)
            }
        });
        let Ok(lock_bytes) = lock_bytes else {
            return CratePinInfo {
                crate_dir,
                pinned_external_crates: BTreeSet::new(),
            };
        };
        let Ok(lock_text) = std::str::from_utf8(&lock_bytes) else {
            return CratePinInfo {
                crate_dir,
                pinned_external_crates: BTreeSet::new(),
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
            collect_workspace_member_names(root, &ws_dir, wt, budget, &mut excluded_pkgs);
        }
        collect_patch_replace_names(crate_toml, &mut excluded_pkgs);

        // Any package whose `Cargo.toml` encloses a file touched in the diff is workspace code.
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
                    None => continue, // Workspace dep unresolved -> fail closed.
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
            if lock_pkgs.get(&pkg_name).copied() == Some(true) {
                pinned.insert(norm_alias);
            }
        }

        CratePinInfo {
            crate_dir,
            pinned_external_crates: pinned,
        }
    }
}

fn join_rel(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_owned()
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

fn find_workspace_dir(
    root: &Path,
    crate_dir: &str,
    crate_toml: &str,
    budget: &Budget,
) -> Option<String> {
    if has_workspace_section(crate_toml) {
        return Some(crate_dir.to_owned());
    }
    if crate_dir.is_empty() {
        return None;
    }
    let comps: Vec<&str> = crate_dir.split('/').collect();
    for depth in (0..comps.len()).rev() {
        let dir = if depth == 0 {
            String::new()
        } else {
            comps[..depth].join("/")
        };
        let rel = join_rel(&dir, "Cargo.toml");
        if let Ok(bytes) = read_confined(root, &rel, budget.max_file_bytes)
            && let Ok(text) = std::str::from_utf8(&bytes)
            && has_workspace_section(text)
        {
            return Some(dir);
        }
    }
    None
}

/// True when `.cargo/config` or `.cargo/config.toml` at `root` or along `ws_dir`..=`crate_dir`
/// declares a source replacement, `[patch.*]`, or `[replace]`, or exists but cannot be read.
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
                Err(_) => return true, // symlink / unreadable / too large -> fail closed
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
                            if k == "replace-with"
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

/// Parse `[[package]]` entries from `Cargo.lock`. Returns `name -> all_entries_pinned`.
fn parse_cargo_lock_packages(lock: &str) -> BTreeMap<String, bool> {
    let mut out: BTreeMap<String, bool> = BTreeMap::new();
    let mut in_pkg = false;
    let mut name: Option<String> = None;
    let mut source: Option<String> = None;
    let mut checksum: Option<String> = None;

    let flush = |out: &mut BTreeMap<String, bool>,
                 name: &mut Option<String>,
                 source: &mut Option<String>,
                 checksum: &mut Option<String>| {
        if let Some(n) = name.take() {
            let pinned = is_lock_entry_pinned(source.as_deref(), checksum.as_deref());
            out.entry(n)
                .and_modify(|all| *all &= pinned)
                .or_insert(pinned);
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

/// S7 bullet 2: a Cargo.lock entry counts as external ONLY when it has:
/// - `source = "registry+..."` AND a 64-hex (SHA-256) checksum, OR
/// - `source = "git+...#<full commit id>"` (40-hex SHA-1 or 64-hex SHA-256).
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
            && k.trim() == "name"
        {
            return parse_toml_string(v);
        }
    }
    None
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
                // Handle `[patch.crates-io.serde_json]` subtable header form.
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
                // Format: `"foo:0.1.0" = { ... }`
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

fn collect_workspace_member_names(
    root: &Path,
    ws_dir: &str,
    ws_toml: &str,
    budget: &Budget,
    excluded: &mut BTreeSet<String>,
) {
    let mut in_ws = false;
    let mut in_members = false;
    let mut members_buf = String::new();
    for raw in ws_toml.lines() {
        let line = strip_toml_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if let Some((is_array, sec)) = parse_section_header(line) {
            in_ws = !is_array && sec == "workspace";
            in_members = false;
            continue;
        }
        if !in_ws {
            continue;
        }
        if !in_members {
            if let Some((k, v)) = line.split_once('=')
                && k.trim() == "members"
            {
                members_buf.push_str(v);
                if !v.contains(']') {
                    in_members = true;
                }
            }
        } else {
            members_buf.push(' ');
            members_buf.push_str(line);
            if line.contains(']') {
                in_members = false;
            }
        }
    }
    for m in extract_quoted_strings(&members_buf) {
        if m.contains('*') || m.contains('?') {
            continue;
        }
        let mdir = join_rel(ws_dir, m.trim_matches('/'));
        let rel = join_rel(&mdir, "Cargo.toml");
        if let Ok(b) = read_confined(root, &rel, budget.max_file_bytes)
            && let Ok(t) = std::str::from_utf8(&b)
            && let Some(name) = parse_package_name(t)
        {
            excluded.insert(name);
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

/// If `sec` is a per-dependency subtable like `dependencies.serde_json` or
/// `target.'cfg(unix)'.dependencies.foo`, return the dependency alias.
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

fn resolve_from_dir(dir: &str, target: &str) -> Option<String> {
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

/// True when `rel` exists under `root` (as a regular file, directory, or symlink) without
/// following any intermediate symlinks out of `root`.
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

/// S4: True only when `root` holds a `Cargo.toml` enclosing `file_path` whose edition is 2021
/// or later for EVERY target that can compile `file_path` (`[package]`, `[workspace.package]`,
/// `[lib]`, `[[bin]]`, `[[test]]`, `[[example]]`, `[[bench]]`), using the oldest applicable
/// edition. Fails closed (`false`) whenever no root, no Cargo.toml, or any applicable edition
/// is < 2021.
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
        let ws_dir = find_workspace_dir(root, &crate_dir, text, budget)?;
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
        // Cargo.toml with `[package]` and no `edition` defaults to edition 2015.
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
        // If target has a custom root file inside a subdirectory (e.g. `custom/lib.rs`),
        // any file under `custom/` can be a submodule of that target.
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
