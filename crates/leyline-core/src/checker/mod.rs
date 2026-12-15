//! `leyline taint --diff` and `leyline flow --diff`: score one unified diff on the shared
//! checker contract (see [`contract`]).
//!
//! The checkout under `--root` is the parent. The diff's touched Rust and Python files and
//! their direct neighbours ([`scope`]) are copied into a private scratch tree twice, once as
//! they are and once with the diff applied in memory, and each tree is indexed on its own.
//! `--root` is only read, never written, and no symlink is followed out of it.
//!
//! - `taint` flags a new quarantine (a touched file that no longer parses) or a new tainted
//!   edge: a call from a symbol to a sink-class callee (a name containing `exec`, `write`,
//!   `apply`, `delete` or `send`) when that symbol makes no guard-class call (`verify`, `check`,
//!   `validate`, `guard`, `redact`, `auth`). The word lists are the ones `@aspect` already uses
//!   for its taint tags.
//! - `flow` flags a new quarantine or a new tainted flow: a resolved call from an unguarded
//!   symbol to a symbol that has a tainted edge, one hop through the neighbours.
//!
//! No code is exempt as test code: a new edge or flow in test code is a soft unknown
//! (`test_path_hit`), never clear. The diff grammar is scry PR 7's strict section grammar
//! (rule A, [`diff`]), cross-checked read-only against `git apply --numstat` (rule B,
//! [`git_check`]). Coverage comes before clear: every touched code file must be parsed without
//! anomaly, applied, and indexed on both sides, `--root` must be the parent (blob ids), and code
//! arriving by another route (`#[path]`, `include!`, Cargo.toml targets, build scripts, Python
//! encodings) is unknown with a reason. A flag outranks unknown.

pub mod contract;
pub mod diff;
pub mod fsx;
pub mod git_check;
pub mod scope;
pub mod source;

use crate::Engine;
use contract::{CheckReport, Finding, FindingSink};
use diff::{Deadline, FileDiff, Limits, Transfer, apply_forward, parse_unified_diff};
use scope::{Budget, Lang, ReadError, is_safe_rel, is_test_path, lang_of, read_confined};
use source::{IncludeKind, PyProcessSink, RustFacts, TestRegion};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Which comparison a check runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckerKind {
    Taint,
    Flow,
}

impl CheckerKind {
    pub fn name(self) -> &'static str {
        match self {
            CheckerKind::Taint => "leyline-taint",
            CheckerKind::Flow => "leyline-flow",
        }
    }
}

/// Caps and the scratch location for one check.
#[derive(Debug, Clone)]
pub struct CheckOptions {
    pub limits: Limits,
    pub budget: Budget,
    /// Directory under which a private scratch tree is created and removed again. Never the
    /// checkout itself.
    pub scratch_base: PathBuf,
}

impl CheckOptions {
    pub fn new(scratch_base: PathBuf) -> Self {
        CheckOptions {
            limits: Limits::default(),
            budget: Budget::default(),
            scratch_base,
        }
    }
}

/// Score `diff` against the checkout at `root`. Never panics: a panic inside the check becomes
/// `unknown`.
pub fn check_diff(kind: CheckerKind, diff: &str, root: &Path, opts: &CheckOptions) -> CheckReport {
    let started = Instant::now();
    let mut sink = FindingSink::new();
    let mut git_version = None;
    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut inner = FindingSink::new();
        let mut version = None;
        check_inner(kind, diff, root, opts, &mut inner, &mut version);
        (inner, version)
    }));
    match run {
        Ok((inner, version)) => {
            sink = inner;
            git_version = version;
        }
        Err(_) => sink.push(Finding::abstain(
            "",
            0,
            "internal_error",
            "the check stopped unexpectedly; not judged",
        )),
    }
    let mut report = sink.into_report(kind.name());
    report.git_version = git_version;
    report.timing_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    report
}

/// Score raw diff bytes: input that is not UTF-8 is `unknown`, never `clear`.
pub fn check_diff_bytes(
    kind: CheckerKind,
    diff: &[u8],
    root: &Path,
    opts: &CheckOptions,
) -> CheckReport {
    if diff.len() > opts.limits.max_input_bytes {
        return abstain_report(
            kind,
            "input_too_large",
            "diff exceeds the input size cap; not judged",
        );
    }
    match std::str::from_utf8(diff) {
        Ok(text) => check_diff(kind, text, root, opts),
        Err(_) => abstain_report(kind, "diff_not_utf8", "diff is not UTF-8; not judged"),
    }
}

fn abstain_report(kind: CheckerKind, rule: &str, message: &str) -> CheckReport {
    let mut sink = FindingSink::new();
    sink.push(Finding::abstain("", 0, rule, message));
    sink.into_report(kind.name())
}

/// One touched code file: where it was, where it goes, and its two images.
struct Touched {
    old_path: Option<String>,
    new_path: Option<String>,
    transfer: Option<Transfer>,
    pre: Option<String>,
    post: Option<String>,
    /// The added and context lines of each hunk, with their line numbers in the new image.
    hunks: Vec<Vec<(usize, String)>>,
}

fn check_inner(
    kind: CheckerKind,
    diff: &str,
    root: &Path,
    opts: &CheckOptions,
    sink: &mut FindingSink,
    git_version: &mut Option<String>,
) {
    let limits = &opts.limits;
    let budget = &opts.budget;
    let deadline = Deadline::start(limits);
    let parsed = match parse_unified_diff(diff, limits, &deadline) {
        Ok(p) => p,
        Err(a) => {
            sink.push(Finding::abstain("", a.line(), a.rule(), a.message()));
            return;
        }
    };
    // Rule B: git must read the diff exactly as the parser did (read-only `git apply
    // --numstat -z`). A refusal or disagreement is unknown; a missing git is only advisory.
    sink.extend(git_check::cross_check(diff, &parsed, limits.git, &deadline));
    *git_version = git_check::git_version(limits.git, &deadline);

    // Rule A: structure outside any section could hide a line.
    if let Some(a) = parsed.stray.first() {
        sink.push(Finding::abstain("", a.line(), a.rule(), a.message()));
    }

    // Collect code directories touched by the diff so a non-code file added beside new code in
    // the same diff is also recognised as sitting inside a crate `src` tree or Python package.
    let mut diff_rs_dirs: BTreeSet<String> = BTreeSet::new();
    let mut diff_py_dirs: BTreeSet<String> = BTreeSet::new();
    for f in &parsed.files {
        for n in f.all_names() {
            if !is_safe_rel(n) {
                continue;
            }
            match lang_of(n) {
                Some(Lang::Rust) => {
                    let comps: Vec<&str> = n.split('/').collect();
                    for i in 1..comps.len() {
                        diff_rs_dirs.insert(comps[..i].join("/"));
                    }
                }
                Some(Lang::Python) => {
                    if let Some((dir, _)) = n.rsplit_once('/') {
                        diff_py_dirs.insert(dir.to_owned());
                    }
                }
                None => {}
            }
        }
    }

    let mut sections: Vec<&FileDiff> = Vec::new();
    let mut non_code = 0usize;
    let mut any_code = false;
    for f in &parsed.files {
        let names = f.all_names();
        let label = f.path();
        // Every section is judged by the class of all its names, whatever its mode says.
        let is_code = names.iter().any(|n| lang_of(n).is_some());
        any_code |= is_code;
        // Rule A / T6: a structural anomaly anywhere could hide an added line (this includes
        // `invalid_path` for an empty, `.` or `..` name component).
        if let Some(a) = f.anomalies.iter().find(|a| a.is_structural()) {
            sink.push(Finding::abstain(label, a.line(), a.rule(), a.message()));
            continue;
        }
        // T3: every name in a section is data and must be a confined relative path.
        if names.iter().any(|n| !is_safe_rel(n)) {
            sink.push(Finding::abstain(
                label,
                0,
                "unsafe_path",
                "a file name in the diff is absolute, escapes the root or is not a plain path",
            ));
            continue;
        }
        // D6: a change to a build or startup configuration file (any name of the section) can
        // change what is compiled or imported, from files this check does not read.
        if let Some(line) = build_config_change(f) {
            sink.push(Finding::abstain(
                label,
                line,
                "code_include",
                "a build or startup configuration file changes, so code may be compiled or imported from files this check does not read; not judged",
            ));
            continue;
        }
        if !is_code {
            // Scry round-4 shape 3: a non-code file inside a crate `src` tree or a Python
            // package can be read via `include!`/`include_str!`, build-time codegen, or
            // `pkgutil`/package data loading along a route this check does not trace.
            if names
                .iter()
                .any(|n| is_in_code_tree(n, root, &diff_rs_dirs, &diff_py_dirs))
            {
                sink.push(Finding::abstain(
                    label,
                    first_changed_line(f),
                    "code_reach_unproven",
                    "a non-code file inside a crate src tree or Python package changes, and may be read by include, codegen or package data loading this check does not trace; not judged",
                ));
                continue;
            }
            non_code += 1;
            continue;
        }
        // Rule B: code that arrives in a form the index cannot read is not judged.
        if f.binary {
            sink.push(Finding::abstain(
                label,
                0,
                "binary_patch",
                "a Rust or Python file changes in a binary patch; not judged",
            ));
            continue;
        }
        // No mode is treated as inert: a code name that is not a regular file (a symlink, a
        // submodule, any other type) cannot be indexed, so it is not judged.
        if let Some(&t) = f.mode_types().iter().find(|&&t| t != REGULAR_FILE_TYPE) {
            let (rule, message) = if t == SYMLINK_TYPE {
                (
                    "symlink_entry",
                    "a Rust or Python name is a symlink in the diff; not followed or judged",
                )
            } else {
                (
                    "non_regular_entry",
                    "a Rust or Python name is not a regular file in the diff; not judged",
                )
            };
            sink.push(Finding::abstain(label, 0, rule, message));
            continue;
        }
        // T6: a bare CR inside a code line splits it for some readers (Python) and not others.
        if let Some(l) = f
            .hunks
            .iter()
            .flat_map(|h| h.lines.iter())
            .find(|l| l.text.contains('\r'))
        {
            sink.push(Finding::abstain(
                label,
                l.new_no.max(l.old_no),
                "embedded_carriage_return",
                "a bare carriage return inside a code line could hide code; not judged",
            ));
            continue;
        }
        sections.push(f);
    }
    if sections.is_empty() {
        // Advisories (such as a skipped git cross-check) never stand in for a verdict.
        if !any_code {
            sink.push(Finding::abstain(
                "",
                0,
                "unsupported_language",
                "the diff touches no Rust or Python file",
            ));
        }
        return;
    }
    if non_code > 0 {
        sink.push(Finding::advisory(
            "",
            0,
            "non_code_files_ignored",
            "files that are not Rust or Python were not indexed",
        ));
    }
    if sections.len() > budget.max_touched_files {
        sink.push(Finding::abstain(
            "",
            0,
            "index_budget_exceeded",
            "the diff touches more code files than the index cap; not judged",
        ));
        return;
    }

    // Build both images of every touched file, reading only from --root.
    let mut touched: Vec<Touched> = Vec::new();
    let mut identity_unproven = false;
    for f in sections {
        let label = f.path();
        // A new file's lines sit where the hunk says; a changed file's only when its blob id
        // proves the checkout's copy is the one the diff was made from.
        let mut position_proven = f.old_path.is_none();
        let pre = match f.old_path.as_deref() {
            // A new file must not already exist: `git apply` refuses that, and the parent
            // side would otherwise lose the file it replaces.
            None => match f.new_path.as_deref().map(|n| read_confined(root, n, 0)) {
                Some(Err(ReadError::Missing)) | None => None,
                Some(_) => {
                    sink.push(Finding::abstain(
                        label,
                        0,
                        "patch_does_not_apply",
                        "the diff creates a file that already exists in the checkout; not judged",
                    ));
                    continue;
                }
            },
            Some(old) => match read_confined(root, old, budget.max_file_bytes) {
                Ok(bytes) => {
                    // M3: `--root` is the parent tree, proven by the blob id of each file the
                    // diff's `index` line names.
                    match f.index_old.as_deref() {
                        Some(id) if !blob_id_matches(&bytes, id) => {
                            sink.push(Finding::abstain(
                                label,
                                0,
                                "root_not_parent",
                                "the checkout's file is not the blob the diff's index line names, so --root is not the parent; not judged",
                            ));
                            continue;
                        }
                        Some(_) => position_proven = true,
                        None => identity_unproven = true,
                    }
                    match String::from_utf8(bytes) {
                        Ok(t) => Some(t),
                        Err(_) => {
                            sink.push(Finding::abstain(
                                label,
                                0,
                                "touched_file_unreadable",
                                "a touched file in the checkout is not UTF-8; not judged",
                            ));
                            continue;
                        }
                    }
                }
                Err(ReadError::Missing) => {
                    sink.push(Finding::abstain(
                        label,
                        0,
                        "patch_does_not_apply",
                        "a file the diff changes is missing from the checkout; not judged",
                    ));
                    continue;
                }
                Err(ReadError::TooLarge) => {
                    sink.push(Finding::abstain(
                        label,
                        0,
                        "index_budget_exceeded",
                        "a touched file is larger than the per-file cap; not judged",
                    ));
                    continue;
                }
                Err(ReadError::Refused) => {
                    sink.push(Finding::abstain(
                        label,
                        0,
                        "touched_file_unreadable",
                        "a touched file is a symlink, special file or unreadable; not judged",
                    ));
                    continue;
                }
            },
        };
        let post = match f.new_path.as_deref() {
            None => None,
            Some(_) if f.hunks.is_empty() => Some(pre.clone().unwrap_or_default()),
            Some(_) => match apply_forward(pre.as_deref().unwrap_or(""), f) {
                Some(mut t) => {
                    if !t.is_empty() {
                        t.push('\n');
                    }
                    Some(t)
                }
                None => {
                    sink.push(Finding::abstain(
                        label,
                        f.hunks.first().map_or(0, |h| h.new_start),
                        "patch_does_not_apply",
                        "the diff does not apply to the checkout; not judged",
                    ));
                    continue;
                }
            },
        };
        if post
            .as_ref()
            .is_some_and(|p| p.len() > budget.max_file_bytes)
        {
            sink.push(Finding::abstain(
                label,
                0,
                "index_budget_exceeded",
                "a touched file is larger than the per-file cap after the change; not judged",
            ));
            continue;
        }
        // D4: Python must read the source as the index does.
        let py_issue = [
            (f.old_path.as_deref(), pre.as_deref()),
            (f.new_path.as_deref(), post.as_deref()),
        ]
        .into_iter()
        .filter_map(|(p, t)| Some((p?, t?)))
        .filter(|(p, _)| lang_of(p) == Some(Lang::Python))
        .find_map(|(_, t)| source::python_problem(t));
        if let Some((rule, line)) = py_issue {
            sink.push(Finding::abstain(label, line, rule, python_message(rule)));
            continue;
        }
        // D7: where a hunk lands is not proven, a cookie on any of its lines could be on line
        // 1 or 2 of the file the applier writes.
        if !position_proven
            && f.all_names()
                .iter()
                .any(|n| lang_of(n) == Some(Lang::Python))
            && let Some(l) = f.hunks.iter().flat_map(|h| h.lines.iter()).find(|l| {
                source::cookie_in_line(&l.text).is_some_and(|c| source::cookie_is_foreign(&c))
            })
        {
            sink.push(Finding::abstain(
                label,
                l.new_no.max(l.old_no),
                "python_source_encoding",
                "a hunk whose position is not proven carries a coding cookie Python could read as the file's encoding; not judged",
            ));
            continue;
        }
        touched.push(Touched {
            old_path: f.old_path.clone(),
            new_path: f.new_path.clone(),
            transfer: f.transfer,
            pre,
            post,
            hunks: f
                .hunks
                .iter()
                .map(|h| {
                    h.lines
                        .iter()
                        .filter(|l| l.kind != diff::LineKind::Removed)
                        .map(|l| (l.new_no, l.text.clone()))
                        .collect()
                })
                .collect(),
        });
    }
    if identity_unproven {
        sink.push(Finding::advisory(
            "",
            0,
            "root_identity_unproven",
            "a changed file has no index line, so --root is assumed, not proven, to be the parent",
        ));
    }
    if touched.is_empty() {
        return;
    }
    // Two sections naming the same file on one side would make one image overwrite the other.
    for side in [
        touched
            .iter()
            .filter_map(|t| t.old_path.as_ref())
            .collect::<Vec<_>>(),
        touched
            .iter()
            .filter_map(|t| t.new_path.as_ref())
            .collect::<Vec<_>>(),
    ] {
        let mut seen = BTreeSet::new();
        if let Some(dup) = side.into_iter().find(|p| !seen.insert(*p)) {
            sink.push(Finding::abstain(
                dup,
                0,
                "header_conflict",
                "two diff sections name the same file; not judged",
            ));
            return;
        }
    }

    // Neighbours one hop away, read from --root.
    let touched_paths: BTreeSet<String> = touched
        .iter()
        .flat_map(|t| [t.old_path.clone(), t.new_path.clone()])
        .flatten()
        .collect();
    let mut texts: Vec<(String, String)> = Vec::new();
    for t in &touched {
        if let (Some(p), Some(x)) = (&t.old_path, &t.pre) {
            texts.push((p.clone(), x.clone()));
        }
        if let (Some(p), Some(x)) = (&t.new_path, &t.post) {
            texts.push((p.clone(), x.clone()));
        }
    }
    let neighbours = match scope::find_neighbours(root, &touched_paths, &texts, budget, &deadline) {
        Ok(n) => n,
        Err(f) => {
            sink.push(f);
            return;
        }
    };
    drop(texts);
    if neighbours.ambiguous > 0 {
        sink.push(Finding::advisory(
            "",
            0,
            "neighbour_names_ambiguous",
            "some names are defined or used in too many files to pick neighbours by",
        ));
    }
    if neighbours.skipped > 0 {
        let message = "some .rs or .py entries under the root are symlinks or unreadable and were not scanned";
        sink.push(match kind {
            // A caller or callee the walk never saw: the flow verdict cannot be clear.
            CheckerKind::Flow => Finding::abstain("", 0, "source_files_skipped", message),
            CheckerKind::Taint => Finding::advisory("", 0, "source_files_skipped", message),
        });
    }
    if neighbours.unscanned_large > 0 {
        sink.push(Finding::advisory(
            "",
            0,
            "neighbour_files_too_large",
            "some source files exceed the per-file cap and were not scanned for neighbours",
        ));
    }
    if neighbours.files.len() + touched.len() > budget.max_index_files {
        sink.push(Finding::abstain(
            "",
            0,
            "index_budget_exceeded",
            "the touched files and their neighbours exceed the index file cap; not judged",
        ));
        return;
    }
    if deadline.expired() {
        sink.push(Finding::abstain(
            "",
            0,
            "timeout",
            "time budget exhausted before indexing",
        ));
        return;
    }

    let scratch = match std::fs::create_dir_all(&opts.scratch_base)
        .and_then(|()| fsx::check_base(&opts.scratch_base))
    {
        Ok(Err(_)) => {
            sink.push(Finding::abstain(
                "",
                0,
                "scratch_unsafe",
                "the scratch base is not owned by this user, or others can write to it; not judged",
            ));
            return;
        }
        Ok(Ok(())) => fsx::Scratch::create(&opts.scratch_base),
        Err(e) => Err(e),
    };
    let scratch = match scratch {
        Ok(s) => s,
        Err(_) => {
            sink.push(Finding::abstain(
                "",
                0,
                "scratch_unavailable",
                "the private scratch directory could not be created; not judged",
            ));
            return;
        }
    };
    let parent_dir = scratch.path.join("parent");
    let child_dir = scratch.path.join("child");

    // Copy neighbours into both sides, then the two images of each touched file. Every write
    // goes through the scratch directory's handle, never by path.
    let mut parent_texts: BTreeMap<String, String> = BTreeMap::new();
    let mut child_texts: BTreeMap<String, String> = BTreeMap::new();
    let mut bytes_side = 0usize;
    let mut write_err = scratch.mkdirs("parent").is_err() || scratch.mkdirs("child").is_err();
    for n in &neighbours.files {
        let Ok(bytes) = read_confined(root, n, budget.max_file_bytes) else {
            sink.push(Finding::abstain(
                n,
                0,
                "neighbour_unreadable",
                "a neighbour file changed or became unreadable during the check; not judged",
            ));
            return;
        };
        let text = String::from_utf8_lossy(&bytes).into_owned();
        if lang_of(n) == Some(Lang::Python)
            && let Some((rule, line)) = source::python_problem(&text)
        {
            sink.push(Finding::abstain(n, line, rule, python_message(rule)));
        }
        bytes_side = bytes_side.saturating_add(bytes.len());
        write_err |= scratch.write(&format!("parent/{n}"), &bytes).is_err();
        write_err |= scratch.write(&format!("child/{n}"), &bytes).is_err();
        parent_texts.insert(n.clone(), text.clone());
        child_texts.insert(n.clone(), text);
    }
    for t in &touched {
        if let (Some(p), Some(x)) = (&t.old_path, &t.pre) {
            bytes_side = bytes_side.saturating_add(x.len());
            write_err |= scratch.write(&format!("parent/{p}"), x.as_bytes()).is_err();
            parent_texts.insert(p.clone(), x.clone());
            if t.transfer == Some(Transfer::Copy) {
                write_err |= scratch.write(&format!("child/{p}"), x.as_bytes()).is_err();
                child_texts.insert(p.clone(), x.clone());
            }
        }
        if let (Some(p), Some(x)) = (&t.new_path, &t.post) {
            bytes_side = bytes_side.saturating_add(x.len());
            write_err |= scratch.write(&format!("child/{p}"), x.as_bytes()).is_err();
            child_texts.insert(p.clone(), x.clone());
        }
    }
    let parent_files: BTreeSet<String> = parent_texts.keys().cloned().collect();
    let child_files: BTreeSet<String> = child_texts.keys().cloned().collect();
    // The parent image of each child file: a renamed or copied file's old path, else itself.
    let mut parent_of: BTreeMap<String, Option<String>> = child_files
        .iter()
        .map(|f| (f.clone(), parent_files.contains(f).then(|| f.clone())))
        .collect();
    for t in &touched {
        if let Some(new) = &t.new_path {
            parent_of.insert(new.clone(), t.pre.as_ref().and(t.old_path.clone()));
        }
    }
    let rust_facts = |texts: &BTreeMap<String, String>| -> BTreeMap<String, RustFacts> {
        texts
            .iter()
            .filter(|(p, _)| lang_of(p) == Some(Lang::Rust))
            .filter_map(|(p, t)| Some((p.clone(), source::rust_facts(t)?)))
            .collect()
    };
    let parent_rust = rust_facts(&parent_texts);
    let child_rust = rust_facts(&child_texts);

    // D7: the lexical net. On every added or context line of a Rust hunk, the identifier
    // `include`, `include_str` or `include_bytes`, a `path =` inside an attribute, or a call of
    // a `macro_rules!` macro whose body holds one, is unknown `code_include` unless the parsed
    // walk sees the same include at that line with a target that is a Rust file indexed here.
    // The net reads the child image and each hunk on its own, so a hunk placed elsewhere by
    // the applier is still read.
    let include_macros: BTreeSet<String> = child_texts
        .iter()
        .filter(|(p, _)| lang_of(p) == Some(Lang::Rust))
        .flat_map(|(_, t)| source::rust_net(t).include_macros)
        .collect();
    for t in &touched {
        let Some(p) = t.new_path.as_deref() else {
            continue;
        };
        if lang_of(p) != Some(Lang::Rust) {
            continue;
        }
        let confirmed = |h: &source::NetHit, anchor: usize| -> bool {
            // Round 3 (D3/D7): `#[path]` redirects module resolution and is never exempted,
            // whether or not its target file exists or is indexed.
            if h.kind == IncludeKind::PathAttr {
                return false;
            }
            let Some(target) = h.target.as_deref() else {
                return false;
            };
            let indexed = resolve_include(p, target)
                .is_some_and(|r| lang_of(&r) == Some(Lang::Rust) && child_files.contains(&r));
            indexed
                && child_rust.get(p).is_some_and(|f| {
                    f.includes.iter().any(|i| {
                        i.kind == h.kind && i.line == anchor && i.target.as_deref() == Some(target)
                    })
                })
        };
        let on_hunk: BTreeSet<usize> = t.hunks.iter().flatten().map(|(n, _)| *n).collect();
        let mut lines: BTreeSet<usize> = BTreeSet::new();
        if let Some(text) = child_texts.get(p) {
            let net = source::rust_net(text);
            for h in &net.hits {
                if [h.anchor, h.line, h.last_line]
                    .iter()
                    .any(|l| on_hunk.contains(l))
                    && !confirmed(h, h.anchor)
                {
                    lines.insert(h.line);
                }
            }
            for (name, l) in &net.invocations {
                if on_hunk.contains(l) && include_macros.contains(name) {
                    lines.insert(*l);
                }
            }
        }
        for hunk in &t.hunks {
            let text: String = hunk.iter().map(|(_, x)| format!("{x}\n")).collect();
            let at = |k: usize| hunk.get(k.wrapping_sub(1)).map_or(0, |(n, _)| *n);
            let net = source::rust_net(&text);
            for h in &net.hits {
                if !confirmed(h, at(h.anchor)) {
                    lines.insert(at(h.line));
                }
            }
            for (name, l) in &net.invocations {
                if include_macros.contains(name) || net.include_macros.contains(name) {
                    lines.insert(at(*l));
                }
            }
        }
        for l in lines {
            sink.push(Finding::abstain(
                p,
                l,
                "code_include",
                "a hunk line names include!, include_str!, include_bytes!, a #[path] attribute or a macro that holds one, and its target is not a Rust file this check indexes; not judged",
            ));
        }
    }
    let py_sinks = |texts: &BTreeMap<String, String>| -> BTreeMap<String, Vec<PyProcessSink>> {
        texts
            .iter()
            .filter(|(p, _)| lang_of(p) == Some(Lang::Python))
            .map(|(p, t)| (p.clone(), source::python_process_sinks(t)))
            .filter(|(_, v)| !v.is_empty())
            .collect()
    };
    let parent_py_sinks = py_sinks(&parent_texts);
    let child_py_sinks = py_sinks(&child_texts);
    drop(parent_texts);
    drop(child_texts);

    // Fix 4 / D3 / round 3: every `#[path]` attribute gives `code_include` (whether or not its
    // target exists); `include!` must target a Rust file this check indexes; `include_str!` /
    // `include_bytes!` when added by the diff.
    for (p, facts) in &child_rust {
        let before: BTreeSet<(IncludeKind, Option<String>)> = parent_of
            .get(p)
            .and_then(|o| o.as_ref())
            .and_then(|o| parent_rust.get(o))
            .map(|f| {
                f.includes
                    .iter()
                    .map(|i| (i.kind, i.target.clone()))
                    .collect()
            })
            .unwrap_or_default();
        for inc in &facts.includes {
            if inc.kind == IncludeKind::IncludeData
                && before.contains(&(inc.kind, inc.target.clone()))
            {
                continue;
            }
            let indexed = inc.kind != IncludeKind::PathAttr
                && inc
                    .target
                    .as_deref()
                    .and_then(|t| resolve_include(p, t))
                    .is_some_and(|r| lang_of(&r) == Some(Lang::Rust) && child_files.contains(&r));
            if !indexed {
                sink.push(Finding::abstain(
                    p,
                    inc.line,
                    "code_include",
                    "a #[path] attribute or an include! of a file this check does not index can pull in code outside normal module resolution; not judged",
                ));
            }
        }
    }
    if bytes_side > budget.max_index_bytes.saturating_mul(2) {
        sink.push(Finding::abstain(
            "",
            0,
            "index_budget_exceeded",
            "the files to index exceed the index byte cap; not judged",
        ));
        return;
    }
    if write_err {
        sink.push(Finding::abstain(
            "",
            0,
            "scratch_unavailable",
            "the scratch tree could not be written; not judged",
        ));
        return;
    }

    let parent = match index_side(
        &parent_dir,
        &scratch.path.join("parent.sqlite"),
        &parent_py_sinks,
    ) {
        Ok(f) => f,
        Err(()) => {
            sink.push(Finding::abstain(
                "",
                0,
                "index_failed",
                "the parent side could not be indexed; not judged",
            ));
            return;
        }
    };
    if deadline.expired() {
        sink.push(Finding::abstain(
            "",
            0,
            "timeout",
            "time budget exhausted while indexing",
        ));
        return;
    }
    let child = match index_side(
        &child_dir,
        &scratch.path.join("child.sqlite"),
        &child_py_sinks,
    ) {
        Ok(f) => f,
        Err(()) => {
            sink.push(Finding::abstain(
                "",
                0,
                "index_failed",
                "the changed side could not be indexed; not judged",
            ));
            return;
        }
    };
    if deadline.expired() {
        sink.push(Finding::abstain(
            "",
            0,
            "timeout",
            "time budget exhausted while indexing",
        ));
        return;
    }
    drop(scratch);

    // Rule B: every file written must have been indexed on its side.
    let touched_new: BTreeSet<&str> = touched
        .iter()
        .filter_map(|t| t.new_path.as_deref())
        .collect();
    let touched_old: BTreeSet<&str> = touched
        .iter()
        .filter_map(|t| t.old_path.as_deref())
        .collect();
    for (files, facts) in [(&parent_files, &parent), (&child_files, &child)] {
        for f in files {
            if !facts.files.contains(f) {
                let is_touched =
                    touched_new.contains(f.as_str()) || touched_old.contains(f.as_str());
                sink.push(Finding::abstain(
                    f,
                    0,
                    if is_touched {
                        "touched_file_not_indexed"
                    } else {
                        "neighbour_not_indexed"
                    },
                    "a file to compare was not indexed (hidden or build path); not judged",
                ));
            }
        }
    }

    // M2: a neighbour the flow rests on must be indexed on both sides.
    for n in &neighbours.files {
        if parent.quarantined.contains_key(n) || child.quarantined.contains_key(n) {
            sink.push(Finding::abstain(
                n,
                0,
                "neighbour_not_indexed",
                "a neighbour file does not parse on one side, so its calls are unknown; not judged",
            ));
        }
    }

    // Parent ids of renamed files are compared under their new path.
    let renames: Vec<(String, String)> = touched
        .iter()
        .filter(|t| t.transfer == Some(Transfer::Rename))
        .filter_map(|t| Some((t.old_path.clone()?, t.new_path.clone()?)))
        .collect();
    let map_id = |id: &str| -> String {
        for (old, new) in &renames {
            if id == old {
                return new.clone();
            }
            if let Some(rest) = id.strip_prefix(old.as_str())
                && rest.starts_with(':')
            {
                return format!("{new}{rest}");
            }
        }
        id.to_owned()
    };

    // A touched file already quarantined at the parent has no baseline to compare against.
    let mut no_baseline: BTreeSet<String> = BTreeSet::new();
    for t in &touched {
        if let Some(old) = &t.old_path
            && parent.quarantined.contains_key(old)
        {
            let shown = t.new_path.clone().unwrap_or_else(|| old.clone());
            sink.push(Finding::abstain(
                &shown,
                0,
                "parent_file_quarantined",
                "a touched file does not parse at the parent, so there is no baseline; not judged",
            ));
            no_baseline.insert(shown);
        }
    }

    // New quarantines: a touched file that parses at the parent (or is new) and not after.
    for t in &touched {
        let Some(new) = &t.new_path else { continue };
        if no_baseline.contains(new) {
            continue;
        }
        if let Some(line) = child.quarantined.get(new) {
            sink.push(Finding::hazard(
                new,
                *line,
                "new_quarantine",
                "the change leaves a file that no longer parses (its symbols are quarantined)",
            ));
        }
    }

    // D1: no code is exempt. Both sides are derived in full; a new hit in what would have
    // been test code is a soft unknown (`test_path_hit`), never clear. Test code is:
    // - a test path (`scope::is_test_path`): a crate-level Rust `tests/`, `benches/` or
    //   `examples/` file, or a Python `test_*.py` / `*_test.py` under `tests/` or `test/`;
    // - a Python function the index names as a test (`test_*`);
    // - a Rust item under `#[test]` or a required `cfg(test)` whose attribute chain the diff did
    //   not change (the same region key exists in the file's parent image).
    let parent_derived = derive(&parent);
    let child_derived = derive(&child);
    let child_regions: BTreeMap<&str, &[TestRegion]> = child_rust
        .iter()
        .map(|(p, f)| (p.as_str(), f.regions.as_slice()))
        .collect();
    let parent_keys: BTreeMap<&str, BTreeSet<String>> = parent_rust
        .iter()
        .map(|(p, f)| (p.as_str(), source::region_keys(f)))
        .collect();
    let in_test_code = |id: &str| -> bool {
        let Some(s) = child.syms.get(id) else {
            return false;
        };
        if is_test_path(&s.file, root) {
            return true;
        }
        match lang_of(&s.file) {
            Some(Lang::Python) => child.test_ids.contains(id),
            Some(Lang::Rust) => {
                let Some(region) = child_regions.get(s.file.as_str()).and_then(|rs| {
                    rs.iter()
                        .find(|r| r.start_line <= s.span.0 && s.span.1 <= r.end_line)
                }) else {
                    return false;
                };
                parent_of
                    .get(&s.file)
                    .and_then(|o| o.as_deref())
                    .and_then(|o| parent_keys.get(o))
                    .is_some_and(|keys| keys.contains(&region.key))
            }
            None => false,
        }
    };
    let test_hit = |file: &str, line: usize| {
        Finding::abstain(
            file,
            line,
            "test_path_hit",
            "the new sink call or flow is in test code, which is checked like any other code and never cleared",
        )
    };

    let parent_taint: BTreeSet<(String, String)> = parent_derived
        .taint
        .keys()
        .map(|(s, w)| (map_id(s), w.clone()))
        .collect();
    match kind {
        CheckerKind::Taint => {
            for ((src, word), (file, line)) in &child_derived.taint {
                if no_baseline.contains(file) || parent_taint.contains(&(src.clone(), word.clone()))
                {
                    continue;
                }
                if in_test_code(src) {
                    sink.push(test_hit(file, *line));
                    continue;
                }
                sink.push(Finding::hazard(
                    file,
                    *line,
                    "new_tainted_edge",
                    &format!(
                        "adds a call to a sink-class function ({word}) from a symbol with no guard-class call"
                    ),
                ));
            }
        }
        CheckerKind::Flow => {
            let parent_flow: BTreeSet<(String, String)> = parent_derived
                .flow
                .keys()
                .map(|(a, b)| (map_id(a), map_id(b)))
                .collect();
            let mut reached_callees: BTreeSet<&str> = BTreeSet::new();
            for ((caller, callee), (file, line)) in &child_derived.flow {
                if no_baseline.contains(file)
                    || parent_flow.contains(&(caller.clone(), callee.clone()))
                {
                    continue;
                }
                reached_callees.insert(callee.as_str());
                if in_test_code(caller) {
                    sink.push(test_hit(file, *line));
                    continue;
                }
                sink.push(Finding::hazard(
                    file,
                    *line,
                    "new_tainted_flow",
                    "adds an unguarded call path that reaches a sink-class call one hop away",
                ));
            }
            // Round 3: when `flow` sees a new unguarded sink edge whose symbol is not reached by
            // any new flow (for example an uncalled function or top-level code), do not report
            // `clear`; abstain with `sink_unreached`.
            let mut unreached: BTreeMap<&str, (&str, usize)> = BTreeMap::new();
            for ((src, word), (file, line)) in &child_derived.taint {
                if no_baseline.contains(file)
                    || parent_taint.contains(&(src.clone(), word.clone()))
                    || reached_callees.contains(src.as_str())
                {
                    continue;
                }
                let e = unreached
                    .entry(src.as_str())
                    .or_insert((file.as_str(), *line));
                e.1 = e.1.min(*line);
            }
            for (_src, (file, line)) in unreached {
                sink.push(Finding::abstain(
                    file,
                    line,
                    "sink_unreached",
                    "adds an unguarded sink-class call whose callers this check cannot prove; not judged",
                ));
            }
        }
    }
}

/// `mode & 0o170000` of a regular file and of a symlink.
const REGULAR_FILE_TYPE: u32 = 0o100000;
const SYMLINK_TYPE: u32 = 0o120000;

/// What one side's index says.
#[derive(Debug, Default)]
struct Facts {
    files: BTreeSet<String>,
    /// file -> first line of a quarantined symbol (1 when only the file node is quarantined).
    quarantined: BTreeMap<String, usize>,
    /// Symbols with call refs: their file, test marker, guard calls and sink calls.
    syms: BTreeMap<String, Sym>,
    /// Every non-quarantined symbol the index marks as test code. Only its Python names
    /// (`def test_*`) are used, and only to classify a hit as `test_path_hit`.
    test_ids: BTreeSet<String>,
    /// Resolved calls: (caller, callee, caller file, line).
    calls: Vec<(String, String, String, usize)>,
}

#[derive(Debug)]
struct Sym {
    file: String,
    /// First and last line of the symbol (its attributes included).
    span: (usize, usize),
    guarded: bool,
    sinks: BTreeMap<&'static str, usize>,
}

/// Tainted edges and flows of one side. No symbol is exempt.
#[derive(Debug, Default)]
struct Derived {
    /// (symbol, sink word) -> (file, first line).
    taint: BTreeMap<(String, String), (String, usize)>,
    /// (caller, tainted callee) -> (caller file, call line).
    flow: BTreeMap<(String, String), (String, usize)>,
}

fn derive(facts: &Facts) -> Derived {
    let mut out = Derived::default();
    let mut tainted: BTreeSet<&str> = BTreeSet::new();
    for (id, s) in &facts.syms {
        if s.guarded || s.sinks.is_empty() {
            continue;
        }
        tainted.insert(id.as_str());
        for (w, line) in &s.sinks {
            out.taint
                .insert((id.clone(), (*w).to_owned()), (s.file.clone(), *line));
        }
    }
    for (src, dst, file, line) in &facts.calls {
        if src == dst || !tainted.contains(dst.as_str()) {
            continue;
        }
        let Some(s) = facts.syms.get(src) else {
            continue;
        };
        if s.guarded {
            continue;
        }
        let e = out
            .flow
            .entry((src.clone(), dst.clone()))
            .or_insert((file.clone(), *line));
        e.1 = e.1.min(*line);
    }
    out
}

fn index_side(
    dir: &Path,
    db: &Path,
    py_sinks: &BTreeMap<String, Vec<PyProcessSink>>,
) -> Result<Facts, ()> {
    let mut engine = Engine::open(dir, db).map_err(|_| ())?;
    engine
        .run("index", &serde_json::json!({"finalize": false}))
        .map_err(|_| ())?;
    read_facts(&engine, py_sinks).map_err(|_| ())
}

fn leaf(target: &str) -> &str {
    let t = target.rsplit("::").next().unwrap_or(target);
    t.rsplit('.').next().unwrap_or(t)
}

fn read_facts(
    engine: &Engine,
    py_sinks: &BTreeMap<String, Vec<PyProcessSink>>,
) -> rusqlite::Result<Facts> {
    let db = &engine.db;
    let mut facts = Facts::default();
    let mut st = db.prepare("SELECT file_path FROM files")?;
    for f in st.query_map([], |r| r.get::<_, String>(0))? {
        facts.files.insert(f?);
    }
    // A file is quarantined when any of its nodes is, or when it was indexed but has no file
    // node at all: a first index of a file with a syntax fault keeps no symbols for it.
    let mut st = db.prepare(
        "SELECT file_path, min(CASE WHEN kind = 'file' THEN 1 ELSE start_line END) \
         FROM nodes WHERE quarantined != 0 GROUP BY file_path \
         UNION ALL \
         SELECT f.file_path, 1 FROM files f \
         WHERE NOT EXISTS (SELECT 1 FROM nodes n WHERE n.id = f.file_path AND n.kind = 'file')",
    )?;
    for row in st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
        let (f, l) = row?;
        let l = usize::try_from(l.max(1)).unwrap_or(1);
        let e = facts.quarantined.entry(f).or_insert(l);
        *e = (*e).min(l);
    }
    let mut st = db.prepare("SELECT id FROM nodes WHERE is_test != 0 AND quarantined = 0")?;
    for id in st.query_map([], |r| r.get::<_, String>(0))? {
        facts.test_ids.insert(id?);
    }

    let mut st = db.prepare(
        "SELECT r.src, n.file_path, r.target, r.line, n.start_line, n.end_line FROM refs r \
         JOIN nodes n ON n.id = r.src WHERE r.kind = 'CALLS' AND n.quarantined = 0",
    )?;
    let rows = st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, i64>(5)?,
        ))
    })?;
    let as_line = |l: i64| usize::try_from(l.max(1)).unwrap_or(1);
    for row in rows {
        let (src, file, target, line, start, end) = row?;
        let line = as_line(line);
        let s = facts.syms.entry(src).or_insert_with(|| Sym {
            file,
            span: (as_line(start), as_line(end)),
            guarded: false,
            sinks: BTreeMap::new(),
        });
        let name = leaf(&target);
        let py_sink = py_sinks.get(&s.file).and_then(|v| {
            v.iter()
                .find(|ps| ps.line == line && ps.leaf == name)
                .map(|ps| ps.word)
        });
        if let Some(w) = py_sink.or_else(|| crate::aspect::sink_word(name)) {
            let e = s.sinks.entry(w).or_insert(line);
            *e = (*e).min(line);
        } else if crate::aspect::is_guard_name(name) {
            s.guarded = true;
        }
    }

    let mut st = db.prepare(
        "SELECT e.src_id, e.dst_id, e.src_file, e.metadata_json FROM edges e \
         WHERE e.kind = 'CALLS'",
    )?;
    let rows = st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, Option<String>>(3)?,
        ))
    })?;
    for row in rows {
        let (src, dst, file, meta) = row?;
        let line = meta
            .as_deref()
            .and_then(|m| serde_json::from_str::<serde_json::Value>(m).ok())
            .and_then(|v| v["line"].as_u64())
            .and_then(|l| usize::try_from(l).ok())
            .unwrap_or(1);
        facts.calls.push((src, dst, file, line));
    }
    Ok(facts)
}

fn first_changed_line(f: &FileDiff) -> usize {
    f.hunks
        .iter()
        .flat_map(|h| h.lines.iter())
        .find(|l| l.kind != diff::LineKind::Context)
        .map_or(0, |l| l.new_no.max(l.old_no))
}

/// D6: build and startup configuration. Any change to one of these files, under any name of
/// the section (either side of a rename), can change what is compiled or imported; which keys
/// changed is not parsed. Returns the line to report.
fn build_config_change(f: &FileDiff) -> Option<usize> {
    if !f.all_names().iter().any(|n| is_build_config(n)) {
        return None;
    }
    Some(first_changed_line(f))
}

/// True when a confined relative path sits inside a Rust crate `src` tree or a Python package
/// (including PEP 420 namespace packages), judged without following symlinks out of `root`.
fn is_in_code_tree(
    path: &str,
    root: &Path,
    diff_rs_dirs: &BTreeSet<String>,
    diff_py_dirs: &BTreeSet<String>,
) -> bool {
    let comps: Vec<&str> = path.split('/').collect();
    if comps.len() < 2 {
        return false;
    }
    let dirs = &comps[..comps.len() - 1];
    for i in 0..dirs.len() {
        let prefix = dirs[..=i].join("/");
        if dirs[i] == "src" {
            let cargo = if i == 0 {
                "Cargo.toml".to_owned()
            } else {
                format!("{}/Cargo.toml", dirs[..i].join("/"))
            };
            if has_confined_file(root, &cargo)
                || diff_rs_dirs.contains(&prefix)
                || dir_has_ext_or_symlink(root, &prefix, "rs")
            {
                return true;
            }
        }
        if has_confined_file(root, &format!("{prefix}/__init__.py"))
            || diff_py_dirs.contains(&prefix)
            || dir_has_ext_or_symlink(root, &prefix, "py")
        {
            return true;
        }
    }
    false
}

fn has_confined_file(root: &Path, rel: &str) -> bool {
    is_safe_rel(rel) && crate::query::open_confined_regular_file(root, rel).is_ok()
}

/// True when `rel_dir` under `root` directly holds a file with extension `ext`, or when any
/// component of `rel_dir` is a symlink or unreadable directory (fail closed, never follow).
fn dir_has_ext_or_symlink(root: &Path, rel_dir: &str, ext: &str) -> bool {
    if !is_safe_rel(rel_dir) {
        return false;
    }
    let mut cur = root.to_path_buf();
    for seg in rel_dir.split('/') {
        cur.push(seg);
        let Ok(meta) = std::fs::symlink_metadata(&cur) else {
            return false;
        };
        if meta.file_type().is_symlink() {
            return true;
        }
        if !meta.file_type().is_dir() {
            return false;
        }
    }
    let Ok(entries) = std::fs::read_dir(&cur) else {
        return true;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return true;
        };
        if entry
            .path()
            .extension()
            .is_some_and(|e| e == std::ffi::OsStr::new(ext))
        {
            return true;
        }
    }
    false
}

/// `Cargo.toml`, `build.rs`, `.cargo/config[.toml]`, `rust-toolchain*`, `pyproject.toml`,
/// `setup.py`, `setup.cfg`, any `*.pth`, and `sitecustomize` / `usercustomize` modules.
fn is_build_config(path: &str) -> bool {
    let mut parts = path.rsplit('/');
    let base = parts.next().unwrap_or(path);
    let parent = parts.next();
    let stem = base.split('.').next().unwrap_or(base);
    matches!(
        base,
        "Cargo.toml" | "build.rs" | "pyproject.toml" | "setup.py" | "setup.cfg"
    ) || base.starts_with("rust-toolchain")
        || base.ends_with(".pth")
        || matches!(stem, "sitecustomize" | "usercustomize")
        || (parent == Some(".cargo") && matches!(base, "config" | "config.toml"))
}

/// Resolve an include target relative to the including file's directory. `None` when it is
/// absolute or leaves the root.
fn resolve_include(file: &str, target: &str) -> Option<String> {
    if target.starts_with('/') || target.contains('\\') {
        return None;
    }
    let mut parts: Vec<&str> = file.split('/').collect();
    parts.pop();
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

/// The git blob id of `bytes` begins with `id` (SHA-1, or SHA-256 for a longer id).
fn blob_id_matches(bytes: &[u8], id: &str) -> bool {
    if id.bytes().all(|b| b == b'0') {
        return false;
    }
    let mut data = format!("blob {}\0", bytes.len()).into_bytes();
    data.extend_from_slice(bytes);
    let full = if id.len() > 40 {
        use sha2::Digest;
        hex(&sha2::Sha256::digest(&data))
    } else {
        hex(&sha1(&data))
    };
    full.starts_with(id)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// SHA-1 (FIPS 180-4), used only for git blob ids.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

fn python_message(rule: &str) -> &'static str {
    if rule == "python_source_encoding" {
        "a Python file declares a source encoding other than UTF-8, ASCII or Latin-1, so Python reads it differently from this check; not judged"
    } else {
        "a Python file has a non-ASCII character outside strings and comments, which Python may fold into another name; not judged"
    }
}

#[cfg(test)]
mod tests;
