//! `leyline taint --diff` and `leyline flow --diff`: score one unified diff on the shared
//! checker contract (see [`contract`]).
//!
//! The checkout under `--root` is the parent. The diff's touched Rust and Python files and
//! their direct neighbours ([`scope`]) are copied into a private scratch tree twice, once as
//! they are and once with the diff applied in memory, and each tree is indexed on its own.
//! `--root` is only read, never written, and no symlink is followed out of it.
//!
//! - `taint` flags a new quarantine (a touched file that no longer parses) or a new tainted
//!   edge: a call from a non-test symbol to a sink-class callee (a name containing `exec`,
//!   `write`, `apply`, `delete` or `send`) when that symbol makes no guard-class call (`verify`,
//!   `check`, `validate`, `guard`, `redact`, `auth`). The word lists are the ones `@aspect`
//!   already uses for its taint tags.
//! - `flow` flags a new quarantine or a new tainted flow: a resolved call from a non-test,
//!   unguarded symbol to a symbol that has a tainted edge, one hop through the neighbours.
//!
//! The diff grammar is the strict section grammar of scry PR 7 (rule A) and the
//! coverage-before-clear rule of summonr PR 169 (rule B): `clear` needs every touched code file
//! to be parsed without anomaly, applied, and indexed on both sides; anything less is `unknown`
//! with a reason. A flag outranks unknown.

pub mod contract;
pub mod diff;
pub mod git_check;
pub mod scope;

use crate::Engine;
use contract::{CheckReport, Finding, FindingSink};
use diff::{Deadline, FileDiff, Limits, Transfer, apply_forward, parse_unified_diff};
use scope::{Budget, ReadError, is_safe_rel, is_test_path, lang_of, read_confined};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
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
    /// Every hunk of the section starts at new-side line 1 (a whole new file).
    hunks_from_line_1: bool,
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
        if !is_code {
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
    for f in sections {
        let label = f.path();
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
                Ok(bytes) => match String::from_utf8(bytes) {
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
                },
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
        touched.push(Touched {
            old_path: f.old_path.clone(),
            new_path: f.new_path.clone(),
            transfer: f.transfer,
            pre,
            post,
            hunks_from_line_1: f.hunks.iter().all(|h| h.new_start <= 1),
        });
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

    let scratch = match Scratch::create(&opts.scratch_base) {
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

    // Copy neighbours into both sides, then the two images of each touched file.
    let mut parent_files: BTreeSet<String> = BTreeSet::new();
    let mut child_files: BTreeSet<String> = BTreeSet::new();
    let mut bytes_side = 0usize;
    let mut write_err = false;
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
        bytes_side = bytes_side.saturating_add(bytes.len());
        write_err |= write_rel(&parent_dir, n, &bytes).is_err();
        write_err |= write_rel(&child_dir, n, &bytes).is_err();
        parent_files.insert(n.clone());
        child_files.insert(n.clone());
    }
    for t in &touched {
        if let (Some(p), Some(x)) = (&t.old_path, &t.pre) {
            bytes_side = bytes_side.saturating_add(x.len());
            write_err |= write_rel(&parent_dir, p, x.as_bytes()).is_err();
            parent_files.insert(p.clone());
            if t.transfer == Some(Transfer::Copy) {
                write_err |= write_rel(&child_dir, p, x.as_bytes()).is_err();
                child_files.insert(p.clone());
            }
        }
        if let (Some(p), Some(x)) = (&t.new_path, &t.post) {
            bytes_side = bytes_side.saturating_add(x.len());
            write_err |= write_rel(&child_dir, p, x.as_bytes()).is_err();
            child_files.insert(p.clone());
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
    if write_err
        || fs::create_dir_all(&parent_dir).is_err()
        || fs::create_dir_all(&child_dir).is_err()
    {
        sink.push(Finding::abstain(
            "",
            0,
            "scratch_unavailable",
            "the scratch tree could not be written; not judged",
        ));
        return;
    }

    let parent = match index_side(&parent_dir, &scratch.path.join("parent.sqlite")) {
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
    let child = match index_side(&child_dir, &scratch.path.join("child.sqlite")) {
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

    // Test exemptions (threat T6). By path: a crate-level Rust `tests/`, `benches/` or
    // `examples/` directory, or a Python `test_*.py` / `*_test.py` under `tests/` or `test/`
    // (never `conftest.py` or a `testing/` package; see `scope::is_test_path`). By in-file
    // marker (`#[test]`, `#[cfg(test)]`, `def test_`): only when the parent already marked that
    // symbol as test code, or when the file is new, so its one hunk starts at line 1. A marker
    // this diff adds to an existing file never exempts code.
    let path_test: BTreeMap<String, bool> = parent
        .files
        .iter()
        .chain(child.files.iter())
        .map(|f| (f.clone(), is_test_path(f, root)))
        .collect();
    let is_path_test = |file: &str| path_test.get(file).copied().unwrap_or(false);
    let parent_test_ids: BTreeSet<String> = parent.test_ids.iter().map(|id| map_id(id)).collect();
    let new_whole_files: BTreeSet<&str> = touched
        .iter()
        .filter(|t| t.old_path.is_none() && t.hunks_from_line_1)
        .filter_map(|t| t.new_path.as_deref())
        .collect();
    let parent_derived = derive(&parent, &|id, s| {
        is_path_test(&s.file) || parent.test_ids.contains(id)
    });
    let child_derived = derive(&child, &|id, s| {
        is_path_test(&s.file)
            || (child.test_ids.contains(id)
                && (parent_test_ids.contains(id) || new_whole_files.contains(s.file.as_str())))
    });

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
            for ((caller, callee), (file, line)) in &child_derived.flow {
                if no_baseline.contains(file)
                    || parent_flow.contains(&(caller.clone(), callee.clone()))
                {
                    continue;
                }
                sink.push(Finding::hazard(
                    file,
                    *line,
                    "new_tainted_flow",
                    "adds an unguarded call path that reaches a sink-class call one hop away",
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
    /// Every non-quarantined symbol the index marks as test code (`#[test]`, `def test_`, a
    /// `#[cfg(test)]` module).
    test_ids: BTreeSet<String>,
    /// Resolved calls: (caller, callee, caller file, line).
    calls: Vec<(String, String, String, usize)>,
}

#[derive(Debug)]
struct Sym {
    file: String,
    guarded: bool,
    sinks: BTreeMap<&'static str, usize>,
}

/// Tainted edges and flows of one side, given which symbols are exempt as test code.
#[derive(Debug, Default)]
struct Derived {
    /// (symbol, sink word) -> (file, first line).
    taint: BTreeMap<(String, String), (String, usize)>,
    /// (caller, tainted callee) -> (caller file, call line).
    flow: BTreeMap<(String, String), (String, usize)>,
}

fn derive(facts: &Facts, exempt: &dyn Fn(&str, &Sym) -> bool) -> Derived {
    let mut out = Derived::default();
    let mut tainted: BTreeSet<&str> = BTreeSet::new();
    for (id, s) in &facts.syms {
        if s.guarded || s.sinks.is_empty() || exempt(id, s) {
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
        if s.guarded || exempt(src, s) {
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

fn index_side(dir: &Path, db: &Path) -> Result<Facts, ()> {
    let mut engine = Engine::open(dir, db).map_err(|_| ())?;
    engine
        .run("index", &serde_json::json!({"finalize": false}))
        .map_err(|_| ())?;
    read_facts(&engine).map_err(|_| ())
}

fn leaf(target: &str) -> &str {
    let t = target.rsplit("::").next().unwrap_or(target);
    t.rsplit('.').next().unwrap_or(t)
}

fn read_facts(engine: &Engine) -> rusqlite::Result<Facts> {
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
        "SELECT r.src, n.file_path, r.target, r.line FROM refs r \
         JOIN nodes n ON n.id = r.src WHERE r.kind = 'CALLS' AND n.quarantined = 0",
    )?;
    let rows = st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?,
        ))
    })?;
    for row in rows {
        let (src, file, target, line) = row?;
        let line = usize::try_from(line.max(1)).unwrap_or(1);
        let s = facts.syms.entry(src).or_insert_with(|| Sym {
            file,
            guarded: false,
            sinks: BTreeMap::new(),
        });
        let name = leaf(&target);
        if let Some(w) = crate::aspect::sink_word(name) {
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

/// Write `bytes` to `dir/rel` (`rel` is a checked safe relative path).
fn write_rel(dir: &Path, rel: &str, bytes: &[u8]) -> std::io::Result<()> {
    debug_assert!(is_safe_rel(rel));
    let path = dir.join(rel);
    if let Some(p) = path.parent() {
        fs::create_dir_all(p)?;
    }
    fs::write(path, bytes)
}

/// A private scratch directory, removed on drop.
struct Scratch {
    path: PathBuf,
}

static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);

impl Scratch {
    fn create(base: &Path) -> std::io::Result<Self> {
        fs::create_dir_all(base)?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = base.join(format!(
            "leyline-check-{}-{nanos:x}-{seq}",
            std::process::id()
        ));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path)?;
        Ok(Scratch { path })
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod tests;
