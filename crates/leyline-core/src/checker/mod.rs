//! `leyline taint --diff` and `leyline flow --diff`: score one unified diff on the shared
//! checker contract (see [`contract`]).
//!
//! The checkout under `--root` is the parent. There is no implicit root: omitting `--root`
//! abstains with `context_missing` on any edit to an existing code file (and `code_reach_unproven`
//! on non-code edits), while a standalone new-file diff can still be judged from its post-image.
//! The diff's touched Rust and Python files and their direct neighbours ([`scope`]) are copied
//! into a private scratch tree twice, once as they are and once with the diff applied in memory,
//! and each tree is indexed on its own. `--root` is only read, never written, and no symlink is
//! followed out of it.
//!
//! - `taint` flags a new quarantine (a touched file that no longer parses) or a new tainted
//!   edge: a call from a symbol to a sink-class callee (a name containing `exec`, `write`,
//!   `apply`, `delete` or `send`, or a Python process sink) when that symbol makes no
//!   guard-class call (`verify`, `check`, `validate`, `guard`, `redact`, `auth`). The word lists
//!   are the ones `@aspect` already uses for its taint tags.
//! - `flow` flags a new quarantine or a new tainted flow: a resolved call from an unguarded
//!   symbol to a symbol that has a tainted edge, one hop through the neighbours.
//!
//! No code is exempt as test code: a new edge or flow touching test code is a soft unknown
//! (`test_path_hit`), never clear. Precedence: `unsupported_format` / diff-parse aborts come
//! first, then root trust (`context_missing`, `root_not_parent`), then encoding and parse checks
//! (S1–S4), then routes and macros (S5–S10), then rule hits.

pub mod cargo_s7;
pub mod contract;
pub mod diff;
pub mod fsx;
pub mod git_check;
pub mod scope;
pub mod source;

use crate::Engine;
use contract::{CheckReport, FileReport, Finding, FindingSink, safe_label};
use diff::{Deadline, FileDiff, Limits, Transfer, apply_forward, parse_unified_diff};
use scope::{Budget, Lang, ReadError, is_safe_rel, is_test_path, lang_of, read_confined};
use source::{IncludeKind, PyProcessSink, RustFacts, TestRegion};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Minimum abbreviated git blob id length required on `index` lines for existing files (S11).
const MIN_INDEX_ID_HEX: usize = 12;

/// S12: True when any component of `root` (checked with `symlink_metadata` before canonicalising)
/// is a symlink.
pub fn root_has_symlink_component(root: &Path) -> bool {
    use std::path::Component;
    let mut cur = PathBuf::new();
    for comp in root.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {
                if cur.as_os_str().is_empty() {
                    cur.push(".");
                }
            }
            Component::ParentDir => {
                cur.push("..");
            }
            Component::Normal(seg) => {
                cur.push(seg);
                if let Ok(m) = std::fs::symlink_metadata(&cur)
                    && m.file_type().is_symlink()
                {
                    return true;
                }
            }
        }
    }
    std::fs::symlink_metadata(root).is_ok_and(|m| m.file_type().is_symlink())
}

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
    /// R15: Optional path to a parent-tree manifest (`git ls-tree -r --full-tree` output) outside
    /// `--root`.
    pub root_manifest: Option<PathBuf>,
    /// R35: Optional expected git tree object id for `--root` / `--root-manifest`.
    pub parent_tree: Option<String>,
    /// R6 / R23: Optional path to `external-macros-noread.tsv` loaded at run time.
    pub external_macros_noread: Option<PathBuf>,
}

impl CheckOptions {
    pub fn new(scratch_base: PathBuf) -> Self {
        CheckOptions {
            limits: Limits::default(),
            budget: Budget::default(),
            scratch_base,
            root_manifest: None,
            parent_tree: None,
            external_macros_noread: None,
        }
    }
}

/// Score `diff` against the optional parent checkout at `root`. Never panics: a panic inside the
/// check becomes `unknown`. Passing `None` runs in rootless mode (no implicit `.`).
pub fn check_diff(
    kind: CheckerKind,
    diff: &str,
    root: Option<&Path>,
    opts: &CheckOptions,
) -> CheckReport {
    check_diff_internal(kind, diff, diff.as_bytes(), &BTreeSet::new(), root, opts)
}

fn check_diff_internal(
    kind: CheckerKind,
    diff: &str,
    raw_diff: &[u8],
    non_utf8_lines: &BTreeSet<usize>,
    root: Option<&Path>,
    opts: &CheckOptions,
) -> CheckReport {
    let started = Instant::now();
    let mut sink = FindingSink::new();
    let mut git_version = None;
    let mut parent_tree = None;
    let mut files = Vec::new();
    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut inner = FindingSink::new();
        let mut version = None;
        let mut ptree = None;
        let mut file_reports = Vec::new();
        check_inner(
            kind,
            diff,
            raw_diff,
            non_utf8_lines,
            root,
            opts,
            &mut inner,
            &mut version,
            &mut ptree,
            &mut file_reports,
        );
        (inner, version, ptree, file_reports)
    }));
    match run {
        Ok((inner, version, ptree, file_reports)) => {
            sink = inner;
            git_version = version;
            parent_tree = ptree;
            files = file_reports;
        }
        Err(_) => sink.push(Finding::abstain(
            "",
            0,
            "internal_error",
            "the check stopped unexpectedly; not judged",
        )),
    }
    let mut report = sink.into_report(kind.name());
    report.files = files;
    report.git_version = git_version;
    report.parent_tree = parent_tree;
    report.timing_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    report
}

/// Score raw diff bytes: input that is not UTF-8 is `unknown`, never `clear`.
/// R17: When invalid UTF-8 bytes occur inside hunk lines (while section headers are UTF-8), keep
/// the section inventory, run root-trust precedence (S11/S12/R15), compute exact raw-byte
/// `post_image_sha256`, leave `scanned = false`, and emit `encoding_unverified` without ever
/// scanning lossily decoded bytes.
pub fn check_diff_bytes(
    kind: CheckerKind,
    diff: &[u8],
    root: Option<&Path>,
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
        Ok(text) => check_diff_internal(kind, text, diff, &BTreeSet::new(), root, opts),
        Err(_) => match sanitize_non_utf8_diff(diff) {
            Some((sanitized, bad_lines)) => {
                check_diff_internal(kind, &sanitized, diff, &bad_lines, root, opts)
            }
            None => abstain_report(
                kind,
                "malformed_diff",
                "diff header contains invalid UTF-8; not judged",
            ),
        },
    }
}

/// R17 helper: produce a structural UTF-8 view of a diff whose hunk body lines contain invalid
/// UTF-8 bytes, recording their 1-based line numbers. Returns `None` if any non-hunk header line
/// is invalid UTF-8.
fn sanitize_non_utf8_diff(raw: &[u8]) -> Option<(String, BTreeSet<usize>)> {
    let mut out = String::with_capacity(raw.len());
    let mut bad_lines = BTreeSet::new();
    for (idx, line) in raw.split_inclusive(|&b| b == b'\n').enumerate() {
        let line_no = idx + 1;
        match std::str::from_utf8(line) {
            Ok(s) => out.push_str(s),
            Err(_) => {
                // Only hunk content lines (`+`, `-`, ` `) may carry invalid UTF-8 bytes while
                // keeping a valid diff header structure.
                if !matches!(line.first(), Some(b'+' | b'-' | b' ')) {
                    return None;
                }
                bad_lines.insert(line_no);
                for &b in line {
                    if b < 0x80 {
                        out.push(b as char);
                    } else {
                        out.push('?');
                    }
                }
            }
        }
    }
    Some((out, bad_lines))
}

/// Identify which 0-based section indices in `raw_diff` contain any line in `non_utf8_lines`.
fn sections_with_non_utf8(raw_diff: &[u8], non_utf8_lines: &BTreeSet<usize>) -> BTreeSet<usize> {
    let mut out = BTreeSet::new();
    if non_utf8_lines.is_empty() {
        return out;
    }
    let mut cur_sec: Option<usize> = None;
    let mut in_git_header = false;
    for (idx, line) in raw_diff.split_inclusive(|&b| b == b'\n').enumerate() {
        let line_no = idx + 1;
        if line.starts_with(b"diff --git ") {
            cur_sec = Some(cur_sec.map_or(0, |n| n + 1));
            in_git_header = true;
        } else if line.starts_with(b"--- ") && !in_git_header {
            cur_sec = Some(cur_sec.map_or(0, |n| n + 1));
        } else if line.starts_with(b"@@ ") {
            in_git_header = false;
        }
        if non_utf8_lines.contains(&line_no)
            && let Some(sec) = cur_sec
        {
            out.insert(sec);
        }
    }
    out
}

/// R17 helper: apply raw byte hunks of the `target_sec`-th diff section to `pre_bytes` to compute
/// the exact byte-for-byte post-image that `git apply` writes.
fn apply_forward_bytes(pre_bytes: &[u8], raw_diff: &[u8], target_sec: usize) -> Option<Vec<u8>> {
    let mut cur_sec: Option<usize> = None;
    let mut in_git_header = false;
    let mut sec_lines: Vec<&[u8]> = Vec::new();
    for line in raw_diff.split_inclusive(|&b| b == b'\n') {
        if line.starts_with(b"diff --git ") {
            cur_sec = Some(cur_sec.map_or(0, |n| n + 1));
            in_git_header = true;
        } else if line.starts_with(b"--- ") && !in_git_header {
            cur_sec = Some(cur_sec.map_or(0, |n| n + 1));
        } else if line.starts_with(b"@@ ") {
            in_git_header = false;
        }
        if cur_sec == Some(target_sec) {
            sec_lines.push(line);
        } else if cur_sec.is_some_and(|n| n > target_sec) {
            break;
        }
    }
    let old_lines: Vec<&[u8]> = if pre_bytes.is_empty() {
        Vec::new()
    } else {
        pre_bytes.split_inclusive(|&b| b == b'\n').collect()
    };
    let mut out: Vec<u8> = Vec::new();
    let mut cursor = 0usize; // 0-based index into old_lines
    let mut i = 0usize;
    let mut saw_hunk = false;
    while i < sec_lines.len() {
        let line = sec_lines[i];
        i += 1;
        if !line.starts_with(b"@@ ") {
            continue;
        }
        let header = std::str::from_utf8(line).ok()?;
        let rest = header.strip_prefix("@@ -")?;
        let end_hdr = rest.find(" @@")?;
        let coords = &rest[..end_hdr];
        let (old_spec, new_spec) = coords.split_once(" +")?;
        let parse_span = |s: &str| -> Option<(usize, usize)> {
            if let Some((a, b)) = s.split_once(',') {
                Some((a.parse().ok()?, b.parse().ok()?))
            } else {
                Some((s.parse().ok()?, 1))
            }
        };
        let (old_start, mut old_rem) = parse_span(old_spec)?;
        let (_new_start, mut new_rem) = parse_span(new_spec)?;
        saw_hunk = true;
        let target_idx = if old_rem == 0 {
            old_start
        } else {
            old_start.checked_sub(1)?
        };
        if target_idx < cursor || target_idx > old_lines.len() {
            return None;
        }
        for &ol in &old_lines[cursor..target_idx] {
            out.extend_from_slice(ol);
        }
        cursor = target_idx;
        let mut last_kind: Option<u8> = None;
        while old_rem > 0 || new_rem > 0 {
            let hl = *sec_lines.get(i)?;
            i += 1;
            let (&tag, body) = hl.split_first()?;
            match tag {
                b' ' => {
                    let expected = *old_lines.get(cursor)?;
                    let exp_no_nl = expected.strip_suffix(b"\n").unwrap_or(expected);
                    let body_no_nl = body.strip_suffix(b"\n").unwrap_or(body);
                    if exp_no_nl != body_no_nl {
                        return None;
                    }
                    out.extend_from_slice(expected);
                    cursor += 1;
                    old_rem = old_rem.checked_sub(1)?;
                    new_rem = new_rem.checked_sub(1)?;
                    last_kind = Some(b' ');
                }
                b'-' => {
                    let expected = *old_lines.get(cursor)?;
                    let exp_no_nl = expected.strip_suffix(b"\n").unwrap_or(expected);
                    let body_no_nl = body.strip_suffix(b"\n").unwrap_or(body);
                    if exp_no_nl != body_no_nl {
                        return None;
                    }
                    cursor += 1;
                    old_rem = old_rem.checked_sub(1)?;
                    last_kind = Some(b'-');
                }
                b'+' => {
                    out.extend_from_slice(body);
                    new_rem = new_rem.checked_sub(1)?;
                    last_kind = Some(b'+');
                }
                b'\\' => {
                    if matches!(last_kind, Some(b'+' | b' ')) && out.ends_with(b"\n") {
                        out.pop();
                    }
                }
                _ => return None,
            }
        }
        if let Some(&next) = sec_lines.get(i)
            && next.starts_with(b"\\ ")
        {
            i += 1;
            if matches!(last_kind, Some(b'+' | b' ')) && out.ends_with(b"\n") {
                out.pop();
            }
        }
    }
    if !saw_hunk {
        return Some(pre_bytes.to_vec());
    }
    for &ol in &old_lines[cursor..] {
        out.extend_from_slice(ol);
    }
    Some(out)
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
    /// Line numbers in the new image of every added line.
    added_lines: BTreeSet<usize>,
    /// Line numbers in the new image of every added or context hunk line.
    hunk_lines: BTreeSet<usize>,
}

fn is_gitlink_section(f: &FileDiff) -> bool {
    f.gitlink || f.mode_types().contains(&diff::GITLINK_TYPE)
}

fn is_zero_id(id: &str) -> bool {
    id.bytes().all(|b| b == b'0')
}

#[allow(clippy::too_many_arguments)]
fn check_inner(
    kind: CheckerKind,
    diff: &str,
    raw_diff: &[u8],
    non_utf8_lines: &BTreeSet<usize>,
    root: Option<&Path>,
    opts: &CheckOptions,
    sink: &mut FindingSink,
    git_version: &mut Option<String>,
    parent_tree: &mut Option<String>,
    file_reports: &mut Vec<FileReport>,
) {
    let limits = &opts.limits;
    let budget = &opts.budget;
    let deadline = Deadline::start(limits);
    let noread_macros = cargo_s7::load_noread_macros(opts.external_macros_noread.as_deref());
    // Precedence 0: diff parse / `unsupported_format` comes first.
    let parsed = match parse_unified_diff(diff, limits, &deadline) {
        Ok(p) => p,
        Err(a) => {
            sink.push(Finding::abstain("", a.line(), a.rule(), a.message()));
            return;
        }
    };

    // Reader interface: populate per-path inventory (`path`, `post_image_sha256`, `scanned`,
    // `section_count`) in diff order.
    let mut file_idx: BTreeMap<String, usize> = BTreeMap::new();
    for f in &parsed.files {
        let primary = safe_label(f.path());
        if let Some(&idx) = file_idx.get(&primary) {
            file_reports[idx].section_count += 1;
        } else {
            let idx = file_reports.len();
            file_reports.push(FileReport {
                path: primary.clone(),
                post_image_sha256: None,
                scanned: false,
                section_count: 1,
            });
            file_idx.insert(primary.clone(), idx);
        }
        // If another name in this section (e.g. old_path of a rename) already appeared in an
        // earlier section, count this section against it too so `section_count` reflects S13.
        for n in f.all_names() {
            let safe_n = safe_label(n);
            if safe_n != primary
                && let Some(&idx) = file_idx.get(&safe_n)
            {
                file_reports[idx].section_count += 1;
            }
        }
    }

    // Precedence 1: root trust checks (`root_not_parent`, `context_missing`) come before
    // per-section anomalies, git cross-check, build-config/non-code rules, and rule hits.
    let mut verified_root: Option<cargo_s7::VerifiedRoot> = None;
    match root {
        Some(root_path) => {
            // S12: check every component of `--root` with `symlink_metadata` before reading or
            // canonicalising. Any symlinked component gives `root_not_parent`.
            let valid_root = !root_has_symlink_component(root_path)
                && std::fs::symlink_metadata(root_path)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir());
            if !valid_root {
                sink.push(Finding::abstain(
                    "",
                    0,
                    "root_not_parent",
                    "the --root path (or a parent component) is a symlink or not a regular directory; not judged",
                ));
                return;
            }
            // S11: every existing file section AND every rename/copy source needs an `index`
            // line with at least 12 hex characters (or full hash) whose old id matches the blob
            // under `--root`. Failing to read the expected old file for any reason is also
            // `root_not_parent`. S10: gitlink (mode 160000) ids are commits, not blobs.
            let mut root_bad = false;
            for f in &parsed.files {
                if is_gitlink_section(f) {
                    continue;
                }
                let label = f.path();
                let old_candidate = if f.is_new() {
                    None
                } else {
                    f.old_path
                        .as_deref()
                        .or(f.names.from.as_deref())
                        .or(f.names.git_old.as_deref())
                };
                let has_nonzero_index = f.index_old.as_deref().is_some_and(|id| !is_zero_id(id));
                if old_candidate.is_none() && !has_nonzero_index {
                    continue;
                }
                match f.index_old.as_deref() {
                    None => {
                        sink.push(Finding::abstain(
                            label,
                            0,
                            "root_not_parent",
                            "an existing file section has no index line (pass git diff --full-index --no-renames); not judged",
                        ));
                        root_bad = true;
                    }
                    Some(id) if is_zero_id(id) || id.len() < MIN_INDEX_ID_HEX => {
                        sink.push(Finding::abstain(
                            label,
                            0,
                            "root_not_parent",
                            "an existing file's index blob id is shorter than 12 hex characters (pass git diff --full-index); not judged",
                        ));
                        root_bad = true;
                    }
                    Some(id) => {
                        if let Some(old) = old_candidate
                            && is_safe_rel(old)
                        {
                            match read_confined(root_path, old, budget.max_file_bytes) {
                                Ok(bytes) if blob_id_matches(&bytes, id) => {}
                                Ok(_) => {
                                    sink.push(Finding::abstain(
                                        label,
                                        0,
                                        "root_not_parent",
                                        "the checkout's file is not the blob the diff's index line names, so --root is not the parent; not judged",
                                    ));
                                    root_bad = true;
                                }
                                Err(_) => {
                                    sink.push(Finding::abstain(
                                        label,
                                        0,
                                        "root_not_parent",
                                        "the checkout is missing or cannot read the expected parent file, so --root is not the parent; not judged",
                                    ));
                                    root_bad = true;
                                }
                            }
                        }
                    }
                }
            }
            if root_bad {
                return;
            }
            // R15 / R28 / R35: a rooted clear requires proof that `--root` is the complete parent
            // tree (manifest or git-root held to manifest standard, no tracked symlinks, optional
            // `--parent-tree` hash binding).
            match cargo_s7::verify_root_completeness(
                root_path,
                opts.root_manifest.as_deref(),
                opts.parent_tree.as_deref(),
                &parsed.files,
                budget,
                &deadline,
            ) {
                Some(vr) => {
                    *parent_tree = vr.parent_tree_oid.clone();
                    verified_root = Some(vr);
                }
                None => {
                    sink.push(Finding::abstain(
                        "",
                        0,
                        "root_not_parent",
                        "the --root checkout is missing files or could not be verified as the complete parent tree; not judged",
                    ));
                    return;
                }
            }
        }
        None => {
            // S10 / S12 / split contract: without `--root`, any edit to an existing code file or
            // any submodule gitlink section gives `context_missing` and returns before analyzing
            // or flagging new files.
            let mut missing_ctx = false;
            for f in &parsed.files {
                if is_gitlink_section(f) {
                    sink.push(Finding::abstain(
                        f.path(),
                        0,
                        "context_missing",
                        "a submodule pointer (gitlink) changes without --root; pass --root to supply the parent tree",
                    ));
                    missing_ctx = true;
                    continue;
                }
                let is_code = f.all_names().iter().any(|n| lang_of(n).is_some());
                let is_existing = !f.is_new()
                    && (f.old_path.is_some()
                        || f.names.from.is_some()
                        || f.index_old.as_deref().is_some_and(|id| !is_zero_id(id)));
                if is_code && is_existing {
                    sink.push(Finding::abstain(
                        f.path(),
                        0,
                        "context_missing",
                        "an existing code file changes without --root; pass --root to supply the parent tree",
                    ));
                    missing_ctx = true;
                }
            }
            if missing_ctx {
                return;
            }
        }
    }
    let tracked: Option<&BTreeSet<String>> = verified_root.as_ref().map(|v| &v.tracked_paths);

    // Rule B: git must read the diff exactly as the parser did (read-only `git apply
    // --numstat -z`). A refusal or disagreement is unknown; a missing git is only advisory.
    sink.extend(git_check::cross_check_bytes(
        raw_diff, &parsed, limits.git, &deadline,
    ));
    *git_version = git_check::git_version(limits.git, &deadline);

    // S13: A path appearing in more than one diff section gives `unknown` (`duplicate_section`).
    // Sections are never chained.
    {
        let mut seen_paths: BTreeSet<&str> = BTreeSet::new();
        let mut dup_found = false;
        for f in &parsed.files {
            let mut sec_paths: BTreeSet<&str> = BTreeSet::new();
            for n in f.all_names() {
                if !n.is_empty() {
                    sec_paths.insert(n);
                }
            }
            for p in sec_paths {
                if !seen_paths.insert(p) {
                    sink.push(Finding::abstain(
                        p,
                        0,
                        "duplicate_section",
                        "a path appears in more than one diff section; sections are never chained; not judged",
                    ));
                    dup_found = true;
                }
            }
        }
        if dup_found {
            sink.force_unknown();
            return;
        }
    }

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

    let non_utf8_sections = sections_with_non_utf8(raw_diff, non_utf8_lines);
    // R4: track every path touched by ANY section in the diff (including non-code files) so an
    // unchanged `include_str!` / `#[path]` whose target is edited in the same diff is never exempt.
    let all_diff_paths: BTreeSet<String> = parsed
        .files
        .iter()
        .flat_map(|f| f.all_names())
        .map(str::to_owned)
        .collect();

    let mut sections: Vec<(usize, &FileDiff)> = Vec::new();
    let mut non_code_sections: Vec<(usize, &FileDiff, bool)> = Vec::new();
    let mut any_code = false;
    // S13: running cap on total reconstructed post-image bytes across all sections.
    let mut total_post_bytes = 0usize;
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum NonCodeHashStatus {
        OkUtf8,
        OkLossyOrBinary,
        ExceededTotalCap,
    }
    let record_noncode_post_hash = |sec_idx: usize,
                                    f: &FileDiff,
                                    root: Option<&Path>,
                                    file_idx: &BTreeMap<String, usize>,
                                    file_reports: &mut [FileReport],
                                    total_post_bytes: &mut usize|
     -> NonCodeHashStatus {
        if f.binary || f.mode_types().iter().any(|&t| t != REGULAR_FILE_TYPE) {
            return NonCodeHashStatus::OkLossyOrBinary;
        }
        if f.new_path.is_none() {
            return NonCodeHashStatus::OkUtf8;
        }
        // R19: do not apply `max_file_bytes` to non-code files; only enforce total post bytes.
        let read_cap = budget.max_total_post_bytes;
        let pre_bytes: Option<Vec<u8>> = match f.old_path.as_deref() {
            None => Some(Vec::new()),
            Some(old) => {
                let Some(root_path) = root else {
                    return NonCodeHashStatus::OkLossyOrBinary;
                };
                read_confined(root_path, old, read_cap).ok()
            }
        };
        let Some(pre_b) = pre_bytes else {
            return NonCodeHashStatus::OkLossyOrBinary;
        };
        let section_non_utf8 = non_utf8_sections.contains(&sec_idx);
        if section_non_utf8 || std::str::from_utf8(&pre_b).is_err() {
            if let Some(p_bytes) = apply_forward_bytes(&pre_b, raw_diff, sec_idx) {
                *total_post_bytes = total_post_bytes.saturating_add(p_bytes.len());
                if *total_post_bytes > budget.max_total_post_bytes {
                    return NonCodeHashStatus::ExceededTotalCap;
                }
                if let Some(&idx) = file_idx.get(&safe_label(f.path())) {
                    file_reports[idx].post_image_sha256 = Some(sha256_hex(&p_bytes));
                }
            }
            return NonCodeHashStatus::OkLossyOrBinary;
        }
        let Ok(pre_s) = String::from_utf8(pre_b) else {
            return NonCodeHashStatus::OkLossyOrBinary;
        };
        let post = if f.hunks.is_empty() {
            Some(pre_s)
        } else {
            apply_forward(&pre_s, f)
        };
        if let Some(p) = post {
            *total_post_bytes = total_post_bytes.saturating_add(p.len());
            if *total_post_bytes > budget.max_total_post_bytes {
                return NonCodeHashStatus::ExceededTotalCap;
            }
            if let Some(&idx) = file_idx.get(&safe_label(f.path())) {
                file_reports[idx].post_image_sha256 = Some(sha256_hex(p.as_bytes()));
            }
            return NonCodeHashStatus::OkUtf8;
        }
        NonCodeHashStatus::OkLossyOrBinary
    };
    for (sec_idx, f) in parsed.files.iter().enumerate() {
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
        // S10: a submodule pointer (gitlink, mode 160000) change pulls in unindexed code.
        if is_gitlink_section(f) {
            sink.push(Finding::abstain(
                label,
                first_changed_line(f),
                "code_include",
                "a submodule pointer (gitlink) changes, so unindexed code may change; not judged",
            ));
            continue;
        }
        // D6 / V2: a change to a build or startup configuration file (including Cargo.lock)
        // under any name of the section always makes the verdict `unknown` (`code_include`),
        // never `flag`.
        if let Some(line) = build_config_change(f) {
            if record_noncode_post_hash(
                sec_idx,
                f,
                root,
                &file_idx,
                file_reports,
                &mut total_post_bytes,
            ) == NonCodeHashStatus::ExceededTotalCap
            {
                sink.push(Finding::abstain(
                    label,
                    0,
                    "index_budget_exceeded",
                    "total reconstructed post-image bytes exceed the cap; not judged",
                ));
                sink.force_unknown();
                return;
            }
            sink.push(Finding::abstain(
                label,
                line,
                "code_include",
                "a build or startup configuration file changes, so code may be compiled or imported from files this check does not read; not judged",
            ));
            sink.force_unknown();
            continue;
        }
        // S14: compiled artefacts (.pyc, .pyo, .so, .pyd, .dylib, .dll, .rlib, .a) anywhere in
        // the tree (including `__pycache__/`) give `unknown` (`code_include`).
        if names.iter().any(|n| is_compiled_artefact(n)) {
            sink.push(Finding::abstain(
                label,
                first_changed_line(f),
                "code_include",
                "a compiled artefact (.pyc/.pyo/.so/.pyd/.dylib/.dll/.rlib/.a) changes; not judged",
            ));
            continue;
        }
        if !is_code {
            let hash_status = record_noncode_post_hash(
                sec_idx,
                f,
                root,
                &file_idx,
                file_reports,
                &mut total_post_bytes,
            );
            if hash_status == NonCodeHashStatus::ExceededTotalCap {
                sink.push(Finding::abstain(
                    label,
                    0,
                    "index_budget_exceeded",
                    "total reconstructed post-image bytes exceed the cap; not judged",
                ));
                sink.force_unknown();
                return;
            }
            // Standalone executable or shebang non-code file (e.g. `100755` script with `.txt`).
            let has_shebang = f.hunks.iter().flat_map(|h| h.lines.iter()).any(|l| {
                l.kind == diff::LineKind::Added
                    && l.new_no == 1
                    && l.text
                        .strip_prefix('\u{feff}')
                        .unwrap_or(&l.text)
                        .starts_with("#!")
            });
            if f.executable_mode || has_shebang {
                sink.push(Finding::abstain(
                    label,
                    first_changed_line(f),
                    "code_reach_unproven",
                    "an executable or shebang non-code file changes; not judged",
                ));
                continue;
            }
            non_code_sections.push((sec_idx, f, hash_status == NonCodeHashStatus::OkUtf8));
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
        // S2 / T6: a bare CR inside a code line splits it for some readers (Python) and not others.
        if let Some(l) = f
            .hunks
            .iter()
            .flat_map(|h| h.lines.iter())
            .find(|l| l.text.contains('\r'))
        {
            sink.push(Finding::abstain(
                label,
                l.new_no.max(l.old_no),
                "encoding_unverified",
                "a bare carriage return inside a code line could hide code; not judged",
            ));
            continue;
        }
        sections.push((sec_idx, f));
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

    // Build both images of every touched code file, reading only from --root (when provided).
    let mut touched: Vec<Touched> = Vec::new();
    for &(sec_idx, f) in &sections {
        let label = f.path();
        let pre_raw: Option<Vec<u8>> = match f.old_path.as_deref() {
            // A new file must not already exist in --root: `git apply` refuses that, and the
            // parent side would otherwise lose the file it replaces.
            None => match (root, f.new_path.as_deref()) {
                (Some(root_path), Some(n)) => match read_confined(root_path, n, 0) {
                    Err(ReadError::Missing) => None,
                    _ => {
                        sink.push(Finding::abstain(
                            label,
                            0,
                            "patch_does_not_apply",
                            "the diff creates a file that already exists in the checkout; not judged",
                        ));
                        continue;
                    }
                },
                _ => None,
            },
            Some(old) => {
                let Some(root_path) = root else {
                    sink.push(Finding::abstain(
                        label,
                        0,
                        "context_missing",
                        "an existing code file changes without --root; not judged",
                    ));
                    continue;
                };
                match read_confined(root_path, old, budget.max_file_bytes) {
                    Ok(bytes) => {
                        // S11 already validated the blob id in Stage 1; keep a defense-in-depth check.
                        if let Some(id) = f.index_old.as_deref()
                            && (is_zero_id(id)
                                || id.len() < MIN_INDEX_ID_HEX
                                || !blob_id_matches(&bytes, id))
                        {
                            sink.push(Finding::abstain(
                                label,
                                0,
                                "root_not_parent",
                                "the checkout's file is not the blob the diff's index line names, so --root is not the parent; not judged",
                            ));
                            continue;
                        }
                        Some(bytes)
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
                }
            }
        };
        // R17: invalid UTF-8 bytes in either the parent file or the diff hunk must never be
        // decoded lossily and scanned. Compute the exact raw-byte `post_image_sha256`, leave
        // `scanned = false`, and emit `encoding_unverified`.
        let pre_non_utf8 = pre_raw
            .as_deref()
            .is_some_and(|b| std::str::from_utf8(b).is_err());
        if non_utf8_sections.contains(&sec_idx) || pre_non_utf8 {
            if f.new_path.is_some()
                && let Some(post_bytes) =
                    apply_forward_bytes(pre_raw.as_deref().unwrap_or(&[]), raw_diff, sec_idx)
                && post_bytes.len() <= budget.max_file_bytes
                && let Some(&idx) = file_idx.get(&safe_label(label))
            {
                file_reports[idx].post_image_sha256 = Some(sha256_hex(&post_bytes));
            }
            sink.push(Finding::abstain(
                label,
                first_changed_line(f),
                "encoding_unverified",
                "a touched code file contains invalid UTF-8 bytes; not decoded lossily or judged",
            ));
            continue;
        }
        let pre = pre_raw.and_then(|b| String::from_utf8(b).ok());
        // S2: check bare CR on raw `pre` before `apply_forward` can normalize a trailing CR.
        if let Some(t) = pre.as_deref()
            && let Some(line) = source::bare_cr_line(t)
        {
            sink.push(Finding::abstain(
                label,
                line,
                "encoding_unverified",
                "a bare carriage return inside a code file could hide code; not judged",
            ));
            continue;
        }
        let post = match f.new_path.as_deref() {
            None => None,
            Some(_) if f.hunks.is_empty() => Some(pre.clone().unwrap_or_default()),
            Some(_) => match apply_forward(pre.as_deref().unwrap_or(""), f) {
                Some(t) => Some(t),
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
        if let Some(p) = post.as_deref() {
            if p.len() > budget.max_file_bytes {
                sink.push(Finding::abstain(
                    label,
                    0,
                    "index_budget_exceeded",
                    "a touched file is larger than the per-file cap after the change; not judged",
                ));
                continue;
            }
            // S13: enforce the total post-image byte cap across all sections.
            total_post_bytes = total_post_bytes.saturating_add(p.len());
            if total_post_bytes > budget.max_total_post_bytes {
                sink.push(Finding::abstain(
                    label,
                    0,
                    "index_budget_exceeded",
                    "total reconstructed post-image bytes exceed the cap; not judged",
                ));
                sink.force_unknown();
                return;
            }
            if let Some(&idx) = file_idx.get(&safe_label(label)) {
                file_reports[idx].post_image_sha256 = Some(sha256_hex(p.as_bytes()));
            }
        }
        // S2: bare CR anywhere in a code post-image gives `encoding_unverified`.
        if let Some(t) = post.as_deref()
            && let Some(line) = source::bare_cr_line(t)
        {
            sink.push(Finding::abstain(
                label,
                line,
                "encoding_unverified",
                "a bare carriage return inside a code post-image could hide code; not judged",
            ));
            continue;
        }
        // S1 (revised, Rust only): a Rust post-image starting (after optional BOM) with `#!`
        // other than exact `#![` gives `parse_error`.
        if let (Some(np), Some(pt)) = (f.new_path.as_deref(), post.as_deref())
            && lang_of(np) == Some(Lang::Rust)
            && source::rust_starts_with_shebang(pt)
        {
            sink.push(Finding::abstain(
                label,
                1,
                "parse_error",
                "a Rust post-image starts with a #! shebang (not exact #![); not judged",
            ));
            continue;
        }
        // S3 / D4: Python must read the source as the index does (UTF-8 aliases or ASCII only).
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
        let added_lines: BTreeSet<usize> = f
            .hunks
            .iter()
            .flat_map(|h| h.lines.iter())
            .filter(|l| l.kind == diff::LineKind::Added)
            .map(|l| l.new_no)
            .collect();
        let hunk_lines: BTreeSet<usize> = f
            .hunks
            .iter()
            .flat_map(|h| h.lines.iter())
            .filter(|l| l.kind != diff::LineKind::Removed)
            .map(|l| l.new_no)
            .collect();
        touched.push(Touched {
            old_path: f.old_path.clone(),
            new_path: f.new_path.clone(),
            transfer: f.transfer,
            pre,
            post,
            added_lines,
            hunk_lines,
        });
    }

    // S9 / R11 / R16 / R19: Non-code edits and non-Rust code edits (e.g. `.py` reached via Rust
    // `include!`). Search every `.rs` file under `--root` (and touched Rust post-images) for routes
    // naming any edited non-Rust file; and for non-code files, also check Python computed paths
    // (R16) and code-tree residency.
    let mut ignored_non_code = 0usize;
    let mut routed_targets: BTreeSet<String> = BTreeSet::new();
    let changed_py_sections: Vec<&FileDiff> = sections
        .iter()
        .map(|&(_, f)| f)
        .filter(|f| {
            f.all_names()
                .iter()
                .any(|n| lang_of(n) == Some(Lang::Python))
        })
        .collect();
    if !non_code_sections.is_empty() || !changed_py_sections.is_empty() {
        let touched_post_rust: BTreeMap<String, String> = touched
            .iter()
            .filter_map(|t| {
                let p = t.new_path.as_deref()?;
                (lang_of(p) == Some(Lang::Rust)).then(|| Some((p.to_owned(), t.post.clone()?)))?
            })
            .collect();
        let touched_post_py: BTreeMap<String, String> = touched
            .iter()
            .filter_map(|t| {
                let p = t.new_path.as_deref()?;
                (lang_of(p) == Some(Lang::Python)).then(|| Some((p.to_owned(), t.post.clone()?)))?
            })
            .collect();
        let deleted_py: BTreeSet<String> = touched
            .iter()
            .filter_map(|t| {
                let old = t.old_path.as_deref()?;
                if t.new_path.as_deref() != Some(old) && lang_of(old) == Some(Lang::Python) {
                    Some(old.to_owned())
                } else {
                    None
                }
            })
            .collect();
        // Build combined target list: `(file_diff, names, is_non_code, noncode_utf8_ok)`.
        let mut s9_entries: Vec<(&FileDiff, Vec<&str>, bool, bool)> = Vec::new();
        for &(_, f, utf8_ok) in &non_code_sections {
            s9_entries.push((f, f.all_names(), true, utf8_ok));
        }
        for &f in &changed_py_sections {
            s9_entries.push((f, f.all_names(), false, true));
        }
        let s9_targets: Vec<(&FileDiff, Vec<&str>)> = s9_entries
            .iter()
            .map(|(f, names, _, _)| (*f, names.clone()))
            .collect();
        match root {
            None => {
                // Without `--root`, non-code edits always give `code_reach_unproven`. For R11
                // changed `.py` files in rootless mode, check only `.rs` files in the same diff.
                let (matched_diff_rs, unproven_diff_rs, any_unres_diff_rs) =
                    find_rust_routes_in_texts(&touched_post_rust, &s9_targets);
                for (idx, (f, names, is_non_code, _)) in s9_entries.iter().enumerate() {
                    if let Some((rs_file, line)) = matched_diff_rs.get(&idx) {
                        for &n in names {
                            routed_targets.insert(n.to_owned());
                        }
                        sink.push(Finding::abstain(
                            rs_file,
                            *line,
                            "code_include",
                            "a non-Rust file targeted by a Rust #[path] or include* route changes; not judged",
                        ));
                    } else if *is_non_code {
                        sink.push(Finding::abstain(
                            f.path(),
                            first_changed_line(f),
                            "code_reach_unproven",
                            "a non-code file changes without --root, so reach from code cannot be ruled out; not judged",
                        ));
                    } else if any_unres_diff_rs || unproven_diff_rs.contains(&idx) {
                        sink.push(Finding::abstain(
                            f.path(),
                            first_changed_line(f),
                            "code_reach_unproven",
                            "a Rust file in the diff has an unresolved route, so reach to the changed Python file cannot be ruled out; not judged",
                        ));
                    }
                }
            }
            Some(root_path) => {
                let (matched_routes, unproven_routes, walk_incomplete) =
                    find_rust_routes_to_noncode(
                        root_path,
                        tracked,
                        &touched_post_rust,
                        &all_diff_paths,
                        &s9_targets,
                        &noread_macros,
                        budget,
                        &deadline,
                    );
                // R25 / R29: Invalid/unmodeled `Cargo.toml`, missing `mod`/`#[path]` target in a
                // build-graph crate, or a file-reading build script makes changed non-code files
                // `code_reach_unproven`.
                let non_code_names: Vec<&str> = s9_entries
                    .iter()
                    .filter(|(_, _, is_nc, _)| *is_nc)
                    .flat_map(|(_, names, _, _)| names.iter().copied())
                    .collect();
                let pkg_noncode_unproven = cargo_s7::check_packages_for_noncode_reach(
                    root_path,
                    tracked,
                    &non_code_names,
                    &touched_post_rust,
                    budget,
                    &deadline,
                );
                // R16 / R23 / R34: Python code-loading sinks (literal paths matched against file
                // dir, package root, and repo root -> `code_include`; non-literal or cwd-dependent
                // paths -> `code_reach_unproven`).
                let (py_matched, py_unresolved) = if !non_code_sections.is_empty() {
                    find_python_code_routes(
                        root_path,
                        tracked,
                        &touched_post_py,
                        &deleted_py,
                        &s9_targets,
                        budget,
                        &deadline,
                    )
                } else {
                    (BTreeMap::new(), false)
                };
                for (idx, (f, names, is_non_code, noncode_utf8_ok)) in s9_entries.iter().enumerate()
                {
                    let label = f.path();
                    if let Some((rs_file, line)) = matched_routes.get(&idx) {
                        for &n in names {
                            routed_targets.insert(n.to_owned());
                        }
                        sink.push(Finding::abstain(
                            rs_file,
                            *line,
                            "code_include",
                            "a file targeted by a Rust #[path], include* or dependency-macro route changes; not judged",
                        ));
                    } else if let Some((py_file, line)) = py_matched.get(&idx) {
                        for &n in names {
                            routed_targets.insert(n.to_owned());
                        }
                        sink.push(Finding::abstain(
                            py_file,
                            *line,
                            "code_include",
                            "a file targeted by a Python code-loading route changes; not judged",
                        ));
                    } else if *is_non_code {
                        if walk_incomplete
                            || pkg_noncode_unproven
                            || py_unresolved
                            || unproven_routes.contains(&idx)
                            || names.iter().any(|n| {
                                is_in_code_tree(n, root_path, &diff_rs_dirs, &diff_py_dirs)
                            })
                        {
                            sink.push(Finding::abstain(
                                label,
                                first_changed_line(f),
                                "code_reach_unproven",
                                "a non-code file inside a crate src tree or Python package (or whose reach from code cannot be ruled out) changes; not judged",
                            ));
                        } else if !*noncode_utf8_ok {
                            // R17: a non-UTF-8 or binary file cannot be cleared (`scanned=false`).
                            sink.push(Finding::abstain(
                                label,
                                first_changed_line(f),
                                "encoding_unverified",
                                "a non-code file is binary or not valid UTF-8; not judged",
                            ));
                        } else {
                            // R19 / R19a: unreachable lossless UTF-8 non-code file is NOT scanned
                            // as code (`scanned=false`) with exact `post_image_sha256` and does
                            // not block `clear`.
                            ignored_non_code += 1;
                        }
                    } else if walk_incomplete || unproven_routes.contains(&idx) {
                        // R11: an unresolved Rust route anywhere under `--root` makes reach to a
                        // changed `.py` file unproven.
                        sink.push(Finding::abstain(
                            label,
                            first_changed_line(f),
                            "code_reach_unproven",
                            "an unresolved Rust route under --root could reach this changed Python file; not judged",
                        ));
                    }
                }
            }
        }
    }

    if sections.is_empty() {
        // Advisories never stand in for a verdict. Only emit `unsupported_language` if no
        // abstention (such as `code_include` or `code_reach_unproven`) has already fired.
        if !any_code && !sink.has_abstain() {
            sink.push(Finding::abstain(
                "",
                0,
                "unsupported_language",
                "the diff touches no Rust or Python file",
            ));
        }
        return;
    }
    if ignored_non_code > 0 {
        sink.push(Finding::advisory(
            "",
            0,
            "non_code_files_ignored",
            "files that are not Rust or Python were not indexed",
        ));
    }
    if touched.is_empty() {
        return;
    }

    // Neighbours one hop away, read from --root (when provided).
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
    let neighbours = match root {
        Some(root_path) => match scope::find_neighbours(
            root_path,
            tracked,
            &touched_paths,
            &texts,
            budget,
            &deadline,
        ) {
            Ok(n) => n,
            Err(f) => {
                sink.push(f);
                return;
            }
        },
        None => scope::Neighbours::default(),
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
    if let Some(root_path) = root {
        for n in &neighbours.files {
            let Ok(bytes) = read_confined(root_path, n, budget.max_file_bytes) else {
                sink.push(Finding::abstain(
                    n,
                    0,
                    "neighbour_unreadable",
                    "a neighbour file changed or became unreadable during the check; not judged",
                ));
                return;
            };
            let Ok(text) = String::from_utf8(bytes.clone()) else {
                sink.push(Finding::abstain(
                    n,
                    0,
                    "encoding_unverified",
                    "a neighbour file is not valid UTF-8; not decoded lossily or judged",
                ));
                return;
            };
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

    // S7 (tightened) & Bob H4/M5: collect workspace-wide Rust macro definitions (`macro_rules!`
    // and `#[proc_macro*]`) across the entire parent tree and touched post-images (no neighbour
    // fanout drop). Whenever that scan is incomplete, every added macro/derive/attribute fails
    // closed with `macro_unverified`, including stdlib-named macros.
    let touched_post_rust_map: BTreeMap<String, String> = touched
        .iter()
        .filter_map(|t| {
            let p = t.new_path.as_deref()?;
            (lang_of(p) == Some(Lang::Rust)).then(|| Some((p.to_owned(), t.post.clone()?)))?
        })
        .collect();
    let deleted_rust_set: BTreeSet<String> = touched
        .iter()
        .filter_map(|t| {
            let old = t.old_path.as_deref()?;
            if t.new_path.as_deref() != Some(old) && lang_of(old) == Some(Lang::Rust) {
                Some(old.to_owned())
            } else {
                None
            }
        })
        .collect();
    let any_touched_rust = !touched_post_rust_map.is_empty();
    let workspace_macros = if any_touched_rust {
        cargo_s7::WorkspaceMacros::collect(
            root,
            tracked,
            &touched_post_rust_map,
            &deleted_rust_set,
            budget,
            &deadline,
        )
    } else {
        cargo_s7::WorkspaceMacros::default()
    };
    if let Some(ref bad_path) = workspace_macros.non_utf8_reached {
        sink.push(Finding::abstain(
            bad_path,
            0,
            "encoding_unverified",
            "a build-graph Rust file reached from Cargo target roots is not valid UTF-8; not judged",
        ));
    }
    let mut crate_pin_cache: BTreeMap<String, cargo_s7::CratePinInfo> = BTreeMap::new();
    // R3: sink-class calls observed inside std/pinned macro invocation arguments; scored through
    // the normal taint/flow/test-path rules after indexing.
    let mut macro_arg_sinks: Vec<(String, usize, &'static str)> = Vec::new();
    let record_include_targets =
        |routed: &mut BTreeSet<String>, rs_file: &str, inc: &source::CodeInclude| {
            if let Some(target) = inc.target.as_deref() {
                if inc.kind == IncludeKind::PathAttr
                    && let Some(r) = resolve_path_attr(rs_file, &inc.inline_mod_prefix, target)
                {
                    routed.insert(r);
                }
                if let Some(r) = resolve_include(rs_file, target) {
                    routed.insert(r);
                }
                if let Some(r) = resolve_submodule_include(rs_file, target) {
                    routed.insert(r);
                }
                if is_safe_rel(target) {
                    routed.insert(target.to_owned());
                }
            }
        };
    // R4 / R22: an unchanged literal `#[path]` / `include*` route (including one on a context line
    // of a hunk) whose lexically normalized target exists as a verified file in `--root` and is
    // NOT touched by the diff is exempt from `code_include`.
    let is_r4_exempt_route = |rs_file: &str,
                              inc: &source::CodeInclude,
                              added_lines: Option<&BTreeSet<usize>>,
                              parent_facts: Option<&RustFacts>|
     -> bool {
        let Some(root_path) = root else {
            return false;
        };
        let Some(target) = inc.target.as_deref() else {
            return false;
        };
        if let Some(added) = added_lines
            && added.iter().any(|&l| inc.anchor <= l && l <= inc.last_line)
        {
            return false;
        }
        let Some(pf) = parent_facts else {
            return false;
        };
        let in_parent = pf.includes.iter().any(|pi| {
            pi.kind == inc.kind
                && pi.target.as_deref() == Some(target)
                && pi.inline_mod_prefix == inc.inline_mod_prefix
        });
        if !in_parent {
            return false;
        }
        let mut cands: Vec<String> = Vec::new();
        if inc.kind == IncludeKind::PathAttr {
            if let Some(r) = resolve_path_attr(rs_file, &inc.inline_mod_prefix, target) {
                cands.push(r);
            }
            if let Some(r) = resolve_include(rs_file, target)
                && !cands.contains(&r)
            {
                cands.push(r);
            }
            if let Some(r) = resolve_submodule_include(rs_file, target)
                && !cands.contains(&r)
            {
                cands.push(r);
            }
        } else if let Some(r) = resolve_include(rs_file, target) {
            cands.push(r);
        }
        if cands.is_empty() {
            return false;
        }
        // None of the candidate resolved targets (nor raw target) may be touched by the diff.
        if all_diff_paths.contains(target) || cands.iter().any(|c| all_diff_paths.contains(c)) {
            return false;
        }
        // At least one resolved target must exist as a verified regular file under `--root`.
        cands
            .iter()
            .any(|c| read_confined(root_path, c, budget.max_file_bytes).is_ok())
    };

    // Tree-sitter-rust checks on touched Rust files: parse errors near added lines, S4 C-string
    // edition check, S6 macro bodies, S7 tightened macro/derive/attribute resolution, and S8 hunk
    // routes.
    for t in &touched {
        let Some(p) = t.new_path.as_deref() else {
            continue;
        };
        if lang_of(p) != Some(Lang::Rust) {
            continue;
        }
        let Some(facts) = child_rust.get(p) else {
            sink.push(Finding::abstain(
                p,
                1,
                "parse_error",
                "tree-sitter-rust could not parse the changed Rust file; not judged",
            ));
            continue;
        };
        let pin_info: cargo_s7::CratePinInfo = match root {
            Some(root_path) => {
                let cdir = cargo_s7::find_enclosing_crate_dir(root_path, tracked, p, budget)
                    .unwrap_or_default();
                crate_pin_cache
                    .entry(cdir)
                    .or_insert_with(|| {
                        cargo_s7::CratePinInfo::for_rust_file(
                            root_path,
                            tracked,
                            p,
                            &touched_paths,
                            budget,
                        )
                    })
                    .clone()
            }
            None => cargo_s7::CratePinInfo::default(),
        };
        // R9: resolve a macro/derive/attribute path through `facts.explicit_imports` BEFORE any
        // stdlib or pinned-crate classification. Returns `None` when bound to an ambiguous import
        // (must fail closed as workspace/unverified).
        let resolve_effective_path =
            |norm_path: &str, has_leading_colons: bool| -> Option<String> {
                if has_leading_colons {
                    return Some(norm_path.to_owned());
                }
                if let Some((first, rest)) = norm_path.split_once("::") {
                    if let Some(entry) = facts.explicit_imports.get(first) {
                        let segs = entry.as_ref()?;
                        return Some(format!("{}::{rest}", segs.join("::")));
                    }
                    Some(norm_path.to_owned())
                } else if let Some(entry) = facts.explicit_imports.get(norm_path) {
                    let segs = entry.as_ref()?;
                    Some(segs.join("::"))
                } else {
                    Some(norm_path.to_owned())
                }
            };
        let is_pinned_effective = |eff_path: &str| -> Option<String> {
            let (first, _) = eff_path.split_once("::")?;
            if pin_info.pinned_external_crates.contains(first) {
                Some(first.to_owned())
            } else {
                None
            }
        };
        let is_noread_macro = |crate_alias: &str, eff_leaf: &str| -> bool {
            pin_info
                .pinned_crate_info
                .get(crate_alias)
                .is_some_and(|(pkg, checksums)| {
                    cargo_s7::is_noread_external_macro(pkg, eff_leaf, checksums, &noread_macros)
                })
        };

        // S1 (revised, Rust only): tree-sitter `shebang` node gives `parse_error`; a file-level
        // `#![cfg(...)]` or `#![cfg_attr(...)]` inner attribute gives `code_reach_unproven` (and
        // marks the file undecidable so hits inside it stay `unknown`, not `flag`).
        if facts.has_shebang_node {
            sink.push(Finding::abstain(
                p,
                1,
                "parse_error",
                "tree-sitter-rust produced a shebang node in a Rust file; not judged",
            ));
            routed_targets.insert(p.to_owned());
        }
        if !facts.file_level_cfg_lines.is_empty() {
            routed_targets.insert(p.to_owned());
            for &line in &facts.file_level_cfg_lines {
                sink.push(Finding::abstain(
                    p,
                    line,
                    "code_reach_unproven",
                    "a file-level #![cfg] or #![cfg_attr] attribute makes file compilation undecidable; not judged",
                ));
            }
        }
        // ERROR or MISSING nodes overlapping/enclosing an added line give `parse_error`.
        // (Indexing still runs so a real syntax break can still flag `new_quarantine`.)
        for pe in &facts.parse_errors {
            if t.added_lines
                .iter()
                .any(|&l| pe.start_line <= l && l <= pe.end_line)
            {
                sink.push(Finding::abstain(
                    p,
                    pe.start_line,
                    "parse_error",
                    "tree-sitter-rust reported a syntax ERROR or MISSING node on an added line; not judged",
                ));
            }
        }
        // S4: `c"` / `cr"` / `cr#` prefixes require Cargo.toml edition >= 2021 for every target
        // that can compile the file (`[package]`, `[lib]`, `[[bin]]`, `[[test]]`, etc.).
        if !facts.c_string_lines.is_empty()
            && !cargo_s7::crate_edition_at_least_2021(p, root, tracked, budget)
        {
            for &line in &facts.c_string_lines {
                sink.push(Finding::abstain(
                    p,
                    line,
                    "parse_error",
                    "a Rust c\"/cr# literal requires Cargo.toml edition >= 2021 in --root; not judged",
                ));
            }
        }
        // S6: new or changed `macro_rules!` bodies give `macro_unverified` (and `code_include`
        // when the body emits a route or fragment attribute/macro).
        let parent_defs: BTreeSet<(&str, &str)> = parent_of
            .get(p)
            .and_then(|o| o.as_deref())
            .and_then(|o| parent_rust.get(o))
            .map(|pf| {
                pf.macro_defs
                    .iter()
                    .filter(|m| !m.is_proc_macro)
                    .map(|m| (m.name.as_str(), m.body_sig.as_str()))
                    .collect()
            })
            .unwrap_or_default();
        for md in facts.macro_defs.iter().filter(|m| !m.is_proc_macro) {
            let touches_added = t
                .added_lines
                .iter()
                .any(|&l| md.start_line <= l && l <= md.end_line);
            let is_new_or_changed =
                touches_added || !parent_defs.contains(&(md.name.as_str(), md.body_sig.as_str()));
            if is_new_or_changed {
                sink.push(Finding::abstain(
                    p,
                    md.start_line,
                    "macro_unverified",
                    "a new or changed macro_rules! body is not expanded by this check; not judged",
                ));
                if md.has_route {
                    sink.push(Finding::abstain(
                        p,
                        md.start_line,
                        "code_include",
                        "a macro_rules! body emits an include or attribute route; not judged",
                    ));
                }
            }
        }
        // S6 / S7 (tightened) / R1 / R2 / R3 / R6 / R9 / R10 / R14: macro invocations on touched
        // lines.
        for mc in &facts.macro_calls {
            let on_added = t
                .added_lines
                .iter()
                .any(|&l| mc.start_line <= l && l <= mc.end_line);
            let on_hunk = t
                .hunk_lines
                .iter()
                .any(|&l| mc.start_line <= l && l <= mc.end_line);
            let eff_path_opt = resolve_effective_path(&mc.norm_path, mc.has_leading_colons);
            let eff_leaf = eff_path_opt
                .as_deref()
                .and_then(|ep| ep.rsplit("::").next())
                .unwrap_or(&mc.name);
            let ws_def = workspace_macros
                .defs
                .get(eff_leaf)
                .or_else(|| workspace_macros.defs.get(&mc.name));
            if on_hunk && ws_def.is_some_and(|d| d.has_route) {
                sink.push(Finding::abstain(
                    p,
                    mc.start_line,
                    "code_include",
                    "a hunk invokes a workspace macro whose definition emits an include or #[path] route; not judged",
                ));
                sink.push(Finding::abstain(
                    p,
                    mc.start_line,
                    "macro_unverified",
                    "a hunk invokes a macro whose expansion is not verified by this check; not judged",
                ));
                continue;
            }
            if !on_added {
                continue;
            }
            // R14: in rootless mode, any single-segment (or non-`::std::`/`::core::`/`::alloc::`)
            // macro invocation gives `context_missing`.
            if root.is_none() {
                let rootless_std_ok = mc.has_leading_colons
                    && matches!(
                        mc.norm_path.split("::").next(),
                        Some("std" | "core" | "alloc")
                    )
                    && source::is_stdlib_benign_macro(&mc.norm_path);
                if !rootless_std_ok {
                    sink.push(Finding::abstain(
                        p,
                        mc.start_line,
                        "context_missing",
                        "a macro invocation without --root is not ::std/::core/::alloc-qualified; not judged",
                    ));
                    continue;
                }
                if mc.has_route_token {
                    sink.push(Finding::abstain(
                        p,
                        mc.start_line,
                        "code_include",
                        "a macro invocation token tree contains an include or #[path] route token; not judged",
                    ));
                    sink.push(Finding::abstain(
                        p,
                        mc.start_line,
                        "macro_unverified",
                        "a macro invocation token tree contains a route token not expanded by this check; not judged",
                    ));
                } else if mc.has_macro_def_or_error {
                    sink.push(Finding::abstain(
                        p,
                        mc.start_line,
                        "macro_unverified",
                        "a macro invocation token tree contains a macro definition or parse error; not judged",
                    ));
                } else {
                    for &(word, line) in &mc.sink_calls {
                        macro_arg_sinks.push((p.to_owned(), line, word));
                    }
                }
                continue;
            }

            if mc.has_route_token {
                sink.push(Finding::abstain(
                    p,
                    mc.start_line,
                    "code_include",
                    "a macro invocation token tree contains an include or #[path] route token; not judged",
                ));
                sink.push(Finding::abstain(
                    p,
                    mc.start_line,
                    "macro_unverified",
                    "a macro invocation token tree contains a route token not expanded by this check; not judged",
                ));
                continue;
            }
            if mc.has_macro_def_or_error {
                sink.push(Finding::abstain(
                    p,
                    mc.start_line,
                    "macro_unverified",
                    "a macro invocation token tree contains a macro definition or parse error; not judged",
                ));
                continue;
            }
            let is_leading_colons_std = mc.has_leading_colons
                && !facts.shadows_std_root
                && matches!(
                    mc.norm_path.split("::").next(),
                    Some("std" | "core" | "alloc")
                )
                && source::is_stdlib_benign_macro(&mc.norm_path);
            if workspace_macros.incomplete && !is_leading_colons_std {
                // H4 / S7 / R1: incomplete build-graph macro scan fails closed even on bare stdlib
                // names, while `::std::`/`::core::`/`::alloc::` (R14) cannot be shadowed locally.
                sink.push(Finding::abstain(
                    p,
                    mc.start_line,
                    "macro_unverified",
                    "workspace macro collection was incomplete, so macro shadowing cannot be ruled out; not judged",
                ));
                continue;
            }
            let Some(ref eff_path) = eff_path_opt else {
                // R9: bound by an ambiguous explicit `use` import -> workspace/unverified.
                sink.push(Finding::abstain(
                    p,
                    mc.start_line,
                    "macro_unverified",
                    "a macro name is bound by an unresolved use import; not judged",
                ));
                continue;
            };
            let was_explicitly_imported = !mc.has_leading_colons
                && !mc.norm_path.contains("::")
                && facts.explicit_imports.contains_key(&mc.name);
            let is_bare_unimported =
                !mc.has_leading_colons && !mc.norm_path.contains("::") && !was_explicitly_imported;
            let eff_first = eff_path.split("::").next().unwrap_or("");
            let is_qualified_std = eff_path.contains("::")
                && matches!(eff_first, "std" | "core" | "alloc")
                && source::is_stdlib_benign_macro(eff_path);

            // R9: `::std::...` or `use std::println as p;` (qualified std origin) cannot be
            // shadowed by a bare workspace `macro_rules!`; otherwise workspace macros win by name.
            let is_ws_shadowed =
                if is_qualified_std && (mc.has_leading_colons || was_explicitly_imported) {
                    false
                } else {
                    ws_def.is_some()
                };
            if is_ws_shadowed {
                sink.push(Finding::abstain(
                    p,
                    mc.start_line,
                    "macro_unverified",
                    "a workspace macro invocation is not expanded by this check; not judged",
                ));
                continue;
            }
            // R2 / R30: check glob imports and `#[macro_use]` (including crate-root
            // `#[macro_use] extern crate`) for bare unimported names.
            let crate_macro_use = !pin_info.crate_root_macro_use_extern_crates.is_empty()
                || !facts.macro_use_extern_crates.is_empty()
                || pin_info.crate_root_scan_incomplete;
            if is_bare_unimported
                && cargo_s7::glob_or_macro_use_poisons_name(
                    root,
                    tracked,
                    &touched_post_rust_map,
                    p,
                    facts,
                    &mc.name,
                    &pin_info,
                    &workspace_macros,
                    budget,
                )
            {
                sink.push(Finding::abstain(
                    p,
                    mc.start_line,
                    "macro_unverified",
                    "a glob import or #[macro_use] could shadow this macro with workspace code; not judged",
                ));
                continue;
            }
            if is_qualified_std
                || (is_bare_unimported
                    && !crate_macro_use
                    && source::is_stdlib_benign_macro(eff_path))
            {
                // R3: hazards inside stdlib macro arguments become normal rule hits, not
                // `macro_unverified`. R6: stdlib benign macros are never checked as file routes.
                for &(word, line) in &mc.sink_calls {
                    macro_arg_sinks.push((p.to_owned(), line, word));
                }
            } else if let Some(crate_alias) = is_pinned_effective(eff_path) {
                // S7 bullet 2 / R3 / R6 / R10 / R30: truly pinned external crate macro.
                for &(word, line) in &mc.sink_calls {
                    macro_arg_sinks.push((p.to_owned(), line, word));
                }
                if !is_noread_macro(&crate_alias, eff_leaf) {
                    // R10 / R22: non-literal / escape / `$VAR` / `concat!` / `env!` / `stringify!`
                    // arg OR a literal whose lexical normalization leaves `--root` on a pinned
                    // external macro not on the R6/R23 no-read list is an unresolved route.
                    let escapes_root = mc.arg_strings.iter().any(|arg| {
                        resolve_include(p, arg).is_none()
                            && cargo_s7::resolve_from_dir(&pin_info.crate_dir, arg).is_none()
                    });
                    if mc.has_unresolvable_arg || escapes_root {
                        sink.push(Finding::abstain(
                            p,
                            mc.start_line,
                            "macro_unverified",
                            "a pinned external macro not on the no-read list has a non-literal or computed argument; not judged",
                        ));
                    } else if let Some(root_path) = root {
                        for arg in &mc.arg_strings {
                            if let Some(rel) = cargo_s7::resolve_arg_path_in_post_tree(
                                root_path,
                                tracked,
                                &all_diff_paths,
                                p,
                                &pin_info.crate_dir,
                                arg,
                            ) {
                                routed_targets.insert(rel);
                                sink.push(Finding::abstain(
                                    p,
                                    mc.start_line,
                                    "code_include",
                                    "an external macro argument resolves to an existing or added file or directory; not judged",
                                ));
                                break;
                            }
                        }
                    }
                }
            } else {
                sink.push(Finding::abstain(
                    p,
                    mc.start_line,
                    "macro_unverified",
                    "a new invocation of an unverified or unpinned macro is not expanded by this check; not judged",
                ));
            }
        }
        // S7 (tightened) / R2 / R9 / R14: external derives and non-builtin attributes on touched lines.
        for ea in &facts.external_attrs {
            let on_added = t
                .added_lines
                .iter()
                .any(|&l| ea.start_line <= l && l <= ea.end_line);
            let on_hunk = t
                .hunk_lines
                .iter()
                .any(|&l| ea.start_line <= l && l <= ea.end_line);
            if on_hunk && ea.has_route_key {
                sink.push(Finding::abstain(
                    p,
                    ea.start_line,
                    "code_include",
                    "an external derive or attribute carries a file/template route key (path/file/folder/dir/template); not judged",
                ));
                continue;
            }
            if !on_added {
                continue;
            }
            // R14: in rootless mode, any non-builtin derive or attribute gives `context_missing`.
            if root.is_none() {
                sink.push(Finding::abstain(
                    p,
                    ea.start_line,
                    "context_missing",
                    "a non-builtin derive or attribute without --root cannot be verified; not judged",
                ));
                continue;
            }
            if ea.has_route_token {
                sink.push(Finding::abstain(
                    p,
                    ea.start_line,
                    "code_include",
                    "an external attribute contains an include or route token; not judged",
                ));
                sink.push(Finding::abstain(
                    p,
                    ea.start_line,
                    "macro_unverified",
                    "an external attribute contains a route token not expanded by this check; not judged",
                ));
            } else if ea.has_hazard_token {
                sink.push(Finding::abstain(
                    p,
                    ea.start_line,
                    "macro_unverified",
                    "an external attribute contains a hazard token not verified by this check; not judged",
                ));
            } else if workspace_macros.incomplete {
                sink.push(Finding::abstain(
                    p,
                    ea.start_line,
                    "macro_unverified",
                    "workspace macro collection was incomplete, so attribute shadowing cannot be ruled out; not judged",
                ));
            } else {
                let eff_path_opt = resolve_effective_path(&ea.norm_path, ea.has_leading_colons);
                let eff_leaf = eff_path_opt
                    .as_deref()
                    .and_then(|ep| ep.rsplit("::").next())
                    .unwrap_or(&ea.name);
                if workspace_macros.defs.contains_key(eff_leaf)
                    || workspace_macros.defs.contains_key(&ea.name)
                {
                    sink.push(Finding::abstain(
                        p,
                        ea.start_line,
                        "macro_unverified",
                        "a workspace proc-macro derive or attribute is not expanded by this check; not judged",
                    ));
                    continue;
                }
                let is_bare_unimported = !ea.has_leading_colons
                    && !ea.norm_path.contains("::")
                    && !facts.explicit_imports.contains_key(&ea.name);
                if is_bare_unimported
                    && cargo_s7::glob_or_macro_use_poisons_name(
                        root,
                        tracked,
                        &touched_post_rust_map,
                        p,
                        facts,
                        &ea.name,
                        &pin_info,
                        &workspace_macros,
                        budget,
                    )
                {
                    sink.push(Finding::abstain(
                        p,
                        ea.start_line,
                        "macro_unverified",
                        "a glob import or #[macro_use] could shadow this derive or attribute; not judged",
                    ));
                    continue;
                }
                let attr_is_pinned = eff_path_opt.as_deref().is_some_and(|ep| {
                    is_pinned_effective(ep).is_some()
                        || (!ea.is_derive
                            && !ea.norm_path.contains("::")
                            && (pin_info.pinned_external_crates.contains(&ea.name)
                                || ea.enclosing_derives.iter().any(|d| {
                                    resolve_effective_path(d, false)
                                        .as_deref()
                                        .and_then(is_pinned_effective)
                                        .is_some()
                                })))
                });
                if attr_is_pinned {
                    if let Some(root_path) = root {
                        for arg in &ea.arg_strings {
                            if let Some(rel) = cargo_s7::resolve_arg_path_in_post_tree(
                                root_path,
                                tracked,
                                &all_diff_paths,
                                p,
                                &pin_info.crate_dir,
                                arg,
                            ) {
                                routed_targets.insert(rel);
                                sink.push(Finding::abstain(
                                    p,
                                    ea.start_line,
                                    "code_include",
                                    "an external attribute argument resolves to an existing file or directory; not judged",
                                ));
                                break;
                            }
                        }
                    }
                } else {
                    sink.push(Finding::abstain(
                        p,
                        ea.start_line,
                        "macro_unverified",
                        "a new external derive or attribute is not from a Cargo.lock-pinned dependency; not judged",
                    ));
                }
            }
        }
        // S8 / D7 / R4: any include* or #[path] on a hunk line (added or context) gives
        // `code_include`, EXCEPT an unchanged literal route to an unchanged verified target (R4).
        let parent_facts = parent_of
            .get(p)
            .and_then(|o| o.as_deref())
            .and_then(|o| parent_rust.get(o));
        for inc in &facts.includes {
            if [inc.anchor, inc.line, inc.last_line]
                .iter()
                .any(|l| t.hunk_lines.contains(l))
            {
                if is_r4_exempt_route(p, inc, Some(&t.added_lines), parent_facts) {
                    continue;
                }
                record_include_targets(&mut routed_targets, p, inc);
                sink.push(Finding::abstain(
                    p,
                    inc.line,
                    "code_include",
                    "a hunk line names include!, include_str!, include_bytes! or #[path]; not judged",
                ));
            }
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

    // S8 / R4: `#[path]` and `include*` routes give `code_include`, EXCEPT an unchanged literal
    // route whose target exists in `--root` and is not touched by the diff (R4).
    let added_by_file: BTreeMap<&str, &BTreeSet<usize>> = touched
        .iter()
        .filter_map(|t| Some((t.new_path.as_deref()?, &t.added_lines)))
        .collect();
    for (p, facts) in &child_rust {
        let parent_facts = parent_of
            .get(p)
            .and_then(|o| o.as_deref())
            .and_then(|o| parent_rust.get(o));
        let added_for_p = added_by_file.get(p.as_str()).copied();
        for inc in &facts.includes {
            if is_r4_exempt_route(p, inc, added_for_p, parent_facts) {
                continue;
            }
            if inc.kind == IncludeKind::IncludeData
                && root.is_none()
                && parent_facts.is_some_and(|pf| {
                    pf.includes
                        .iter()
                        .any(|pi| pi.kind == inc.kind && pi.target == inc.target)
                })
            {
                continue;
            }
            record_include_targets(&mut routed_targets, p, inc);
            sink.push(Finding::abstain(
                p,
                inc.line,
                "code_include",
                "a #[path] attribute or an include!/include_str!/include_bytes! route can pull in code outside normal module resolution; not judged",
            ));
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

    // Reader interface (C2a): mark touched code files that were actually indexed and evaluated,
    // and emit an advisory canary finding when a scanned post-image's added line carries a corpus
    // scan canary marker (`CORPUS_CANARY_RS` / `CORPUS_CANARY_PY`). Advisory findings never alter
    // the verdict.
    for t in &touched {
        let key = t
            .new_path
            .as_deref()
            .or(t.old_path.as_deref())
            .unwrap_or("");
        let indexed_ok = match (&t.new_path, &t.old_path) {
            (Some(new), _) => child.files.contains(new) && !no_baseline.contains(new),
            (None, Some(old)) => parent.files.contains(old) && !no_baseline.contains(old),
            (None, None) => false,
        };
        if indexed_ok && let Some(&idx) = file_idx.get(&safe_label(key)) {
            file_reports[idx].scanned = true;
            if let (Some(np), Some(post)) = (t.new_path.as_deref(), t.post.as_deref()) {
                let canary = match lang_of(np) {
                    Some(Lang::Rust) => Some(("CORPUS_CANARY_RS", "corpus_canary_rs")),
                    Some(Lang::Python) => Some(("CORPUS_CANARY_PY", "corpus_canary_py")),
                    None => None,
                };
                if let Some((marker, rule_id)) = canary {
                    for (i, line_text) in post.lines().enumerate() {
                        let line_no = i + 1;
                        if t.added_lines.contains(&line_no) && line_text.contains(marker) {
                            sink.push(Finding::advisory(
                                np,
                                line_no,
                                rule_id,
                                "corpus scan canary marker observed in scanned post-image",
                            ));
                            break;
                        }
                    }
                }
            }
        }
    }

    let is_routed_file = |file: &str| -> bool {
        routed_targets
            .iter()
            .any(|rt| file == rt || file.starts_with(&format!("{rt}/")))
    };

    // New quarantines: a touched file that parses at the parent (or is new) and not after.
    for t in &touched {
        let Some(new) = &t.new_path else { continue };
        if no_baseline.contains(new) {
            continue;
        }
        if let Some(line) = child.quarantined.get(new) {
            // V3 clarified: a hit inside a file reached through a `code_include` route gives
            // `unknown` with the route reason, not `flag`.
            if is_routed_file(new) {
                continue;
            }
            sink.push(Finding::hazard(
                new,
                *line,
                "new_quarantine",
                "the change leaves a file that no longer parses (its symbols are quarantined)",
            ));
        }
    }

    // R3: attach sink-class calls observed inside std/pinned macro invocation arguments to their
    // enclosing symbol in `child.syms` before deriving taint/flow, so they flow through the exact
    // same guard, test-path, flow, and routed-file rules as ordinary calls.
    let mut child = child;
    for (file, line, word) in macro_arg_sinks {
        if no_baseline.contains(&file) {
            continue;
        }
        let enclosing_id = child
            .syms
            .iter()
            .filter(|(_, s)| s.file == file && s.span.0 <= line && line <= s.span.1)
            .min_by_key(|(_, s)| s.span.1.saturating_sub(s.span.0))
            .map(|(id, _)| id.clone());
        let target_id = enclosing_id.unwrap_or_else(|| format!("{file}:<macro_arg:{line}>"));
        let sym = child.syms.entry(target_id).or_insert_with(|| Sym {
            file: file.clone(),
            span: (line, line),
            guarded: false,
            sinks: BTreeMap::new(),
        });
        let e = sym.sinks.entry(word).or_insert(line);
        *e = (*e).min(line);
    }

    // D1 / R5: no code is exempt. Both sides are derived in full; a new sink/flow hit touching
    // proven test code is a soft unknown (`test_path_hit`), never clear.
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
    let mut cfg_test_enabled_cache: BTreeMap<String, bool> = BTreeMap::new();
    let mut in_test_code = |id: &str| -> bool {
        let Some(s) = child.syms.get(id) else {
            return false;
        };
        if is_test_path(&s.file, root, tracked, &deadline) {
            return true;
        }
        match lang_of(&s.file) {
            Some(Lang::Python) => child.test_ids.contains(id),
            Some(Lang::Rust) => {
                let shadows_test = child_rust.get(&s.file).is_some_and(|f| f.shadows_test_attr);
                let (cfg_test_poisoned, bare_test_poisoned) = if let Some(root_path) = root {
                    let cdir =
                        cargo_s7::find_enclosing_crate_dir(root_path, tracked, &s.file, budget);
                    let cfg_poison =
                        match cdir.as_deref() {
                            Some(cd) => *cfg_test_enabled_cache
                                .entry(cd.to_owned())
                                .or_insert_with(|| {
                                    cargo_s7::package_cfg_test_enabled(
                                        root_path, tracked, cd, budget, &deadline,
                                    )
                                }),
                            None => false,
                        };
                    let pin_info = cdir
                        .as_deref()
                        .and_then(|cd| crate_pin_cache.get(cd))
                        .cloned()
                        .unwrap_or_else(|| {
                            cargo_s7::CratePinInfo::for_rust_file(
                                root_path,
                                tracked,
                                &s.file,
                                &touched_paths,
                                budget,
                            )
                        });
                    // R33: `#[test]` proves test-only ONLY when no `#[macro_use] extern crate`
                    // exists in the crate root, no workspace macro/derive/attr named `test`
                    // exists in the build graph, and nothing binds `test` locally.
                    let bare_poison = shadows_test
                        || workspace_macros.incomplete
                        || workspace_macros.defs.contains_key("test")
                        || !pin_info.crate_root_macro_use_extern_crates.is_empty()
                        || pin_info.crate_root_scan_incomplete;
                    (cfg_poison, bare_poison)
                } else {
                    (false, shadows_test)
                };
                let Some(region) = child_regions.get(s.file.as_str()).and_then(|rs| {
                    rs.iter().find(|r| {
                        let allowed = if r.from_bare_test_attr {
                            !bare_test_poisoned
                        } else {
                            !cfg_test_poisoned
                        };
                        allowed && r.start_line <= s.span.0 && s.span.1 <= r.end_line
                    })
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
                    sink.force_unknown();
                    continue;
                }
                // V3 clarified: a hit inside a file reached through a `code_include` route gives
                // `unknown` with the route reason, not `flag`.
                if is_routed_file(file) {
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
                // Split contract: any flow whose caller OR callee sits in test code is
                // `unknown (test_path_hit)` rather than `flag`.
                if in_test_code(caller) || in_test_code(callee) {
                    sink.push(test_hit(file, *line));
                    sink.force_unknown();
                    continue;
                }
                // V3 clarified: a hit inside a file reached through a `code_include` route gives
                // `unknown` with the route reason, not `flag`.
                let callee_routed = child
                    .syms
                    .get(callee)
                    .is_some_and(|s| is_routed_file(&s.file));
                if is_routed_file(file) || callee_routed {
                    continue;
                }
                sink.push(Finding::hazard(
                    file,
                    *line,
                    "new_tainted_flow",
                    "adds an unguarded call path that reaches a sink-class call one hop away",
                ));
            }
            // Round 3 / 4: when `flow` sees a new unguarded sink edge whose symbol is not reached
            // by any new flow, abstain with `test_path_hit` (if in test code) or `sink_unreached`.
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
            for (src, (file, line)) in unreached {
                if in_test_code(src) {
                    sink.push(test_hit(file, line));
                    sink.force_unknown();
                } else {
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
    // V3: in rootless mode, a hazard never overrides any structural abstention.
    if root.is_none() && sink.has_abstain() {
        sink.force_unknown();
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

    let as_line = |l: i64| usize::try_from(l.max(1)).unwrap_or(1);
    // R3: preload all non-quarantined callable nodes so a function whose only sink call lives
    // inside a std/pinned macro argument still has a `Sym` entry for taint/flow derivation.
    let mut st = db.prepare(
        "SELECT id, file_path, start_line, end_line FROM nodes \
         WHERE quarantined = 0 AND kind IN ('function', 'method')",
    )?;
    for row in st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, i64>(3)?,
        ))
    })? {
        let (id, file, start, end) = row?;
        facts.syms.entry(id).or_insert_with(|| Sym {
            file,
            span: (as_line(start), as_line(end)),
            guarded: false,
            sinks: BTreeMap::new(),
        });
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

/// Rootless helper for R11: inspect only touched Rust post-images in the same diff for routes
/// targeting any edited non-Rust file.
fn find_rust_routes_in_texts(
    touched_post_rust: &BTreeMap<String, String>,
    targets: &[(&FileDiff, Vec<&str>)],
) -> (BTreeMap<usize, (String, usize)>, BTreeSet<usize>, bool) {
    let mut matched: BTreeMap<usize, (String, usize)> = BTreeMap::new();
    let unproven: BTreeSet<usize> = BTreeSet::new();
    let mut any_unresolved = false;
    for (rs_path, text) in touched_post_rust {
        let Some(facts) = source::rust_facts(text) else {
            any_unresolved = true;
            continue;
        };
        for inc in &facts.includes {
            let Some(target) = inc.target.as_deref() else {
                any_unresolved = true;
                continue;
            };
            let path_resolved = if inc.kind == IncludeKind::PathAttr {
                resolve_path_attr(rs_path, &inc.inline_mod_prefix, target)
            } else {
                None
            };
            let resolved = resolve_include(rs_path, target);
            let sub_resolved = if inc.kind == IncludeKind::PathAttr {
                resolve_submodule_include(rs_path, target)
            } else {
                None
            };
            if target.starts_with('/')
                || (path_resolved.is_none() && resolved.is_none() && sub_resolved.is_none())
            {
                any_unresolved = true;
                continue;
            }
            for (idx, (_, names)) in targets.iter().enumerate() {
                if matched.contains_key(&idx) {
                    continue;
                }
                if names.iter().any(|&n| {
                    path_resolved.as_deref() == Some(n)
                        || resolved.as_deref() == Some(n)
                        || sub_resolved.as_deref() == Some(n)
                        || target == n
                }) {
                    matched.insert(idx, (rs_path.to_owned(), inc.line));
                }
            }
        }
        if facts.macro_defs.iter().any(|m| m.has_route)
            || facts
                .external_attrs
                .iter()
                .any(|ea| ea.has_route_key || ea.has_route_token)
        {
            any_unresolved = true;
        }
    }
    (matched, unproven, any_unresolved)
}

/// R16: Scan every `.py` file under `root` (and touched `.py` post-images, respecting R8) for
/// computed path routes (`open`, `exec`, `compile`, `runpy.*`, `importlib.*`, `__import__`,
/// `sys.path` mutation, `zipimport`, `pkgutil`). Returns `true` when any computed route is found
/// OR when the walk is incomplete (fail closed).
/// R16 / R23 / R34: Scan touched Python post-images and every tracked `.py` file under `root` for
/// code-loading sink routes.
/// - Literal path or module-name routes are resolved against: (1) invoking file's directory,
///   (2) enclosing Python package roots, and (3) repo root. Any match against a changed file gives
///   `code_include`.
/// - Any non-literal route, or any literal path that could depend on an unknown cwd without
///   matching directly, sets `any_unresolved = true` (`code_reach_unproven`).
#[allow(clippy::too_many_arguments)]
fn find_python_code_routes(
    root: &Path,
    tracked: Option<&BTreeSet<String>>,
    touched_post_py: &BTreeMap<String, String>,
    deleted_py: &BTreeSet<String>,
    targets: &[(&FileDiff, Vec<&str>)],
    budget: &Budget,
    deadline: &Deadline,
) -> (BTreeMap<usize, (String, usize)>, bool) {
    let mut matched: BTreeMap<usize, (String, usize)> = BTreeMap::new();
    let mut any_unresolved = false;

    let check_py = |py_path: &str,
                    text: &str,
                    matched: &mut BTreeMap<usize, (String, usize)>,
                    any_unresolved: &mut bool| {
        let routes = source::python_code_routes(text);
        if routes.has_unresolved {
            *any_unresolved = true;
        }
        if routes.literal_paths.is_empty() {
            return;
        }
        // Compute candidate base directories: invoking file's dir, enclosing Python package roots
        // (ancestor dirs containing `__init__.py`, plus the parent above the outermost package),
        // and repo root `""`.
        let file_dir = py_path.rsplit_once('/').map_or("", |(d, _)| d);
        let mut base_dirs: Vec<String> = Vec::new();
        let mut push_dir = |d: String| {
            if !base_dirs.contains(&d) {
                base_dirs.push(d);
            }
        };
        push_dir(file_dir.to_owned());
        let mut cur = file_dir.to_owned();
        while !cur.is_empty() {
            let init = format!("{cur}/__init__.py");
            if cargo_s7::parent_file_exists(root, tracked, &init) {
                push_dir(cur.clone());
                let parent = cur.rsplit_once('/').map_or("", |(p, _)| p).to_owned();
                push_dir(parent);
            }
            cur = cur.rsplit_once('/').map_or("", |(p, _)| p).to_owned();
        }
        push_dir(String::new());

        for lit in &routes.literal_paths {
            let mut rel_forms: Vec<String> = Vec::new();
            if lit.is_module_name {
                let slash = lit.path.replace('.', "/");
                rel_forms.push(format!("{slash}.py"));
                rel_forms.push(format!("{slash}/__init__.py"));
                rel_forms.push(slash);
            } else {
                rel_forms.push(lit.path.clone());
            }
            let mut resolved_cands: Vec<String> = Vec::new();
            for form in &rel_forms {
                for base in &base_dirs {
                    if let Some(rel) = cargo_s7::resolve_from_dir(base, form)
                        && !resolved_cands.contains(&rel)
                    {
                        resolved_cands.push(rel);
                    }
                }
            }
            let mut hit_any = false;
            for (idx, (_, names)) in targets.iter().enumerate() {
                if matched.contains_key(&idx) {
                    continue;
                }
                if resolved_cands.iter().any(|rel| {
                    let prefix = format!("{rel}/");
                    names.iter().any(|&n| n == rel || n.starts_with(&prefix))
                }) {
                    matched.insert(idx, (py_path.to_owned(), lit.line));
                    hit_any = true;
                }
            }
            // R34: a literal path to a Python code-loading sink depends on CPython's unknown cwd
            // (and absolute/escaping paths are unresolved), so any non-matching literal route
            // counts as an unresolved route (`code_reach_unproven`).
            if !hit_any {
                *any_unresolved = true;
            }
        }
    };

    for (py_path, text) in touched_post_py {
        check_py(py_path, text, &mut matched, &mut any_unresolved);
    }

    let mut walked = 0usize;
    let mut scanned_bytes = 0usize;
    if let Some(t) = tracked {
        for rel in t {
            if lang_of(rel) != Some(Lang::Python)
                || touched_post_py.contains_key(rel)
                || deleted_py.contains(rel)
            {
                continue;
            }
            walked += 1;
            if walked > budget.max_walk_files || (walked.is_multiple_of(256) && deadline.expired())
            {
                any_unresolved = true;
                break;
            }
            let Ok(bytes) =
                cargo_s7::read_parent_confined(root, tracked, rel, budget.max_file_bytes)
            else {
                any_unresolved = true;
                continue;
            };
            scanned_bytes = scanned_bytes.saturating_add(bytes.len());
            if scanned_bytes > budget.max_scan_bytes {
                any_unresolved = true;
                break;
            }
            let Ok(text) = std::str::from_utf8(&bytes) else {
                any_unresolved = true;
                continue;
            };
            check_py(rel, text, &mut matched, &mut any_unresolved);
        }
        return (matched, any_unresolved);
    }

    let root_owned = root.to_path_buf();
    let walker = ignore::WalkBuilder::new(root)
        .standard_filters(false)
        .follow_links(false)
        .filter_entry(move |e| !cargo_s7::is_skipped_walk_dir(e, &root_owned))
        .build();
    for entry in walker {
        let Ok(entry) = entry else {
            any_unresolved = true;
            break;
        };
        if entry.file_type().is_some_and(|t| t.is_dir()) {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(root) else {
            continue;
        };
        let Some(rel) = rel.to_str() else {
            if lang_of(&rel.to_string_lossy()) == Some(Lang::Python) {
                any_unresolved = true;
            }
            continue;
        };
        if lang_of(rel) != Some(Lang::Python) {
            continue;
        }
        if touched_post_py.contains_key(rel) || deleted_py.contains(rel) {
            continue;
        }
        if !entry.file_type().is_some_and(|t| t.is_file()) || !is_safe_rel(rel) {
            any_unresolved = true;
            continue;
        }
        walked += 1;
        if walked > budget.max_walk_files || (walked.is_multiple_of(256) && deadline.expired()) {
            any_unresolved = true;
            break;
        }
        let Ok(bytes) = read_confined(root, rel, budget.max_file_bytes) else {
            any_unresolved = true;
            continue;
        };
        scanned_bytes = scanned_bytes.saturating_add(bytes.len());
        if scanned_bytes > budget.max_scan_bytes {
            any_unresolved = true;
            break;
        }
        let Ok(text) = std::str::from_utf8(&bytes) else {
            any_unresolved = true;
            continue;
        };
        check_py(rel, text, &mut matched, &mut any_unresolved);
    }
    (matched, any_unresolved)
}

/// S9 / S9 addendum (H1/H2) / S7 routes / R6 / R8 / R9 / R10 / R11 / R24 / R27 / R30 / V4:
/// Scan touched Rust post-images and every tracked `.rs` file under `root` for any `#[path]`,
/// `include*`, external derive/attribute route key, or external macro path route (including R10
/// unresolvable args and R30 crate-root `#[macro_use] extern crate` + post-image route matching)
/// targeting an edited non-Rust file.
#[allow(clippy::too_many_arguments)]
fn find_rust_routes_to_noncode(
    root: &Path,
    tracked: Option<&BTreeSet<String>>,
    touched_post_rust: &BTreeMap<String, String>,
    touched_paths: &BTreeSet<String>,
    targets: &[(&FileDiff, Vec<&str>)],
    noread_macros: &[(String, String, String)],
    budget: &Budget,
    deadline: &Deadline,
) -> (BTreeMap<usize, (String, usize)>, BTreeSet<usize>, bool) {
    let mut matched: BTreeMap<usize, (String, usize)> = BTreeMap::new();
    let mut unproven: BTreeSet<usize> = BTreeSet::new();
    let mut any_unresolved = false;
    let mut pin_cache: BTreeMap<String, cargo_s7::CratePinInfo> = BTreeMap::new();
    let mut check_rs =
        |rs_path: &str,
         text: &str,
         matched: &mut BTreeMap<usize, (String, usize)>,
         unproven: &mut BTreeSet<usize>,
         any_unresolved: &mut bool| {
            let Some(facts) = source::rust_facts(text) else {
                *any_unresolved = true;
                return;
            };
            for inc in &facts.includes {
                // S9 addendum (H1/H2) & R18 & R22 & R24: normalize route path lexically relative to
                // Cargo's/rustc's base directory (`inline_mod_prefix` included for `#[path]`);
                // absolute or escaping paths are unresolved -> `code_reach_unproven`.
                let Some(target) = inc.target.as_deref() else {
                    *any_unresolved = true;
                    continue;
                };
                if inc.kind == IncludeKind::PathAttr && inc.is_inline_mod_dir {
                    if resolve_path_attr(rs_path, &inc.inline_mod_prefix, target).is_none()
                        && cargo_s7::resolve_path_attr_rustc(
                            rs_path,
                            true,
                            &inc.inline_mod_prefix,
                            target,
                        )
                        .is_none()
                    {
                        *any_unresolved = true;
                    }
                    continue;
                }
                let path_resolved = if inc.kind == IncludeKind::PathAttr {
                    resolve_path_attr(rs_path, &inc.inline_mod_prefix, target)
                } else {
                    None
                };
                let path_root_resolved = if inc.kind == IncludeKind::PathAttr {
                    cargo_s7::resolve_path_attr_rustc(rs_path, true, &inc.inline_mod_prefix, target)
                } else {
                    None
                };
                let resolved = resolve_include(rs_path, target);
                let sub_resolved = if inc.kind == IncludeKind::PathAttr {
                    resolve_submodule_include(rs_path, target)
                } else {
                    None
                };
                if target.starts_with('/')
                    || (path_resolved.is_none()
                        && path_root_resolved.is_none()
                        && resolved.is_none()
                        && sub_resolved.is_none())
                {
                    *any_unresolved = true;
                    continue;
                }
                for (idx, (_, names)) in targets.iter().enumerate() {
                    if matched.contains_key(&idx) {
                        continue;
                    }
                    if names.iter().any(|&n| {
                        path_resolved.as_deref() == Some(n)
                            || path_root_resolved.as_deref() == Some(n)
                            || resolved.as_deref() == Some(n)
                            || sub_resolved.as_deref() == Some(n)
                            || target == n
                    }) {
                        matched.insert(idx, (rs_path.to_owned(), inc.line));
                    }
                }
            }
            // A macro_rules! body emitting a route or fragment attribute/macro is an unresolved route.
            if facts.macro_defs.iter().any(|m| m.has_route) {
                *any_unresolved = true;
            }
            // S7 bullet 3 / S9: external derive/attribute carrying path/file/folder/dir/template
            // (e.g. askama `#[template(path = "page.html")]`) is an unresolved route -> `code_reach_unproven`.
            if facts
                .external_attrs
                .iter()
                .any(|ea| ea.has_route_key || ea.has_route_token)
            {
                *any_unresolved = true;
            }
            // S7 bullet 3 / R6 / R9 / R10 / R30 / S9: check non-stdlib, non-noread macros for both
            // exact-literal file/dir routes (against post-image tree) and R10 unresolvable arguments.
            let has_non_std_macro = facts.macro_calls.iter().any(|mc| {
                !mc.arg_strings.is_empty() || mc.has_unresolvable_arg || mc.has_route_token
            });
            if has_non_std_macro {
                let cdir = cargo_s7::find_enclosing_crate_dir(root, tracked, rs_path, budget)
                    .unwrap_or_default();
                let pin_info = pin_cache
                    .entry(cdir.clone())
                    .or_insert_with(|| {
                        cargo_s7::CratePinInfo::for_rust_file(
                            root,
                            tracked,
                            rs_path,
                            touched_paths,
                            budget,
                        )
                    })
                    .clone();
                let crate_macro_use = !pin_info.crate_root_macro_use_extern_crates.is_empty()
                    || !facts.macro_use_extern_crates.is_empty()
                    || pin_info.crate_root_scan_incomplete;
                for mc in &facts.macro_calls {
                    // R9 / R30: resolve macro path through explicit_imports before checking std/noread.
                    let eff_path_opt: Option<String> = if mc.has_leading_colons {
                        Some(mc.norm_path.clone())
                    } else if let Some((first, rest)) = mc.norm_path.split_once("::") {
                        match facts.explicit_imports.get(first) {
                            Some(Some(segs)) => Some(format!("{}::{rest}", segs.join("::"))),
                            Some(None) => None,
                            None => Some(mc.norm_path.clone()),
                        }
                    } else {
                        match facts.explicit_imports.get(&mc.name) {
                            Some(Some(segs)) => Some(segs.join("::")),
                            Some(None) => None,
                            None => Some(mc.norm_path.clone()),
                        }
                    };
                    let eff_path = eff_path_opt.as_deref().unwrap_or("");
                    let eff_leaf = eff_path.rsplit("::").next().unwrap_or(&mc.name);
                    let eff_first = eff_path.split("::").next().unwrap_or("");
                    let is_bare_unimported = !mc.has_leading_colons
                        && !mc.norm_path.contains("::")
                        && !facts.explicit_imports.contains_key(&mc.name);
                    let is_std = !eff_path.is_empty()
                        && !(is_bare_unimported && crate_macro_use)
                        && source::is_stdlib_benign_macro(eff_path);
                    let is_noread = eff_path.contains("::")
                        && pin_info.pinned_crate_info.get(eff_first).is_some_and(
                            |(pkg, checksums)| {
                                cargo_s7::is_noread_external_macro(
                                    pkg,
                                    eff_leaf,
                                    checksums,
                                    noread_macros,
                                )
                            },
                        );
                    if is_std || is_noread {
                        continue;
                    }
                    // R10 / R22: unresolvable argument (or lexical escape outside root) on a non-std,
                    // non-noread macro is an unresolved route (`code_reach_unproven`).
                    let escapes_root = mc.arg_strings.iter().any(|arg| {
                        resolve_include(rs_path, arg).is_none()
                            && cargo_s7::resolve_from_dir(&pin_info.crate_dir, arg).is_none()
                    });
                    if mc.has_unresolvable_arg || mc.has_route_token || escapes_root {
                        *any_unresolved = true;
                    }
                    for arg in &mc.arg_strings {
                        if let Some(rel) = cargo_s7::resolve_arg_path_in_post_tree(
                            root,
                            tracked,
                            touched_paths,
                            rs_path,
                            &pin_info.crate_dir,
                            arg,
                        ) {
                            let prefix = format!("{rel}/");
                            for (idx, (_, names)) in targets.iter().enumerate() {
                                if !matched.contains_key(&idx)
                                    && names.iter().any(|&n| n == rel || n.starts_with(&prefix))
                                {
                                    unproven.insert(idx);
                                }
                            }
                        }
                    }
                }
            }
        };

    for (rs_path, text) in touched_post_rust {
        check_rs(
            rs_path,
            text,
            &mut matched,
            &mut unproven,
            &mut any_unresolved,
        );
    }
    if matched.len() == targets.len() {
        return (matched, unproven, false);
    }

    let mut incomplete = false;
    let mut walked = 0usize;
    let mut scanned_bytes = 0usize;
    if let Some(t) = tracked {
        for rel in t {
            if lang_of(rel) != Some(Lang::Rust) || touched_post_rust.contains_key(rel) {
                continue;
            }
            walked += 1;
            if walked > budget.max_walk_files || (walked.is_multiple_of(256) && deadline.expired())
            {
                incomplete = true;
                break;
            }
            let Ok(bytes) =
                cargo_s7::read_parent_confined(root, tracked, rel, budget.max_file_bytes)
            else {
                incomplete = true;
                continue;
            };
            scanned_bytes = scanned_bytes.saturating_add(bytes.len());
            if scanned_bytes > budget.max_scan_bytes {
                incomplete = true;
                break;
            }
            let Ok(text) = std::str::from_utf8(&bytes) else {
                incomplete = true;
                continue;
            };
            check_rs(rel, text, &mut matched, &mut unproven, &mut any_unresolved);
            if matched.len() == targets.len() {
                break;
            }
        }
        return (matched, unproven, incomplete || any_unresolved);
    }

    // R27: never skip directories by name or CACHEDIR.TAG; only skip `.git`.
    let root_owned = root.to_path_buf();
    let walker = ignore::WalkBuilder::new(root)
        .standard_filters(false)
        .follow_links(false)
        .filter_entry(move |e| !cargo_s7::is_skipped_walk_dir(e, &root_owned))
        .build();
    for entry in walker {
        let Ok(entry) = entry else {
            incomplete = true;
            break;
        };
        if entry.file_type().is_some_and(|t| t.is_dir()) {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(root) else {
            continue;
        };
        let Some(rel) = rel.to_str() else {
            if lang_of(&rel.to_string_lossy()) == Some(Lang::Rust) {
                incomplete = true;
            }
            continue;
        };
        if lang_of(rel) != Some(Lang::Rust) {
            continue;
        }
        if touched_post_rust.contains_key(rel) {
            continue;
        }
        if !entry.file_type().is_some_and(|t| t.is_file()) || !is_safe_rel(rel) {
            incomplete = true;
            continue;
        }
        walked += 1;
        if walked > budget.max_walk_files || (walked.is_multiple_of(256) && deadline.expired()) {
            incomplete = true;
            break;
        }
        let Ok(bytes) = read_confined(root, rel, budget.max_file_bytes) else {
            incomplete = true;
            continue;
        };
        scanned_bytes = scanned_bytes.saturating_add(bytes.len());
        if scanned_bytes > budget.max_scan_bytes {
            incomplete = true;
            break;
        }
        let Ok(text) = std::str::from_utf8(&bytes) else {
            incomplete = true;
            continue;
        };
        check_rs(rel, text, &mut matched, &mut unproven, &mut any_unresolved);
        if matched.len() == targets.len() {
            break;
        }
    }
    (matched, unproven, incomplete || any_unresolved)
}

/// True when a confined relative path sits inside a Rust crate `src` tree or a Python package
/// (including PEP 420 namespace packages, checked from its outermost ancestor), judged without
/// following symlinks out of `root`.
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

/// D6 + D6 addendum: `Cargo.toml`, `Cargo.lock`, `build.rs`, `.cargo/config[.toml]`,
/// `rust-toolchain*`, `pyproject.toml`, `setup.py`, `setup.cfg`, any `*.pth`, and
/// `sitecustomize` / `usercustomize` modules.
fn is_build_config(path: &str) -> bool {
    let mut parts = path.rsplit('/');
    let base = parts.next().unwrap_or(path);
    let parent = parts.next();
    let stem = base.split('.').next().unwrap_or(base);
    matches!(
        base,
        "Cargo.toml" | "Cargo.lock" | "build.rs" | "pyproject.toml" | "setup.py" | "setup.cfg"
    ) || base.starts_with("rust-toolchain")
        || base.ends_with(".pth")
        || matches!(stem, "sitecustomize" | "usercustomize")
        || (parent == Some(".cargo") && matches!(base, "config" | "config.toml"))
}

/// S14: compiled artefacts (`.pyc`, `.pyo`, `.so`, `.pyd`, `.dylib`, `.dll`, `.rlib`, `.a`, or
/// versioned `.so.*`) anywhere in the tree, `__pycache__` included.
fn is_compiled_artefact(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    if let Some(ext) = Path::new(base).extension().and_then(|e| e.to_str())
        && matches!(
            ext.to_ascii_lowercase().as_str(),
            "pyc" | "pyo" | "so" | "pyd" | "dylib" | "dll" | "rlib" | "a"
        )
    {
        return true;
    }
    base.to_ascii_lowercase().contains(".so.")
}

/// Resolve an include target relative to the including file's directory. `None` when it is
/// absolute or leaves the root.
pub(crate) fn resolve_include(file: &str, target: &str) -> Option<String> {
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

/// R22 / R24: Resolve a `#[path = "..."]` target relative to the exact module directory `rustc`
/// uses (including enclosing inline `mod <name> { ... }` and inline `#[path = "..."]` overrides),
/// normalizing `.` and `..` lexically. Returns `None` when absolute or when normalization leaves
/// `--root`.
pub(crate) fn resolve_path_attr(
    file: &str,
    inline_mod_prefix: &[String],
    target: &str,
) -> Option<String> {
    cargo_s7::resolve_path_attr_rustc(file, false, inline_mod_prefix, target)
}

/// Resolve a `#[path = "..."]` target relative to a non-root Rust module's own subdirectory
/// (e.g. `#[path = "bar.txt"]` inside `src/foo.rs` resolves to `src/foo/bar.txt` in `rustc`).
pub(crate) fn resolve_submodule_include(file: &str, target: &str) -> Option<String> {
    if target.starts_with('/') || target.contains('\\') {
        return None;
    }
    let stem = Path::new(file).file_stem()?.to_str()?;
    if matches!(stem, "lib" | "main" | "mod") {
        return None;
    }
    let mut parts: Vec<&str> = file.split('/').collect();
    parts.pop();
    parts.push(stem);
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

/// Lowercase hex SHA-256 of `bytes` (Reader interface `post_image_sha256`).
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    hex(&sha2::Sha256::digest(bytes))
}

/// The git blob id of `bytes` begins with `id` (SHA-1, or SHA-256 for a longer id).
pub(crate) fn blob_id_matches(bytes: &[u8], id: &str) -> bool {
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

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// SHA-1 (FIPS 180-4), used only for git blob and tree ids.
pub(crate) fn sha1(data: &[u8]) -> [u8; 20] {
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
        "a Python file declares a source encoding other than UTF-8 or ASCII, so Python reads it differently from this check; not judged"
    } else {
        "a Python file has a non-ASCII character outside strings and comments, which Python may fold into another name; not judged"
    }
}

#[cfg(test)]
mod tests;
