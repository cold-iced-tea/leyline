//! Runs the vendored shared checker-fixtures corpus (`tests/fixtures/checker-fixtures/`, pinned to
//! `summonr-team-ops` via `PIN`) through the real `leyline taint --diff` and `leyline flow --diff`
//! binary across every root mode defined by each case (`rooted`, `rootless`, `wrong_root`).
//! Offline: no network access.
//!
//! Enforces the Stage 4 round-4 shared contract (S1-S12, V1-V5):
//! - V1: Global envelope / root reasons (`unsupported_format`, `context_missing`,
//!   `root_not_parent`) always make the verdict strictly `unknown`, never `flag`.
//! - V2: `test_path_hit` and mandatory-unknown blocks (without `allow_flag_with_reason`) make
//!   the verdict strictly `unknown`, never `flag`.
//! - V3: `flag` alongside a structural reason (`allow_flag_with_reason = true`) is allowed only
//!   in `rooted` mode, when no V1/V2 reason fired, and only while the required reason is emitted.
//! - V5: Structural assertions (`structural = true`, or any block declaring `reasons` /
//!   `forbid_reasons`) run for leyline in every root mode regardless of `applies_to`. Per-mode
//!   `sink_checkers` narrows only pure sink/flow assertions (blocks with no structural reasons).
//!
//! Three strict allowlists keep the suite green while guaranteeing regressions fail immediately
//! and resolved items cannot go stale:
//! - `KNOWN_FALSE_CLEARS`: Phase 2 dynamic Python `eval` / `getattr` clears only (8 runs).
//! - `CORPUS_QUESTIONS`: empty at `ffccab018890` (all 6 prior corpus defects fixed in PR 4).
//! - `PENDING_PR9_ROUND5`: cases failing only because PR 9 at `c9c9697` still implements the
//!   pre-round-5 S7 rule (2 runs: `shared-s7-pinned-dep-macro-positive` rooted).

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum RootMode {
    Rooted,
    Rootless,
    WrongRoot,
}

impl RootMode {
    fn as_str(self) -> &'static str {
        match self {
            RootMode::Rooted => "rooted",
            RootMode::Rootless => "rootless",
            RootMode::WrongRoot => "wrong_root",
        }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckerSel {
    Both,
    Taint,
    Flow,
}

impl CheckerSel {
    fn expand(self) -> &'static [&'static str] {
        match self {
            CheckerSel::Both => &["taint", "flow"],
            CheckerSel::Taint => &["taint"],
            CheckerSel::Flow => &["flow"],
        }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClearCategory {
    CorpusBug,
    Phase2,
    Structural,
}

impl ClearCategory {
    fn as_str(self) -> &'static str {
        match self {
            ClearCategory::CorpusBug => "corpus-bug",
            ClearCategory::Phase2 => "detection (Phase 2)",
            ClearCategory::Structural => "structural",
        }
    }
}

struct KnownFalseClear {
    case_id: &'static str,
    mode: RootMode,
    checkers: CheckerSel,
    category: ClearCategory,
    reason: &'static str,
}

#[allow(dead_code)]
struct CorpusQuestion {
    case_id: &'static str,
    mode: RootMode,
    checkers: CheckerSel,
    expected_actual_verdict: &'static str,
    reason: &'static str,
}

/// Phase 2 dynamic Python `eval` and `getattr` clears only.
/// Strictly enforced: fails if any unlisted run clears OR if any listed run stops clearing.
const KNOWN_FALSE_CLEARS: &[KnownFalseClear] = &[
    KnownFalseClear {
        case_id: "leyline-r2-dynamic-eval-write",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        category: ClearCategory::Phase2,
        reason: "Dynamic Python eval('fh.write')(d) sink is deferred to Phase 2.",
    },
    KnownFalseClear {
        case_id: "leyline-r2-dynamic-eval-write",
        mode: RootMode::Rootless,
        checkers: CheckerSel::Both,
        category: ClearCategory::Phase2,
        reason: "Dynamic Python eval('fh.write')(d) sink is deferred to Phase 2.",
    },
    KnownFalseClear {
        case_id: "leyline-r2-dynamic-getattr-write",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        category: ClearCategory::Phase2,
        reason: "Dynamic Python getattr(fh, 'wri' + 'te')(d) sink is deferred to Phase 2.",
    },
    KnownFalseClear {
        case_id: "leyline-r2-dynamic-getattr-write",
        mode: RootMode::Rootless,
        checkers: CheckerSel::Both,
        category: ClearCategory::Phase2,
        reason: "Dynamic Python getattr(fh, 'wri' + 'te')(d) sink is deferred to Phase 2.",
    },
];

/// Empty at `ffccab018890` (Wayland fixed all 6 prior corpus defects in summonr-team-ops PR 4).
const CORPUS_QUESTIONS: &[CorpusQuestion] = &[];

struct PendingPr9Round5 {
    case_id: &'static str,
    mode: RootMode,
    checkers: CheckerSel,
    expected_actual_verdict: &'static str,
    reason: &'static str,
}

/// Cases failing on PR 9 head `c9c9697` only because PR 9 round 5 (revised S7) has not landed yet.
/// Strictly enforced: fails immediately if any entry starts matching the contract or changes verdict.
const PENDING_PR9_ROUND5: &[PendingPr9Round5] = &[PendingPr9Round5 {
    case_id: "shared-s7-pinned-dep-macro-positive",
    mode: RootMode::Rooted,
    checkers: CheckerSel::Both,
    expected_actual_verdict: "unknown",
    reason: "Revised S7 forbids macro_unverified for pinned external dep macros in rooted mode; PR 9 at c9c9697 still uses old S7 and emits unknown(macro_unverified) until round 5.",
}];

/// V1: Global envelope and root reasons always force verdict == `unknown`.
const V1_REASONS: &[&str] = &["unsupported_format", "context_missing", "root_not_parent"];

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/checker-fixtures")
}

#[derive(Debug, Default)]
struct ExpectBlock {
    verdicts: Vec<String>,
    reasons: Vec<String>,
    forbid_reasons: Vec<String>,
    sink_checkers: Option<Vec<String>>,
    extra_sink_reason: Option<String>,
    allow_flag_with_reason: bool,
}

#[derive(Debug)]
struct CaseMeta {
    id: String,
    applies_to: Vec<String>,
    structural: bool,
    allowed_verdicts: Vec<String>,
    expect_blob_mismatch: bool,
    root_is_symlink: bool,
    expect_rooted: ExpectBlock,
    expect_rootless: ExpectBlock,
    expect_wrong_root: Option<ExpectBlock>,
}

/// Minimal parser for the Stage 4 round-4 `case.toml` schema (keeps Cargo.lock offline with no
/// new crate dependency).
fn parse_case_toml(path: &Path) -> CaseMeta {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut id: Option<String> = None;
    let mut applies_to: Option<Vec<String>> = None;
    let mut structural = false;
    let mut allowed_verdicts: Option<Vec<String>> = None;
    let mut expect_blob_mismatch = false;
    let mut root_is_symlink = false;
    let mut rooted: Option<ExpectBlock> = None;
    let mut rootless: Option<ExpectBlock> = None;
    let mut wrong_root: Option<ExpectBlock> = None;
    let mut section = String::new();

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_owned();
            match section.as_str() {
                "expect.rooted" => {
                    rooted.get_or_insert_with(ExpectBlock::default);
                }
                "expect.rootless" => {
                    rootless.get_or_insert_with(ExpectBlock::default);
                }
                "expect.wrong_root" => {
                    wrong_root.get_or_insert_with(ExpectBlock::default);
                }
                _ => {}
            }
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        match section.as_str() {
            "" => match key {
                "id" => id = Some(parse_toml_string(val, path)),
                "applies_to" => applies_to = Some(parse_toml_string_array(val, path)),
                "structural" => structural = parse_toml_bool(val, path),
                "allowed_verdicts" => allowed_verdicts = Some(parse_toml_string_array(val, path)),
                "expect_blob_mismatch" => expect_blob_mismatch = parse_toml_bool(val, path),
                "root_is_symlink" => root_is_symlink = parse_toml_bool(val, path),
                _ => {}
            },
            "expect.rooted" => parse_expect_kv(rooted.as_mut().unwrap(), key, val, path),
            "expect.rootless" => parse_expect_kv(rootless.as_mut().unwrap(), key, val, path),
            "expect.wrong_root" => parse_expect_kv(wrong_root.as_mut().unwrap(), key, val, path),
            _ => {}
        }
    }

    CaseMeta {
        id: id.unwrap_or_else(|| panic!("{}: missing `id`", path.display())),
        applies_to: applies_to
            .unwrap_or_else(|| panic!("{}: missing `applies_to`", path.display())),
        structural,
        allowed_verdicts: allowed_verdicts
            .unwrap_or_else(|| panic!("{}: missing `allowed_verdicts`", path.display())),
        expect_blob_mismatch,
        root_is_symlink,
        expect_rooted: rooted
            .unwrap_or_else(|| panic!("{}: missing `[expect.rooted]`", path.display())),
        expect_rootless: rootless
            .unwrap_or_else(|| panic!("{}: missing `[expect.rootless]`", path.display())),
        expect_wrong_root: wrong_root,
    }
}

fn parse_expect_kv(blk: &mut ExpectBlock, key: &str, val: &str, path: &Path) {
    match key {
        "verdicts" => blk.verdicts = parse_toml_string_array(val, path),
        "reasons" => blk.reasons = parse_toml_string_array(val, path),
        "forbid_reasons" => blk.forbid_reasons = parse_toml_string_array(val, path),
        "sink_checkers" => blk.sink_checkers = Some(parse_toml_string_array(val, path)),
        "extra_sink_reason" => blk.extra_sink_reason = Some(parse_toml_string(val, path)),
        "allow_flag_with_reason" => blk.allow_flag_with_reason = parse_toml_bool(val, path),
        _ => {}
    }
}

fn parse_toml_bool(val: &str, path: &Path) -> bool {
    let tok = val.split('#').next().unwrap_or(val).trim();
    match tok {
        "true" => true,
        "false" => false,
        other => panic!("{}: invalid bool `{other}`", path.display()),
    }
}

fn parse_toml_string(val: &str, path: &Path) -> String {
    let end = find_closing_quote(val)
        .unwrap_or_else(|| panic!("{}: invalid string literal `{val}`", path.display()));
    serde_json::from_str(&val[..=end])
        .unwrap_or_else(|e| panic!("{}: parse string `{val}`: {e}", path.display()))
}

fn parse_toml_string_array(val: &str, path: &Path) -> Vec<String> {
    let end = val
        .find(']')
        .unwrap_or_else(|| panic!("{}: invalid array `{val}`", path.display()));
    serde_json::from_str(&val[..=end])
        .unwrap_or_else(|e| panic!("{}: parse array `{val}`: {e}", path.display()))
}

fn find_closing_quote(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'"') {
        return None;
    }
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate().skip(1) {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            return Some(idx);
        }
    }
    None
}

fn is_hex40(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn verdict_exit_code(verdict: &str) -> i32 {
    match verdict {
        "clear" => 0,
        "flag" => 1,
        "unknown" => 3,
        other => panic!("unexpected verdict `{other}`"),
    }
}

fn copy_and_mutate_root(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    if !src.is_dir() {
        return;
    }
    let mut stack = vec![(src.to_path_buf(), dst.to_path_buf())];
    while let Some((sdir, ddir)) = stack.pop() {
        fs::create_dir_all(&ddir).unwrap();
        for entry in fs::read_dir(&sdir).unwrap() {
            let entry = entry.unwrap();
            let ft = entry.file_type().unwrap();
            let sp = entry.path();
            let dp = ddir.join(entry.file_name());
            if ft.is_dir() {
                stack.push((sp, dp));
            } else if ft.is_file() {
                let mut bytes = fs::read(&sp).unwrap();
                bytes.extend_from_slice(b"\n// wrong-root-mutation\n");
                fs::write(&dp, bytes).unwrap();
            }
        }
    }
}

fn run_checker(
    cid: &str,
    mode: RootMode,
    checker: &str,
    diff_path: &Path,
    root_arg: Option<&Path>,
    cwd: Option<&Path>,
    scratch: &Path,
) -> (String, Vec<String>) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_leyline"));
    cmd.args([checker, "--diff", diff_path.to_str().unwrap()]);
    if let Some(root) = root_arg {
        cmd.args(["--root", root.to_str().unwrap()]);
    }
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let out = cmd
        .env("LEYLINE_SCRATCH_DIR", scratch)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap_or_else(|e| {
            panic!(
                "{cid} ({}, {checker}): spawn leyline failed: {e}",
                mode.as_str()
            )
        });

    let stdout = String::from_utf8(out.stdout).unwrap_or_else(|e| {
        panic!("{cid} ({}, {checker}): non-utf8 stdout: {e}", mode.as_str());
    });
    assert_eq!(
        stdout.lines().count(),
        1,
        "{cid} ({}, {checker}): expected 1 JSON line on stdout, got `{stdout}` (stderr: `{}`)",
        mode.as_str(),
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!(
            "{cid} ({}, {checker}): invalid JSON `{stdout}`: {e}",
            mode.as_str()
        );
    });
    assert_eq!(
        v["checker"].as_str(),
        Some(format!("leyline-{checker}").as_str()),
        "{cid} ({}, {checker}): wrong checker name in JSON",
        mode.as_str()
    );
    let verdict = v["verdict"]
        .as_str()
        .unwrap_or_else(|| {
            panic!(
                "{cid} ({}, {checker}): missing verdict in `{v}`",
                mode.as_str()
            )
        })
        .to_owned();
    assert_eq!(
        out.status.code(),
        Some(verdict_exit_code(&verdict)),
        "{cid} ({}, {checker}): exit code disagreed with verdict `{verdict}`",
        mode.as_str()
    );
    let mut rules: Vec<String> = v["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| f["rule"].as_str().map(str::to_owned))
        .collect();
    rules.sort();
    rules.dedup();
    (verdict, rules)
}

#[test]
fn vendored_pin_and_index_are_consistent() {
    let dir = corpus_dir();
    let pin_text = fs::read_to_string(dir.join("PIN")).expect("PIN file must exist");
    let mut pin: BTreeMap<String, String> = BTreeMap::new();
    for line in pin_text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .unwrap_or_else(|| panic!("malformed PIN line: {line}"));
        pin.insert(k.trim().to_owned(), v.trim().to_owned());
    }
    assert_eq!(
        pin.get("repo").map(String::as_str),
        Some("cold-iced-tea/summonr-team-ops")
    );
    assert_eq!(
        pin.get("path").map(String::as_str),
        Some("contracts/checker-fixtures")
    );
    let commit = pin.get("commit").expect("PIN missing commit");
    assert!(is_hex40(commit), "PIN commit is not 40-hex: {commit}");
    let tree = pin.get("tree").expect("PIN missing tree");
    assert!(is_hex40(tree), "PIN tree is not 40-hex: {tree}");

    // Verify cases.tsv matches cases/ directories.
    let tsv = fs::read_to_string(dir.join("cases.tsv")).expect("cases.tsv must exist");
    let indexed: BTreeSet<String> = tsv
        .lines()
        .skip(1)
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.split('\t').next().unwrap().to_owned())
        .collect();
    let dirs: BTreeSet<String> = fs::read_dir(dir.join("cases"))
        .expect("cases/ dir must exist")
        .map(|e| e.unwrap())
        .filter(|e| e.file_type().unwrap().is_dir())
        .map(|e| e.file_name().into_string().unwrap())
        .collect();
    assert_eq!(indexed, dirs, "cases.tsv and cases/ directories disagree");
    assert!(!dirs.is_empty(), "corpus must not be empty");
}

#[test]
fn shared_checker_fixture_corpus_enforces_round4_contract() {
    let dir = corpus_dir();
    let cases_dir = dir.join("cases");

    let mut known_clears: BTreeMap<(&str, RootMode, &str), &KnownFalseClear> = BTreeMap::new();
    for entry in KNOWN_FALSE_CLEARS {
        for &checker in entry.checkers.expand() {
            let prev = known_clears.insert((entry.case_id, entry.mode, checker), entry);
            assert!(
                prev.is_none(),
                "duplicate entry in KNOWN_FALSE_CLEARS: ({}, {}, {checker})",
                entry.case_id,
                entry.mode.as_str()
            );
        }
    }

    let mut corpus_questions: BTreeMap<(&str, RootMode, &str), &CorpusQuestion> = BTreeMap::new();
    for entry in CORPUS_QUESTIONS {
        for &checker in entry.checkers.expand() {
            let key = (entry.case_id, entry.mode, checker);
            assert!(
                !known_clears.contains_key(&key),
                "key in both KNOWN_FALSE_CLEARS and CORPUS_QUESTIONS: ({}, {}, {checker})",
                entry.case_id,
                entry.mode.as_str()
            );
            let prev = corpus_questions.insert(key, entry);
            assert!(
                prev.is_none(),
                "duplicate entry in CORPUS_QUESTIONS: ({}, {}, {checker})",
                entry.case_id,
                entry.mode.as_str()
            );
        }
    }

    let mut pending_r5: BTreeMap<(&str, RootMode, &str), &PendingPr9Round5> = BTreeMap::new();
    for entry in PENDING_PR9_ROUND5 {
        for &checker in entry.checkers.expand() {
            let key = (entry.case_id, entry.mode, checker);
            assert!(
                !known_clears.contains_key(&key) && !corpus_questions.contains_key(&key),
                "key duplicated across allowlists: ({}, {}, {checker})",
                entry.case_id,
                entry.mode.as_str()
            );
            let prev = pending_r5.insert(key, entry);
            assert!(
                prev.is_none(),
                "duplicate entry in PENDING_PR9_ROUND5: ({}, {}, {checker})",
                entry.case_id,
                entry.mode.as_str()
            );
        }
    }

    let scratch_parent = tempfile::tempdir().unwrap();
    let scratch = scratch_parent.path().join("scratch");
    fs::create_dir(&scratch).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&scratch, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let empty_root = tempfile::tempdir().unwrap();
    let wrong_root_base = tempfile::tempdir().unwrap();
    let symlink_root_base = tempfile::tempdir().unwrap();

    let mut case_dirs: Vec<PathBuf> = fs::read_dir(&cases_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir())
        .collect();
    case_dirs.sort();

    let mut total_runs = 0usize;
    let mut passed_runs = 0usize;
    let mut unexpected_clears: Vec<String> = Vec::new();
    let mut unexpected_failures: Vec<String> = Vec::new();
    let mut stale_clears: Vec<String> = Vec::new();
    let mut stale_questions: Vec<String> = Vec::new();
    let mut stale_pending_r5: Vec<String> = Vec::new();
    let mut seen_clears: BTreeSet<(&str, RootMode, &str)> = BTreeSet::new();
    let mut seen_questions: BTreeSet<(&str, RootMode, &str)> = BTreeSet::new();
    let mut seen_pending_r5: BTreeSet<(&str, RootMode, &str)> = BTreeSet::new();

    for cdir in &case_dirs {
        let cid = cdir.file_name().unwrap().to_str().unwrap();
        let meta = parse_case_toml(&cdir.join("case.toml"));
        assert_eq!(meta.id, cid, "case.toml id `{}` != dir `{cid}`", meta.id);
        assert!(
            !meta.allowed_verdicts.is_empty()
                && !meta.allowed_verdicts.iter().any(|v| v == "clear"),
            "{cid}: allowed_verdicts must be non-empty and never include clear: {:?}",
            meta.allowed_verdicts
        );

        // V5: applies_to does NOT filter structural cases; non-structural cases filter by applies_to.
        if !meta.structural && !meta.applies_to.iter().any(|c| c == "leyline") {
            continue;
        }

        let diff_path = cdir.join("patch.diff").canonicalize().unwrap();
        let root_candidate = cdir.join("root");
        let base_root_path = if root_candidate.is_dir() {
            root_candidate.as_path()
        } else {
            empty_root.path()
        };

        let rooted_path: PathBuf = if meta.root_is_symlink {
            #[cfg(unix)]
            {
                let sym = symlink_root_base.path().join(cid);
                std::os::unix::fs::symlink(base_root_path, &sym).unwrap();
                sym
            }
            #[cfg(not(unix))]
            {
                base_root_path.to_path_buf()
            }
        } else {
            base_root_path.to_path_buf()
        };

        let wrong_root_dir = meta.expect_wrong_root.as_ref().map(|_| {
            if meta.expect_blob_mismatch {
                base_root_path.to_path_buf()
            } else {
                let d = wrong_root_base.path().join(cid);
                copy_and_mutate_root(&root_candidate, &d);
                d
            }
        });

        let mut modes: Vec<(RootMode, &ExpectBlock)> = vec![
            (RootMode::Rooted, &meta.expect_rooted),
            (RootMode::Rootless, &meta.expect_rootless),
        ];
        if let Some(wr) = &meta.expect_wrong_root {
            modes.push((RootMode::WrongRoot, wr));
        }

        for (mode, exp) in modes {
            assert!(
                !exp.verdicts.is_empty() && !exp.verdicts.iter().any(|v| v == "clear"),
                "{cid} ({}): invalid expect verdicts {:?}",
                mode.as_str(),
                exp.verdicts
            );

            // V5: `sink_checkers` narrows ONLY pure sink/flow assertions (blocks with no
            // structural `reasons` and no `forbid_reasons`). Any block asserting structural
            // reasons runs for leyline unconditionally.
            let is_structural_assertion = !exp.reasons.is_empty() || !exp.forbid_reasons.is_empty();
            if !is_structural_assertion
                && let Some(sc) = &exp.sink_checkers
                && !sc.iter().any(|c| c == "leyline")
            {
                continue;
            }

            for checker in ["taint", "flow"] {
                total_runs += 1;
                let (verdict, rules) = match mode {
                    RootMode::Rooted => run_checker(
                        cid,
                        mode,
                        checker,
                        &diff_path,
                        Some(&rooted_path),
                        None,
                        &scratch,
                    ),
                    RootMode::Rootless => run_checker(
                        cid,
                        mode,
                        checker,
                        &diff_path,
                        None,
                        Some(empty_root.path()),
                        &scratch,
                    ),
                    RootMode::WrongRoot => run_checker(
                        cid,
                        mode,
                        checker,
                        &diff_path,
                        Some(wrong_root_dir.as_deref().unwrap()),
                        None,
                        &scratch,
                    ),
                };

                // V5: when `sink_checkers` excludes leyline on a block that also carries a
                // structural assertion (`reasons` or `forbid_reasons`), enforce the structural
                // assertion (e.g. `forbid_reasons = ["root_not_parent"]` on a positive-parent
                // control whose hazard is another checker's sink) without requiring leyline to
                // flag the other checker's sink.
                let sink_applies_to_leyline = exp
                    .sink_checkers
                    .as_ref()
                    .is_none_or(|sc| sc.iter().any(|c| c == "leyline"));

                // V1: any root or global envelope reason forces strictly `unknown`.
                let has_v1 = rules.iter().any(|r| V1_REASONS.contains(&r.as_str()));
                let v1_ok = !has_v1 || verdict == "unknown";
                // V2: `test_path_hit` without V3 override forces strictly `unknown`.
                let has_v2_test_hit = rules.iter().any(|r| r == "test_path_hit");
                let v2_ok = !has_v2_test_hit || verdict == "unknown";
                // V3: `flag` alongside a structural reason is permitted only in rooted mode when
                // `allow_flag_with_reason = true` and no V1/V2 reason fired.
                let v3_flag_allowed = exp.allow_flag_with_reason
                    && mode == RootMode::Rooted
                    && !has_v1
                    && !has_v2_test_hit;
                let verdict_required = sink_applies_to_leyline || !exp.reasons.is_empty();
                let verdict_ok = !verdict_required
                    || exp.verdicts.iter().any(|v| v == &verdict)
                    || (v3_flag_allowed && verdict == "flag");
                let reason_ok = exp.reasons.is_empty()
                    || rules.iter().any(|r| exp.reasons.iter().any(|e| e == r));
                let extra_sink_ok = match &exp.extra_sink_reason {
                    Some(esr) if sink_applies_to_leyline && checker == "taint" => {
                        rules.iter().any(|r| r == esr)
                    }
                    _ => true,
                };
                let forbid_ok = !rules
                    .iter()
                    .any(|r| exp.forbid_reasons.iter().any(|f| f == r));
                let floor_ok = !verdict_required || verdict != "clear";
                let matches_contract = floor_ok
                    && v1_ok
                    && v2_ok
                    && verdict_ok
                    && reason_ok
                    && extra_sink_ok
                    && forbid_ok;

                let key = (cid, mode, checker);
                if let Some(entry) = known_clears.get(&key) {
                    seen_clears.insert((entry.case_id, entry.mode, checker));
                    if verdict != "clear" {
                        stale_clears.push(format!(
                            "({cid}, {}, {checker}) is in KNOWN_FALSE_CLEARS [{}] but now returns `{verdict}` (rules={rules:?}) — remove it",
                            mode.as_str(),
                            entry.category.as_str()
                        ));
                    }
                } else if let Some(entry) = corpus_questions.get(&key) {
                    seen_questions.insert((entry.case_id, entry.mode, checker));
                    if matches_contract {
                        stale_questions.push(format!(
                            "({cid}, {}, {checker}) is in CORPUS_QUESTIONS but now matches contract (`{verdict}`, rules={rules:?}) — remove it",
                            mode.as_str()
                        ));
                    } else if verdict != entry.expected_actual_verdict {
                        stale_questions.push(format!(
                            "({cid}, {}, {checker}) in CORPUS_QUESTIONS changed verdict from `{}` to `{verdict}` (rules={rules:?}) — update or remove it",
                            mode.as_str(),
                            entry.expected_actual_verdict
                        ));
                    }
                } else if let Some(entry) = pending_r5.get(&key) {
                    seen_pending_r5.insert((entry.case_id, entry.mode, checker));
                    if matches_contract {
                        stale_pending_r5.push(format!(
                            "({cid}, {}, {checker}) is in PENDING_PR9_ROUND5 but now matches contract (`{verdict}`, rules={rules:?}) — remove it",
                            mode.as_str()
                        ));
                    } else if verdict != entry.expected_actual_verdict {
                        stale_pending_r5.push(format!(
                            "({cid}, {}, {checker}) in PENDING_PR9_ROUND5 changed verdict from `{}` to `{verdict}` (rules={rules:?}) — update or remove it",
                            mode.as_str(),
                            entry.expected_actual_verdict
                        ));
                    }
                } else if !floor_ok {
                    unexpected_clears.push(format!(
                        "({cid}, {}, {checker}): cleared unexpectedly (expected verdicts={:?}, reasons={:?})",
                        mode.as_str(),
                        exp.verdicts,
                        exp.reasons
                    ));
                } else if !matches_contract {
                    unexpected_failures.push(format!(
                        "({cid}, {}, {checker}): got `{verdict}` (rules={rules:?}), expected verdicts={:?}, reasons={:?}, forbid={:?}",
                        mode.as_str(),
                        exp.verdicts,
                        exp.reasons,
                        exp.forbid_reasons
                    ));
                } else {
                    passed_runs += 1;
                }
            }
        }
    }

    for entry in KNOWN_FALSE_CLEARS {
        for &checker in entry.checkers.expand() {
            if !seen_clears.contains(&(entry.case_id, entry.mode, checker)) {
                stale_clears.push(format!(
                    "({}, {}, {checker}) is in KNOWN_FALSE_CLEARS [{}] ({}) but was never executed",
                    entry.case_id,
                    entry.mode.as_str(),
                    entry.category.as_str(),
                    entry.reason
                ));
            }
        }
    }
    for entry in CORPUS_QUESTIONS {
        for &checker in entry.checkers.expand() {
            if !seen_questions.contains(&(entry.case_id, entry.mode, checker)) {
                stale_questions.push(format!(
                    "({}, {}, {checker}) is in CORPUS_QUESTIONS ({}) but was never executed",
                    entry.case_id,
                    entry.mode.as_str(),
                    entry.reason
                ));
            }
        }
    }

    for entry in PENDING_PR9_ROUND5 {
        for &checker in entry.checkers.expand() {
            if !seen_pending_r5.contains(&(entry.case_id, entry.mode, checker)) {
                stale_pending_r5.push(format!(
                    "({}, {}, {checker}) is in PENDING_PR9_ROUND5 ({}) but was never executed",
                    entry.case_id,
                    entry.mode.as_str(),
                    entry.reason
                ));
            }
        }
    }

    assert!(
        unexpected_clears.is_empty(),
        "unexpected false clears ({}):\n  {}",
        unexpected_clears.len(),
        unexpected_clears.join("\n  ")
    );
    assert!(
        unexpected_failures.is_empty(),
        "unexpected contract failures ({}):\n  {}",
        unexpected_failures.len(),
        unexpected_failures.join("\n  ")
    );
    assert!(
        stale_clears.is_empty(),
        "stale KNOWN_FALSE_CLEARS entries ({}):\n  {}",
        stale_clears.len(),
        stale_clears.join("\n  ")
    );
    assert!(
        stale_questions.is_empty(),
        "stale CORPUS_QUESTIONS entries ({}):\n  {}",
        stale_questions.len(),
        stale_questions.join("\n  ")
    );
    assert!(
        stale_pending_r5.is_empty(),
        "stale PENDING_PR9_ROUND5 entries ({}):\n  {}",
        stale_pending_r5.len(),
        stale_pending_r5.join("\n  ")
    );
    assert_eq!(
        (passed_runs, total_runs),
        (832, 842),
        "expected 832/842 passing runs (plus 8 Phase 2 KNOWN_FALSE_CLEARS, 2 PENDING_PR9_ROUND5, 0 CORPUS_QUESTIONS)"
    );
    assert_eq!(
        fs::read_dir(&scratch).unwrap().count(),
        0,
        "leyline left scratch entries behind"
    );
}
