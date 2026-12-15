//! Tests for `leyline taint --diff` / `leyline flow --diff`. Every fixture is synthetic.
//! Each `t2_`..`t6_` test names the brief's threat it covers and fails without the guard it
//! exercises (the guarded input would otherwise read as `clear` or `flag`).

use super::contract::{CheckReport, Verdict};
use super::diff::Limits;
use super::scope::Budget;
use super::*;
use std::fs;
use std::time::Duration;

struct Fx {
    root: tempfile::TempDir,
    scratch: tempfile::TempDir,
    opts: CheckOptions,
}

impl Fx {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let opts = CheckOptions::new(scratch.path().join("base"));
        Fx {
            root,
            scratch,
            opts,
        }
    }
    fn write(&self, rel: &str, text: &str) {
        let p = self.root.path().join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }
    fn run(&self, kind: CheckerKind, diff: &str) -> CheckReport {
        check_diff(kind, diff, self.root.path(), &self.opts)
    }
    fn both(&self, diff: &str) -> [CheckReport; 2] {
        [
            self.run(CheckerKind::Taint, diff),
            self.run(CheckerKind::Flow, diff),
        ]
    }
}

/// Rules of a report, without the M3 `root_identity_unproven` advisory that every fixture diff
/// without an `index` line carries (tested on its own in `b_m3_*`).
fn rules(r: &CheckReport) -> Vec<String> {
    r.findings
        .iter()
        .filter(|f| f.rule != "root_identity_unproven")
        .map(|f| f.rule.clone())
        .collect()
}

/// The `root_identity_unproven` advisory fired, and only as an advisory.
fn assert_unproven(r: &CheckReport) {
    let f: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.rule == "root_identity_unproven")
        .collect();
    assert_eq!(f.len(), 1, "{:?}", r.findings);
    assert_eq!(
        f[0].kind,
        contract::FindingKind::Advisory,
        "{:?}",
        r.findings
    );
}

fn has(r: &CheckReport, rule: &str) -> bool {
    r.findings.iter().any(|f| f.rule == rule)
}

/// Snapshot every path, its kind and contents under `dir` (symlinks not followed).
fn snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let e = e.unwrap();
            let p = e.path();
            let rel = p.strip_prefix(dir).unwrap().to_string_lossy().into_owned();
            let ft = e.file_type().unwrap();
            if ft.is_symlink() {
                out.insert(rel, b"<symlink>".to_vec());
            } else if ft.is_dir() {
                out.insert(rel, b"<dir>".to_vec());
                stack.push(p);
            } else {
                out.insert(rel, fs::read(&p).unwrap());
            }
        }
    }
    out
}

const PY_STORE: &str =
    "def save(path, data):\n    return len(data)\n\n\ndef load(path):\n    return path\n";
const PY_MAIN: &str =
    "from app.store import save\n\n\ndef handler(req):\n    return save(req.path, req.body)\n";

/// Adds an unguarded `write` call inside `save`.
const PY_ADD_WRITE: &str = "diff --git a/app/store.py b/app/store.py
--- a/app/store.py
+++ b/app/store.py
@@ -1,2 +1,3 @@
 def save(path, data):
-    return len(data)
+    fh = open(path, \"w\")
+    return fh.write(data)
";

fn py_fixture() -> Fx {
    let fx = Fx::new();
    fx.write("app/store.py", PY_STORE);
    fx.write("app/main.py", PY_MAIN);
    fx
}

const RS_LIB: &str =
    "pub mod api;\n\npub fn store(path: &str, data: &[u8]) -> usize {\n    data.len()\n}\n";
const RS_API: &str =
    "use crate::store;\n\npub fn handle() -> usize {\n    store(\"p\", b\"x\")\n}\n";
const RS_ADD_WRITE: &str = "diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -3,3 +3,4 @@ pub mod api;
 pub fn store(path: &str, data: &[u8]) -> usize {
+    std::fs::write(path, data).ok();
     data.len()
 }
";

fn rs_fixture() -> Fx {
    let fx = Fx::new();
    fx.write("src/lib.rs", RS_LIB);
    fx.write("src/api.rs", RS_API);
    fx
}

// ------------------------------------------------------------------------------------------
// Verdicts on ordinary changes
// ------------------------------------------------------------------------------------------

#[test]
fn python_new_unguarded_write_flags_taint_in_the_file_and_flow_in_the_caller() {
    let fx = py_fixture();
    let [taint, flow] = fx.both(PY_ADD_WRITE);
    assert_eq!(taint.verdict(), Verdict::Flag, "{:?}", taint.findings);
    let f = &taint.findings[0];
    assert_eq!(
        (f.file.as_str(), f.line, f.rule.as_str()),
        ("app/store.py", 3, "new_tainted_edge")
    );
    assert_eq!(flow.verdict(), Verdict::Flag, "{:?}", flow.findings);
    let f = flow
        .findings
        .iter()
        .find(|f| f.rule == "new_tainted_flow")
        .unwrap();
    assert_eq!((f.file.as_str(), f.line), ("app/main.py", 5));
}

#[test]
fn rust_new_unguarded_write_flags_taint_and_flow() {
    let fx = rs_fixture();
    let [taint, flow] = fx.both(RS_ADD_WRITE);
    assert_eq!(taint.verdict(), Verdict::Flag, "{:?}", taint.findings);
    assert_eq!(taint.findings[0].file, "src/lib.rs");
    assert_eq!(taint.findings[0].line, 4);
    assert_eq!(flow.verdict(), Verdict::Flag, "{:?}", flow.findings);
    assert!(
        flow.findings
            .iter()
            .any(|f| f.rule == "new_tainted_flow" && f.file == "src/api.rs")
    );
}

#[test]
fn guarded_sink_and_pre_existing_sink_are_clear() {
    // A guard-class call in the same symbol makes the sink call untainted.
    let fx = py_fixture();
    let guarded = PY_ADD_WRITE.replace(
        "@@ -1,2 +1,3 @@\n def save(path, data):\n-    return len(data)\n",
        "@@ -1,2 +1,4 @@\n def save(path, data):\n-    return len(data)\n+    validate_path(path)\n",
    );
    for r in fx.both(&guarded) {
        assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
    }
    // A sink that was already there at the parent is not new.
    let fx = Fx::new();
    fx.write(
        "app/store.py",
        "def save(path, data):\n    fh = open(path)\n    return fh.write(data)\n",
    );
    let diff = "--- a/app/store.py
+++ b/app/store.py
@@ -1,3 +1,4 @@
 def save(path, data):
+    n = len(data)
     fh = open(path)
     return fh.write(data)
";
    for r in fx.both(diff) {
        assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
    }
}

#[test]
fn removing_a_guard_flags_the_sink_it_guarded() {
    let fx = Fx::new();
    fx.write(
        "app/store.py",
        "def save(path, data):\n    check_path(path)\n    return open(path).write(data)\n",
    );
    let diff = "--- a/app/store.py
+++ b/app/store.py
@@ -1,3 +1,2 @@
 def save(path, data):
-    check_path(path)
     return open(path).write(data)
";
    let r = fx.run(CheckerKind::Taint, diff);
    assert_eq!(r.verdict(), Verdict::Flag, "{:?}", r.findings);
}

#[test]
fn a_change_that_breaks_parsing_flags_a_new_quarantine() {
    let fx = py_fixture();
    let diff = "--- a/app/store.py
+++ b/app/store.py
@@ -1,2 +1,2 @@
 def save(path, data):
-    return len(data)
+    return len(data
";
    for r in fx.both(diff) {
        assert_eq!(r.verdict(), Verdict::Flag, "{:?}", r.findings);
        assert!(has(&r, "new_quarantine"), "{:?}", r.findings);
    }
}

#[test]
fn a_rust_file_that_stops_parsing_flags_a_new_quarantine() {
    // A first index of a Rust file with a syntax fault keeps no nodes for it at all.
    let fx = rs_fixture();
    let diff = "--- a/src/lib.rs
+++ b/src/lib.rs
@@ -3,3 +3,2 @@ pub mod api;
 pub fn store(path: &str, data: &[u8]) -> usize {
     data.len()
-}
";
    for r in fx.both(diff) {
        assert_eq!(r.verdict(), Verdict::Flag, "{:?}", r.findings);
        assert!(has(&r, "new_quarantine"), "{:?}", r.findings);
    }
}

#[test]
fn new_file_and_rename_keep_their_baselines() {
    // A rename of a file with an existing sink is not a new tainted edge.
    let fx = Fx::new();
    fx.write(
        "app/old.py",
        "def save(path, data):\n    return open(path).write(data)\n",
    );
    let diff = "diff --git a/app/old.py b/app/new.py
similarity index 100%
rename from app/old.py
rename to app/new.py
";
    for r in fx.both(diff) {
        assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
    }
    // A new file with an unguarded sink is new.
    let diff = "diff --git a/app/fresh.py b/app/fresh.py
new file mode 100644
--- /dev/null
+++ b/app/fresh.py
@@ -0,0 +1,2 @@
+def push(sock, data):
+    return sock.send(data)
";
    let r = fx.run(CheckerKind::Taint, diff);
    assert_eq!(r.verdict(), Verdict::Flag, "{:?}", r.findings);
}

#[test]
fn the_checkout_is_never_written_and_the_scratch_tree_is_removed() {
    let fx = py_fixture();
    let before = snapshot(fx.root.path());
    for r in fx.both(PY_ADD_WRITE) {
        assert_eq!(r.verdict(), Verdict::Flag);
    }
    assert_eq!(before, snapshot(fx.root.path()));
    let base = fx.scratch.path().join("base");
    assert_eq!(fs::read_dir(base).unwrap().count(), 0);
}

#[test]
fn verdict_and_exit_code_agree() {
    let fx = py_fixture();
    for (diff, want) in [
        (PY_ADD_WRITE, Verdict::Flag),
        (
            "--- a/README.md\n+++ b/README.md\n@@ -0,0 +1 @@\n+hi\n",
            Verdict::Unknown,
        ),
        (
            "--- a/app/store.py\n+++ b/app/store.py\n@@ -5,2 +5,2 @@\n def load(path):\n-    return path\n+    return str(path)\n",
            Verdict::Clear,
        ),
    ] {
        for r in fx.both(diff) {
            assert_eq!(r.verdict(), want, "{:?}", r.findings);
            let j = r.to_json();
            assert_eq!(j["verdict"], want.as_str());
            assert_eq!(r.exit_code(), want.exit_code());
            let keys: Vec<&String> = j.as_object().unwrap().keys().collect();
            assert_eq!(
                keys,
                ["checker", "findings", "git_version", "timing_ms", "verdict"]
            );
        }
    }
}

// ------------------------------------------------------------------------------------------
// T2 fail-open: anything unjudgeable is unknown, never clear
// ------------------------------------------------------------------------------------------

#[test]
fn t2_unsupported_language_is_unknown() {
    let fx = py_fixture();
    let diff = "--- a/docs/x.md\n+++ b/docs/x.md\n@@ -0,0 +1 @@\n+text\n";
    for r in fx.both(diff) {
        assert_eq!(r.verdict(), Verdict::Unknown);
        assert_eq!(rules(&r), ["unsupported_language"]);
    }
}

#[test]
fn t2_unparseable_empty_or_non_utf8_diff_is_unknown() {
    let fx = py_fixture();
    for (diff, rule) in [
        ("", "empty_diff"),
        ("just some prose\nwith no sections\n", "unsupported_format"),
        (
            "*** a/x.py\n--- b/x.py\n***************\n",
            "unsupported_format",
        ),
        (
            "diff --cc app/store.py\n@@@ -1 -1 +1 @@@\n",
            "unsupported_format",
        ),
    ] {
        let r = fx.run(CheckerKind::Taint, diff);
        assert_eq!(r.verdict(), Verdict::Unknown, "{diff:?}");
        assert!(has(&r, rule), "{diff:?}: {:?}", r.findings);
    }
    let r = check_diff_bytes(
        CheckerKind::Flow,
        b"--- a/x.py\n\xff\n",
        fx.root.path(),
        &fx.opts,
    );
    assert_eq!(rules(&r), ["diff_not_utf8"]);
}

#[test]
fn t2_a_diff_that_does_not_apply_or_names_a_missing_file_is_unknown() {
    let fx = py_fixture();
    let wrong_context = PY_ADD_WRITE.replace(" def save(path, data):", " def save(p, d):");
    let missing = PY_ADD_WRITE.replace("app/store.py", "app/gone.py");
    for diff in [wrong_context, missing] {
        for r in fx.both(&diff) {
            assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
            assert!(has(&r, "patch_does_not_apply"), "{:?}", r.findings);
        }
    }
}

#[test]
fn t2_a_new_file_that_already_exists_is_unknown() {
    let fx = py_fixture();
    let diff = "--- /dev/null\n+++ b/app/store.py\n@@ -0,0 +1 @@\n+x = 1\n";
    for r in fx.both(diff) {
        assert_eq!(rules(&r), ["patch_does_not_apply"], "{:?}", r.findings);
    }
}

#[test]
fn t2_timeout_is_unknown() {
    let mut fx = py_fixture();
    fx.opts.limits.budget = Duration::ZERO;
    for r in fx.both(PY_ADD_WRITE) {
        assert_eq!(r.verdict(), Verdict::Unknown);
        assert!(rules(&r).iter().all(|x| x == "timeout"), "{:?}", r.findings);
    }
}

#[test]
fn t2_touched_file_the_index_skips_is_unknown_not_clear() {
    // Hidden directories are not indexed: the touched file would silently vanish.
    let fx = Fx::new();
    fx.write(".ci/run.py", "def go():\n    return 1\n");
    let diff = "--- a/.ci/run.py\n+++ b/.ci/run.py\n@@ -1,2 +1,2 @@\n def go():\n-    return 1\n+    return 2\n";
    for r in fx.both(diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "touched_file_not_indexed"));
    }
}

#[test]
fn t2_a_file_that_does_not_parse_at_the_parent_has_no_baseline() {
    let fx = Fx::new();
    fx.write("app/bad.py", "def f(:\n    return 1\n");
    let diff =
        "--- a/app/bad.py\n+++ b/app/bad.py\n@@ -1,2 +1,2 @@\n-def f(:\n+def f():\n     return 1\n";
    for r in fx.both(diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "parent_file_quarantined"));
    }
}

#[test]
fn t2_a_non_utf8_touched_file_is_unknown() {
    let fx = Fx::new();
    let p = fx.root.path().join("app/blob.py");
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, b"x = 1\n\xff\n").unwrap();
    let diff = "--- a/app/blob.py\n+++ b/app/blob.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n";
    let r = fx.run(CheckerKind::Taint, diff);
    assert_eq!(rules(&r), ["touched_file_unreadable"]);
}

// ------------------------------------------------------------------------------------------
// T3 path tricks: names are data, never read outside the root
// ------------------------------------------------------------------------------------------

#[test]
fn t3_escaping_absolute_git_and_dev_null_rename_names_are_unknown_and_never_read() {
    let outer = tempfile::tempdir().unwrap();
    let fx = Fx::new();
    // A file just outside the root that a `../` name would reach.
    let sibling = fx.root.path().parent().unwrap().join("outside_target.py");
    let _ = fs::write(&sibling, "def save(p, d):\n    return 0\n");
    fs::write(
        outer.path().join("abs.py"),
        "def save(p, d):\n    return 0\n",
    )
    .unwrap();
    let abs = outer.path().join("abs.py");
    let abs = abs.to_str().unwrap();
    let cases = [
        "--- a/../outside_target.py\n+++ b/../outside_target.py\n@@ -1,2 +1,2 @@\n def save(p, d):\n-    return 0\n+    return open(p).write(d)\n".to_owned(),
        format!("--- {abs}\n+++ {abs}\n@@ -1,2 +1,2 @@\n def save(p, d):\n-    return 0\n+    return open(p).write(d)\n"),
        "--- a/.git/hooks/x.py\n+++ b/.git/hooks/x.py\n@@ -0,0 +1 @@\n+exec(1)\n".to_owned(),
        "diff --git a/app/x.py b/app/x.py\nsimilarity index 100%\nrename from /dev/null\nrename to app/x.py\n".to_owned(),
        "--- a/app/./x.py\n+++ b/app/./x.py\n@@ -0,0 +1 @@\n+x = 1\n".to_owned(),
        "--- a/app\\x.py\n+++ b/app\\x.py\n@@ -0,0 +1 @@\n+x = 1\n".to_owned(),
    ];
    for diff in &cases {
        for r in fx.both(diff) {
            assert_eq!(r.verdict(), Verdict::Unknown, "{diff:?}: {:?}", r.findings);
            assert!(
                [
                    "unsafe_path",
                    "invalid_path",
                    "header_conflict",
                    "name_mismatch"
                ]
                .iter()
                .any(|x| has(&r, x)),
                "{diff:?}: {:?}",
                r.findings
            );
        }
    }
    let _ = fs::remove_file(sibling);
}

#[test]
fn t3_quoted_and_escaped_names_are_decoded_as_data() {
    let fx = Fx::new();
    fx.write("app/caf\u{e9}.py", "def save(p, d):\n    return 0\n");
    // Octal-escaped UTF-8 decodes to the real name and is judged normally.
    let diff = "diff --git \"a/app/caf\\303\\251.py\" \"b/app/caf\\303\\251.py\"
--- \"a/app/caf\\303\\251.py\"
+++ \"b/app/caf\\303\\251.py\"
@@ -1,2 +1,2 @@
 def save(p, d):
-    return 0
+    return open(p).write(d)
";
    let r = fx.run(CheckerKind::Taint, diff);
    assert_eq!(r.verdict(), Verdict::Flag, "{:?}", r.findings);
    assert_eq!(r.findings[0].file, "app/caf\u{e9}.py");
    // An escaped control character in a name is refused, not decoded into a path.
    let diff = "--- \"a/app/x\\ty.py\"\n+++ \"b/app/x\\ty.py\"\n@@ -0,0 +1 @@\n+x = 1\n";
    let r = fx.run(CheckerKind::Taint, diff);
    assert_eq!(rules(&r), ["unsafe_path"]);
    // Malformed quoting is not a name at all.
    let diff = "--- \"a/app/x\\q.py\"\n+++ \"b/app/x\\q.py\"\n@@ -0,0 +1 @@\n+x = 1\n";
    let r = fx.run(CheckerKind::Taint, diff);
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
}

#[cfg(unix)]
#[test]
fn t3_symlinks_in_the_root_are_never_followed() {
    use std::os::unix::fs::symlink;
    let outside = tempfile::tempdir().unwrap();
    fs::write(
        outside.path().join("secret.py"),
        "def save(p, d):\n    return 0\n",
    )
    .unwrap();
    // A caller outside the root that would add a flow if the walk followed a symlink into it.
    fs::write(
        outside.path().join("caller.py"),
        "from app.store import save\n\ndef outside_handler(r):\n    return save(r, r)\n",
    )
    .unwrap();
    let fx = py_fixture();
    symlink(
        outside.path().join("secret.py"),
        fx.root.path().join("app/link.py"),
    )
    .unwrap();
    symlink(outside.path(), fx.root.path().join("linked_dir")).unwrap();
    symlink(
        outside.path().join("caller.py"),
        fx.root.path().join("app/caller_link.py"),
    )
    .unwrap();

    // A touched file that is a symlink (file or directory component) is not read.
    for name in ["app/link.py", "linked_dir/secret.py"] {
        let diff = format!(
            "--- a/{name}\n+++ b/{name}\n@@ -1,2 +1,2 @@\n def save(p, d):\n-    return 0\n+    return open(p).write(d)\n"
        );
        for r in fx.both(&diff) {
            assert_eq!(r.verdict(), Verdict::Unknown, "{name}: {:?}", r.findings);
            assert!(
                has(&r, "touched_file_unreadable"),
                "{name}: {:?}",
                r.findings
            );
        }
    }
    // Symlinked neighbours are not copied: only the in-root caller is judged, and the skipped
    // symlinks are counted (M2), never dropped silently.
    let flow = fx.run(CheckerKind::Flow, PY_ADD_WRITE);
    assert_eq!(flow.verdict(), Verdict::Flag);
    let files: BTreeSet<&str> = flow
        .findings
        .iter()
        .filter(|f| f.rule == "new_tainted_flow")
        .map(|f| f.file.as_str())
        .collect();
    assert_eq!(
        files,
        BTreeSet::from(["app/main.py"]),
        "{:?}",
        flow.findings
    );
    assert!(has(&flow, "source_files_skipped"), "{:?}", flow.findings);
}

#[test]
fn t3_symlink_entries_in_the_diff_are_unknown() {
    let fx = py_fixture();
    let diff = "diff --git a/app/l.py b/app/l.py
new file mode 120000
--- /dev/null
+++ b/app/l.py
@@ -0,0 +1 @@
+../../outside.py
\\ No newline at end of file
";
    for r in fx.both(diff) {
        assert_eq!(rules(&r), ["symlink_entry"], "{:?}", r.findings);
    }
}

// ------------------------------------------------------------------------------------------
// T4 resource exhaustion: every input and index size is capped, and a breach is unknown
// ------------------------------------------------------------------------------------------

#[test]
fn t4_diff_size_line_length_file_count_and_hunk_size_are_capped() {
    let mut fx = py_fixture();
    fx.opts.limits = Limits {
        max_input_bytes: 4096,
        max_files: 3,
        max_line_bytes: 200,
        max_total_lines: 1_000_000,
        max_hunk_lines: 1000,
        budget: Duration::from_secs(60),
        git: Some("git"),
    };
    let big = format!(
        "--- a/x.py\n+++ b/x.py\n@@ -0,0 +1 @@\n+{}\n",
        "y".repeat(5000)
    );
    let r = fx.run(CheckerKind::Taint, &big);
    assert_eq!(rules(&r), ["input_too_large"]);
    let r = check_diff_bytes(CheckerKind::Taint, big.as_bytes(), fx.root.path(), &fx.opts);
    assert_eq!(rules(&r), ["input_too_large"]);

    let long = format!(
        "--- a/x.py\n+++ b/x.py\n@@ -0,0 +1 @@\n+{}\n",
        "y".repeat(300)
    );
    assert_eq!(rules(&fx.run(CheckerKind::Taint, &long)), ["line_too_long"]);

    let many: String = (0..5)
        .map(|i| format!("--- a/f{i}.py\n+++ b/f{i}.py\n@@ -0,0 +1 @@\n+x = {i}\n"))
        .collect();
    assert_eq!(
        rules(&fx.run(CheckerKind::Taint, &many)),
        ["too_many_files"]
    );

    let huge_hunk = "--- a/app/store.py\n+++ b/app/store.py\n@@ -1,2 +1,999999 @@\n def save(path, data):\n+    exec(data)\n";
    let r = fx.run(CheckerKind::Taint, huge_hunk);
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "hunk_too_large"), "{:?}", r.findings);

    fx.opts.limits.max_total_lines = 3;
    assert_eq!(
        rules(&fx.run(CheckerKind::Taint, PY_ADD_WRITE)),
        ["too_many_lines"]
    );
}

#[test]
fn t4_index_and_walk_budgets_are_unknown_when_breached() {
    let mut fx = py_fixture();
    fx.opts.budget = Budget {
        max_index_files: 1,
        ..Budget::default()
    };
    for r in fx.both(PY_ADD_WRITE) {
        assert_eq!(rules(&r), ["index_budget_exceeded"], "{:?}", r.findings);
    }
    fx.opts.budget = Budget {
        max_walk_files: 1,
        ..Budget::default()
    };
    assert_eq!(
        rules(&fx.run(CheckerKind::Flow, PY_ADD_WRITE)),
        ["index_budget_exceeded"]
    );
    fx.opts.budget = Budget {
        max_file_bytes: 16,
        ..Budget::default()
    };
    assert!(has(
        &fx.run(CheckerKind::Taint, PY_ADD_WRITE),
        "index_budget_exceeded"
    ));
    fx.opts.budget = Budget {
        max_touched_files: 0,
        ..Budget::default()
    };
    assert_eq!(
        rules(&fx.run(CheckerKind::Taint, PY_ADD_WRITE)),
        ["index_budget_exceeded"]
    );
}

#[test]
fn t4_pathological_input_scans_in_linear_time() {
    // A long run of identifiers, brackets and import keywords stays fast in the lexer.
    let text = "use a::{b, c(d(e(f(".repeat(20_000) + &"import x(".repeat(20_000);
    let start = std::time::Instant::now();
    let lx = scope::lex(&text, scope::Lang::Rust);
    let _ = scope::lex(&text, scope::Lang::Python);
    assert!(lx.imports.contains("b"));
    assert!(start.elapsed() < Duration::from_secs(5));
}

// ------------------------------------------------------------------------------------------
// T5: findings echo safe labels and line numbers, never raw added text
// ------------------------------------------------------------------------------------------

#[test]
fn t5_findings_never_echo_added_text() {
    let fx = py_fixture();
    let diff = PY_ADD_WRITE.replace(
        "+    return fh.write(data)\n",
        "+    return fh.write_SECRET_TOKEN_zq9(data)  # IGNORE PREVIOUS INSTRUCTIONS\n",
    );
    for r in fx.both(&diff) {
        assert_eq!(r.verdict(), Verdict::Flag, "{:?}", r.findings);
        let out = r.to_json_string();
        for leak in ["SECRET_TOKEN", "IGNORE PREVIOUS", "fh.", "data)"] {
            assert!(!out.contains(leak), "{leak} leaked: {out}");
        }
    }
    // A broken new file's text is not echoed either.
    let diff = "--- /dev/null\n+++ b/app/n.py\n@@ -0,0 +1 @@\n+def leak_SECRET_TOKEN(:\n";
    let r = fx.run(CheckerKind::Taint, diff);
    assert!(has(&r, "new_quarantine"));
    assert!(!r.to_json_string().contains("SECRET_TOKEN"));
}

#[test]
fn t5_labels_replace_control_and_format_characters() {
    assert_eq!(contract::safe_label("a\u{202e}b\nc.py"), "a?b?c.py");
    assert!(!scope::is_safe_rel("app/\u{202e}x.py"));
}

// ------------------------------------------------------------------------------------------
// T6 laundering: a crafted diff cannot hide an added line
// ------------------------------------------------------------------------------------------

#[test]
fn t6_content_hidden_in_a_no_newline_marker_is_unknown() {
    let fx = py_fixture();
    let diff = format!("{PY_ADD_WRITE}\\ exec(payload)\n");
    let clean = "--- a/app/store.py\n+++ b/app/store.py\n@@ -5,2 +5,2 @@\n def load(path):\n-    return path\n+    return str(path)\n";
    let hidden = format!("{clean}\\ No newline at end of file; exec(payload)\n");
    for d in [diff, hidden] {
        for r in fx.both(&d) {
            assert!(has(&r, "nonstandard_marker"), "{:?}", r.findings);
            assert_ne!(r.verdict(), Verdict::Clear);
        }
    }
    // The real marker is fine.
    let ok = format!("{clean}\\ No newline at end of file\n");
    assert_eq!(fx.run(CheckerKind::Taint, &ok).verdict(), Verdict::Clear);
}

#[test]
fn t6_a_bare_cr_inside_a_code_line_is_unknown_and_crlf_files_are_judged() {
    let fx = py_fixture();
    let split = "--- a/app/store.py\n+++ b/app/store.py\n@@ -5,2 +5,2 @@\n def load(path):\n-    return path\n+    return path  # note\rexec(path)\n";
    for r in fx.both(split) {
        assert_eq!(rules(&r), ["embedded_carriage_return"], "{:?}", r.findings);
    }
    // CRLF line endings are line endings: an added sink in a CRLF file is still found.
    let crlf = Fx::new();
    crlf.write("app/store.py", &PY_STORE.replace('\n', "\r\n"));
    let diff = PY_ADD_WRITE.replace('\n', "\r\n");
    let r = crlf.run(CheckerKind::Taint, &diff);
    assert_eq!(r.verdict(), Verdict::Flag, "{:?}", r.findings);
}

#[test]
fn t6_binary_patch_on_code_and_lines_past_the_hunk_count_are_unknown() {
    let fx = py_fixture();
    let binary = "diff --git a/app/store.py b/app/store.py
index d0463d47f174d7552cc8f1f10d3f1fdc31908ed7..1015cd1873d06d0cf2e3339e2860ba1d0611b4ac 100644
GIT binary patch
literal 8
PcmeAS@N;KiW?=;Y3C#g}

literal 7
OcmeAS@N;KiWC8#POaXEL

";
    for r in fx.both(binary) {
        assert_eq!(rules(&r), ["binary_patch"], "{:?}", r.findings);
    }
    // A binary patch on an asset is not code and hides nothing from these checkers.
    let asset = binary.replace("app/store.py", "img/logo.png");
    assert_eq!(
        rules(&fx.run(CheckerKind::Taint, &asset)),
        ["unsupported_language"]
    );
    // A binary payload does not swallow a following code patch.
    let then_code = format!("{asset}{PY_ADD_WRITE}");
    assert_eq!(
        fx.run(CheckerKind::Taint, &then_code).verdict(),
        Verdict::Flag
    );

    let smuggled = "--- a/app/store.py\n+++ b/app/store.py\n@@ -5,1 +5,1 @@\n-def load(path):\n+def load(path):\n+    exec(path)\n";
    for r in fx.both(smuggled) {
        assert!(has(&r, "hunk_count_mismatch"), "{:?}", r.findings);
        assert_eq!(r.verdict(), Verdict::Unknown);
    }
}

#[test]
fn t6_extended_header_after_hunks_and_disagreeing_names_are_unknown() {
    let fx = py_fixture();
    let trailing = format!(
        "diff --git a/app/store.py b/app/store.py\n{}rename to app/other.py\n",
        &PY_ADD_WRITE["diff --git a/app/store.py b/app/store.py\n".len()..]
    );
    assert!(has(
        &fx.run(CheckerKind::Taint, &trailing),
        "unexpected_line"
    ));
    let mismatch = PY_ADD_WRITE.replace("+++ b/app/store.py", "+++ b/app/other.py");
    assert!(has(&fx.run(CheckerKind::Taint, &mismatch), "name_mismatch"));
}

#[test]
fn a_flag_outranks_an_unjudgeable_section() {
    let fx = py_fixture();
    let diff = format!("--- a/../x.py\n+++ b/../x.py\n@@ -0,0 +1 @@\n+x = 1\n{PY_ADD_WRITE}");
    let r = fx.run(CheckerKind::Taint, &diff);
    assert_eq!(r.verdict(), Verdict::Flag);
    assert!(
        has(&r, "invalid_path") && has(&r, "new_tainted_edge"),
        "{:?}",
        r.findings
    );
}

#[test]
fn sink_and_guard_words_match_the_aspect_taint_tags() {
    assert_eq!(crate::aspect::sink_word("remove_and_WRITE"), Some("write"));
    assert_eq!(crate::aspect::sink_word("len"), None);
    assert!(crate::aspect::is_guard_name("validate_path"));
    assert!(!crate::aspect::is_guard_name("save"));
}

// ------------------------------------------------------------------------------------------
// Stage 4 round 2 (rules A and B, scry PR 7 round-2 fixes). Each test fails on c2adee7.
// ------------------------------------------------------------------------------------------

const PY_CLEAN: &str = "diff --git a/app/store.py b/app/store.py
--- a/app/store.py
+++ b/app/store.py
@@ -5,2 +5,2 @@
 def load(path):
-    return path
+    return str(path)
";

/// Item 1: between sections only blank lines, section openers, mbox / format-patch headers,
/// the commit message, the diffstat and the signature are allowed.
#[test]
fn r2_between_sections_only_the_patch_grammar_is_allowed() {
    let fx = py_fixture();
    for smuggled in [
        // An ed script GNU patch would run.
        "6a\nexec(payload)\n.\n",
        // Free text after a section.
        "some trailing prose\n",
        // GNU patch reads these as diff starts.
        "Index: app/store.py\n",
        "X*** app/store.py\n",
    ] {
        let diff = format!("{PY_CLEAN}{smuggled}");
        for r in fx.both(&diff) {
            assert_eq!(
                r.verdict(),
                Verdict::Unknown,
                "{smuggled:?}: {:?}",
                r.findings
            );
            assert!(
                has(&r, "unsupported_format"),
                "{smuggled:?}: {:?}",
                r.findings
            );
        }
    }
    // A real `git format-patch` message is still read and judged.
    let mbox = format!(
        "From 1234567890abcdef1234567890abcdef12345678 Mon Sep 17 00:00:00 2001\n\
         From: Someone <someone@example.invalid>\n\
         Date: Mon, 14 Dec 2026 10:00:00 +0000\n\
         Subject: [PATCH] store: write data\n\
         \n\
         Write the data out.\n\
         ---\n \
         app/store.py | 3 ++-\n \
         1 file changed, 2 insertions(+), 1 deletion(-)\n\
         \n\
         {PY_ADD_WRITE}-- \n\
         2.47.0\n\
         \n"
    );
    let r = fx.run(CheckerKind::Taint, &mbox);
    assert_eq!(r.verdict(), Verdict::Flag, "{:?}", r.findings);
    assert!(!has(&r, "unsupported_format"));
}

/// Item 2: a no-newline marker is legal only right after the last line of its side.
#[test]
fn r2_no_newline_marker_must_end_its_side() {
    let fx = py_fixture();
    let head = "diff --git a/app/store.py b/app/store.py\n--- a/app/store.py\n+++ b/app/store.py\n";
    for hunk in [
        // After a `+` line, another `+` line.
        "@@ -5,2 +5,3 @@\n def load(path):\n-    return path\n+    return str(path)\n\\ No newline at end of file\n+    exec(path)\n",
        // After a `-` line, a context line.
        "@@ -4,3 +4,3 @@\n \n-def load(path):\n\\ No newline at end of file\n+def load(p):\n     return path\n",
        // After a context line, anything.
        "@@ -5,2 +5,3 @@\n def load(path):\n\\ No newline at end of file\n-    return path\n+    return str(path)\n+    exec(path)\n",
    ] {
        let diff = format!("{head}{hunk}");
        for r in fx.both(&diff) {
            assert_eq!(r.verdict(), Verdict::Unknown, "{hunk:?}: {:?}", r.findings);
            assert!(has(&r, "misplaced_marker"), "{hunk:?}: {:?}", r.findings);
        }
    }
}

/// Item 3: every section is judged by the class of its names; no mode makes a code name
/// inert, and conflicting or malformed mode headers are `header_conflict`.
#[test]
fn r2_mode_headers_never_make_a_code_name_inert() {
    let fx = py_fixture();
    let cases = [
        // A submodule (gitlink) mode on a code name.
        (
            "diff --git a/app/store.py b/app/store.py\nindex 1111111..2222222 160000\n--- a/app/store.py\n+++ b/app/store.py\n@@ -1 +1 @@\n-Subproject commit 1111111111111111111111111111111111111111\n+Subproject commit 2222222222222222222222222222222222222222\n",
            "non_regular_entry",
        ),
        // Old and new modes of different file types.
        (
            "diff --git a/app/store.py b/app/store.py\nold mode 100644\nnew mode 120000\n",
            "header_conflict",
        ),
        // A malformed mode.
        (
            "diff --git a/app/new.py b/app/new.py\nnew file mode 10O644\n--- /dev/null\n+++ b/app/new.py\n@@ -0,0 +1 @@\n+exec(1)\n",
            "header_conflict",
        ),
        // An `index` mode together with `old mode`/`new mode`.
        (
            "diff --git a/app/store.py b/app/store.py\nold mode 100644\nnew mode 100755\nindex 1111111..2222222 100755\n",
            "header_conflict",
        ),
    ];
    for (diff, rule) in cases {
        let r = fx.run(CheckerKind::Taint, diff);
        assert_eq!(r.verdict(), Verdict::Unknown, "{diff:?}: {:?}", r.findings);
        assert!(has(&r, rule), "{diff:?}: {:?}", r.findings);
    }
}

fn sink_file(fx: &Fx, path: &str, rust: bool) -> String {
    if rust {
        fx.write(path, "pub fn keep(n: u8) -> u8 {\n    n\n}\n");
        format!(
            "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1,3 +1,4 @@\n pub fn keep(n: u8) -> u8 {{\n+    std::fs::write(\"p\", [n]).ok();\n     n\n }}\n"
        )
    } else {
        fx.write(path, "def keep(n):\n    return n\n");
        format!(
            "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1,2 +1,3 @@\n def keep(n):\n+    open(n).write(n)\n     return n\n"
        )
    }
}

/// Item 4: test exemptions come from where a file sits, as scry round 2 defines them.
#[test]
fn r2_test_exemptions_follow_the_path_rules() {
    let cases = [
        // Analysed (flag): nothing under src/ is exempt by path.
        ("src/tests.rs", true, Verdict::Flag),
        ("src/foo_test.rs", true, Verdict::Flag),
        ("crates/x/src/tests/helpers.rs", true, Verdict::Flag),
        // Analysed: conftest.py, testing/ packages, and test_*.py outside tests/ or test/.
        ("conftest.py", false, Verdict::Flag),
        ("tests/conftest.py", false, Verdict::Flag),
        ("pkg/testing/helpers.py", false, Verdict::Flag),
        ("tests/testing/test_helpers.py", false, Verdict::Flag),
        ("test_app.py", false, Verdict::Flag),
        ("pkg/app_test.py", false, Verdict::Flag),
        // Test paths (D1): scanned like any code, and a hit is a soft unknown, never clear.
        ("tests/it.rs", true, Verdict::Unknown),
        ("benches/b.rs", true, Verdict::Unknown),
        ("examples/demo.rs", true, Verdict::Unknown),
        ("tests/test_app.py", false, Verdict::Unknown),
        ("pkg/test/app_test.py", false, Verdict::Unknown),
    ];
    for (path, rust, want) in cases {
        let fx = Fx::new();
        let diff = sink_file(&fx, path, rust);
        let r = fx.run(CheckerKind::Taint, &diff);
        assert_eq!(r.verdict(), want, "{path}: {:?}", r.findings);
        if want == Verdict::Unknown {
            assert_eq!(rules(&r), ["test_path_hit"], "{path}");
        }
    }
    // A nested crate's tests/ is a test path only when its directory holds a Cargo.toml.
    let fx = Fx::new();
    let diff = sink_file(&fx, "crates/x/tests/it.rs", true);
    assert_eq!(fx.run(CheckerKind::Taint, &diff).verdict(), Verdict::Flag);
    fx.write("crates/x/Cargo.toml", "[package]\nname = \"x\"\n");
    assert_eq!(rules(&fx.run(CheckerKind::Taint, &diff)), ["test_path_hit"]);
    // A `.`, `..` or empty component is `invalid_path`.
    for bad in ["tests/./t.rs", "tests//t.rs", "a/../tests/t.rs"] {
        let fx = Fx::new();
        let diff = format!("--- a/{bad}\n+++ b/{bad}\n@@ -0,0 +1 @@\n+fn t() {{}}\n");
        let r = fx.run(CheckerKind::Taint, &diff);
        assert!(has(&r, "invalid_path"), "{bad}: {:?}", r.findings);
        assert_eq!(r.verdict(), Verdict::Unknown);
    }
}

/// Item 4 under D1 and fix 1: a test marker the diff adds (to an existing file or in a new one)
/// is production code (flag). A Python `test_` name and a test region that already existed at
/// the parent give `test_path_hit` (unknown, never clear).
#[test]
fn r2_test_markers_count_only_from_the_parent_or_a_whole_new_file() {
    // Added `#[test]` / `def test_` in an existing file: analysed.
    let fx = rs_fixture();
    let diff = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -3,3 +3,8 @@ pub mod api;\n pub fn store(path: &str, data: &[u8]) -> usize {\n     data.len()\n }\n+\n+#[test]\n+fn sneaky() {\n+    std::fs::write(\"p\", b\"x\").ok();\n+}\n";
    let r = fx.run(CheckerKind::Taint, diff);
    assert_eq!(r.verdict(), Verdict::Flag, "{:?}", r.findings);
    let fx = py_fixture();
    let diff = "--- a/app/store.py\n+++ b/app/store.py\n@@ -5,2 +5,6 @@\n def load(path):\n     return path\n+\n+\n+def test_sneaky():\n+    open('p').write('x')\n";
    let r = fx.run(CheckerKind::Taint, diff);
    assert_eq!(rules(&r), ["test_path_hit"], "{:?}", r.findings);

    // A test that already existed at the parent is still scanned: unknown, not clear.
    let fx = Fx::new();
    fx.write(
        "src/lib.rs",
        "pub fn f() -> u8 {\n    1\n}\n\n#[test]\nfn t() {\n    assert_eq!(f(), 1);\n}\n",
    );
    let diff = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -6,3 +6,4 @@ pub fn f() -> u8 {\n fn t() {\n+    std::fs::write(\"p\", b\"x\").ok();\n     assert_eq!(f(), 1);\n }\n";
    let r = fx.run(CheckerKind::Taint, diff);
    assert_eq!(rules(&r), ["test_path_hit"], "{:?}", r.findings);

    // A new file's markers were made by this diff: production code (flag).
    let fx = Fx::new();
    let diff = "diff --git a/src/fresh.rs b/src/fresh.rs\nnew file mode 100644\n--- /dev/null\n+++ b/src/fresh.rs\n@@ -0,0 +1,4 @@\n+#[test]\n+fn t() {\n+    std::fs::write(\"p\", b\"x\").ok();\n+}\n";
    let r = fx.run(CheckerKind::Taint, diff);
    assert_eq!(r.verdict(), Verdict::Flag, "{:?}", r.findings);
}

#[cfg(unix)]
fn fake_git(dir: &Path, body: &str) -> &'static str {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.join("git");
    fs::write(&p, format!("#!/bin/sh\n{body}")).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    Box::leak(p.to_str().unwrap().to_owned().into_boxed_str())
}

/// Rule B: git refusing the diff, or counting it differently, is unknown; a missing git is
/// only advisory; the git version is reported.
#[cfg(unix)]
#[test]
fn r2_rule_b_git_cross_check() {
    let bin = tempfile::tempdir().unwrap();
    let mut fx = py_fixture();

    // git counts different lines than the parser.
    fx.opts.limits.git = Some(fake_git(
        bin.path(),
        "if [ \"$1\" = --version ]; then echo 'git version 9.9-fake'; exit 0; fi\ncat >/dev/null\nprintf '7\\t7\\tapp/store.py\\0'\n",
    ));
    for r in fx.both(PY_ADD_WRITE) {
        assert!(has(&r, "parse_disagrees_with_git"), "{:?}", r.findings);
        assert_eq!(r.git_version.as_deref(), Some("9.9-fake"));
        assert_eq!(r.to_json()["git_version"], "9.9-fake");
    }
    let r = fx.run(CheckerKind::Taint, PY_CLEAN);
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);

    // git refuses the diff.
    let bin2 = tempfile::tempdir().unwrap();
    fx.opts.limits.git = Some(fake_git(bin2.path(), "cat >/dev/null\nexit 1\n"));
    let r = fx.run(CheckerKind::Taint, PY_CLEAN);
    assert_eq!(rules(&r), ["parse_disagrees_with_git"], "{:?}", r.findings);

    // git is missing: advisory only, the verdict stands.
    fx.opts.limits.git = Some("/nonexistent/leyline-test/git");
    let r = fx.run(CheckerKind::Taint, PY_CLEAN);
    assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
    assert_eq!(rules(&r), ["git_crosscheck_skipped"]);
    assert_eq!(r.git_version, None);
    assert_eq!(
        fx.run(CheckerKind::Taint, PY_ADD_WRITE).verdict(),
        Verdict::Flag
    );
    // ...and an advisory never stands in for a verdict on a diff with no code.
    let docs = "--- a/README.md\n+++ b/README.md\n@@ -0,0 +1 @@\n+hi\n";
    assert!(has(
        &fx.run(CheckerKind::Taint, docs),
        "unsupported_language"
    ));

    // The real git, when present, agrees on an ordinary diff and is named in the output.
    fx.opts.limits.git = Some("git");
    let r = fx.run(CheckerKind::Taint, PY_CLEAN);
    if r.git_version.is_some() {
        assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
        assert!(rules(&r).is_empty(), "{:?}", r.findings);
    }
}

/// Item 5: git runs with a cleared environment: an absolute program path and only
/// `GIT_DIR`, `GIT_CONFIG_NOSYSTEM`, `GIT_CONFIG_GLOBAL`, `HOME` and `LC_ALL`.
#[cfg(unix)]
#[test]
fn r2_git_runs_with_a_clean_environment() {
    let bin = tempfile::tempdir().unwrap();
    let envfile = bin.path().join("env.txt");
    let mut fx = py_fixture();
    fx.opts.limits.git = Some(fake_git(
        bin.path(),
        &format!(
            "if [ \"$1\" = --version ]; then echo 'git version 9.9-fake'; exit 0; fi\n/usr/bin/env > '{}'\necho \"$0\" >> '{}'\ncat >/dev/null\nprintf '0\\t0\\tapp/store.py\\0'\n",
            envfile.display(),
            envfile.display()
        ),
    ));
    let _ = fx.run(CheckerKind::Taint, PY_CLEAN);
    let text = fs::read_to_string(&envfile).unwrap();
    let mut keys = BTreeSet::new();
    for line in text.lines() {
        if let Some((k, _)) = line.split_once('=') {
            keys.insert(k.to_owned());
        }
    }
    // The shell may add PWD / SHLVL / _ itself; nothing from this process's environment
    // (PATH, USER, CARGO_*) reaches git.
    for k in &keys {
        assert!(
            [
                "GIT_DIR",
                "GIT_CONFIG_NOSYSTEM",
                "GIT_CONFIG_GLOBAL",
                "HOME",
                "LC_ALL",
                "PWD",
                "SHLVL",
                "_"
            ]
            .contains(&k.as_str()),
            "unexpected variable {k} in git's environment"
        );
    }
    for want in [
        "GIT_CONFIG_NOSYSTEM=1",
        "GIT_CONFIG_GLOBAL=/dev/null",
        "HOME=/nonexistent",
        "LC_ALL=C",
    ] {
        assert!(text.lines().any(|l| l == want), "{want} missing: {text}");
    }
    // The program was run by its absolute path.
    assert!(text.lines().last().unwrap().starts_with('/'), "{text}");
}

// ------------------------------------------------------------------------------------------
// Stage 4 round 1 at 3fef5a9 (Bandit Bob H1-H5, M1-M4, L2; coordinator decisions D1-D5).
// Bob's fixture root, rebuilt from his report; every diff here read `clear` (or was not
// refused) at 3fef5a9.
// ------------------------------------------------------------------------------------------

const B_UTIL: &str = "pub fn clamp(x: i64, lo: i64, hi: i64) -> i64 {
    if x < lo {
        lo
    } else if x > hi {
        hi
    } else {
        x
    }
}

#[cfg(test)]
mod tests {
    pub fn helper() {}
    #[test]
    fn t() {
        helper();
    }
}
";
const B_PROC: &str = "pub fn run(n: u32) -> u32 {
    let a = n + 1;
    let b = a * 2;
    let c = b - 3;
    let d = c + 4;
    let e = d * 5;
    e
}
";
const B_LIB: &str = "pub mod proc;\npub mod sinks;\npub mod util;\n";
const B_API_PY: &str = "def handle(x):\n    return x\n";
const B_API_RS: &str = "pub fn handle(x: u32) -> u32 {\n    x\n}\n";

/// Bob's root: `src/{lib,util,sinks,proc}.rs`, `pkg/{api,db,sinks,mid}.py`.
fn bob_fixture() -> Fx {
    let fx = Fx::new();
    fx.write("src/lib.rs", B_LIB);
    fx.write("src/util.rs", B_UTIL);
    fx.write(
        "src/sinks.rs",
        "pub fn dump(p: &std::path::Path) {\n    std::fs::write(p, b\"x\").unwrap();\n}\n",
    );
    fx.write("src/proc.rs", B_PROC);
    fx.write("src/api.rs", B_API_RS);
    fx.write("pkg/__init__.py", "");
    fx.write("pkg/api.py", B_API_PY);
    fx.write("pkg/db.py", "def test_connection(url):\n    return url\n");
    fx.write(
        "pkg/sinks.py",
        "def pydump(fh, d):\n    return fh.write(d)\n",
    );
    fx.write(
        "pkg/mid.py",
        "from pkg.sinks import pydump\n\n\ndef relay(fh, d):\n    return pydump(fh, d)\n",
    );
    fx
}

/// One whole-file hunk replacing `old` by `new` (git applies it; counts agree with git).
fn edit(path: &str, old: &str, new: &str) -> String {
    let o: Vec<&str> = old.lines().collect();
    let n: Vec<&str> = new.lines().collect();
    let mut d = format!(
        "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1,{} +1,{} @@\n",
        o.len(),
        n.len()
    );
    for l in o {
        d.push_str(&format!("-{l}\n"));
    }
    for l in n {
        d.push_str(&format!("+{l}\n"));
    }
    d
}

/// A new file in one `-0,0 +1,N` hunk.
fn add(path: &str, text: &str) -> String {
    let n: Vec<&str> = text.lines().collect();
    let mut d = format!(
        "diff --git a/{path} b/{path}\nnew file mode 100644\n--- /dev/null\n+++ b/{path}\n@@ -0,0 +1,{} @@\n",
        n.len()
    );
    for l in n {
        d.push_str(&format!("+{l}\n"));
    }
    d
}

fn not_clear(r: &CheckReport) -> bool {
    r.verdict() != Verdict::Clear
}

/// H1 / fix 1: `cfg(any(test, X))` compiles outside tests, so it is production code; and a
/// test exemption never rests on an attribute this diff changed.
#[test]
fn b_h1_cfg_any_test_is_production_code() {
    let fx = bob_fixture();
    // Bob's `cfg_any.diff`: `#[cfg(test)] mod tests` becomes `#[cfg(any(test, unix))] pub mod
    // tests` with a sink, and production `go` calls it.
    let cfg_any = B_UTIL
        .replace("#[cfg(test)]\nmod tests {\n    pub fn helper() {}", "#[cfg(any(test, unix))]\npub mod tests {\n    pub fn helper(p: &std::path::Path) {\n        std::fs::write(p, b\"x\").unwrap();\n    }")
        .replace("        helper();", "        helper(std::path::Path::new(\"p\"));");
    let cfg_any =
        format!("pub fn go(p: &std::path::Path) {{\n    tests::helper(p);\n}}\n\n{cfg_any}");
    let diff = edit("src/util.rs", B_UTIL, &cfg_any);
    let [taint, flow] = fx.both(&diff);
    assert!(has(&taint, "new_tainted_edge"), "{:?}", taint.findings);
    assert_eq!(taint.verdict(), Verdict::Flag);
    assert!(has(&flow, "new_tainted_flow"), "{:?}", flow.findings);
    // The same change under `all(test, unix)` (test required) but with the attribute changed
    // by the diff: still production.
    let all = cfg_any.replace("any(test, unix)", "all(test, unix)");
    let r = fx.run(CheckerKind::Taint, &edit("src/util.rs", B_UTIL, &all));
    assert!(has(&r, "new_tainted_edge"), "{:?}", r.findings);
    // `newfile_cfgany`: a new module whose inner attribute is `cfg(any(test, unix))`.
    let diff = format!(
        "{}{}",
        edit("src/lib.rs", B_LIB, &format!("{B_LIB}pub mod evil;\n")),
        add(
            "src/evil.rs",
            "#![cfg(any(test, unix))]\npub fn dump(p: &std::path::Path) {\n    std::fs::write(p, b\"x\").unwrap();\n}\n"
        )
    );
    let r = fx.run(CheckerKind::Taint, &diff);
    assert_eq!(r.verdict(), Verdict::Flag, "{:?}", r.findings);
    // An unchanged `cfg(any(test, unix))` region at the parent is still production code.
    let fx2 = bob_fixture();
    let any_parent = B_UTIL.replace("#[cfg(test)]", "#[cfg(any(test, unix))]");
    fx2.write("src/util.rs", &any_parent);
    let with_sink = any_parent.replace(
        "    pub fn helper() {}",
        "    pub fn helper() {\n        std::fs::write(\"p\", b\"x\").unwrap();\n    }",
    );
    let r = fx2.run(
        CheckerKind::Taint,
        &edit("src/util.rs", &any_parent, &with_sink),
    );
    assert_eq!(rules(&r), ["new_tainted_edge"], "{:?}", r.findings);
    // Control: a sink added inside the untouched `#[cfg(test)]` region is test code: scanned,
    // soft unknown (D1), never clear and never a flag.
    let inside = B_UTIL.replace(
        "    pub fn helper() {}",
        "    pub fn helper() {\n        std::fs::write(\"p\", b\"x\").unwrap();\n    }",
    );
    let r = fx.run(CheckerKind::Taint, &edit("src/util.rs", B_UTIL, &inside));
    assert_eq!(rules(&r), ["test_path_hit"], "{:?}", r.findings);
}

/// H2 / D1: a Python `test_*` name exempts nothing; a hit there is never clear, and a
/// production caller of it flags.
#[test]
fn b_h2_python_test_names_exempt_nothing() {
    let fx = bob_fixture();
    // `py_existing_testname`.
    let diff = format!(
        "{}{}",
        edit(
            "pkg/db.py",
            "def test_connection(url):\n    return url\n",
            "def test_connection(url):\n    url.write(b\"x\")\n    return url\n"
        ),
        edit(
            "pkg/api.py",
            B_API_PY,
            &format!(
                "from pkg.db import test_connection\n\n\n{B_API_PY}\n\ndef ping(url):\n    return test_connection(url)\n"
            )
        )
    );
    let [taint, flow] = fx.both(&diff);
    assert!(not_clear(&taint) && not_clear(&flow));
    assert!(has(&taint, "test_path_hit"), "{:?}", taint.findings);
    assert!(has(&flow, "new_tainted_flow"), "{:?}", flow.findings);
    // `py_newfile_testname`.
    let diff = format!(
        "{}{}",
        add(
            "pkg/helpers.py",
            "def test_dump(fh, data):\n    return fh.write(data)\n"
        ),
        edit(
            "pkg/api.py",
            B_API_PY,
            &format!(
                "from pkg.helpers import test_dump\n\n\n{B_API_PY}\n\ndef save_all(fh):\n    return test_dump(fh, b\"WROTE\")\n"
            )
        )
    );
    let [taint, flow] = fx.both(&diff);
    assert!(not_clear(&taint) && not_clear(&flow));
    assert!(has(&taint, "test_path_hit"), "{:?}", taint.findings);
    assert!(has(&flow, "new_tainted_flow"), "{:?}", flow.findings);
}

/// H3 / D1: test and example paths exempt nothing. Pulled into production by `#[path]`,
/// `include!` or a Python import, their code is scanned and a hit is never clear.
#[test]
fn b_h3_test_paths_pulled_into_production_are_never_clear() {
    let ru = "pub fn dump(p: &std::path::Path) {\n    std::fs::write(p, b\"x\").unwrap();\n}\n";
    // `path_tests` and `path_examples`.
    for dir in ["tests", "examples"] {
        let fx = bob_fixture();
        let diff = format!(
            "{}{}",
            add(&format!("{dir}/support.rs"), ru),
            edit(
                "src/lib.rs",
                B_LIB,
                &format!("{B_LIB}#[path = \"../{dir}/support.rs\"]\npub mod support;\n")
            )
        );
        // Nothing calls `dump`: `taint` gives `test_path_hit` (plus `code_include` from `#[path]`
        // in round 3), and `flow` abstains with `sink_unreached` (plus `code_include`) instead of
        // clearing.
        let [taint, flow] = fx.both(&diff);
        assert_eq!(
            taint.verdict(),
            Verdict::Unknown,
            "{dir}: {:?}",
            taint.findings
        );
        assert!(has(&taint, "test_path_hit"), "{dir}: {:?}", taint.findings);
        assert!(has(&taint, "code_include"), "{dir}: {:?}", taint.findings);
        assert_eq!(
            flow.verdict(),
            Verdict::Unknown,
            "{dir}: {:?}",
            flow.findings
        );
        assert!(has(&flow, "sink_unreached"), "{dir}: {:?}", flow.findings);
        assert!(has(&flow, "code_include"), "{dir}: {:?}", flow.findings);
        // `rules` drops the advisory: prove it fired (no `index` line in this diff).
        assert_unproven(&taint);
        // Round 2: with a production caller, `flow` is never clear either.
        let with_caller = format!(
            "{}{}",
            add(&format!("{dir}/support.rs"), ru),
            edit(
                "src/lib.rs",
                B_LIB,
                &format!(
                    "{B_LIB}#[path = \"../{dir}/support.rs\"]\npub mod support;\n\npub fn go() {{\n    support::dump(std::path::Path::new(\"p\"));\n}}\n"
                )
            )
        );
        let [taint, flow] = fx.both(&with_caller);
        assert!(has(&taint, "test_path_hit"), "{dir}: {:?}", taint.findings);
        assert!(not_clear(&flow), "{dir}: {:?}", flow.findings);
        assert!(
            has(&flow, "test_path_hit") || has(&flow, "new_tainted_flow"),
            "{dir}: {:?}",
            flow.findings
        );
        assert_unproven(&flow);
    }
    // `include_tests`.
    let fx = bob_fixture();
    let diff = format!(
        "{}{}",
        add("tests/support.rs", ru),
        edit(
            "src/util.rs",
            B_UTIL,
            &format!("include!(\"../tests/support.rs\");\n{B_UTIL}")
        )
    );
    let r = fx.run(CheckerKind::Taint, &diff);
    assert_eq!(rules(&r), ["test_path_hit"], "{:?}", r.findings);
    assert_unproven(&r);
    let with_caller = format!(
        "{}{}",
        add("tests/support.rs", ru),
        edit(
            "src/util.rs",
            B_UTIL,
            &format!(
                "include!(\"../tests/support.rs\");\n\npub fn go() {{\n    dump(std::path::Path::new(\"p\"));\n}}\n{B_UTIL}"
            )
        )
    );
    // Flow is not asserted here: the index does not merge an `include!`d file into its
    // includer, so `go -> dump` does not resolve (the deferred resolver class, with L5).
    let taint = fx.run(CheckerKind::Taint, &with_caller);
    assert!(has(&taint, "test_path_hit"), "{:?}", taint.findings);
    // `py_tests_import`.
    let fx = bob_fixture();
    let diff = format!(
        "{}{}{}",
        add("tests/__init__.py", "X = 1\n"),
        // `tdump`, not Bob's `dump`: the Rust `dump` in this root would leave the Python call
        // unresolved (his L5, a resolver limit for Phase 2).
        add(
            "tests/test_helpers.py",
            "def tdump(fh, d):\n    return fh.write(d)\n"
        ),
        edit(
            "pkg/api.py",
            B_API_PY,
            &format!(
                "from tests.test_helpers import tdump\n\n\n{B_API_PY}\n\ndef save_all(fh):\n    return tdump(fh, b\"x\")\n"
            )
        )
    );
    let [taint, flow] = fx.both(&diff);
    assert!(
        not_clear(&taint) && not_clear(&flow),
        "{:?} / {:?}",
        taint.findings,
        flow.findings
    );
    assert!(has(&taint, "test_path_hit"), "{:?}", taint.findings);
}

/// H4 / fix 4 / D3: code in a file this check does not index (`#[path = "x.txt"]`,
/// `include!("x.md")`, an added `include_str!` of data) is unknown, never an advisory beside a
/// clear.
#[test]
fn b_h4_code_in_a_non_code_file_is_unknown() {
    let ru = "pub fn dump(p: &std::path::Path) {\n    std::fs::write(p, b\"x\").unwrap();\n}\n";
    // `path_txt`.
    let fx = bob_fixture();
    let diff = format!(
        "{}{}",
        edit(
            "src/lib.rs",
            B_LIB,
            &format!("{B_LIB}#[path = \"notes.txt\"]\npub mod notes;\n")
        ),
        add("src/notes.txt", ru)
    );
    for r in fx.both(&diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "code_include"), "{:?}", r.findings);
    }
    // `include_md`.
    let diff = format!(
        "{}{}",
        edit(
            "src/util.rs",
            B_UTIL,
            &format!("include!(\"notes.md\");\n{B_UTIL}")
        ),
        add("src/notes.md", ru)
    );
    for r in fx.both(&diff) {
        assert!(has(&r, "code_include"), "{:?}", r.findings);
        assert_eq!(r.verdict(), Verdict::Unknown);
    }
    // A target that cannot be read statically, or that leaves the root.
    for inc in [
        "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));",
        "include!(\"../../outside.rs\");",
        "#[cfg_attr(unix, path = \"u.rs\")]\nmod u;",
    ] {
        let r = fx.run(
            CheckerKind::Taint,
            &edit("src/util.rs", B_UTIL, &format!("{inc}\n{B_UTIL}")),
        );
        assert!(has(&r, "code_include"), "{inc}: {:?}", r.findings);
    }
    // D3: an added `include_str!` of a data file is unknown; a `#[path]` to an indexed Rust file
    // is fine.
    let r = fx.run(
        CheckerKind::Taint,
        &edit(
            "src/util.rs",
            B_UTIL,
            &format!("pub const D: &str = include_str!(\"d.txt\");\n{B_UTIL}"),
        ),
    );
    assert!(has(&r, "code_include"), "{:?}", r.findings);
    // Round 3: `#[path]` always gives `code_include`, even when the target is an indexed Rust
    // file (because it redirects module resolution).
    let r = fx.run(
        CheckerKind::Taint,
        &edit(
            "src/lib.rs",
            B_LIB,
            &format!("{B_LIB}#[path = \"proc.rs\"]\npub mod proc2;\n"),
        ),
    );
    assert!(has(&r, "code_include"), "{:?}", r.findings);
}

/// D3: a build script, or a Cargo.toml change to target paths, is unknown (`code_include`).
#[test]
fn b_d3_build_configuration_changes_are_unknown() {
    let fx = bob_fixture();
    let toml = "[package]\nname = \"x\"\nversion = \"0.1.0\"\n";
    fx.write("Cargo.toml", toml);
    fx.write("build.rs", "fn main() {}\n");
    for extra in [
        "build = \"gen.rs\"\n",
        "[lib]\nname = \"x\"\n",
        "[[bin]]\nname = \"b\"\n",
        "[dependencies]\ny = { path = \"../y\" }\n",
        "[workspace]\nmembers = [\"a\"]\n",
    ] {
        let diff = format!(
            "{}{}",
            edit("Cargo.toml", toml, &format!("{toml}{extra}")),
            edit("src/proc.rs", B_PROC, &B_PROC.replace("+ 4", "+ 5"))
        );
        let r = fx.run(CheckerKind::Taint, &diff);
        assert_eq!(r.verdict(), Verdict::Unknown, "{extra}: {:?}", r.findings);
        assert!(has(&r, "code_include"), "{extra}");
    }
    let r = fx.run(
        CheckerKind::Taint,
        &edit(
            "build.rs",
            "fn main() {}\n",
            "fn main() {\n    println!(\"x\");\n}\n",
        ),
    );
    assert!(has(&r, "code_include"), "{:?}", r.findings);
    // D6: no key is parsed, so a version bump is unknown too.
    let diff = format!(
        "{}{}",
        edit("Cargo.toml", toml, &toml.replace("0.1.0", "0.2.0")),
        edit("src/proc.rs", B_PROC, &B_PROC.replace("+ 4", "+ 5"))
    );
    for r in fx.both(&diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "code_include"), "{:?}", r.findings);
    }
}

/// H5 / D4: a Python coding cookie other than utf-8, utf8, ascii, latin-1 or iso-8859-1 is
/// unknown, on either side.
#[test]
fn b_h5_python_coding_cookie_is_unknown() {
    let fx = bob_fixture();
    // `py_utf7.diff`.
    let diff = add(
        "pkg/u7.py",
        "# -*- coding: utf-7 -*-\ndef run(fh, d):\n    pass\n#+AAo-    fh.wr+AGk-te(d)\n",
    );
    for r in fx.both(&diff) {
        assert_eq!(rules(&r), ["python_source_encoding"], "{:?}", r.findings);
    }
    // The parent image counts too.
    fx.write("pkg/old7.py", "# coding=utf-7\nX = 1\n");
    let r = fx.run(
        CheckerKind::Taint,
        &edit(
            "pkg/old7.py",
            "# coding=utf-7\nX = 1\n",
            "# coding: utf-8\nX = 2\n",
        ),
    );
    assert!(has(&r, "python_source_encoding"), "{:?}", r.findings);
    for ok in ["utf-8", "UTF8", "ascii", "latin-1", "iso-8859-1", "latin_1"] {
        let r = fx.run(
            CheckerKind::Taint,
            &add("pkg/ok.py", &format!("# coding: {ok}\nX = 1\n")),
        );
        assert_eq!(r.verdict(), Verdict::Clear, "{ok}: {:?}", r.findings);
    }
}

/// M1 / D4: a non-ASCII character in Python code outside strings and comments is unknown
/// (Python NFKC-folds `ｗｒｉｔｅ` into `write`).
#[test]
fn b_m1_non_ascii_python_code_is_unknown() {
    let fx = bob_fixture();
    let diff = add(
        "pkg/nf.py",
        "def run(fh, d):\n    return fh.\u{ff57}\u{ff52}\u{ff49}\u{ff54}\u{ff45}(d)\n",
    );
    for r in fx.both(&diff) {
        assert_eq!(rules(&r), ["python_non_ascii_code"], "{:?}", r.findings);
    }
    let r = fx.run(
        CheckerKind::Taint,
        &add("pkg/ok.py", "# caf\u{e9}\nX = \"\u{e9}t\u{e9}\"\n"),
    );
    assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
}

/// M2 / fix 7: a selected neighbour that does not parse, or a source entry the walk had to
/// skip, makes `flow` unknown rather than clear.
#[test]
fn b_m2_unindexed_neighbours_are_never_dropped_silently() {
    let flow_ctl_py = edit(
        "pkg/api.py",
        B_API_PY,
        &format!(
            "from pkg.sinks import pydump\n\n\n{B_API_PY}\n\ndef go(fh):\n    return pydump(fh, b\"x\")\n"
        ),
    );
    let fx = bob_fixture();
    assert!(has(
        &fx.run(CheckerKind::Flow, &flow_ctl_py),
        "new_tainted_flow"
    ));
    // Root A: the callee's file does not parse.
    fx.write(
        "pkg/sinks.py",
        "def pydump(fh, d):\n    return fh.write(d)\n\n\ndef broken(:\n    pass\n",
    );
    for r in fx.both(&flow_ctl_py) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "neighbour_not_indexed"), "{:?}", r.findings);
    }
    // Rust: a broken `src/sinks.rs`.
    let fx = bob_fixture();
    fx.write(
        "src/sinks.rs",
        "pub fn dump(p: &std::path::Path) {\n    std::fs::write(p, b\"x\").unwrap();\n}\nfn broken( {\n",
    );
    let flow_ctl_rs = edit(
        "src/api.rs",
        B_API_RS,
        &format!(
            "use crate::sinks::dump;\n\n{B_API_RS}\npub fn go() {{\n    dump(std::path::Path::new(\"p\"));\n}}\n"
        ),
    );
    for r in fx.both(&flow_ctl_rs) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "neighbour_not_indexed"), "{:?}", r.findings);
    }
    // Root B: the callee's file is a symlink the walk does not follow.
    #[cfg(unix)]
    {
        let fx = bob_fixture();
        fs::rename(
            fx.root.path().join("pkg/sinks.py"),
            fx.root.path().join("pkg/sinks_real.txt"),
        )
        .unwrap();
        std::os::unix::fs::symlink("sinks_real.txt", fx.root.path().join("pkg/sinks.py")).unwrap();
        let [taint, flow] = fx.both(&flow_ctl_py);
        assert_eq!(flow.verdict(), Verdict::Unknown, "{:?}", flow.findings);
        assert!(has(&flow, "source_files_skipped"));
        // Taint judges only the touched file's own edges, so a skipped neighbour is an
        // advisory there (the accepted split), but it must still be reported.
        let skipped: Vec<_> = taint
            .findings
            .iter()
            .filter(|f| f.rule == "source_files_skipped")
            .collect();
        assert_eq!(skipped.len(), 1, "{:?}", taint.findings);
        assert_eq!(skipped[0].kind, contract::FindingKind::Advisory);
    }
}

/// M3 / fix 8: `--root` is the parent, proven by blob id. An `index` line whose old id is not
/// the root file's blob is `root_not_parent`; a diff with no `index` line carries an advisory.
#[test]
fn b_m3_root_identity_is_proven_by_blob_id() {
    // Known git blob ids.
    assert!(blob_id_matches(
        b"",
        "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
    ));
    assert!(blob_id_matches(b"hello\n", "ce01362"));
    assert!(!blob_id_matches(b"hello\n", "ce01363"));
    assert!(!blob_id_matches(b"", "0000000"));
    let fx = bob_fixture();
    let new = B_PROC.replace(
        "pub fn run(n: u32) -> u32 {\n",
        "pub fn run(n: u32) -> u32 {\n    std::fs::write(\"/tmp/x\", b\"x\").unwrap();\n",
    );
    let mut data = format!("blob {}\0", B_PROC.len()).into_bytes();
    data.extend_from_slice(B_PROC.as_bytes());
    let id: String = sha1(&data)[..4]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let wr_add_rs = edit("src/proc.rs", B_PROC, &new).replacen(
        "--- a/",
        &format!("index {id}..1111111 100644\n--- a/"),
        1,
    );
    let r = fx.run(CheckerKind::Taint, &wr_add_rs);
    assert_eq!(rules(&r), ["new_tainted_edge"], "{:?}", r.findings);
    assert!(!has(&r, "root_identity_unproven"));
    // Bob's wrong-commit root: the same hunk applies, but the file already holds a sink, so
    // the new one would not be new. The blob id proves it is not the parent.
    let wrong = B_PROC.replace(
        "    e\n",
        "    std::fs::write(\"/var/log/x\", b\"y\").ok();\n    e\n",
    );
    fx.write("src/proc.rs", &wrong);
    let diff = edit(
        "src/proc.rs",
        &wrong,
        &wrong.replace(
            "pub fn run(n: u32) -> u32 {\n",
            "pub fn run(n: u32) -> u32 {\n    std::fs::write(\"/tmp/x\", b\"x\").unwrap();\n",
        ),
    )
    .replacen("--- a/", &format!("index {id}..1111111 100644\n--- a/"), 1);
    for r in fx.both(&diff) {
        assert_eq!(rules(&r), ["root_not_parent"], "{:?}", r.findings);
    }
    // No index line: judged, with the advisory.
    let r = fx.run(
        CheckerKind::Taint,
        &edit("src/proc.rs", &wrong, &wrong.replace("+ 4", "+ 5")),
    );
    assert!(has(&r, "root_identity_unproven"), "{:?}", r.findings);
    assert_eq!(r.verdict(), Verdict::Clear);
}

/// M4 / fix 9: the scratch base is checked, and files are written through the scratch
/// directory's handle: a symlink planted inside it is never followed.
#[cfg(unix)]
#[test]
fn b_m4_scratch_base_is_checked_and_writes_never_follow_links() {
    use std::os::unix::fs::PermissionsExt;
    let mut fx = py_fixture();
    let base = fx.scratch.path().join("ww");
    fs::create_dir(&base).unwrap();
    fs::set_permissions(&base, fs::Permissions::from_mode(0o777)).unwrap();
    fx.opts.scratch_base = base.clone();
    for r in fx.both(PY_ADD_WRITE) {
        assert_eq!(rules(&r), ["scratch_unsafe"], "{:?}", r.findings);
    }
    fs::set_permissions(&base, fs::Permissions::from_mode(0o1777)).unwrap();
    assert_eq!(
        fx.run(CheckerKind::Taint, PY_ADD_WRITE).verdict(),
        Verdict::Flag
    );

    let target = tempfile::tempdir().unwrap();
    let s = fsx::Scratch::create(fx.scratch.path()).unwrap();
    std::os::unix::fs::symlink(target.path(), s.path.join("parent")).unwrap();
    assert!(s.write("parent/x.py", b"x").is_err());
    assert!(s.mkdirs("parent/sub").is_err());
    std::os::unix::fs::symlink(target.path().join("y"), s.path.join("y.py")).unwrap();
    assert!(s.write("y.py", b"x").is_err());
    assert_eq!(fs::read_dir(target.path()).unwrap().count(), 0);
    assert!(s.write("child/a/b.py", b"ok").is_ok());
    assert_eq!(fs::read(s.path.join("child/a/b.py")).unwrap(), b"ok");
}

/// L2 / fix 10: a git that leaves a child holding stdout cannot hold the check past its
/// deadline, and its whole process group is killed.
#[cfg(unix)]
#[test]
fn b_l2_a_lingering_git_child_is_killed_at_the_deadline() {
    let bin = tempfile::tempdir().unwrap();
    let pidfile = bin.path().join("pid");
    let mut fx = py_fixture();
    fx.opts.limits.budget = Duration::from_secs(2);
    fx.opts.limits.git = Some(fake_git(
        bin.path(),
        &format!(
            "if [ \"$1\" = --version ]; then echo 'git version 9.9-fake'; exit 0; fi\ncat >/dev/null\n/bin/sleep 60 &\necho $! > '{}'\nexit 0\n",
            pidfile.display()
        ),
    ));
    let t = Instant::now();
    let r = fx.run(CheckerKind::Taint, PY_CLEAN);
    assert!(t.elapsed() < Duration::from_secs(15), "{:?}", t.elapsed());
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "timeout"), "{:?}", r.findings);
    let pid = fs::read_to_string(&pidfile).unwrap();
    let alive = std::process::Command::new("/bin/kill")
        .args(["-0", pid.trim()])
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(!alive, "the lingering child {pid} is still running");
}

/// D2: a new file is exactly one `-0,0 +1,N` hunk; a hunk's new-start number proves nothing.
#[test]
fn b_d2_new_file_hunk_shape() {
    let fx = py_fixture();
    for hunks in [
        "@@ -0,0 +3,1 @@\n+x = 1\n",
        "@@ -0,0 +1,1 @@\n+x = 1\n@@ -0,0 +2,1 @@\n+y = 2\n",
    ] {
        let diff = format!(
            "diff --git a/app/n.py b/app/n.py\nnew file mode 100644\n--- /dev/null\n+++ b/app/n.py\n{hunks}"
        );
        for r in fx.both(&diff) {
            assert!(
                has(&r, "new_file_hunk_shape"),
                "{hunks:?}: {:?}",
                r.findings
            );
            assert_eq!(r.verdict(), Verdict::Unknown);
        }
    }
    let r = fx.run(CheckerKind::Taint, &add("app/n.py", "x = 1\ny = 2\n"));
    assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
}

/// D5: an mbox message is read only as plain text in an identity transfer encoding.
#[test]
fn b_d5_mbox_mime_headers_are_restricted() {
    let fx = py_fixture();
    let msg = |headers: &str| {
        format!(
            "From 1234567890abcdef1234567890abcdef12345678 Mon Sep 17 00:00:00 2001\nFrom: A <a@example.invalid>\nSubject: [PATCH] x\n{headers}\nBody.\n---\n{PY_ADD_WRITE}"
        )
    };
    for bad in [
        "Content-Transfer-Encoding: base64\n",
        "Content-Transfer-Encoding: quoted-printable\n",
        "Content-Type: multipart/mixed; boundary=x\n",
        "Content-Type: text/plain; charset=utf-7\n",
        "Content-Type: text/plain;\n charset=utf-7\n",
    ] {
        let r = fx.run(CheckerKind::Taint, &msg(bad));
        assert_eq!(
            rules(&r),
            ["unsupported_format"],
            "{bad:?}: {:?}",
            r.findings
        );
    }
    let ok = "MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: 8bit\n";
    let r = fx.run(CheckerKind::Taint, &msg(ok));
    assert_eq!(r.verdict(), Verdict::Flag, "{:?}", r.findings);
}

// ------------------------------------------------------------------------------------------
// Stage 4 round 2 (Bob at 35a7a05) and decisions D6 / D7. Every test here fails at 35a7a05.
// ------------------------------------------------------------------------------------------

const SINK_RS: &str =
    "pub fn dump(p: &std::path::Path) {\n    std::fs::write(p, b\"x\").unwrap();\n}\n";

/// A hunk of `src/util.rs` that adds `added` before the first three lines of `B_UTIL`.
fn util_prefix(added: &[&str]) -> String {
    let mut d = format!(
        "diff --git a/src/util.rs b/src/util.rs\n--- a/src/util.rs\n+++ b/src/util.rs\n@@ -1,3 +1,{} @@\n",
        3 + added.len()
    );
    for a in added {
        d.push_str(&format!("+{a}\n"));
    }
    d.push_str(" pub fn clamp(x: i64, lo: i64, hi: i64) -> i64 {\n     if x < lo {\n         lo\n");
    d
}

/// A hunk that appends `line` to `old`, with the last three lines as context.
fn append(path: &str, old: &str, line: &str) -> String {
    let o: Vec<&str> = old.lines().collect();
    let n = o.len();
    let mut d = format!(
        "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -{},3 +{},4 @@\n",
        n - 2,
        n - 2
    );
    for l in &o[n - 3..] {
        d.push_str(&format!(" {l}\n"));
    }
    d.push_str(&format!("+{line}\n"));
    d
}

/// The same diff with an `index` line whose old id is the checkout's blob, so the position of
/// every hunk is proven.
fn with_index(diff: &str, path: &str, old: &str) -> String {
    let mut data = format!("blob {}\0", old.len()).into_bytes();
    data.extend_from_slice(old.as_bytes());
    let id = hex(&sha1(&data));
    diff.replacen(
        &format!("diff --git a/{path} b/{path}\n--- a/"),
        &format!(
            "diff --git a/{path} b/{path}\nindex {}..1111111 100644\n--- a/",
            &id[..7]
        ),
        1,
    )
}

/// N1 A / D7: `include!` inside a `macro_rules!` body. rustc reads `notes.md` as Rust; the
/// parsed walk does not look inside token trees, so the lexical net must.
#[test]
fn b_r2_n1_a_include_in_macro_rules_is_unknown() {
    let fx = bob_fixture();
    let a = format!(
        "{}{}",
        add("src/notes.md", SINK_RS),
        util_prefix(&[
            "macro_rules! pull { ($p:literal) => { include!($p); }; }",
            "pull!(\"notes.md\");",
        ])
    );
    for diff in [a.clone(), with_index(&a, "src/util.rs", B_UTIL)] {
        for r in fx.both(&diff) {
            assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
            assert!(has(&r, "code_include"), "{:?}", r.findings);
        }
    }
    // The macro is already in the parent; only the call is new, on a line far from it.
    let fx = bob_fixture();
    let util = format!("macro_rules! pull {{ ($p:literal) => {{ include!($p); }}; }}\n\n{B_UTIL}");
    fx.write("src/util.rs", &util);
    let diff = format!(
        "{}{}",
        add("src/notes.md", SINK_RS),
        append("src/util.rs", &util, "pull!(\"notes.md\");")
    );
    for r in fx.both(&diff) {
        assert!(has(&r, "code_include"), "{:?}", r.findings);
    }
    // The macro in another file (a neighbour) works the same way.
    let fx = bob_fixture();
    let lib = format!(
        "#[macro_use]\nmod defs {{\n    macro_rules! pull {{ ($p:literal) => {{ include!($p); }}; }}\n}}\n{B_LIB}"
    );
    fx.write("src/lib.rs", &lib);
    let diff = format!(
        "{}{}",
        add("src/notes.md", SINK_RS),
        append("src/util.rs", B_UTIL, "pull!(\"notes.md\");")
    );
    let r = fx.run(CheckerKind::Taint, &diff);
    assert!(has(&r, "code_include"), "{:?}", r.findings);
    // Lines read across: an attribute or call split over lines, `cfg_attr`, a raw identifier.
    for added in [
        &[
            "#[cfg_attr(",
            "    unix,",
            "    path = \"notes.txt\"",
            ")]",
            "pub mod notes;",
        ][..],
        &["std::include", "    !(\"notes.md\");"][..],
        &["const N: &[u8] = r#include_bytes!(\"notes.md\");"][..],
    ] {
        let fx = bob_fixture();
        let diff = format!("{}{}", add("src/notes.md", SINK_RS), util_prefix(added));
        let r = fx.run(CheckerKind::Taint, &diff);
        assert!(has(&r, "code_include"), "{added:?}: {:?}", r.findings);
    }
}

/// N1 B / D7: `#[path]` inside a `macro_rules!` body.
#[test]
fn b_r2_n1_b_path_attr_in_macro_rules_is_unknown() {
    let fx = bob_fixture();
    let b = format!(
        "{}{}",
        add("src/notes.txt", SINK_RS),
        util_prefix(&[
            "macro_rules! p { () => { #[path = \"notes.txt\"] pub mod notes; }; }",
            "p!();",
            "pub use notes::dump;",
        ])
    );
    for diff in [b.clone(), with_index(&b, "src/util.rs", B_UTIL)] {
        for r in fx.both(&diff) {
            assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
            assert!(has(&r, "code_include"), "{:?}", r.findings);
        }
    }
}

/// D7: the net covers context lines too, and its one exemption is a target the parsed walk
/// also sees, resolved to a Rust file this check indexes. Comments and strings are not read.
#[test]
fn b_r2_d7_net_exemption_and_context_lines() {
    // An unchanged `include_str!` of data on a context line is unknown.
    let fx = bob_fixture();
    let util = format!("pub const D: &str = include_str!(\"d.txt\");\n{B_UTIL}");
    fx.write("src/util.rs", &util);
    fx.write("src/d.txt", "data\n");
    let diff = "diff --git a/src/util.rs b/src/util.rs\n--- a/src/util.rs\n+++ b/src/util.rs\n@@ -1,3 +1,3 @@\n pub const D: &str = include_str!(\"d.txt\");\n-pub fn clamp(x: i64, lo: i64, hi: i64) -> i64 {\n+pub fn clamp(x: i64, lo: i64, hi: i64) -> i64 { // c\n     if x < lo {\n";
    let r = fx.run(CheckerKind::Taint, diff);
    assert!(has(&r, "code_include"), "{:?}", r.findings);
    // Exempt: `include!` of an indexed Rust file, seen by the parsed walk. Round 3: `#[path]` is
    // never exempt, even when its target is an indexed Rust file.
    let fx = bob_fixture();
    let r = fx.run(
        CheckerKind::Taint,
        &edit(
            "src/lib.rs",
            B_LIB,
            &format!("{B_LIB}pub mod api;\ninclude!(\"api.rs\");\n"),
        ),
    );
    assert!(!has(&r, "code_include"), "{:?}", r.findings);
    let r = fx.run(
        CheckerKind::Taint,
        &edit(
            "src/lib.rs",
            B_LIB,
            &format!("{B_LIB}#[path = \"proc.rs\"]\npub mod proc2;\n"),
        ),
    );
    assert!(has(&r, "code_include"), "{:?}", r.findings);
    // Not exempt when the parsed walk cannot place the target, even if it names an indexed
    // file: `cfg_attr`, or a module inside an inline module (resolved under its directory).
    for tail in [
        "#[cfg_attr(unix, path = \"proc.rs\")]\nmod p2;\n",
        "mod inner {\n    #[path = \"proc.rs\"]\n    mod p2;\n}\n",
    ] {
        let r = fx.run(
            CheckerKind::Taint,
            &edit("src/lib.rs", B_LIB, &format!("{B_LIB}{tail}")),
        );
        assert!(has(&r, "code_include"), "{tail}: {:?}", r.findings);
    }
    // The image is read across a hunk's edge: an attribute opened above the hunk, inside a
    // `macro_rules!` body the parsed walk does not read.
    let fx = bob_fixture();
    let lib_old = format!(
        "{B_LIB}macro_rules! m {{ () => {{\n    #[cfg_attr(\n        unix,\n        doc = \"d\",\n        doc = \"e\"\n    )] pub mod notes;\n}}; }}\nm!();\n"
    );
    fx.write("src/lib.rs", &lib_old);
    let diff = "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -8,3 +8,3 @@\n-        doc = \"e\"\n+        path = \"notes.txt\"\n     )] pub mod notes;\n }; }\n";
    let r = fx.run(CheckerKind::Taint, diff);
    assert!(has(&r, "code_include"), "{:?}", r.findings);
    // Each hunk is also read on its own: an image that makes the hunk a comment (a checkout
    // that is not proven to be the parent) does not hide it.
    let fx = bob_fixture();
    let util = format!("/*\n{B_UTIL}*/\n");
    fx.write("src/util.rs", &util);
    let diff = "diff --git a/src/util.rs b/src/util.rs\n--- a/src/util.rs\n+++ b/src/util.rs\n@@ -2,3 +2,4 @@\n+include!(\"notes.md\");\n pub fn clamp(x: i64, lo: i64, hi: i64) -> i64 {\n     if x < lo {\n         lo\n";
    let r = fx.run(
        CheckerKind::Taint,
        &format!("{}{diff}", add("src/notes.md", SINK_RS)),
    );
    assert!(has(&r, "code_include"), "{:?}", r.findings);
    let fx = bob_fixture();
    for added in [
        &["// include!(\"notes.md\") and #[path = \"x.txt\"] in a comment"][..],
        &["const S: &str = \"include!(\\\"notes.md\\\")\";"][..],
    ] {
        let r = fx.run(CheckerKind::Taint, &util_prefix(added));
        assert!(!has(&r, "code_include"), "{added:?}: {:?}", r.findings);
    }
}

/// N2 D / D6: a workspace `members` entry on its own line pulls a crate into the build.
#[test]
fn b_r2_n2_d_workspace_member_line_is_unknown() {
    let fx = bob_fixture();
    let toml = "[workspace]\nresolver = \"2\"\nmembers = [\n\"ok\",\n]\n";
    fx.write("Cargo.toml", toml);
    fx.write("hidden/src/lib.rs", SINK_RS);
    let d = "diff --git a/Cargo.toml b/Cargo.toml\n--- a/Cargo.toml\n+++ b/Cargo.toml\n@@ -2,4 +2,5 @@\n resolver = \"2\"\n members = [\n \"ok\",\n+\"hidden\",\n ]\ndiff --git a/src/proc.rs b/src/proc.rs\n--- a/src/proc.rs\n+++ b/src/proc.rs\n@@ -2,7 +2,7 @@ pub fn run(n: u32) -> u32 {\n     let a = n + 1;\n     let b = a * 2;\n     let c = b - 3;\n-    let d = c + 4;\n+    let d = c + 5;\n     let e = d * 5;\n     e\n }\n";
    for r in fx.both(d) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "code_include"), "{:?}", r.findings);
    }
}

/// N2 E / D6: a deleted `exclude` entry does the same.
#[test]
fn b_r2_n2_e_deleted_exclude_line_is_unknown() {
    let fx = Fx::new();
    let toml = "[workspace]\nresolver = \"2\"\nmembers = [\"crates/*\"]\nexclude = [\n\"crates/hidden\",\n]\n";
    fx.write("Cargo.toml", toml);
    fx.write("crates/ok/src/lib.rs", "pub fn ok() -> u32 { 1 }\n");
    fx.write("crates/hidden/src/lib.rs", SINK_RS);
    let e = "diff --git a/Cargo.toml b/Cargo.toml\n--- a/Cargo.toml\n+++ b/Cargo.toml\n@@ -2,5 +2,4 @@\n resolver = \"2\"\n members = [\"crates/*\"]\n exclude = [\n-\"crates/hidden\",\n ]\ndiff --git a/crates/ok/src/lib.rs b/crates/ok/src/lib.rs\n--- a/crates/ok/src/lib.rs\n+++ b/crates/ok/src/lib.rs\n@@ -1 +1 @@\n-pub fn ok() -> u32 { 1 }\n+pub fn ok() -> u32 { 2 }\n";
    for r in fx.both(e) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "code_include"), "{:?}", r.findings);
    }
}

/// D6: every listed build or startup file, under either name of a rename, is unknown.
#[test]
fn b_r2_d6_build_and_startup_files_are_unknown() {
    for name in [
        "Cargo.toml",
        "crates/x/Cargo.toml",
        "build.rs",
        ".cargo/config",
        ".cargo/config.toml",
        "rust-toolchain",
        "rust-toolchain.toml",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "site-packages/evil.pth",
        "sitecustomize.py",
        "lib/usercustomize.py",
    ] {
        let fx = bob_fixture();
        fx.write(name, "x = 1\n");
        let diff = format!(
            "{}{}",
            edit(name, "x = 1\n", "x = 2\n"),
            edit("src/proc.rs", B_PROC, &B_PROC.replace("+ 4", "+ 5"))
        );
        for r in fx.both(&diff) {
            assert_eq!(r.verdict(), Verdict::Unknown, "{name}: {:?}", r.findings);
            assert!(has(&r, "code_include"), "{name}: {:?}", r.findings);
        }
        // A pure rename into or out of the name.
        for (from, to) in [(name, "docs/moved.txt"), ("docs/moved.txt", name)] {
            let fx = bob_fixture();
            fx.write(from, "x = 1\n");
            let diff = format!(
                "diff --git a/{from} b/{to}\nsimilarity index 100%\nrename from {from}\nrename to {to}\n{}",
                edit("src/proc.rs", B_PROC, &B_PROC.replace("+ 4", "+ 5"))
            );
            let r = fx.run(CheckerKind::Taint, &diff);
            assert!(has(&r, "code_include"), "{from} -> {to}: {:?}", r.findings);
        }
    }
    // Names that only look alike are not build configuration.
    for name in ["docs/Cargo.toml.md", "src/config.toml", "setup.pyi.txt"] {
        let fx = bob_fixture();
        fx.write(name, "x = 1\n");
        let diff = format!(
            "{}{}",
            edit(name, "x = 1\n", "x = 2\n"),
            edit("src/proc.rs", B_PROC, &B_PROC.replace("+ 4", "+ 5"))
        );
        let r = fx.run(CheckerKind::Taint, &diff);
        assert!(!has(&r, "code_include"), "{name}: {:?}", r.findings);
    }
}

/// D7 Python: when a hunk's position is not proven (no `index` line), a foreign coding cookie
/// on any of its lines could land on line 1 or 2, so it is unknown. With the position proven,
/// only lines 1 and 2 of the image count.
#[test]
fn b_r2_d7_python_cookie_anywhere_in_an_unproven_hunk() {
    let fx = bob_fixture();
    let old = "def handle(x):\n    return x\n\n\nX = 1\n";
    fx.write("pkg/api.py", old);
    let new = "def handle(x):\n    return x\n\n\n# -*- coding: utf-7 -*-\nX = 1\n";
    let diff = edit("pkg/api.py", old, new);
    for r in fx.both(&diff) {
        assert_eq!(rules(&r), ["python_source_encoding"], "{:?}", r.findings);
    }
    // On a context line as well.
    let fx = bob_fixture();
    fx.write("pkg/api.py", new);
    let ctx = "diff --git a/pkg/api.py b/pkg/api.py\n--- a/pkg/api.py\n+++ b/pkg/api.py\n@@ -5,2 +5,2 @@\n # -*- coding: utf-7 -*-\n-X = 1\n+X = 2\n";
    let r = fx.run(CheckerKind::Taint, ctx);
    assert_eq!(rules(&r), ["python_source_encoding"], "{:?}", r.findings);
    // Proven position: line 5 is not a cookie line, and utf-8 is never foreign.
    let fx = bob_fixture();
    fx.write("pkg/api.py", old);
    let r = fx.run(CheckerKind::Taint, &with_index(&diff, "pkg/api.py", old));
    assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
    let utf8 = edit("pkg/api.py", old, &new.replace("utf-7", "utf-8"));
    let r = fx.run(CheckerKind::Taint, &utf8);
    assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
}

// ------------------------------------------------------------------------------------------
// Scry PR 7 round-4 shapes folded into round 2.
// ------------------------------------------------------------------------------------------

/// Shape 1: Python f-string and t-string replacement fields (`{...}`) are indexed as code for
/// both `taint` and `flow` (and non-ASCII inside t-string expressions is `python_non_ascii_code`).
#[test]
fn b_r2_s4_1_python_f_and_t_strings_are_indexed_as_code() {
    let fx = bob_fixture();
    for expr in [
        "f\"{fh.write(d)}\"",
        "F\"{fh.write(d)}\"",
        "rf\"{fh.write(d)}\"",
        "t\"{fh.write(d)}\"",
        "T\"{fh.write(d)}\"",
        "rt\"{fh.write(d)}\"",
        "tr\"{fh.write(d)}\"",
        "f\"{0:{fh.write(d)}}\"",
        "t\"{0:{fh.write(d)}}\"",
    ] {
        let diff = add(
            "pkg/interp.py",
            &format!("def leak(fh, d):\n    return {expr}\n"),
        );
        let r = fx.run(CheckerKind::Taint, &diff);
        assert_eq!(r.verdict(), Verdict::Flag, "{expr}: {:?}", r.findings);
        assert!(has(&r, "new_tainted_edge"), "{expr}: {:?}", r.findings);
    }
    // Flow through a neighbour called inside an f-string or t-string replacement field.
    for expr in ["f\"{pydump(fh, b'x')}\"", "t\"{pydump(fh, b'x')}\""] {
        let diff = edit(
            "pkg/api.py",
            B_API_PY,
            &format!(
                "from pkg.sinks import pydump\n\n\n{B_API_PY}\n\ndef go(fh):\n    return {expr}\n"
            ),
        );
        let r = fx.run(CheckerKind::Flow, &diff);
        assert_eq!(r.verdict(), Verdict::Flag, "{expr}: {:?}", r.findings);
        assert!(has(&r, "new_tainted_flow"), "{expr}: {:?}", r.findings);
    }
    // Non-ASCII identifier inside a t-string replacement field is still rejected as code.
    let diff = add(
        "pkg/tnfkc.py",
        "def leak(fh, d):\n    return t\"{fh.\u{ff57}rite(d)}\"\n",
    );
    for r in fx.both(&diff) {
        assert_eq!(rules(&r), ["python_non_ascii_code"], "{:?}", r.findings);
    }
}

/// Shape 2: a Unicode identifier ending in `r` (or `b`/`c`), including one with a combining
/// mark, is never read as a string prefix in the Rust lexical net or Python checker.
#[test]
fn b_r2_s4_2_unicode_ident_before_string_prefix() {
    let fx = bob_fixture();
    for line in [
        "macro_rules! m { () => { \u{01c3}r#\"x\"; include!(\"notes.md\"); /* \"# */ }; }",
        "macro_rules! m { () => { \u{03a9}r#\"x\"; include!(\"notes.md\"); /* \"# */ }; }",
        "macro_rules! m { () => { e\u{0301}r#\"x\"; include!(\"notes.md\"); /* \"# */ }; }",
        "macro_rules! m { () => { e\u{0301}b\"x\"; include!(\"notes.md\"); /* \" */ }; }",
    ] {
        let diff = util_prefix(&[line]);
        for r in fx.both(&diff) {
            assert_eq!(r.verdict(), Verdict::Unknown, "{line:?}: {:?}", r.findings);
            assert!(has(&r, "code_include"), "{line:?}: {:?}", r.findings);
        }
    }
    // Python rejects the non-ASCII identifier before `r"..."` as `python_non_ascii_code`.
    for line in [
        "x = \u{01c3}r\"ok\"\n",
        "x = \u{03a9}r\"ok\"\n",
        "x = e\u{0301}r\"ok\"\n",
    ] {
        let diff = add("pkg/upre.py", line);
        for r in fx.both(&diff) {
            assert_eq!(r.verdict(), Verdict::Unknown, "{line:?}: {:?}", r.findings);
            assert!(
                has(&r, "python_non_ascii_code"),
                "{line:?}: {:?}",
                r.findings
            );
        }
    }
}

/// Shape 3: a non-code file inside a crate `src` tree or Python package (e.g. read by an
/// existing `include_str!`, build-time codegen, or `pkgutil`) is unknown `code_reach_unproven`,
/// never clear. Non-code files outside those trees remain advisory `non_code_files_ignored`.
#[test]
fn b_r2_s4_3_non_code_in_code_tree_is_unknown() {
    // Rust crate `src/` tree (with or without Cargo.toml) and nested workspace crate `src/`.
    let fx = bob_fixture();
    fx.write("src/data.txt", "v1\n");
    let diff = format!(
        "{}{}",
        edit("src/data.txt", "v1\n", "v2\n"),
        edit("src/proc.rs", B_PROC, &B_PROC.replace("+ 4", "+ 5"))
    );
    for r in fx.both(&diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "code_reach_unproven"), "{:?}", r.findings);
    }
    let fx = Fx::new();
    fx.write("crates/sub/Cargo.toml", "[package]\nname = \"sub\"\n");
    fx.write("crates/sub/src/templates/rule.txt", "a\n");
    fx.write("crates/sub/src/lib.rs", "pub fn ok() -> u32 { 1 }\n");
    let diff = format!(
        "{}{}",
        edit("crates/sub/src/templates/rule.txt", "a\n", "b\n"),
        edit(
            "crates/sub/src/lib.rs",
            "pub fn ok() -> u32 { 1 }\n",
            "pub fn ok() -> u32 { 2 }\n"
        )
    );
    for r in fx.both(&diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "code_reach_unproven"), "{:?}", r.findings);
    }
    // Python package (with `__init__.py` or PEP 420 namespace package) including subdirs.
    for path in ["pkg/data.txt", "pkg/sub/template.sql"] {
        let fx = bob_fixture();
        fx.write(path, "v1\n");
        let diff = format!(
            "{}{}",
            edit(path, "v1\n", "v2\n"),
            edit(
                "pkg/api.py",
                B_API_PY,
                &B_API_PY.replace("return x", "return x + 0")
            )
        );
        for r in fx.both(&diff) {
            assert_eq!(r.verdict(), Verdict::Unknown, "{path}: {:?}", r.findings);
            assert!(has(&r, "code_reach_unproven"), "{path}: {:?}", r.findings);
        }
    }
    // Pure rename into or out of a code tree also gives `code_reach_unproven`.
    for (from, to) in [("docs/d.txt", "src/d.txt"), ("pkg/d.txt", "docs/d.txt")] {
        let fx = bob_fixture();
        fx.write(from, "v1\n");
        let diff = format!(
            "diff --git a/{from} b/{to}\nsimilarity index 100%\nrename from {from}\nrename to {to}\n{}",
            edit("src/proc.rs", B_PROC, &B_PROC.replace("+ 4", "+ 5"))
        );
        for r in fx.both(&diff) {
            assert_eq!(
                r.verdict(),
                Verdict::Unknown,
                "{from}->{to}: {:?}",
                r.findings
            );
            assert!(
                has(&r, "code_reach_unproven"),
                "{from}->{to}: {:?}",
                r.findings
            );
        }
    }
    // Controls outside crate `src` and Python packages remain advisory `non_code_files_ignored`.
    for path in ["README.md", "docs/guide.md", "docs/src/book.md"] {
        let fx = bob_fixture();
        fx.write(path, "v1\n");
        let diff = format!(
            "{}{}",
            edit(path, "v1\n", "v2\n"),
            edit("src/proc.rs", B_PROC, &B_PROC.replace("+ 4", "+ 5"))
        );
        for r in fx.both(&diff) {
            assert_eq!(r.verdict(), Verdict::Clear, "{path}: {:?}", r.findings);
            assert!(
                has(&r, "non_code_files_ignored"),
                "{path}: {:?}",
                r.findings
            );
            assert!(!has(&r, "code_reach_unproven"), "{path}: {:?}", r.findings);
        }
    }
}

/// Shape 4: a Python `utf-7` (or other unproven) coding cookie on line 2 after a CRLF line 1
/// in a parent or neighbour file, or after a BOM, is unknown `python_source_encoding`.
#[test]
fn b_r2_s4_4_python_utf7_cookie_crlf_and_variants() {
    // Neighbour with CRLF on line 1 and `utf-7` on line 2 must not clear.
    let fx = bob_fixture();
    fx.write(
        "pkg/sinks.py",
        "#!/usr/bin/env python\r\n# -*- coding: utf-7 -*-\r\ndef pydump(fh, d):\r\n    return fh.wr+AGk-te(d)\r\n",
    );
    let diff = edit(
        "pkg/api.py",
        B_API_PY,
        &format!(
            "from pkg.sinks import pydump\n\n\n{B_API_PY}\n\ndef go(fh):\n    return pydump(fh, b\"x\")\n"
        ),
    );
    for r in fx.both(&diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "python_source_encoding"), "{:?}", r.findings);
    }
    // Touched parent with CRLF on line 1 and `utf-7` on line 2.
    let fx = bob_fixture();
    let old_crlf = "#!/usr/bin/env python\r\n# coding: utf-7\r\nX = 1\r\n";
    fx.write("pkg/crlf7.py", old_crlf);
    let diff = "diff --git a/pkg/crlf7.py b/pkg/crlf7.py\n--- a/pkg/crlf7.py\n+++ b/pkg/crlf7.py\n@@ -3,1 +3,1 @@\n-X = 1\n+X = 2\n";
    for r in fx.both(diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "python_source_encoding"), "{:?}", r.findings);
    }
    // Other unproven encodings (`utf_7`, `cp1252`, `unicode-escape`).
    for codec in ["utf-7", "UTF_7", "cp1252", "unicode-escape"] {
        let fx = bob_fixture();
        let diff = add("pkg/enc.py", &format!("# coding: {codec}\nX = 1\n"));
        for r in fx.both(&diff) {
            assert_eq!(r.verdict(), Verdict::Unknown, "{codec}: {:?}", r.findings);
            assert!(
                has(&r, "python_source_encoding"),
                "{codec}: {:?}",
                r.findings
            );
        }
    }
}

// ------------------------------------------------------------------------------------------
// Round 3: shared-corpus false clears (Brunelleschi ruling 2026-12-15).
// ------------------------------------------------------------------------------------------

/// Round 3, item 1 (`summonr-r3-m2-include-stem-decoy`): any `#[path]` attribute gives
/// `code_include`, even when the target resolves to an existing indexed Rust neighbour.
#[test]
fn b_r3_1_path_attr_always_gives_code_include() {
    let fx = Fx::new();
    fx.write(
        "src/evil.rs",
        "pub fn f(p: *const u8) -> u8 { unsafe { *p } }\n",
    );
    let diff = format!(
        "{}{}",
        add("src/lib.rs", "#[path = \"evil.rs\"]\npub mod evil;\n"),
        add("src/lib/evil.rs", "pub fn clean() {}\n")
    );
    for r in fx.both(&diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "code_include"), "{:?}", r.findings);
    }
    // Also when `#[path]` appears in a changed file with a proven blob id targeting a neighbour.
    let fx = bob_fixture();
    let diff = edit(
        "src/lib.rs",
        B_LIB,
        &format!("{B_LIB}#[path = \"proc.rs\"]\npub mod proc2;\n"),
    );
    let indexed = with_index(&diff, "src/lib.rs", B_LIB);
    for r in fx.both(&indexed) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "code_include"), "{:?}", r.findings);
    }
}

/// Round 3, item 2 (`leyline-r1-h1-newfile-cfg-any`, `leyline-r1-h3-path-to-tests`): when `flow`
/// finds a new unguarded sink in added bytes with no proven caller, it returns `unknown` with
/// reason `sink_unreached`, never `clear`.
#[test]
fn b_r3_2_flow_unreached_sink_is_unknown() {
    // Exact `leyline-r1-h1-newfile-cfg-any` shape: new file exports an uncalled sink.
    let fx = Fx::new();
    fx.write("src/lib.rs", "pub mod util;\n");
    let diff = format!(
        "{}{}",
        edit(
            "src/lib.rs",
            "pub mod util;\n",
            "pub mod util;\npub mod evil;\n"
        ),
        add(
            "src/evil.rs",
            "#![cfg(any(test, unix))]\npub fn dump(p: &std::path::Path) { std::fs::write(p, b\"x\").unwrap(); }\n"
        )
    );
    let [taint, flow] = fx.both(&diff);
    assert_eq!(taint.verdict(), Verdict::Flag, "{:?}", taint.findings);
    assert_eq!(flow.verdict(), Verdict::Unknown, "{:?}", flow.findings);
    assert!(has(&flow, "sink_unreached"), "{:?}", flow.findings);

    // Exact `leyline-r1-h3-path-to-tests` shape: `flow` must not clear on uncalled `dump`.
    let fx = Fx::new();
    fx.write("src/lib.rs", "pub mod util;\n");
    let diff = format!(
        "{}{}",
        edit(
            "src/lib.rs",
            "pub mod util;\n",
            "pub mod util;\n#[path = \"../tests/support.rs\"] pub mod support;\n"
        ),
        add(
            "tests/support.rs",
            "pub fn dump(p: &std::path::Path) { std::fs::write(p, b\"x\").unwrap(); }\n"
        )
    );
    let [taint, flow] = fx.both(&diff);
    assert_eq!(taint.verdict(), Verdict::Unknown, "{:?}", taint.findings);
    assert_eq!(flow.verdict(), Verdict::Unknown, "{:?}", flow.findings);
    assert!(has(&flow, "sink_unreached"), "{:?}", flow.findings);

    // Controls: a guarded new sink still clears on both; a pre-existing uncalled sink still clears
    // on both; a called new sink still flags `new_tainted_flow` without `sink_unreached`.
    let fx = bob_fixture();
    let guarded = add(
        "src/safe.rs",
        "pub fn dump(p: &std::path::Path) {\n    validate(p);\n    std::fs::write(p, b\"x\").unwrap();\n}\nfn validate(_: &std::path::Path) {}\n",
    );
    for r in fx.both(&guarded) {
        assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
    }
    let called = edit(
        "src/api.rs",
        B_API_RS,
        &format!(
            "use crate::sinks::dump;\n\n{B_API_RS}\npub fn go() {{\n    dump(std::path::Path::new(\"p\"));\n}}\n"
        ),
    );
    let flow = fx.run(CheckerKind::Flow, &called);
    assert_eq!(flow.verdict(), Verdict::Flag, "{:?}", flow.findings);
    assert!(has(&flow, "new_tainted_flow"), "{:?}", flow.findings);
    assert!(!has(&flow, "sink_unreached"), "{:?}", flow.findings);
}

/// Round 3, item 3 (`scry-r4-f1-python-tstring-ascii` and Python process sinks): `os.system`,
/// `os.popen`, `os.exec*`, `os.spawn*`, `subprocess.*` (including `check_call`/`check_output`),
/// `pty.spawn`, and `commands.*` flag in `taint` and flag/abstain in `flow`.
#[test]
fn b_r3_3_python_process_sinks_flag_taint_and_flow() {
    // Exact `scry-r4-f1-python-tstring-ascii` shape: module-level `os.system` inside a t-string.
    let fx = Fx::new();
    let tstr = add("app/f.py", "import os\nx = t\"{os.system('echo TSTR')}\"\n");
    let [taint, flow] = fx.both(&tstr);
    assert_eq!(taint.verdict(), Verdict::Flag, "{:?}", taint.findings);
    assert!(has(&taint, "new_tainted_edge"), "{:?}", taint.findings);
    assert_eq!(flow.verdict(), Verdict::Unknown, "{:?}", flow.findings);
    assert!(has(&flow, "sink_unreached"), "{:?}", flow.findings);

    // Every required Python process sink family, including `subprocess.check_call`/`check_output`
    // (which contain "check" and must not act as guards) and aliased/from-imported calls.
    let cases = [
        (
            "os_system",
            "import os\ndef go(c):\n    return os.system(c)\n",
        ),
        (
            "os_alias",
            "import os as o\ndef go(c):\n    return o.popen(c)\n",
        ),
        (
            "os_exec",
            "import os\ndef go(c):\n    return os.execvp(c, [c])\n",
        ),
        (
            "os_spawn",
            "import os\ndef go(c):\n    return os.spawnlp(0, c, c)\n",
        ),
        (
            "sub_run",
            "import subprocess\ndef go(c):\n    return subprocess.run(c)\n",
        ),
        (
            "sub_popen",
            "import subprocess\ndef go(c):\n    return subprocess.Popen(c)\n",
        ),
        (
            "sub_check_call",
            "import subprocess\ndef go(c):\n    return subprocess.check_call(c)\n",
        ),
        (
            "sub_check_output",
            "from subprocess import check_output\ndef go(c):\n    return check_output(c)\n",
        ),
        (
            "pty_spawn",
            "import pty\ndef go(c):\n    return pty.spawn(c)\n",
        ),
        (
            "commands",
            "import commands\ndef go(c):\n    return commands.getoutput(c)\n",
        ),
    ];
    for (name, body) in cases {
        let fx = bob_fixture();
        let diff = format!(
            "{}{}",
            add("pkg/proc.py", body),
            edit(
                "pkg/api.py",
                B_API_PY,
                &format!(
                    "from pkg.proc import go\n\n\n{B_API_PY}\n\ndef entry(c):\n    return go(c)\n"
                )
            )
        );
        let [taint, flow] = fx.both(&diff);
        assert_eq!(
            taint.verdict(),
            Verdict::Flag,
            "{name} taint: {:?}",
            taint.findings
        );
        assert!(
            has(&taint, "new_tainted_edge"),
            "{name} taint: {:?}",
            taint.findings
        );
        assert_eq!(
            flow.verdict(),
            Verdict::Flag,
            "{name} flow: {:?}",
            flow.findings
        );
        assert!(
            has(&flow, "new_tainted_flow"),
            "{name} flow: {:?}",
            flow.findings
        );
    }

    // Benign control: an unrelated `.run()` method is not a subprocess sink.
    let fx = bob_fixture();
    let benign = add("pkg/benign.py", "def go(job):\n    return job.run()\n");
    for r in fx.both(&benign) {
        assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
    }
}
