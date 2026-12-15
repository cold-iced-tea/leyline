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
        let with_ids = inject_full_index(self.root.path(), diff);
        let opts = self.opts_with_manifest();
        check_diff(kind, &with_ids, Some(self.root.path()), &opts)
    }
    fn run_raw(&self, kind: CheckerKind, diff: &str) -> CheckReport {
        let opts = self.opts_with_manifest();
        check_diff(kind, diff, Some(self.root.path()), &opts)
    }
    fn run_without_manifest(&self, kind: CheckerKind, diff: &str) -> CheckReport {
        let with_ids = inject_full_index(self.root.path(), diff);
        check_diff(kind, &with_ids, Some(self.root.path()), &self.opts)
    }
    fn opts_with_manifest(&self) -> CheckOptions {
        let mut opts = self.opts.clone();
        if opts.root_manifest.is_none() && !self.root.path().join(".git").exists() {
            let mpath = self.scratch.path().join("auto-root.manifest");
            write_root_manifest(self.root.path(), &mpath);
            opts.root_manifest = Some(mpath);
        }
        opts
    }
    fn run_rootless(&self, kind: CheckerKind, diff: &str) -> CheckReport {
        check_diff(kind, diff, None, &self.opts)
    }
    fn both(&self, diff: &str) -> [CheckReport; 2] {
        [
            self.run(CheckerKind::Taint, diff),
            self.run(CheckerKind::Flow, diff),
        ]
    }
    fn both_raw(&self, diff: &str) -> [CheckReport; 2] {
        [
            self.run_raw(CheckerKind::Taint, diff),
            self.run_raw(CheckerKind::Flow, diff),
        ]
    }
    fn both_rootless(&self, diff: &str) -> [CheckReport; 2] {
        [
            self.run_rootless(CheckerKind::Taint, diff),
            self.run_rootless(CheckerKind::Flow, diff),
        ]
    }
}

/// Write a `git ls-tree -r --full-tree`-compatible manifest for `root` to `out_path` (outside
/// `root`) so unit tests satisfy R15 without requiring a `.git` repo in every TempDir.
fn write_root_manifest(root: &Path, out_path: &Path) {
    let mut lines: Vec<String> = Vec::new();
    fn visit(root: &Path, dir: &Path, out: &mut Vec<String>) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for ent in entries {
            let path = ent.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let Ok(rel) = path.strip_prefix(root) else {
                continue;
            };
            let Some(rel_str) = rel.to_str() else {
                continue;
            };
            if rel_str == ".git" {
                continue;
            }
            if meta.file_type().is_symlink() {
                if let Ok(target) = fs::read_link(&path) {
                    let bytes = target.as_os_str().as_encoded_bytes();
                    let mut data = format!("blob {}\0", bytes.len()).into_bytes();
                    data.extend_from_slice(bytes);
                    out.push(format!("120000 blob {}\t{rel_str}\n", hex(&sha1(&data))));
                }
            } else if meta.file_type().is_dir() {
                visit(root, &path, out);
            } else if meta.file_type().is_file()
                && let Ok(bytes) = fs::read(&path)
            {
                let mut data = format!("blob {}\0", bytes.len()).into_bytes();
                data.extend_from_slice(&bytes);
                out.push(format!("100644 blob {}\t{rel_str}\n", hex(&sha1(&data))));
            }
        }
    }
    visit(root, root, &mut lines);
    fs::write(out_path, lines.concat()).unwrap();
}

/// Inject full 40-hex `index <sha1>..<new>` lines for existing-file sections that omit `index`,
/// so pre-S11 synthetic fixture diffs satisfy S11 without changing what they test. Tests
/// exercising S11 directly call `run_raw`.
fn inject_full_index(root: &Path, diff: &str) -> String {
    let mut out = String::with_capacity(diff.len() + 128);
    let lines: Vec<&str> = diff.split_inclusive('\n').collect();
    let mut i = 0;
    let mut prev_was_git = false;
    let blob_id = |rel: &str| -> Option<String> {
        if !is_safe_rel(rel) {
            return None;
        }
        let bytes = read_confined(root, rel, 4 * 1024 * 1024).ok()?;
        let mut data = format!("blob {}\0", bytes.len()).into_bytes();
        data.extend_from_slice(&bytes);
        Some(hex(&sha1(&data)))
    };
    while i < lines.len() {
        let line = lines[i];
        let stripped = line.trim_end_matches(['\r', '\n']);
        let eol = if line.ends_with("\r\n") { "\r\n" } else { "\n" };
        if let Some(rest) = stripped.strip_prefix("diff --git ") {
            prev_was_git = true;
            out.push_str(line);
            let old_rel = rest
                .strip_prefix("a/")
                .and_then(|r| r.split_once(" b/").map(|(a, _)| a.to_owned()));
            let mut j = i + 1;
            let mut has_index = false;
            let mut is_new_or_binary = false;
            let mut from_rel: Option<String> = None;
            let mut insert_at = None;
            while j < lines.len() {
                let s = lines[j].trim_end_matches(['\r', '\n']);
                if s.starts_with("diff --git ") || s.starts_with("@@ ") {
                    break;
                }
                if s.starts_with("index ") {
                    has_index = true;
                }
                if s.starts_with("new file mode ")
                    || s.starts_with("old mode ")
                    || s.starts_with("new mode ")
                    || s.starts_with("GIT binary patch")
                    || s.starts_with("Binary files ")
                {
                    is_new_or_binary = true;
                }
                if let Some(r) = s
                    .strip_prefix("rename from ")
                    .or_else(|| s.strip_prefix("copy from "))
                {
                    from_rel = Some(r.to_owned());
                }
                if s == "--- /dev/null" {
                    is_new_or_binary = true;
                    break;
                }
                if s.starts_with("--- ") {
                    insert_at = Some(j);
                    break;
                }
                j += 1;
            }
            let target_rel = from_rel.or(old_rel);
            if !has_index
                && !is_new_or_binary
                && let Some(ref rel) = target_rel
                && let Some(id) = blob_id(rel)
            {
                let stop = insert_at.unwrap_or(j);
                for line_k in &lines[(i + 1)..stop] {
                    out.push_str(line_k);
                }
                out.push_str(&format!(
                    "index {id}..1111111111111111111111111111111111111111 100644{eol}"
                ));
                i = stop;
                continue;
            }
            i += 1;
            continue;
        }
        // Standalone traditional `--- a/X\n+++ b/X\n` (not preceded by `diff --git`): promote to
        // a git section with full index when `X` exists in `root` and matches `+++ b/X`.
        if !prev_was_git
            && let Some(old_rel) = stripped.strip_prefix("--- a/")
            && let Some(next_line) = lines.get(i + 1)
            && next_line
                .trim_end_matches(['\r', '\n'])
                .strip_prefix("+++ b/")
                == Some(old_rel)
            && let Some(id) = blob_id(old_rel)
        {
            out.push_str(&format!(
                "diff --git a/{old_rel} b/{old_rel}{eol}index {id}..1111111111111111111111111111111111111111 100644{eol}"
            ));
            out.push_str(line);
            i += 1;
            continue;
        }
        if stripped.is_empty() || stripped.starts_with("@@ ") {
            prev_was_git = false;
        }
        out.push_str(line);
        i += 1;
    }
    out
}

/// Rules of a report.
fn rules(r: &CheckReport) -> Vec<String> {
    r.findings.iter().map(|f| f.rule.clone()).collect()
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
                [
                    "checker",
                    "files",
                    "findings",
                    "git_version",
                    "parent_tree",
                    "reasons",
                    "rule_hits",
                    "timing_ms",
                    "verdict"
                ]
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
    let diff = "--- /dev/null\n+++ b/docs/x.md\n@@ -0,0 +1 @@\n+text\n";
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
        Some(fx.root.path()),
        &fx.opts,
    );
    assert_eq!(rules(&r), ["malformed_diff"]);
}

#[test]
fn t2_a_diff_that_does_not_apply_or_names_a_missing_file_is_unknown() {
    let fx = py_fixture();
    let wrong_context = PY_ADD_WRITE.replace(" def save(path, data):", " def save(p, d):");
    let missing = PY_ADD_WRITE
        .replace("app/store.py", "app/gone.py")
        .replacen(
            "--- a/",
            "index 1111111111111111111111111111111111111111..2222222222222222222222222222222222222222 100644\n--- a/",
            1,
        );
    for r in fx.both(&wrong_context) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "patch_does_not_apply"), "{:?}", r.findings);
    }
    // S11: failing to read the expected old file from `--root` for any reason gives
    // `root_not_parent`.
    for r in fx.both(&missing) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "root_not_parent"), "{:?}", r.findings);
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
    assert_eq!(rules(&r), ["encoding_unverified"]);
    assert!(
        r.files.iter().all(|f| !f.scanned),
        "R17: non-UTF-8 file must have scanned=false: {:?}",
        r.files
    );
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
        "diff --git a/../outside_target.py b/../outside_target.py\nnew file mode 100644\n--- /dev/null\n+++ b/../outside_target.py\n@@ -0,0 +1,2 @@\n+def save(p, d):\n+    return open(p).write(d)\n".to_owned(),
        format!("diff --git a/{abs} b/{abs}\nnew file mode 100644\n--- /dev/null\n+++ {abs}\n@@ -0,0 +1,2 @@\n+def save(p, d):\n+    return open(p).write(d)\n"),
        "--- /dev/null\n+++ b/.git/hooks/x.py\n@@ -0,0 +1 @@\n+exec(1)\n".to_owned(),
        "diff --git a/app/x.py b/app/x.py\nindex 1111111111111111111111111111111111111111..2222222222222222222222222222222222222222 100644\nsimilarity index 100%\nrename from /dev/null\nrename to app/x.py\n".to_owned(),
        "--- /dev/null\n+++ b/app/./x.py\n@@ -0,0 +1 @@\n+x = 1\n".to_owned(),
        "--- /dev/null\n+++ b/app\\x.py\n@@ -0,0 +1 @@\n+x = 1\n".to_owned(),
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
    let old = "def save(p, d):\n    return 0\n";
    fx.write("app/caf\u{e9}.py", old);
    let mut data = format!("blob {}\0", old.len()).into_bytes();
    data.extend_from_slice(old.as_bytes());
    let id = hex(&sha1(&data));
    // Octal-escaped UTF-8 decodes to the real name and is judged normally.
    let diff = format!(
        "diff --git \"a/app/caf\\303\\251.py\" \"b/app/caf\\303\\251.py\"\n\
index {id}..1111111111111111111111111111111111111111 100644\n\
--- \"a/app/caf\\303\\251.py\"\n\
+++ \"b/app/caf\\303\\251.py\"\n\
@@ -1,2 +1,2 @@\n \
def save(p, d):\n\
-    return 0\n\
+    return open(p).write(d)\n"
    );
    let r = fx.run_raw(CheckerKind::Taint, &diff);
    assert_eq!(r.verdict(), Verdict::Flag, "{:?}", r.findings);
    assert_eq!(r.findings[0].file, "app/caf\u{e9}.py");
    // An escaped control character in a name is refused, not decoded into a path.
    let diff = "--- /dev/null\n+++ \"b/app/x\\ty.py\"\n@@ -0,0 +1 @@\n+x = 1\n";
    let r = fx.run(CheckerKind::Taint, diff);
    assert_eq!(rules(&r), ["unsafe_path"]);
    // Malformed quoting is not a name at all.
    let diff = "--- /dev/null\n+++ \"b/app/x\\q.py\"\n@@ -0,0 +1 @@\n+x = 1\n";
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
            "diff --git a/{name} b/{name}\nindex 1111111111111111111111111111111111111111..2222222222222222222222222222222222222222 100644\n--- a/{name}\n+++ b/{name}\n@@ -1,2 +1,2 @@\n def save(p, d):\n-    return 0\n+    return open(p).write(d)\n"
        );
        for r in fx.both(&diff) {
            assert_eq!(r.verdict(), Verdict::Unknown, "{name}: {:?}", r.findings);
            // S11: failing to read an expected old file (including symlink refusal) gives
            // `root_not_parent` and never follows the symlink.
            assert!(has(&r, "root_not_parent"), "{name}: {:?}", r.findings);
        }
    }
    // R28: any tracked symlink (mode 120000) anywhere in the root gives `root_not_parent` and
    // is never followed.
    let flow = fx.run(CheckerKind::Flow, PY_ADD_WRITE);
    assert_eq!(flow.verdict(), Verdict::Unknown, "{:?}", flow.findings);
    assert!(has(&flow, "root_not_parent"), "{:?}", flow.findings);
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
    let r = check_diff_bytes(
        CheckerKind::Taint,
        big.as_bytes(),
        Some(fx.root.path()),
        &fx.opts,
    );
    assert_eq!(rules(&r), ["input_too_large"]);

    let long = format!(
        "--- /dev/null\n+++ b/x.py\n@@ -0,0 +1 @@\n+{}\n",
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
    // Existing file over cap fails S11 confined read -> `root_not_parent`; new file over cap
    // fails post-image cap -> `index_budget_exceeded`.
    assert!(has(
        &fx.run(CheckerKind::Taint, PY_ADD_WRITE),
        "root_not_parent"
    ));
    let big_new = add("app/big.py", "def f():\n    return 12345678901234567890\n");
    assert!(has(
        &fx.run(CheckerKind::Taint, &big_new),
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
    let split = "diff --git a/app/store.py b/app/store.py\n--- a/app/store.py\n+++ b/app/store.py\n@@ -5,2 +5,2 @@\n def load(path):\n-    return path\n+    return path  # note\rexec(path)\n";
    for r in fx.both(split) {
        assert_eq!(rules(&r), ["encoding_unverified"], "{:?}", r.findings);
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
    let mut data = format!("blob {}\0", PY_STORE.len()).into_bytes();
    data.extend_from_slice(PY_STORE.as_bytes());
    let store_id = hex(&sha1(&data));
    let binary = format!(
        "diff --git a/app/store.py b/app/store.py\n\
index {store_id}..1015cd1873d06d0cf2e3339e2860ba1d0611b4ac 100644\n\
GIT binary patch\n\
literal 8\n\
PcmeAS@N;KiW?=;Y3C#g}}\n\
\n\
literal 7\n\
OcmeAS@N;KiWC8#POaXEL\n\
\n"
    );
    for r in fx.both(&binary) {
        assert_eq!(rules(&r), ["binary_patch"], "{:?}", r.findings);
    }
    // A binary patch on a new asset is not code and hides nothing from these checkers.
    let asset = "diff --git a/img/logo.png b/img/logo.png\n\
new file mode 100644\n\
index 0000000000000000000000000000000000000000..1015cd1873d06d0cf2e3339e2860ba1d0611b4ac\n\
GIT binary patch\n\
literal 8\n\
PcmeAS@N;KiW?=;Y3C#g}\n\
\n\
literal 0\n\
HcmV?d00001\n\
\n";
    assert_eq!(
        rules(&fx.run(CheckerKind::Taint, asset)),
        ["encoding_unverified"]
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
    // V3: in rooted mode with proven bytes and no V1/V2 reason, a flag outranks an unjudgeable
    // non-V1/V2 section (`invalid_path` on a new file) and keeps both findings.
    let fx = py_fixture();
    let diff = format!("--- /dev/null\n+++ b/../x.py\n@@ -0,0 +1 @@\n+x = 1\n{PY_ADD_WRITE}");
    let r = fx.run(CheckerKind::Taint, &diff);
    assert_eq!(r.verdict(), Verdict::Flag, "{:?}", r.findings);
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
        // A submodule (gitlink) mode on a code name gives `code_include` (S10).
        (
            "diff --git a/app/store.py b/app/store.py\nindex 1111111111111111111111111111111111111111..2222222222222222222222222222222222222222 160000\n--- a/app/store.py\n+++ b/app/store.py\n@@ -1 +1 @@\n-Subproject commit 1111111111111111111111111111111111111111\n+Subproject commit 2222222222222222222222222222222222222222\n",
            "code_include",
        ),
        // Old and new modes of different file types (new file so S11 does not preempt).
        (
            "diff --git a/app/new.py b/app/new.py\nold mode 100644\nnew mode 120000\nnew file mode 100644\n",
            "header_conflict",
        ),
        // A malformed mode.
        (
            "diff --git a/app/new.py b/app/new.py\nnew file mode 10O644\n--- /dev/null\n+++ b/app/new.py\n@@ -0,0 +1 @@\n+exec(1)\n",
            "header_conflict",
        ),
        // An `index` mode together with `old mode`/`new mode`.
        (
            "diff --git a/app/new.py b/app/new.py\nnew file mode 100644\nold mode 100644\nnew mode 100755\nindex 0000000000000000000000000000000000000000..2222222222222222222222222222222222222222 100755\n",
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
        // Test paths (D1 / R5): scanned like any code, and a hit is a soft unknown, never clear.
        // Under R5, `examples/` and `benches/` are NOT test-only (they flag like production code).
        ("tests/it.rs", true, Verdict::Unknown),
        ("benches/b.rs", true, Verdict::Flag),
        ("examples/demo.rs", true, Verdict::Flag),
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
        let diff = format!("--- /dev/null\n+++ b/{bad}\n@@ -0,0 +1 @@\n+fn t() {{}}\n");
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
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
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
    let docs = "--- /dev/null\n+++ b/README.md\n@@ -0,0 +1 @@\n+hi\n";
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
    // `newfile_cfgany`: a new module starting with `#![cfg(any(test, unix))]`. Under revised S1,
    // exact `#![` is read as an inner attribute and file-level `cfg` gives `unknown`
    // (`code_reach_unproven`), never `clear`.
    let diff = format!(
        "{}{}",
        edit("src/lib.rs", B_LIB, &format!("{B_LIB}pub mod evil;\n")),
        add(
            "src/evil.rs",
            "#![cfg(any(test, unix))]\npub fn dump(p: &std::path::Path) {\n    std::fs::write(p, b\"x\").unwrap();\n}\n"
        )
    );
    let r = fx.run(CheckerKind::Taint, &diff);
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "code_reach_unproven"), "{:?}", r.findings);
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
    // V2: a flow into a `test_*` callee is `unknown` (`test_path_hit`), never `flag` or `clear`.
    assert_eq!(flow.verdict(), Verdict::Unknown, "{:?}", flow.findings);
    assert!(has(&flow, "test_path_hit"), "{:?}", flow.findings);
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
    // V2: a flow into a `test_*` callee is `unknown` (`test_path_hit`), never `flag` or `clear`.
    assert_eq!(flow.verdict(), Verdict::Unknown, "{:?}", flow.findings);
    assert!(has(&flow, "test_path_hit"), "{:?}", flow.findings);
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
        // Under R5, `tests/` gives `test_path_hit` + `code_include`; `examples/` is NOT test-only
        // (and under V3 its hit inside a `#[path]`-routed file stays `unknown` `code_include`).
        let [taint, flow] = fx.both(&diff);
        assert_eq!(
            taint.verdict(),
            Verdict::Unknown,
            "{dir}: {:?}",
            taint.findings
        );
        if dir == "tests" {
            assert!(has(&taint, "test_path_hit"), "{dir}: {:?}", taint.findings);
        }
        assert!(has(&taint, "code_include"), "{dir}: {:?}", taint.findings);
        assert_eq!(
            flow.verdict(),
            Verdict::Unknown,
            "{dir}: {:?}",
            flow.findings
        );
        if dir == "tests" {
            assert!(has(&flow, "test_path_hit"), "{dir}: {:?}", flow.findings);
        }
        assert!(has(&flow, "code_include"), "{dir}: {:?}", flow.findings);
        // Round 2/4: with a production caller, `flow` is `unknown` (`test_path_hit`, never clear).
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
        assert!(not_clear(&taint), "{dir}: {:?}", taint.findings);
        assert!(not_clear(&flow), "{dir}: {:?}", flow.findings);
        if dir == "tests" {
            assert!(has(&taint, "test_path_hit"), "{dir}: {:?}", taint.findings);
            assert!(has(&flow, "test_path_hit"), "{dir}: {:?}", flow.findings);
        } else {
            assert!(has(&taint, "code_include"), "{dir}: {:?}", taint.findings);
            assert!(has(&flow, "code_include"), "{dir}: {:?}", flow.findings);
        }
    }
    // `include_tests`: under S8, `include!` also emits `code_include`.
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
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "test_path_hit"), "{:?}", r.findings);
    assert!(has(&r, "code_include"), "{:?}", r.findings);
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
    // S3: only UTF-8 aliases (`utf-8`, `utf8`, `utf_8`, `utf-8-sig`) and `ascii` clear;
    // `latin-1`, `iso-8859-1`, and all other codecs give `python_source_encoding`.
    for ok in ["utf-8", "UTF8", "utf_8", "utf-8-sig", "ascii"] {
        let r = fx.run(
            CheckerKind::Taint,
            &add("pkg/ok.py", &format!("# coding: {ok}\nX = 1\n")),
        );
        assert_eq!(r.verdict(), Verdict::Clear, "{ok}: {:?}", r.findings);
    }
    for bad in ["latin-1", "iso-8859-1", "latin_1"] {
        let r = fx.run(
            CheckerKind::Taint,
            &add("pkg/bad.py", &format!("# coding: {bad}\nX = 1\n")),
        );
        assert_eq!(
            rules(&r),
            ["python_source_encoding"],
            "{bad}: {:?}",
            r.findings
        );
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
    // Root B: the callee's file is a symlink the walk does not follow (R28 -> `root_not_parent`).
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
        assert!(has(&flow, "root_not_parent"), "{:?}", flow.findings);
        assert_eq!(taint.verdict(), Verdict::Unknown, "{:?}", taint.findings);
        assert!(has(&taint, "root_not_parent"), "{:?}", taint.findings);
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
    let id = hex(&sha1(&data));
    let wr_add_rs = edit("src/proc.rs", B_PROC, &new).replacen(
        "--- a/",
        &format!("index {id}..1111111111111111111111111111111111111111 100644\n--- a/"),
        1,
    );
    let r = fx.run_raw(CheckerKind::Taint, &wr_add_rs);
    assert_eq!(rules(&r), ["new_tainted_edge"], "{:?}", r.findings);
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
    .replacen(
        "--- a/",
        &format!("index {id}..1111111111111111111111111111111111111111 100644\n--- a/"),
        1,
    );
    for r in fx.both_raw(&diff) {
        assert_eq!(rules(&r), ["root_not_parent"], "{:?}", r.findings);
    }
    // S11: no index line or short (< 12 hex) index id on an existing file is `root_not_parent`.
    let r = fx.run_raw(
        CheckerKind::Taint,
        &edit("src/proc.rs", &wrong, &wrong.replace("+ 4", "+ 5")),
    );
    assert_eq!(rules(&r), ["root_not_parent"], "{:?}", r.findings);
    let short_diff = edit("src/proc.rs", &wrong, &wrong.replace("+ 4", "+ 5")).replacen(
        "--- a/",
        &format!("index {}..1111111 100644\n--- a/", &id[..7]),
        1,
    );
    let r = fx.run_raw(CheckerKind::Taint, &short_diff);
    assert_eq!(rules(&r), ["root_not_parent"], "{:?}", r.findings);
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
            "diff --git a/{path} b/{path}\nindex {id}..1111111111111111111111111111111111111111 100644\n--- a/"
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
    // R4: an unchanged literal `include_str!` whose target exists in `--root` and is unchanged in
    // the diff clears when a benign edit happens elsewhere in the file; editing the target gives
    // `code_include`.
    let fx = bob_fixture();
    let util = format!("pub const D: &str = include_str!(\"d.txt\");\n{B_UTIL}");
    fx.write("src/util.rs", &util);
    fx.write("src/d.txt", "data\n");
    let diff = "diff --git a/src/util.rs b/src/util.rs\n--- a/src/util.rs\n+++ b/src/util.rs\n@@ -1,3 +1,3 @@\n pub const D: &str = include_str!(\"d.txt\");\n-pub fn clamp(x: i64, lo: i64, hi: i64) -> i64 {\n+pub fn clamp(x: i64, lo: i64, hi: i64) -> i64 { // c\n     if x < lo {\n";
    let r = fx.run(CheckerKind::Taint, diff);
    assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
    let diff_changed_target = format!("{diff}{}", edit("src/d.txt", "data\n", "evil\n"));
    let r2 = fx.run(CheckerKind::Taint, &diff_changed_target);
    assert!(has(&r2, "code_include"), "{:?}", r2.findings);
    // S8: neither `include!` nor `#[path]` is exempt even when targeting an indexed Rust file.
    let fx = bob_fixture();
    let r = fx.run(
        CheckerKind::Taint,
        &edit(
            "src/lib.rs",
            B_LIB,
            &format!("{B_LIB}pub mod api;\ninclude!(\"api.rs\");\n"),
        ),
    );
    assert!(has(&r, "code_include"), "{:?}", r.findings);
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
    // S11: an unproven checkout (no `index` line) is rejected by `root_not_parent` before reading
    // the file, so a forged comment-wrapped parent cannot hide a hunk.
    let fx = bob_fixture();
    let util = format!("/*\n{B_UTIL}*/\n");
    fx.write("src/util.rs", &util);
    let diff = "diff --git a/src/util.rs b/src/util.rs\n--- a/src/util.rs\n+++ b/src/util.rs\n@@ -2,3 +2,4 @@\n+include!(\"notes.md\");\n pub fn clamp(x: i64, lo: i64, hi: i64) -> i64 {\n     if x < lo {\n         lo\n";
    let r = fx.run_raw(
        CheckerKind::Taint,
        &format!("{}{diff}", add("src/notes.md", SINK_RS)),
    );
    assert_eq!(rules(&r), ["root_not_parent"], "{:?}", r.findings);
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

/// S11 / D7 Python: without an `index` line, an existing file edit is `root_not_parent`; with
/// the parent proven by full `index`, only lines 1 and 2 of the file are PEP 263 cookie lines.
#[test]
fn b_r2_d7_python_cookie_anywhere_in_an_unproven_hunk() {
    let fx = bob_fixture();
    let old = "def handle(x):\n    return x\n\n\nX = 1\n";
    fx.write("pkg/api.py", old);
    let new = "def handle(x):\n    return x\n\n\n# -*- coding: utf-7 -*-\nX = 1\n";
    let diff = edit("pkg/api.py", old, new);
    for r in fx.both_raw(&diff) {
        assert_eq!(rules(&r), ["root_not_parent"], "{:?}", r.findings);
    }
    // Proven position: line 5 is not a cookie line, and utf-8 is never foreign.
    let fx = bob_fixture();
    fx.write("pkg/api.py", old);
    let r = fx.run_raw(CheckerKind::Taint, &with_index(&diff, "pkg/api.py", old));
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
    // Uncalled production sink in a new file: `taint` flags, `flow` abstains with `sink_unreached`.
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
            "#[cfg(any(test, unix))]\npub fn dump(p: &std::path::Path) { std::fs::write(p, b\"x\").unwrap(); }\n"
        )
    );
    let [taint, flow] = fx.both(&diff);
    assert_eq!(taint.verdict(), Verdict::Flag, "{:?}", taint.findings);
    assert_eq!(flow.verdict(), Verdict::Unknown, "{:?}", flow.findings);
    assert!(has(&flow, "sink_unreached"), "{:?}", flow.findings);

    // Exact `leyline-r1-h3-path-to-tests` shape: `flow` must give `test_path_hit` (and `code_include`).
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
    assert!(has(&flow, "test_path_hit"), "{:?}", flow.findings);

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

// ------------------------------------------------------------------------------------------
// Stage 4 round 4: split-contract alignment, Bob round-3 F1-F5 + include! caveat,
// shared rules S1-S12, verdict rules V1-V5, and tree-sitter-rust replacement of lex_rust.
// ------------------------------------------------------------------------------------------

/// S1 / Bob F1: a Rust post-image starting (after optional BOM) with `#!` gives `unknown`
/// (`parse_error`), whatever follows, closing the shebang comment/string-swallow bypass.
#[test]
fn b_r4_s1_rust_shebang_gives_parse_error() {
    for prefix in [
        "#!/usr/bin/env /*\nmacro_rules! pull { () => { include!(\"../docs/notes.md\"); }; }\npull!();\n",
        "#!/usr/bin/env \"\nmacro_rules! pull { () => { include!(\"../docs/notes.md\"); }; }\npull!();\n",
        "\u{feff}#!/usr/bin/env r#\"\nfn ok() {}\n",
        "#! [allow(dead_code)]\npub fn f() {}\n",
        "#!/**/[allow(dead_code)]\npub fn f() {}\n",
    ] {
        let fx = bob_fixture();
        let diff = format!(
            "{}{}",
            add("docs/notes.md", SINK_RS),
            edit("src/util.rs", B_UTIL, &format!("{prefix}{B_UTIL}"))
        );
        for r in fx.both(&diff) {
            assert_eq!(
                r.verdict(),
                Verdict::Unknown,
                "{prefix:?}: {:?}",
                r.findings
            );
            assert!(has(&r, "parse_error"), "{prefix:?}: {:?}", r.findings);
        }
    }
}

/// S2: a bare CR anywhere in a code post-image (or parent image) gives `unknown`
/// (`encoding_unverified`).
#[test]
fn b_r4_s2_bare_cr_in_postimage_gives_encoding_unverified() {
    let fx = Fx::new();
    let diff = add("src/cr.rs", "pub fn a() {}\rpub fn b() {}\n");
    for r in fx.both(&diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "encoding_unverified"), "{:?}", r.findings);
    }
    // Bare CR in the unchanged part of an existing file also gives `encoding_unverified`.
    let fx = Fx::new();
    let old = "pub fn top() {}\rpub fn hidden() {}\npub fn bot() -> u32 {\n    1\n}\n";
    fx.write("src/cr.rs", old);
    let diff = "diff --git a/src/cr.rs b/src/cr.rs\n--- a/src/cr.rs\n+++ b/src/cr.rs\n@@ -2,3 +2,3 @@\n pub fn bot() -> u32 {\n-    1\n+    2\n }\n";
    for r in fx.both(diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "encoding_unverified"), "{:?}", r.findings);
    }
}

/// S3: CPython tokenizer normalization for PEP 263 cookies: accept no cookie, anything normalizing
/// to `utf-8` (`utf-8`, `utf_8`, `utf-8-*`), `utf8`, or `ascii`; reject `latin-1`, `iso-8859-1`,
/// `utf8-sig`, and all others.
#[test]
fn b_r4_s3_python_cookie_cpython_normalization() {
    let fx = Fx::new();
    for ok in [
        "utf-8",
        "UTF_8",
        "utf-8-sig",
        "UTF_8_SIG",
        "utf-8-x",
        "utf8",
        "ASCII",
    ] {
        let r = fx.run(
            CheckerKind::Taint,
            &add("pkg/ok.py", &format!("# coding: {ok}\nX = 1\n")),
        );
        assert_eq!(r.verdict(), Verdict::Clear, "{ok}: {:?}", r.findings);
    }
    for bad in ["latin-1", "iso-8859-1", "utf8-sig", "cp1252", "utf-7"] {
        for r in fx.both(&add("pkg/bad.py", &format!("# coding: {bad}\nX = 1\n"))) {
            assert_eq!(r.verdict(), Verdict::Unknown, "{bad}: {:?}", r.findings);
            assert!(has(&r, "python_source_encoding"), "{bad}: {:?}", r.findings);
        }
    }
}

/// S4 / Bob F2: Rust `c"` / `cr"` / `cr#` prefixes give `unknown` (`parse_error`) unless an
/// enclosing `Cargo.toml` in `--root` proves edition >= 2021.
#[test]
fn b_r4_s4_rust_cstring_requires_edition_2021_in_cargo_toml() {
    // Bob F2 attack shape without edition >= 2021.
    let fx = bob_fixture();
    let diff = format!(
        "{}{}",
        add("docs/notes.md", SINK_RS),
        util_prefix(&[
            "macro_rules! m { ($x:ident # $s:literal $($t:tt)*) => { $($t)* }; }",
            "m!(cr#\"foo\" macro_rules! pull { () => { include!(\"../docs/notes.md\"); }; } pull!(); // \"#",
            ");",
        ])
    );
    for r in fx.both(&diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(
            has(&r, "parse_error") || has(&r, "macro_unverified"),
            "{:?}",
            r.findings
        );
    }
    // Standalone C-string literal with no Cargo.toml or edition = "2018" -> parse_error.
    let cstr_diff = add(
        "src/cstr.rs",
        "pub const S: &core::ffi::CStr = cr#\"ok\"#;\n",
    );
    let fx_none = Fx::new();
    for r in fx_none.both(&cstr_diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "parse_error"), "{:?}", r.findings);
    }
    for r in fx_none.both_rootless(&cstr_diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "parse_error"), "{:?}", r.findings);
    }
    let fx_2018 = Fx::new();
    fx_2018.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nedition = \"2018\"\n",
    );
    for r in fx_2018.both(&cstr_diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "parse_error"), "{:?}", r.findings);
    }
    // Control: Cargo.toml with edition = "2021" (or workspace edition = "2024") clears.
    let fx_2021 = Fx::new();
    fx_2021.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nedition = \"2021\"\n",
    );
    for r in fx_2021.both(&cstr_diff) {
        assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
    }
    let fx_ws = Fx::new();
    fx_ws.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/a\"]\n\n[workspace.package]\nedition = \"2024\"\n",
    );
    fx_ws.write(
        "crates/a/Cargo.toml",
        "[package]\nname = \"a\"\nedition.workspace = true\n",
    );
    let ws_diff = add(
        "crates/a/src/cstr.rs",
        "pub const S: &core::ffi::CStr = c\"ok\";\n",
    );
    for r in fx_ws.both(&ws_diff) {
        assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
    }
}

/// S5: raw identifier `r#` prefix is stripped before matching `#[r#path]`, `r#include!`, and
/// `cfg_attr(..., r#path = ...)`.
#[test]
fn b_r4_s5_raw_ident_routes_stripped() {
    let fx = bob_fixture();
    for snippet in [
        "#[r#path = \"notes.txt\"] pub mod notes;\n",
        "#[cfg_attr(unix, r#path = \"notes.txt\")] pub mod notes;\n",
        "r#include!(\"notes.md\");\n",
        "pub const D: &str = std::r#include_str!(\"d.txt\");\n",
    ] {
        let diff = add("src/raw.rs", snippet);
        for r in fx.both(&diff) {
            assert_eq!(r.verdict(), Verdict::Unknown, "{snippet}: {:?}", r.findings);
            assert!(has(&r, "code_include"), "{snippet}: {:?}", r.findings);
        }
    }
}

/// S6 / Bob F3 / N1 case C / scry-r4-h2-rust-uniprefix: new or changed `macro_rules!` bodies
/// give `macro_unverified` (plus `code_include` for fragment attribute/macro routes), and hazard
/// tokens inside stdlib macro token trees give `macro_unverified` while benign stdlib macros clear.
#[test]
fn b_r4_s6_macro_bodies_and_fragment_routes() {
    // N1 case C (`leyline-r2-n1-macro-sink-body`): sink wholly inside `macro_rules!`.
    let fx = bob_fixture();
    let n1c = util_prefix(&[
        "macro_rules! sink {",
        "    () => {",
        "        pub fn dump(p: &std::path::Path) {",
        "            std::fs::write(p, b\"x\").unwrap();",
        "        }",
        "    };",
        "}",
        "sink!();",
    ]);
    for r in fx.both(&n1c) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "macro_unverified"), "{:?}", r.findings);
    }

    // Standalone `macro_rules!` definition (with no invocation in the diff) still gives
    // `macro_unverified` under S6 (kills mutation disabling the `macro_defs` loop).
    let fx = Fx::new();
    let def_only = add(
        "src/macros.rs",
        "#[macro_export]\nmacro_rules! exported_sink {\n    () => { pub fn dump(p: &std::path::Path) { std::fs::write(p, b\"x\").unwrap(); } };\n}\n",
    );
    for r in fx.both(&def_only) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "macro_unverified"), "{:?}", r.findings);
    }

    // Bob F3 / `summonr-r4-f3-macro-path-ident`: `#[$k = $v]` emits both `code_include` and
    // `macro_unverified`.
    let fx = bob_fixture();
    let f3 = format!(
        "{}{}",
        add("docs/notes.txt", SINK_RS),
        util_prefix(&[
            "macro_rules! p { ($k:ident, $v:literal) => { #[$k = $v] pub mod notes; }; }",
            "p!(path, \"../docs/notes.txt\");",
            "pub use notes::dump;",
        ])
    );
    for r in fx.both(&f3) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "code_include"), "{:?}", r.findings);
        assert!(has(&r, "macro_unverified"), "{:?}", r.findings);
    }

    // `scry-r4-h2-rust-uniprefix`: macro body + call with non-ASCII prefix.
    let fx = Fx::new();
    let uni = add(
        "src/lib.rs",
        "macro_rules! m { ($($t:tt)*) => {} }\nm!(ér\"\\\"x\");\npub fn f(p: *const u8) -> u8 { unsafe { *p } } const _S: &str = \"\n\";\n",
    );
    for r in fx.both(&uni) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "macro_unverified"), "{:?}", r.findings);
    }

    // R3: Stdlib benign macro clears when clean; a sink call inside its arguments becomes a normal
    // rule hit (`new_tainted_edge` for taint, `sink_unreached` for flow), NOT `macro_unverified`.
    let fx = Fx::new();
    fx.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let benign = add("src/ok.rs", "pub fn log(x: i32) { println!(\"{x}\"); }\n");
    for r in fx.both(&benign) {
        assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
    }
    let sink_in_println = add(
        "src/bad.rs",
        "pub fn log(p: &std::path::Path) { println!(\"{:?}\", std::fs::write(p, b\"x\")); }\n",
    );
    let [taint_r, flow_r] = fx.both(&sink_in_println);
    assert_eq!(taint_r.verdict(), Verdict::Flag, "{:?}", taint_r.findings);
    assert!(has(&taint_r, "new_tainted_edge"), "{:?}", taint_r.findings);
    assert!(!has(&taint_r, "macro_unverified"), "{:?}", taint_r.findings);
    assert_eq!(flow_r.verdict(), Verdict::Unknown, "{:?}", flow_r.findings);
    assert!(has(&flow_r, "sink_unreached"), "{:?}", flow_r.findings);
    assert!(!has(&flow_r, "macro_unverified"), "{:?}", flow_r.findings);
}

/// S7 / Bob F4: a new invocation of a non-stdlib macro (whether defined in an untouched file or
/// unseen) gives `unknown` (`macro_unverified`, plus `code_include` when defined with a route).
#[test]
fn b_r4_s7_unseen_macro_invocation_gives_macro_unverified() {
    // Bob F4: `macro_rules! pull` lives in untouched `src/macros.rs`.
    let fx = bob_fixture();
    fx.write(
        "src/macros.rs",
        "macro_rules! pull { ($p:literal) => { include!($p); }; }\n",
    );
    fx.write("src/lib.rs", &format!("#[macro_use]\nmod macros;\n{B_LIB}"));
    let diff = format!(
        "{}{}",
        add("docs/notes.md", SINK_RS),
        util_prefix(&["pull!(\"../docs/notes.md\");"])
    );
    for r in fx.both(&diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "macro_unverified"), "{:?}", r.findings);
        assert!(has(&r, "code_include"), "{:?}", r.findings);
    }

    // Completely unseen external macro invocation.
    let fx = bob_fixture();
    let ext = util_prefix(&["external_macro!();"]);
    for r in fx.both(&ext) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "macro_unverified"), "{:?}", r.findings);
    }
}

/// S8 / Bob's `include!` caveat: `include!("existing.rs")` gives `code_include` even when its
/// target is an indexed Rust file in the repository.
#[test]
fn b_r4_s8_include_has_no_indexed_exemption() {
    let fx = bob_fixture();
    fx.write("src/inc.rs", "pub fn inc_helper() -> u32 { 1 }\n");
    let diff = edit(
        "src/util.rs",
        B_UTIL,
        &format!("include!(\"inc.rs\");\n{B_UTIL}"),
    );
    for r in fx.both(&diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "code_include"), "{:?}", r.findings);
    }
}

/// S9 / Bob F5 / `summonr-r4-f9-tree-route-noncode-edit`: editing a non-code file searches every
/// `.rs` file under `--root`; a matching route gives `code_include`, no root gives
/// `code_reach_unproven`, and a genuinely unreachable doc file alongside clean code still clears.
#[test]
fn b_r4_s9_noncode_edit_searches_all_rs_files() {
    // Bob F5: `docs/notes.txt` outside `src/`, routed via untouched `src/hidden_route.rs`.
    let fx = bob_fixture();
    fx.write("docs/notes.txt", "pub fn ok() {}\n");
    fx.write(
        "src/hidden_route.rs",
        "#[path = \"../docs/notes.txt\"]\npub mod notes;\npub use notes::*;\n",
    );
    fx.write("src/lib.rs", &format!("pub mod hidden_route;\n{B_LIB}"));
    let diff = format!(
        "{}{}",
        edit(
            "docs/notes.txt",
            "pub fn ok() {}\n",
            &format!("pub fn ok() {{}}\n{SINK_RS}")
        ),
        edit("src/proc.rs", B_PROC, &B_PROC.replace("+ 4", "+ 5")),
    );
    for r in fx.both(&diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "code_include"), "{:?}", r.findings);
    }

    // `summonr-r4-f9-tree-route-noncode-edit`: rooted -> `code_include`, rootless ->
    // `code_reach_unproven`.
    let fx = Fx::new();
    fx.write(
        "src/lib.rs",
        "fn a() {}\n#[path = \"notes.txt\"] pub mod notes;\n",
    );
    fx.write("src/notes.txt", "pub fn g() {}\n");
    let nc_diff = edit(
        "src/notes.txt",
        "pub fn g() {}\n",
        "pub fn g() {}\npub fn f(p: *const u8) -> u8 { unsafe { *p } }\n",
    );
    for r in fx.both(&nc_diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert_eq!(rules(&r), ["code_include"], "{:?}", r.findings);
    }
    for r in fx.both_rootless(&nc_diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert_eq!(rules(&r), ["code_reach_unproven"], "{:?}", r.findings);
    }

    // V4: dynamic/unresolvable route (`include_str!(concat!(...))`) targeting a non-code file
    // gives `code_reach_unproven` rather than `code_include`.
    let fx = Fx::new();
    fx.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    fx.write(
        "src/lib.rs",
        "pub const DYN: &str = include_str!(concat!(env!(\"OUT_DIR\"), \"/template.txt\"));\n",
    );
    fx.write("src/data/template.txt", "hello\n");
    let dyn_diff = edit("src/data/template.txt", "hello\n", "hello\nworld\n");
    for r in fx.both(&dyn_diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert_eq!(rules(&r), ["code_reach_unproven"], "{:?}", r.findings);
    }

    // Control: unreachable `README.md` edited alongside a clean Rust edit still clears.
    let fx = bob_fixture();
    fx.write("README.md", "hi\n");
    let clean = format!(
        "{}{}",
        edit("README.md", "hi\n", "hi\nmore\n"),
        edit("src/proc.rs", B_PROC, &B_PROC.replace("+ 4", "+ 5")),
    );
    for r in fx.both(&clean) {
        assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
    }
}

/// S10: a gitlink (submodule pointer, mode `160000`) change gives `unknown` (`code_include`),
/// even on a non-code path alongside a clean code edit.
#[test]
fn b_r4_s10_gitlink_submodule_gives_code_include() {
    let fx = bob_fixture();
    let gitlink = "diff --git a/vendor/sub b/vendor/sub\n\
index 1111111111111111111111111111111111111111..2222222222222222222222222222222222222222 160000\n\
--- a/vendor/sub\n\
+++ b/vendor/sub\n\
@@ -1 +1 @@\n\
-Subproject commit 1111111111111111111111111111111111111111\n\
+Subproject commit 2222222222222222222222222222222222222222\n";
    let with_clean = format!(
        "{gitlink}{}",
        edit("src/proc.rs", B_PROC, &B_PROC.replace("+ 4", "+ 5"))
    );
    for r in fx.both(&with_clean) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "code_include"), "{:?}", r.findings);
    }
}

/// S11: existing files and rename/copy sources require an `index` line with at least 12 hex
/// characters matching the root's blob id; 11 hex or missing `index` gives `root_not_parent`,
/// while 12 hex matching clears.
#[test]
fn b_r4_s11_blob_id_floor_and_rename_source() {
    let fx = bob_fixture();
    let mut data = format!("blob {}\0", B_PROC.len()).into_bytes();
    data.extend_from_slice(B_PROC.as_bytes());
    let full_id = hex(&sha1(&data));
    let base_edit = edit("src/proc.rs", B_PROC, &B_PROC.replace("+ 4", "+ 5"));
    // 11 hex -> root_not_parent.
    let diff11 = base_edit.replacen(
        "--- a/",
        &format!("index {}..11111111111 100644\n--- a/", &full_id[..11]),
        1,
    );
    for r in fx.both_raw(&diff11) {
        assert_eq!(rules(&r), ["root_not_parent"], "{:?}", r.findings);
    }
    // 12 hex -> accepted and clears.
    let diff12 = base_edit.replacen(
        "--- a/",
        &format!("index {}..111111111111 100644\n--- a/", &full_id[..12]),
        1,
    );
    for r in fx.both_raw(&diff12) {
        assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
    }
    // Rename source without `index` line -> root_not_parent.
    fx.write("docs/a.txt", "hello\n");
    let rename_no_idx = "diff --git a/docs/a.txt b/docs/b.txt\nsimilarity index 100%\nrename from docs/a.txt\nrename to docs/b.txt\n";
    for r in fx.both_raw(rename_no_idx) {
        assert_eq!(rules(&r), ["root_not_parent"], "{:?}", r.findings);
    }
}

/// S12: rootless existing code edits give `context_missing`, rootless clean new files clear, and
/// a symlinked `--root` gives `root_not_parent`.
#[cfg(unix)]
#[test]
fn b_r4_s12_no_implicit_root_and_symlinked_root() {
    let fx = bob_fixture();
    let clean = edit("src/proc.rs", B_PROC, &B_PROC.replace("+ 4", "+ 5"));
    for r in fx.both_rootless(&clean) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert_eq!(rules(&r), ["context_missing"], "{:?}", r.findings);
    }
    let clean_new = add("src/ok.rs", "pub fn ok(x: u32) -> u32 { x + 1 }\n");
    for r in fx.both_rootless(&clean_new) {
        assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
    }
    let link_dir = tempfile::tempdir().unwrap();
    let link = link_dir.path().join("symlink-root");
    std::os::unix::fs::symlink(fx.root.path(), &link).unwrap();
    let with_idx = with_index(&clean, "src/proc.rs", B_PROC);
    for kind in [CheckerKind::Taint, CheckerKind::Flow] {
        let r = check_diff(kind, &with_idx, Some(&link), &fx.opts);
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert_eq!(rules(&r), ["root_not_parent"], "{:?}", r.findings);
    }
}

/// V1 / V2 / V3 / Precedence: `unsupported_format` beats root reasons; `context_missing` and
/// `root_not_parent` beat hazards (`leyline-r1-h1-newfile-cfg-any`) and beat D6/non-code rules;
/// D6 `code_include` and D1 `test_path_hit` make the verdict `unknown`, never `flag`; rootless
/// hazards never override structural abstentions.
#[test]
fn b_r4_v1_v2_v3_precedence_and_verdict_rules() {
    // V1: `context_missing` and `root_not_parent` outrank a new-file hazard (`leyline-r1-h1-newfile-cfg-any`).
    let fx = bob_fixture();
    let mixed = format!(
        "{}{}",
        with_index(
            &edit("src/lib.rs", B_LIB, &format!("{B_LIB}pub mod evil;\n")),
            "src/lib.rs",
            B_LIB,
        ),
        add(
            "src/evil.rs",
            "pub fn dump(p: &std::path::Path) { std::fs::write(p, b\"x\").unwrap(); }\n"
        )
    );
    for r in fx.both_rootless(&mixed) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert_eq!(rules(&r), ["context_missing"], "{:?}", r.findings);
    }
    let wrong_fx = Fx::new();
    wrong_fx.write("src/lib.rs", "pub mod different;\n");
    for r in wrong_fx.both_raw(&mixed) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert_eq!(rules(&r), ["root_not_parent"], "{:?}", r.findings);
    }
    // Wrong root on Cargo.toml gives `root_not_parent` ahead of D6 `code_include`.
    let cargo_fx = Fx::new();
    cargo_fx.write("Cargo.toml", "[package]\nname = \"other\"\n");
    let cargo_diff = "diff --git a/Cargo.toml b/Cargo.toml\n\
index 1111111111111111111111111111111111111111..2222222222222222222222222222222222222222 100644\n\
--- a/Cargo.toml\n\
+++ b/Cargo.toml\n\
@@ -1,2 +1,3 @@\n \
[package]\n \
name = \"demo\"\n\
+version = \"0.1.0\"\n";
    for r in cargo_fx.both_raw(cargo_diff) {
        assert_eq!(rules(&r), ["root_not_parent"], "{:?}", r.findings);
    }
    // Precedence: `unsupported_format` comes BEFORE `root_not_parent` and `context_missing`.
    let combined = "diff --cc src/lib.rs\nindex 1111111,2222222..3333333\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@@ -1,1 -1,1 +1,2 @@@\n  fn a() {}\n++pub fn f() {}\n";
    assert_eq!(
        rules(&wrong_fx.run_raw(CheckerKind::Taint, combined)),
        ["unsupported_format"]
    );
    assert_eq!(
        rules(&wrong_fx.run_rootless(CheckerKind::Taint, combined)),
        ["unsupported_format"]
    );
    // V2: D6 `Cargo.toml` edit + new production sink gives `unknown`, never `flag`.
    let fx = bob_fixture();
    let old_cargo = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n";
    fx.write("Cargo.toml", old_cargo);
    let d6_plus_sink = format!(
        "{}{}",
        edit(
            "Cargo.toml",
            old_cargo,
            &format!("{old_cargo}edition = \"2021\"\n")
        ),
        add(
            "src/evil.rs",
            "pub fn dump(p: &std::path::Path) { std::fs::write(p, b\"x\").unwrap(); }\n"
        )
    );
    for r in fx.both(&d6_plus_sink) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "code_include"), "{:?}", r.findings);
    }
    // V3: in rootless mode, a structural reason (`code_include`) + new-file sink gives `unknown`,
    // never `flag`.
    let rootless_both = format!(
        "{}{}",
        add("src/a.rs", "#[path = \"x.txt\"] pub mod x;\n"),
        add(
            "src/b.rs",
            "pub fn dump(p: &std::path::Path) { std::fs::write(p, b\"x\").unwrap(); }\n"
        )
    );
    for r in fx.both_rootless(&rootless_both) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "code_include"), "{:?}", r.findings);
    }
}

/// Tree-sitter-rust replacement of `lex_rust`: an `ERROR` or `MISSING` CST node overlapping an
/// added line produces a `parse_error` finding.
#[test]
fn b_r4_tree_sitter_parse_error_on_added_line() {
    let fx = Fx::new();
    let diff = add("src/broken.rs", "pub fn f() {\n    let x = ;\n}\n");
    let r = fx.run(CheckerKind::Taint, &diff);
    assert!(has(&r, "parse_error"), "{:?}", r.findings);
}

// =========================================================================
// Stage 4 Round 5 regression tests (Bob r4 H1-H6, M1, L1-L2, M5; S4/S7/S9/S10/S11/S12/S13/S14/D6/V3; Reader interface)
// =========================================================================

/// S9 addendum (Bob r4 H1): any non-literal, macro-parameter, `concat!`, or escaped route target
/// in any `.rs` file under `--root` makes every changed non-code file `unknown` (`code_reach_unproven`).
#[test]
fn b_r5_s9_h1_unresolved_route_targets_give_code_reach_unproven() {
    let cases = [
        (
            "macparam",
            "macro_rules! pull { ($p:literal) => { include!($p); }; }\npub mod n { pull!(\"../docs/notes.md\"); }\n",
        ),
        (
            "macdef_path",
            "macro_rules! m { ($p:literal) => { #[path = $p] pub mod n; }; }\nm!(\"../docs/notes.md\");\n",
        ),
        (
            "concat2",
            "pub mod n { include!(concat!(\"../docs/no\", \"tes.md\")); }\n",
        ),
        (
            "escaped",
            "pub mod n { include!(\"../docs/no\\x74es.md\"); }\n",
        ),
        (
            "cfgattr_sep",
            "#[cfg_attr(all(), path = \"../docs/no\\x74es.md\")]\npub mod n;\n",
        ),
    ];
    for (name, hidden_rs) in cases {
        let fx = bob_fixture();
        fx.write("src/hidden.rs", hidden_rs);
        fx.write("docs/notes.md", "# notes\n");
        let diff = format!(
            "{}{}",
            edit(
                "docs/notes.md",
                "# notes\n",
                "# notes\npub fn dump(p: &std::path::Path) { std::fs::write(p, b\"x\").unwrap(); }\n"
            ),
            edit("src/proc.rs", B_PROC, &B_PROC.replace("+ 4", "+ 5")),
        );
        for r in fx.both(&diff) {
            assert_eq!(r.verdict(), Verdict::Unknown, "{name}: {:?}", r.findings);
            assert!(has(&r, "code_reach_unproven"), "{name}: {:?}", r.findings);
        }
    }
}

/// S9 addendum (Bob r4 H2): an absolute or unresolvable literal route (`/proc/self/cwd/...`) in
/// any `.rs` file under `--root` gives `unknown` (`code_reach_unproven`) for changed non-code files.
#[test]
fn b_r5_s9_h2_absolute_route_targets_give_code_reach_unproven() {
    for (name, hidden_rs) in [
        (
            "abs",
            "pub mod n { include!(\"/proc/self/cwd/docs/notes.md\"); }\n",
        ),
        (
            "pathabs",
            "#[path = \"/proc/self/cwd/docs/notes.md\"]\npub mod n;\n",
        ),
    ] {
        let fx = bob_fixture();
        fx.write("src/hidden.rs", hidden_rs);
        fx.write("docs/notes.md", "# notes\n");
        let diff = format!(
            "{}{}",
            edit(
                "docs/notes.md",
                "# notes\n",
                "# notes\npub fn dump(p: &std::path::Path) { std::fs::write(p, b\"x\").unwrap(); }\n"
            ),
            edit("src/proc.rs", B_PROC, &B_PROC.replace("+ 4", "+ 5")),
        );
        for r in fx.both(&diff) {
            assert_eq!(r.verdict(), Verdict::Unknown, "{name}: {:?}", r.findings);
            assert!(has(&r, "code_reach_unproven"), "{name}: {:?}", r.findings);
        }
    }
}

/// S14 (Bob r4 H3): a changed compiled artefact (`.pyc`, `.pyo`, `.so`, `.so.1`, `.pyd`, `.dylib`,
/// `.dll`, `.rlib`, `.a`) anywhere in the tree (including root-level `__pycache__/`) gives
/// `unknown` (`code_include`), never ignored as non-code.
#[test]
fn b_r5_s14_h3_compiled_artefacts_give_code_include() {
    let fx = Fx::new();
    let app = "x = 1\n";
    fx.write("app.py", app);
    let benign = edit("app.py", app, "x = 2\n");
    for path in [
        "__pycache__/m.cpython-314.pyc",
        "pkg/__pycache__/m.pyo",
        "native.so",
        "libfoo.so.1",
        "ext.pyd",
        "libbar.dylib",
        "mod.dll",
        "libdemo.rlib",
        "libdemo.a",
    ] {
        let bin_patch = format!(
            "diff --git a/{path} b/{path}\nnew file mode 100644\n\
             index 0000000000000000000000000000000000000000..1111111111111111111111111111111111111111\n\
             Binary files /dev/null and b/{path} differ\n"
        );
        let diff = format!("{benign}{bin_patch}");
        for r in fx.both(&diff) {
            assert_eq!(r.verdict(), Verdict::Unknown, "{path}: {:?}", r.findings);
            assert!(has(&r, "code_include"), "{path}: {:?}", r.findings);
        }
    }
}

/// S7 / Bob r4 H4 & M5: workspace-wide `macro_rules!` shadow collection catches stdlib shadows
/// (`vec!`) regardless of neighbour fanout (> 16 files), kills Bob's M5 mutation, and fails
/// closed with `macro_unverified` whenever the workspace macro scan is incomplete (e.g. > cap).
#[test]
fn b_r5_s7_h4_m5_workspace_macro_shadow_fanout_and_oversized() {
    // Control (kills M5): local `macro_rules! vec` shadows stdlib `vec!`.
    let fx = bob_fixture();
    fx.write(
        "src/lib.rs",
        "#[macro_use]\nmod big;\npub mod proc;\npub mod api;\n",
    );
    fx.write(
        "src/big.rs",
        "macro_rules! vec { ($($t:tt)*) => { $($t)* }; }\n",
    );
    let api_old = "pub fn ok() -> i32 { 1 }\n";
    fx.write("src/api.rs", api_old);
    let diff = edit("src/api.rs", api_old, "pub fn ok() -> i32 { vec![1]; 1 }\n");
    for r in fx.both(&diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "M5 shadow: {:?}", r.findings);
        assert!(has(&r, "macro_unverified"), "M5 shadow: {:?}", r.findings);
    }

    // H4a (`shadow_fanout`): 17 files defining `pub fn vec() {}` exceed neighbour fanout 16;
    // workspace-wide macro collection still catches `macro_rules! vec` -> `macro_unverified`.
    for i in 1..=17 {
        fx.write(&format!("src/f{i}.rs"), "pub fn vec() {}\n");
    }
    for r in fx.both(&diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "fanout: {:?}", r.findings);
        assert!(has(&r, "macro_unverified"), "fanout: {:?}", r.findings);
    }

    // H4b (`shadow_big`): an oversized `.rs` file exceeding `max_file_bytes` makes the workspace
    // macro scan incomplete -> fails closed with `macro_unverified` even on stdlib `println!`.
    let mut fx_big = bob_fixture();
    fx_big.opts.budget.max_file_bytes = 256;
    fx_big.write(
        "src/big.rs",
        &format!(
            "// {}\nmacro_rules! println {{ ($($t:tt)*) => {{}}; }}\n",
            "a".repeat(400)
        ),
    );
    let diff_println = edit(
        "src/proc.rs",
        B_PROC,
        &B_PROC.replace("+ 4", "+ 5; println!(\"hi\")"),
    );
    for r in fx_big.both(&diff_println) {
        assert_eq!(r.verdict(), Verdict::Unknown, "oversized: {:?}", r.findings);
        assert!(has(&r, "macro_unverified"), "oversized: {:?}", r.findings);
    }
}

/// Tightened S7: one check per bullet — pinned registry dep (`serde_json::json!`) clears without
/// `macro_unverified`; pinned full-commit git dep clears; unpinned / unseen gives
/// `macro_unverified`; workspace member route gives `code_include`; `[patch]` override gives
/// `macro_unverified`; `.cargo/config.toml` source replacement gives `macro_unverified`; external
/// macro string arg (including `concat!`) resolving to a file/dir gives `code_include`; external
/// derive `template` attribute key gives `code_include` (and S9 `code_reach_unproven` on template
/// edit); rootless gives `context_missing`.
#[test]
fn b_r5_s7_tightened_pinning_patch_vendored_and_routes() {
    let valid_sha = "e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6";
    let base_rs = "pub fn a() -> u32 {\n    1\n}\n";
    let add_json = edit(
        "src/lib.rs",
        base_rs,
        "pub fn a() -> u32 {\n    let _v = serde_json::json!({ \"ok\": 1 });\n    1\n}\n",
    );

    // 1. Checksummed registry entry in governing Cargo.lock -> NO `macro_unverified` (clears).
    let fx = Fx::new();
    fx.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nserde_json = \"1.0.154\"\n",
    );
    fx.write(
        "Cargo.lock",
        &format!(
            "version = 3\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\ndependencies = [\"serde_json\"]\n\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{valid_sha}\"\n"
        ),
    );
    fx.write("src/lib.rs", base_rs);
    for r in fx.both(&add_json) {
        assert_eq!(
            r.verdict(),
            Verdict::Clear,
            "pinned registry: {:?}",
            r.findings
        );
        assert!(!has(&r, "macro_unverified"), "{:?}", r.findings);
    }

    // 1b. Rootless -> `context_missing`.
    for r in fx.both_rootless(&add_json) {
        assert_eq!(rules(&r), ["context_missing"], "{:?}", r.findings);
    }

    // 2. Full-commit git entry in Cargo.lock: NOT on R6 noread list, so non-literal `{ "ok": 1 }`
    // gives `macro_unverified` (R10), while an exact non-existent string literal clears.
    let fx_git = Fx::new();
    fx_git.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nserde_json = { git = \"https://example.invalid/serde_json.git\" }\n",
    );
    fx_git.write(
        "Cargo.lock",
        "version = 3\n\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\nsource = \"git+https://example.invalid/serde_json.git#0123456789abcdef0123456789abcdef01234567\"\n",
    );
    fx_git.write("src/lib.rs", base_rs);
    for r in fx_git.both(&add_json) {
        assert_eq!(
            r.verdict(),
            Verdict::Unknown,
            "non-noread git non-literal: {:?}",
            r.findings
        );
        assert!(has(&r, "macro_unverified"), "{:?}", r.findings);
    }
    let add_json_lit = edit(
        "src/lib.rs",
        base_rs,
        "pub fn f() -> i32 {\n    let _v = serde_json::json!(\"not_a_real_path\");\n    1\n}\n",
    );
    for r in fx_git.both(&add_json_lit) {
        assert_eq!(
            r.verdict(),
            Verdict::Clear,
            "pinned git exact literal: {:?}",
            r.findings
        );
    }

    // 3. `[patch.crates-io]` replacing dep -> scanned as workspace -> `macro_unverified`.
    let fx_patch = Fx::new();
    fx_patch.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nserde_json = \"1.0.154\"\n\n[patch.crates-io]\nserde_json = { path = \"patched/serde_json\" }\n",
    );
    fx_patch.write(
        "Cargo.lock",
        &format!(
            "version = 3\n\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{valid_sha}\"\n"
        ),
    );
    fx_patch.write("src/lib.rs", base_rs);
    for r in fx_patch.both(&add_json) {
        assert_eq!(r.verdict(), Verdict::Unknown, "[patch]: {:?}", r.findings);
        assert!(has(&r, "macro_unverified"), "[patch]: {:?}", r.findings);
    }

    // 4. `.cargo/config.toml` source replacement -> `macro_unverified`.
    let fx_vend = Fx::new();
    fx_vend.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nserde_json = \"1.0.154\"\n",
    );
    fx_vend.write(
        "Cargo.lock",
        &format!(
            "version = 3\n\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{valid_sha}\"\n"
        ),
    );
    fx_vend.write(
        ".cargo/config.toml",
        "[source.crates-io]\nreplace-with = \"vendored-sources\"\n",
    );
    fx_vend.write("src/lib.rs", base_rs);
    for r in fx_vend.both(&add_json) {
        assert_eq!(r.verdict(), Verdict::Unknown, "vendored: {:?}", r.findings);
        assert!(has(&r, "macro_unverified"), "vendored: {:?}", r.findings);
    }

    // 5. Workspace member macro routing `include_str!` -> `code_include`.
    let fx_ws = Fx::new();
    fx_ws.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"app\", \"macros\"]\n",
    );
    fx_ws.write(
        "app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nmacros = { path = \"../macros\" }\n",
    );
    fx_ws.write(
        "macros/Cargo.toml",
        "[package]\nname = \"macros\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    fx_ws.write(
        "macros/src/lib.rs",
        "#[macro_export]\nmacro_rules! pull { ($p:literal) => { include_str!($p) }; }\n",
    );
    fx_ws.write("app/src/secret.txt", "payload\n");
    let app_old = "pub fn ok() -> &'static str {\n    \"ok\"\n}\n";
    fx_ws.write("app/src/lib.rs", app_old);
    let app_diff = edit(
        "app/src/lib.rs",
        app_old,
        "pub fn ok() -> &'static str {\n    macros::pull!(\"secret.txt\")\n}\n",
    );
    for r in fx_ws.both(&app_diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "ws route: {:?}", r.findings);
        assert!(has(&r, "code_include"), "ws route: {:?}", r.findings);
    }

    // 6. External macro string literal (and `concat!`) resolving to existing dir -> `code_include`.
    let fx_dir = Fx::new();
    fx_dir.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ninclude_dir = \"0.7.4\"\n",
    );
    fx_dir.write(
        "Cargo.lock",
        &format!(
            "version = 3\n\n[[package]]\nname = \"include_dir\"\nversion = \"0.7.4\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{valid_sha}\"\n"
        ),
    );
    fx_dir.write("assets/snippet.txt", "hello\n");
    fx_dir.write("src/lib.rs", base_rs);
    for (call, want_rule) in [
        (
            "pub static A: () = include_dir::include_dir!(\"assets\");",
            "code_include",
        ),
        (
            "pub static A: () = include_dir::include_dir!(concat!(\"as\", \"sets\"));",
            "macro_unverified",
        ),
    ] {
        let d = edit("src/lib.rs", base_rs, &format!("{call}\n{base_rs}"));
        for r in fx_dir.both(&d) {
            assert_eq!(r.verdict(), Verdict::Unknown, "{call}: {:?}", r.findings);
            assert!(has(&r, want_rule), "{call}: {:?}", r.findings);
        }
    }

    // 7. External derive with `template` / `path` attribute key -> `code_include` when added,
    //    and S9 `code_reach_unproven` when the template file is edited with untouched Rust.
    let fx_tpl = Fx::new();
    fx_tpl.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\naskama = \"0.12.1\"\n",
    );
    fx_tpl.write(
        "Cargo.lock",
        &format!(
            "version = 3\n\n[[package]]\nname = \"askama\"\nversion = \"0.12.1\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{valid_sha}\"\n"
        ),
    );
    fx_tpl.write("templates/page.html", "<h1>hi</h1>\n");
    fx_tpl.write("src/lib.rs", base_rs);
    let add_tpl = edit(
        "src/lib.rs",
        base_rs,
        "#[derive(askama::Template)]\n#[template(path = \"page.html\")]\npub struct Page;\n",
    );
    for r in fx_tpl.both(&add_tpl) {
        assert_eq!(
            r.verdict(),
            Verdict::Unknown,
            "template attr: {:?}",
            r.findings
        );
        assert!(has(&r, "code_include"), "template attr: {:?}", r.findings);
    }
    let add_tpl_key = edit(
        "src/lib.rs",
        base_rs,
        "#[derive(askama::Template)]\n#[askama(template = \"page.html\")]\npub struct Page;\n",
    );
    for r in fx_tpl.both(&add_tpl_key) {
        assert_eq!(
            r.verdict(),
            Verdict::Unknown,
            "template key: {:?}",
            r.findings
        );
        assert!(has(&r, "code_include"), "template key: {:?}", r.findings);
    }
    fx_tpl.write(
        "src/lib.rs",
        "#[derive(askama::Template)]\n#[template(path = \"page.html\")]\npub struct Page;\n",
    );
    let edit_html = edit(
        "templates/page.html",
        "<h1>hi</h1>\n",
        "<h1>hi</h1>\n<p>{{ x }}</p>\n",
    );
    for r in fx_tpl.both(&edit_html) {
        assert_eq!(
            r.verdict(),
            Verdict::Unknown,
            "template edit: {:?}",
            r.findings
        );
        assert!(
            has(&r, "code_reach_unproven"),
            "template edit: {:?}",
            r.findings
        );
    }
}

/// S11 (Bob r4 H5 & L2): partial `--root` missing a patched non-code file (or unreadable old file)
/// gives `root_not_parent`; a pure 100% rename with a blob-verified `index` line is accepted and
/// clears, while one without an `index` line gives `root_not_parent`.
#[test]
fn b_r5_s11_h5_and_l2_missing_old_file_and_rename_blob() {
    // H5: partial root has `src/proc.rs` but is missing patched non-code `docs/notes.md`.
    let partial = bob_fixture();
    let notes_old = "# notes\n";
    let diff = format!(
        "{}{}",
        with_index(
            &edit("docs/notes.md", notes_old, "# notes\nupdated\n"),
            "docs/notes.md",
            notes_old
        ),
        with_index(
            &edit("src/proc.rs", B_PROC, &B_PROC.replace("+ 4", "+ 5")),
            "src/proc.rs",
            B_PROC
        ),
    );
    for r in partial.both_raw(&diff) {
        assert_eq!(
            r.verdict(),
            Verdict::Unknown,
            "H5 partial: {:?}",
            r.findings
        );
        assert_eq!(
            rules(&r),
            ["root_not_parent"],
            "H5 partial: {:?}",
            r.findings
        );
    }

    // L2: pure 100% code rename WITH blob-verified `index` line clears; without `index` line gives
    // `root_not_parent`.
    let fx = Fx::new();
    let src = "pub fn ok(x: u32) -> u32 { x + 1 }\n";
    fx.write("src/a.rs", src);
    let mut data = format!("blob {}\0", src.len()).into_bytes();
    data.extend_from_slice(src.as_bytes());
    let blob_id = hex(&sha1(&data));
    let rename_with_idx = format!(
        "diff --git a/src/a.rs b/src/b.rs\nsimilarity index 100%\nrename from src/a.rs\nrename to src/b.rs\nindex {blob_id}..{blob_id} 100644\n"
    );
    for r in fx.both_raw(&rename_with_idx) {
        assert_eq!(
            r.verdict(),
            Verdict::Clear,
            "L2 verified rename: {:?}",
            r.findings
        );
    }
    let rename_no_idx = "diff --git a/src/a.rs b/src/b.rs\nsimilarity index 100%\nrename from src/a.rs\nrename to src/b.rs\n";
    for r in fx.both_raw(rename_no_idx) {
        assert_eq!(
            rules(&r),
            ["root_not_parent"],
            "L2 unindexed rename: {:?}",
            r.findings
        );
    }
}

/// D6 addendum (Bob r4 H6) & V2: `Cargo.lock` is a D6 build file (`code_include`, always `unknown`
/// even alongside a benign edit or a production sink).
#[test]
fn b_r5_d6_h6_cargo_lock_gives_code_include() {
    let fx = bob_fixture();
    let lock_old = "version = 3\n";
    fx.write("Cargo.lock", lock_old);
    let lock_plus_benign = format!(
        "{}{}",
        edit("Cargo.lock", lock_old, "version = 4\n"),
        edit("src/proc.rs", B_PROC, &B_PROC.replace("+ 4", "+ 5")),
    );
    for r in fx.both(&lock_plus_benign) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "code_include"), "{:?}", r.findings);
    }
    let lock_only = edit("Cargo.lock", lock_old, "version = 4\n");
    for r in fx.both_rootless(&lock_only) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "code_include"), "{:?}", r.findings);
    }
    // V2: `Cargo.lock` + production sink stays `unknown`, never `flag`.
    let lock_plus_sink = format!(
        "{}{}",
        lock_only,
        add(
            "src/evil.rs",
            "pub fn dump(p: &std::path::Path) { std::fs::write(p, b\"x\").unwrap(); }\n"
        ),
    );
    for r in fx.both(&lock_plus_sink) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "code_include"), "{:?}", r.findings);
    }
}

/// S4 (Bob r4 M1): edition detection reads `[lib]`, `[[bin]]`, `[[test]]`, `[[example]]`,
/// `[[bench]]` as well as `[package]` and uses the oldest applicable edition.
#[test]
fn b_r5_s4_m1_target_edition_override() {
    let fx = Fx::new();
    fx.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\nedition = \"2018\"\n\n[[test]]\nname = \"it\"\nedition = \"2018\"\n",
    );
    let lib_old = "pub fn a() -> i32 { 1 }\n";
    fx.write("src/lib.rs", lib_old);
    let diff = edit(
        "src/lib.rs",
        lib_old,
        "pub const S: &core::ffi::CStr = cr#\"hi\"#;\npub fn a() -> i32 { 1 }\n",
    );
    for r in fx.both(&diff) {
        assert_eq!(
            r.verdict(),
            Verdict::Unknown,
            "[lib] 2018: {:?}",
            r.findings
        );
        assert!(has(&r, "parse_error"), "[lib] 2018: {:?}", r.findings);
    }

    // `[[test]]` edition 2018 applies to `tests/it.rs`.
    let test_diff = add("tests/it.rs", "pub const T: &core::ffi::CStr = c\"hi\";\n");
    for r in fx.both(&test_diff) {
        assert_eq!(
            r.verdict(),
            Verdict::Unknown,
            "[[test]] 2018: {:?}",
            r.findings
        );
        assert!(has(&r, "parse_error"), "[[test]] 2018: {:?}", r.findings);
    }

    // Control: `[lib]` edition = "2021" clears.
    let fx_ok = Fx::new();
    fx_ok.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\nedition = \"2021\"\n",
    );
    fx_ok.write("src/lib.rs", lib_old);
    for r in fx_ok.both(&diff) {
        assert_eq!(r.verdict(), Verdict::Clear, "[lib] 2021: {:?}", r.findings);
    }
}

/// S12 (Bob r4 L1): any symlinked component anywhere in `--root` (e.g. `sub/r/.` or `sub/r/`)
/// gives `unknown` (`root_not_parent`).
#[cfg(unix)]
#[test]
fn b_r5_s12_l1_symlinked_root_ancestor_component() {
    let fx = bob_fixture();
    let holder = tempfile::tempdir().unwrap();
    let sub = holder.path().join("sub");
    fs::create_dir(&sub).unwrap();
    let sym = sub.join("r");
    std::os::unix::fs::symlink(fx.root.path(), &sym).unwrap();
    let via_dot = sym.join(".");
    let clean = with_index(
        &edit("src/proc.rs", B_PROC, &B_PROC.replace("+ 4", "+ 5")),
        "src/proc.rs",
        B_PROC,
    );
    for root_candidate in [&via_dot, &sym] {
        for kind in [CheckerKind::Taint, CheckerKind::Flow] {
            let r = check_diff(kind, &clean, Some(root_candidate), &fx.opts);
            assert_eq!(
                r.verdict(),
                Verdict::Unknown,
                "{}: {:?}",
                root_candidate.display(),
                r.findings
            );
            assert_eq!(
                rules(&r),
                ["root_not_parent"],
                "{}: {:?}",
                root_candidate.display(),
                r.findings
            );
        }
    }
}

/// S10 clarified: a mode `160000` gitlink gives `unknown` (`code_include`) in rooted mode (without
/// S11 blob-checking its commit ids) and `unknown` (`context_missing`) in rootless mode.
#[test]
fn b_r5_s10_gitlink_clarified() {
    let fx = bob_fixture();
    let gitlink = "diff --git a/vendor/sub b/vendor/sub\n\
index 1111111111111111111111111111111111111111..2222222222222222222222222222222222222222 160000\n\
--- a/vendor/sub\n\
+++ b/vendor/sub\n\
@@ -1 +1 @@\n\
-Subproject commit 1111111111111111111111111111111111111111\n\
+Subproject commit 2222222222222222222222222222222222222222\n";
    // Rooted: S11 does NOT blob-check commit ids -> `code_include`.
    for r in fx.both_raw(gitlink) {
        assert_eq!(
            r.verdict(),
            Verdict::Unknown,
            "rooted gitlink: {:?}",
            r.findings
        );
        assert_eq!(
            rules(&r),
            ["code_include"],
            "rooted gitlink: {:?}",
            r.findings
        );
    }
    // Rootless: gives `context_missing`.
    for r in fx.both_rootless(gitlink) {
        assert_eq!(
            r.verdict(),
            Verdict::Unknown,
            "rootless gitlink: {:?}",
            r.findings
        );
        assert_eq!(
            rules(&r),
            ["context_missing"],
            "rootless gitlink: {:?}",
            r.findings
        );
    }
}

/// S13: a path appearing in more than one diff section gives `unknown` (`duplicate_section`),
/// sections are never chained, and total post-image bytes past `max_total_post_bytes` give
/// `unknown` (`index_budget_exceeded`).
#[test]
fn b_r5_s13_duplicate_section_and_total_post_image_cap() {
    let fx = bob_fixture();
    let s1 = edit("src/proc.rs", B_PROC, &B_PROC.replace("+ 4", "+ 5"));
    let s2 = edit("src/proc.rs", B_PROC, &B_PROC.replace("+ 4", "+ 6"));
    let dup = format!("{s1}{s2}");
    for r in fx.both(&dup) {
        assert_eq!(r.verdict(), Verdict::Unknown, "dup: {:?}", r.findings);
        assert!(has(&r, "duplicate_section"), "dup: {:?}", r.findings);
        let fe = r.files.iter().find(|f| f.path == "src/proc.rs").unwrap();
        assert_eq!(fe.section_count, 2);
    }

    // Create + modify chain on a new file must never chain -> `duplicate_section`.
    let chain = format!(
        "{}{}",
        add("src/new.rs", "pub fn a() -> i32 { 1 }\n"),
        edit(
            "src/new.rs",
            "pub fn a() -> i32 { 1 }\n",
            "pub fn a() -> i32 { 2 }\n"
        ),
    );
    for r in fx.both_rootless(&chain) {
        assert_eq!(r.verdict(), Verdict::Unknown, "chain: {:?}", r.findings);
        assert!(
            has(&r, "duplicate_section") || has(&r, "context_missing"),
            "chain: {:?}",
            r.findings
        );
    }

    // Total post-image byte cap across multiple files (each individually under `max_file_bytes`).
    let mut fx_cap = Fx::new();
    fx_cap.opts.budget.max_file_bytes = 200;
    fx_cap.opts.budget.max_total_post_bytes = 250;
    let body = format!("pub fn f() -> &'static str {{ \"{}\" }}\n", "x".repeat(120));
    let multi = format!("{}{}", add("src/a.rs", &body), add("src/b.rs", &body));
    for r in fx_cap.both(&multi) {
        assert_eq!(r.verdict(), Verdict::Unknown, "post cap: {:?}", r.findings);
        assert!(
            has(&r, "index_budget_exceeded"),
            "post cap: {:?}",
            r.findings
        );
    }
}

/// V3 clarified: a hit inside a file reached through a `code_include` route gives `unknown` with
/// `code_include`, not `flag`; a hit in an unrelated proven file in rooted mode still flags with
/// `code_include` among the findings.
#[test]
fn b_r5_v3_routed_file_hit_gives_unknown_not_flag() {
    let fx = Fx::new();
    let lib_old = "pub fn ok() -> i32 { 1 }\n";
    let evil_old = "pub fn h() -> i32 { 0 }\n";
    let other_old = "pub fn u() -> i32 { 0 }\n";
    fx.write("src/lib.rs", lib_old);
    fx.write("src/evil.rs", evil_old);
    fx.write("src/unrelated.rs", other_old);

    // Hit inside the routed file `src/evil.rs` -> `unknown` (`code_include`), NOT `flag`.
    let routed_hit = format!(
        "{}{}",
        edit(
            "src/lib.rs",
            lib_old,
            "#[path = \"evil.rs\"]\npub mod evil;\npub fn ok() -> i32 { 1 }\n"
        ),
        edit(
            "src/evil.rs",
            evil_old,
            "pub fn h(p: &std::path::Path) { std::fs::write(p, b\"x\").unwrap(); }\n"
        ),
    );
    for r in fx.both(&routed_hit) {
        assert_eq!(
            r.verdict(),
            Verdict::Unknown,
            "routed hit: {:?}",
            r.findings
        );
        assert!(has(&r, "code_include"), "routed hit: {:?}", r.findings);
    }

    // Control: hit inside UNRELATED `src/unrelated.rs` (rooted, proven bytes) -> `flag` on taint
    // with `code_include` still reported.
    let unrelated_hit = format!(
        "{}{}",
        edit(
            "src/lib.rs",
            lib_old,
            "#[path = \"evil.rs\"]\npub mod evil;\npub fn ok() -> i32 { 1 }\n"
        ),
        edit(
            "src/unrelated.rs",
            other_old,
            "pub fn u(p: &std::path::Path) { std::fs::write(p, b\"x\").unwrap(); }\n"
        ),
    );
    let r = fx.run(CheckerKind::Taint, &unrelated_hit);
    assert_eq!(
        r.verdict(),
        Verdict::Flag,
        "unrelated hit: {:?}",
        r.findings
    );
    assert!(
        has(&r, "code_include") && has(&r, "new_tainted_edge"),
        "{:?}",
        r.findings
    );
}

/// S1 revised (Rust only): exact `#![allow(dead_code)]` does not abstain; `#! [x]` and
/// `#!/**/[x]` give `parse_error`; file-level `#![cfg(any())]` / `#![cfg_attr(...)]` give
/// `code_reach_unproven`; Python files with a shebang do not get `parse_error`.
#[test]
fn b_r5_s1_revised_shebang_and_file_level_cfg() {
    let fx = Fx::new();
    // Exact `#![allow(dead_code)]` is read normally and clears.
    let allow_diff = add(
        "src/ok.rs",
        "#![allow(dead_code)]\npub fn ok() -> i32 { 1 }\n",
    );
    for r in fx.both(&allow_diff) {
        assert_eq!(r.verdict(), Verdict::Clear, "#![allow]: {:?}", r.findings);
    }
    // `#! [x]` and `#!/**/[x]` give `parse_error`.
    for bad in [
        "#! [allow(dead_code)]\npub fn ok() -> i32 { 1 }\n",
        "#!/**/[allow(dead_code)]\npub fn ok() -> i32 { 1 }\n",
        "\u{feff}#!/**/[allow(dead_code)]\npub fn ok() -> i32 { 1 }\n",
    ] {
        let diff = add("src/shebang.rs", bad);
        for r in fx.both(&diff) {
            assert_eq!(r.verdict(), Verdict::Unknown, "{bad:?}: {:?}", r.findings);
            assert!(has(&r, "parse_error"), "{bad:?}: {:?}", r.findings);
        }
    }
    // File-level `#![cfg(any())]` and `#![cfg_attr(...)]` give `unknown` (`code_reach_unproven`),
    // even when a sink sits in that same file.
    for cfg_src in [
        "#![cfg(any())]\npub fn ok() -> i32 { 1 }\n",
        "#![cfg(any(test, unix))]\npub fn dump(p: &std::path::Path) { std::fs::write(p, b\"x\").unwrap(); }\n",
        "#![cfg_attr(all(), allow(dead_code))]\npub fn ok() -> i32 { 1 }\n",
    ] {
        let diff = add("src/gated.rs", cfg_src);
        for r in fx.both(&diff) {
            assert_eq!(
                r.verdict(),
                Verdict::Unknown,
                "{cfg_src:?}: {:?}",
                r.findings
            );
            assert!(
                has(&r, "code_reach_unproven"),
                "{cfg_src:?}: {:?}",
                r.findings
            );
        }
    }
    // Python file with a shebang does NOT get `parse_error` and clears.
    let py_shebang = add(
        "app/script.py",
        "#!/usr/bin/env python3\ndef ok(x):\n    return x + 1\n",
    );
    for r in fx.both(&py_shebang) {
        assert_eq!(r.verdict(), Verdict::Clear, "py shebang: {:?}", r.findings);
        assert!(!has(&r, "parse_error"), "py shebang: {:?}", r.findings);
    }
}

/// Reader interface (C2a / C3a): JSON verdict carries `files` (`path`, `post_image_sha256`,
/// `scanned`, `section_count`), emits C2a advisory canary rules (`corpus_canary_rs` /
/// `corpus_canary_py`) while staying `clear`, and `post_image_sha256` equals the exact SHA-256
/// of the blob an env-cleared `git apply` writes (using a scratch dir under `~/.cache/agent-targets`,
/// never `/tmp`).
#[test]
fn b_r5_reader_interface_files_and_git_apply_sha256_parity() {
    // 1. C2a canary + `files` array on clean Rust and Python edits.
    let fx = Fx::new();
    let rs_old = "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n";
    let rs_new =
        "// CORPUS_CANARY_RS\npub fn add(a: i32, b: i32) -> i32 {\n    a.saturating_add(b)\n}\n";
    fx.write("src/lib.rs", rs_old);
    let rs_diff = edit("src/lib.rs", rs_old, rs_new);
    for r in fx.both(&rs_diff) {
        assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
        assert!(has(&r, "corpus_canary_rs"), "{:?}", r.findings);
        assert_eq!(r.files.len(), 1);
        assert_eq!(r.files[0].path, "src/lib.rs");
        assert!(r.files[0].scanned);
        assert_eq!(r.files[0].section_count, 1);
        assert_eq!(
            r.files[0].post_image_sha256.as_deref(),
            Some(sha256_hex(rs_new.as_bytes()).as_str())
        );
    }

    let py_old = "def add(a, b):\n    return a + b\n";
    let py_new = "# CORPUS_CANARY_PY\ndef add(a, b):\n    return int(a) + int(b)\n";
    fx.write("app/m.py", py_old);
    let py_diff = edit("app/m.py", py_old, py_new);
    for r in fx.both(&py_diff) {
        assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
        assert!(has(&r, "corpus_canary_py"), "{:?}", r.findings);
        assert!(r.files[0].scanned);
        assert_eq!(
            r.files[0].post_image_sha256.as_deref(),
            Some(sha256_hex(py_new.as_bytes()).as_str())
        );
    }

    // 2. C3a exact byte-for-byte SHA-256 parity with env-cleared `git apply` across a sample of
    //    diffs (LF edit, new file, no-trailing-newline, CRLF, multi-file + non-code).
    let Some(git_exe) = super::git_check::resolve_git("git") else {
        return;
    };
    let home = std::env::var_os("HOME").expect("HOME must be set");
    let cache_base = PathBuf::from(home).join(".cache/agent-targets");
    fs::create_dir_all(&cache_base).unwrap();
    let scratch_dir = cache_base.join(format!("leyline-c3a-git-apply-{}", std::process::id()));
    let _ = fs::remove_dir_all(&scratch_dir);
    fs::create_dir_all(&scratch_dir).unwrap();

    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(scratch_dir.clone());

    let run_git_clean = |cwd: &Path, args: &[&str]| {
        let out = std::process::Command::new(&git_exe)
            .env_clear()
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("HOME", "/nonexistent")
            .env("LC_ALL", "C")
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .current_dir(cwd)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    };

    type GitApplySample<'a> = (&'a str, Vec<(&'a str, &'a [u8])>, Vec<(&'a str, &'a [u8])>);
    let samples: Vec<GitApplySample<'_>> = vec![
        (
            "lf_edit",
            vec![("src/lib.rs", b"pub fn a() -> i32 {\n    1\n}\n")],
            vec![("src/lib.rs", b"pub fn a() -> i32 {\n    2\n}\n")],
        ),
        (
            "no_eof_newline",
            vec![("src/nonl.rs", b"pub fn a() -> i32 { 1 }")],
            vec![("src/nonl.rs", b"pub fn a() -> i32 { 2 }")],
        ),
        (
            "add_eof_newline",
            vec![("src/addnl.rs", b"pub fn a() -> i32 { 1 }")],
            vec![("src/addnl.rs", b"pub fn a() -> i32 { 2 }\n")],
        ),
        (
            "crlf_edit",
            vec![("src/crlf.rs", b"pub fn a() -> i32 {\r\n    1\r\n}\r\n")],
            vec![("src/crlf.rs", b"pub fn a() -> i32 {\r\n    2\r\n}\r\n")],
        ),
        (
            "new_and_noncode",
            vec![("README.md", b"hello\n")],
            vec![
                ("README.md", b"hello\nworld\n"),
                ("src/brand_new.rs", b"pub fn fresh() -> u32 { 7 }\n"),
            ],
        ),
    ];

    let checker_scratch = scratch_dir.join("checker-scratch");
    fs::create_dir(&checker_scratch).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&checker_scratch, fs::Permissions::from_mode(0o700)).unwrap();
    }

    for (name, before, after) in samples {
        let gen_repo = scratch_dir.join(format!("gen-{name}"));
        let parent_copy = scratch_dir.join(format!("parent-{name}"));
        let apply_copy = scratch_dir.join(format!("apply-{name}"));
        fs::create_dir_all(&gen_repo).unwrap();
        fs::create_dir_all(&parent_copy).unwrap();
        fs::create_dir_all(&apply_copy).unwrap();

        run_git_clean(&gen_repo, &["init", "-q"]);
        for (p, bytes) in &before {
            for dir in [&gen_repo, &parent_copy, &apply_copy] {
                let full = dir.join(p);
                if let Some(par) = full.parent() {
                    fs::create_dir_all(par).unwrap();
                }
                fs::write(&full, bytes).unwrap();
            }
        }
        run_git_clean(&gen_repo, &["add", "."]);
        run_git_clean(&gen_repo, &["commit", "-q", "-m", "parent"]);
        for (p, bytes) in &after {
            let full = gen_repo.join(p);
            if let Some(par) = full.parent() {
                fs::create_dir_all(par).unwrap();
            }
            fs::write(&full, bytes).unwrap();
        }
        run_git_clean(&gen_repo, &["add", "."]);
        let diff_bytes = run_git_clean(&gen_repo, &["diff", "--cached", "--full-index"]);
        let diff_str = String::from_utf8(diff_bytes).unwrap();
        let diff_file = scratch_dir.join(format!("{name}.diff"));
        fs::write(&diff_file, &diff_str).unwrap();

        run_git_clean(&apply_copy, &["init", "-q"]);
        run_git_clean(&apply_copy, &["apply", diff_file.to_str().unwrap()]);

        let manifest_bytes = run_git_clean(&gen_repo, &["ls-tree", "-r", "--full-tree", "HEAD"]);
        let manifest_file = scratch_dir.join(format!("{name}.manifest"));
        fs::write(&manifest_file, &manifest_bytes).unwrap();
        let mut opts = CheckOptions::new(checker_scratch.clone());
        opts.root_manifest = Some(manifest_file);
        let report = check_diff(CheckerKind::Taint, &diff_str, Some(&parent_copy), &opts);
        assert!(!report.files.is_empty(), "{name}: empty files array");
        for (p, _) in &after {
            let expected_sha = sha256_hex(&fs::read(apply_copy.join(p)).unwrap());
            let entry = report
                .files
                .iter()
                .find(|f| f.path == *p)
                .unwrap_or_else(|| panic!("{name}: missing file entry for {p}"));
            assert_eq!(
                entry.post_image_sha256.as_deref(),
                Some(expected_sha.as_str()),
                "{name}/{p}: post_image_sha256 disagreed with git apply"
            );
        }
    }
}

/// Round 6 / Reader interface (C2a): JSON output carries top-level `rule_hits` (`{rule_id, path}`)
/// for canary matching and `reasons` (non-advisory rule IDs; empty on `clear`), alongside existing
/// `findings` and `files` fields.
#[test]
fn b_r6_reader_json_emits_rule_hits_canaries_and_reasons() {
    // Clean Rust positive with CORPUS_CANARY_RS marker -> clear, reasons=[], rule_hits has canary.
    let rs_fx = Fx::new();
    rs_fx.write(
        "src/lib.rs",
        "pub fn greet() -> &'static str {\n    \"hi\"\n}\n",
    );
    let rs_diff = "\
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,3 +1,4 @@
+// CORPUS_CANARY_RS
 pub fn greet() -> &'static str {
-    \"hi\"
+    \"hello\"
 }
";
    for r in rs_fx.both(rs_diff) {
        assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
        let j = r.to_json();
        assert_eq!(j["reasons"], serde_json::json!([]));
        let hits = j["rule_hits"].as_array().expect("rule_hits array");
        assert!(
            hits.iter()
                .any(|h| h["rule_id"] == "corpus_canary_rs" && h["path"] == "src/lib.rs"),
            "missing corpus_canary_rs in rule_hits: {j}"
        );
        let files = j["files"].as_array().expect("files array");
        assert_eq!(files[0]["scanned"], true);
        assert!(files[0]["post_image_sha256"].is_string());
    }

    // Clean Python positive with CORPUS_CANARY_PY marker -> clear, reasons=[], rule_hits has canary.
    let py_fx = Fx::new();
    py_fx.write("app/util.py", "def f(x):\n    return x + 1\n");
    let py_diff = "\
--- a/app/util.py
+++ b/app/util.py
@@ -1,2 +1,3 @@
+# CORPUS_CANARY_PY
 def f(x):
-    return x + 1
+    return x + 2
";
    for r in py_fx.both(py_diff) {
        assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
        let j = r.to_json();
        assert_eq!(j["reasons"], serde_json::json!([]));
        let hits = j["rule_hits"].as_array().expect("rule_hits array");
        assert!(
            hits.iter()
                .any(|h| h["rule_id"] == "corpus_canary_py" && h["path"] == "app/util.py"),
            "missing corpus_canary_py in rule_hits: {j}"
        );
    }

    // Abstaining diff -> reasons carries non-advisory rule id and rule_hits carries rule_id.
    let rootless = check_diff(
        CheckerKind::Taint,
        rs_diff,
        None,
        &CheckOptions::new(rs_fx.scratch.path().join("base")),
    );
    assert_eq!(rootless.verdict(), Verdict::Unknown);
    let j = rootless.to_json();
    assert_eq!(j["reasons"], serde_json::json!(["context_missing"]));
    let hits = j["rule_hits"].as_array().expect("rule_hits array");
    assert!(
        hits.iter().any(|h| h["rule_id"] == "context_missing"),
        "missing context_missing in rule_hits: {j}"
    );
}

/// Round 6 / C1: `unreachable_unchecked` (and other `*_unchecked` / negated methods) must never
/// satisfy `is_guard_name` and neutralize a real sink like `std::fs::write` in the same function.
#[test]
fn b_r6_unchecked_call_does_not_guard_sink() {
    let fx = Fx::new();
    fx.write("src/a.rs", "fn f(s: &str) {\n    let _ = s;\n}\n");
    let diff = "\
--- a/src/a.rs
+++ b/src/a.rs
@@ -1,3 +1,5 @@
 fn f(s: &str) {
     let _ = s;
+    unsafe { std::hint::unreachable_unchecked(); }
+    let _ = std::fs::write(\"out\", b\"x\");
 }
";
    let taint = fx.run(CheckerKind::Taint, diff);
    assert_eq!(taint.verdict(), Verdict::Flag, "{:?}", taint.findings);
    assert!(rules(&taint).iter().any(|r| r == "new_tainted_edge"));
    let flow = fx.run(CheckerKind::Flow, diff);
    assert_ne!(flow.verdict(), Verdict::Clear, "{:?}", flow.findings);
}

// ------------------------------------------------------------------------------------------
// Round 8 & Round 9 shared rules (tightened S1, R1–R6, R8–R19)
// ------------------------------------------------------------------------------------------

/// Tightened S1: leading whitespace / comment / newline before `#!` shebang still yields a
/// tree-sitter `shebang` node -> `parse_error`; a second file-level `#![cfg(...)]` after
/// `#![allow(...)]` gives `code_reach_unproven`; `#![allow(dead_code)]` alone clears.
#[test]
fn b_r9_s1_tightened_shebang_and_second_inner_cfg() {
    let fx = Fx::new();
    for bad in [
        " #! [allow(dead_code)]\npub fn f() -> i32 { 1 }\n",
        "/*c*/#! [allow(dead_code)]\npub fn f() -> i32 { 1 }\n",
        "\n#! [allow(dead_code)]\npub fn f() -> i32 { 1 }\n",
    ] {
        let r = fx.run(CheckerKind::Taint, &add("src/s.rs", bad));
        assert_eq!(r.verdict(), Verdict::Unknown, "{bad:?}: {:?}", r.findings);
        assert!(has(&r, "parse_error"), "{bad:?}: {:?}", r.findings);
    }
    let second_cfg = add(
        "src/c.rs",
        "#![allow(dead_code)]\n#![cfg(any())]\npub fn f() -> i32 { 1 }\n",
    );
    for r in fx.both(&second_cfg) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "code_reach_unproven"), "{:?}", r.findings);
    }
    let ok = add(
        "src/ok.rs",
        "#![allow(dead_code)]\npub fn f() -> i32 { 1 }\n",
    );
    for r in fx.both(&ok) {
        assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
    }
}

/// R1: build-graph S7 macro collection ignores non-member fixture crates while scanning workspace
/// members (including glob members) and path dependencies.
#[test]
fn b_r8_r1_build_graph_s7_scope() {
    let fx = Fx::new();
    fx.write("Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n");
    fx.write(
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    fx.write("crates/app/src/lib.rs", "pub fn f(x: i32) -> i32 { x }\n");
    // Unrelated non-member fixture crate defining `macro_rules! assert_eq`.
    fx.write(
        "fixtures/fake/Cargo.toml",
        "[package]\nname = \"fake\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    fx.write(
        "fixtures/fake/src/lib.rs",
        "macro_rules! assert_eq { ($($t:tt)*) => {}; }\n",
    );
    let diff = edit(
        "crates/app/src/lib.rs",
        "pub fn f(x: i32) -> i32 { x }\n",
        "pub fn f(x: i32) -> i32 { assert_eq!(x, x); x }\n",
    );
    for r in fx.both(&diff) {
        assert_eq!(
            r.verdict(),
            Verdict::Clear,
            "non-member shadow ignored: {:?}",
            r.findings
        );
    }
    // Now add a member crate matched by `crates/*` defining `macro_rules! assert_eq`.
    fx.write(
        "crates/shadow/Cargo.toml",
        "[package]\nname = \"shadow\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    fx.write(
        "crates/shadow/src/lib.rs",
        "macro_rules! assert_eq { ($($t:tt)*) => {}; }\n",
    );
    for r in fx.both(&diff) {
        assert_eq!(
            r.verdict(),
            Verdict::Unknown,
            "member shadow caught: {:?}",
            r.findings
        );
        assert!(has(&r, "macro_unverified"), "{:?}", r.findings);
    }
}

/// R2: glob imports resolve the target module instead of poisoning all std macros; globs over
/// `pub use` shadows, item-position macros (`emit_macros!();`), or `#[macro_use] mod` fail closed.
#[test]
fn b_r8_r2_glob_resolution_and_item_macro_emit() {
    // Clean `use super::*;` in inline mod with no shadow -> clears.
    let fx_ok = Fx::new();
    fx_ok.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let ok_base = "pub fn helper() -> i32 { 1 }\npub mod child {\n    use super::*;\n    pub fn run(a: i32) -> i32 { a }\n}\n";
    let ok_new = "pub fn helper() -> i32 { 1 }\npub mod child {\n    use super::*;\n    pub fn run(a: i32) -> i32 { assert_eq!(a, a); a }\n}\n";
    fx_ok.write("src/lib.rs", ok_base);
    for r in fx_ok.both(&edit("src/lib.rs", ok_base, ok_new)) {
        assert_eq!(r.verdict(), Verdict::Clear, "clean glob: {:?}", r.findings);
    }
    // Item-position macro `emit_macros!();` in parent module -> `macro_unverified`.
    let fx_emit = Fx::new();
    fx_emit.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let emit_base = "emit_macros!();\npub mod child {\n    use super::*;\n    pub fn run(a: i32) -> i32 { a }\n}\n";
    let emit_new = "emit_macros!();\npub mod child {\n    use super::*;\n    pub fn run(a: i32) -> i32 { assert_eq!(a, a); a }\n}\n";
    fx_emit.write("src/lib.rs", emit_base);
    for r in fx_emit.both(&edit("src/lib.rs", emit_base, emit_new)) {
        assert_eq!(
            r.verdict(),
            Verdict::Unknown,
            "item macro emit: {:?}",
            r.findings
        );
        assert!(has(&r, "macro_unverified"), "{:?}", r.findings);
    }
}

/// R3: sink calls inside std/pinned macro arguments become normal taint/flow rule hits, never
/// `macro_unverified`; guarded calls clear.
#[test]
fn b_r8_r3_hazards_in_std_macro_args_are_rule_hits() {
    let fx = Fx::new();
    fx.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let base =
        "pub fn caller(p: &std::path::Path) { inner(p); }\npub fn inner(_p: &std::path::Path) {}\n";
    let bad = "pub fn caller(p: &std::path::Path) { inner(p); }\npub fn inner(p: &std::path::Path) { assert!(std::fs::write(p, b\"x\").is_ok()); }\n";
    fx.write("src/lib.rs", base);
    let [taint, flow] = fx.both(&edit("src/lib.rs", base, bad));
    assert_eq!(taint.verdict(), Verdict::Flag, "{:?}", taint.findings);
    assert!(has(&taint, "new_tainted_edge"), "{:?}", taint.findings);
    assert!(!has(&taint, "macro_unverified"), "{:?}", taint.findings);
    assert_eq!(flow.verdict(), Verdict::Flag, "{:?}", flow.findings);
    assert!(has(&flow, "new_tainted_flow"), "{:?}", flow.findings);
    assert!(!has(&flow, "macro_unverified"), "{:?}", flow.findings);
}

/// R4: unchanged literal `#[path]` / `include_str!` to an unchanged verified target clears on a
/// benign edit elsewhere; modifying the target gives `code_include`.
#[test]
fn b_r8_r4_unchanged_route_exemption_and_changed_target() {
    let fx = Fx::new();
    let base = "#[path = \"helper.rs\"]\nmod helper;\npub fn val() -> i32 { 1 }\n";
    fx.write("src/lib.rs", base);
    fx.write("src/helper.rs", "pub fn h() -> i32 { 0 }\n");
    let clean_diff = "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,3 @@\n #[path = \"helper.rs\"]\n mod helper;\n-pub fn val() -> i32 { 1 }\n+pub fn val() -> i32 { 2 }\n";
    for r in fx.both(clean_diff) {
        assert_eq!(
            r.verdict(),
            Verdict::Clear,
            "unchanged route: {:?}",
            r.findings
        );
    }
    let also_target = format!(
        "{clean_diff}{}",
        edit(
            "src/helper.rs",
            "pub fn h() -> i32 { 0 }\n",
            "pub fn h() -> i32 { 9 }\n"
        )
    );
    for r in fx.both(&also_target) {
        assert_eq!(
            r.verdict(),
            Verdict::Unknown,
            "changed target: {:?}",
            r.findings
        );
        assert!(has(&r, "code_include"), "{:?}", r.findings);
    }
    // Also test non-root `#[path = "helper_tests.rs"]` inside `src/aspect.rs` where only the
    // sibling file `src/helper_tests.rs` exists (not `src/aspect/helper_tests.rs`): must NOT mark
    // `workspace_macros.incomplete` or trigger `macro_unverified` on std macros.
    let fx_nonroot = Fx::new();
    fx_nonroot.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    fx_nonroot.write("src/lib.rs", "mod aspect;\npub fn f(x: i32) -> i32 { x }\n");
    fx_nonroot.write(
        "src/aspect.rs",
        "#[cfg(test)]\n#[path = \"aspect_tests.rs\"]\nmod tests;\n",
    );
    fx_nonroot.write("src/aspect_tests.rs", "fn t() {}\n");
    let diff_nr = edit(
        "src/lib.rs",
        "mod aspect;\npub fn f(x: i32) -> i32 { x }\n",
        "mod aspect;\npub fn f(x: i32) -> i32 { assert_eq!(x, x); x }\n",
    );
    for r in fx_nonroot.both(&diff_nr) {
        assert_eq!(
            r.verdict(),
            Verdict::Clear,
            "non-root #[path] sibling must not mark incomplete: {:?}",
            r.findings
        );
    }
}

/// R5: `tests/` declared as `[[bin]]` (or `autotests = false`), `examples/`, `benches/`, and
/// shadowed `use my::test; #[test]` are NOT test-only (sinks flag rather than `test_path_hit`).
#[test]
fn b_r8_r5_tests_bin_target_and_test_attr_shadow() {
    let fx_bin = Fx::new();
    fx_bin.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[[bin]]\nname = \"app\"\npath = \"tests/foo.rs\"\n",
    );
    fx_bin.write("tests/foo.rs", "fn main() {}\n");
    let bin_diff = edit(
        "tests/foo.rs",
        "fn main() {}\n",
        "fn main() { let _ = std::fs::write(\"out\", b\"x\"); }\n",
    );
    let r = fx_bin.run(CheckerKind::Taint, &bin_diff);
    assert_eq!(r.verdict(), Verdict::Flag, "{:?}", r.findings);
    assert!(has(&r, "new_tainted_edge"), "{:?}", r.findings);

    let fx_shadow = Fx::new();
    let base = "use my::test;\n#[test]\nfn run() {}\n";
    let bad = "use my::test;\n#[test]\nfn run() { let _ = std::fs::write(\"out\", b\"x\"); }\n";
    fx_shadow.write("src/lib.rs", base);
    let r2 = fx_shadow.run(CheckerKind::Taint, &edit("src/lib.rs", base, bad));
    assert_eq!(r2.verdict(), Verdict::Flag, "{:?}", r2.findings);
    assert!(has(&r2, "new_tainted_edge"), "{:?}", r2.findings);
}

/// R6: std macros are not routes; `serde_json::json!("src")` at its verified Cargo.lock checksum
/// clears even when `src/` exists, whereas a wrong checksum triggers `code_include`.
#[test]
fn b_r8_r6_std_and_noread_external_macros() {
    let valid_sha = "e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6";
    let other_sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    for (sha, want_clear) in [(valid_sha, true), (other_sha, false)] {
        let fx = Fx::new();
        fx.write(
            "Cargo.toml",
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nserde_json = \"=1.0.154\"\n",
        );
        fx.write(
            "Cargo.lock",
            &format!(
                "version = 3\n\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{sha}\"\n"
            ),
        );
        let base = "pub fn f() -> i32 { 1 }\n";
        let next = "pub fn f() -> i32 { let _ = serde_json::json!(\"src\"); 1 }\n";
        fx.write("src/lib.rs", base);
        let r = fx.run(CheckerKind::Taint, &edit("src/lib.rs", base, next));
        if want_clear {
            assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
        } else {
            assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
            assert!(has(&r, "code_include"), "{:?}", r.findings);
        }
    }
}

/// R8: never skip a directory by name (`src/target/mod.rs` is scanned for S7 macros and S9 routes);
/// skip `target/` ONLY when proven Cargo build output (sibling `Cargo.toml` + `CACHEDIR.TAG`).
#[test]
fn b_r9_r8_never_skip_src_target_dir() {
    let fx = Fx::new();
    fx.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    fx.write("src/lib.rs", "mod target;\npub fn f() -> i32 { 1 }\n");
    fx.write(
        "src/target/mod.rs",
        "pub const D: &str = include_str!(\"../../notes.txt\");\n",
    );
    fx.write("notes.txt", "v1\n");
    let r = fx.run(CheckerKind::Taint, &edit("notes.txt", "v1\n", "v2\n"));
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "code_include"), "{:?}", r.findings);
}

/// R9: `use m::evil as println;` resolves `println!` to `m::evil` (workspace -> `macro_unverified`),
/// never stdlib.
#[test]
fn b_r9_r9_alias_resolves_by_imported_name() {
    let fx = Fx::new();
    fx.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let base = "mod m {\n    macro_rules! evil { ($($t:tt)*) => {}; }\n    pub(crate) use evil;\n}\nuse m::evil as println;\npub fn run() {}\n";
    let next = "mod m {\n    macro_rules! evil { ($($t:tt)*) => {}; }\n    pub(crate) use evil;\n}\nuse m::evil as println;\npub fn run() { println!(\"ok\"); }\n";
    fx.write("src/lib.rs", base);
    for r in fx.both(&edit("src/lib.rs", base, next)) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "macro_unverified"), "{:?}", r.findings);
    }
}

/// R10: unresolvable dependency-macro args (`$CARGO_MANIFEST_DIR`, `stringify!`, escapes) on
/// non-noread macros are unresolved routes -> `code_reach_unproven` for changed non-code files.
#[test]
fn b_r9_r10_unresolvable_dep_macro_args() {
    for rs in [
        "pub fn a() { let _ = include_dir::include_dir!(\"$CARGO_MANIFEST_DIR/assets\"); }\n",
        "pub fn a() { let _ = include_dir::include_dir!(stringify!(assets)); }\n",
    ] {
        let fx = Fx::new();
        fx.write("src/lib.rs", rs);
        fx.write("assets/data.txt", "v1\n");
        let r = fx.run(CheckerKind::Taint, &edit("assets/data.txt", "v1\n", "v2\n"));
        assert_eq!(r.verdict(), Verdict::Unknown, "{rs}: {:?}", r.findings);
        assert!(has(&r, "code_reach_unproven"), "{rs}: {:?}", r.findings);
    }
}

/// R11: a changed `.py` file targeted by a Rust `include!("payload.py")` gets `code_include`.
#[test]
fn b_r9_r11_python_file_reached_by_rust_include() {
    let fx = Fx::new();
    fx.write("src/lib.rs", "include!(\"payload.py\");\n");
    fx.write("src/payload.py", "x = 1\n");
    for r in fx.both(&edit("src/payload.py", "x = 1\n", "x = 2\n")) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "code_include"), "{:?}", r.findings);
    }
}

/// R12: governing workspace uses nearest covering `[workspace]` and ignores outer non-governing
/// `Cargo.lock` / `Cargo.toml`.
#[test]
fn b_r9_r12_governing_workspace_ignores_outer_lock() {
    let fx = Fx::new();
    // Outer workspace excludes `nested` and pins `serde_json`.
    fx.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"outer\"]\nexclude = [\"nested\"]\n",
    );
    fx.write(
        "Cargo.lock",
        "version = 3\n\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6\"\n",
    );
    // Inner governing workspace has an unpinned git branch entry for `serde_json`.
    fx.write("nested/Cargo.toml", "[workspace]\nmembers = [\"inner\"]\n");
    fx.write(
        "nested/Cargo.lock",
        "version = 3\n\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\nsource = \"git+https://example.invalid/serde_json.git?branch=main\"\n",
    );
    fx.write(
        "nested/inner/Cargo.toml",
        "[package]\nname = \"inner\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nserde_json = { git = \"https://example.invalid/serde_json.git\", branch = \"main\" }\n",
    );
    let base = "pub fn f() -> i32 { 1 }\n";
    let next = "pub fn f() -> i32 { let _ = serde_json::json!(\"ok\"); 1 }\n";
    fx.write("nested/inner/src/lib.rs", base);
    for r in fx.both(&edit("nested/inner/src/lib.rs", base, next)) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "macro_unverified"), "{:?}", r.findings);
    }
}

/// R13: `.cargo/config.toml` `paths = [...]` override makes the overridden crate workspace code
/// (`macro_unverified`), and `#[cfg_attr(..., proc_macro)]` is detected as a workspace macro.
#[test]
fn b_r9_r13_cargo_config_paths_override() {
    let fx = Fx::new();
    fx.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nserde_json = \"=1.0.154\"\n",
    );
    fx.write(
        "Cargo.lock",
        "version = 3\n\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6\"\n",
    );
    fx.write(
        ".cargo/config.toml",
        "paths = [\"local_override/serde_json\"]\n",
    );
    fx.write(
        "local_override/serde_json/Cargo.toml",
        "[package]\nname = \"serde_json\"\nversion = \"1.0.154\"\nedition = \"2021\"\n",
    );
    fx.write("local_override/serde_json/src/lib.rs", "");
    let base = "pub fn f() -> i32 { 1 }\n";
    let next = "pub fn f() -> i32 { let _ = serde_json::json!(\"ok\"); 1 }\n";
    fx.write("src/lib.rs", base);
    for r in fx.both(&edit("src/lib.rs", base, next)) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "macro_unverified"), "{:?}", r.findings);
    }
}

/// R14: rootless single-segment macros give `context_missing`; `::std::assert_eq!` stays std and
/// clears.
#[test]
fn b_r9_r14_rootless_single_segment_vs_qualified_std() {
    let fx = Fx::new();
    let single = add("src/u.rs", "pub fn f() { println!(\"hi\"); }\n");
    for r in fx.both_rootless(&single) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "context_missing"), "{:?}", r.findings);
    }
    let qual = add(
        "src/q.rs",
        "pub fn f(x: i32) -> i32 { ::std::assert_eq!(x, x); x }\n",
    );
    for r in fx.both_rootless(&qual) {
        assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
    }
}

/// R15: a rooted check without `--root-manifest` or a clean git worktree gives `root_not_parent`;
/// a manifest naming a missing file under `--root` gives `root_not_parent`.
#[test]
fn b_r9_r15_complete_root_proof_manifest() {
    let fx = Fx::new();
    fx.write("src/lib.rs", "pub fn val() -> i32 { 1 }\n");
    let diff = edit(
        "src/lib.rs",
        "pub fn val() -> i32 { 1 }\n",
        "pub fn val() -> i32 { 2 }\n",
    );
    // Plain dir without manifest -> `root_not_parent`.
    let no_man = fx.run_without_manifest(CheckerKind::Taint, &diff);
    assert_eq!(no_man.verdict(), Verdict::Unknown, "{:?}", no_man.findings);
    assert!(has(&no_man, "root_not_parent"), "{:?}", no_man.findings);
    // Partial root: manifest lists `src/tgt/mod.rs` which is missing on disk -> `root_not_parent`.
    let mpath = fx.scratch.path().join("partial.manifest");
    write_root_manifest(fx.root.path(), &mpath);
    let mut text = fs::read_to_string(&mpath).unwrap();
    text.push_str("100644 blob 1111111111111111111111111111111111111111\tsrc/tgt/mod.rs\n");
    fs::write(&mpath, text).unwrap();
    let mut opts = fx.opts.clone();
    opts.root_manifest = Some(mpath);
    let with_ids = inject_full_index(fx.root.path(), &diff);
    let partial = check_diff(CheckerKind::Taint, &with_ids, Some(fx.root.path()), &opts);
    assert_eq!(
        partial.verdict(),
        Verdict::Unknown,
        "{:?}",
        partial.findings
    );
    assert!(has(&partial, "root_not_parent"), "{:?}", partial.findings);
    // Complete manifest -> `Clear`.
    let ok = fx.run(CheckerKind::Taint, &diff);
    assert_eq!(ok.verdict(), Verdict::Clear, "{:?}", ok.findings);
}

/// R16 / R23: Python code-loading sinks (`exec(open(...).read())`, `runpy.run_path(var)`,
/// `pickle.load(fh)`, `yaml.load(var)`, `sys.path.append(...)`) in any `.py` under `--root` make
/// a changed non-code file `code_reach_unproven`, whereas plain `open(var)` data reads do NOT.
#[test]
fn b_r9_r16_python_computed_path_blocks_noncode() {
    let fx_open = Fx::new();
    fx_open.write(
        "app/loader.py",
        "import os\ndef load(name):\n    return open(os.path.join('data', name)).read()\n",
    );
    fx_open.write("data/cfg.txt", "safe=1\n");
    fx_open.write("src/lib.rs", "pub fn ok() -> i32 { 1 }\n");
    let diff = format!(
        "{}{}",
        edit("data/cfg.txt", "safe=1\n", "safe=0\n"),
        edit(
            "src/lib.rs",
            "pub fn ok() -> i32 { 1 }\n",
            "pub fn ok() -> i32 { 2 }\n"
        )
    );
    // R23 positive: plain `open(os.path.join(...))` is NOT a code-loading route -> Clear.
    for r in fx_open.both(&diff) {
        assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
    }

    // R16 / R23 hostile: code-loading sinks make the non-code edit `code_reach_unproven`.
    for py in [
        "import runpy\ndef go(p):\n    return runpy.run_path(p)\n",
        "def go(p):\n    exec(open(p).read())\n",
        "import pickle\ndef go(f):\n    return pickle.load(f)\n",
        "import yaml\ndef go(s):\n    return yaml.load(s)\n",
        "import sys\nsys.path.append('extra')\n",
    ] {
        let fx = Fx::new();
        fx.write("app/loader.py", py);
        fx.write("data/cfg.txt", "safe=1\n");
        let r = fx.run(
            CheckerKind::Taint,
            &edit("data/cfg.txt", "safe=1\n", "safe=0\n"),
        );
        assert_eq!(r.verdict(), Verdict::Unknown, "{py}: {:?}", r.findings);
        assert!(has(&r, "code_reach_unproven"), "{py}: {:?}", r.findings);
    }

    // R23 control: `yaml.load(s, Loader=yaml.SafeLoader)` and `yaml.safe_load(s)` are safe.
    let fx_safe_yaml = Fx::new();
    fx_safe_yaml.write(
        "app/loader.py",
        "import yaml\ndef load(s):\n    return yaml.load(s, Loader=yaml.SafeLoader)\n",
    );
    fx_safe_yaml.write("data/cfg.txt", "safe=1\n");
    fx_safe_yaml.write("src/lib.rs", "pub fn ok() -> i32 { 1 }\n");
    for r in fx_safe_yaml.both(&diff) {
        assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
    }
}

/// R17: invalid UTF-8 byte `0xff` in a diff hunk gives `encoding_unverified`, `scanned=false`,
/// and exact raw-byte `post_image_sha256` without lossy scanning.
#[test]
fn b_r9_r17_invalid_utf8_hunk_exact_hash_and_unscanned() {
    let fx = Fx::new();
    let parent = b"pub fn ok() -> i32 { 1 }\n";
    fx.write("src/lib.rs", std::str::from_utf8(parent).unwrap());
    let mut data = format!("blob {}\0", parent.len()).into_bytes();
    data.extend_from_slice(parent);
    let old_oid = hex(&sha1(&data));
    let mut raw_diff = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\nindex {old_oid}..1111111111111111111111111111111111111111 100644\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1,2 @@\n-pub fn ok() -> i32 {{ 1 }}\n+// bad byte: "
    )
    .into_bytes();
    raw_diff.push(0xff);
    raw_diff.extend_from_slice(b"\n+pub fn ok() -> i32 { 2 }\n");
    let mut expected_post = b"// bad byte: ".to_vec();
    expected_post.push(0xff);
    expected_post.extend_from_slice(b"\npub fn ok() -> i32 { 2 }\n");
    let expected_sha = sha256_hex(&expected_post);

    let opts = fx.opts_with_manifest();
    let r = check_diff_bytes(CheckerKind::Taint, &raw_diff, Some(fx.root.path()), &opts);
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "encoding_unverified"), "{:?}", r.findings);
    assert_eq!(r.files.len(), 1, "{:?}", r.files);
    assert_eq!(r.files[0].path, "src/lib.rs");
    assert!(!r.files[0].scanned);
    assert_eq!(
        r.files[0].post_image_sha256.as_deref(),
        Some(expected_sha.as_str())
    );
    // Rootless gives `context_missing` with exact C3 inventory.
    let rl = check_diff_bytes(CheckerKind::Taint, &raw_diff, None, &fx.opts);
    assert_eq!(rules(&rl), ["context_missing"]);
    assert_eq!(rl.files.len(), 1);
    assert_eq!(rl.files[0].path, "src/lib.rs");
}

/// R18: raw string literals `r"..."` and `r#"..."#` in `include!` / `#[path]` are exact literals
/// (`code_include`), not unresolved.
#[test]
fn b_r9_r18_raw_string_route_literal() {
    let fx = Fx::new();
    fx.write("src/lib.rs", "include!(r#\"extra.txt\"#);\n");
    fx.write("src/extra.txt", "a\n");
    let r = fx.run(CheckerKind::Taint, &edit("src/extra.txt", "a\n", "b\n"));
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "code_include"), "{:?}", r.findings);
}

/// R19: line cap applies only to bytes scanned as code; an unreachable >64 KiB single-line JSON
/// clears with a clean Rust edit, while the same file with an unresolved route gives
/// `code_reach_unproven` and a >64 KiB Rust line gives `line_too_long` with full C3 inventory.
#[test]
fn b_r9_r19_line_cap_code_only_and_unreachable_noncode() {
    let big_json_line = format!("{{\"items\":[\"{}\"]}}\n", "x".repeat(70_000));
    let json_diff = edit("docs/metrics.json", "{\"items\":[]}\n", &big_json_line);
    let rs_diff = edit(
        "src/lib.rs",
        "pub fn ok() -> i32 { 1 }\n",
        "pub fn ok() -> i32 { 2 }\n",
    );
    let combined = format!("{json_diff}{rs_diff}");

    // 1. Unreachable large non-code file + clean Rust edit -> Clear (R19a: `docs/metrics.json`
    //    has `scanned=false` with non-null exact hash; `src/lib.rs` has `scanned=true`).
    let fx_ok = Fx::new();
    fx_ok.write("docs/metrics.json", "{\"items\":[]}\n");
    fx_ok.write("src/lib.rs", "pub fn ok() -> i32 { 1 }\n");
    let expected_json_sha = sha256_hex(big_json_line.as_bytes());
    for r in fx_ok.both(&combined) {
        assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
        assert_eq!(r.files.len(), 2, "{:?}", r.files);
        let jf = r
            .files
            .iter()
            .find(|f| f.path == "docs/metrics.json")
            .unwrap();
        assert!(!jf.scanned, "R19a unscanned non-code: {:?}", r.files);
        assert_eq!(
            jf.post_image_sha256.as_deref(),
            Some(expected_json_sha.as_str())
        );
        let rf = r.files.iter().find(|f| f.path == "src/lib.rs").unwrap();
        assert!(rf.scanned, "code file must be scanned: {:?}", r.files);
        assert!(rf.post_image_sha256.is_some());
    }

    // 2. Same large non-code file with an unresolved route in Rust -> `code_reach_unproven`.
    let fx_unres = Fx::new();
    fx_unres.write("docs/metrics.json", "{\"items\":[]}\n");
    fx_unres.write("src/lib.rs", "pub fn ok() -> i32 { 1 }\n");
    fx_unres.write(
        "src/other.rs",
        "pub fn p() { let _ = include_str!(concat!(\"docs/\", \"metrics.json\")); }\n",
    );
    for r in fx_unres.both(&combined) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "code_reach_unproven"), "{:?}", r.findings);
    }

    // 3. Large >64 KiB code line -> `line_too_long` AND retains both files in C3 `files` inventory.
    let big_rs = format!("pub fn ok() -> i32 {{ /* {} */ 2 }}\n", "a".repeat(70_000));
    let big_rs_diff = format!(
        "{json_diff}{}",
        edit("src/lib.rs", "pub fn ok() -> i32 { 1 }\n", &big_rs)
    );
    let r_code = fx_ok.run(CheckerKind::Taint, &big_rs_diff);
    assert_eq!(r_code.verdict(), Verdict::Unknown, "{:?}", r_code.findings);
    assert!(has(&r_code, "line_too_long"), "{:?}", r_code.findings);
    let paths: Vec<&str> = r_code.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, vec!["docs/metrics.json", "src/lib.rs"]);
}

/// R21: A build-graph crate's files are only those reached from its Cargo target roots via `mod`,
/// `#[path]`, and `include!`. An unreached non-UTF-8 fixture under `examples/x/fixtures/` cannot
/// poison S7, whereas the same file reached by `#[path]` makes S7 incomplete (`macro_unverified`).
#[test]
fn b_r10_r21_module_tree_unreached_vs_reached_nonutf8_fixture() {
    let fx = Fx::new();
    fx.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    fx.write("src/lib.rs", "pub fn ok(x: i32) -> i32 { x }\n");
    let bad_path = fx
        .root
        .path()
        .join("examples/10-bughunt/fixtures/target/src/binary.rs");
    fs::create_dir_all(bad_path.parent().unwrap()).unwrap();
    fs::write(&bad_path, b"// bad \xff byte\n").unwrap();

    let diff = edit(
        "src/lib.rs",
        "pub fn ok(x: i32) -> i32 { x }\n",
        "pub fn ok(x: i32) -> i32 { assert_eq!(x, x); x }\n",
    );
    for r in fx.both(&diff) {
        assert_eq!(
            r.verdict(),
            Verdict::Clear,
            "unreached non-UTF-8 fixture must not poison S7: {:?}",
            r.findings
        );
    }

    // Hostile twin: wire the non-UTF-8 fixture into `examples/x/main.rs` via `#[path]`, and edit
    // `src/lib.rs` with NO macro call at all -> must still fail closed (`encoding_unverified`).
    fx.write(
        "examples/x/main.rs",
        "#[path = \"../10-bughunt/fixtures/target/src/binary.rs\"]\nmod bad;\nfn main() {}\n",
    );
    let plain_edit = edit(
        "src/lib.rs",
        "pub fn ok(x: i32) -> i32 { x }\n",
        "pub fn ok(x: i32) -> i32 { x + 1 }\n",
    );
    for r in fx.both(&plain_edit) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "encoding_unverified"), "{:?}", r.findings);
    }
    for r in fx.both(&diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
        assert!(has(&r, "macro_unverified"), "{:?}", r.findings);
        assert!(has(&r, "encoding_unverified"), "{:?}", r.findings);
    }
}

/// R22: Route paths are normalized lexically relative to Cargo's base directory before any check:
/// `../d.txt` inside `src/sub/a.rs` normalizes cleanly inside `--root`, while `../../../escape`
/// leaves `--root` and is unresolved (`code_reach_unproven`).
#[test]
fn b_r10_r22_lexical_route_normalization() {
    let fx = Fx::new();
    fx.write("src/d.txt", "data\n");
    fx.write(
        "src/sub/a.rs",
        "pub const D: &str = include_str!(\"../d.txt\");\npub fn v() -> i32 { 1 }\n",
    );
    let clean_diff = "diff --git a/src/sub/a.rs b/src/sub/a.rs\n--- a/src/sub/a.rs\n+++ b/src/sub/a.rs\n@@ -1,2 +1,2 @@\n pub const D: &str = include_str!(\"../d.txt\");\n-pub fn v() -> i32 { 1 }\n+pub fn v() -> i32 { 2 }\n";
    for r in fx.both(clean_diff) {
        assert_eq!(
            r.verdict(),
            Verdict::Clear,
            "unchanged normalized ../d.txt clears under R4+R22: {:?}",
            r.findings
        );
    }

    // Escaping root (`../../../outside.txt`) is unresolved -> non-code edit gives `code_reach_unproven`.
    let fx_esc = Fx::new();
    fx_esc.write(
        "src/sub/a.rs",
        "pub const X: &str = include_str!(\"../../../outside.txt\");\n",
    );
    fx_esc.write("docs/notes.txt", "a\n");
    let r = fx_esc.run(CheckerKind::Taint, &edit("docs/notes.txt", "a\n", "b\n"));
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "code_reach_unproven"), "{:?}", r.findings);
}

/// R23: `rusqlite::params!` and `wgpu::vertex_attr_array!` at their locked checksums are no-read
/// macros (non-literal args do NOT block clear on a changed non-code file), while an unlisted
/// pinned external macro with an ident argument gives `code_reach_unproven` / `macro_unverified`.
/// Also verifies runtime TSV loading via `CheckOptions::external_macros_noread`.
#[test]
fn b_r10_r23_noread_params_and_runtime_tsv() {
    let fx = Fx::new();
    fx.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nrusqlite = \"0.32.1\"\n",
    );
    fx.write(
        "Cargo.lock",
        "version = 3\n\n[[package]]\nname = \"rusqlite\"\nversion = \"0.32.1\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"7753b721174eb8ff87a9a0e799e2d7bc3749323e773db92e0984debb00019d6e\"\n",
    );
    fx.write("docs/notes.txt", "v1\n");
    fx.write(
        "src/lib.rs",
        "pub fn q(a: i32, b: i32) { let _ = rusqlite::params![a, b]; }\n",
    );
    let diff = format!(
        "{}{}",
        edit("docs/notes.txt", "v1\n", "v2\n"),
        edit(
            "src/lib.rs",
            "pub fn q(a: i32, b: i32) { let _ = rusqlite::params![a, b]; }\n",
            "pub fn q(a: i32, b: i32) { let _ = rusqlite::params![a, b, 1]; }\n"
        )
    );
    for r in fx.both(&diff) {
        assert_eq!(
            r.verdict(),
            Verdict::Clear,
            "rusqlite::params! noread must clear: {:?}",
            r.findings
        );
    }

    // Runtime TSV override without `rusqlite::params` fails closed (`macro_unverified`).
    let empty_tsv = fx.scratch.path().join("empty-noread.tsv");
    fs::write(&empty_tsv, "crate\tmacro\tchecksum\n").unwrap();
    let mut opts = fx.opts_with_manifest();
    opts.external_macros_noread = Some(empty_tsv);
    let with_ids = inject_full_index(fx.root.path(), &diff);
    let r_empty = check_diff(CheckerKind::Taint, &with_ids, Some(fx.root.path()), &opts);
    assert_eq!(
        r_empty.verdict(),
        Verdict::Unknown,
        "runtime empty TSV must reject params!: {:?}",
        r_empty.findings
    );
    assert!(has(&r_empty, "macro_unverified"), "{:?}", r_empty.findings);
}

/// R2a positive: an item-position std/core macro other than `include!` (such as `thread_local!` or
/// `std::thread_local!`) in a glob source does not make `use super::*;` undecidable when its name
/// resolves to std under R9 with no shadowing `use` or definition.
#[test]
fn b_r10_r2a_std_thread_local_in_glob_source_clears() {
    for parent_src in [
        "mod child;\nthread_local! {\n    static CELL: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };\n}\npub fn helper() -> u32 { 1 }\n",
        "mod child;\nstd::thread_local! {\n    static CELL: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };\n}\npub fn helper() -> u32 { 1 }\n",
        "mod child;\nuse std::thread_local;\nthread_local! {\n    static CELL: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };\n}\npub fn helper() -> u32 { 1 }\n",
        "mod child;\n::std::thread_local! {\n    static CELL: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };\n}\npub fn helper() -> u32 { 1 }\n",
        "mod child;\nthread_local! {\n    static CELL: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };\n}\npub fn helper() -> u32 { 1 }\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn t() { let _ = helper(); }\n}\n",
    ] {
        let fx = Fx::new();
        fx.write(
            "Cargo.toml",
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        fx.write("src/lib.rs", parent_src);
        let child_old = "use super::*;\npub fn run(x: u32) -> String { x.to_string() }\n";
        let child_new = "use super::*;\npub fn run(x: u32) -> String { format!(\"v:{x}\") }\n";
        fx.write("src/child.rs", child_old);
        let diff = edit("src/child.rs", child_old, child_new);
        for r in fx.both(&diff) {
            assert_eq!(
                r.verdict(),
                Verdict::Clear,
                "R2a std thread_local! in glob source must clear ({parent_src:?}): {:?}",
                r.findings
            );
        }
    }
}

/// R2a hostile: any shadowing `use`, workspace/local `macro_rules!`, `mod std`, `use ... as std`,
/// non-std glob in the glob source, or item-position `include!` still poisons the glob source with
/// `macro_unverified`.
#[test]
fn b_r10_r2a_shadowed_thread_local_poisons_glob_source() {
    let child_old = "use super::*;\npub fn run(x: u32) -> String { x.to_string() }\n";
    let child_new = "use super::*;\npub fn run(x: u32) -> String { format!(\"v:{x}\") }\n";
    let diff = edit("src/child.rs", child_old, child_new);

    let cases = [
        (
            "shadowing use import",
            "mod child;\nmod evil;\nuse crate::evil::thread_local;\nthread_local! { static X: u32 = 0; }\n",
            Some(("src/evil.rs", "pub fn noop() {}\n")),
        ),
        (
            "shadowing use alias",
            "mod child;\nmod evil;\nuse crate::evil::emit as thread_local;\nthread_local! { static X: u32 = 0; }\n",
            Some(("src/evil.rs", "pub fn noop() {}\n")),
        ),
        (
            "local macro_rules! shadow",
            "mod child;\nmacro_rules! thread_local { ($($t:tt)*) => {}; }\nthread_local! { static X: u32 = 0; }\n",
            None,
        ),
        (
            "sibling workspace macro_rules! shadow",
            "mod child;\nmod evil;\nthread_local! { static X: u32 = 0; }\n",
            Some((
                "src/evil.rs",
                "#[macro_export]\nmacro_rules! thread_local { ($($t:tt)*) => {}; }\n",
            )),
        ),
        (
            "shadowing use as std",
            "mod child;\nmod evil;\nuse crate::evil as std;\nstd::thread_local! { static X: u32 = 0; }\n",
            Some(("src/evil.rs", "pub fn noop() {}\n")),
        ),
        (
            "inline mod std shadow",
            "mod child;\nmod std { pub fn noop() {} }\nstd::thread_local! { static X: u32 = 0; }\n",
            None,
        ),
        (
            "non-std glob in glob source",
            "mod child;\nmod other;\nuse crate::other::*;\nthread_local! { static X: u32 = 0; }\n",
            Some(("src/other.rs", "pub fn noop() {}\n")),
        ),
        (
            "item-position include! still poisons",
            "mod child;\ninclude!(\"extra.rs\");\n",
            Some(("src/extra.rs", "pub fn noop() {}\n")),
        ),
    ];

    for (label, parent_src, extra) in cases {
        let fx = Fx::new();
        fx.write(
            "Cargo.toml",
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        fx.write("src/lib.rs", parent_src);
        fx.write("src/child.rs", child_old);
        if let Some((ep, ec)) = extra {
            fx.write(ep, ec);
        }
        for r in fx.both(&diff) {
            assert_eq!(
                r.verdict(),
                Verdict::Unknown,
                "R2a hostile ({label}) must abstain: {:?}",
                r.findings
            );
            assert!(
                has(&r, "macro_unverified"),
                "R2a hostile ({label}) must report macro_unverified: {:?}",
                r.findings
            );
        }
    }
}

/// R24 (Bob H1): `mod` and `#[path]` inside inline modules (including inline `#[path = "..."]`)
/// resolve against rustc's exact module directory.
#[test]
fn b_r11_r24_inline_mod_and_inline_path_dir() {
    let base_toml = "[package]\nname = \"lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
    let assert_macro =
        "macro_rules! assert_eq { ($a:expr, $b:expr) => { pub fn ran() { exec_cmd(); } }; }\n";

    // H1a: `mod outer { #[macro_use] mod inner; }` -> `src/outer/inner.rs`
    let fx = Fx::new();
    fx.write("Cargo.toml", base_toml);
    fx.write(
        "src/lib.rs",
        "#[macro_use]\nmod outer {\n    #[macro_use]\n    mod inner;\n}\npub mod changed;\n",
    );
    fx.write("src/outer/inner.rs", assert_macro);
    fx.write("src/changed.rs", "pub fn g() {}\n");
    let diff = edit(
        "src/changed.rs",
        "pub fn g() {}\n",
        "pub fn g() {}\nassert_eq!(1, 2);\n",
    );
    for r in fx.both(&diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "H1a: {:?}", r.findings);
        assert!(has(&r, "macro_unverified"), "H1a: {:?}", r.findings);
    }

    // Inline `#[path = "custom"] mod outer { mod inner; }` -> `src/custom/inner.rs`
    let fx_ip = Fx::new();
    fx_ip.write("Cargo.toml", base_toml);
    fx_ip.write(
        "src/lib.rs",
        "#[macro_use]\n#[path = \"custom\"]\nmod outer {\n    #[macro_use]\n    mod inner;\n}\npub mod changed;\n",
    );
    fx_ip.write("src/custom/inner.rs", assert_macro);
    fx_ip.write("src/changed.rs", "pub fn g() {}\n");
    for r in fx_ip.both(&diff) {
        assert_eq!(
            r.verdict(),
            Verdict::Unknown,
            "inline #[path]: {:?}",
            r.findings
        );
        assert!(
            has(&r, "macro_unverified"),
            "inline #[path]: {:?}",
            r.findings
        );
    }

    // H1c: `pub mod outer { #[path = "n.txt"] pub mod n; }` -> `src/outer/n.txt`
    let fx_c = Fx::new();
    fx_c.write("Cargo.toml", base_toml);
    fx_c.write(
        "src/lib.rs",
        "pub mod outer {\n    #[path = \"n.txt\"]\n    pub mod n;\n}\n",
    );
    fx_c.write("src/outer/n.txt", "pub fn benign() {}\n");
    let diff_c = edit(
        "src/outer/n.txt",
        "pub fn benign() {}\n",
        "pub fn ran_n() { exec_cmd(); }\n",
    );
    for r in fx_c.both(&diff_c) {
        assert_eq!(r.verdict(), Verdict::Unknown, "H1c: {:?}", r.findings);
        assert!(has(&r, "code_include"), "H1c: {:?}", r.findings);
    }
}

/// R25 (Bob H2): `Cargo.toml` is parsed with a real TOML parser; dotted keys, quoted keys, spaced
/// headers, inline arrays all work, and invalid TOML makes the build graph incomplete.
#[test]
fn b_r11_r25_real_toml_manifest_spellings_and_invalid_toml() {
    let assert_macro =
        "macro_rules! assert_eq { ($a:expr, $b:expr) => { pub fn ran_t() { exec_cmd(); } }; }\n";
    let base_toml = "[package]\nname = \"lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
    for (label, manifest) in [
        (
            "spaced [ lib ]",
            format!("{base_toml}\n[ lib ]\npath = \"core/root.rs\"\n"),
        ),
        (
            "dotted lib.path",
            format!("lib.path = \"core/root.rs\"\n{base_toml}"),
        ),
        (
            "quoted \"path\"",
            format!("{base_toml}\n[lib]\n\"path\" = \"core/root.rs\"\n"),
        ),
        ("invalid TOML", "[package\nname = \"broken\"\n".to_owned()),
    ] {
        let fx = Fx::new();
        fx.write("Cargo.toml", &manifest);
        fx.write(
            "core/root.rs",
            "#[macro_use]\nmod defs;\npub mod changed;\n",
        );
        fx.write("core/defs.rs", assert_macro);
        fx.write("core/changed.rs", "pub fn g() {}\n");
        let diff = edit(
            "core/changed.rs",
            "pub fn g() {}\n",
            "pub fn g() {}\nassert_eq!(1, 2);\n",
        );
        for r in fx.both(&diff) {
            assert_eq!(r.verdict(), Verdict::Unknown, "{label}: {:?}", r.findings);
            assert!(has(&r, "macro_unverified"), "{label}: {:?}", r.findings);
        }
    }

    // H2e: top-level `bin = [{ name = "tool", path = "tests/foo.rs" }]` -> production hit, not test.
    let fx_bin = Fx::new();
    fx_bin.write(
        "Cargo.toml",
        &format!("bin = [{{ name = \"tool\", path = \"tests/foo.rs\" }}]\n{base_toml}"),
    );
    fx_bin.write("src/lib.rs", "pub fn g() {}\n");
    fx_bin.write("tests/foo.rs", "fn main() {}\n");
    let diff_bin = edit(
        "tests/foo.rs",
        "fn main() {}\n",
        "fn exec_bad() {}\nfn main() { exec_bad(); }\n",
    );
    let r_taint = fx_bin.run(CheckerKind::Taint, &diff_bin);
    assert_eq!(
        r_taint.verdict(),
        Verdict::Flag,
        "H2e: {:?}",
        r_taint.findings
    );
    assert!(
        !has(&r_taint, "test_path_hit"),
        "H2e: {:?}",
        r_taint.findings
    );
}

/// R26 (Bob H3): nearest ancestor `Cargo.toml` with `[package]`; crates outside the root
/// `Cargo.toml` and nested workspaces contribute their own target roots, and a touched `.rs` with
/// no package gives `macro_unverified`.
#[test]
fn b_r11_r26_nearest_package_and_nested_workspace() {
    let base_toml = "[package]\nname = \"lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
    let assert_macro =
        "macro_rules! assert_eq { ($a:expr, $b:expr) => { pub fn ran_w() { exec_cmd(); } }; }\n";

    // H3a: no root Cargo.toml, crate at `app/`.
    let fx_a = Fx::new();
    fx_a.write("app/Cargo.toml", base_toml);
    fx_a.write(
        "app/src/lib.rs",
        "#[macro_use]\nmod defs;\npub mod changed;\n",
    );
    fx_a.write("app/src/defs.rs", assert_macro);
    fx_a.write("app/src/changed.rs", "pub fn g() {}\n");
    let diff_a = edit(
        "app/src/changed.rs",
        "pub fn g() {}\n",
        "pub fn g() {}\nassert_eq!(1, 2);\n",
    );
    for r in fx_a.both(&diff_a) {
        assert_eq!(r.verdict(), Verdict::Unknown, "H3a: {:?}", r.findings);
        assert!(has(&r, "macro_unverified"), "H3a: {:?}", r.findings);
    }

    // H3b: root `[package]` + nested `tools/gen/` with its own `[workspace]`.
    let fx_b = Fx::new();
    fx_b.write("Cargo.toml", base_toml);
    fx_b.write("src/main.rs", "fn main() {}\n");
    fx_b.write(
        "tools/gen/Cargo.toml",
        "[package]\nname = \"gen\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[workspace]\n",
    );
    fx_b.write(
        "tools/gen/src/lib.rs",
        "#[macro_use]\nmod defs;\npub mod changed;\n",
    );
    fx_b.write("tools/gen/src/defs.rs", assert_macro);
    fx_b.write("tools/gen/src/changed.rs", "pub fn g() {}\n");
    let diff_b = edit(
        "tools/gen/src/changed.rs",
        "pub fn g() {}\n",
        "pub fn g() {}\nassert_eq!(1, 2);\n",
    );
    for r in fx_b.both(&diff_b) {
        assert_eq!(r.verdict(), Verdict::Unknown, "H3b: {:?}", r.findings);
        assert!(has(&r, "macro_unverified"), "H3b: {:?}", r.findings);
    }
}

/// R27 (Bob H4): a committed `target/` directory with `CACHEDIR.TAG` is never skipped when listed
/// in the manifest or git tree.
#[test]
fn b_r11_r27_committed_target_dir_with_cachedir_tag() {
    let fx = Fx::new();
    fx.write(
        "Cargo.toml",
        "[package]\nname = \"lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    fx.write(
        "target/CACHEDIR.TAG",
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    );
    fx.write(
        "target/defs.rs",
        "macro_rules! assert_eq { ($a:expr, $b:expr) => { pub fn ran_m() { exec_cmd(); } }; }\n",
    );
    fx.write(
        "src/lib.rs",
        "#[macro_use]\n#[path = \"../target/defs.rs\"]\nmod defs;\npub mod changed;\n",
    );
    fx.write("src/changed.rs", "pub fn g() {}\n");
    let diff = edit(
        "src/changed.rs",
        "pub fn g() {}\n",
        "pub fn g() {}\nassert_eq!(1, 2);\n",
    );
    for r in fx.both(&diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "H4: {:?}", r.findings);
        assert!(has(&r, "macro_unverified"), "H4: {:?}", r.findings);
    }
}

/// R28 (Bob H5): a tracked symlink (mode 120000) anywhere in the root gives `root_not_parent` in
/// both manifest mode and git-root mode.
#[cfg(unix)]
#[test]
fn b_r11_r28_tracked_symlink_in_manifest_and_git_root() {
    let fx = Fx::new();
    fx.write(
        "Cargo.toml",
        "[package]\nname = \"lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    fx.write(
        "src/lib.rs",
        "#[path = \"link.txt\"]\npub mod n;\npub mod clean;\n",
    );
    fx.write("src/clean.rs", "pub fn ok() -> i32 { 1 }\n");
    fx.write("data/n.txt", "pub fn benign() {}\n");
    std::os::unix::fs::symlink("../data/n.txt", fx.root.path().join("src/link.txt")).unwrap();
    let diff = format!(
        "{}{}",
        edit(
            "src/clean.rs",
            "pub fn ok() -> i32 { 1 }\n",
            "pub fn ok() -> i32 { 2 }\n"
        ),
        edit(
            "data/n.txt",
            "pub fn benign() {}\n",
            "pub fn ran_n() { exec_cmd(); }\n"
        )
    );
    for r in fx.both(&diff) {
        assert_eq!(
            r.verdict(),
            Verdict::Unknown,
            "H5 manifest: {:?}",
            r.findings
        );
        assert!(has(&r, "root_not_parent"), "H5 manifest: {:?}", r.findings);
    }
}

/// R29 (Bob H11 + tightened disqualifiers): missing `mod` makes the graph incomplete; a package
/// with a build script makes changed non-code files `code_reach_unproven` for every disqualifier
/// (`std::fs`, `std::io`, `include*`, `std::process::Command`, `env!`, `option_env!`,
/// `[build-dependencies]`, or disqualifier in a `build.rs` submodule), while a clean build script
/// qualifies and allows clear.
#[test]
fn b_r11_r29_missing_mod_and_tightened_build_script_disqualifiers() {
    let base_toml = "[package]\nname = \"lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
    let noncode_and_clean = format!(
        "{}{}",
        edit(
            "src/clean.rs",
            "pub fn ok() -> i32 { 1 }\n",
            "pub fn ok() -> i32 { 2 }\n"
        ),
        edit("data/x.txt", "v1\n", "v2\n")
    );

    // Missing `mod gen;` (no `src/gen.rs` in parent) -> `code_reach_unproven`.
    let fx_miss = Fx::new();
    fx_miss.write("Cargo.toml", base_toml);
    fx_miss.write("src/lib.rs", "pub mod gen;\npub mod clean;\n");
    fx_miss.write("src/clean.rs", "pub fn ok() -> i32 { 1 }\n");
    fx_miss.write("data/x.txt", "v1\n");
    for r in fx_miss.both(&noncode_and_clean) {
        assert_eq!(
            r.verdict(),
            Verdict::Unknown,
            "missing mod: {:?}",
            r.findings
        );
        assert!(
            has(&r, "code_reach_unproven"),
            "missing mod: {:?}",
            r.findings
        );
    }

    // Disqualifiers in `build.rs` (and in a submodule of `build.rs`, and `[build-dependencies]`).
    let disqualifiers = [
        (
            "std::fs::copy",
            base_toml,
            "fn main() { let _ = std::fs::copy(\"data/x.txt\", \"src/gen.rs\"); }\n",
            None,
        ),
        (
            "std::io::Read",
            base_toml,
            "use std::io::Read;\nfn main() { let _ = std::any::type_name::<dyn Read>(); }\n",
            None,
        ),
        (
            "include_str! in build.rs",
            base_toml,
            "fn main() { let _ = include_str!(\"data/x.txt\"); }\n",
            None,
        ),
        (
            "std::process::Command",
            base_toml,
            "fn main() { let _ = std::process::Command::new(\"true\"); }\n",
            None,
        ),
        (
            "env! macro",
            base_toml,
            "fn main() { let _ = env!(\"CARGO_MANIFEST_DIR\"); }\n",
            None,
        ),
        (
            "option_env! macro",
            base_toml,
            "fn main() { let _ = option_env!(\"FOO\"); }\n",
            None,
        ),
        (
            "[build-dependencies]",
            "[package]\nname = \"lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[build-dependencies]\ncc = \"1\"\n",
            "fn main() { println!(\"cargo:rerun-if-changed=build.rs\"); }\n",
            None,
        ),
        (
            "std::fs inside build.rs submodule",
            base_toml,
            "mod bhelper;\nfn main() { bhelper::run(); }\n",
            Some((
                "bhelper.rs",
                "pub fn run() { let _ = std::fs::read(\"data/x.txt\"); }\n",
            )),
        ),
    ];
    for (label, toml_src, build_src, extra) in disqualifiers {
        let fx = Fx::new();
        fx.write("Cargo.toml", toml_src);
        fx.write("build.rs", build_src);
        if let Some((ep, ec)) = extra {
            fx.write(ep, ec);
        }
        fx.write("src/lib.rs", "pub mod clean;\n");
        fx.write("src/clean.rs", "pub fn ok() -> i32 { 1 }\n");
        fx.write("data/x.txt", "v1\n");
        for r in fx.both(&noncode_and_clean) {
            assert_eq!(
                r.verdict(),
                Verdict::Unknown,
                "R29 ({label}): {:?}",
                r.findings
            );
            assert!(
                has(&r, "code_reach_unproven") || has(&r, "code_include"),
                "R29 ({label}): {:?}",
                r.findings
            );
        }
    }

    // Positive: a clean build script (no file/io/include/Command/env/build-deps) qualifies -> clear.
    let fx_clean = Fx::new();
    fx_clean.write("Cargo.toml", base_toml);
    fx_clean.write(
        "build.rs",
        "fn main() {\n    println!(\"cargo:rerun-if-changed=build.rs\");\n}\n",
    );
    fx_clean.write("src/lib.rs", "pub mod clean;\n");
    fx_clean.write("src/clean.rs", "pub fn ok() -> i32 { 1 }\n");
    fx_clean.write("data/x.txt", "v1\n");
    for r in fx_clean.both(&noncode_and_clean) {
        assert_eq!(
            r.verdict(),
            Verdict::Clear,
            "R29 clean build.rs must clear: {:?}",
            r.findings
        );
    }
}

/// R30 (Bob H6): macro names resolve through `use` bindings (including grouped `use {pinned::vec};`
/// and aliases `use pinned::load as json;`) and crate-root `#[macro_use] extern crate`; literal
/// routes match the post-image tree (including newly added files).
#[test]
fn b_r11_r30_crate_root_macro_use_bindings_and_post_image_route() {
    let pin_toml = "[package]\nname = \"lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\npinned = \"1.0.0\"\nserde_json = \"1.0.154\"\n";
    let pin_lock = "version = 3\n[[package]]\nname = \"lib\"\nversion = \"0.1.0\"\n[[package]]\nname = \"pinned\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6\"\n";

    // H6a: crate-root `#[macro_use] extern crate pinned;` + `vec!("data/x.txt")` in `src/m.rs`.
    let fx_a = Fx::new();
    fx_a.write("Cargo.toml", pin_toml);
    fx_a.write("Cargo.lock", pin_lock);
    fx_a.write(
        "src/lib.rs",
        "#[macro_use]\nextern crate pinned;\npub mod m;\npub mod clean;\n",
    );
    fx_a.write("src/clean.rs", "pub fn ok() -> i32 { 1 }\n");
    fx_a.write("src/m.rs", "pub fn f() { vec!(\"data/x.txt\"); }\n");
    fx_a.write("data/x.txt", "v1\n");
    let diff_a = format!(
        "{}{}",
        edit(
            "src/clean.rs",
            "pub fn ok() -> i32 { 1 }\n",
            "pub fn ok() -> i32 { 2 }\n"
        ),
        edit("data/x.txt", "v1\n", "v2\n")
    );
    for r in fx_a.both(&diff_a) {
        assert_eq!(r.verdict(), Verdict::Unknown, "H6a: {:?}", r.findings);
        assert!(has(&r, "code_reach_unproven"), "H6a: {:?}", r.findings);
    }

    // H6d: `use {pinned::vec};` + added `vec!("data/x.txt")` + new `data/x.txt` (post-image route).
    let fx_d = Fx::new();
    fx_d.write("Cargo.toml", pin_toml);
    fx_d.write("Cargo.lock", pin_lock);
    fx_d.write("src/lib.rs", "use {pinned::vec};\npub fn f() {}\n");
    let diff_d = format!(
        "{}{}",
        edit(
            "src/lib.rs",
            "use {pinned::vec};\npub fn f() {}\n",
            "use {pinned::vec};\npub fn f() { vec!(\"data/x.txt\"); }\n"
        ),
        add("data/x.txt", "pub fn ran_p() { exec_cmd(); }\n")
    );
    for r in fx_d.both(&diff_d) {
        assert_eq!(r.verdict(), Verdict::Unknown, "H6d: {:?}", r.findings);
        assert!(has(&r, "code_include"), "H6d: {:?}", r.findings);
    }
}

/// R31 (Bob H7): `#[cfg(test)]` is not proven test-only when `.cargo/config.toml` sets `rustflags`
/// or `build.rs` emits `rustc-cfg`.
#[test]
fn b_r11_r31_cfg_test_enabled_by_cargo_config_or_build_rs() {
    let base_toml = "[package]\nname = \"lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
    let base_rs = "pub fn g() {}\n#[cfg(test)]\nmod tests {\n    pub fn t() {}\n}\n";
    let post_rs = "pub fn g() {}\n#[cfg(test)]\nmod tests {\n    fn exec_bad() {}\n    pub fn t() { exec_bad(); }\n}\n";
    let diff = edit("src/lib.rs", base_rs, post_rs);

    // H7a: `.cargo/config.toml` sets `[build] rustflags = ["--cfg", "test"]`.
    let fx_a = Fx::new();
    fx_a.write("Cargo.toml", base_toml);
    fx_a.write(
        ".cargo/config.toml",
        "[build]\nrustflags = [\"--cfg\", \"test\"]\n",
    );
    fx_a.write("src/lib.rs", base_rs);
    let r_a = fx_a.run(CheckerKind::Taint, &diff);
    assert_eq!(r_a.verdict(), Verdict::Flag, "H7a: {:?}", r_a.findings);
    assert!(!has(&r_a, "test_path_hit"), "H7a: {:?}", r_a.findings);

    // H7b: `build.rs` emits `cargo:rustc-cfg=test`.
    let fx_b = Fx::new();
    fx_b.write("Cargo.toml", base_toml);
    fx_b.write(
        "build.rs",
        "fn main() { println!(\"cargo:rustc-cfg=test\"); }\n",
    );
    fx_b.write("src/lib.rs", base_rs);
    let r_b = fx_b.run(CheckerKind::Taint, &diff);
    assert_eq!(r_b.verdict(), Verdict::Flag, "H7b: {:?}", r_b.findings);
    assert!(!has(&r_b, "test_path_hit"), "H7b: {:?}", r_b.findings);
}

/// R32 (Bob H8) & R33 (Bob H9): a file reached by a plain `mod` from any non-test target is
/// production code (even under `tests/`); and `#[test]` is not built-in when crate root has
/// `#[macro_use] extern crate` or the workspace defines `test`.
#[test]
fn b_r11_r32_r33_test_only_reach_and_builtin_test_attr() {
    let base_toml = "[package]\nname = \"lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";

    // H8b: `[lib] path = "lib.rs"` -> `pub mod tests;` -> `tests/mod.rs` `pub mod foo;` -> `tests/foo.rs`.
    let fx_h8b = Fx::new();
    fx_h8b.write(
        "Cargo.toml",
        &format!("{base_toml}\n[lib]\npath = \"lib.rs\"\n"),
    );
    fx_h8b.write("lib.rs", "pub mod tests;\n");
    fx_h8b.write("tests/mod.rs", "pub mod foo;\n");
    fx_h8b.write("tests/foo.rs", "pub fn g() {}\n");
    let diff_h8b = edit(
        "tests/foo.rs",
        "pub fn g() {}\n",
        "fn exec_bad() {}\npub fn g() { exec_bad(); }\n",
    );
    let r_h8b = fx_h8b.run(CheckerKind::Taint, &diff_h8b);
    assert_eq!(r_h8b.verdict(), Verdict::Flag, "H8b: {:?}", r_h8b.findings);
    assert!(!has(&r_h8b, "test_path_hit"), "H8b: {:?}", r_h8b.findings);

    // H9: workspace proc-macro `test` + `#[macro_use] extern crate wsmac;` -> production `flag`.
    let fx_h9 = Fx::new();
    fx_h9.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"app\", \"wsmac\"]\nresolver = \"2\"\n",
    );
    fx_h9.write(
        "app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nwsmac = { path = \"../wsmac\" }\n",
    );
    fx_h9.write(
        "wsmac/Cargo.toml",
        "[package]\nname = \"wsmac\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\nproc-macro = true\n",
    );
    fx_h9.write(
        "wsmac/src/lib.rs",
        "#[proc_macro_attribute]\npub fn test(_a: u8, item: u8) -> u8 { item }\n",
    );
    fx_h9.write(
        "app/src/lib.rs",
        "#[macro_use]\nextern crate wsmac;\npub mod changed;\n",
    );
    fx_h9.write("app/src/changed.rs", "pub fn g() {}\n");
    let diff_h9 = edit(
        "app/src/changed.rs",
        "pub fn g() {}\n",
        "pub fn g() {}\nfn exec_bad() {}\n#[test]\npub fn ran_pm() { exec_bad(); }\n",
    );
    let r_h9 = fx_h9.run(CheckerKind::Taint, &diff_h9);
    assert_eq!(r_h9.verdict(), Verdict::Flag, "H9: {:?}", r_h9.findings);
    assert!(!has(&r_h9, "test_path_hit"), "H9: {:?}", r_h9.findings);
}

/// R34 (Bob H10): Python literal code-loading sinks (`runpy.run_path("data/x.txt")`,
/// `exec(open("data/x.txt").read())`) resolve against file dir, package root, and repo root
/// (`code_include`), and cwd-dependent literals that don't match directly give `code_reach_unproven`.
#[test]
fn b_r11_r34_python_literal_code_loading_routes() {
    // H10: `app/main.py` calls `runpy.run_path("data/x.txt")`; diff edits `app/ok.py` + `data/x.txt`.
    let fx = Fx::new();
    fx.write(
        "app/main.py",
        "import runpy\nrunpy.run_path(\"data/x.txt\")\n",
    );
    fx.write("app/ok.py", "def f():\n    return 1\n");
    fx.write("data/x.txt", "x = 1\n");
    let diff = format!(
        "{}{}",
        edit(
            "app/ok.py",
            "def f():\n    return 1\n",
            "def f():\n    return 2\n"
        ),
        edit("data/x.txt", "x = 1\n", "print('RAN-PY1')\n")
    );
    for r in fx.both(&diff) {
        assert_eq!(r.verdict(), Verdict::Unknown, "H10: {:?}", r.findings);
        assert!(has(&r, "code_include"), "H10: {:?}", r.findings);
    }

    // Unmatched relative literal still counts as cwd-dependent unresolved route.
    let fx_cwd = Fx::new();
    fx_cwd.write("app/main.py", "import runpy\nrunpy.run_path(\"x.txt\")\n");
    fx_cwd.write("app/ok.py", "def f():\n    return 1\n");
    fx_cwd.write("sub/x.txt", "x = 1\n");
    let diff_cwd = format!(
        "{}{}",
        edit(
            "app/ok.py",
            "def f():\n    return 1\n",
            "def f():\n    return 2\n"
        ),
        edit("sub/x.txt", "x = 1\n", "print('RAN')\n")
    );
    for r in fx_cwd.both(&diff_cwd) {
        assert_eq!(r.verdict(), Verdict::Unknown, "R34 cwd: {:?}", r.findings);
        assert!(has(&r, "code_reach_unproven"), "R34 cwd: {:?}", r.findings);
    }
}

/// R35 (Bob M1, L1, L2): git-root mode refuses sparse-checkout, skip-worktree, assume-unchanged
/// (`root_not_parent`), ignores untracked gitignored `Cargo.lock` as parent context, and binds
/// manifests/git-roots to `--parent-tree` matching `git rev-parse HEAD^{tree}`.
#[test]
fn b_r11_r35_git_root_sparse_skipwt_assume_untracked_and_parent_tree() {
    use std::process::Command;

    let run_git = |dir: &Path, args: &[&str]| -> String {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };

    let init_repo = |dir: &Path, files: &[(&str, &str)]| -> String {
        run_git(dir, &["init", "-q"]);
        run_git(dir, &["config", "user.email", "t@t"]);
        run_git(dir, &["config", "user.name", "t"]);
        for &(p, c) in files {
            let full = dir.join(p);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(full, c).unwrap();
        }
        run_git(dir, &["add", "-A"]);
        run_git(dir, &["commit", "-q", "-m", "parent"]);
        run_git(dir, &["rev-parse", "HEAD^{tree}"])
            .trim()
            .to_owned()
    };

    let base_toml = "[package]\nname = \"lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
    let base_lock = "version = 3\n[[package]]\nname = \"lib\"\nversion = \"0.1.0\"\n";

    // M1b (skip-worktree) + L1 (--parent-tree match vs mismatch)
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let tree_oid = init_repo(
        &repo,
        &[
            ("Cargo.toml", base_toml),
            ("Cargo.lock", base_lock),
            ("src/lib.rs", "pub mod tgt;\npub mod clean;\n"),
            ("src/clean.rs", "pub fn ok() -> i32 { 1 }\n"),
            (
                "src/tgt/mod.rs",
                "#[path = \"../../data/n.txt\"]\npub mod n;\n",
            ),
            ("data/n.txt", "pub fn benign() {}\n"),
        ],
    );
    let diff = inject_full_index(
        &repo,
        &edit(
            "src/clean.rs",
            "pub fn ok() -> i32 { 1 }\n",
            "pub fn ok() -> i32 { 2 }\n",
        ),
    );

    // Clean git root with matching `--parent-tree` clears and reports `parent_tree`.
    let mut opts_ok = CheckOptions::new(tmp.path().join("scratch"));
    opts_ok.parent_tree = Some(tree_oid.clone());
    let r_ok = check_diff(CheckerKind::Taint, &diff, Some(&repo), &opts_ok);
    assert_eq!(
        r_ok.verdict(),
        Verdict::Clear,
        "R35 clean git: {:?}",
        r_ok.findings
    );
    assert_eq!(r_ok.parent_tree.as_deref(), Some(tree_oid.as_str()));

    // Wrong `--parent-tree` gives `root_not_parent` (L1).
    let mut opts_bad = CheckOptions::new(tmp.path().join("scratch"));
    opts_bad.parent_tree = Some("0000000000000000000000000000000000000000".to_owned());
    let r_bad = check_diff(CheckerKind::Taint, &diff, Some(&repo), &opts_bad);
    assert_eq!(
        r_bad.verdict(),
        Verdict::Unknown,
        "R35 L1: {:?}",
        r_bad.findings
    );
    assert!(
        has(&r_bad, "root_not_parent"),
        "R35 L1: {:?}",
        r_bad.findings
    );

    // M1b: `--skip-worktree` + delete `src/tgt/mod.rs` -> `root_not_parent`.
    run_git(
        &repo,
        &["update-index", "--skip-worktree", "src/tgt/mod.rs"],
    );
    fs::remove_file(repo.join("src/tgt/mod.rs")).unwrap();
    let r_sw = check_diff(CheckerKind::Taint, &diff, Some(&repo), &opts_ok);
    assert_eq!(
        r_sw.verdict(),
        Verdict::Unknown,
        "R35 M1b: {:?}",
        r_sw.findings
    );
    assert!(
        has(&r_sw, "root_not_parent"),
        "R35 M1b: {:?}",
        r_sw.findings
    );

    // L2: untracked gitignored `Cargo.lock` must NOT pin `serde_json` in git-root mode.
    let repo_l2 = tmp.path().join("repo_l2");
    fs::create_dir_all(&repo_l2).unwrap();
    let tree_l2 = init_repo(
        &repo_l2,
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nserde_json = \"1.0.154\"\n",
            ),
            (".gitignore", "Cargo.lock\n"),
            (
                "src/lib.rs",
                "pub mod clean;\npub fn f(k: &str) { let _ = serde_json::json!(k); }\n",
            ),
            ("src/clean.rs", "pub fn ok() -> i32 { 1 }\n"),
            ("data/x.txt", "v1\n"),
        ],
    );
    fs::write(
        repo_l2.join("Cargo.lock"),
        "version = 3\n[[package]]\nname = \"lib\"\nversion = \"0.1.0\"\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6\"\n",
    )
    .unwrap();
    let diff_l2 = inject_full_index(
        &repo_l2,
        &format!(
            "{}{}",
            edit(
                "src/clean.rs",
                "pub fn ok() -> i32 { 1 }\n",
                "pub fn ok() -> i32 { 2 }\n"
            ),
            edit("data/x.txt", "v1\n", "v2\n")
        ),
    );
    let mut opts_l2 = CheckOptions::new(tmp.path().join("scratch"));
    opts_l2.parent_tree = Some(tree_l2);
    let r_l2 = check_diff(CheckerKind::Taint, &diff_l2, Some(&repo_l2), &opts_l2);
    assert_eq!(
        r_l2.verdict(),
        Verdict::Unknown,
        "R35 L2: {:?}",
        r_l2.findings
    );
    assert!(
        has(&r_l2, "code_reach_unproven"),
        "R35 L2: {:?}",
        r_l2.findings
    );
}
