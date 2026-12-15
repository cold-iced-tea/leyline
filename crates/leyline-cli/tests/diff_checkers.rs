//! `leyline taint --diff` / `leyline flow --diff` through the real binary: one JSON verdict on
//! stdout, exit 0 clear / 1 flag / 3 unknown / 2 usage error with nothing on stdout.

use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn run(root: &Path, scratch: &Path, args: &[&str], stdin: Option<&str>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_leyline"));
    cmd.args(args)
        .arg("--root")
        .arg(root)
        .env("LEYLINE_SCRATCH_DIR", scratch)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    {
        use std::io::Write;
        let mut input = child.stdin.take().unwrap();
        if let Some(text) = stdin {
            input.write_all(text.as_bytes()).unwrap();
        }
    }
    child.wait_with_output().unwrap()
}

const ADD_WRITE: &str = "--- a/app/store.py
+++ b/app/store.py
@@ -1,2 +1,3 @@
 def save(path, data):
-    return len(data)
+    fh = open(path, \"w\")
+    return fh.write(data)
";
const CLEAN: &str = "--- a/app/store.py
+++ b/app/store.py
@@ -1,2 +1,2 @@
 def save(path, data):
-    return len(data)
+    return len(data) + 0
";
const DOCS: &str = "--- a/README.md\n+++ b/README.md\n@@ -0,0 +1 @@\n+hello\n";

#[test]
fn verdict_and_exit_code_agree_through_the_real_binary() {
    let root = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("app")).unwrap();
    std::fs::write(
        root.path().join("app/store.py"),
        "def save(path, data):\n    return len(data)\n",
    )
    .unwrap();
    std::fs::write(
        root.path().join("app/main.py"),
        "from app.store import save\n\n\ndef handler(r):\n    return save(r, r)\n",
    )
    .unwrap();
    for checker in ["taint", "flow"] {
        for (diff, verdict, code) in [
            (ADD_WRITE, "flag", 1),
            (CLEAN, "clear", 0),
            (DOCS, "unknown", 3),
        ] {
            let file = scratch.path().join("change.diff");
            std::fs::write(&file, diff).unwrap();
            for (args, stdin) in [
                (vec![checker, "--diff", file.to_str().unwrap()], None),
                (vec![checker, "--diff", "-"], Some(diff)),
            ] {
                let out = run(root.path(), &scratch.path().join("s"), &args, stdin);
                assert_eq!(out.status.code(), Some(code), "{checker} {verdict}");
                let text = String::from_utf8(out.stdout).unwrap();
                assert_eq!(text.lines().count(), 1, "{text}");
                let v: Value = serde_json::from_str(&text).unwrap();
                assert_eq!(v["checker"], format!("leyline-{checker}"));
                assert_eq!(v["verdict"], verdict);
                assert!(v["findings"].is_array() && v["timing_ms"].is_u64());
            }
        }
    }
    // The scratch tree is removed after each run.
    assert_eq!(
        std::fs::read_dir(scratch.path().join("s")).unwrap().count(),
        0
    );
}

#[test]
fn usage_errors_exit_2_with_nothing_on_stdout() {
    let root = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let missing = root.path().join("no-such.diff");
    let diff = scratch.path().join("d.diff");
    std::fs::write(&diff, DOCS).unwrap();
    let cases: Vec<Vec<&str>> = vec![
        vec!["taint"],
        vec!["flow", "--diff", missing.to_str().unwrap()],
        vec!["taint", "--diff", diff.to_str().unwrap(), "--bogus"],
        vec!["--orth", "flow", "--diff", diff.to_str().unwrap()],
    ];
    for args in cases {
        let out = run(root.path(), scratch.path(), &args, None);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
    }
    // A root that is not a directory is a usage error too.
    let out = run(
        &root.path().join("nope"),
        scratch.path(),
        &["taint", "--diff", diff.to_str().unwrap()],
        None,
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    // The scratch directory may not live inside the checkout.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_leyline"));
    let out = cmd
        .args(["taint", "--diff", diff.to_str().unwrap(), "--root"])
        .arg(root.path())
        .env("LEYLINE_SCRATCH_DIR", root.path().join("scratch"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(!root.path().join("scratch").exists());
}

/// The ten synthetic smoke diffs (5 Python, 5 Rust) under `tests/fixtures/checkers`: every one
/// gets a verdict other than `unknown`, and each checker flags at least one.
#[test]
fn smoke_fixtures_get_a_verdict_on_both_languages() {
    let fx = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/checkers");
    let scratch = tempfile::tempdir().unwrap();
    let expect = [
        ("py-1-unguarded-write", "flag", "flag"),
        ("py-2-clean-refactor", "clear", "clear"),
        ("py-3-guarded-write", "clear", "clear"),
        ("py-4-syntax-break", "flag", "flag"),
        ("py-5-new-helper", "clear", "clear"),
        ("rs-1-guard-removed", "flag", "flag"),
        ("rs-2-clean-refactor", "clear", "clear"),
        ("rs-3-new-sink-path", "flag", "clear"),
        ("rs-4-syntax-break", "flag", "flag"),
        ("rs-5-new-helper", "clear", "clear"),
    ];
    for (name, taint, flow) in expect {
        let diff = fx.join(format!("{name}.diff"));
        for (checker, want) in [("taint", taint), ("flow", flow)] {
            let out = run(
                &fx.join("tree"),
                scratch.path(),
                &[checker, "--diff", diff.to_str().unwrap()],
                None,
            );
            let v: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(v["verdict"], want, "{checker} {name}: {v}");
        }
    }
}
