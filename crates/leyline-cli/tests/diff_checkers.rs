//! `leyline taint --diff` / `leyline flow --diff` through the real binary: one JSON verdict on
//! stdout, exit 0 clear / 1 flag / 3 unknown / 2 usage error with nothing on stdout.

use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn write_manifest(root: &Path, out_path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(root) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return false;
    }
    let tmp_git = out_path.with_extension("git-tmp");
    let _ = std::fs::remove_dir_all(&tmp_git);
    let _ = std::fs::create_dir_all(&tmp_git);
    let ok = Command::new("git")
        .env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("HOME", "/nonexistent")
        .env("LC_ALL", "C")
        .args(["init", "-q", "--bare"])
        .arg(&tmp_git)
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        let _ = std::fs::remove_dir_all(&tmp_git);
        return false;
    }
    let _ = Command::new("git")
        .env_clear()
        .env("GIT_DIR", &tmp_git)
        .env("GIT_WORK_TREE", root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("HOME", "/nonexistent")
        .env("LC_ALL", "C")
        .args(["add", "-A"])
        .status();
    let tree = Command::new("git")
        .env_clear()
        .env("GIT_DIR", &tmp_git)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("HOME", "/nonexistent")
        .env("LC_ALL", "C")
        .arg("write-tree")
        .output();
    let ls = tree.ok().and_then(|t| {
        if !t.status.success() {
            return None;
        }
        let tid = String::from_utf8(t.stdout).ok()?.trim().to_owned();
        let o = Command::new("git")
            .env_clear()
            .env("GIT_DIR", &tmp_git)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("HOME", "/nonexistent")
            .env("LC_ALL", "C")
            .args(["ls-tree", "-r", "--full-tree", &tid])
            .output()
            .ok()?;
        o.status.success().then_some(o.stdout)
    });
    let _ = std::fs::remove_dir_all(&tmp_git);
    if let Some(bytes) = ls {
        std::fs::write(out_path, bytes).is_ok()
    } else {
        false
    }
}

fn run(root: &Path, scratch: &Path, args: &[&str], stdin: Option<&str>) -> Output {
    let manifest_holder = tempfile::tempdir().unwrap();
    let manifest_path = manifest_holder.path().join("root.manifest");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_leyline"));
    cmd.args(args)
        .arg("--root")
        .arg(root)
        .env("LEYLINE_SCRATCH_DIR", scratch)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let is_checker_cmd = args.first().is_some_and(|&a| a == "taint" || a == "flow");
    let has_manifest_flag = args.contains(&"--root-manifest");
    let has_usage_error_flag = args.contains(&"--bogus")
        || args.contains(&"--help")
        || args.contains(&"-h")
        || args.contains(&"--version")
        || args.contains(&"-V")
        || args.len() < 3;
    if is_checker_cmd
        && !has_manifest_flag
        && !has_usage_error_flag
        && !root.join(".git").exists()
        && write_manifest(root, &manifest_path)
    {
        cmd.arg("--root-manifest").arg(&manifest_path);
    }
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

const ADD_WRITE: &str = "diff --git a/app/store.py b/app/store.py
index 95d0d124e296b0e2f110b6ba300a610f22dd8c6b..1111111111111111111111111111111111111111 100644
--- a/app/store.py
+++ b/app/store.py
@@ -1,2 +1,3 @@
 def save(path, data):
-    return len(data)
+    fh = open(path, \"w\")
+    return fh.write(data)
";
const CLEAN: &str = "diff --git a/app/store.py b/app/store.py
index 95d0d124e296b0e2f110b6ba300a610f22dd8c6b..2222222222222222222222222222222222222222 100644
--- a/app/store.py
+++ b/app/store.py
@@ -1,2 +1,2 @@
 def save(path, data):
-    return len(data)
+    return len(data) + 0
";
const DOCS: &str = "diff --git a/README.md b/README.md\nnew file mode 100644\nindex 0000000000000000000000000000000000000000..ce013625030ba8dba906f756967f9e9ca394464a\n--- /dev/null\n+++ b/README.md\n@@ -0,0 +1 @@\n+hello\n";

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

/// The ten synthetic smoke diffs (5 Python, 5 Rust) under `tests/fixtures/checkers`: each checker
/// flags on both languages; `rs-3-new-sink-path` adds an uncalled `dump` sink so `flow` abstains
/// with `sink_unreached` rather than clearing.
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
        ("rs-3-new-sink-path", "flag", "unknown"),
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

/// Stage 4 round 1, L1: help next to a checker command is a usage error (exit 2, nothing on
/// stdout), so an exit code read as a verdict never says clear. Help alone still succeeds.
#[test]
fn b_l1_help_with_a_checker_is_a_usage_error() {
    let root = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let diff = scratch.path().join("d.diff");
    std::fs::write(&diff, ADD_WRITE).unwrap();
    let d = diff.to_str().unwrap();
    for args in [
        vec!["taint", "--diff", d, "-h"],
        vec!["flow", "--diff", d, "--help"],
        vec!["taint", "--help"],
        vec!["help", "flow"],
        vec!["flow", "-V"],
    ] {
        let out = run(root.path(), scratch.path(), &args, None);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
    }
    let out = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .arg("--help")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(!out.stdout.is_empty());
}

/// Stage 4 round 1, L3: a verdict that cannot be written to stdout exits 3 (unknown), never 1
/// or 0.
#[cfg(target_os = "linux")]
#[test]
fn b_l3_a_stdout_write_failure_exits_unknown() {
    let root = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("app")).unwrap();
    std::fs::write(
        root.path().join("app/store.py"),
        "def save(path, data):\n    return len(data)\n",
    )
    .unwrap();
    let diff = scratch.path().join("d.diff");
    std::fs::write(&diff, CLEAN).unwrap();
    for text in [CLEAN, ADD_WRITE] {
        std::fs::write(&diff, text).unwrap();
        let full = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_leyline"))
            .args(["taint", "--diff", diff.to_str().unwrap(), "--root"])
            .arg(root.path())
            .env("LEYLINE_SCRATCH_DIR", scratch.path().join("s"))
            .stdout(full)
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(out.code(), Some(3));
    }
}

/// Stage 4 round 1, M4: a scratch base others can write to (without the sticky bit) is refused
/// as a usage error; a sticky shared base is accepted.
#[cfg(unix)]
#[test]
fn b_m4_a_scratch_base_others_can_write_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("app")).unwrap();
    std::fs::write(
        root.path().join("app/store.py"),
        "def save(path, data):\n    return len(data)\n",
    )
    .unwrap();
    let diff = scratch.path().join("d.diff");
    std::fs::write(&diff, CLEAN).unwrap();
    let base = scratch.path().join("ww");
    std::fs::create_dir(&base).unwrap();
    for (mode, want) in [(0o777, 2), (0o775, 2), (0o1777, 0), (0o700, 0)] {
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(mode)).unwrap();
        let out = run(
            root.path(),
            &base,
            &["taint", "--diff", diff.to_str().unwrap()],
            None,
        );
        assert_eq!(out.status.code(), Some(want), "mode {mode:o}");
        if want == 2 {
            assert!(out.stdout.is_empty());
        }
    }
}

/// Round 4 (a) / S12: omitting `--root` never defaults to `.` — an edit to an existing code file
/// returns `unknown` (`context_missing`, exit 3) even when cwd IS the parent checkout, while a
/// clean standalone new-file diff can still clear.
#[test]
fn r4_no_implicit_root_gives_context_missing_even_from_parent_cwd() {
    let root = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("app")).unwrap();
    std::fs::write(
        root.path().join("app/store.py"),
        "def save(path, data):\n    return len(data)\n",
    )
    .unwrap();
    let diff_edit = scratch.path().join("edit.diff");
    std::fs::write(&diff_edit, CLEAN).unwrap();
    for checker in ["taint", "flow"] {
        let out = Command::new(env!("CARGO_BIN_EXE_leyline"))
            .args([checker, "--diff", diff_edit.to_str().unwrap()])
            .current_dir(root.path())
            .env("LEYLINE_SCRATCH_DIR", scratch.path().join("s"))
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(3), "{checker}: {:?}", out);
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["verdict"], "unknown", "{v}");
        let rules: Vec<&str> = v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|f| f["rule"].as_str())
            .collect();
        assert_eq!(rules, ["context_missing"], "{v}");
    }
    let new_file_diff = scratch.path().join("new.diff");
    std::fs::write(
        &new_file_diff,
        "diff --git a/pkg/ok.py b/pkg/ok.py\nnew file mode 100644\nindex 0000000000000000000000000000000000000000..1111111111111111111111111111111111111111\n--- /dev/null\n+++ b/pkg/ok.py\n@@ -0,0 +1,2 @@\n+def ok(x):\n+    return x + 1\n",
    )
    .unwrap();
    for checker in ["taint", "flow"] {
        let out = Command::new(env!("CARGO_BIN_EXE_leyline"))
            .args([checker, "--diff", new_file_diff.to_str().unwrap()])
            .env("LEYLINE_SCRATCH_DIR", scratch.path().join("s"))
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{checker}: {:?}", out);
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["verdict"], "clear", "{v}");
    }
}

/// Round 4 / S12: a symlinked `--root` is detected via `symlink_metadata` before canonicalize
/// and returns `unknown` (`root_not_parent`, exit 3), never `clear` and never exit 2.
#[cfg(unix)]
#[test]
fn r4_s12_symlinked_root_returns_root_not_parent() {
    let real = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(real.path().join("app")).unwrap();
    std::fs::write(
        real.path().join("app/store.py"),
        "def save(path, data):\n    return len(data)\n",
    )
    .unwrap();
    let link = scratch.path().join("root-link");
    std::os::unix::fs::symlink(real.path(), &link).unwrap();
    let diff = scratch.path().join("d.diff");
    std::fs::write(&diff, CLEAN).unwrap();
    for checker in ["taint", "flow"] {
        let out = run(
            &link,
            &scratch.path().join("s"),
            &[checker, "--diff", diff.to_str().unwrap()],
            None,
        );
        assert_eq!(out.status.code(), Some(3), "{checker}: {:?}", out);
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["verdict"], "unknown", "{v}");
        let rules: Vec<&str> = v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|f| f["rule"].as_str())
            .collect();
        assert_eq!(rules, ["root_not_parent"], "{v}");
    }
}

/// Round 5 / S12 (L1) & Reader interface: a symlinked ancestor component (`sub/r/.`) in `--root`
/// returns `unknown` (`root_not_parent`, exit 3) via the real CLI binary, and clean checks include
/// the `files` array (`path`, `post_image_sha256`, `scanned`, `section_count`).
#[cfg(unix)]
#[test]
fn r5_s12_ancestor_symlink_and_reader_files_array() {
    let real = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(real.path().join("app")).unwrap();
    std::fs::write(
        real.path().join("app/store.py"),
        "def save(path, data):\n    return len(data)\n",
    )
    .unwrap();
    let sub = scratch.path().join("sub");
    std::fs::create_dir(&sub).unwrap();
    let sym = sub.join("r");
    std::os::unix::fs::symlink(real.path(), &sym).unwrap();
    let via_dot = sym.join(".");
    let diff = scratch.path().join("d.diff");
    std::fs::write(&diff, CLEAN).unwrap();

    for checker in ["taint", "flow"] {
        let out = run(
            &via_dot,
            &scratch.path().join("s"),
            &[checker, "--diff", diff.to_str().unwrap()],
            None,
        );
        assert_eq!(out.status.code(), Some(3), "{checker}: {:?}", out);
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["verdict"], "unknown", "{v}");
        let rules: Vec<&str> = v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|f| f["rule"].as_str())
            .collect();
        assert_eq!(rules, ["root_not_parent"], "{v}");
    }

    // Real root: clean check emits `files` array with `scanned: true` and 64-hex SHA-256,
    // plus empty `reasons` and `rule_hits` array (C2a / Reader interface).
    let out = run(
        real.path(),
        &scratch.path().join("s"),
        &["taint", "--diff", diff.to_str().unwrap()],
        None,
    );
    assert_eq!(out.status.code(), Some(0), "{:?}", out);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["reasons"], serde_json::json!([]));
    assert!(v["rule_hits"].is_array());
    let files = v["files"].as_array().expect("files array present");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["path"], "app/store.py");
    assert_eq!(files[0]["scanned"], true);
    assert_eq!(files[0]["section_count"], 1);
    assert_eq!(files[0]["post_image_sha256"].as_str().unwrap().len(), 64);
}
