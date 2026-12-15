//! Canonical shared checker-fixtures corpus harness for `leyline taint --diff` and
//! `leyline flow --diff`.
//!
//! Delegates all C1–C4 / C1a–C4a gating directly to the vendored canonical runner
//! `tests/fixtures/checker-fixtures/run.py` (pinned via `tests/fixtures/checker-fixtures/PIN`)
//! and data/oracle validator `validate.py`, with no duplicate gate logic or local allowlists.
//!
//! Offline: no network access. Stages a scratch copy outside the Cargo workspace under
//! `~/.cache/agent-targets` (never `/tmp`) so `cargo metadata --locked --offline` inside fixture
//! roots never collides with leyline's root `Cargo.toml`, and cleans up on drop.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static RUN_SEQ: AtomicU64 = AtomicU64::new(0);

struct ScratchGuard(PathBuf);

impl ScratchGuard {
    fn new(tag: &str) -> Self {
        let base = std::env::var_os("LEYLINE_SCRATCH_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let home = std::env::var_os("HOME").expect("HOME or LEYLINE_SCRATCH_DIR required");
                PathBuf::from(home).join(".cache").join("agent-targets")
            });
        fs::create_dir_all(&base).expect("create agent-targets scratch base");
        let seq = RUN_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("leyline-corpus-{tag}-{}-{seq}", std::process::id()));
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        fs::create_dir_all(&dir).expect("create scratch dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn corpus_source_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("tests/fixtures/checker-fixtures")
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap_or_else(|e| panic!("mkdir {}: {e}", dst.display()));
    for entry in fs::read_dir(src).unwrap_or_else(|e| panic!("readdir {}: {e}", src.display())) {
        let entry = entry.unwrap();
        let file_type = entry.file_type().unwrap();
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_recursive(&src_path, &dst_path);
        } else if file_type.is_file() {
            fs::copy(&src_path, &dst_path).unwrap_or_else(|e| {
                panic!("copy {} -> {}: {e}", src_path.display(), dst_path.display())
            });
        } else if file_type.is_symlink() {
            #[cfg(unix)]
            {
                let target = fs::read_link(&src_path)
                    .unwrap_or_else(|e| panic!("readlink {}: {e}", src_path.display()));
                std::os::unix::fs::symlink(&target, &dst_path).unwrap_or_else(|e| {
                    panic!(
                        "symlink {} -> {}: {e}",
                        dst_path.display(),
                        target.display()
                    )
                });
            }
            #[cfg(not(unix))]
            panic!(
                "unsupported symlink entry on non-unix host: {}",
                src_path.display()
            );
        } else {
            panic!(
                "unsupported non-regular entry in corpus: {}",
                src_path.display()
            );
        }
    }
}

fn stage_corpus(tag: &str) -> (ScratchGuard, PathBuf) {
    let src = corpus_source_dir();
    assert!(
        src.join("PIN").is_file(),
        "missing vendored corpus PIN at {}",
        src.display()
    );
    assert!(
        src.join("run.py").is_file(),
        "missing canonical runner run.py at {}",
        src.display()
    );
    assert!(
        src.join("validate.py").is_file(),
        "missing canonical validator validate.py at {}",
        src.display()
    );
    assert!(
        src.join("external-macros-noread.tsv").is_file(),
        "missing canonical external-macros-noread.tsv at {}",
        src.display()
    );
    let scratch = ScratchGuard::new(tag);
    let staged = scratch.path().join("checker-fixtures");
    copy_dir_recursive(&src, &staged);
    (scratch, staged)
}

fn noop_bin_path() -> PathBuf {
    for cand in ["/usr/bin/true", "/bin/true"] {
        let p = Path::new(cand);
        if p.is_file() {
            return p.to_path_buf();
        }
    }
    panic!("could not locate /usr/bin/true or /bin/true for unused non-leyline runner slots");
}

#[derive(Default)]
struct GateCounts {
    pass: usize,
    fail: usize,
}

impl GateCounts {
    fn record(&mut self, val: &str) {
        match val {
            "PASS" => self.pass += 1,
            "FAIL" => self.fail += 1,
            _ => {}
        }
    }
}

#[derive(Default)]
struct RowSummary {
    c1: GateCounts,
    c2: GateCounts,
    c3: GateCounts,
    c3a: GateCounts,
    c4a: GateCounts,
    overall: GateCounts,
}

impl RowSummary {
    fn record(&mut self, cols: &[&str]) {
        self.c1.record(cols[6]);
        self.c2.record(cols[7]);
        self.c3.record(cols[8]);
        self.c3a.record(cols[9]);
        self.c4a.record(cols[10]);
        self.overall.record(cols[11]);
    }
}

/// Validates the vendored corpus data, PIN, lockfiles, and C1–C4 oracles via `validate.py`
/// (with `python3 -I`) and executes `run.py --self-test`.
#[test]
fn checker_corpus_validate() {
    let (_scratch, staged) = stage_corpus("validate");

    let val = Command::new("python3")
        .args(["-I", staged.join("validate.py").to_str().unwrap()])
        .output()
        .expect("invoke python3 -I validate.py");
    assert!(
        val.status.success(),
        "validate.py failed (exit {:?}):\nstdout:\n{}\nstderr:\n{}",
        val.status.code(),
        String::from_utf8_lossy(&val.stdout),
        String::from_utf8_lossy(&val.stderr),
    );

    let self_test = Command::new("python3")
        .args(["-I", staged.join("run.py").to_str().unwrap(), "--self-test"])
        .output()
        .expect("invoke python3 -I run.py --self-test");
    assert!(
        self_test.status.success(),
        "run.py --self-test failed (exit {:?}):\nstdout:\n{}\nstderr:\n{}",
        self_test.status.code(),
        String::from_utf8_lossy(&self_test.stdout),
        String::from_utf8_lossy(&self_test.stderr),
    );
}

/// Runs the canonical pinned corpus runner (`run.py`) against the built `leyline` binary for both
/// `leyline:taint` and `leyline:flow` across every mode and asserts zero failing `leyline:*` rows.
#[test]
fn checker_corpus_run_py() {
    let (scratch, staged) = stage_corpus("run");
    let leyline_bin = PathBuf::from(env!("CARGO_BIN_EXE_leyline"));
    let noop = noop_bin_path();
    let ledger_path = scratch.path().join("ledger.tsv");

    let output = Command::new("python3")
        .env(
            "LEYLINE_EXTERNAL_MACROS_NOREAD",
            staged.join("external-macros-noread.tsv"),
        )
        .args([
            "-I",
            staged.join("run.py").to_str().unwrap(),
            "--root-mode",
            "both",
            "--leyline",
            leyline_bin.to_str().unwrap(),
            "--summonr",
            noop.to_str().unwrap(),
            "--scry",
            noop.to_str().unwrap(),
            "--ledger",
            ledger_path.to_str().unwrap(),
            "--strict-list-mutation-test",
        ])
        .output()
        .expect("invoke python3 -I run.py");

    assert!(
        ledger_path.is_file(),
        "run.py did not produce ledger at {} (exit {:?}):\nstdout:\n{}\nstderr:\n{}",
        ledger_path.display(),
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let tsv = fs::read_to_string(&ledger_path).expect("read ledger TSV");
    let mut lines = tsv.lines();
    let header = lines.next().expect("ledger header line");
    assert_eq!(
        header,
        "suite\tcase_id\tentry_point\tmode\tverdict\treasons\tc1_gate\tc2_gate\tc3_gate\tc3a_gate\tc4a_gate\toverall\tdetail",
        "unexpected run.py ledger schema"
    );

    let mut by_ep: BTreeMap<String, RowSummary> = BTreeMap::new();
    let mut by_ep_mode: BTreeMap<(String, String), RowSummary> = BTreeMap::new();
    let mut failures: Vec<String> = Vec::new();

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 13, "malformed ledger row: {line}");
        let ep = cols[2];
        if !ep.starts_with("leyline:") {
            continue;
        }
        let suite = cols[0];
        let cid = cols[1];
        let mode = cols[3];
        let verdict = cols[4];
        let reasons = cols[5];
        let overall = cols[11];
        let detail = cols[12];

        by_ep.entry(ep.to_owned()).or_default().record(&cols);
        by_ep_mode
            .entry((ep.to_owned(), mode.to_owned()))
            .or_default()
            .record(&cols);

        if overall != "PASS" {
            failures.push(format!(
                "[{suite}] {ep} {cid} ({mode}): verdict={verdict} reasons=[{reasons}] detail={detail}"
            ));
        }
    }

    assert!(
        by_ep.contains_key("leyline:taint") && by_ep.contains_key("leyline:flow"),
        "expected both leyline:taint and leyline:flow rows in ledger"
    );

    eprintln!("=== CANONICAL run.py LEYLINE SUMMARY (PASS/FAIL) ===");
    for (ep, s) in &by_ep {
        eprintln!(
            "  {ep:14} C1={}/{} C2={}/{} C3={}/{} C3a={}/{} C4a={}/{} OVERALL={}/{}",
            s.c1.pass,
            s.c1.fail,
            s.c2.pass,
            s.c2.fail,
            s.c3.pass,
            s.c3.fail,
            s.c3a.pass,
            s.c3a.fail,
            s.c4a.pass,
            s.c4a.fail,
            s.overall.pass,
            s.overall.fail,
        );
    }
    for ((ep, mode), s) in &by_ep_mode {
        eprintln!(
            "  {ep:14} {mode:10} C1={}/{} C2={}/{} C3={}/{} C3a={}/{} C4a={}/{} OVERALL={}/{}",
            s.c1.pass,
            s.c1.fail,
            s.c2.pass,
            s.c2.fail,
            s.c3.pass,
            s.c3.fail,
            s.c3a.pass,
            s.c3a.fail,
            s.c4a.pass,
            s.c4a.fail,
            s.overall.pass,
            s.overall.fail,
        );
    }

    assert!(
        failures.is_empty(),
        "canonical run.py reported {} failing leyline rows:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
