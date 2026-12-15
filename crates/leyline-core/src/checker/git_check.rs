//! Rule B: cross-check the parse against `git apply --numstat` (threat T6). Ported from scry
//! PR 7 (`scry-core/src/change_check/git_check.rs`, stage 4 round 2).
//!
//! Leyline must never read a diff more loosely than the tools that apply it. When `git` is on
//! PATH, the diff is fed to `git apply --numstat -z` (read-only: no `--apply`, no `--index`,
//! run with `GIT_DIR` pointing nowhere so no repository is found or touched) and git's per-file
//! paths and added/removed counts are compared with Leyline's own. Any disagreement, or git
//! refusing the diff, is an abstention (`parse_disagrees_with_git`). Without git the check is
//! skipped and the skip is recorded as an advisory finding (`git_crosscheck_skipped`).
//!
//! Rule A (the strict section grammar) does not rely on this check for any known input, so the
//! skip stays advisory. The report names the git version used (`git_version`) so a harness can
//! pin it.
//!
//! git runs with a cleared environment (`env_clear`): an absolute program path, `GIT_DIR` pointing nowhere,
//! no system or global config, `HOME=/nonexistent` and `LC_ALL=C`. Nothing else from the
//! operator's environment reaches it.

use super::contract::Finding;
use super::diff::{Deadline, ParsedDiff};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

pub const RULE_DISAGREES: &str = "parse_disagrees_with_git";
pub const RULE_SKIPPED: &str = "git_crosscheck_skipped";

/// One `git apply --numstat -z` record: `None` counts are git's `-` (binary).
#[derive(Debug, Clone, PartialEq, Eq)]
struct NumstatEntry {
    added: Option<usize>,
    removed: Option<usize>,
    path: String,
}

fn parse_numstat_z(out: &[u8]) -> Option<Vec<NumstatEntry>> {
    let mut v = Vec::new();
    for rec in out.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(rec);
        let mut parts = text.splitn(3, '\t');
        let a = parts.next()?;
        let r = parts.next()?;
        let path = parts.next()?.to_string();
        let num = |s: &str| -> Option<Option<usize>> {
            if s == "-" {
                Some(None)
            } else {
                s.parse::<usize>().ok().map(Some)
            }
        };
        v.push(NumstatEntry {
            added: num(a)?,
            removed: num(r)?,
            path,
        });
    }
    Some(v)
}

fn our_entries(parsed: &ParsedDiff) -> Vec<NumstatEntry> {
    parsed
        .files
        .iter()
        .map(|f| {
            let (a, r) = f.line_counts();
            let (added, removed) = if f.binary {
                (None, None)
            } else {
                (Some(a), Some(r))
            };
            NumstatEntry {
                added,
                removed,
                path: f
                    .new_path
                    .clone()
                    .or_else(|| f.old_path.clone())
                    .unwrap_or_default(),
            }
        })
        .collect()
}

enum GitRun {
    /// git exited 0 with this stdout.
    Ok(Vec<u8>),
    /// git ran and refused the diff.
    Refused,
    /// git could not be started (not on PATH).
    Missing,
    Timeout,
}

/// Resolve the git program to an absolute path: a name containing `/` is used as given (made
/// absolute), a bare name is looked up in `PATH`. `None` when no executable file is found.
pub fn resolve_git(program: &str) -> Option<PathBuf> {
    let executable = |p: &Path| {
        std::fs::metadata(p).is_ok_and(|m| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                m.is_file() && m.permissions().mode() & 0o111 != 0
            }
            #[cfg(not(unix))]
            {
                m.is_file()
            }
        })
    };
    if program.contains('/') {
        let p = std::path::absolute(program).ok()?;
        return executable(&p).then_some(p);
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .filter(|d| d.is_absolute())
        .map(|d| d.join(program))
        .find(|p| executable(p))
}

/// A git command with a cleared environment (see the module docs).
fn git_command(program: &Path) -> Command {
    let mut c = Command::new(program);
    c.env_clear()
        .env("GIT_DIR", "/nonexistent/leyline-no-repository")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("HOME", "/nonexistent")
        .env("LC_ALL", "C")
        .current_dir(Path::new("/"));
    c
}

/// `git --version` of the program the cross-check uses, as `2.56.1`. `None` when git cannot be
/// run.
pub fn git_version(program: Option<&str>, deadline: &Deadline) -> Option<String> {
    let exe = resolve_git(program?)?;
    let GitRun::Ok(out) = run_git(&exe, &["--version"], b"", deadline) else {
        return None;
    };
    let text = String::from_utf8_lossy(&out);
    let v = text
        .trim()
        .strip_prefix("git version ")
        .unwrap_or(text.trim());
    let v: String = v.chars().take(64).collect();
    (!v.is_empty()).then(|| super::contract::safe_label(&v))
}

fn run_git(program: &Path, args: &[&str], stdin_bytes: &[u8], deadline: &Deadline) -> GitRun {
    let mut cmd = git_command(program);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // Its own process group, so a child git leaves behind can be killed with it.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let child = cmd.spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(_) => return GitRun::Missing,
    };
    let mut stdin = child.stdin.take();
    let input = stdin_bytes.to_vec();
    let writer = std::thread::spawn(move || {
        if let Some(s) = stdin.as_mut() {
            // git may stop reading early when it refuses the diff; a broken pipe is fine.
            let _ = s.write_all(&input);
        }
        drop(stdin);
    });
    let mut stdout = child.stdout.take();
    let (tx, rx) = std::sync::mpsc::channel();
    // Neither helper thread is ever joined: a process that keeps the pipes open past the
    // deadline must not hold the check (the threads end when the pipes close).
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(s) = stdout.as_mut() {
            let _ = s.read_to_end(&mut buf);
        }
        let _ = tx.send(buf);
    });
    drop(writer);
    let pgid = child.id();
    let timeout = |child: &mut std::process::Child| {
        super::fsx::kill_group(pgid);
        let _ = child.kill();
        let _ = child.wait();
        GitRun::Timeout
    };
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {}
            Err(_) => break None,
        }
        if deadline.expired() {
            return timeout(&mut child);
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    // git has exited; anything still holding stdout is a leftover of its process group.
    let out = loop {
        match rx.recv_timeout(Duration::from_millis(20)) {
            Ok(buf) => break buf,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break Vec::new(),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if deadline.expired() {
                    super::fsx::kill_group(pgid);
                    return GitRun::Timeout;
                }
            }
        }
    };
    match status {
        Some(st) if st.success() => GitRun::Ok(out),
        _ => GitRun::Refused,
    }
}

/// Compare the parse with git's. Returns the findings to add (none when they agree).
pub fn cross_check(
    diff_text: &str,
    parsed: &ParsedDiff,
    git: Option<&str>,
    deadline: &Deadline,
) -> Vec<Finding> {
    cross_check_bytes(diff_text.as_bytes(), parsed, git, deadline)
}

/// Compare the parse with git's using exact raw diff bytes (supports R17 non-UTF-8 hunks).
pub fn cross_check_bytes(
    diff_bytes: &[u8],
    parsed: &ParsedDiff,
    git: Option<&str>,
    deadline: &Deadline,
) -> Vec<Finding> {
    let skipped = |why: &str| vec![Finding::advisory("", 0, RULE_SKIPPED, why)];
    let Some(program) = git else {
        return skipped("git cross-check disabled; the parse was not compared with git apply");
    };
    let disagree = |why: &str| vec![Finding::abstain("", 0, RULE_DISAGREES, why)];
    let run = match resolve_git(program) {
        Some(exe) => run_git(
            &exe,
            &["apply", "--numstat", "-z", "-"],
            diff_bytes,
            deadline,
        ),
        None => GitRun::Missing,
    };
    match run {
        GitRun::Missing => {
            skipped("git not found on PATH; the parse was not compared with git apply")
        }
        GitRun::Timeout => vec![Finding::abstain(
            "",
            0,
            "timeout",
            "time budget exhausted before the diff was fully scanned",
        )],
        GitRun::Refused => disagree("git apply refuses this diff; the parse cannot be trusted"),
        GitRun::Ok(out) => {
            let Some(theirs) = parse_numstat_z(&out) else {
                return disagree("git apply --numstat output could not be read");
            };
            let ours = our_entries(parsed);
            if theirs.len() != ours.len() {
                return disagree("git apply sees a different number of files than the parser");
            }
            for (t, o) in theirs.iter().zip(&ours) {
                if t.path != o.path {
                    return vec![Finding::abstain(
                        &o.path,
                        0,
                        RULE_DISAGREES,
                        "git apply patches a different path than the parser read",
                    )];
                }
                if t.added != o.added || t.removed != o.removed {
                    return vec![Finding::abstain(
                        &o.path,
                        0,
                        RULE_DISAGREES,
                        "git apply counts different added or removed lines than the parser",
                    )];
                }
            }
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numstat_z_records_parse() {
        let v = parse_numstat_z(b"1\t0\tsrc/a b.rs\0-\t-\tlogo.png\0").unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].path, "src/a b.rs");
        assert_eq!(v[1].added, None);
        assert!(parse_numstat_z(b"x\t0\tp\0").is_none());
    }
}
