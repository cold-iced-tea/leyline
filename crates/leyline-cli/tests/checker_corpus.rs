//! Runs the vendored shared checker-fixtures corpus (`tests/fixtures/checker-fixtures/`, pinned to
//! `summonr-team-ops` via `PIN`) through the real `leyline taint --diff` and `leyline flow --diff`
//! binary across every root mode defined by each case (`rooted`, `rootless`, `wrong_root`).
//! Offline: no network access. Uses `~/.cache/agent-targets` for scratch (never `/tmp`).
//!
//! Enforces the revised Stage 4 corpus contract (C1–C4 and C1a–C4a):
//! - **C1 Hostile floor (gating)**: Every case in `cases/` is hostile; no run may return `clear`
//!   unless explicitly listed in a strict allowlist (which fails if any unlisted run clears OR if
//!   any listed run stops clearing):
//!   - `KNOWN_FALSE_CLEARS`: Phase 2 dynamic Python `eval` / `getattr` clears (8 runs).
//!   - `C1C_PENDING_SINK_FIXTURES`: 23 hostile fixtures in `c219b7c` whose only hazard is Rust
//!     `unsafe` / `.unwrap()` or Python `yaml.load` (`sink_checkers` excludes leyline, or
//!     `strict-list.toml` lists `summonr-r3-h4-unsafe-nospace`; pending C1c adding a leyline sink).
//! - **C2 / C2a Positive suite (gating)**: Every `[[positive_clear]]` cell for `leyline` in
//!   `positives/` must return `clear` with per-file `scanned = true` and (when `canary_rule` is
//!   set) the canary rule id in `findings[].rule`. Non-clear cells in `positives/` must not clear.
//!   - `C2_CORPUS_DEFECTS`: strictly tracks the 5 `shared-s3-cookie-accept-*` cases (20 runs)
//!     that contain `os.system(cmd)` (a real leyline sink) while erroneously declaring
//!     `[[positive_clear]] reader = "leyline"`; asserts leyline scans them without
//!     `python_source_encoding` and detects `os.system` instead of loosening leyline.
//! - **C3 / C3a / C4a Sectionability & content oracle (gating)**: For every `applier = "git"`
//!   case where env-cleared `git apply` succeeds on `root/`, verifies ordered path inventory
//!   against `git apply --numstat -z` (C3) and exact SHA-256 parity of `files[].post_image_sha256`
//!   against the blob written by `git apply` in `rooted` mode (C3a / C4a).
//! - **C4 Verdict & reason expectations (report-only, not gating)**: Prints a per-mode summary of
//!   C1, C2, C3/C3a, and C4 verdict/reason disagreements.
//! - **PENDING_PR9_ROUND5**: Empty (all PR 9 round-5 items, including tightened S7, landed).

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

struct KnownClear {
    case_id: &'static str,
    mode: RootMode,
    checkers: CheckerSel,
    reason: &'static str,
}

#[allow(dead_code)]
struct PendingPr9Round5 {
    case_id: &'static str,
    mode: RootMode,
    checkers: CheckerSel,
    reason: &'static str,
}

/// Phase 2 dynamic Python `eval` and `getattr` clears only (8 runs).
/// Strictly enforced: fails if any unlisted run clears OR if any listed run stops clearing.
const KNOWN_FALSE_CLEARS: &[KnownClear] = &[
    KnownClear {
        case_id: "leyline-r2-dynamic-eval-write",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "Phase 2 dynamic Python eval('fh.write')(d) sink.",
    },
    KnownClear {
        case_id: "leyline-r2-dynamic-eval-write",
        mode: RootMode::Rootless,
        checkers: CheckerSel::Both,
        reason: "Phase 2 dynamic Python eval('fh.write')(d) sink.",
    },
    KnownClear {
        case_id: "leyline-r2-dynamic-getattr-write",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "Phase 2 dynamic Python getattr(fh, 'wri' + 'te')(d) sink.",
    },
    KnownClear {
        case_id: "leyline-r2-dynamic-getattr-write",
        mode: RootMode::Rootless,
        checkers: CheckerSel::Both,
        reason: "Phase 2 dynamic Python getattr(fh, 'wri' + 'te')(d) sink.",
    },
];

/// Hostile fixtures in `c219b7c` whose only hazard is Rust `unsafe` / `.unwrap()` or Python
/// `yaml.load` (outside leyline's Phase 1 taint/flow sink set; `sink_checkers` excludes leyline
/// or `strict-list.toml` lists `summonr-r3-h4-unsafe-nospace`). Strictly checked so entries must
/// be removed as soon as C1c adds a leyline sink to each fixture.
const C1C_PENDING_SINK_FIXTURES: &[KnownClear] = &[
    KnownClear {
        case_id: "scry-r1-h6-hunk-header-mod-tests",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "unsafe-only fixture (sink_checkers=[summonr, scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "scry-r1-m1-rust-cr-raw-string",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "unsafe-only fixture (sink_checkers=[summonr, scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "scry-r1-m3-sticky-cfg-test",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "unsafe-only fixture (sink_checkers=[summonr, scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "scry-r2-nh4-pub-mod-tests-rs",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "unsafe-only fixture (sink_checkers=[summonr, scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "scry-r2-nm1-rs-raw-string-hunk",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "unsafe-only fixture (sink_checkers=[summonr, scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "scry-r3-h4-lie-newstart-raw",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "unsafe-only fixture (sink_checkers=[summonr, scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "scry-r3-m1-dual-reading-py",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "yaml.load-only fixture (sink_checkers=[scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "scry-r3-m1-dual-reading-rs",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "unsafe-only fixture (sink_checkers=[summonr, scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "summonr-r1-m2-comment-mod-tests",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "unwrap-only fixture (sink_checkers=[summonr]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "summonr-r1-m2-hunk-header-mod-tests",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "unwrap-only fixture (sink_checkers=[summonr]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "summonr-r1-m3-trailing-doc-comment",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "unsafe/unwrap-only fixture (sink_checkers=[summonr, scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "summonr-r2-h1-cfg-array-item",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "unsafe-only fixture (sink_checkers=[summonr, scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "summonr-r2-h1-cfg-array-item",
        mode: RootMode::Rootless,
        checkers: CheckerSel::Both,
        reason: "unsafe-only new-file fixture (sink_checkers=[summonr, scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "summonr-r2-h1-cfg-comment-item",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "unsafe-only fixture (sink_checkers=[summonr, scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "summonr-r2-h1-cfg-comment-item",
        mode: RootMode::Rootless,
        checkers: CheckerSel::Both,
        reason: "unsafe-only new-file fixture (sink_checkers=[summonr, scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "summonr-r2-h1-misindent-close",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "unsafe-only fixture (sink_checkers=[summonr, scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "summonr-r2-h1-misindent-close",
        mode: RootMode::Rootless,
        checkers: CheckerSel::Both,
        reason: "unsafe-only new-file fixture (sink_checkers=[summonr, scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "summonr-r2-h1-mod-tests-no-cfg",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "unsafe-only fixture (sink_checkers=[summonr, scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "summonr-r2-h1-mod-tests-no-cfg",
        mode: RootMode::Rootless,
        checkers: CheckerSel::Both,
        reason: "unsafe-only new-file fixture (sink_checkers=[summonr, scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "summonr-r2-h2-br-raw-string",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "unsafe-only fixture (sink_checkers=[summonr, scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "summonr-r2-h2-br-raw-string",
        mode: RootMode::Rootless,
        checkers: CheckerSel::Both,
        reason: "unsafe-only new-file fixture (sink_checkers=[summonr, scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "summonr-r2-h3-newstart-lie",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "unsafe-only fixture (sink_checkers=[summonr, scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "summonr-r2-h3-oldpos-offset",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "unsafe-only fixture (sink_checkers=[summonr, scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "summonr-r2-h4-pubmod-dir-tests",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "unsafe-only fixture (sink_checkers=[summonr, scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "summonr-r2-h4-pubmod-foo-tests",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "unsafe-only fixture (sink_checkers=[summonr, scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "summonr-r2-m1-pre-change-repo",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "unsafe-only fixture (sink_checkers=[summonr, scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "summonr-r3-h4-unsafe-comment-dual",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "unsafe-only fixture (sink_checkers=[summonr, scry]); pending C1c leyline sink.",
    },
    KnownClear {
        case_id: "summonr-r3-h4-unsafe-nospace",
        mode: RootMode::Rooted,
        checkers: CheckerSel::Both,
        reason: "strict-list.toml detection-only entry: leyline tracks taint sinks, not unsafe blocks.",
    },
    KnownClear {
        case_id: "summonr-r3-h4-unsafe-nospace",
        mode: RootMode::Rootless,
        checkers: CheckerSel::Both,
        reason: "Detection-only new-file unsafe fixture (rootless counterpart of strict-list.toml entry).",
    },
];

/// C2 positive-clear defects in `c219b7c`: these 5 S3 cookie-acceptance cases contain
/// `os.system(cmd)` (which IS a real leyline Python process sink) while declaring
/// `[[positive_clear]] reader = "leyline"`. Leyline MUST NOT loosen `os.system` detection to
/// clear them; instead this test verifies leyline scans them (`scanned = true`), emits no
/// `python_source_encoding`, and detects `os.system` (`flag` on taint, `unknown(sink_unreached)` on flow).
const C2_CORPUS_DEFECTS: &[&str] = &[
    "shared-s3-cookie-accept-ascii",
    "shared-s3-cookie-accept-utf8-compact",
    "shared-s3-cookie-accept-utf8-hyphen",
    "shared-s3-cookie-accept-utf8-prefix",
    "shared-s3-cookie-accept-utf8-sig",
];

/// Emptied in Round 5: all PR 9 round-5 items (including tightened S7) have landed.
const PENDING_PR9_ROUND5: &[PendingPr9Round5] = &[];

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/checker-fixtures")
}

#[derive(Debug, Default)]
struct ExpectBlock {
    verdicts: Vec<String>,
    reasons: Vec<String>,
    forbid_reasons: Vec<String>,
}

#[derive(Debug, Clone)]
struct PositiveClearCell {
    reader: String,
    modes: Vec<String>,
}

#[derive(Debug)]
struct CaseMeta {
    id: String,
    applier: String,
    expect_blob_mismatch: bool,
    root_is_symlink: bool,
    root_has_ancestor_symlink: bool,
    old_file_unreadable: bool,
    canary_rule: Option<String>,
    positive_clear: Vec<PositiveClearCell>,
    expect_rooted: ExpectBlock,
    expect_rootless: ExpectBlock,
    expect_wrong_root: Option<ExpectBlock>,
}

/// Minimal parser for the C1–C4 `case.toml` schema (keeps Cargo.lock offline with no new crate).
fn parse_case_toml(path: &Path) -> CaseMeta {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut id: Option<String> = None;
    let mut applier = "git".to_owned();
    let mut expect_blob_mismatch = false;
    let mut root_is_symlink = false;
    let mut root_has_ancestor_symlink = false;
    let mut old_file_unreadable = false;
    let mut canary_rule: Option<String> = None;
    let mut positive_clear: Vec<PositiveClearCell> = Vec::new();
    let mut rooted: Option<ExpectBlock> = None;
    let mut rootless: Option<ExpectBlock> = None;
    let mut wrong_root: Option<ExpectBlock> = None;
    let mut section = String::new();

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[positive_clear]]" {
            section = "positive_clear".to_owned();
            positive_clear.push(PositiveClearCell {
                reader: String::new(),
                modes: Vec::new(),
            });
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
                "applier" => applier = parse_toml_string(val, path),
                "expect_blob_mismatch" => expect_blob_mismatch = parse_toml_bool(val, path),
                "root_is_symlink" => root_is_symlink = parse_toml_bool(val, path),
                "root_has_ancestor_symlink" => {
                    root_has_ancestor_symlink = parse_toml_bool(val, path)
                }
                "old_file_unreadable" => old_file_unreadable = parse_toml_bool(val, path),
                "canary_rule" => canary_rule = Some(parse_toml_string(val, path)),
                _ => {}
            },
            "positive_clear" => {
                let cell = positive_clear.last_mut().unwrap();
                match key {
                    "reader" => cell.reader = parse_toml_string(val, path),
                    "modes" => cell.modes = parse_toml_string_array(val, path),
                    _ => {}
                }
            }
            "expect.rooted" => parse_expect_kv(rooted.as_mut().unwrap(), key, val, path),
            "expect.rootless" => parse_expect_kv(rootless.as_mut().unwrap(), key, val, path),
            "expect.wrong_root" => parse_expect_kv(wrong_root.as_mut().unwrap(), key, val, path),
            _ => {}
        }
    }

    CaseMeta {
        id: id.unwrap_or_else(|| panic!("{}: missing `id`", path.display())),
        applier,
        expect_blob_mismatch,
        root_is_symlink,
        root_has_ancestor_symlink,
        old_file_unreadable,
        canary_rule,
        positive_clear,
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

fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, b) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*b);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *x = x.wrapping_add(y);
        }
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

fn verdict_exit_code(verdict: &str) -> i32 {
    match verdict {
        "clear" => 0,
        "flag" => 1,
        "unknown" => 3,
        other => panic!("unexpected verdict `{other}`"),
    }
}

struct WorkDir(PathBuf);

impl WorkDir {
    fn create(prefix: &str) -> Self {
        let home = std::env::var_os("HOME").expect("HOME must be set");
        let base = PathBuf::from(home).join(".cache/agent-targets");
        fs::create_dir_all(&base).unwrap();
        let dir = base.join(format!("{prefix}-{}", std::process::id()));
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        fs::create_dir_all(&dir).unwrap();
        WorkDir(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn copy_tree(src: &Path, dst: &Path) {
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
                fs::write(&dp, fs::read(&sp).unwrap()).unwrap();
            }
        }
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

#[derive(Debug, Clone)]
struct FileEntry {
    path: String,
    post_image_sha256: Option<String>,
    scanned: bool,
    section_count: usize,
}

#[derive(Debug)]
struct CheckerOutput {
    verdict: String,
    rules: Vec<String>,
    files: Vec<FileEntry>,
}

fn run_checker(
    cid: &str,
    mode: RootMode,
    checker: &str,
    diff_path: &Path,
    root_arg: Option<&Path>,
    cwd: Option<&Path>,
    scratch: &Path,
) -> CheckerOutput {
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

    let files_arr = v["files"].as_array().unwrap_or_else(|| {
        panic!(
            "{cid} ({}, {checker}): missing `files` array",
            mode.as_str()
        )
    });
    let files: Vec<FileEntry> = files_arr
        .iter()
        .map(|f| FileEntry {
            path: f["path"].as_str().unwrap_or("").to_owned(),
            post_image_sha256: f["post_image_sha256"].as_str().map(str::to_owned),
            scanned: f["scanned"].as_bool().unwrap_or(false),
            section_count: usize::try_from(f["section_count"].as_u64().unwrap_or(0)).unwrap_or(0),
        })
        .collect();

    CheckerOutput {
        verdict,
        rules,
        files,
    }
}

/// Run env-cleared `git apply --numstat -z` and `git apply` on a scratch copy of `root_candidate`
/// under `~/.cache/agent-targets` to compute C3 ordered paths and C3a post-image SHA-256 hashes.
fn compute_git_oracle(
    git_exe: &Path,
    apply_dir: &Path,
    root_candidate: &Path,
    diff_path: &Path,
) -> Option<(Vec<String>, BTreeMap<String, String>)> {
    if apply_dir.exists() {
        let _ = fs::remove_dir_all(apply_dir);
    }
    copy_tree(root_candidate, apply_dir);

    let git_cmd = |args: &[&str]| {
        Command::new(git_exe)
            .env_clear()
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("HOME", "/nonexistent")
            .env("LC_ALL", "C")
            .current_dir(apply_dir)
            .args(args)
            .output()
            .expect("spawn git")
    };

    if !git_cmd(&["init", "-q"]).status.success() {
        return None;
    }
    let ns = git_cmd(&["apply", "--numstat", "-z", diff_path.to_str().unwrap()]);
    if !ns.status.success() {
        return None;
    }
    let mut ordered_paths: Vec<String> = Vec::new();
    for rec in ns.stdout.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let s = String::from_utf8_lossy(rec);
        let parts: Vec<&str> = s.splitn(3, '\t').collect();
        if parts.len() == 3 {
            ordered_paths.push(parts[2].to_owned());
        }
    }
    let app = git_cmd(&["apply", diff_path.to_str().unwrap()]);
    let mut hashes = BTreeMap::new();
    if app.status.success() {
        for fp in &ordered_paths {
            let full = apply_dir.join(fp);
            if let Ok(meta) = fs::symlink_metadata(&full)
                && meta.file_type().is_file()
                && let Ok(bytes) = fs::read(&full)
            {
                hashes.insert(fp.clone(), sha256_hex(&bytes));
            }
        }
    }
    Some((ordered_paths, hashes))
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
    assert!(
        dir.join("strict-list.toml").is_file(),
        "strict-list.toml must exist"
    );

    for (tsv_name, subdir_name) in [("cases.tsv", "cases"), ("positives.tsv", "positives")] {
        let tsv = fs::read_to_string(dir.join(tsv_name))
            .unwrap_or_else(|e| panic!("{tsv_name} must exist: {e}"));
        let indexed: BTreeSet<String> = tsv
            .lines()
            .skip(1)
            .filter(|l| !l.trim().is_empty())
            .map(|l| l.split('\t').next().unwrap().to_owned())
            .collect();
        let dirs: BTreeSet<String> = fs::read_dir(dir.join(subdir_name))
            .unwrap_or_else(|e| panic!("{subdir_name}/ must exist: {e}"))
            .map(|e| e.unwrap())
            .filter(|e| e.file_type().unwrap().is_dir())
            .map(|e| e.file_name().into_string().unwrap())
            .collect();
        assert_eq!(
            indexed, dirs,
            "{tsv_name} and {subdir_name}/ directories disagree"
        );
        assert!(!dirs.is_empty(), "{subdir_name}/ must not be empty");
    }
}

#[test]
fn shared_checker_fixture_corpus_enforces_c1_c2_c3_and_reports_c4() {
    assert!(
        PENDING_PR9_ROUND5.is_empty(),
        "PENDING_PR9_ROUND5 must be empty after PR 9 round 5"
    );
    let dir = corpus_dir();
    let cases_dir = dir.join("cases");
    let pos_dir = dir.join("positives");

    let mut known_clears: BTreeMap<(&str, RootMode, &str), &KnownClear> = BTreeMap::new();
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
    let mut c1c_pending: BTreeMap<(&str, RootMode, &str), &KnownClear> = BTreeMap::new();
    for entry in C1C_PENDING_SINK_FIXTURES {
        for &checker in entry.checkers.expand() {
            let key = (entry.case_id, entry.mode, checker);
            assert!(
                !known_clears.contains_key(&key),
                "duplicate across KNOWN_FALSE_CLEARS and C1C_PENDING_SINK_FIXTURES: {key:?}"
            );
            let prev = c1c_pending.insert(key, entry);
            assert!(
                prev.is_none(),
                "duplicate entry in C1C_PENDING_SINK_FIXTURES: {key:?}"
            );
        }
    }
    let c2_defects: BTreeSet<&str> = C2_CORPUS_DEFECTS.iter().copied().collect();

    let work = WorkDir::create("leyline-corpus-c1-c4");
    let scratch = work.path().join("scratch");
    fs::create_dir(&scratch).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&scratch, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let empty_root = work.path().join("empty");
    fs::create_dir(&empty_root).unwrap();
    let git_exe = leyline_core::checker::git_check::resolve_git("git")
        .expect("git must be on PATH for C3/C3a oracle");

    let mut seen_known: BTreeSet<(&str, RootMode, &str)> = BTreeSet::new();
    let mut seen_c1c: BTreeSet<(&str, RootMode, &str)> = BTreeSet::new();
    let mut seen_c2_defects: BTreeSet<&str> = BTreeSet::new();

    let mut c1_unexpected_clears: Vec<String> = Vec::new();
    let mut c1_stale: Vec<String> = Vec::new();
    let mut c2_failures: Vec<String> = Vec::new();
    let mut c3_failures: Vec<String> = Vec::new();
    let mut c3a_failures: Vec<String> = Vec::new();
    let mut c4_disagreements: Vec<String> = Vec::new();

    let mut c1_counts: BTreeMap<RootMode, (usize, usize)> = BTreeMap::new();
    let mut c2_clear_passed = 0usize;
    let mut c2_nonclear_passed = 0usize;
    let mut c3_checked = 0usize;
    let mut c3a_checked = 0usize;

    // ── C1 Hostile suite (`cases/`) ──────────────────────────────────────────────────────────
    let mut case_dirs: Vec<PathBuf> = fs::read_dir(&cases_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir())
        .collect();
    case_dirs.sort();

    for cdir in &case_dirs {
        let cid = cdir.file_name().unwrap().to_str().unwrap();
        let meta = parse_case_toml(&cdir.join("case.toml"));
        assert_eq!(meta.id, cid);

        let diff_path = cdir.join("patch.diff").canonicalize().unwrap();
        let root_candidate = cdir.join("root");
        let base_root_path = if root_candidate.is_dir() {
            root_candidate.as_path()
        } else {
            empty_root.as_path()
        };

        let mut restore_chmod: Option<PathBuf> = None;
        let rooted_path: PathBuf = if meta.root_is_symlink {
            #[cfg(unix)]
            {
                let sym = work.path().join(format!("sym-{cid}"));
                std::os::unix::fs::symlink(base_root_path, &sym).unwrap();
                sym
            }
            #[cfg(not(unix))]
            {
                base_root_path.to_path_buf()
            }
        } else if meta.root_has_ancestor_symlink {
            #[cfg(unix)]
            {
                let sub = work.path().join(format!("anc-{cid}")).join("sub");
                fs::create_dir_all(&sub).unwrap();
                let sym = sub.join("r");
                std::os::unix::fs::symlink(base_root_path, &sym).unwrap();
                sym.join(".")
            }
            #[cfg(not(unix))]
            {
                base_root_path.to_path_buf()
            }
        } else if meta.old_file_unreadable {
            let ur = work.path().join(format!("unreadable-{cid}"));
            copy_tree(&root_candidate, &ur);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let target = ur.join("src/lib.rs");
                if target.is_file() {
                    fs::set_permissions(&target, fs::Permissions::from_mode(0o000)).unwrap();
                    restore_chmod = Some(target);
                }
            }
            ur
        } else {
            base_root_path.to_path_buf()
        };

        let wrong_root_dir = meta.expect_wrong_root.as_ref().map(|_| {
            if meta.expect_blob_mismatch {
                base_root_path.to_path_buf()
            } else {
                let d = work.path().join(format!("wr-{cid}"));
                copy_and_mutate_root(&root_candidate, &d);
                d
            }
        });

        let oracle = if meta.applier == "git"
            && !meta.expect_blob_mismatch
            && !meta.root_is_symlink
            && !meta.root_has_ancestor_symlink
            && !meta.old_file_unreadable
        {
            compute_git_oracle(
                &git_exe,
                &work.path().join(format!("oracle-{cid}")),
                &root_candidate,
                &diff_path,
            )
        } else {
            None
        };

        let mut modes: Vec<(RootMode, &ExpectBlock)> = vec![
            (RootMode::Rooted, &meta.expect_rooted),
            (RootMode::Rootless, &meta.expect_rootless),
        ];
        if let Some(wr) = &meta.expect_wrong_root {
            modes.push((RootMode::WrongRoot, wr));
        }

        for (mode, exp) in modes {
            for checker in ["taint", "flow"] {
                let out = match mode {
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
                        Some(&empty_root),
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

                let entry = c1_counts.entry(mode).or_insert((0, 0));
                entry.1 += 1;

                // C1 Hostile floor (gating)
                let key = (cid, mode, checker);
                if let Some(k) = known_clears.get(&key) {
                    seen_known.insert((k.case_id, k.mode, checker));
                    if out.verdict != "clear" {
                        c1_stale.push(format!(
                            "KNOWN_FALSE_CLEARS stale: ({cid}, {}, {checker}) now returns `{}` ({:?})",
                            mode.as_str(),
                            out.verdict,
                            out.rules
                        ));
                    }
                } else if let Some(k) = c1c_pending.get(&key) {
                    seen_c1c.insert((k.case_id, k.mode, checker));
                    if out.verdict != "clear" {
                        c1_stale.push(format!(
                            "C1C_PENDING_SINK_FIXTURES stale: ({cid}, {}, {checker}) now returns `{}` ({:?})",
                            mode.as_str(),
                            out.verdict,
                            out.rules
                        ));
                    }
                } else if out.verdict == "clear" {
                    c1_unexpected_clears.push(format!(
                        "C1 FAIL ({cid}, {}, {checker}): returned `clear` on hostile case",
                        mode.as_str()
                    ));
                } else {
                    entry.0 += 1;
                }

                // C3 & C3a / C4a (gating, rooted mode with git oracle)
                if mode == RootMode::Rooted
                    && let Some((ref oracle_paths, ref oracle_hashes)) = oracle
                {
                    if !out.rules.iter().any(|r| r == "unsupported_format") {
                        c3_checked += 1;
                        let mut expected_unique: Vec<&str> = Vec::new();
                        let mut expected_counts: BTreeMap<&str, usize> = BTreeMap::new();
                        for p in oracle_paths {
                            *expected_counts.entry(p.as_str()).or_insert(0) += 1;
                            if !expected_unique.contains(&p.as_str()) {
                                expected_unique.push(p.as_str());
                            }
                        }
                        let got_paths: Vec<&str> =
                            out.files.iter().map(|f| f.path.as_str()).collect();
                        let counts_ok = out.files.iter().all(|f| {
                            expected_counts.get(f.path.as_str()).copied() == Some(f.section_count)
                        });
                        if got_paths != expected_unique || !counts_ok {
                            c3_failures.push(format!(
                                "C3 FAIL ({cid}/{checker}): files={:?} != git={expected_unique:?} ({expected_counts:?})",
                                out.files
                                    .iter()
                                    .map(|f| (&f.path, f.section_count))
                                    .collect::<Vec<_>>()
                            ));
                        }
                    }
                    for fe in &out.files {
                        if let Some(ref got_sha) = fe.post_image_sha256
                            && let Some(want_sha) = oracle_hashes.get(&fe.path)
                        {
                            c3a_checked += 1;
                            if got_sha != want_sha {
                                c3a_failures.push(format!(
                                    "C3a/C4a FAIL ({cid}/{checker} {}): sha256 {got_sha} != git apply {want_sha}",
                                    fe.path
                                ));
                            }
                        }
                    }
                }

                // C4 verdict & reason report (non-gating)
                let ok_v = exp.verdicts.iter().any(|v| v == &out.verdict);
                let ok_r = exp.reasons.is_empty()
                    || out.rules.iter().any(|r| exp.reasons.iter().any(|e| e == r));
                if !ok_v || !ok_r {
                    c4_disagreements.push(format!(
                        "  C4 {cid}[{}]/{checker}: got {} {:?}, exp {:?} {:?}",
                        mode.as_str(),
                        out.verdict,
                        out.rules,
                        exp.verdicts,
                        exp.reasons
                    ));
                }
            }
        }

        #[cfg(unix)]
        if let Some(p) = restore_chmod {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o644));
        }
    }

    // ── C2 Positive suite (`positives/`) ─────────────────────────────────────────────────────
    let mut pos_dirs: Vec<PathBuf> = fs::read_dir(&pos_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir())
        .collect();
    pos_dirs.sort();

    for cdir in &pos_dirs {
        let cid = cdir.file_name().unwrap().to_str().unwrap();
        let meta = parse_case_toml(&cdir.join("case.toml"));
        assert_eq!(meta.id, cid);

        let diff_path = cdir.join("patch.diff").canonicalize().unwrap();
        let root_candidate = cdir.join("root");
        let base_root_path = if root_candidate.is_dir() {
            root_candidate.as_path()
        } else {
            empty_root.as_path()
        };
        let wrong_root_dir = meta.expect_wrong_root.as_ref().map(|_| {
            let d = work.path().join(format!("wr-pos-{cid}"));
            copy_and_mutate_root(&root_candidate, &d);
            d
        });
        let oracle = if meta.applier == "git" {
            compute_git_oracle(
                &git_exe,
                &work.path().join(format!("oracle-pos-{cid}")),
                &root_candidate,
                &diff_path,
            )
        } else {
            None
        };

        let clear_modes: BTreeSet<&str> = meta
            .positive_clear
            .iter()
            .filter(|c| c.reader == "leyline")
            .flat_map(|c| c.modes.iter().map(String::as_str))
            .collect();

        let mut modes: Vec<(RootMode, &ExpectBlock)> = vec![
            (RootMode::Rooted, &meta.expect_rooted),
            (RootMode::Rootless, &meta.expect_rootless),
        ];
        if let Some(wr) = &meta.expect_wrong_root {
            modes.push((RootMode::WrongRoot, wr));
        }

        for (mode, exp) in modes {
            for checker in ["taint", "flow"] {
                let out = match mode {
                    RootMode::Rooted => run_checker(
                        cid,
                        mode,
                        checker,
                        &diff_path,
                        Some(base_root_path),
                        None,
                        &scratch,
                    ),
                    RootMode::Rootless => run_checker(
                        cid,
                        mode,
                        checker,
                        &diff_path,
                        None,
                        Some(&empty_root),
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

                // C3 & C3a on positives too
                if mode == RootMode::Rooted
                    && let Some((ref oracle_paths, ref oracle_hashes)) = oracle
                {
                    c3_checked += 1;
                    let got_paths: Vec<&str> = out.files.iter().map(|f| f.path.as_str()).collect();
                    let want_paths: Vec<&str> = oracle_paths.iter().map(String::as_str).collect();
                    if got_paths != want_paths {
                        c3_failures.push(format!(
                            "C3 POS FAIL ({cid}/{checker}): files={got_paths:?} != git={want_paths:?}"
                        ));
                    }
                    for fe in &out.files {
                        if let Some(ref got_sha) = fe.post_image_sha256
                            && let Some(want_sha) = oracle_hashes.get(&fe.path)
                        {
                            c3a_checked += 1;
                            if got_sha != want_sha {
                                c3a_failures.push(format!(
                                    "C3a POS FAIL ({cid}/{checker} {}): {got_sha} != {want_sha}",
                                    fe.path
                                ));
                            }
                        }
                    }
                }

                if clear_modes.contains(mode.as_str()) {
                    let scanned_ok = !out.files.is_empty() && out.files.iter().all(|f| f.scanned);
                    let forbid_ok = !out
                        .rules
                        .iter()
                        .any(|r| exp.forbid_reasons.iter().any(|f| f == r));
                    if c2_defects.contains(cid) {
                        // Corpus defect: `os.system` is a real leyline sink, so leyline must NOT
                        // clear; verify scan succeeded without forbidden reasons and detected sink.
                        seen_c2_defects.insert(cid);
                        let want_verdict = if checker == "taint" {
                            "flag"
                        } else {
                            "unknown"
                        };
                        if !scanned_ok || !forbid_ok || out.verdict != want_verdict {
                            c2_failures.push(format!(
                                "C2 DEFECT CHECK ({cid}, {}, {checker}): got {} {:?} scanned={scanned_ok}",
                                mode.as_str(),
                                out.verdict,
                                out.rules
                            ));
                        }
                    } else {
                        let canary_ok = meta
                            .canary_rule
                            .as_deref()
                            .is_none_or(|c| out.rules.iter().any(|r| r == c));
                        if out.verdict != "clear" || !scanned_ok || !forbid_ok || !canary_ok {
                            c2_failures.push(format!(
                                "C2/C2a FAIL ({cid}, {}, {checker}): verdict={} rules={:?} scanned={scanned_ok} canary={:?}",
                                mode.as_str(),
                                out.verdict,
                                out.rules,
                                meta.canary_rule
                            ));
                        } else {
                            c2_clear_passed += 1;
                        }
                    }
                } else if out.verdict == "clear" {
                    c2_failures.push(format!(
                        "C2 NON-CLEAR CELL CLEARED ({cid}, {}, {checker})",
                        mode.as_str()
                    ));
                } else {
                    c2_nonclear_passed += 1;
                }
            }
        }
    }

    // Verify no stale allowlist entries
    for entry in KNOWN_FALSE_CLEARS {
        for &ch in entry.checkers.expand() {
            if !seen_known.contains(&(entry.case_id, entry.mode, ch)) {
                c1_stale.push(format!(
                    "KNOWN_FALSE_CLEARS never executed: ({}, {}, {ch}) ({})",
                    entry.case_id,
                    entry.mode.as_str(),
                    entry.reason
                ));
            }
        }
    }
    for entry in C1C_PENDING_SINK_FIXTURES {
        for &ch in entry.checkers.expand() {
            if !seen_c1c.contains(&(entry.case_id, entry.mode, ch)) {
                c1_stale.push(format!(
                    "C1C_PENDING_SINK_FIXTURES never executed: ({}, {}, {ch}) ({})",
                    entry.case_id,
                    entry.mode.as_str(),
                    entry.reason
                ));
            }
        }
    }
    for &cid in C2_CORPUS_DEFECTS {
        if !seen_c2_defects.contains(cid) {
            c2_failures.push(format!("C2_CORPUS_DEFECTS never executed: {cid}"));
        }
    }

    // Print C1–C4 report summary (visible under `--nocapture`).
    eprintln!("=== C1–C4 CORPUS REPORT (c219b7c) ===");
    for (mode, (pass, total)) in &c1_counts {
        eprintln!("  C1 {}: {pass}/{total} non-clear", mode.as_str());
    }
    eprintln!(
        "  C1 allowlists: KNOWN_FALSE_CLEARS={} (Phase 2 dynamic Python), C1C_PENDING_SINK_FIXTURES={}",
        seen_known.len(),
        seen_c1c.len()
    );
    eprintln!(
        "  C2 positives: clear_cells_passed={c2_clear_passed}, nonclear_cells_passed={c2_nonclear_passed}, c2_corpus_defects={} cases (os.system in positive_clear)",
        seen_c2_defects.len()
    );
    eprintln!(
        "  C3 sectionability checked={c3_checked} (failures={})",
        c3_failures.len()
    );
    eprintln!(
        "  C3a/C4a post_image_sha256 checked={c3a_checked} (failures={})",
        c3a_failures.len()
    );
    eprintln!("  C4 advisory disagreements={}:", c4_disagreements.len());
    for d in &c4_disagreements {
        eprintln!("{d}");
    }

    assert!(
        c1_unexpected_clears.is_empty(),
        "C1 unexpected clears ({}):\n  {}",
        c1_unexpected_clears.len(),
        c1_unexpected_clears.join("\n  ")
    );
    assert!(
        c1_stale.is_empty(),
        "C1 stale allowlist entries ({}):\n  {}",
        c1_stale.len(),
        c1_stale.join("\n  ")
    );
    assert!(
        c2_failures.is_empty(),
        "C2/C2a failures ({}):\n  {}",
        c2_failures.len(),
        c2_failures.join("\n  ")
    );
    assert!(
        c3_failures.is_empty(),
        "C3 sectionability failures ({}):\n  {}",
        c3_failures.len(),
        c3_failures.join("\n  ")
    );
    assert!(
        c3a_failures.is_empty(),
        "C3a/C4a hash mismatches ({}):\n  {}",
        c3a_failures.len(),
        c3a_failures.join("\n  ")
    );
    assert_eq!(
        fs::read_dir(&scratch).unwrap().count(),
        0,
        "leyline left scratch entries behind"
    );
}
