//! Deterministic 50-150 B structural surface digest (`leyline aspect`, Pitch #2).
//!
//! Produces a compact, bijective Marain v0.3 `@aspect` digest encoding changed
//! symbol sigils, CPG taint edge tags, and BLAKE3 truncated AST motif hashes,
//! strictly bounded to `<= 150 B` with deterministic truncation.

use super::*;
use ::marain::{
    AspectDigest, Direction, Frame, FrameBody, Header, Illocution, LoopSignal, Marker,
    encode_aspect_compact, fit_aspect_budget, limits::MAX_ASPECT_COMPACT_BYTES, try_encode,
};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};

/// Hard cap on unified diff input bytes to prevent unbounded allocations.
pub const MAX_DIFF_BYTES: usize = 4 * 1024 * 1024;
/// Hard cap on distinct files scanned for a single `leyline aspect` call.
pub const MAX_ASPECT_SCAN_FILES: usize = 256;
/// Hard cap on symbols inspected per `leyline aspect` call.
const MAX_ASPECT_SCAN_SYMBOLS: usize = 2048;
/// Hard cap on hunk ranges recorded per file in unified diffs.
const MAX_HUNKS_PER_FILE: usize = 256;
/// Hard global cap on fallback hunk lines across all targets.
const MAX_FALLBACK_HUNKS: usize = 512;
/// Hard cap on bytes read from an unindexed repo file for motif hashing.
const MAX_UNINDEXED_FILE_READ_BYTES: u64 = 65_536;

/// Structured result of `Engine::aspect`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AspectReport {
    pub digest: AspectDigest,
    pub compact_wire: String,
    pub files: Vec<String>,
    pub thresholds: Vec<String>,
    pub quarantined_count: Option<u64>,
    pub quarantined_symbols: Vec<String>,
}

impl AspectReport {
    pub fn to_json(&self) -> V {
        let mut out = json!({
            "format": "leyline-aspect/1",
            "status": if self.quarantined_symbols.is_empty() { "ok" } else { "quarantined" },
            "aspect": self.compact_wire,
            "aspect_bytes": self.compact_wire.len(),
            "truncated": self.digest.truncated,
            "sigils": self.digest.sigils,
            "taint": self.digest.taint,
            "motifs": self.digest.motifs,
            "files": self.files,
            "thresholds": self.thresholds,
        });
        if !self.quarantined_symbols.is_empty() {
            out["quarantined_symbols"] = json!(self.quarantined_symbols);
        }
        out
    }

    pub fn to_marain_v03(&self, task_id: &str) -> Result<String> {
        self.to_marain_with_header(Header::v03(task_id))
    }

    /// Project into opt-in Marain-1 (`@1.0`, A6 "sigil rings") framing.
    pub fn to_marain_v1(&self, task_id: &str) -> Result<String> {
        self.to_marain_with_header(Header::v1(task_id))
    }

    fn to_marain_with_header(&self, mut header: Header) -> Result<String> {
        let has_q = !self.quarantined_symbols.is_empty();
        let total_q = self.quarantined_symbols.len() as u64;
        header.quarantined = self.quarantined_count.map(|n| n.max(total_q));
        header.loop_signal = LoopSignal::new("ok", 1);
        header.illocution = Some(if has_q {
            Illocution::Petition
        } else {
            Illocution::Assert
        });
        // Omit default `dur=durable` (Exp 18b compact defaults).
        header.durability = None;
        let markers: Vec<Marker> = self
            .quarantined_symbols
            .iter()
            .take(::marain::limits::MAX_MARKERS)
            .map(|sym| Marker::Quarantined {
                sym: sym.clone(),
                sig_hash: None,
                body_hash: None,
            })
            .collect();
        let frame = Frame {
            header,
            body: FrameBody::Aspect(self.digest.clone()),
            markers,
        };
        try_encode(&frame).map_err(|e| anyhow::anyhow!("marain @aspect encode failed: {e}"))
    }
}

/// Parsed changed-file and line-range map from a unified diff.
#[derive(Debug, Default)]
pub(crate) struct ParsedDiff {
    pub files: BTreeMap<String, Vec<(u32, u32)>>,
    pub raw_hunk_lines: Vec<String>,
    pub truncated: bool,
    pub raw_hunks_truncated: bool,
}

const GIT_MNEMONIC_PREFIXES: &[&str] = &["a/", "b/", "i/", "w/", "c/", "o/"];

fn detect_mnemonic_prefix(path: &str) -> Option<&'static str> {
    GIT_MNEMONIC_PREFIXES
        .iter()
        .copied()
        .find(|&pfx| path.starts_with(pfx))
}

fn parse_git_diff_token(input: &str) -> Result<Option<(String, &str)>> {
    let trimmed = input.trim_start();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.starts_with('"') {
        let mut escaped = false;
        for (idx, ch) in trimmed.char_indices().skip(1) {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                let raw = &trimmed[..=idx];
                let unquoted = unquote_git_diff_path(raw)?;
                return Ok(Some((unquoted, &trimmed[idx + 1..])));
            }
        }
        return Ok(None);
    }
    match trimmed.find(' ') {
        Some(idx) => Ok(Some((trimmed[..idx].to_owned(), &trimmed[idx + 1..]))),
        None => Ok(Some((trimmed.to_owned(), ""))),
    }
}

fn parse_diff_git_header(
    rest: &str,
) -> (
    Option<&'static str>,
    Option<&'static str>,
    Option<(String, String)>,
) {
    // 1. Symmetric unquoted path check first: accurately handles both `a/dir b/file.rs b/dir b/file.rs`
    //    and `diff.noprefix=true` spaced paths like `src/my file.rs src/my file.rs`.
    let trimmed = rest.trim();
    if !trimmed.starts_with('"') && trimmed.len() % 2 == 1 {
        let mid = trimmed.len() / 2;
        if trimmed.is_char_boundary(mid) && trimmed.as_bytes()[mid] == b' ' {
            let lhs = &trimmed[..mid];
            let rhs = &trimmed[mid + 1..];
            if !lhs.is_empty() && lhs == rhs {
                return (None, None, Some((lhs.to_owned(), rhs.to_owned())));
            }
            if let (Some(p1), Some(p2)) = (detect_mnemonic_prefix(lhs), detect_mnemonic_prefix(rhs))
                && p1 != p2
                && lhs[p1.len()..] == rhs[p2.len()..]
            {
                let rel = lhs[p1.len()..].to_owned();
                return (Some(p1), Some(p2), Some((rel.clone(), rel)));
            }
        }
    }

    // 2. Quoted or simple two-token paths.
    let parsed_pair = if let Ok(Some((lhs, rem))) = parse_git_diff_token(rest)
        && let Ok(Some((rhs, rem2))) = parse_git_diff_token(rem)
        && rem2.trim().is_empty()
    {
        Some((lhs, rhs))
    } else {
        // 3. Asymmetric unquoted spaced rename with mnemonic prefixes: scan all occurrences
        //    of ` {p2}` and pick the split closest to midpoint where `p1 != p2`.
        let mut best: Option<(usize, String, String)> = None;
        for &p2 in GIT_MNEMONIC_PREFIXES {
            let needle = format!(" {p2}");
            for (pos, _) in rest.match_indices(&needle) {
                let lhs = &rest[..pos];
                let rhs = &rest[pos + 1..];
                if let Some(p1) = detect_mnemonic_prefix(lhs)
                    && p1 != p2
                {
                    let diff = lhs.len().abs_diff(rhs.len());
                    if best.as_ref().is_none_or(|(d, _, _)| diff < *d) {
                        best = Some((diff, lhs.to_owned(), rhs.to_owned()));
                    }
                }
            }
        }
        best.map(|(_, lhs, rhs)| (lhs, rhs))
    };

    if let Some((lhs, rhs)) = parsed_pair {
        if let (Some(p1), Some(p2)) = (detect_mnemonic_prefix(&lhs), detect_mnemonic_prefix(&rhs))
            && p1 != p2
        {
            let old_rel = lhs.strip_prefix(p1).unwrap_or(&lhs).to_owned();
            let new_rel = rhs.strip_prefix(p2).unwrap_or(&rhs).to_owned();
            return (Some(p1), Some(p2), Some((old_rel, new_rel)));
        }
        return (None, None, Some((lhs, rhs)));
    }
    (None, None, None)
}

fn parse_binary_files_fallback(inner: &str) -> Result<Vec<String>> {
    const SEP: &str = " and ";
    let mut out = Vec::new();
    let mut push_path = |s: &str| {
        if !s.is_empty() && s != "/dev/null" {
            out.push(s.to_owned());
        }
    };

    // 1. Symmetric midpoint split around ` and `: handles paths containing ` and ` as well as
    //    real top-level `a/`/`c/` directories under `diff.noprefix=true`.
    if inner.len() >= SEP.len() && (inner.len() - SEP.len()).is_multiple_of(2) {
        let mid = (inner.len() - SEP.len()) / 2;
        if inner.is_char_boundary(mid) && inner[mid..].starts_with(SEP) {
            let lhs_u = unquote_git_diff_path(inner[..mid].trim())?;
            let rhs_u = unquote_git_diff_path(inner[mid + SEP.len()..].trim())?;
            if lhs_u == rhs_u {
                push_path(&lhs_u);
                return Ok(out);
            }
            if let (Some(p1), Some(p2)) = (
                detect_mnemonic_prefix(&lhs_u),
                detect_mnemonic_prefix(&rhs_u),
            ) && p1 != p2
                && lhs_u[p1.len()..] == rhs_u[p2.len()..]
            {
                push_path(&lhs_u[p1.len()..]);
                return Ok(out);
            }
        }
    }

    // 2. Creation/deletion against `/dev/null`.
    if let Some(rhs) = inner.strip_prefix("/dev/null and ") {
        let rhs_u = unquote_git_diff_path(rhs.trim())?;
        let stripped = rhs_u.strip_prefix("b/").unwrap_or(&rhs_u);
        push_path(stripped);
        return Ok(out);
    }
    if let Some(lhs) = inner.strip_suffix(" and /dev/null") {
        let lhs_u = unquote_git_diff_path(lhs.trim())?;
        let stripped = lhs_u.strip_prefix("a/").unwrap_or(&lhs_u);
        push_path(stripped);
        return Ok(out);
    }

    // 3. Asymmetric fallback: prefer a split where both sides carry distinct mnemonic prefixes,
    //    closest to midpoint; otherwise split closest to midpoint without stripping prefixes.
    let mut best_mnemonic: Option<(usize, String, String)> = None;
    let mut best_plain: Option<(usize, String, String)> = None;
    for (pos, _) in inner.match_indices(SEP) {
        let lhs_raw = inner[..pos].trim();
        let rhs_raw = inner[pos + SEP.len()..].trim();
        let Ok(lhs_u) = unquote_git_diff_path(lhs_raw) else {
            continue;
        };
        let Ok(rhs_u) = unquote_git_diff_path(rhs_raw) else {
            continue;
        };
        let diff = lhs_u.len().abs_diff(rhs_u.len());
        if let (Some(p1), Some(p2)) = (
            detect_mnemonic_prefix(&lhs_u),
            detect_mnemonic_prefix(&rhs_u),
        ) && p1 != p2
            && best_mnemonic.as_ref().is_none_or(|(d, _, _)| diff < *d)
        {
            best_mnemonic = Some((
                diff,
                lhs_u[p1.len()..].to_owned(),
                rhs_u[p2.len()..].to_owned(),
            ));
        }
        if best_plain.as_ref().is_none_or(|(d, _, _)| diff < *d) {
            best_plain = Some((diff, lhs_u, rhs_u));
        }
    }
    if let Some((_, lhs, rhs)) = best_mnemonic.or(best_plain) {
        push_path(&lhs);
        push_path(&rhs);
    }
    Ok(out)
}

fn register_parsed_file(parsed: &mut ParsedDiff, norm: String) -> bool {
    if parsed.files.contains_key(&norm) || parsed.files.len() < MAX_ASPECT_SCAN_FILES {
        parsed.files.entry(norm).or_default();
        true
    } else {
        parsed.truncated = true;
        false
    }
}

/// Parse a unified diff into repository-relative changed file paths and line ranges.
pub(crate) fn parse_unified_diff(diff: &str) -> Result<ParsedDiff> {
    ensure!(
        diff.len() <= MAX_DIFF_BYTES,
        "diff payload exceeds {MAX_DIFF_BYTES} bytes"
    );
    let mut parsed = ParsedDiff::default();
    let mut current_file: Option<String> = None;
    let mut pending_old_file: Option<String> = None;
    let mut pending_old_unstripped: Option<String> = None;
    // Active `(old_prefix, new_prefix)` learned from `diff --git <old> <new>`.
    // `None` means no `diff --git` header preceded the current `---`/`+++` pair.
    let mut active_git_prefixes: Option<(Option<&'static str>, Option<&'static str>)> = None;
    // Candidate `(old_rel, new_rel)` from `diff --git <old> <new>` for binary/mode-only diffs.
    let mut pending_git_paths: Option<(String, String)> = None;
    // Remaining old/new lines in the active unified-diff hunk (`@@ -a,b +c,d @@`).
    // While inside a hunk, added lines starting with `++ ` (rendered as `+++ ...`)
    // and removed lines starting with `-- ` (rendered as `--- ...`) MUST be treated
    // as hunk content rather than file headers.
    let mut hunk_old_rem: u32 = 0;
    let mut hunk_new_rem: u32 = 0;

    for line in diff.lines() {
        let in_hunk = hunk_old_rem > 0 || hunk_new_rem > 0;

        if in_hunk {
            if line.starts_with('+') && hunk_new_rem > 0 {
                hunk_new_rem -= 1;
                if parsed.raw_hunk_lines.len() < MAX_FALLBACK_HUNKS {
                    parsed.raw_hunk_lines.push(line.to_owned());
                } else {
                    parsed.raw_hunks_truncated = true;
                }
                continue;
            }
            if line.starts_with('-') && hunk_old_rem > 0 {
                hunk_old_rem -= 1;
                if parsed.raw_hunk_lines.len() < MAX_FALLBACK_HUNKS {
                    parsed.raw_hunk_lines.push(line.to_owned());
                } else {
                    parsed.raw_hunks_truncated = true;
                }
                continue;
            }
            if line.starts_with(' ') || line.is_empty() {
                hunk_old_rem = hunk_old_rem.saturating_sub(1);
                hunk_new_rem = hunk_new_rem.saturating_sub(1);
                continue;
            }
            if line.starts_with('\\') {
                // `\ No newline at end of file` marker inside a hunk.
                continue;
            }
            // Any non-hunk structural line (e.g. `diff --git`, `@@ `, `rename`/`copy`,
            // `Binary files`/`GIT binary patch`, or a `--- `/`+++ ` header when that side's
            // remaining count is already 0) ends the hunk.
            if line.starts_with("diff --git ")
                || line.starts_with("@@ ")
                || line.starts_with("--- ")
                || line.starts_with("+++ ")
                || line.starts_with("rename from ")
                || line.starts_with("rename to ")
                || line.starts_with("copy from ")
                || line.starts_with("copy to ")
                || (line.starts_with("Binary files ") && line.ends_with(" differ"))
                || line == "GIT binary patch"
            {
                hunk_old_rem = 0;
                hunk_new_rem = 0;
            }
        }

        if let Some(rest) = line.strip_prefix("diff --git ") {
            hunk_old_rem = 0;
            hunk_new_rem = 0;
            pending_old_file = None;
            pending_old_unstripped = None;
            current_file = None;
            let (p1, p2, paths) = parse_diff_git_header(rest);
            active_git_prefixes = Some((p1, p2));
            pending_git_paths = paths;
        } else if let Some(rest) = line
            .strip_prefix("rename from ")
            .or_else(|| line.strip_prefix("rename to "))
            .or_else(|| line.strip_prefix("copy from "))
            .or_else(|| line.strip_prefix("copy to "))
        {
            hunk_old_rem = 0;
            hunk_new_rem = 0;
            let unquoted = unquote_git_diff_path(rest.trim())?;
            if !unquoted.is_empty() && unquoted != "/dev/null" {
                let norm = normalize_rel_path(&unquoted).ok_or_else(|| {
                    anyhow::anyhow!("diff rename/copy path `{rest}` escapes repository root")
                })?;
                if register_parsed_file(&mut parsed, norm.clone()) {
                    current_file = Some(norm);
                } else {
                    current_file = None;
                }
            }
        } else if (line.starts_with("Binary files ") && line.ends_with(" differ"))
            || line == "GIT binary patch"
        {
            hunk_old_rem = 0;
            hunk_new_rem = 0;
            if let Some((old_rel, new_rel)) = pending_git_paths.take() {
                for raw_path in [old_rel, new_rel] {
                    if raw_path.is_empty() || raw_path == "/dev/null" {
                        continue;
                    }
                    let norm = normalize_rel_path(&raw_path).ok_or_else(|| {
                        anyhow::anyhow!("binary diff path `{raw_path}` escapes repository root")
                    })?;
                    register_parsed_file(&mut parsed, norm);
                }
            } else if let Some(inner) = line
                .strip_prefix("Binary files ")
                .and_then(|s| s.strip_suffix(" differ"))
            {
                for raw_path in parse_binary_files_fallback(inner)? {
                    let norm = normalize_rel_path(&raw_path).ok_or_else(|| {
                        anyhow::anyhow!("binary diff path `{raw_path}` escapes repository root")
                    })?;
                    register_parsed_file(&mut parsed, norm);
                }
            }
            current_file = None;
        } else if let Some(rest) = line.strip_prefix("--- ") {
            hunk_old_rem = 0;
            hunk_new_rem = 0;
            let raw = rest.split('\t').next().unwrap_or(rest).trim();
            let unquoted = unquote_git_diff_path(raw)?;
            let path = match active_git_prefixes {
                Some((Some(pfx), _)) => unquoted.strip_prefix(pfx).unwrap_or(&unquoted),
                Some((None, _)) => &unquoted,
                None => unquoted.strip_prefix("a/").unwrap_or(&unquoted),
            };
            pending_old_unstripped = (active_git_prefixes.is_none() && unquoted != "/dev/null")
                .then(|| unquoted.clone());
            if path == "/dev/null" || path.is_empty() {
                pending_old_file = None;
            } else {
                let norm = normalize_rel_path(path).ok_or_else(|| {
                    anyhow::anyhow!("diff header path `{raw}` escapes repository root")
                })?;
                pending_old_file = Some(norm);
            }
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            hunk_old_rem = 0;
            hunk_new_rem = 0;
            let raw = rest.split('\t').next().unwrap_or(rest).trim();
            let unquoted = unquote_git_diff_path(raw)?;
            let old_unstripped = pending_old_unstripped.take();
            let path = match active_git_prefixes {
                Some((_, Some(pfx))) => unquoted.strip_prefix(pfx).unwrap_or(&unquoted),
                Some((_, None)) => &unquoted,
                None => {
                    if let Some(stripped) = unquoted.strip_prefix("b/") {
                        stripped
                    } else if let (Some(old_raw), Some(p2)) =
                        (old_unstripped.as_deref(), detect_mnemonic_prefix(&unquoted))
                        && let Some(p1) = detect_mnemonic_prefix(old_raw)
                        && p1 != p2
                        && old_raw.strip_prefix(p1) == unquoted.strip_prefix(p2)
                    {
                        unquoted.strip_prefix(p2).unwrap_or(&unquoted)
                    } else {
                        &unquoted
                    }
                }
            };
            let resolved = if path == "/dev/null" {
                pending_old_file.take()
            } else if path.is_empty() {
                pending_old_file = None;
                None
            } else {
                pending_old_file = None;
                let norm = normalize_rel_path(path).ok_or_else(|| {
                    anyhow::anyhow!("diff header path `{raw}` escapes repository root")
                })?;
                Some(norm)
            };
            active_git_prefixes = None;
            pending_git_paths = None;
            if let Some(norm) = resolved {
                if register_parsed_file(&mut parsed, norm.clone()) {
                    current_file = Some(norm);
                } else {
                    current_file = None;
                }
            } else {
                current_file = None;
            }
        } else if let Some(rest) = line.strip_prefix("@@ ") {
            hunk_old_rem = parse_hunk_side(rest, '-').map(|(_, c)| c).unwrap_or(0);
            hunk_new_rem = parse_hunk_side(rest, '+').map(|(_, c)| c).unwrap_or(0);
            if let Some(file) = &current_file
                && let Some((start, count)) = parse_hunk_range(rest)
            {
                let ranges = parsed.files.entry(file.clone()).or_default();
                if ranges.len() < MAX_HUNKS_PER_FILE {
                    let end = start.saturating_add(count.saturating_sub(1));
                    ranges.push((start, end));
                } else {
                    parsed.truncated = true;
                }
            }
        } else if (line.starts_with('+') && !line.starts_with("+++"))
            || (line.starts_with('-') && !line.starts_with("---"))
        {
            if parsed.raw_hunk_lines.len() < MAX_FALLBACK_HUNKS {
                parsed.raw_hunk_lines.push(line.to_owned());
            } else {
                parsed.raw_hunks_truncated = true;
            }
        }
    }
    Ok(parsed)
}

fn parse_hunk_range(hunk_rest: &str) -> Option<(u32, u32)> {
    // Format: `-old_start[,old_count] +new_start[,new_count] @@`
    if let Some((start, count)) = parse_hunk_side(hunk_rest, '+')
        && count > 0
    {
        return Some((start, count));
    }
    // For pure deletions (`+0,0`), fall back to the `-old_start[,old_count]` range.
    parse_hunk_side(hunk_rest, '-')
}

fn parse_hunk_side(hunk_rest: &str, marker: char) -> Option<(u32, u32)> {
    let header_part = hunk_rest.split(" @@").next().unwrap_or(hunk_rest);
    let idx = header_part.find(marker)?;
    let after = &header_part[idx + 1..];
    let token = after.split_whitespace().next()?;
    if let Some((s, c)) = token.split_once(',') {
        Some((s.parse().ok()?, c.parse().ok()?))
    } else {
        Some((token.parse().ok()?, 1))
    }
}

pub(crate) fn looks_like_unified_diff(text: &str) -> bool {
    text.starts_with("diff --git ")
        || text.starts_with("--- ")
        || text.contains("\n+++ ")
        || text.contains("\n@@ ")
}

pub(crate) fn normalize_rel_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    #[cfg(windows)]
    let normalized = trimmed.replace('\\', "/");
    #[cfg(not(windows))]
    let normalized = trimmed;

    let stripped = normalized.trim_start_matches("./");
    if stripped.starts_with('/') {
        return None;
    }
    let mut parts = Vec::new();
    for seg in stripped.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn short_kind(kind: &str) -> &'static str {
    match kind {
        "function" => "fn",
        "method" => "mt",
        "struct" => "st",
        "enum" => "en",
        "trait" => "tr",
        "class" => "cl",
        "impl" => "im",
        "module" => "md",
        "const" | "static" => "cn",
        "type_alias" => "ty",
        "file" => "fl",
        _ => "sy",
    }
}

fn short_sigil(kind: &str, symbol_id: &str) -> String {
    let tail = symbol_id
        .rsplit_once(':')
        .map_or(symbol_id, |(_, name)| name);
    let leaf = tail.rsplit_once("::").map_or(tail, |(_, name)| name);
    let compact: String = leaf.chars().take(24).collect();
    format!("{}:{compact}", short_kind(kind))
}

/// The `@aspect` taint tag of an edge: its Marain CPG role, plus `USES_TYPE` as a transform.
fn role_for_edge(kind: &str, dir: Direction) -> Option<&'static str> {
    if kind == "USES_TYPE" {
        return Some("transform");
    }
    crate::marain::cpg_role_for_edge(kind, dir).map(::marain::CpgRole::as_str)
}

/// Name fragments that mark a callee as a sink (it executes, writes, applies, deletes or
/// sends). Shared by `@aspect` taint tags and the `taint`/`flow` diff checkers.
pub(crate) const SINK_WORDS: &[&str] = &["exec", "write", "apply", "delete", "send"];
/// Name fragments that mark a callee as a guard (it verifies, checks, validates, guards,
/// redacts or authenticates).
pub(crate) const GUARD_WORDS: &[&str] = &["verify", "check", "validate", "guard", "redact", "auth"];

/// The sink word a name contains, if any (case-insensitive).
pub(crate) fn sink_word(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    SINK_WORDS.iter().copied().find(|w| lower.contains(w))
}

/// Split an identifier or qualified path into lowercase ASCII words on non-alphanumeric
/// separators (`_`, `::`, `.`, `-`) and CamelCase boundaries.
fn ident_words(name: &str) -> Vec<String> {
    let mut words = Vec::new();
    let chars: Vec<char> = name.chars().collect();
    let mut cur = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if !c.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            continue;
        }
        let split_camel = !cur.is_empty()
            && c.is_ascii_uppercase()
            && (chars[i - 1].is_ascii_lowercase()
                || (chars[i - 1].is_ascii_uppercase()
                    && chars.get(i + 1).is_some_and(char::is_ascii_lowercase)));
        if split_camel {
            words.push(std::mem::take(&mut cur));
        }
        cur.push(c.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

/// Negating prefixes that invert a following guard word (e.g. `skip_check`, `bypass_auth`).
const GUARD_NEGATORS: &[&str] = &[
    "no", "non", "skip", "bypass", "disable", "without", "ignore",
];

/// True when a name carries a positive guard word at a word boundary (case-insensitive).
/// Negated names such as `unreachable_unchecked`, `get_unchecked`, `from_utf8_unchecked`,
/// `unverified`, `unguarded`, `unauthenticated`, `skip_check`, or `bypass_auth` are NOT guards.
pub(crate) fn is_guard_name(name: &str) -> bool {
    let words = ident_words(name);
    for (idx, word) in words.iter().enumerate() {
        if GUARD_WORDS.iter().any(|w| word.starts_with(w)) {
            let negated = idx > 0 && GUARD_NEGATORS.contains(&words[idx - 1].as_str());
            if !negated {
                return true;
            }
        }
    }
    false
}

fn infer_sink_or_guard_from_name(name: &str) -> Option<&'static str> {
    if sink_word(name).is_some() {
        Some("sink")
    } else if is_guard_name(name) {
        Some("guard")
    } else {
        None
    }
}

impl Engine {
    /// Compute a deterministic `50-150 B` Marain v0.3 `@aspect` structural surface
    /// digest from repository-relative paths, diff files, or inline unified diff text.
    pub fn aspect(
        &mut self,
        targets: &[String],
        inline_diff: Option<&str>,
    ) -> Result<AspectReport> {
        let mut touched_files: BTreeMap<String, Vec<(u32, u32)>> = BTreeMap::new();
        let mut fallback_hunks: Vec<String> = Vec::new();
        let mut truncated_scan = false;
        let mut raw_hunks_truncated = false;

        let merge_parsed = |parsed: ParsedDiff,
                            touched_files: &mut BTreeMap<String, Vec<(u32, u32)>>,
                            fallback_hunks: &mut Vec<String>,
                            truncated_scan: &mut bool,
                            raw_hunks_truncated: &mut bool| {
            if parsed.truncated {
                *truncated_scan = true;
            }
            for (f, ranges) in parsed.files {
                if touched_files.contains_key(&f) || touched_files.len() < MAX_ASPECT_SCAN_FILES {
                    let entry = touched_files.entry(f).or_default();
                    let remaining = MAX_HUNKS_PER_FILE.saturating_sub(entry.len());
                    if ranges.len() > remaining {
                        *truncated_scan = true;
                    }
                    entry.extend(ranges.into_iter().take(remaining));
                } else {
                    *truncated_scan = true;
                }
            }
            let remaining_hunks = MAX_FALLBACK_HUNKS.saturating_sub(fallback_hunks.len());
            if parsed.raw_hunks_truncated || parsed.raw_hunk_lines.len() > remaining_hunks {
                *raw_hunks_truncated = true;
            }
            fallback_hunks.extend(parsed.raw_hunk_lines.into_iter().take(remaining_hunks));
        };

        let mut total_diff_bytes: usize = 0;

        if let Some(diff) = inline_diff {
            total_diff_bytes = total_diff_bytes.saturating_add(diff.len());
            ensure!(
                total_diff_bytes <= MAX_DIFF_BYTES,
                "aggregate diff input exceeds {MAX_DIFF_BYTES} bytes"
            );
            let parsed = parse_unified_diff(diff)?;
            merge_parsed(
                parsed,
                &mut touched_files,
                &mut fallback_hunks,
                &mut truncated_scan,
                &mut raw_hunks_truncated,
            );
        }

        let is_not_found = |e: &anyhow::Error| {
            e.chain().any(|c| {
                c.downcast_ref::<io::Error>()
                    .is_some_and(|ioe| ioe.kind() == io::ErrorKind::NotFound)
            })
        };

        for raw in targets {
            if looks_like_unified_diff(raw) {
                total_diff_bytes = total_diff_bytes.saturating_add(raw.len());
                ensure!(
                    total_diff_bytes <= MAX_DIFF_BYTES,
                    "aggregate diff input exceeds {MAX_DIFF_BYTES} bytes"
                );
                let parsed = parse_unified_diff(raw)?;
                merge_parsed(
                    parsed,
                    &mut touched_files,
                    &mut fallback_hunks,
                    &mut truncated_scan,
                    &mut raw_hunks_truncated,
                );
                continue;
            }

            let candidate = Path::new(raw);
            // Confine all path targets (including .diff/.patch) to self.root; never fall back to CWD.
            let rel = if candidate.is_absolute() {
                candidate
                    .strip_prefix(&self.root)
                    .ok()
                    .and_then(|p| normalize_rel_path(&p.to_string_lossy()))
            } else {
                normalize_rel_path(raw)
            };
            let norm = rel.ok_or_else(|| {
                anyhow::anyhow!("refusing target path outside repository root `{raw}`")
            })?;

            let is_diff_ext = matches!(
                candidate.extension().and_then(|e| e.to_str()),
                Some("diff" | "patch")
            );
            if is_diff_ext {
                match query::open_confined_regular_file(&self.root, &norm) {
                    Ok(file) => {
                        let remaining = MAX_DIFF_BYTES.saturating_sub(total_diff_bytes);
                        let mut buf = Vec::new();
                        file.take(remaining as u64 + 1)
                            .read_to_end(&mut buf)
                            .with_context(|| format!("reading diff file `{raw}`"))?;
                        ensure!(
                            buf.len() <= remaining,
                            "diff file `{raw}` exceeds aggregate {MAX_DIFF_BYTES} byte cap"
                        );
                        total_diff_bytes = total_diff_bytes.saturating_add(buf.len());
                        let content = String::from_utf8(buf)
                            .with_context(|| format!("invalid UTF-8 in diff file `{raw}`"))?;
                        let parsed = parse_unified_diff(&content)?;
                        merge_parsed(
                            parsed,
                            &mut touched_files,
                            &mut fallback_hunks,
                            &mut truncated_scan,
                            &mut raw_hunks_truncated,
                        );
                        continue;
                    }
                    Err(e) if is_not_found(&e) => {}
                    Err(e) => return Err(e),
                }
            }

            // Reject symlinks (including intermediate directory symlinks) and non-regular files fail-closed.
            reject_symlink_repo_rel_path(&self.root, &norm)?;
            if touched_files.len() < MAX_ASPECT_SCAN_FILES {
                touched_files.entry(norm).or_default();
            } else {
                truncated_scan = true;
            }
        }

        // Ensure index is fresh for the repository.
        self.run("index", &json!({"finalize": false}))?;

        let mut sigil_set: BTreeSet<String> = BTreeSet::new();
        let mut taint_set: BTreeSet<String> = BTreeSet::new();
        let mut motif_set: BTreeSet<String> = BTreeSet::new();
        let mut threshold_set: BTreeSet<String> = BTreeSet::new();
        let mut quarantined_set: BTreeSet<String> = BTreeSet::new();
        let mut symbol_ids: Vec<String> = Vec::new();

        for (file, ranges) in &touched_files {
            threshold_set.insert(file.clone());
            // Record any quarantined nodes for this touched file so we never assert them (BB-R15-0002).
            let mut q_stmt = self.db.prepare(
                "SELECT id FROM nodes WHERE file_path = ?1 AND quarantined != 0 ORDER BY id ASC LIMIT 65",
            )?;
            let q_rows = q_stmt
                .query_map(params![file], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if q_rows.len() > 64 {
                truncated_scan = true;
            }
            for qid in q_rows.into_iter().take(64) {
                quarantined_set.insert(qid);
            }

            let mut stmt = self.db.prepare(
                "SELECT id, kind, start_line, end_line, signature_hash, body_hash
                 FROM nodes
                 WHERE file_path = ?1 AND quarantined = 0
                 ORDER BY start_line ASC, id ASC
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![file, MAX_ASPECT_SCAN_SYMBOLS as i64 + 1], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, u32>(2)?,
                    r.get::<_, u32>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                ))
            })?;

            let mut matched_any_symbol = false;
            for (rows_seen, row) in rows.enumerate() {
                if rows_seen >= MAX_ASPECT_SCAN_SYMBOLS {
                    truncated_scan = true;
                    break;
                }
                let (id, kind, start, end, sig_h, body_h) = row?;
                if kind == "file" {
                    continue;
                }
                let in_range = ranges.is_empty()
                    || ranges
                        .iter()
                        .any(|&(rs, re)| start <= re.max(rs) && end >= rs);
                if !in_range {
                    continue;
                }
                matched_any_symbol = true;
                if symbol_ids.len() < MAX_ASPECT_SCAN_SYMBOLS {
                    symbol_ids.push(id.clone());
                } else {
                    truncated_scan = true;
                }
                sigil_set.insert(short_sigil(&kind, &id));
                threshold_set.insert(id.clone());
                if let Some(tag) = infer_sink_or_guard_from_name(&id) {
                    taint_set.insert(tag.to_owned());
                }

                // Deterministic BLAKE3 truncated AST motif hash over (kind, sig_hash, body_hash).
                let mut h = blake3::Hasher::new();
                h.update(b"leyline-motif-v1\0");
                h.update(kind.as_bytes());
                h.update(b"\0");
                h.update(sig_h.as_deref().unwrap_or("-").as_bytes());
                h.update(b"\0");
                h.update(body_h.as_deref().unwrap_or("-").as_bytes());
                let hex = h.finalize().to_hex();
                motif_set.insert(hex[..8].to_owned());
            }

            if !matched_any_symbol {
                let stem = Path::new(file)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(file);
                sigil_set.insert(format!("fl:{}", stem.chars().take(24).collect::<String>()));
                let mut h = blake3::Hasher::new();
                h.update(b"leyline-file-motif-v1\0");
                h.update(file.as_bytes());
                match query::open_confined_regular_file(&self.root, file) {
                    Ok(f) => {
                        h.update(b"\0present\0");
                        let mut buf = Vec::new();
                        f.take(MAX_UNINDEXED_FILE_READ_BYTES + 1)
                            .read_to_end(&mut buf)?;
                        if buf.len() as u64 > MAX_UNINDEXED_FILE_READ_BYTES {
                            truncated_scan = true;
                            buf.truncate(MAX_UNINDEXED_FILE_READ_BYTES as usize);
                            h.update(b"truncated\0");
                        }
                        h.update(&buf);
                    }
                    Err(e) if is_not_found(&e) => {
                        h.update(b"\0missing\0");
                    }
                    Err(e) => return Err(e),
                }
                let hex = h.finalize().to_hex();
                motif_set.insert(hex[..8].to_owned());
            }
        }

        // Collect CPG taint edge tags for touched symbols from indexed graph edges.
        if !symbol_ids.is_empty() {
            let mut out_stmt = self
                .db
                .prepare("SELECT kind FROM edges WHERE src_id = ?1 LIMIT 64")?;
            let mut in_stmt = self
                .db
                .prepare("SELECT kind FROM edges WHERE dst_id = ?1 LIMIT 64")?;
            for sym in &symbol_ids {
                for kind in out_stmt
                    .query_map(params![sym], |r| r.get::<_, String>(0))?
                    .flatten()
                {
                    if let Some(role) = role_for_edge(&kind, Direction::Out) {
                        taint_set.insert(role.to_owned());
                    }
                }
                for kind in in_stmt
                    .query_map(params![sym], |r| r.get::<_, String>(0))?
                    .flatten()
                {
                    if let Some(role) = role_for_edge(&kind, Direction::In) {
                        taint_set.insert(role.to_owned());
                    }
                }
            }
        }

        // Fallback motif hash if only raw diff hunks without indexed files were supplied.
        if motif_set.is_empty() && !fallback_hunks.is_empty() {
            if raw_hunks_truncated {
                truncated_scan = true;
            }
            let mut h = blake3::Hasher::new();
            h.update(b"leyline-diff-motif-v1\0");
            for line in &fallback_hunks {
                h.update(line.as_bytes());
                h.update(b"\n");
            }
            let hex = h.finalize().to_hex();
            motif_set.insert(hex[..8].to_owned());
        }

        let mut digest = AspectDigest {
            sigils: sigil_set.into_iter().collect(),
            taint: taint_set.into_iter().collect(),
            motifs: motif_set.into_iter().collect(),
            truncated: truncated_scan,
        };
        fit_aspect_budget(&mut digest, MAX_ASPECT_COMPACT_BYTES);
        let compact_wire = encode_aspect_compact(&digest)
            .map_err(|e| anyhow::anyhow!("compact @aspect encode failed: {e}"))?;

        let quarantined_count = Some(self.quarantined_count()?);
        Ok(AspectReport {
            digest,
            compact_wire,
            files: touched_files.into_keys().collect(),
            thresholds: threshold_set.into_iter().collect(),
            quarantined_count,
            quarantined_symbols: quarantined_set.into_iter().collect(),
        })
    }
}

/// Unquote a git C-quoted diff path (e.g. `"b/src/foo\tbar.rs"` or `"b/src/\303\251.rs"`).
/// Fails closed on malformed quotes, invalid escapes, or embedded NUL bytes.
fn unquote_git_diff_path(raw: &str) -> Result<String> {
    if !raw.starts_with('"') {
        return Ok(raw.to_owned());
    }
    ensure!(
        raw.len() >= 2 && raw.ends_with('"'),
        "unterminated git C-quoted diff path `{raw}`"
    );
    let inner = &raw.as_bytes()[1..raw.len() - 1];
    let mut out = Vec::with_capacity(inner.len());
    let mut i = 0usize;
    while i < inner.len() {
        let b = inner[i];
        if b != b'\\' {
            ensure!(b != 0, "NUL byte in git C-quoted diff path `{raw}`");
            out.push(b);
            i += 1;
            continue;
        }
        i += 1;
        ensure!(
            i < inner.len(),
            "dangling escape in git C-quoted diff path `{raw}`"
        );
        match inner[i] {
            b'\\' => {
                out.push(b'\\');
                i += 1;
            }
            b'"' => {
                out.push(b'"');
                i += 1;
            }
            b'a' => {
                out.push(0x07);
                i += 1;
            }
            b'b' => {
                out.push(0x08);
                i += 1;
            }
            b'f' => {
                out.push(0x0c);
                i += 1;
            }
            b'n' => {
                out.push(b'\n');
                i += 1;
            }
            b'r' => {
                out.push(b'\r');
                i += 1;
            }
            b't' => {
                out.push(b'\t');
                i += 1;
            }
            b'v' => {
                out.push(0x0b);
                i += 1;
            }
            d0 @ b'0'..=b'3' => {
                ensure!(
                    i + 2 < inner.len()
                        && matches!(inner[i + 1], b'0'..=b'7')
                        && matches!(inner[i + 2], b'0'..=b'7'),
                    "invalid octal escape in git C-quoted diff path `{raw}`"
                );
                let val = ((d0 - b'0') << 6) | ((inner[i + 1] - b'0') << 3) | (inner[i + 2] - b'0');
                ensure!(
                    val != 0,
                    "NUL octal escape in git C-quoted diff path `{raw}`"
                );
                out.push(val);
                i += 3;
            }
            _ => anyhow::bail!("invalid escape sequence in git C-quoted diff path `{raw}`"),
        }
    }
    String::from_utf8(out).map_err(|_| anyhow::anyhow!("non-UTF-8 git C-quoted diff path `{raw}`"))
}

/// Walk every component of a normalized repository-relative path with `symlink_metadata`,
/// failing closed if any intermediate directory or the leaf is a symlink, if the leaf is
/// non-regular, or if canonicalization escapes `repo_root`. Returns `Ok(None)` when the
/// path does not exist on disk.
fn reject_symlink_repo_rel_path(repo_root: &Path, norm_rel: &str) -> Result<Option<fs::Metadata>> {
    let mut cur = repo_root.to_path_buf();
    let mut last_meta: Option<fs::Metadata> = None;
    for comp in Path::new(norm_rel).components() {
        match comp {
            std::path::Component::Normal(part) => {
                cur.push(part);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        ensure!(
                            !meta.file_type().is_symlink(),
                            "refusing symlink in repo path `{norm_rel}`"
                        );
                        last_meta = Some(meta);
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                    Err(e) => return Err(e.into()),
                }
            }
            std::path::Component::CurDir => continue,
            _ => anyhow::bail!("refusing unsafe repo path `{norm_rel}`"),
        }
    }
    if let Some(meta) = last_meta {
        ensure!(
            meta.file_type().is_file(),
            "refusing non-regular repo file `{norm_rel}`"
        );
        let canon_root = repo_root.canonicalize()?;
        let canon_file = cur.canonicalize()?;
        ensure!(
            canon_file.starts_with(&canon_root),
            "refusing repo file outside root `{norm_rel}`"
        );
        return Ok(Some(meta));
    }
    Ok(None)
}

#[cfg(test)]
#[path = "aspect_tests.rs"]
mod tests;
