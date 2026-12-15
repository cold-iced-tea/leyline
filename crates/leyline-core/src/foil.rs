//! Deterministic AST-guided synthetic defect mutant generator (`leyline foil`, Pitch #7).
//!
//! Plain Engineering Twin:
//! - `foil` = AST-forged synthetic defect mutant carrying an unforgeable simulation marker (`@foil sim=true`)
//!
//! Enforces strict bounded caps (`MAX_FOIL_COUNT = 16`), symlink-safe bounded file reads
//! inside the repository root, and mandatory `sim=true` on every emitted mutant (Threat #4).

use super::*;
use crate::aspect::{AspectReport, normalize_rel_path};
use ::marain::{
    Foil, Frame, FrameBody, Header, Illocution, LoopSignal, Marker, encode_foil_line, encode_orth,
};
use std::io::{self, Read};

/// Hard cap on synthetic `foil` mutants generated per invocation (Pitch #7).
pub const MAX_FOIL_COUNT: usize = 16;
/// Hard cap on source file bytes read when synthesizing `foil` mutants.
pub const MAX_FOIL_FILE_BYTES: usize = 2 * 1024 * 1024;

/// A single synthetic defect mutant (`foil`) with its unforgeable `@foil sim=true` wire tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoilMutant {
    pub foil: Foil,
    pub wire: String,
    pub file_path: String,
    pub line: u32,
    pub original_snippet: String,
    pub mutated_snippet: String,
}

impl FoilMutant {
    pub fn to_json(&self) -> V {
        json!({
            "foil_id": self.foil.foil_id,
            "sim": self.foil.sim,
            "target_symbol": self.foil.target_symbol,
            "mutation_kind": self.foil.mutation_kind,
            "foil_digest": self.foil.digest,
            "wire": self.wire,
            "file_path": self.file_path,
            "line": self.line,
            "original_snippet": self.original_snippet,
            "mutated_snippet": self.mutated_snippet,
        })
    }
}

/// Structured result of `Engine::foil` (`format: "leyline-foil/1"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoilReport {
    pub target: String,
    pub aspect: Option<AspectReport>,
    pub foils: Vec<FoilMutant>,
    pub quarantined_count: Option<u64>,
}

impl FoilReport {
    pub fn to_json(&self) -> V {
        let foils_json: Vec<V> = self.foils.iter().map(FoilMutant::to_json).collect();
        json!({
            "format": "leyline-foil/1",
            "status": "ok",
            "sim": true,
            "target": self.target,
            "aspect": self.aspect.as_ref().map(|a| a.compact_wire.as_str()),
            "count": self.foils.len(),
            "foils": foils_json,
        })
    }

    /// Project into a strict bijective Marain v0.3 `orth` frame carrying `@foil sim=true` markers.
    pub fn to_marain_v03(&self, task_id: &str) -> Result<String> {
        self.to_marain_with_header(Header::v03(task_id))
    }

    /// Project into a strict bijective opt-in Marain-1 (`@1.0`, A6 "sigil rings") `orth` frame.
    pub fn to_marain_v1(&self, task_id: &str) -> Result<String> {
        self.to_marain_with_header(Header::v1(task_id))
    }

    fn to_marain_with_header(&self, mut header: Header) -> Result<String> {
        let q_syms: &[String] = self
            .aspect
            .as_ref()
            .map(|a| a.quarantined_symbols.as_slice())
            .unwrap_or(&[]);
        let has_quarantined = !q_syms.is_empty();
        let total_q = q_syms.len() as u64;
        header.quarantined = match self.quarantined_count {
            Some(n) if has_quarantined && n < total_q => Some(total_q),
            other => other,
        };
        header.loop_signal = LoopSignal::new("ok", 1);
        header.illocution = Some(if has_quarantined {
            Illocution::Petition
        } else {
            Illocution::Assert
        });
        header.durability = None;

        let body = match &self.aspect {
            Some(a) => FrameBody::Aspect(a.digest.clone()),
            None => FrameBody::Empty,
        };
        let max_markers = ::marain::limits::MAX_MARKERS;
        let q_cap = q_syms.len().min(max_markers);
        let foil_cap = max_markers.saturating_sub(q_cap);
        let mut markers: Vec<Marker> = self
            .foils
            .iter()
            .take(foil_cap)
            .map(|m| Marker::Foil(m.foil.clone()))
            .collect();
        for sym in q_syms.iter().take(q_cap) {
            markers.push(Marker::Quarantined {
                sym: sym.clone(),
                sig_hash: None,
                body_hash: None,
            });
        }

        let frame = Frame {
            header,
            body,
            markers,
        };
        encode_orth(&frame).map_err(|e| anyhow::anyhow!("marain @foil encode failed: {e}"))
    }
}

fn read_repo_source_bounded(root: &Path, rel: &str) -> Result<String> {
    let norm = normalize_rel_path(rel)
        .with_context(|| format!("invalid repository-relative path `{rel}`"))?;
    let file = match crate::query::open_confined_regular_file(root, &norm) {
        Ok(f) => f,
        Err(e) => {
            if e.chain().any(|c| {
                c.downcast_ref::<io::Error>()
                    .is_some_and(|ioe| ioe.kind() == io::ErrorKind::NotFound)
            }) {
                anyhow::bail!("target file `{norm}` does not exist under repository root");
            }
            return Err(e);
        }
    };
    let mut buf = Vec::new();
    file.take(MAX_FOIL_FILE_BYTES as u64 + 1)
        .read_to_end(&mut buf)?;
    ensure!(
        buf.len() <= MAX_FOIL_FILE_BYTES,
        "target file `{norm}` exceeds {MAX_FOIL_FILE_BYTES} bytes"
    );
    String::from_utf8(buf).with_context(|| format!("invalid UTF-8 in `{norm}`"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LexState {
    Code,
    BlockComment(usize),
    DoubleString,
    RawString(usize),
    BacktickString,
    PyTripleDouble,
    PyTripleSingle,
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn try_rust_raw_string_start(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    // Matches `r"..."`, `r#"..."#`, `br"..."`, `br#"..."#`, `cr#"..."#` when not preceded by an ident char.
    if i > 0 && is_ident_byte(bytes[i - 1]) {
        return None;
    }
    let mut j = i;
    if matches!(bytes[j], b'b' | b'c') && j + 1 < bytes.len() && bytes[j + 1] == b'r' {
        j += 2;
    } else if bytes[j] == b'r' {
        j += 1;
    } else {
        return None;
    }
    let mut hashes = 0usize;
    while j < bytes.len() && bytes[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    if j < bytes.len() && bytes[j] == b'"' {
        Some((j + 1, hashes))
    } else {
        None
    }
}

fn try_char_literal_end(bytes: &[u8], i: usize) -> Option<usize> {
    // Matches single-quoted char literals like `'a'`, `'\''`, `'\x7f'`, `'\u{1234}'`
    // without misclassifying Rust lifetimes like `'a` or `'static`.
    let n = bytes.len();
    if i + 2 >= n || bytes[i] != b'\'' {
        return None;
    }
    if bytes[i + 1] == b'\\' {
        let mut j = i + 2;
        if j >= n {
            return None;
        }
        j += 1;
        while j < n && j <= i + 12 && bytes[j] != b'\'' {
            j += 1;
        }
        if j < n && bytes[j] == b'\'' {
            return Some(j + 1);
        }
        return None;
    }
    // Single UTF-8 scalar followed immediately by `'`
    let rest = std::str::from_utf8(&bytes[i + 1..]).ok()?;
    let ch = rest.chars().next()?;
    let end = i + 1 + ch.len_utf8();
    if end < n && bytes[end] == b'\'' {
        Some(end + 1)
    } else {
        None
    }
}

/// Mask comments and string/char literals with ASCII spaces while preserving exact byte offsets
/// of every real code character on each line.
pub(crate) fn mask_non_code_per_line(lines: &[&str], is_python: bool) -> Vec<String> {
    let mut state = LexState::Code;
    let mut out = Vec::with_capacity(lines.len());

    for &line in lines {
        let bytes = line.as_bytes();
        let n = bytes.len();
        let mut masked = bytes.to_vec();
        let mut i = 0usize;

        while i < n {
            match state {
                LexState::Code => {
                    if is_python {
                        if bytes[i] == b'#' {
                            for slot in &mut masked[i..n] {
                                *slot = b' ';
                            }
                            break;
                        }
                        if i + 2 < n && &bytes[i..i + 3] == b"\"\"\"" {
                            for slot in &mut masked[i..i + 3] {
                                *slot = b' ';
                            }
                            i += 3;
                            state = LexState::PyTripleDouble;
                            continue;
                        }
                        if i + 2 < n && &bytes[i..i + 3] == b"'''" {
                            for slot in &mut masked[i..i + 3] {
                                *slot = b' ';
                            }
                            i += 3;
                            state = LexState::PyTripleSingle;
                            continue;
                        }
                        if bytes[i] == b'"' || bytes[i] == b'\'' {
                            let quote = bytes[i];
                            masked[i] = b' ';
                            i += 1;
                            while i < n {
                                let b = bytes[i];
                                masked[i] = b' ';
                                i += 1;
                                if b == b'\\' && i < n {
                                    masked[i] = b' ';
                                    i += 1;
                                } else if b == quote {
                                    break;
                                }
                            }
                            continue;
                        }
                        i += 1;
                    } else {
                        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                            for slot in &mut masked[i..n] {
                                *slot = b' ';
                            }
                            break;
                        }
                        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                            masked[i] = b' ';
                            masked[i + 1] = b' ';
                            i += 2;
                            state = LexState::BlockComment(1);
                            continue;
                        }
                        if let Some((after_open, hashes)) = try_rust_raw_string_start(bytes, i) {
                            for slot in &mut masked[i..after_open] {
                                *slot = b' ';
                            }
                            i = after_open;
                            state = LexState::RawString(hashes);
                            continue;
                        }
                        if bytes[i] == b'"' {
                            masked[i] = b' ';
                            i += 1;
                            state = LexState::DoubleString;
                            continue;
                        }
                        if bytes[i] == b'`' {
                            masked[i] = b' ';
                            i += 1;
                            state = LexState::BacktickString;
                            continue;
                        }
                        if bytes[i] == b'\''
                            && let Some(end) = try_char_literal_end(bytes, i)
                        {
                            for slot in &mut masked[i..end] {
                                *slot = b' ';
                            }
                            i = end;
                            continue;
                        }
                        i += 1;
                    }
                }
                LexState::BlockComment(depth) => {
                    if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                        masked[i] = b' ';
                        masked[i + 1] = b' ';
                        i += 2;
                        state = LexState::BlockComment(depth.saturating_add(1));
                    } else if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        masked[i] = b' ';
                        masked[i + 1] = b' ';
                        i += 2;
                        state = if depth <= 1 {
                            LexState::Code
                        } else {
                            LexState::BlockComment(depth - 1)
                        };
                    } else {
                        masked[i] = b' ';
                        i += 1;
                    }
                }
                LexState::DoubleString => {
                    let b = bytes[i];
                    masked[i] = b' ';
                    i += 1;
                    if b == b'\\' && i < n {
                        masked[i] = b' ';
                        i += 1;
                    } else if b == b'"' {
                        state = LexState::Code;
                    }
                }
                LexState::RawString(hashes) => {
                    if bytes[i] == b'"'
                        && i + 1 + hashes <= n
                        && bytes[i + 1..i + 1 + hashes].iter().all(|&b| b == b'#')
                    {
                        for slot in &mut masked[i..i + 1 + hashes] {
                            *slot = b' ';
                        }
                        i += 1 + hashes;
                        state = LexState::Code;
                    } else {
                        masked[i] = b' ';
                        i += 1;
                    }
                }
                LexState::BacktickString => {
                    let b = bytes[i];
                    masked[i] = b' ';
                    i += 1;
                    if b == b'\\' && i < n {
                        masked[i] = b' ';
                        i += 1;
                    } else if b == b'`' {
                        state = LexState::Code;
                    }
                }
                LexState::PyTripleDouble => {
                    if i + 2 < n && &bytes[i..i + 3] == b"\"\"\"" {
                        for slot in &mut masked[i..i + 3] {
                            *slot = b' ';
                        }
                        i += 3;
                        state = LexState::Code;
                    } else {
                        let b = bytes[i];
                        masked[i] = b' ';
                        i += 1;
                        if b == b'\\' && i < n {
                            masked[i] = b' ';
                            i += 1;
                        }
                    }
                }
                LexState::PyTripleSingle => {
                    if i + 2 < n && &bytes[i..i + 3] == b"'''" {
                        for slot in &mut masked[i..i + 3] {
                            *slot = b' ';
                        }
                        i += 3;
                        state = LexState::Code;
                    } else {
                        let b = bytes[i];
                        masked[i] = b' ';
                        i += 1;
                        if b == b'\\' && i < n {
                            masked[i] = b' ';
                            i += 1;
                        }
                    }
                }
            }
        }

        // Every non-ASCII byte inside comments/strings was replaced byte-for-byte with ASCII `' '`,
        // and all unmasked bytes are verbatim UTF-8 slices from `line`.
        let masked_str = String::from_utf8(masked).unwrap_or_else(|_| " ".repeat(n));
        out.push(masked_str);
    }

    out
}

fn replace_at_masked_checked(
    line: &str,
    masked: &str,
    needle: &str,
    replacement: &str,
    accept: impl Fn(&[u8], usize, usize) -> bool,
) -> Option<String> {
    let bytes = masked.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = masked[search_from..].find(needle) {
        let pos = search_from + rel;
        let end = pos + needle.len();
        if accept(bytes, pos, end) && line.is_char_boundary(pos) && line.is_char_boundary(end) {
            let mut out = String::with_capacity(line.len() - needle.len() + replacement.len());
            out.push_str(&line[..pos]);
            out.push_str(replacement);
            out.push_str(&line[end..]);
            return Some(out);
        }
        search_from = pos + 1;
        while search_from < masked.len() && !masked.is_char_boundary(search_from) {
            search_from += 1;
        }
    }
    None
}

fn replace_at_masked(line: &str, masked: &str, needle: &str, replacement: &str) -> Option<String> {
    replace_at_masked_checked(line, masked, needle, replacement, |_, _, _| true)
}

fn is_word_start(bytes: &[u8], pos: usize) -> bool {
    pos == 0 || !is_ident_byte(bytes[pos - 1])
}

fn is_word_end(bytes: &[u8], end: usize) -> bool {
    end >= bytes.len() || !is_ident_byte(bytes[end])
}

fn mutate_line_masked(line: &str, masked: &str) -> Option<(&'static str, String)> {
    let trimmed = masked.trim();
    if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
        return None;
    }
    if trimmed.contains("ensure!(") || trimmed.contains("assert!(") {
        return Some((
            "drop_guard_check",
            "/* foil:sim=true dropped guard */".to_owned(),
        ));
    }
    if trimmed.starts_with("assert ") {
        return Some((
            "drop_guard_check",
            "pass  # foil:sim=true dropped assert".to_owned(),
        ));
    }
    if let Some(m) =
        replace_at_masked_checked(line, masked, "if !", "if ", |b, p, _| is_word_start(b, p))
    {
        return Some(("flip_guard_condition", m));
    }
    if let Some(m) = replace_at_masked_checked(line, masked, "if not ", "if ", |b, p, _| {
        is_word_start(b, p)
    }) {
        return Some(("flip_guard_condition", m));
    }
    if let Some(m) = replace_at_masked_checked(line, masked, "===", "!==", |b, p, e| {
        (p == 0 || !matches!(b[p - 1], b'=' | b'!')) && (e >= b.len() || b[e] != b'=')
    }) {
        return Some(("flip_guard_condition", m));
    }
    if let Some(m) = replace_at_masked_checked(line, masked, "!==", "===", |b, p, e| {
        (p == 0 || b[p - 1] != b'!') && (e >= b.len() || b[e] != b'=')
    }) {
        return Some(("flip_guard_condition", m));
    }
    if let Some(m) = replace_at_masked_checked(line, masked, "==", "!=", |b, p, e| {
        (p == 0 || !matches!(b[p - 1], b'=' | b'!' | b'<' | b'>')) && (e >= b.len() || b[e] != b'=')
    }) {
        return Some(("flip_guard_condition", m));
    }
    if let Some(m) = replace_at_masked_checked(line, masked, "!=", "==", |b, p, e| {
        (p == 0 || b[p - 1] != b'!') && (e >= b.len() || b[e] != b'=')
    }) {
        return Some(("flip_guard_condition", m));
    }
    if let Some(m) = replace_at_masked_checked(line, masked, ">=", "<", |b, p, e| {
        (p == 0 || b[p - 1] != b'>') && (e >= b.len() || b[e] != b'=')
    }) {
        return Some(("flip_guard_condition", m));
    }
    if let Some(m) = replace_at_masked_checked(line, masked, "<=", ">", |b, p, e| {
        (p == 0 || b[p - 1] != b'<') && (e >= b.len() || b[e] != b'=')
    }) {
        return Some(("flip_guard_condition", m));
    }
    if let Some(m) = replace_at_masked(line, masked, "pub(crate) ", "pub ") {
        return Some(("widen_scope", m));
    }
    if trimmed.starts_with("fn ")
        && let Some(m) = replace_at_masked(line, masked, "fn ", "pub fn ")
    {
        return Some(("widen_scope", m));
    }
    if let Some(m) =
        replace_at_masked_checked(line, masked, "return false", "return true", |b, p, e| {
            is_word_start(b, p) && is_word_end(b, e)
        })
    {
        return Some(("bypass_guard_return", m));
    }
    if let Some(m) =
        replace_at_masked_checked(line, masked, "return False", "return True", |b, p, e| {
            is_word_start(b, p) && is_word_end(b, e)
        })
    {
        return Some(("bypass_guard_return", m));
    }
    None
}

#[cfg(test)]
fn mutate_line(line: &str) -> Option<(&'static str, String)> {
    let masked = mask_non_code_per_line(&[line], false);
    mutate_line_masked(line, &masked[0])
}

fn build_foil_mutant(
    target_symbol: &str,
    file_path: &str,
    line: u32,
    mutation_kind: &str,
    original_snippet: &str,
    mutated_snippet: &str,
) -> Result<FoilMutant> {
    let mut h = blake3::Hasher::new();
    h.update(b"leyline-foil-v1\0sim=true\0");
    h.update(target_symbol.as_bytes());
    h.update(b"\0");
    h.update(mutation_kind.as_bytes());
    h.update(b"\0");
    h.update(&line.to_le_bytes());
    h.update(b"\0");
    h.update(original_snippet.as_bytes());
    h.update(b"\0");
    h.update(mutated_snippet.as_bytes());
    let hex = h.finalize().to_hex();
    let foil_id = format!("foil-{}", &hex[..12]);
    let digest = format!("blake3:{}", &hex[..16]);

    let foil = Foil {
        foil_id,
        sim: true,
        target_symbol: target_symbol.to_owned(),
        mutation_kind: mutation_kind.to_owned(),
        digest,
    };
    let wire = encode_foil_line(&foil)
        .map_err(|e| anyhow::anyhow!("failed to encode @foil wire tag: {e}"))?;

    Ok(FoilMutant {
        foil,
        wire,
        file_path: file_path.to_owned(),
        line,
        original_snippet: original_snippet.trim().to_owned(),
        mutated_snippet: mutated_snippet.trim().to_owned(),
    })
}

impl Engine {
    /// Deterministically synthesize bounded AST-guided `foil` defect mutants (`count <= 16`)
    /// tagged with unforgeable `@foil sim=true` markers for a repo file or symbol ID.
    pub fn foil(&mut self, target: &str, count: usize) -> Result<FoilReport> {
        ensure!(!target.trim().is_empty(), "foil target cannot be empty");
        let capped_count = count.min(MAX_FOIL_COUNT);

        let (file_rel, sym_suffix) = if let Some((file_part, sym_part)) = target.split_once(':') {
            ensure!(
                !sym_part.trim().is_empty(),
                "foil target symbol name cannot be empty in `{target}`"
            );
            (file_part, Some(sym_part))
        } else {
            (target, None)
        };
        let norm_file = normalize_rel_path(file_rel)
            .with_context(|| format!("invalid foil target path `{target}`"))?;
        let exact_symbol = sym_suffix.map(|sym_part| format!("{norm_file}:{sym_part}"));

        // Enforce symlink-safe bounded read inside repo root before indexing/generating.
        let source = read_repo_source_bounded(&self.root, &norm_file)?;
        let lines: Vec<&str> = source.lines().collect();
        let is_python = norm_file.ends_with(".py") || norm_file.ends_with(".pyi");
        let masked_lines = mask_non_code_per_line(&lines, is_python);

        // Compute @aspect digest (which refreshes the index once); propagate errors fail-closed.
        let aspect = Some(
            self.aspect(std::slice::from_ref(&norm_file), None)
                .with_context(|| {
                    format!("failed to compute @aspect for foil target `{norm_file}`")
                })?,
        );

        let mut symbols: Vec<(String, u32, u32)> = Vec::new();
        if let Some(sym_id) = &exact_symbol {
            let mut stmt = self.db.prepare_cached(
                "SELECT id, start_line, end_line, quarantined FROM nodes WHERE id = ?1 AND kind != 'file' LIMIT 1",
            )?;
            let row = stmt
                .query_row(params![sym_id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, u32>(1)?,
                        r.get::<_, u32>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                })
                .optional()?;
            match row {
                Some((_, _, _, q)) if q != 0 => {
                    anyhow::bail!("refusing to foil quarantined symbol `{sym_id}`");
                }
                Some((id, s, e, _)) => symbols.push((id, s, e)),
                None => anyhow::bail!("foil target symbol `{sym_id}` not found in `{norm_file}`"),
            }
        } else {
            let mut stmt = self.db.prepare_cached(
                "SELECT id, start_line, end_line FROM nodes
                 WHERE file_path = ?1 AND kind != 'file' AND quarantined = 0
                 ORDER BY start_line ASC, id ASC
                 LIMIT 64",
            )?;
            let rows = stmt.query_map(params![&norm_file], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, u32>(1)?,
                    r.get::<_, u32>(2)?,
                ))
            })?;
            for row in rows {
                symbols.push(row?);
            }
            if symbols.is_empty() {
                let quarantined_in_file: i64 = self.db.query_row(
                    "SELECT count(*) FROM nodes WHERE file_path = ?1 AND quarantined != 0",
                    params![&norm_file],
                    |r| r.get(0),
                )?;
                if quarantined_in_file > 0 {
                    anyhow::bail!(
                        "refusing to foil quarantined file `{norm_file}` ({quarantined_in_file} quarantined node(s))"
                    );
                }
            }
        }

        let mut foils: Vec<FoilMutant> = Vec::new();
        for (sym_id, start_line, end_line) in &symbols {
            if foils.len() >= capped_count {
                break;
            }
            let s_idx = start_line.saturating_sub(1) as usize;
            let e_idx = (*end_line as usize).min(lines.len());
            let mut found_for_sym = false;
            for (offset, line_text) in lines
                .get(s_idx..e_idx)
                .unwrap_or_default()
                .iter()
                .enumerate()
            {
                if foils.len() >= capped_count {
                    break;
                }
                let masked = masked_lines
                    .get(s_idx + offset)
                    .map(String::as_str)
                    .unwrap_or("");
                if let Some((kind, mutated)) = mutate_line_masked(line_text, masked) {
                    let line_no = (s_idx + offset + 1) as u32;
                    foils.push(build_foil_mutant(
                        sym_id, &norm_file, line_no, kind, line_text, &mutated,
                    )?);
                    found_for_sym = true;
                }
            }
            if !found_for_sym
                && foils.len() < capped_count
                && let Some(hdr) = lines.get(s_idx)
            {
                foils.push(build_foil_mutant(
                    sym_id,
                    &norm_file,
                    *start_line,
                    "bypass_guard_return",
                    hdr,
                    "/* foil:sim=true synthetic guard bypass */",
                )?);
            }
        }

        let quarantined_count = Some(self.quarantined_count()?);
        Ok(FoilReport {
            target: exact_symbol.unwrap_or(norm_file),
            aspect,
            foils,
            quarantined_count,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn foil_lib_unit_checks_bounds_comments_and_exact_line_numbers() {
        let dir = tempfile::tempdir().unwrap();
        let src_dir = dir.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();
        let sample = "\
// leading comment with == and if !
pub fn guard_check(x: i32) -> bool {
    if x == 1 {
        return true;
    }
    false
}
";
        fs::write(src_dir.join("lib.rs"), sample).unwrap();
        let db = dir.path().join("index.db");
        let mut engine = Engine::open(dir.path(), &db).unwrap();

        // Empty target rejected (kills 6b7461d5)
        assert!(engine.foil("   ", 4).is_err());

        // Non-existent file returns clear NotFound error (kills dbbd749d)
        let missing_err = engine.foil("src/does_not_exist.rs", 4).unwrap_err();
        assert!(
            missing_err.to_string().contains("does not exist"),
            "unexpected error: {missing_err}"
        );

        // Oversized file > MAX_FOIL_FILE_BYTES rejected (kills e032e927)
        let huge = format!(
            "pub fn big() {{}}\n// {}",
            "a".repeat(MAX_FOIL_FILE_BYTES + 16)
        );
        fs::write(src_dir.join("huge.rs"), huge).unwrap();
        assert!(engine.foil("src/huge.rs", 4).is_err());

        // Comment and empty lines skipped by mutate_line (kills 34ea12b1)
        assert!(mutate_line("").is_none());
        assert!(mutate_line("   // if x == 1").is_none());
        assert!(mutate_line("   # if x == 1").is_none());
        assert!(mutate_line("    if x == 1 {").is_some());

        // File target resolves non-file symbol and exact 1-based line number (kills 0432f906, beb0c2bb, 83f2c490)
        let by_file = engine.foil("src/lib.rs", 4).unwrap();
        assert!(!by_file.foils.is_empty());
        assert_eq!(
            by_file.foils[0].foil.target_symbol,
            "src/lib.rs:guard_check"
        );
        assert_eq!(by_file.foils[0].line, 3);
        assert!(by_file.foils[0].original_snippet.contains("if x == 1"));

        // Exact symbol ID target resolves non-file symbol (kills a9708ffd)
        let by_sym = engine.foil("src/lib.rs:guard_check", 4).unwrap();
        assert_eq!(by_sym.foils.len(), 1);
        assert_eq!(by_sym.foils[0].line, 3);
        assert!(by_sym.foils[0].mutated_snippet.contains("!="));

        // Regression (leyline-wave3-bb-r5-0003): `./`-prefixed symbol targets normalize cleanly
        // without opening path traversal.
        let by_dot_sym = engine.foil("./src/lib.rs:guard_check", 4).unwrap();
        assert_eq!(by_dot_sym, by_sym);
        let by_multi_dot_sym = engine.foil("././src/lib.rs:guard_check", 4).unwrap();
        assert_eq!(by_multi_dot_sym, by_sym);
        assert!(engine.foil("./../etc/passwd:guard_check", 4).is_err());
        assert!(engine.foil("/etc/passwd:guard_check", 4).is_err());
        assert!(engine.foil("./src/lib.rs:", 4).is_err());

        // Regression (leyline-wave3-diogenes-0013): literal backslash in Linux filename resolves verbatim.
        #[cfg(unix)]
        {
            let weird_name = "weird 'q' \"d\" \\b.rs";
            fs::write(
                src_dir.join(weird_name),
                "pub fn long_fn(x: i32) -> bool {\n    if x == 1 {\n        return true;\n    }\n    false\n}\n",
            )
            .unwrap();
            let target = format!("src/{weird_name}:long_fn");
            let weird_foil = engine.foil(&target, 4).unwrap();
            assert_eq!(weird_foil.foils.len(), 1);
            assert_eq!(weird_foil.foils[0].foil.target_symbol, target);
            assert_eq!(weird_foil.foils[0].line, 2);
        }
    }

    #[test]
    fn regression_bb_r14_0001_foil_quarantine_literals_symlinks_and_aspect_errors() {
        let dir = tempfile::tempdir().unwrap();
        let src_dir = dir.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();

        // 1. Quarantined / syntax-errored file and symbol must be rejected fail-closed.
        let broken_src = "\
pub fn broken(x: i32) -> bool {
    let s = \"x == 1\";
    /* a == b */
    if x == 1 {
        return true;
    }
    let = ;
}
";
        fs::write(src_dir.join("broken.rs"), broken_src).unwrap();

        // 2. Valid file with string literals, raw strings, single-line & multi-line block comments,
        //    and one real operator after a string literal.
        let literals_src = "\
pub fn literals_only(x: i32) -> bool {
    let s = \"x == 1\";
    let r = r#\"y != 2\"#;
    /* a == b */
    /*
     * multi-line comment with x >= 1 and if !ok
     */
    let msg = \"ok == true\"; if x == 42 {
        return true;
    }
    let _ = (s, r, msg);
    false
}
";
        fs::write(src_dir.join("literals.rs"), literals_src).unwrap();

        let db = dir.path().join("index.db");
        let mut engine = Engine::open(dir.path(), &db).unwrap();

        let broken_file_err = engine.foil("src/broken.rs", 4).unwrap_err();
        assert!(
            broken_file_err.to_string().contains("quarantined"),
            "broken file must fail closed as quarantined: {broken_file_err}"
        );
        let broken_sym_err = engine.foil("src/broken.rs:broken", 4).unwrap_err();
        assert!(
            broken_sym_err.to_string().contains("quarantined"),
            "broken symbol must fail closed as quarantined: {broken_sym_err}"
        );

        // String literals and block comments must NEVER be mutated; only the real `if x == 42` mutates.
        let lit_report = engine.foil("src/literals.rs", 8).unwrap();
        assert_eq!(
            lit_report.foils.len(),
            1,
            "expected exactly 1 mutation on real code line, got: {:?}",
            lit_report.foils
        );
        assert_eq!(lit_report.foils[0].line, 8);
        assert!(
            lit_report.foils[0]
                .mutated_snippet
                .contains("\"ok == true\"; if x != 42"),
            "must mutate real code without touching string literal: {}",
            lit_report.foils[0].mutated_snippet
        );

        // Direct mutate_line checks on string literals and block comments.
        assert!(mutate_line("    let s = \"x == 1\";").is_none());
        assert!(mutate_line("    /* a == b */").is_none());
        assert!(mutate_line("    let x = 1; // if a == b").is_none());

        // 3. Intermediate parent directory symlink under repo root must be rejected.
        #[cfg(unix)]
        {
            let real_dir = dir.path().join("real_sub");
            fs::create_dir_all(&real_dir).unwrap();
            fs::write(
                real_dir.join("inner.rs"),
                "pub fn f(x: i32) -> bool {\n    if x == 1 { return true; }\n    false\n}\n",
            )
            .unwrap();
            std::os::unix::fs::symlink(&real_dir, dir.path().join("linked_sub")).unwrap();
            let sym_err = engine.foil("linked_sub/inner.rs", 4).unwrap_err();
            assert!(
                sym_err.to_string().contains("symlink"),
                "parent directory symlink must be rejected: {sym_err}"
            );
        }

        // 4. `self.aspect(...)` errors must propagate fail-closed instead of being swallowed.
        let db2 = dir.path().join("broken_index.db");
        let mut engine2 = Engine::open(dir.path(), &db2).unwrap();
        engine2.db.execute("DROP TABLE nodes", []).unwrap();
        let aspect_err = engine2.foil("src/literals.rs", 4).unwrap_err();
        assert!(
            aspect_err.to_string().contains("failed to compute @aspect"),
            "aspect failure must propagate fail-closed: {aspect_err}"
        );
    }

    #[test]
    fn tycho_p27_kill_324ec1b9_foil_missing_target_error_message() {
        let dir = tempfile::tempdir().unwrap();
        let err = read_repo_source_bounded(dir.path(), "src/does_not_exist.rs")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("does not exist under repository root"),
            "NotFound must emit contextual missing-target error, got: {err}"
        );
    }

    #[test]
    fn whet_r34_foil_quarantined_count_exact_file_cap_and_ident_byte() {
        use ::marain::{AspectDigest, decode_orth};

        // Kills foil-leyline-2269d127 (`has_quarantined && n < total_q` -> `||`):
        // quarantined_count > total_q must be preserved, not clamped down to total_q.
        let report = FoilReport {
            target: "src/a.rs".into(),
            aspect: Some(AspectReport {
                files: vec!["src/a.rs".into()],
                thresholds: vec!["src/a.rs".into()],
                digest: AspectDigest {
                    sigils: vec!["fn:a".into()],
                    taint: vec![],
                    motifs: vec![],
                    truncated: false,
                },
                compact_wire: "@aspect sig=[fn:a] taint=[] motif=[]".into(),
                quarantined_count: Some(5),
                quarantined_symbols: vec!["src/a.rs:f".into()],
            }),
            foils: vec![],
            quarantined_count: Some(5),
        };
        let wire = report.to_marain_v03("r34-foil-q5").unwrap();
        let frame = decode_orth(&wire).unwrap();
        assert_eq!(
            frame.header.quarantined,
            Some(5),
            "FoilReport::to_marain_v03 must preserve quarantined_count > total_q"
        );

        // Kills foil-leyline-2843d02b (`buf.len() <= MAX_FOIL_FILE_BYTES` -> `<`):
        // a file of exact length MAX_FOIL_FILE_BYTES must be accepted.
        let dir = tempfile::tempdir().unwrap();
        let exact_path = dir.path().join("exact.rs");
        fs::write(&exact_path, vec![b'a'; MAX_FOIL_FILE_BYTES]).unwrap();
        let loaded = read_repo_source_bounded(dir.path(), "exact.rs")
            .expect("file of exact MAX_FOIL_FILE_BYTES must succeed");
        assert_eq!(loaded.len(), MAX_FOIL_FILE_BYTES);

        let over_path = dir.path().join("over.rs");
        fs::write(&over_path, vec![b'a'; MAX_FOIL_FILE_BYTES + 1]).unwrap();
        assert!(read_repo_source_bounded(dir.path(), "over.rs").is_err());

        // Kills foil-leyline-a8292078 (`||` -> `!=`) and foil-leyline-6774fbbc (`||` -> `&&`):
        assert!(is_ident_byte(b'_'));
        assert!(is_ident_byte(b'a'));
        assert!(is_ident_byte(b'0'));
        assert!(!is_ident_byte(b' '));
        let masked = mask_non_code_per_line(&["let s = r\"a == b\";"], false);
        assert!(
            !masked[0].contains("=="),
            "raw string after space must be masked: {:?}",
            masked[0]
        );
    }

    #[test]
    fn whet_r37_rust_raw_string_start_bounds_and_prefix_check() {
        // Kills foil-leyline-db725170 (`j + 1 < bytes.len()` -> `<=`):
        // single trailing 'b' or 'c' at end of slice must return None without OOB panic.
        assert_eq!(try_rust_raw_string_start(b"b", 0), None);
        assert_eq!(try_rust_raw_string_start(b"c", 0), None);

        // Kills foil-leyline-4bb03d06 (`else if bytes[j] == b'r'` -> `!=`):
        assert_eq!(try_rust_raw_string_start(b"r\"hi\"", 0), Some((2, 0)));
        assert_eq!(try_rust_raw_string_start(b"x\"hi\"", 0), None);
    }

    #[test]
    fn whet_r38_rust_raw_string_start_preceding_ident_boundary() {
        // Kills foil-leyline-1011640b (`is_ident_byte(bytes[i - 1])` -> `bytes[i - 0]`).
        assert_eq!(try_rust_raw_string_start(b" r\"hi\"", 1), Some((3, 0)));
        assert_eq!(try_rust_raw_string_start(b" br#\"hi\"#", 1), Some((5, 1)));
        assert_eq!(try_rust_raw_string_start(b"xr\"hi\"", 1), None);
    }
}
