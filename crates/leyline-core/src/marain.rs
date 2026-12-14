//! Canonical Marain projection of read queries backed directly by the standalone
//! `marain` v0.3 crate so `leyline` and `marain` share one codec and cannot drift.
use super::*;
use crate::grade::{aggregate_parallel_grades, edge_grade, provenance_from_confidence};
use ::marain::{
    AttentionCue, Confidence, CpgRole, Direction, Durability, EdgeGroup, EdgeUnit, EgoEdge, EgoMap,
    EgoNode, EpistemicGrade, Frame, FrameBody, Header, Illocution, LoopSignal, Marker, MatchKind,
    NavEdge, NavFrame, Provenance, SymbolRecord,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

/// Default per-group peer cap for compact `leyline deps --format marain-v03` (Exp 18b).
pub const DEFAULT_V03_MAX_PEERS: usize = 8;

/// Strip leading Rust/Python doc comments and docstrings from a symbol signature
/// preview so compact `find --format marain-v03` emits signature-only by default.
pub fn strip_docstrings_from_signature(sig: &str) -> String {
    let mut s = sig.trim();
    loop {
        if let Some(after) = s.strip_prefix("/**").or_else(|| s.strip_prefix("/*!")) {
            if let Some(end) = find_nested_block_comment_end(after) {
                s = after[end..].trim_start();
                continue;
            }
            return String::new();
        }
        if let Some(after) = s.strip_prefix("#[doc") {
            if let Some(end) = find_matching_bracket_end(after) {
                s = after[end + 1..].trim_start();
                continue;
            }
            return String::new();
        }
        if let Some(after) = s.strip_prefix("#![doc") {
            if let Some(end) = find_matching_bracket_end(after) {
                s = after[end + 1..].trim_start();
                continue;
            }
            return String::new();
        }
        if s.starts_with("///") || s.starts_with("//!") {
            // If raw newlines are present, strip the leading doc-comment line directly.
            if let Some(nl) = s.find('\n') {
                s = s[nl + 1..].trim_start();
                continue;
            }
            // In single-line whitespace-collapsed previews, Rust `///` doc comments
            // precede the item declaration (attributes or keywords).
            if let Some(idx) = find_rust_decl_start(s) {
                s = s[idx..].trim_start();
                continue;
            }
            return String::new();
        }
        if let Some(after) = s.strip_prefix("\"\"\"") {
            if let Some(end) = after.find("\"\"\"") {
                s = after[end + 3..].trim_start();
                continue;
            }
            return String::new();
        }
        if let Some(after) = s.strip_prefix("'''") {
            if let Some(end) = after.find("'''") {
                s = after[end + 3..].trim_start();
                continue;
            }
            return String::new();
        }
        break;
    }
    s.to_owned()
}

/// Return the byte offset immediately after the closing `*/` matching an already-opened
/// Rust block doc comment (`/**` or `/*!`), tracking arbitrary nested `/* ... */` depth.
fn find_nested_block_comment_end(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut depth: usize = 1;
    while i + 1 < bytes.len() {
        if bytes[i] == b'/' && bytes[i + 1] == b'*' {
            depth += 1;
            i += 2;
            continue;
        }
        if bytes[i] == b'*' && bytes[i + 1] == b'/' {
            depth -= 1;
            if depth == 0 {
                return Some(i + 2);
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    None
}

/// If `s` starts with a Rust character literal (e.g. `'"'`, `'\''`, `'\\'`, `'a'`, `'\x7f'`, `'\u{1234}'`),
/// return its byte length so punctuation inside char literals cannot desync string/delimiter tracking.
fn rust_char_literal_len(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'\'') || bytes.len() < 3 {
        return None;
    }
    if bytes[1] == b'\\' {
        if bytes.len() >= 4 && bytes[3] == b'\'' {
            return Some(4);
        }
        // `\xNN'`
        if bytes.len() >= 6 && bytes[2] == b'x' && bytes[5] == b'\'' {
            return Some(6);
        }
        // `\u{...}'`
        if bytes.len() >= 7 && bytes[2] == b'u' && bytes[3] == b'{' {
            let mut j = 4;
            while j < bytes.len() && j <= 10 && bytes[j].is_ascii_hexdigit() {
                j += 1;
            }
            if j > 4 && j + 1 < bytes.len() && bytes[j] == b'}' && bytes[j + 1] == b'\'' {
                return Some(j + 2);
            }
        }
        return None;
    }
    let ch = s[1..].chars().next()?;
    let end = 1 + ch.len_utf8();
    if ch != '\'' && ch != '\n' && ch != '\r' && bytes.get(end) == Some(&b'\'') {
        Some(end + 1)
    } else {
        None
    }
}

fn has_closing_double_quote(bytes: &[u8]) -> bool {
    let mut i = 0;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            return true;
        }
        i += 1;
    }
    false
}

fn find_matching_bracket_end(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut depth: usize = 1;
    let mut in_string = false;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
        } else {
            match b {
                b'"' => in_string = true,
                b'[' => depth += 1,
                b']' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

#[derive(Debug, Clone, Copy)]
struct TopToken<'a> {
    start: usize,
    text: &'a str,
}

/// Tokenize whitespace-separated chunks at depth 0 (outside `(...)`, `[...]`, `{...}`, `"..."`)
/// so string literals and nested parameter/attribute contents cannot trigger false keyword hits.
fn tokenize_top_level(s: &str) -> Vec<TopToken<'_>> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    let mut tok_start: Option<usize> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if b == b'\''
            && let Some(char_len) = rust_char_literal_len(&s[i..])
        {
            if tok_start.is_none() && depth == 0 {
                tok_start = Some(i);
            }
            i += char_len;
            continue;
        }
        if b == b'"' {
            if tok_start.is_none() && depth == 0 {
                tok_start = Some(i);
            }
            if has_closing_double_quote(&bytes[i + 1..]) {
                in_string = true;
            }
            i += 1;
            continue;
        }
        if matches!(b, b'(' | b'[' | b'{') {
            if tok_start.is_none() && depth == 0 {
                tok_start = Some(i);
            }
            depth += 1;
            i += 1;
            continue;
        }
        if matches!(b, b')' | b']' | b'}') {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if depth == 0 && b.is_ascii_whitespace() {
            if let Some(start) = tok_start.take() {
                out.push(TopToken {
                    start,
                    text: &s[start..i],
                });
            }
            i += 1;
            continue;
        }
        if depth == 0 && tok_start.is_none() {
            tok_start = Some(i);
        }
        i += 1;
    }
    if let Some(start) = tok_start {
        out.push(TopToken {
            start,
            text: &s[start..],
        });
    }
    out
}

fn is_rust_item_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "fn" | "struct" | "enum" | "trait" | "impl" | "type" | "mod" | "const" | "static" | "union"
    )
}

fn is_rust_item_qualifier(tok: &str) -> bool {
    matches!(
        tok,
        "pub" | "default" | "const" | "async" | "unsafe" | "extern"
    ) || tok.starts_with("pub(")
        || tok.starts_with("#[")
}

fn looks_like_ident_start(tok: &str) -> bool {
    tok.bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'<')
}

fn find_rust_decl_start(s: &str) -> Option<usize> {
    let tokens = tokenize_top_level(s);
    let last_doc_idx = tokens
        .iter()
        .rposition(|t| t.text.starts_with("///") || t.text.starts_with("//!"))
        .unwrap_or(0);

    // Search backward for the final top-level Rust item declaration keyword after the last `///`/`//!`.
    for idx in (last_doc_idx + 1..tokens.len()).rev() {
        let tok = tokens[idx].text;
        if !is_rust_item_keyword(tok) {
            continue;
        }
        // Skip type-position `impl` tokens (`-> impl Trait`, `= impl Trait`, `+ impl Trait`, `&'a impl Trait`).
        if tok == "impl"
            && idx > last_doc_idx + 1
            && (matches!(tokens[idx - 1].text, "->" | "=" | ":" | "+" | "mut" | "dyn")
                || tokens[idx - 1].text.starts_with('&'))
        {
            continue;
        }
        // Distinguish real item declarations (`fn real(...)`) from `fn(...)` pointer types.
        if tok == "fn" {
            let Some(next) = tokens.get(idx + 1) else {
                continue;
            };
            if !looks_like_ident_start(next.text) {
                continue;
            }
        }
        // Walk backward over contiguous item qualifiers (`pub`, `async`, `unsafe`, `extern "C"`, `#[...]`, etc.).
        let mut decl_idx = idx;
        while decl_idx > last_doc_idx + 1 {
            let prev = tokens[decl_idx - 1].text;
            if prev.starts_with("#[doc") || prev.starts_with("#![doc") {
                break;
            }
            if is_rust_item_qualifier(prev) {
                decl_idx -= 1;
            } else if prev.starts_with('"')
                && prev.ends_with('"')
                && decl_idx >= last_doc_idx + 3
                && tokens[decl_idx - 2].text == "extern"
            {
                decl_idx -= 2;
            } else {
                break;
            }
        }
        return Some(tokens[decl_idx].start);
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WireFormat {
    Legacy,
    V03,
    V1,
}

impl WireFormat {
    fn is_explicit(self) -> bool {
        !matches!(self, Self::Legacy)
    }

    fn header_version(self) -> Option<String> {
        match self {
            Self::Legacy => None,
            Self::V03 => Some(::marain::PROTOCOL_VERSION.to_owned()),
            Self::V1 => Some(::marain::MARAIN1_VERSION.to_owned()),
        }
    }
}

impl Engine {
    pub fn run_marain(&mut self, tool: &str, args: &V) -> Result<(V, String)> {
        self.run_marain_inner(tool, args, WireFormat::Legacy)
    }

    /// Run a read query and project it into full Marain v0.3 explicit framing
    /// (`@ok/0.3`, illocutionary `ASSERT`/`PETITION` tags, durability/confidence
    /// metadata, CPG roles, and `@ego` neighborhood view with `current-attention` cues).
    pub fn run_marain_v03(&mut self, tool: &str, args: &V) -> Result<(V, String)> {
        self.run_marain_inner(tool, args, WireFormat::V03)
    }

    /// Run a read query and project it into opt-in Marain-1 (`@1.0`, A6 "sigil rings")
    /// surface notation carrying the identical semantic frame as [`Self::run_marain_v03`].
    pub fn run_marain_v1(&mut self, tool: &str, args: &V) -> Result<(V, String)> {
        self.run_marain_inner(tool, args, WireFormat::V1)
    }

    fn run_marain_inner(&mut self, tool: &str, args: &V, fmt: WireFormat) -> Result<(V, String)> {
        ensure!(
            matches!(tool, "find" | "read" | "deps" | "graph-check"),
            "Marain requires a read tool"
        );
        if fmt == WireFormat::V1 && tool == "graph-check" {
            anyhow::bail!(
                "graph-check does not emit canonical Marain-1 frames and cannot run with format marain-1"
            );
        }
        // A JSON fold drops kind and hashes. Fetch them in the same query, then
        // restore the normal folded shape for structuredContent.
        let fold = tool == "find" && args["detail"] == "fold";
        let mut result = if fold {
            let mut preview = args.clone();
            preview["detail"] = json!("preview");
            self.run(tool, &preview)?
        } else {
            self.run(tool, args)?
        };
        let text = match fmt {
            WireFormat::V1 => render_v1(tool, args, &result)?,
            WireFormat::V03 => render_v03(tool, args, &result)?,
            WireFormat::Legacy => render(tool, args, &result)?,
        };
        if fold && let Some(rows) = result["matches"].as_array_mut() {
            for row in rows {
                if let Some(fields) = row.as_object_mut() {
                    fields.retain(|k, _| {
                        matches!(
                            k.as_str(),
                            "symbol_id" | "start_line" | "end_line" | "match_kind" | "quarantined"
                        )
                    });
                }
            }
        }
        Ok((result, text))
    }
}

fn short_hash(v: &V) -> Option<String> {
    v.as_str()
        .and_then(|s| s.get(..8))
        .filter(|s| ::marain::model::is_valid_hash_pin(s))
        .map(str::to_owned)
}

fn split_symbol_id(id: &str) -> (String, Option<String>) {
    let bytes = id.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b':' {
            let prev = i > 0 && bytes[i - 1] == b':';
            let next = i + 1 < bytes.len() && bytes[i + 1] == b':';
            if !prev && !next {
                return (id[..i].to_owned(), Some(id[i + 1..].to_owned()));
            }
        }
        i += 1;
    }
    (id.to_owned(), None)
}

/// True when a query row or result reports a quarantined symbol.
fn is_quarantined(v: &V) -> bool {
    v["quarantined"] == true || v["status"] == "quarantined"
}

/// The `dir=` / `kind=` filters of a `deps` query, as scope-marker attributes.
fn scope_filters(args: &V) -> (Option<Direction>, Option<String>) {
    let direction = match args["direction"].as_str() {
        Some("in") => Some(Direction::In),
        Some("out") => Some(Direction::Out),
        _ => None,
    };
    let kind = args["edge_kinds"].as_array().and_then(|arr| {
        let joined: Vec<&str> = arr
            .iter()
            .filter_map(V::as_str)
            .map(str::trim)
            .filter(|s| !::marain::atom::is_blank_or_invisible(s))
            .collect();
        (!joined.is_empty()).then(|| joined.join(","))
    });
    (direction, kind)
}

fn map_edge_unit(kind: &str, conf: &str) -> EdgeUnit {
    if kind == "CO_CHANGES_WITH" || conf == "git_cochange" {
        EdgeUnit::CoCommits
    } else if conf == "dynamic_cov" || conf == "dynamic" {
        EdgeUnit::RuntimeHits
    } else {
        EdgeUnit::Sites
    }
}

pub(crate) fn cpg_role_for_edge(kind: &str, dir: Direction) -> Option<CpgRole> {
    match (kind, dir) {
        ("TESTS", _) => Some(CpgRole::Guard),
        ("IMPORTS", _) => Some(CpgRole::Source),
        ("CALLS", Direction::Out) => Some(CpgRole::Transform),
        ("CALLS", Direction::In) => Some(CpgRole::Source),
        _ => None,
    }
}

fn build_header(result: &V, fmt: WireFormat) -> Header {
    let meta = &result["_meta"];
    let signal = &meta["loop_signal"];
    let quarantined_count = meta["quarantined_symbols"].as_array().map_or(0, Vec::len) as u64;
    let inv: Vec<String> = meta["invalidated_claims"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(V::as_str)
        .map(str::to_owned)
        .collect();
    let is_petition = result["status"] == "quarantined" || quarantined_count > 0 || !inv.is_empty();
    let explicit = fmt.is_explicit();

    Header {
        version: fmt.header_version(),
        task: meta["task_id"].as_str().unwrap_or("cli").to_owned(),
        updated: meta["indexed_files_updated"].as_u64().unwrap_or(0),
        inv,
        quarantined: Some(quarantined_count),
        loop_signal: LoopSignal::new(
            signal["action"].as_str().unwrap_or("ok"),
            signal["hit_count"].as_u64().unwrap_or(0),
        ),
        illocution: explicit.then_some(if is_petition {
            Illocution::Petition
        } else {
            Illocution::Assert
        }),
        // Exp 18b: omit default `dur=durable`; emit `dur=` only when non-default.
        durability: (explicit && is_petition).then_some(Durability::Volatile),
        wager: None,
    }
}

fn build_symbol(row: &V, read: bool, detail: &str, v03: bool, with_docs: bool) -> SymbolRecord {
    let id = row["symbol_id"].as_str().unwrap_or_default();
    let (file, symbol) = split_symbol_id(id);
    let kind = row["kind"].as_str().unwrap_or("unknown").to_owned();
    let start_line = row["start_line"].as_u64().unwrap_or(0) as u32;
    let end_line = row["end_line"].as_u64().unwrap_or(0) as u32;
    let match_kind = if !read {
        match row["match_kind"].as_str() {
            Some("body") => Some(MatchKind::Body),
            Some("relaxed") => Some(MatchKind::Other("relaxed".to_owned())),
            _ => None,
        }
    } else {
        None
    };
    let quarantined = is_quarantined(row);
    let (sig_hash, body_hash, doc_hash) = if v03 {
        (None, None, None)
    } else {
        (
            short_hash(&row["signature_hash"]),
            short_hash(&row["body_hash"]),
            read.then(|| short_hash(&row["doc_hash"])).flatten(),
        )
    };
    // Exp 18b: omit default `dur=durable` and `conf=exact`; emit only when non-default.
    let durability = (v03 && quarantined).then_some(Durability::Volatile);
    let confidence = v03
        .then(|| match row["match_kind"].as_str() {
            Some("body" | "relaxed") => Some(Confidence::Heuristic),
            _ => None,
        })
        .flatten();
    let signature = if !read && detail != "fold" {
        row["signature"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|sig| {
                if v03 && detail != "full" && !with_docs {
                    strip_docstrings_from_signature(sig)
                } else {
                    sig.to_owned()
                }
            })
            .filter(|s| !s.is_empty())
    } else {
        None
    };
    let imports = if read {
        row["imports"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(V::as_str)
            .map(str::to_owned)
            .collect()
    } else {
        Vec::new()
    };
    let body_preview = if read || (!read && detail == "full") {
        row["source"].as_str().map(str::to_owned)
    } else {
        None
    };

    SymbolRecord {
        is_primary: read,
        file,
        symbol,
        kind,
        start_line,
        end_line,
        sig_hash,
        body_hash,
        doc_hash,
        match_kind,
        quarantined,
        durability,
        confidence,
        signature,
        imports,
        body_preview,
    }
}

fn build_nav(id: &V, args: &V, result: &V, include_cpg: bool) -> NavFrame {
    let root = id.as_str().unwrap_or_default().to_owned();
    // Deterministic ordering by (prov_rank, dir_rank, kind, unit_rank).
    type GroupKey = (u8, u8, String, u8);
    type GroupVal = (Provenance, Direction, String, EdgeUnit, Vec<(String, u32)>);
    let mut groups: BTreeMap<GroupKey, GroupVal> = BTreeMap::new();

    for edge in result["edges"].as_array().into_iter().flatten() {
        let conf_str = edge["confidence"].as_str().unwrap_or("unknown");
        let kind = edge["kind"].as_str().unwrap_or("UNKNOWN").to_owned();
        let prov = provenance_from_confidence(conf_str);
        let unit = map_edge_unit(&kind, conf_str);
        let (dir, peer) = if edge["src_id"] == *id && args["direction"] != "in" {
            (
                Direction::Out,
                edge["dst_id"].as_str().unwrap_or_default().to_owned(),
            )
        } else {
            (
                Direction::In,
                edge["src_id"].as_str().unwrap_or_default().to_owned(),
            )
        };
        let prov_rank = match prov {
            Provenance::StaticExact => 0,
            Provenance::StaticHeuristic => 1,
            Provenance::Dynamic => 2,
            Provenance::Unknown => 3,
        };
        let dir_rank = match dir {
            Direction::In => 0,
            Direction::Out => 1,
        };
        let unit_rank = match unit {
            EdgeUnit::Sites => 0,
            EdgeUnit::RuntimeHits => 1,
            EdgeUnit::CoCommits => 2,
        };
        let entry = groups
            .entry((prov_rank, dir_rank, kind.clone(), unit_rank))
            .or_insert_with(|| (prov, dir, kind, unit, Vec::new()));
        if let Some(existing) = entry.4.iter_mut().find(|(p, _)| *p == peer) {
            existing.1 = existing.1.saturating_add(1);
        } else {
            entry.4.push((peer, 1));
        }
    }

    // Exp 18b: compact default peer cap (8 per group) in marain-v03, configurable via `max_peers`.
    let max_peers = args["max_peers"]
        .as_u64()
        .map(|n| (n as usize).clamp(1, ::marain::limits::MAX_EDGES_PER_GROUP))
        .unwrap_or(if include_cpg {
            DEFAULT_V03_MAX_PEERS
        } else {
            ::marain::limits::MAX_EDGES_PER_GROUP
        });

    let edge_groups = groups
        .into_values()
        .map(|(provenance, direction, kind, unit, peers)| {
            let role = include_cpg
                .then(|| cpg_role_for_edge(&kind, direction))
                .flatten();
            let total_peers = peers.len();
            let total_units: u64 = peers.iter().map(|(_, c)| u64::from(*c)).sum();
            let entries = peers
                .into_iter()
                .take(max_peers)
                .map(|(target, count)| NavEdge {
                    target,
                    count,
                    cpg_role: role,
                    taint: Vec::new(),
                })
                .collect();
            EdgeGroup {
                provenance,
                direction,
                kind,
                unit,
                total_peers,
                total_units,
                entries,
            }
        })
        .collect();

    NavFrame {
        root,
        groups: edge_groups,
    }
}

/// One candidate neighbour of an `@ego` focus.
struct EgoPeer {
    /// Distinct incident edges in arrival order, with their direction and quarantine flag.
    edges: Vec<(EgoEdge, Direction, bool)>,
}

/// Diagnostic value of an edge kind, in nominal bits: hidden git coupling and test
/// contracts say the most, direct calls next, declaration boilerplate the least.
fn ego_kind_value(kind: &str) -> f64 {
    match kind {
        "CO_CHANGES_WITH" | "TESTS" => 4.0,
        "CALLS" => 3.0,
        "CONTAINS" => 1.0,
        _ => 2.0,
    }
}

/// Epistemic surprise of one edge, read off its [`EpistemicGrade`]: uncertainty,
/// taint, and quarantine are where defects hide.
fn ego_surprise(grade: &EpistemicGrade) -> f64 {
    let Some(path) = grade.path() else {
        return 0.0;
    };
    let uncertainty = match path.confidence {
        Confidence::Exact => 0.0,
        Confidence::Heuristic | Confidence::Dynamic => 1.0,
        Confidence::Unknown => 0.5,
    };
    uncertainty
        + f64::from(u8::from(!path.taint.is_empty()))
        + f64::from(u8::from(path.quarantined))
}

fn ego_edge_grade(edge: &EgoEdge, quarantined: bool) -> EpistemicGrade {
    edge_grade(
        edge.provenance.as_label(),
        edge.taint.iter().cloned(),
        quarantined,
    )
}

/// Build a one-hop `@ego` map, admitting peers by rate-distortion utility instead of
/// arrival order.
///
/// Every candidate peer is collected first, so `omitted_peers` is exact. Peers are then
/// ranked by, in order:
///
/// 1. **Signal tier.** A peer with any non-`CONTAINS` edge, or any edge carrying
///    epistemic surprise, ranks strictly above a peer with only plain `CONTAINS`
///    declaration edges.
/// 2. **Utility per wire byte**, `sum_e value(kind_e) * idf(kind_e) * (1 + surprise_e)
///    / log2(2 + |peer id|)`, where `idf(kind) = log2(1 + peers / peers_with_kind)` is
///    the specificity of that edge kind within this neighbourhood and the sublinear
///    byte penalty keeps a short informative id ahead of a long one. The value is
///    quantized to `1e-6` before comparison.
/// 3. **Canonical peer id**, ascending, so the order is total and deterministic.
///
/// The top `max_peers` peers are admitted in ranked order, with
/// `nodes.len() <= 1 + max_peers`, `edges.len() <= MAX_EDGES`, and attention cues for
/// the first `min(max_peers, MAX_CUES)` of them.
fn build_ego(id: &V, args: &V, result: &V) -> EgoMap {
    let root_str = id.as_str().unwrap_or_default();
    let edges_arr = result["edges"].as_array().map(Vec::as_slice).unwrap_or(&[]);

    const MAX_NODES: usize = 64;
    const MAX_EDGES: usize = 128;
    const MAX_CUES: usize = 8;

    let max_peers = args["max_peers"]
        .as_u64()
        .map(|n| (n as usize).clamp(1, MAX_NODES - 1))
        .unwrap_or(DEFAULT_V03_MAX_PEERS);
    let max_cues = max_peers.min(MAX_CUES);

    let mut peers: BTreeMap<String, EgoPeer> = BTreeMap::new();
    for edge in edges_arr {
        let field =
            |key: &str, default: &str| edge[key].as_str().unwrap_or(default).trim().to_owned();
        let (src, dst, kind) = (
            field("src_id", ""),
            field("dst_id", ""),
            field("kind", "CALLS"),
        );
        if src.is_empty() || dst.is_empty() || kind.is_empty() || src == dst {
            continue;
        }
        let dir = if src == root_str && args["direction"] != "in" {
            Direction::Out
        } else {
            Direction::In
        };
        let peer = if dir == Direction::Out { &dst } else { &src };
        if peer == root_str {
            continue;
        }
        let taint: BTreeSet<String> = edge["metadata"]["taint"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(V::as_str)
            .map(str::trim)
            .filter(|label| !::marain::atom::is_blank_or_invisible(label))
            .map(str::to_owned)
            .collect();
        let entry = peers
            .entry(peer.clone())
            .or_insert_with(|| EgoPeer { edges: Vec::new() });
        if entry
            .edges
            .iter()
            .any(|(e, _, _)| e.from == src && e.to == dst && e.kind == kind)
        {
            continue;
        }
        entry.edges.push((
            EgoEdge {
                role: cpg_role_for_edge(&kind, dir),
                provenance: provenance_from_confidence(
                    edge["confidence"].as_str().unwrap_or("unknown"),
                ),
                taint: taint
                    .into_iter()
                    .take(::marain::limits::MAX_TAINT_LABELS)
                    .collect(),
                from: src,
                to: dst,
                kind,
            },
            dir,
            edge["metadata"]["quarantined"] == true,
        ));
    }

    let mut peers_with_kind: BTreeMap<&str, usize> = BTreeMap::new();
    for peer in peers.values() {
        let kinds: BTreeSet<&str> = peer.edges.iter().map(|(e, _, _)| e.kind.as_str()).collect();
        for kind in kinds {
            *peers_with_kind.entry(kind).or_insert(0) += 1;
        }
    }
    let total_peers = peers.len();
    let edge_utility = |edge: &EgoEdge, quarantined: bool| {
        let idf = (1.0 + total_peers as f64 / peers_with_kind[edge.kind.as_str()] as f64).log2();
        ego_kind_value(&edge.kind) * idf * (1.0 + ego_surprise(&ego_edge_grade(edge, quarantined)))
    };
    // (plain-boilerplate tier, negated quantized utility per byte, peer id): ascending
    // order of this key is the admission order.
    let mut ranked: Vec<(bool, i64, &String)> = peers
        .iter()
        .map(|(peer_id, peer)| {
            let boilerplate = peer.edges.iter().all(|(e, _, q)| {
                e.kind == "CONTAINS" && ego_surprise(&ego_edge_grade(e, *q)) == 0.0
            });
            let utility: f64 = peer.edges.iter().map(|(e, _, q)| edge_utility(e, *q)).sum();
            let per_byte = utility / (2.0 + peer_id.len() as f64).log2();
            (boilerplate, -((per_byte * 1e6).round() as i64), peer_id)
        })
        .collect();
    ranked.sort();

    let mut nodes = vec![EgoNode {
        id: root_str.to_owned(),
        hop: 0,
        role: None,
        durability: None,
        confidence: None,
    }];
    let mut edges = Vec::new();
    let mut next_hops = Vec::new();
    for (_, _, peer_id) in ranked.into_iter().take(max_peers) {
        if edges.len() >= MAX_EDGES {
            break;
        }
        let peer = &peers[peer_id];
        // The most informative edge names the peer's role and its attention cue; ties
        // keep the first arrival.
        let (lead, lead_dir, _) = peer
            .edges
            .iter()
            .reduce(|best, cand| {
                if edge_utility(&cand.0, cand.2) > edge_utility(&best.0, best.2) {
                    cand
                } else {
                    best
                }
            })
            .expect("a candidate peer has at least one edge");
        // Parallel edges to the same peer aggregate with `⊕`: the strongest evidence wins.
        let confidence =
            aggregate_parallel_grades(peer.edges.iter().map(|(e, _, q)| ego_edge_grade(e, *q)))
                .path()
                .map_or(Confidence::Unknown, |path| path.confidence);
        nodes.push(EgoNode {
            id: peer_id.clone(),
            hop: 1,
            role: lead.role,
            durability: None,
            confidence: (confidence != Confidence::Exact).then_some(confidence),
        });
        if next_hops.len() < max_cues {
            let cue_code = match lead.kind.as_str() {
                "TESTS" => "TEST_COVERAGE",
                "CALLS" if *lead_dir == Direction::In => "CALLER_FANIN",
                "CALLS" => "CALLEE_HOP",
                "CO_CHANGES_WITH" => "COCHANGE_DRIFT",
                _ => "NEIGHBOR_HOP",
            };
            next_hops.push(AttentionCue {
                target: peer_id.clone(),
                priority: (next_hops.len() as u8) + 1,
                cue_code: cue_code.to_owned(),
            });
        }
        let room = MAX_EDGES - edges.len();
        edges.extend(peer.edges.iter().take(room).map(|(e, _, _)| e.clone()));
    }

    EgoMap {
        focus: root_str.to_owned(),
        max_hops: 1,
        omitted_peers: total_peers - (nodes.len() - 1),
        nodes,
        edges,
        next_hops,
    }
}

fn build_frame(tool: &str, args: &V, result: &V, fmt: WireFormat) -> Frame {
    let header = build_header(result, fmt);
    let v03 = fmt.is_explicit();
    let id = &args["symbol_id"];
    let mut markers = Vec::new();

    let body = if result["status"] == "not_found" {
        let raw_query = args.get("query").unwrap_or(id).as_str().unwrap_or_default();
        let query = if ::marain::atom::is_blank_or_invisible(raw_query) {
            "<empty>".to_owned()
        } else {
            raw_query.to_owned()
        };
        FrameBody::NotFound {
            do_not_infer: true,
            query,
        }
    } else if tool == "find" {
        let detail = args["detail"].as_str().unwrap_or("preview");
        let with_docs = args["with_docs"].as_bool().unwrap_or(false);
        let mut syms = Vec::new();
        for row in result["matches"].as_array().into_iter().flatten() {
            if is_quarantined(row) {
                markers.push(Marker::Quarantined {
                    sym: row["symbol_id"].as_str().unwrap_or_default().to_owned(),
                    sig_hash: short_hash(&row["signature_hash"]),
                    body_hash: short_hash(&row["body_hash"]),
                });
            } else {
                syms.push(build_symbol(row, false, detail, v03, with_docs));
            }
        }
        if syms.is_empty() {
            if markers.is_empty() {
                let scope = args["query"]
                    .as_str()
                    .or_else(|| args["name"].as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("find")
                    .to_owned();
                markers.push(Marker::None {
                    scope,
                    direction: None,
                    kind: None,
                });
            }
            FrameBody::Empty
        } else {
            FrameBody::Symbols(syms)
        }
    } else if tool == "deps" {
        if is_quarantined(result) {
            let scope = id
                .as_str()
                .or_else(|| result["symbol_id"].as_str())
                .unwrap_or_default()
                .to_owned();
            let (direction, kind) = scope_filters(args);
            markers.push(Marker::Quarantined {
                sym: scope.clone(),
                sig_hash: short_hash(&result["signature_hash"]),
                body_hash: short_hash(&result["body_hash"]),
            });
            markers.push(Marker::Unknown {
                scope,
                direction,
                kind,
            });
            FrameBody::Empty
        } else if v03 && args["ego"].as_bool() == Some(true) {
            FrameBody::EgoMap(build_ego(id, args, result))
        } else if result["edges"].as_array().is_none_or(Vec::is_empty) {
            let scope = id.as_str().unwrap_or_default().to_owned();
            let (direction, kind) = scope_filters(args);
            markers.push(Marker::None {
                scope,
                direction,
                kind,
            });
            FrameBody::Empty
        } else {
            FrameBody::Navigation(build_nav(id, args, result, v03))
        }
    } else if is_quarantined(result) {
        markers.push(Marker::Quarantined {
            sym: result["symbol_id"].as_str().unwrap_or_default().to_owned(),
            sig_hash: short_hash(&result["signature_hash"]),
            body_hash: short_hash(&result["body_hash"]),
        });
        FrameBody::Empty
    } else {
        FrameBody::Symbols(vec![build_symbol(result, true, "full", v03, true)])
    };

    let mut frame = Frame {
        header,
        body,
        markers,
    };
    let min_q = frame.min_quarantined_count();
    frame.header.quarantined = frame.header.quarantined.map(|q| q.max(min_q));
    frame
}

fn render_ego_with_format(id: &V, args: &V, result: &V, fmt: WireFormat) -> Result<String> {
    let mut frame = build_frame("deps", args, result, fmt);
    let preserve_non_ego = result["status"] == "not_found"
        || is_quarantined(result)
        || matches!(frame.body, FrameBody::NotFound { .. } | FrameBody::Error(_))
        || frame.has_quarantined_evidence();
    if !preserve_non_ego {
        frame.body = FrameBody::EgoMap(build_ego(id, args, result));
        frame.markers.retain(|m| !matches!(m, Marker::None { .. }));
    }
    ::marain::try_encode(&frame).map_err(|e| anyhow::anyhow!("marain encode failed: {e}"))
}

/// Render a bounded `@ego` neighborhood view in Marain v0.3 with explicit `current-attention` cues.
pub fn render_ego_v03(id: &V, args: &V, result: &V) -> Result<String> {
    render_ego_with_format(id, args, result, WireFormat::V03)
}

/// Render a bounded `@ego` neighborhood view in opt-in Marain-1 (`@1.0`, A6 "sigil rings").
pub fn render_ego_v1(id: &V, args: &V, result: &V) -> Result<String> {
    render_ego_with_format(id, args, result, WireFormat::V1)
}

fn render(tool: &str, args: &V, result: &V) -> Result<String> {
    if tool == "graph-check" {
        return render_graph_check(result, WireFormat::Legacy);
    }
    ::marain::try_encode(&build_frame(tool, args, result, WireFormat::Legacy))
        .map_err(|e| anyhow::anyhow!("marain encode failed: {e}"))
}

// Keep untrusted identifiers on one line.
fn atom(v: &V) -> String {
    match v.as_str() {
        Some(s)
            if !s.is_empty()
                && !s.contains(|c: char| {
                    c.is_whitespace() || c.is_control() || matches!(c, '"' | '\\')
                }) =>
        {
            s.to_owned()
        }
        _ => v.to_string(),
    }
}

/// Project a `graph-check` result as the canonical Marain header followed by a
/// `@graph_check` gate summary. The header comes from the shared `marain` codec;
/// the gate lines are a Leyline extension that the codec has no frame body for.
fn render_graph_check(result: &V, fmt: WireFormat) -> Result<String> {
    let header = ::marain::try_encode(&Frame {
        header: build_header(result, fmt),
        body: FrameBody::Empty,
        markers: Vec::new(),
    })
    .map_err(|e| anyhow::anyhow!("marain encode failed: {e}"))?;
    let mut out = header.trim_end().to_owned();
    out.push('\n');
    let ok = result["ok"].as_bool().unwrap_or(false);
    let cycles = result["cycles"].as_array();
    let cycle_count = cycles.map_or(0, Vec::len);
    let quarantined = result["quarantined_files"].as_array();
    let quarantined_count = quarantined.map_or(0, Vec::len);
    let symlinks = result["symlinked_files"].as_array();
    let symlink_count = symlinks.map_or(0, Vec::len);
    let errors = result["errors"].as_array();
    write!(
        out,
        "@graph_check ok={ok} cycles={cycle_count} files={} edges={}",
        result["checked_files"], result["resolved_import_edges"]
    )
    .unwrap();
    if quarantined_count > 0 {
        write!(out, " quarantined={quarantined_count}").unwrap();
    }
    if symlink_count > 0 {
        write!(out, " symlinks={symlink_count}").unwrap();
    }
    for cycle in cycles.into_iter().flatten() {
        let path = cycle["nodes"]
            .as_array()
            .map(|nodes| nodes.iter().map(atom).collect::<Vec<_>>().join(" -> "))
            .unwrap_or_else(|| atom(&cycle["path"]));
        write!(out, "\n  @cycle [{}] {path}", atom(&cycle["language"])).unwrap();
    }
    for file in quarantined.into_iter().flatten() {
        write!(out, "\n  @quarantined_file {}", atom(file)).unwrap();
    }
    for file in symlinks.into_iter().flatten() {
        write!(out, "\n  @symlinked_file {}", atom(file)).unwrap();
    }
    for err in errors.into_iter().flatten() {
        write!(out, "\n  @error {}", atom(err)).unwrap();
    }
    Ok(out)
}

/// Full Marain v0.3 serializer (`@ok/0.3`, `act=ASSERT|PETITION`, `dur=...`,
/// Exp 18 explicit-framing emission, CPG roles, and optional `@ego` projection).
pub fn render_v03(tool: &str, args: &V, result: &V) -> Result<String> {
    if tool == "graph-check" {
        return render_graph_check(result, WireFormat::V03);
    }
    ::marain::try_encode(&build_frame(tool, args, result, WireFormat::V03))
        .map_err(|e| anyhow::anyhow!("marain encode failed: {e}"))
}

/// Opt-in Marain-1 (`@1.0`, A6 "sigil rings") serializer carrying the same
/// semantic frame as [`render_v03`]. Refuses `graph-check`, which is a Leyline
/// extension without a canonical Marain-1 frame body.
pub fn render_v1(tool: &str, args: &V, result: &V) -> Result<String> {
    if tool == "graph-check" {
        anyhow::bail!(
            "graph-check does not emit canonical Marain-1 frames and cannot run with format marain-1"
        );
    }
    ::marain::try_encode(&build_frame(tool, args, result, WireFormat::V1))
        .map_err(|e| anyhow::anyhow!("marain encode failed: {e}"))
}

/// Canonical Marain v0.3 consumer helper backed by `marain::decode`:
/// decodes the frame and extracts its `act=<ASSERT|PETITION>` illocutionary tag.
pub fn parse_v03_illocution(wire: &str) -> Result<&'static str> {
    let frame = ::marain::decode(wire).map_err(|e| anyhow::anyhow!("{e}"))?;
    ensure!(
        frame.header.version.as_deref() == Some(::marain::PROTOCOL_VERSION),
        "expected @ok/0.3 header"
    );
    let act = frame
        .header
        .illocution
        .context("missing act= illocutionary tag in @ok/0.3 header")?;
    Ok(act.as_str())
}

/// Canonical Marain-1 (`@1.0`) consumer helper backed by `marain::decode`:
/// decodes the frame and extracts its `!`/`?` (`ASSERT`/`PETITION`) illocutionary tag.
pub fn parse_v1_illocution(wire: &str) -> Result<&'static str> {
    let frame = ::marain::decode(wire).map_err(|e| anyhow::anyhow!("{e}"))?;
    ensure!(
        frame.header.version.as_deref() == Some(::marain::MARAIN1_VERSION),
        "expected @1.0 header"
    );
    let act = frame
        .header
        .illocution
        .context("missing stance sigil in @1.0 header")?;
    Ok(act.as_str())
}

#[cfg(test)]
#[path = "marain_tests.rs"]
mod tests;
