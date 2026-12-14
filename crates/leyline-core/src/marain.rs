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

impl Engine {
    pub fn run_marain(&mut self, tool: &str, args: &V) -> Result<(V, String)> {
        self.run_marain_inner(tool, args, false)
    }

    /// Run a read query and project it into full Marain v0.3 explicit framing
    /// (`@ok/0.3`, illocutionary `ASSERT`/`PETITION` tags, durability/confidence
    /// metadata, CPG roles, and `@ego` neighborhood view with `current-attention` cues).
    pub fn run_marain_v03(&mut self, tool: &str, args: &V) -> Result<(V, String)> {
        self.run_marain_inner(tool, args, true)
    }

    fn run_marain_inner(&mut self, tool: &str, args: &V, v03: bool) -> Result<(V, String)> {
        ensure!(
            matches!(tool, "find" | "read" | "deps" | "graph-check"),
            "Marain requires a read tool"
        );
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
        let text = if v03 {
            render_v03(tool, args, &result)?
        } else {
            render(tool, args, &result)?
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

fn build_header(result: &V, v03: bool) -> Header {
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

    Header {
        version: v03.then(|| ::marain::PROTOCOL_VERSION.to_owned()),
        task: meta["task_id"].as_str().unwrap_or("cli").to_owned(),
        updated: meta["indexed_files_updated"].as_u64().unwrap_or(0),
        inv,
        quarantined: Some(quarantined_count),
        loop_signal: LoopSignal::new(
            signal["action"].as_str().unwrap_or("ok"),
            signal["hit_count"].as_u64().unwrap_or(0),
        ),
        illocution: v03.then_some(if is_petition {
            Illocution::Petition
        } else {
            Illocution::Assert
        }),
        // Exp 18b: omit default `dur=durable`; emit `dur=` only when non-default.
        durability: (v03 && is_petition).then_some(Durability::Volatile),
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

fn build_frame(tool: &str, args: &V, result: &V, v03: bool) -> Frame {
    let header = build_header(result, v03);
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

/// Render a bounded `@ego` neighborhood view with explicit `current-attention` next-hop cues.
pub fn render_ego_v03(id: &V, args: &V, result: &V) -> Result<String> {
    let mut frame = build_frame("deps", args, result, true);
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

fn render(tool: &str, args: &V, result: &V) -> Result<String> {
    if tool == "graph-check" {
        return render_graph_check(result, false);
    }
    ::marain::try_encode(&build_frame(tool, args, result, false))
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
fn render_graph_check(result: &V, v03: bool) -> Result<String> {
    let header = ::marain::try_encode(&Frame {
        header: build_header(result, v03),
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
        return render_graph_check(result, true);
    }
    ::marain::try_encode(&build_frame(tool, args, result, true))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> V {
        json!({"status":"ok","_meta":{"task_id":"r7","indexed_files_updated":1,
            "invalidated_claims":["c1","c2"],"quarantined_symbols":[],
            "loop_signal":{"action":"warn","hit_count":2}},
            "symbol_id":"a.py:f","kind":"function","start_line":3,"end_line":4,
            "signature_hash":"abcdef012345","body_hash":"123456789abc","doc_hash":"feedface7",
            "signature":"def f():","source":"def f():\n    pass"})
    }

    #[test]
    fn read_and_find_shapes_roundtrip_via_marain_decode() {
        let mut row = fixture();
        let header = "@ok task=r7 updated=1 inv=[c1,c2] quarantined=0 loop=warn(2)\n";
        let span = "a.py:f [function L3-4] sig=abcdef01 body=12345678";
        row["imports"] = json!(["import os"]);
        let src = "def f():\n    pass";
        assert_eq!(src.len(), 17);
        let read_wire = render("read", &json!({}), &row).unwrap();
        assert_eq!(
            read_wire,
            format!("{header}@sym {span} doc=feedface\n@imports 1\n  import os\n@src 17\n{src}")
        );
        assert!(::marain::decode(&read_wire).is_ok());

        // Multi-byte UTF-8 source length check (Drift bug #2): bytes != chars
        let mut utf8_row = fixture();
        let utf8_src = "fn f() { \"⚙é\" }";
        assert_ne!(utf8_src.len(), utf8_src.chars().count());
        utf8_row["source"] = json!(utf8_src);
        let utf8_wire = render("read", &json!({}), &utf8_row).unwrap();
        assert!(utf8_wire.ends_with(&format!("\n@src {}\n{utf8_src}", utf8_src.len())));
        assert!(::marain::decode(&utf8_wire).is_ok());

        let hits = json!({"matches":[row],"_meta":row["_meta"]});
        for (detail, suffix) in [
            ("fold", ""),
            ("preview", " :: def f():"),
            ("full", " :: def f():\n@src 17\ndef f():\n    pass"),
        ] {
            let wire = render("find", &json!({"detail":detail}), &hits).unwrap();
            assert_eq!(wire, format!("{header}{span}{suffix}"));
            assert!(::marain::decode(&wire).is_ok());
        }
    }

    #[test]
    fn directed_edges_v03_explicit_framing_and_decode() {
        let mut v = fixture();
        v["edges"] = json!([
            {"src_id":"tests.py:t","dst_id":"a.py:f","kind":"TESTS","confidence":"static_heuristic"},
            {"src_id":"a.py:f","dst_id":"b.py:g","kind":"CALLS","confidence":"static_exact"},
            {"src_id":"a.py:f","dst_id":"b.py:h","kind":"CALLS","confidence":"static_exact"}]);
        let text = render_v03("deps", &json!({"symbol_id":"a.py:f"}), &v).unwrap();
        assert!(text.contains("\n@ a.py:f\n"), "{text}");
        assert!(
            text.contains("  exact out CALLS 2 sites=2\n    b.py:g"),
            "{text}"
        );
        assert!(
            text.contains("  heuristic in TESTS 1 sites=1\n    tests.py:t"),
            "{text}"
        );
        assert!(!text.contains("--["), "legacy v0.1 arrows must be removed");
        assert!(!text.contains("\n      "), "no 6-space nested leaves");
        assert!(::marain::decode(&text).is_ok());

        // Unversioned legacy `render` uses legacy arrow/glyph framing and still decodes cleanly.
        let legacy = render("deps", &json!({"symbol_id":"a.py:f"}), &v).unwrap();
        assert!(legacy.contains("  = -> CALLS 2 sites=2\n"), "{legacy}");
        assert!(legacy.contains("  ~ <- TESTS 1 sites=1\n"), "{legacy}");
        assert!(::marain::decode(&legacy).is_ok());
    }

    #[test]
    fn v03_illocution_durability_ego_and_at_prefix_guard() {
        let mut v = fixture();
        v["_meta"]["invalidated_claims"] = json!([]);
        v["edges"] = json!([
            {"src_id":"@leaked.py:f","dst_id":"a.py:f","kind":"TESTS","confidence":"static_exact"},
            {"src_id":"a.py:f","dst_id":"b.py:g","kind":"CALLS","confidence":"static_heuristic"}
        ]);

        let deps_v03 = render_v03("deps", &json!({"symbol_id":"a.py:f"}), &v).unwrap();
        assert!(deps_v03.starts_with("@ok/0.3 task=r7 "));
        assert!(deps_v03.contains(" act=ASSERT\n"));
        assert!(!deps_v03.contains("dur=durable"));
        assert!(deps_v03.contains("\"@leaked.py:f\" role=guard"));
        assert_eq!(parse_v03_illocution(&deps_v03).unwrap(), "ASSERT");
        let decoded_deps = ::marain::decode(&deps_v03).unwrap();
        assert_eq!(
            decoded_deps.header.effective_durability(),
            Durability::Durable
        );

        let ego_v03 = render_v03("deps", &json!({"symbol_id":"a.py:f","ego":true}), &v).unwrap();
        assert!(ego_v03.contains("@ego focus=a.py:f hops=1 "));
        assert!(ego_v03.contains("  current-attention b.py:g "));
        assert!(::marain::decode(&ego_v03).is_ok());

        v["_meta"]["invalidated_claims"] = json!(["c1"]);
        let pet_v03 = render_v03("read", &json!({"symbol_id":"a.py:f"}), &v).unwrap();
        assert!(pet_v03.contains(" act=PETITION dur=volatile\n"));
        assert!(!pet_v03.contains("sig="));
        assert!(pet_v03.contains("@src 17\ndef f():\n    pass"));
        assert_eq!(parse_v03_illocution(&pet_v03).unwrap(), "PETITION");

        assert!(
            parse_v03_illocution(
                "@ok/0.3 task=r7 updated=0 inv=[] quarantined=0 loop=ok(1) act=ASSERT?"
            )
            .is_err()
        );
    }

    #[test]
    fn miss_and_frozen_symbol() {
        let mut v = fixture();
        v["status"] = json!("not_found");
        let text = render("find", &json!({"query":"x\"\n@src"}), &v).unwrap();
        assert!(text.ends_with(r#"@not_found do_not_infer=true query="x\"\n@src""#));
        assert!(::marain::decode(&text).is_ok());
        v["status"] = json!("quarantined");
        let text = render("read", &json!({}), &v).unwrap();
        assert!(text.ends_with("@quarantined sym=a.py:f sig=abcdef01 body=12345678"));
        assert!(!text.contains("@src"));
        assert!(::marain::decode(&text).is_ok());
    }

    #[test]
    fn build_nav_caps_entries_at_marain_limit_and_preserves_totals() {
        let cap = ::marain::limits::MAX_EDGES_PER_GROUP;
        let overflow = cap + 5;
        let mut edges = Vec::with_capacity(overflow + 1);
        for i in 0..overflow {
            edges.push(json!({
                "src_id": format!("c.rs:caller_{i}"),
                "dst_id": "a.rs:target",
                "kind": "CALLS",
                "confidence": "static_exact"
            }));
        }
        // Add a second call site for caller_0 so total_units == overflow + 1
        edges.push(json!({
            "src_id": "c.rs:caller_0",
            "dst_id": "a.rs:target",
            "kind": "CALLS",
            "confidence": "static_exact"
        }));
        let mut v = fixture();
        v["edges"] = V::Array(edges);

        let nav = build_nav(
            &json!("a.rs:target"),
            &json!({"symbol_id":"a.rs:target","max_peers":cap}),
            &v,
            true,
        );
        assert_eq!(nav.groups.len(), 1);
        let group = &nav.groups[0];
        assert_eq!(group.entries.len(), cap);
        assert_eq!(group.total_peers, overflow);
        assert_eq!(group.total_units, (overflow + 1) as u64);

        let wire = render_v03(
            "deps",
            &json!({"symbol_id":"a.rs:target","max_peers":cap}),
            &v,
        )
        .unwrap();
        let decoded = ::marain::decode(&wire).expect("capped nav frame must decode cleanly");
        match decoded.body {
            FrameBody::Navigation(dnav) => {
                assert_eq!(dnav.groups[0].entries.len(), cap);
                assert_eq!(dnav.groups[0].total_peers, overflow);
                assert_eq!(dnav.groups[0].total_units, (overflow + 1) as u64);
            }
            other => panic!("expected Navigation body, got {other:?}"),
        }
    }

    #[test]
    fn graph_check_marain_escapes_nodes_and_renders_quarantined() {
        let v = json!({
            "status": "cycles_detected",
            "ok": false,
            "checked_files": 3,
            "resolved_import_edges": 2,
            "cycles": [{
                "language": "python",
                "nodes": ["a b.py", "bad\nfile.py", "a b.py"],
                "path": "a b.py -> bad\nfile.py -> a b.py"
            }],
            "quarantined_files": ["broken file.py"],
            "symlinked_files": ["link.py"],
            "_meta": fixture()["_meta"],
        });
        let text = render("graph-check", &json!({"cycles": true}), &v).unwrap();
        assert!(text.starts_with("@ok task=r7 "), "{text}");
        assert!(
            text.contains(
                "@graph_check ok=false cycles=1 files=3 edges=2 quarantined=1 symlinks=1"
            ),
            "{text}"
        );
        assert!(
            text.contains("\n  @cycle [python] \"a b.py\" -> \"bad\\nfile.py\" -> \"a b.py\""),
            "{text}"
        );
        assert!(
            text.contains("\n  @quarantined_file \"broken file.py\""),
            "{text}"
        );
        assert!(text.contains("\n  @symlinked_file link.py"), "{text}");
    }

    #[test]
    fn exp18b_compact_v03_peer_cap_docstring_trim_and_default_metadata_omission() {
        // 1. Default peer cap (8) on deps --format marain-v03 with explicit truncation marker
        let mut edges = Vec::new();
        for i in 0..20 {
            edges.push(json!({
                "src_id": format!("src/c_{i}.rs:caller_{i}"),
                "dst_id": "src/auth.rs:verify",
                "kind": "CALLS",
                "confidence": "static_exact"
            }));
        }
        let mut v = fixture();
        v["_meta"]["invalidated_claims"] = json!([]);
        v["edges"] = V::Array(edges);

        let compact_deps =
            render_v03("deps", &json!({"symbol_id":"src/auth.rs:verify"}), &v).unwrap();
        let full_deps = render_v03(
            "deps",
            &json!({"symbol_id":"src/auth.rs:verify","max_peers":20}),
            &v,
        )
        .unwrap();
        assert!(
            compact_deps.len() < full_deps.len(),
            "compact deps ({} B) must be smaller than uncapped ({} B)",
            compact_deps.len(),
            full_deps.len()
        );
        assert!(
            compact_deps.contains("total=20 displayed=8 omitted=12 sites=20/8"),
            "missing truncation marker:\n{compact_deps}"
        );
        assert!(!compact_deps.contains("dur=durable"));
        let decoded_deps = ::marain::decode(&compact_deps).unwrap();
        assert_eq!(
            decoded_deps.header.effective_durability(),
            Durability::Durable
        );
        match &decoded_deps.body {
            FrameBody::Navigation(nav) => {
                assert_eq!(nav.groups[0].entries.len(), DEFAULT_V03_MAX_PEERS);
                assert_eq!(nav.groups[0].total_peers, 20);
                assert_eq!(nav.groups[0].omitted_peers(), 12);
            }
            other => panic!("expected Navigation, got {other:?}"),
        }

        // 2. Trim full docstrings in compact find --format marain-v03 + omit dur=durable/conf=exact
        let mut row = fixture();
        row["signature"] = json!(
            "/// Verify an incoming token against the active session store. /// Returns an error if expired or revoked. pub fn verify(tok: &str) -> Result<bool>"
        );
        let hits = json!({"matches":[row],"_meta":{"task_id":"r7","indexed_files_updated":0,"invalidated_claims":[],"quarantined_symbols":[],"loop_signal":{"action":"ok","hit_count":1}}});

        let compact_find = render_v03("find", &json!({"detail":"preview"}), &hits).unwrap();
        let docs_find =
            render_v03("find", &json!({"detail":"preview","with_docs":true}), &hits).unwrap();
        assert!(
            compact_find.len() < docs_find.len(),
            "compact find ({} B) must be smaller than --with-docs ({} B)",
            compact_find.len(),
            docs_find.len()
        );
        assert!(compact_find.contains(":: pub fn verify(tok: &str) -> Result<bool>"));
        assert!(!compact_find.contains("Verify an incoming token"));
        assert!(!compact_find.contains("dur=durable"));
        assert!(!compact_find.contains("conf=exact"));
        assert!(docs_find.contains("Verify an incoming token"));

        // Bijective marain::decode round-trip + default durability/confidence recovery
        let decoded_find = ::marain::decode(&compact_find).unwrap();
        assert_eq!(::marain::try_encode(&decoded_find).unwrap(), compact_find);
        assert_eq!(
            decoded_find.header.effective_durability(),
            Durability::Durable
        );
        match &decoded_find.body {
            FrameBody::Symbols(syms) => {
                assert_eq!(syms.len(), 1);
                assert_eq!(syms[0].effective_durability(), Durability::Durable);
                assert_eq!(syms[0].effective_confidence(), Confidence::Exact);
            }
            other => panic!("expected Symbols, got {other:?}"),
        }
    }

    #[test]
    fn strip_docstrings_handles_doc_attrs_escaped_strings_nested_brackets_and_fold() {
        // #[doc = ...] with escaped quotes and nested brackets (kills ade1a23b, 1bf8fee7, 1085a9e2, 29fa16ef, 944ea6d0)
        assert_eq!(
            strip_docstrings_from_signature(
                r#"#[doc = "hello \"world\" [nested]"] pub fn alpha() -> i32"#
            ),
            "pub fn alpha() -> i32"
        );
        // #![doc = ...] inner attribute (kills 045839c8)
        assert_eq!(
            strip_docstrings_from_signature(r#"#![doc = "inner [x]"] pub fn beta()"#),
            "pub fn beta()"
        );
        // Nested attribute brackets inside #[doc(...)]
        assert_eq!(
            strip_docstrings_from_signature("#[doc(cfg(feature = \"a\"))] pub fn gamma()"),
            "pub fn gamma()"
        );
        // /// and //! single-line previews (kills 15a1e73c, 552de588)
        assert_eq!(
            strip_docstrings_from_signature("/// doc one /// doc two pub fn delta()"),
            "pub fn delta()"
        );
        assert_eq!(
            strip_docstrings_from_signature("//! module doc pub fn epsilon()"),
            "pub fn epsilon()"
        );
        // fold mode on find vs non-find tool (kills 82dc9856)
        let row = json!({
            "symbol_id": "src/a.rs:f",
            "file_path": "src/a.rs",
            "name": "f",
            "kind": "fn",
            "start_line": 1,
            "end_line": 2,
            "signature": "pub fn f()",
            "match_kind": "exact"
        });
        let hits = json!({"matches":[row],"_meta":{"task_id":"t-fold","indexed_files_updated":0,"invalidated_claims":[],"quarantined_symbols":[],"loop_signal":{"action":"ok","hit_count":1}}});
        let folded = render_v03("find", &json!({"detail":"fold"}), &hits).unwrap();
        let preview = render_v03("find", &json!({"detail":"preview"}), &hits).unwrap();
        assert!(!folded.contains(":: pub fn f()"));
        assert!(preview.contains(":: pub fn f()"));
        // split_symbol_id skips `::` and splits only on single `:` (kills d298aba3)
        assert_eq!(
            split_symbol_id("src/a.rs:Foo::bar"),
            ("src/a.rs".into(), Some("Foo::bar".into()))
        );
        assert_eq!(split_symbol_id("a::b:c"), ("a::b".into(), Some("c".into())));

        // Engine::run_marain_v03 fold mode strips signature from JSON while keeping v03 hashes (kills 82dc9856)
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("src/a.rs"),
            "pub fn fold_target() -> i32 { 1 }\n",
        )
        .unwrap();
        let db = dir.path().join("index.db");
        let mut engine = Engine::open(dir.path(), &db).unwrap();
        let (folded_json, folded_wire) = engine
            .run_marain_v03("find", &json!({"query": "fold_target", "detail": "fold"}))
            .unwrap();
        let first = &folded_json["matches"][0];
        assert!(first.get("symbol_id").is_some());
        assert!(first.get("signature").is_none());
        assert!(folded_wire.contains("fold_target"));
    }

    #[test]
    fn bandit_bob_r5_0002_strip_docstrings_char_quote_and_nested_block_doc() {
        // Char literal '"' in single-line collapsed `///` doc comment must not erase signature.
        assert_eq!(
            strip_docstrings_from_signature(
                r#"/// handles '"' quotes pub fn parse_quote(x: u32) -> u32"#
            ),
            "pub fn parse_quote(x: u32) -> u32"
        );
        assert_eq!(
            strip_docstrings_from_signature(
                "/// handles '\"' quotes\npub fn parse_quote(x: u32) -> u32"
            ),
            "pub fn parse_quote(x: u32) -> u32"
        );
        // Unmatched double quote in collapsed `///` doc comment must not swallow signature.
        assert_eq!(
            strip_docstrings_from_signature(
                r#"/// handles unmatched " quote pub fn parse_quote_unmatched(x: u32) -> u32"#
            ),
            "pub fn parse_quote_unmatched(x: u32) -> u32"
        );
        // Nested `/** /* */ */` and `/*! /* */ */` Rust block doc comments must track depth.
        assert_eq!(
            strip_docstrings_from_signature(
                "/** outer /* inner */ still_comment */\npub fn nested_doc(x: u32) -> u32"
            ),
            "pub fn nested_doc(x: u32) -> u32"
        );
        assert_eq!(
            strip_docstrings_from_signature(
                "/*! outer /* inner /* deep */ */ still_comment */ pub fn inner_nested_doc()"
            ),
            "pub fn inner_nested_doc()"
        );

        // End-to-end marain-v03 find repro matching bandit_bob_r5.jsonl.
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("src/lib.rs"),
            "/// handles '\"' quotes\npub fn parse_quote(x: u32) -> u32 { x }\n\n/** outer /* inner */ still_comment */\npub fn nested_doc(x: u32) -> u32 { x }\n",
        )
        .unwrap();
        let db = dir.path().join("index.db");
        let mut engine = Engine::open(dir.path(), &db).unwrap();

        let (_, quote_wire) = engine
            .run_marain_v03("find", &json!({"query": "parse_quote"}))
            .unwrap();
        assert!(
            quote_wire.contains(":: pub fn parse_quote(x: u32) -> u32"),
            "parse_quote signature must be preserved: {quote_wire}"
        );

        let (_, nested_wire) = engine
            .run_marain_v03("find", &json!({"query": "nested_doc"}))
            .unwrap();
        assert!(
            nested_wire.contains(":: pub fn nested_doc(x: u32) -> u32"),
            "nested_doc signature must be preserved cleanly: {nested_wire}"
        );
        assert!(
            !nested_wire.contains("still_comment"),
            "nested block doc comment text must be stripped: {nested_wire}"
        );
    }

    #[test]
    fn regression_bb_r17_0002_ego_preserves_not_found_quarantined_empty_find_and_self_loop() {
        // 1. render_ego_v03 must preserve NotFound instead of fabricating an @ego map.
        let nf_args = json!({"symbol_id": "src/missing.rs::ghost"});
        let nf_res = json!({"status": "not_found"});
        let nf_wire = render_ego_v03(&nf_args["symbol_id"], &nf_args, &nf_res).unwrap();
        assert!(
            nf_wire.contains("@not_found"),
            "render_ego_v03 must preserve @not_found: {nf_wire}"
        );
        assert!(
            !nf_wire.contains("@ego "),
            "render_ego_v03 must not fabricate @ego for not_found: {nf_wire}"
        );

        // 2. render_ego_v03 must preserve quarantined/unknown markers instead of fabricating @ego.
        let q_args = json!({"symbol_id": "src/broken.rs::bad"});
        let q_res = json!({
            "status": "quarantined",
            "quarantined": true,
            "symbol_id": "src/broken.rs::bad",
            "signature_hash": "0123456789abcdef",
            "body_hash": "fedcba9876543210"
        });
        let q_wire = render_ego_v03(&q_args["symbol_id"], &q_args, &q_res).unwrap();
        assert!(
            q_wire.contains("@quarantined") && q_wire.contains("@unknown"),
            "render_ego_v03 must preserve @quarantined and @unknown: {q_wire}"
        );
        assert!(
            !q_wire.contains("@ego "),
            "render_ego_v03 must not fabricate @ego for quarantined symbol: {q_wire}"
        );

        // 3. Empty find emits explicit @none marker rather than bare empty frame.
        let find_wire = render_v03(
            "find",
            &json!({"query": "no_such_symbol"}),
            &json!({"status": "ok", "matches": []}),
        )
        .unwrap();
        assert!(
            find_wire.contains("@none "),
            "empty find must emit explicit @none marker: {find_wire}"
        );

        // 4. build_ego filters empty edge IDs and omits focus self-loop from next_hops cues.
        let ego_args = json!({"symbol_id": "src/a.rs::focus", "direction": "out"});
        let ego_res = json!({
            "status": "ok",
            "edges": [
                {"src_id": "", "dst_id": "src/b.rs::peer", "kind": "CALLS", "confidence": "exact"},
                {"src_id": "src/a.rs::focus", "dst_id": "", "kind": "CALLS", "confidence": "exact"},
                {"src_id": "src/a.rs::focus", "dst_id": "src/b.rs::peer", "kind": "", "confidence": "exact"},
                {"src_id": "src/a.rs::focus", "dst_id": "src/a.rs::focus", "kind": "CALLS", "confidence": "exact"},
                {"src_id": "src/a.rs::focus", "dst_id": "src/b.rs::peer", "kind": "CALLS", "confidence": "exact"}
            ]
        });
        let ego_wire = render_ego_v03(&ego_args["symbol_id"], &ego_args, &ego_res).unwrap();
        let decoded = ::marain::decode(&ego_wire).expect("ego wire must decode cleanly");
        match decoded.body {
            FrameBody::EgoMap(ego) => {
                assert!(ego.nodes.iter().all(|n| !n.id.is_empty()));
                assert!(
                    ego.next_hops.iter().all(|c| c.target != "src/a.rs::focus"),
                    "self-loop must not produce a current-attention cue targeting focus: {:?}",
                    ego.next_hops
                );
                assert!(
                    ego.next_hops.iter().any(|c| c.target == "src/b.rs::peer"),
                    "valid neighbor must still produce an attention cue"
                );
            }
            other => panic!("expected EgoMap, got {other:?}"),
        }
    }

    #[test]
    fn whet_r30_unclosed_block_comment_trailing_slash_or_star_no_oob() {
        // Kills foil-leyline-4fa8ac21 (`while i + 1 < bytes.len()` -> `<=`).
        // Trailing `*` or `/` at index `bytes.len() - 1` triggers OOB read of `bytes[i + 1]`
        // when the loop condition allows `i + 1 == bytes.len()`.
        assert_eq!(find_nested_block_comment_end("*"), None);
        assert_eq!(find_nested_block_comment_end("/"), None);
        assert_eq!(find_nested_block_comment_end("unclosed *"), None);
        assert_eq!(strip_docstrings_from_signature("/** unclosed *"), "");
        assert_eq!(strip_docstrings_from_signature("/*! unclosed /"), "");
    }

    #[test]
    fn regression_tycho_exp53_0001_ego_max_peers_caps_contains_and_emits_omitted_peers() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        let mut src = String::new();
        for i in 0..50 {
            src.push_str(&format!("pub fn sym_{i:02}(x: i32) -> i32 {{ x + {i} }}\n"));
        }
        fs::write(dir.path().join("src/big.rs"), &src).unwrap();
        let db = dir.path().join("ley.db");
        let mut engine = Engine::open(dir.path(), &db).unwrap();

        // Explicit --max-peers 4 caps CONTAINS peers to 4, stays O(1) bounded (< 800 B),
        // emits accurate omitted_peers=46, and round-trips bijectively through marain::decode_orth.
        let (_, wire_4) = engine
            .run_marain_v03(
                "deps",
                &json!({"symbol_id": "src/big.rs", "ego": true, "max_peers": 4}),
            )
            .unwrap();
        assert!(
            wire_4.len() < 800,
            "capped @ego output must stay O(1) bounded (< 800 B), got {} B:\n{wire_4}",
            wire_4.len()
        );
        assert!(
            wire_4.contains(
                "@ego focus=src/big.rs hops=1 nodes=5 edges=4 attention=4 omitted_peers=46\n"
            ),
            "expected accurate omitted_peers=46 header:\n{wire_4}"
        );
        let decoded_4 = ::marain::decode_orth(&wire_4).expect("capped @ego must pass decode_orth");
        match &decoded_4.body {
            FrameBody::EgoMap(ego) => {
                assert_eq!(ego.nodes.len(), 5);
                assert_eq!(ego.edges.len(), 4);
                assert_eq!(ego.next_hops.len(), 4);
                assert_eq!(ego.omitted_peers, 46);
            }
            other => panic!("expected EgoMap, got {other:?}"),
        }
        assert_eq!(::marain::encode_orth(&decoded_4).unwrap(), wire_4);

        // Default max_peers (DEFAULT_V03_MAX_PEERS == 8) also bounds @ego deterministically.
        let (_, wire_default) = engine
            .run_marain_v03("deps", &json!({"symbol_id": "src/big.rs", "ego": true}))
            .unwrap();
        assert!(
            wire_default.contains(
                "@ego focus=src/big.rs hops=1 nodes=9 edges=8 attention=8 omitted_peers=42\n"
            ),
            "expected default cap omitted_peers=42 header:\n{wire_default}"
        );
        let decoded_default = ::marain::decode_orth(&wire_default)
            .expect("default-capped @ego must pass decode_orth");
        match &decoded_default.body {
            FrameBody::EgoMap(ego) => {
                assert_eq!(ego.nodes.len(), 1 + DEFAULT_V03_MAX_PEERS);
                assert_eq!(ego.edges.len(), DEFAULT_V03_MAX_PEERS);
                assert_eq!(ego.next_hops.len(), DEFAULT_V03_MAX_PEERS);
                assert_eq!(ego.omitted_peers, 50 - DEFAULT_V03_MAX_PEERS);
            }
            other => panic!("expected EgoMap, got {other:?}"),
        }

        // Uncapped (max_peers >= 50) omits `omitted_peers=` from the header.
        let (_, wire_all) = engine
            .run_marain_v03(
                "deps",
                &json!({"symbol_id": "src/big.rs", "ego": true, "max_peers": 50}),
            )
            .unwrap();
        assert!(
            !wire_all.contains("omitted_peers="),
            "uncapped @ego must omit omitted_peers=0:\n{wire_all}"
        );
        let decoded_all =
            ::marain::decode_orth(&wire_all).expect("uncapped @ego must pass decode_orth");
        match &decoded_all.body {
            FrameBody::EgoMap(ego) => {
                assert_eq!(ego.nodes.len(), 51);
                assert_eq!(ego.edges.len(), 50);
                assert_eq!(ego.omitted_peers, 0);
            }
            other => panic!("expected EgoMap, got {other:?}"),
        }

        // render_ego_v03 also honors max_peers and counts omitted_peers accurately beyond MAX_EDGES.
        let mut many_edges = Vec::new();
        for i in 0..150 {
            many_edges.push(json!({
                "src_id": "src/huge.rs",
                "dst_id": format!("src/huge.rs:f_{i:03}"),
                "kind": "CONTAINS",
                "confidence": "static_exact"
            }));
        }
        let huge_res = json!({"status": "ok", "edges": many_edges});
        let huge_args = json!({"symbol_id": "src/huge.rs", "max_peers": 4});
        let huge_wire = render_ego_v03(&json!("src/huge.rs"), &huge_args, &huge_res).unwrap();
        assert!(
            huge_wire.contains("nodes=5 edges=4 attention=4 omitted_peers=146\n"),
            "omitted_peers must count all distinct peers beyond MAX_EDGES:\n{huge_wire}"
        );
        let decoded_huge =
            ::marain::decode_orth(&huge_wire).expect("huge capped @ego must pass decode_orth");
        match decoded_huge.body {
            FrameBody::EgoMap(ego) => assert_eq!(ego.omitted_peers, 146),
            other => panic!("expected EgoMap, got {other:?}"),
        }
    }

    #[test]
    fn whet_r37_rust_char_literal_len_exact_3_and_escape_branch() {
        // Kills foil-leyline-a5ddc0f6 (`bytes.len() < 3` -> `<= 3`)
        // and foil-leyline-72f302c6 (`bytes[1] == b'\\'` -> `!=`).
        assert_eq!(rust_char_literal_len("'a'"), Some(3));
        assert_eq!(rust_char_literal_len("'\\''"), Some(4));
        assert_eq!(rust_char_literal_len("'a"), None);
    }
}
