//! Canonical Marain projection of read queries backed directly by the standalone
//! `marain` v0.3 crate so `leyline` and `marain` share one codec and cannot drift.
use super::*;
use ::marain::{
    AttentionCue, Confidence, CpgRole, Direction, Durability, EdgeGroup, EdgeUnit, EgoEdge, EgoMap,
    EgoNode, Frame, FrameBody, Header, Illocution, LoopSignal, Marker, MatchKind, NavEdge,
    NavFrame, Provenance, SymbolRecord,
};
use std::collections::BTreeMap;
use std::fmt::Write;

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
                            "symbol_id" | "start_line" | "end_line" | "match_kind"
                        )
                    });
                }
            }
        }
        Ok((result, text))
    }
}

fn short_hash(v: &V) -> Option<String> {
    Some(
        v.as_str()
            .and_then(|s| s.get(..8))
            .unwrap_or("-")
            .to_owned(),
    )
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

fn map_provenance(conf: &str) -> Provenance {
    match conf {
        "static_exact" | "exact" => Provenance::StaticExact,
        "static_heuristic" | "heuristic" | "git_cochange" => Provenance::StaticHeuristic,
        "dynamic_cov" | "dynamic" => Provenance::Dynamic,
        _ => Provenance::Unknown,
    }
}

fn map_confidence(conf: &str) -> Confidence {
    match conf {
        "static_exact" | "exact" => Confidence::Exact,
        "static_heuristic" | "heuristic" | "git_cochange" => Confidence::Heuristic,
        "dynamic_cov" | "dynamic" => Confidence::Dynamic,
        _ => Confidence::Unknown,
    }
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

fn cpg_role_for_edge(kind: &str, dir: Direction) -> Option<CpgRole> {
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
        durability: v03.then_some(if is_petition {
            Durability::Volatile
        } else {
            Durability::Durable
        }),
    }
}

fn build_symbol(row: &V, read: bool, detail: &str, v03: bool) -> SymbolRecord {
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
    let quarantined = row["quarantined"] == true || row["status"] == "quarantined";
    let (sig_hash, body_hash, doc_hash) = if v03 {
        (None, None, None)
    } else {
        (
            short_hash(&row["signature_hash"]),
            short_hash(&row["body_hash"]),
            read.then(|| short_hash(&row["doc_hash"])).flatten(),
        )
    };
    let durability = v03.then_some(if quarantined {
        Durability::Volatile
    } else {
        Durability::Durable
    });
    let confidence = v03.then_some(match row["match_kind"].as_str() {
        Some("body" | "relaxed") => Confidence::Heuristic,
        _ => Confidence::Exact,
    });
    let signature = if !read && detail != "fold" {
        row["signature"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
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
        let prov = map_provenance(conf_str);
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
                .take(::marain::limits::MAX_EDGES_PER_GROUP)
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

fn build_ego(id: &V, args: &V, result: &V) -> EgoMap {
    let root_str = id.as_str().unwrap_or_default();
    let edges_arr = result["edges"].as_array().map(Vec::as_slice).unwrap_or(&[]);

    const MAX_NODES: usize = 64;
    const MAX_EDGES: usize = 128;
    const MAX_CUES: usize = 8;

    let mut nodes = vec![EgoNode {
        id: root_str.to_owned(),
        hop: 0,
        role: None,
        durability: Some(Durability::Normal),
        confidence: Some(Confidence::Exact),
    }];
    let mut edges = Vec::new();
    let mut next_hops = Vec::new();

    for edge in edges_arr.iter().take(MAX_EDGES) {
        let src = edge["src_id"].as_str().unwrap_or_default().to_owned();
        let dst = edge["dst_id"].as_str().unwrap_or_default().to_owned();
        let kind = edge["kind"].as_str().unwrap_or("CALLS").to_owned();
        let conf_str = edge["confidence"].as_str().unwrap_or("unknown");
        let prov = map_provenance(conf_str);
        let conf = map_confidence(conf_str);
        let dir = if src == root_str && args["direction"] != "in" {
            Direction::Out
        } else {
            Direction::In
        };
        let peer = if dir == Direction::Out { &dst } else { &src };
        let role = cpg_role_for_edge(&kind, dir);

        if nodes.len() < MAX_NODES && !nodes.iter().any(|n| n.id == *peer) {
            nodes.push(EgoNode {
                id: peer.clone(),
                hop: 1,
                role,
                durability: Some(Durability::Normal),
                confidence: Some(conf),
            });
        }
        if next_hops.len() < MAX_CUES && !next_hops.iter().any(|c: &AttentionCue| c.target == *peer)
        {
            let cue_code = match kind.as_str() {
                "TESTS" => "TEST_COVERAGE",
                "CALLS" if dir == Direction::In => "CALLER_FANIN",
                "CALLS" => "CALLEE_HOP",
                "CO_CHANGES_WITH" => "COCHANGE_DRIFT",
                _ => "NEIGHBOR_HOP",
            };
            next_hops.push(AttentionCue {
                target: peer.clone(),
                priority: (next_hops.len() as u8) + 1,
                cue_code: cue_code.to_owned(),
            });
        }
        edges.push(EgoEdge {
            from: src,
            to: dst,
            kind,
            provenance: prov,
            role,
            taint: Vec::new(),
        });
    }

    EgoMap {
        focus: root_str.to_owned(),
        max_hops: 1,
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
        let query = args
            .get("query")
            .unwrap_or(id)
            .as_str()
            .unwrap_or_default()
            .to_owned();
        FrameBody::NotFound {
            do_not_infer: true,
            query,
        }
    } else if tool == "find" {
        let detail = args["detail"].as_str().unwrap_or("preview");
        let mut syms = Vec::new();
        for row in result["matches"].as_array().into_iter().flatten() {
            if row["quarantined"] == true || row["status"] == "quarantined" {
                markers.push(Marker::Quarantined {
                    sym: row["symbol_id"].as_str().unwrap_or_default().to_owned(),
                    sig_hash: short_hash(&row["signature_hash"]),
                    body_hash: short_hash(&row["body_hash"]),
                });
            } else {
                syms.push(build_symbol(row, false, detail, v03));
            }
        }
        if syms.is_empty() {
            FrameBody::Empty
        } else {
            FrameBody::Symbols(syms)
        }
    } else if tool == "deps" {
        if v03 && args["ego"].as_bool() == Some(true) {
            FrameBody::EgoMap(build_ego(id, args, result))
        } else if result["edges"].as_array().is_none_or(Vec::is_empty) {
            let scope = id.as_str().unwrap_or_default().to_owned();
            let direction = match args["direction"].as_str() {
                Some("in") => Some(Direction::In),
                Some("out") => Some(Direction::Out),
                _ => None,
            };
            let kind = args["edge_kinds"].as_array().and_then(|arr| {
                let joined: Vec<&str> = arr.iter().filter_map(V::as_str).collect();
                (!joined.is_empty()).then(|| joined.join(","))
            });
            markers.push(Marker::None {
                scope,
                direction,
                kind,
            });
            FrameBody::Empty
        } else {
            FrameBody::Navigation(build_nav(id, args, result, v03))
        }
    } else if result["quarantined"] == true || result["status"] == "quarantined" {
        markers.push(Marker::Quarantined {
            sym: result["symbol_id"].as_str().unwrap_or_default().to_owned(),
            sig_hash: short_hash(&result["signature_hash"]),
            body_hash: short_hash(&result["body_hash"]),
        });
        FrameBody::Empty
    } else {
        FrameBody::Symbols(vec![build_symbol(result, true, "full", v03)])
    };

    Frame {
        header,
        body,
        markers,
    }
}

/// Render a bounded `@ego` neighborhood view with explicit `current-attention` next-hop cues.
pub fn render_ego_v03(id: &V, args: &V, result: &V) -> Result<String> {
    let mut frame = build_frame("deps", args, result, true);
    frame.body = FrameBody::EgoMap(build_ego(id, args, result));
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
        let text = render("deps", &json!({"symbol_id":"a.py:f"}), &v).unwrap();
        assert!(text.contains("\n@ a.py:f\n"), "{text}");
        assert!(
            text.contains("  exact out CALLS 2 sites=2\n    b.py:g\n    b.py:h"),
            "{text}"
        );
        assert!(
            text.contains("  heuristic in TESTS 1 sites=1\n    tests.py:t"),
            "{text}"
        );
        assert!(!text.contains("--["), "legacy v0.1 arrows must be removed");
        assert!(!text.contains("\n      "), "no 6-space nested leaves");
        assert!(::marain::decode(&text).is_ok());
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
        assert!(deps_v03.contains(" act=ASSERT dur=durable\n"));
        assert!(deps_v03.contains("\"@leaked.py:f\" role=guard"));
        assert_eq!(parse_v03_illocution(&deps_v03).unwrap(), "ASSERT");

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
            &json!({"symbol_id":"a.rs:target"}),
            &v,
            true,
        );
        assert_eq!(nav.groups.len(), 1);
        let group = &nav.groups[0];
        assert_eq!(group.entries.len(), cap);
        assert_eq!(group.total_peers, overflow);
        assert_eq!(group.total_units, (overflow + 1) as u64);

        let wire = render_v03("deps", &json!({"symbol_id":"a.rs:target"}), &v).unwrap();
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
}
