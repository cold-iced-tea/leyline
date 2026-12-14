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
        text.contains("@graph_check ok=false cycles=1 files=3 edges=2 quarantined=1 symlinks=1"),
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

    let compact_deps = render_v03("deps", &json!({"symbol_id":"src/auth.rs:verify"}), &v).unwrap();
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
    let decoded_default =
        ::marain::decode_orth(&wire_default).expect("default-capped @ego must pass decode_orth");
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
