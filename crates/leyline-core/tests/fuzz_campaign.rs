use leyline_core::{Engine, TremorRecord, compute_strain, marain_codec};
use serde_json::json;
use std::fs;
use std::sync::Arc;
use std::thread;

#[test]
fn fuzz_leyline_fts5_wal_parser_and_wave3_hunt() {
    let mut findings = Vec::new();

    // 1. FTS5 query injection & escaping torture
    {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("fts.sqlite");
        fs::write(
            dir.path().join("lib.rs"),
            "/// Doc with café and ⚙\npub fn alpha_check(x: usize) -> usize { x + 1 }\npub fn near_or_not() -> bool { true }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("mod.py"),
            "def py_café_fn(x):\n    \"\"\"doc 🚀\"\"\"\n    return x * 2\n",
        )
        .unwrap();
        let mut engine = Engine::open(dir.path(), &db).unwrap();
        engine.run("index", &json!({"finalize": false})).unwrap();

        // Empty query returns clean validation error; all non-empty hostile queries must not trigger FTS5 syntax errors.
        assert!(
            engine
                .run(
                    "find",
                    &json!({"query": "", "detail": "preview", "limit": 10, "task_id": "fuzz"}),
                )
                .is_err()
        );
        let hostile_queries = [
            "   ",
            ":",
            "::",
            ":::",
            "foo:",
            ":foo",
            ":foo:",
            "foo:::",
            ":::bar",
            "\"",
            "\"\"",
            "\"unterminated",
            "NEAR",
            "NOT",
            "OR",
            "AND",
            "NEAR/3",
            "*",
            "^",
            "body:foo",
            "name:alpha",
            "(((",
            ")))",
            "a OR (b NOT c)",
            "foo\0bar",
            "foo\nbar",
            "foo\r\nbar",
            "!@#$%^&*()_+-=[]{}|;':,./<>?",
            "the and or not in of",
            "café 🚀 ⚙",
            "a:b:c:d:e",
            "find the function where",
            "---",
            "___",
            "\"*\" OR \"^\"",
            "foo*bar",
            "NOT alpha",
            "alpha NOT beta",
        ];
        for q in hostile_queries {
            let res = engine.run(
                "find",
                &json!({"query": q, "detail": "preview", "limit": 10, "task_id": "fuzz"}),
            );
            if let Err(e) = res {
                findings.push(format!("FTS5_QUERY_ERROR({q:?}): {e:#}"));
            }
        }
        // Also test a 20KB hostile query
        let big_q = "alpha: ".repeat(3000);
        if let Err(e) = engine.run(
            "find",
            &json!({"query": big_q, "detail": "preview", "limit": 5, "task_id": "fuzz"}),
        ) {
            findings.push(format!("FTS5_BIG_QUERY_ERROR: {e:#}"));
        }
    }

    // 2. Multibyte UTF-8 in Rust & Python: read @src byte offsets & marain-v03 roundtrip
    {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("utf8.sqlite");
        fs::write(
            dir.path().join("emoji.rs"),
            "// 🚀🔥 café résumé 日本語\npub fn greet() -> &'static str {\n    \"héllo 🌍\"\n}\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("emoji.py"),
            "# 🚀🔥 café 日本語\ndef py_greet():\n    return \"héllo 🌍\"\n",
        )
        .unwrap();
        let mut engine = Engine::open(dir.path(), &db).unwrap();
        engine.run("index", &json!({"finalize": false})).unwrap();
        for sym in ["emoji.rs:greet", "emoji.py:py_greet"] {
            match engine.run_marain_v03("read", &json!({"symbol_id": sym, "task_id": "utf8"})) {
                Ok((_, wire)) => {
                    if let Err(e) = marain_codec::decode(&wire) {
                        findings.push(format!("UTF8_READ_MARAIN_DECODE_ERR({sym}): {e}"));
                    }
                }
                Err(e) => findings.push(format!("UTF8_READ_ERR({sym}): {e:#}")),
            }
        }
    }

    // 3. CRLF source file with read --format marain-v03 + decode_orth
    {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("crlf.sqlite");
        fs::write(
            dir.path().join("win.rs"),
            "pub fn win_fn() -> u32 {\r\n    42\r\n}\r\n",
        )
        .unwrap();
        let mut engine = Engine::open(dir.path(), &db).unwrap();
        let (_, wire) = engine
            .run_marain_v03(
                "read",
                &json!({"symbol_id": "win.rs:win_fn", "task_id": "crlf"}),
            )
            .unwrap();
        if let Err(e) = marain_codec::decode_orth(&wire) {
            findings.push(format!("CRLF_READ_ORTH_ERR: {e}"));
        }
    }

    // 4. Bandit Bob Low #3: foil missing-symbol fallback
    {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("foil.sqlite");
        fs::write(
            dir.path().join("lib.rs"),
            "pub fn real_fn(x: bool) -> bool {\n    if !x { return false; }\n    true\n}\n",
        )
        .unwrap();
        let mut engine = Engine::open(dir.path(), &db).unwrap();
        if let Ok(report) = engine.foil("lib.rs:nonexistent_symbol", 4) {
            findings.push(format!(
                "FOIL_MISSING_SYMBOL_SILENT_FALLBACK: count={} targets={:?}",
                report.foils.len(),
                report
                    .foils
                    .iter()
                    .map(|f| f.foil.target_symbol.as_str())
                    .collect::<Vec<_>>()
            ));
        }
    }

    // 5. Diogenes #1: single non-UTF-8 file quarantines only that file, does not brick repo, and recovers when fixed
    {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("badutf8.sqlite");
        fs::write(dir.path().join("good.rs"), "pub fn ok_fn() -> u32 { 1 }\n").unwrap();
        fs::write(dir.path().join("bad.rs"), [0xff, 0xfe, 0x00, 0xfd]).unwrap();
        let mut engine = Engine::open(dir.path(), &db).unwrap();
        let idx = engine.run("index", &json!({"finalize": false})).unwrap();
        assert_eq!(idx["status"], "ok");
        let q_syms = idx["_meta"]["quarantined_symbols"].as_array().unwrap();
        assert!(
            q_syms.iter().any(|v| v.as_str() == Some("bad.rs")),
            "expected bad.rs quarantined, got {q_syms:?}"
        );
        let found = engine
            .run("find", &json!({"query": "ok_fn", "task_id": "q"}))
            .unwrap();
        assert_eq!(found["status"], "ok");
        // Diogenes #2: aspect, writ-match, strain, foil all report actual quarantined=1 in @ok/0.3 header!
        let expected_q = q_syms.len() as u64;
        assert!(expected_q >= 1);
        let aspect_wire = engine
            .aspect(&["good.rs".to_owned()], None)
            .unwrap()
            .to_marain_v03("q")
            .unwrap();
        assert_eq!(
            marain_codec::decode_orth(&aspect_wire)
                .unwrap()
                .header
                .quarantined,
            Some(expected_q)
        );
        let writs_path = dir.path().join("writs.json");
        let wm_wire = engine
            .writ_match(&["good.rs".to_owned()], None, &[], &writs_path, 5)
            .unwrap()
            .to_marain_v03("q")
            .unwrap();
        assert_eq!(
            marain_codec::decode_orth(&wm_wire)
                .unwrap()
                .header
                .quarantined,
            Some(expected_q)
        );
        let tremors_path = dir.path().join("tremors.json");
        let strain_wire = engine
            .strain("good.rs:ok_fn", &tremors_path, 10)
            .unwrap()
            .to_marain_v03("q")
            .unwrap();
        assert_eq!(
            marain_codec::decode_orth(&strain_wire)
                .unwrap()
                .header
                .quarantined,
            Some(expected_q)
        );
        let foil_wire = engine
            .foil("good.rs", 1)
            .unwrap()
            .to_marain_v03("q")
            .unwrap();
        assert_eq!(
            marain_codec::decode_orth(&foil_wire)
                .unwrap()
                .header
                .quarantined,
            Some(expected_q)
        );
        // Fixing bad.rs to valid UTF-8 clears quarantine cleanly
        fs::write(dir.path().join("bad.rs"), "pub fn healed() -> u32 { 2 }\n").unwrap();
        let idx2 = engine.run("index", &json!({"finalize": false})).unwrap();
        assert!(
            idx2["_meta"]["quarantined_symbols"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    // 6. Diogenes #4: aspect path traversal
    {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("trav.sqlite");
        fs::write(dir.path().join("lib.rs"), "pub fn ok_fn() -> u32 { 1 }\n").unwrap();
        let mut engine = Engine::open(dir.path(), &db).unwrap();
        if let Ok(rep) = engine.aspect(&["../../etc/passwd".to_owned()], None) {
            findings.push(format!(
                "ASPECT_PATH_TRAVERSAL_ACCEPTED: {}",
                rep.compact_wire
            ));
        }
    }

    // 7. Diogenes #5: foil --count 0 emits 1 mutant
    {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("foil0.sqlite");
        fs::write(
            dir.path().join("lib.rs"),
            "pub fn ok_fn(x: bool) -> bool {\n    if !x { return false; }\n    true\n}\n",
        )
        .unwrap();
        let mut engine = Engine::open(dir.path(), &db).unwrap();
        if let Ok(rep) = engine.foil("lib.rs", 0)
            && !rep.foils.is_empty()
        {
            findings.push(format!("FOIL_COUNT_ZERO_EMITTED: {}", rep.foils.len()));
        }
    }

    // 8. Concurrent readers + writer under WAL
    {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("wal.sqlite");
        fs::write(
            dir.path().join("lib.rs"),
            "pub fn concurrent_fn() -> u32 { 1 }\n",
        )
        .unwrap();
        {
            let mut e = Engine::open(dir.path(), &db).unwrap();
            e.run("index", &json!({"finalize": false})).unwrap();
        }
        let root_arc = Arc::new(dir.path().to_path_buf());
        let db_arc = Arc::new(db.clone());
        let mut handles = Vec::new();
        for tid in 0..4 {
            let r = Arc::clone(&root_arc);
            let d = Arc::clone(&db_arc);
            handles.push(thread::spawn(move || {
                let mut e = Engine::open(&r, &d)?;
                for _ in 0..5 {
                    e.run(
                        "find",
                        &json!({"query": "concurrent_fn", "task_id": format!("t{tid}")}),
                    )?;
                }
                Ok::<(), anyhow::Error>(())
            }));
        }
        for h in handles {
            if let Err(e) = h.join().unwrap() {
                findings.push(format!("WAL_CONCURRENCY_ERR: {e:#}"));
            }
        }
    }

    // 9. Strain edge cases (window=0, negative zero, empty subject)
    {
        let t = TremorRecord {
            kind: marain_codec::TremorKind::RetryPressure,
            subject: "a.rs:f".into(),
            aspect_digest: None,
            value: -0.0,
            weight: 0.0,
            run_id: None,
            observed_at: "2026-12-13T00:00:00Z".into(),
            model: None,
            baseline: Some(-0.0),
        };
        let _ = compute_strain("a.rs:f", None, &[t], 0);
    }

    // 10. Corrupted/truncated DB header
    {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("corrupt.sqlite");
        fs::write(dir.path().join("lib.rs"), "pub fn a() {}\n").unwrap();
        fs::write(&db, b"not a valid sqlite file at all!!!").unwrap();
        // Should return clean Err (fail-closed), never panic
        let _ = Engine::open(dir.path(), &db);
    }

    assert!(findings.is_empty(), "LEYLINE FUZZ FINDINGS:\n{findings:#?}");
}

#[test]
fn r8_adversarial_extractor_and_writ_match() {
    use leyline_core::{Writ, WritRuling, match_writs, redact_secrets};

    // 1. leyline-wave3-bb-r6-0001: Writ::content_digest includes rationale_summary,
    // quoted JSON inner k=v redaction, and multi-URL userinfo redaction in delimited tokens.
    let canary_rationale = r#"{"note":"token=CANARY_JSON_TOK_999","a":"https://x.com/p","b":"https://alice:CANARY_URL_PASS_888@y.com/q"}"#;
    let redacted = redact_secrets(canary_rationale);
    assert!(
        !redacted.contains("CANARY_JSON_TOK_999"),
        "quoted JSON k=v secret leaked: {redacted}"
    );
    assert!(
        !redacted.contains("CANARY_URL_PASS_888"),
        "multi-URL userinfo secret leaked: {redacted}"
    );
    assert!(redacted.contains("[REDACTED]"));

    let writ_a = Writ {
        writ_id: "w-1".into(),
        ruling: WritRuling::Deny,
        aspect_digest: "@aspect sig=[fn:check] taint=[] motif=[deadbeef]".into(),
        threshold: "src/lib.rs".into(),
        rationale_summary: "ORIGINAL RATIONALE A".into(),
        petition_id: "pet-1".into(),
        decided_at: "2026-12-13T00:00:00Z".into(),
    };
    let writ_b = Writ {
        rationale_summary: "COMPLETELY TAMPERED RATIONALE B".into(),
        ..writ_a.clone()
    };
    assert_ne!(
        writ_a.content_digest(),
        writ_b.content_digest(),
        "Writ::content_digest must hash rationale_summary"
    );

    // 2. leyline-wave3-bb-r6-0002: Rust inner block doc comments /*! ... */ update doc_hash
    // while leaving body_hash unchanged, invalidating doc-tier claims.
    {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("inner_doc.sqlite");
        let src_path = dir.path().join("src/lib.rs");
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            &src_path,
            "pub fn check(x: u32) -> u32 {\n    /*! ORIGINAL DOC V1 */\n    x + 1\n}\n",
        )
        .unwrap();
        let mut engine = Engine::open(dir.path(), &db).unwrap();
        let r1 = engine
            .run(
                "read",
                &json!({"symbol_id": "src/lib.rs:check", "task_id": "t"}),
            )
            .unwrap();
        let doc_h1 = r1["doc_hash"].as_str().unwrap().to_owned();
        let body_h1 = r1["body_hash"].as_str().unwrap().to_owned();
        let sig_h1 = r1["signature_hash"].as_str().unwrap().to_owned();

        let anchor = engine
            .run(
                "claim-check",
                &json!({
                    "task_id": "t",
                    "action": "anchor",
                    "claims": [{
                        "claim_id": "c_doc",
                        "symbol_id": "src/lib.rs:check",
                        "tier": "doc",
                        "expected_sig_hash": sig_h1,
                        "expected_body_hash": body_h1,
                        "expected_doc_hash": doc_h1
                    }]
                }),
            )
            .unwrap();
        assert_eq!(anchor["status"], "ok");

        fs::write(
            &src_path,
            "pub fn check(x: u32) -> u32 {\n    /*! COMPLETELY REWRITTEN SECURITY CONTRACT V2 */\n    x + 1\n}\n",
        )
        .unwrap();
        let r2 = engine
            .run(
                "read",
                &json!({"symbol_id": "src/lib.rs:check", "task_id": "t"}),
            )
            .unwrap();
        assert_ne!(
            r2["doc_hash"].as_str().unwrap(),
            doc_h1,
            "editing /*! ... */ must change doc_hash"
        );
        assert_eq!(
            r2["body_hash"].as_str().unwrap(),
            body_h1,
            "editing /*! ... */ must leave body_hash unchanged"
        );
        assert_eq!(r2["signature_hash"].as_str().unwrap(), sig_h1);

        let verify = engine
            .run(
                "claim-check",
                &json!({
                    "task_id": "t",
                    "action": "verify",
                    "claims": [{"claim_id": "c_doc"}]
                }),
            )
            .unwrap();
        assert_ne!(
            verify["status"], "ok",
            "doc-tier claim must be invalidated after rewriting /*! ... */"
        );
    }

    // 3. leyline-wave3-r8-0002: Adversarial tree-sitter extractor inputs (1500 nested parens,
    // raw strings r#"..."#, macros, decorators, generics, partial syntax) must never stack-overflow.
    {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("deep.sqlite");
        let deep_open = "(".repeat(1500);
        let deep_close = ")".repeat(1500);
        fs::write(
            dir.path().join("deep.rs"),
            format!(
                "macro_rules! mk {{ ($x:expr) => {{ $x }}; }}\n\
                 pub fn raw_str<T: Clone + Send>(_x: T) -> &'static str {{ r#\"fn fake() {{}}\"# }}\n\
                 pub fn deep_expr() -> i32 {{ {deep_open}1{deep_close} }}\n"
            ),
        )
        .unwrap();
        fs::write(
            dir.path().join("deep.py"),
            format!("@dec_a(1)\n@dec_b\ndef py_deep():\n    return {deep_open}1{deep_close}\n"),
        )
        .unwrap();
        fs::write(dir.path().join("partial.rs"), "pub fn broken<T: (").unwrap();

        let mut engine = Engine::open(dir.path(), &db).unwrap();
        let idx = engine.run("index", &json!({"finalize": false})).unwrap();
        assert_eq!(idx["status"], "ok");
        // Depth-exceeded files (> MAX_VISIT_DEPTH) must not stack-overflow and must quarantine fail-closed.
        let q_syms = idx["_meta"]["quarantined_symbols"].as_array().unwrap();
        assert!(q_syms.iter().any(|s| s == "deep.rs:deep_expr"));
        assert!(q_syms.iter().any(|s| s == "deep.py:py_deep"));
        let read_rs = engine
            .run(
                "read",
                &json!({"symbol_id": "deep.rs:deep_expr", "task_id": "t"}),
            )
            .unwrap();
        assert_eq!(read_rs["status"], "quarantined");
        let read_py = engine
            .run(
                "read",
                &json!({"symbol_id": "deep.py:py_deep", "task_id": "t"}),
            )
            .unwrap();
        assert_eq!(read_py["status"], "quarantined");
        // find must report quarantined symbols as status=quarantined (never ok or not_found).
        let found = engine
            .run("find", &json!({"query": "deep_expr", "task_id": "t"}))
            .unwrap();
        assert_eq!(found["status"], "quarantined");
        let found_py = engine
            .run("find", &json!({"query": "py_deep", "task_id": "t"}))
            .unwrap();
        assert_eq!(found_py["status"], "quarantined");
    }

    // 4. leyline-wave3-r8-0003: Duplicate motifs/sigils/taint in stored writ must not inflate score.
    {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("wm.sqlite");
        fs::write(dir.path().join("lib.rs"), "pub fn alpha() -> u32 { 1 }\n").unwrap();
        let mut engine = Engine::open(dir.path(), &db).unwrap();
        let aspect = engine.aspect(&["lib.rs".into()], None).unwrap();
        let first_motif = aspect
            .digest
            .motifs
            .first()
            .cloned()
            .unwrap_or_else(|| "deadbeef".into());
        let dup_writ = Writ {
            writ_id: "w-dup".into(),
            ruling: WritRuling::Deny,
            aspect_digest: format!(
                "@aspect sig=[] taint=[] motif=[{m},{m},{m},{m},{m}]",
                m = first_motif
            ),
            threshold: String::new(),
            rationale_summary: "dup test".into(),
            petition_id: "p-dup".into(),
            decided_at: "2026-12-13T00:00:00Z".into(),
        };
        let exact_writ = Writ {
            writ_id: "w-exact".into(),
            ruling: WritRuling::Deny,
            aspect_digest: aspect.compact_wire.clone(),
            threshold: String::new(),
            rationale_summary: "exact test".into(),
            petition_id: "p-exact".into(),
            decided_at: "2026-12-13T00:00:00Z".into(),
        };
        let rep = match_writs(aspect, &[], &[dup_writ, exact_writ], 5);
        assert_eq!(rep.matches.len(), 1);
        assert_eq!(rep.matches[0].writ.writ_id, "w-exact");
        assert_eq!(rep.matches[0].score, 100);
    }
}

#[test]
fn r10_fuzz_polyglot_generics_churn_and_fts5() {
    let mut findings = Vec::new();

    // 1. Minified 100KB JS/TS + deeply nested Rust/Go/Python generics
    {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("polyglot.sqlite");

        // 100KB minified JS & TS files (single line, no newlines)
        let mut min_js = String::with_capacity(110_000);
        for i in 0..2500 {
            min_js.push_str(&format!("function f{i}(a,b){{return a+b+{i};}}"));
        }
        let mut min_ts = String::with_capacity(110_000);
        for i in 0..2000 {
            min_ts.push_str(&format!(
                "export const g{i}=<T extends Record<string,number>>(x:T):number=>x.v+{i};"
            ));
        }
        fs::write(dir.path().join("bundle.min.js"), &min_js).unwrap();
        fs::write(dir.path().join("bundle.min.ts"), &min_ts).unwrap();

        // Deeply nested Rust generics (160 levels)
        let depth = 160usize;
        let rust_nested_ty = format!(
            "{}u8{}",
            "Option<Vec<".repeat(depth / 2),
            ">>".repeat(depth / 2)
        );
        let rust_src = format!(
            "pub struct Deep<T>(pub T);\n\
             pub fn deep_generic(x: {rust_nested_ty}) -> usize {{\n\
                 let _ = x;\n\
                 42\n\
             }}\n"
        );
        fs::write(dir.path().join("deep.rs"), &rust_src).unwrap();

        // Deeply nested Python type annotations (160 levels)
        let py_nested_ty = format!(
            "{}int{}",
            "Optional[List[".repeat(depth / 2),
            "]]".repeat(depth / 2)
        );
        let py_src = format!(
            "from typing import Optional, List\n\
             def deep_py(x: {py_nested_ty}) -> int:\n\
                 return 1\n"
        );
        fs::write(dir.path().join("deep.py"), &py_src).unwrap();

        // Deeply nested Go generics (unindexed polyglot target for aspect)
        let go_nested = format!(
            "package p\ntype Box[T any] struct {{ V T }}\nfunc Deep(x {}int{}) int {{ return 1 }}\n",
            "Box[".repeat(80),
            "]".repeat(80)
        );
        fs::write(dir.path().join("deep.go"), &go_nested).unwrap();

        let mut engine = Engine::open(dir.path(), &db).unwrap();
        if let Err(e) = engine.run("index", &json!({"finalize": false})) {
            findings.push(format!("POLYGLOT_INDEX_ERR: {e:#}"));
        }

        // Aspect across minified 100KB JS/TS, Go, Rust, Python must stay <= 150B and orth-valid
        for target in [
            "bundle.min.js",
            "bundle.min.ts",
            "deep.go",
            "deep.rs",
            "deep.py",
        ] {
            match engine.aspect(&[target.to_owned()], None) {
                Ok(rep) => {
                    if rep.compact_wire.len() > 150 {
                        findings.push(format!(
                            "ASPECT_OVER_BUDGET({target}): {} bytes",
                            rep.compact_wire.len()
                        ));
                    }
                    match rep.to_marain_v03("r10") {
                        Ok(wire) => {
                            if let Err(e) = marain_codec::decode_orth(&wire) {
                                findings.push(format!("ASPECT_ORTH_ERR({target}): {e}"));
                            }
                        }
                        Err(e) => findings.push(format!("ASPECT_MARAIN_ERR({target}): {e:#}")),
                    }
                }
                Err(e) => findings.push(format!("ASPECT_ERR({target}): {e:#}")),
            }
        }

        // Read and marain-v03 roundtrip on deeply nested Rust & Python symbols
        for sym in ["deep.rs:deep_generic", "deep.py:deep_py"] {
            match engine.run_marain_v03("read", &json!({"symbol_id": sym, "task_id": "r10"})) {
                Ok((_, wire)) => {
                    if let Err(e) = marain_codec::decode_orth(&wire) {
                        findings.push(format!("DEEP_READ_ORTH_ERR({sym}): {e}"));
                    }
                }
                Err(e) => findings.push(format!("DEEP_READ_ERR({sym}): {e:#}")),
            }
        }
    }

    // 2. Delete + re-add ghost purge invariants (clean, syntax-errored, non-UTF-8)
    {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("churn.sqlite");
        fs::write(
            dir.path().join("caller.rs"),
            "pub fn run_all() { alpha_fn(); beta_fn(); }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("target.rs"),
            "pub fn alpha_fn() -> u32 { let unique_alpha_tok = 1; unique_alpha_tok }\n\
             pub fn beta_fn() -> u32 { let unique_beta_tok = 2; unique_beta_tok }\n",
        )
        .unwrap();
        let mut engine = Engine::open(dir.path(), &db).unwrap();
        engine.run("index", &json!({"finalize": false})).unwrap();

        // Delete target.rs -> index -> zero ghosts in find, read, deps
        fs::remove_file(dir.path().join("target.rs")).unwrap();
        engine.run("index", &json!({"finalize": false})).unwrap();

        for q in ["alpha_fn", "beta_fn", "unique_alpha_tok", "unique_beta_tok"] {
            let res = engine
                .run(
                    "find",
                    &json!({"query": q, "detail": "preview", "limit": 10, "task_id": "churn"}),
                )
                .unwrap();
            let hits = res["matches"].as_array().map(Vec::as_slice).unwrap_or(&[]);
            if hits.iter().any(|h| {
                h["symbol_id"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("target.rs"))
            }) {
                findings.push(format!("DELETE_GHOST_IN_FIND({q}): {hits:?}"));
            }
        }
        let read_ghost = engine
            .run(
                "read",
                &json!({"symbol_id": "target.rs:alpha_fn", "task_id": "churn"}),
            )
            .unwrap();
        if read_ghost["status"] != "not_found" {
            findings.push(format!("DELETE_GHOST_IN_READ: {read_ghost}"));
        }
        let deps_caller = engine
            .run(
                "deps",
                &json!({"symbol_id": "caller.rs:run_all", "direction": "out", "task_id": "churn"}),
            )
            .unwrap();
        if deps_caller.to_string().contains("target.rs:") {
            findings.push(format!("DELETE_GHOST_IN_DEPS: {deps_caller}"));
        }

        // Re-add target.rs with only alpha_fn (new body), verify beta_fn & unique_beta_tok stay gone
        fs::write(
            dir.path().join("target.rs"),
            "pub fn alpha_fn() -> u32 { let fresh_alpha_tok = 99; fresh_alpha_tok }\n",
        )
        .unwrap();
        engine.run("index", &json!({"finalize": false})).unwrap();
        let beta_find = engine
            .run("find", &json!({"query": "unique_beta_tok", "detail": "preview", "limit": 10, "task_id": "churn"}))
            .unwrap();
        if !beta_find["matches"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(&[])
            .is_empty()
        {
            findings.push(format!("READD_GHOST_IN_FTS_BODY: {beta_find}"));
        }

        // Now corrupt target.rs completely (no recoverable symbols) -> delete -> re-add clean
        fs::write(
            dir.path().join("target.rs"),
            "{{{{{{{{ syntax_broken_totally",
        )
        .unwrap();
        let idx_broken = engine.run("index", &json!({"finalize": false})).unwrap();
        let q_syms = idx_broken["_meta"]["quarantined_symbols"]
            .as_array()
            .unwrap();
        if q_syms.is_empty() {
            findings.push("SYNTAX_BROKEN_NOT_QUARANTINED".to_owned());
        }
        fs::remove_file(dir.path().join("target.rs")).unwrap();
        let idx_del2 = engine.run("index", &json!({"finalize": false})).unwrap();
        if !idx_del2["_meta"]["quarantined_symbols"]
            .as_array()
            .unwrap()
            .is_empty()
        {
            findings.push(format!("DELETED_QUARANTINED_GHOST: {idx_del2}"));
        }
    }

    // 3. Adversarial FTS5 tokens (BiDi, ZWSP, FTS5 operators, quotes, column filters, huge queries)
    {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("fts5_r10.sqlite");
        fs::write(
            dir.path().join("lib.rs"),
            "pub fn sample_handler() -> &'static str { \"hello world\" }\n",
        )
        .unwrap();
        let mut engine = Engine::open(dir.path(), &db).unwrap();
        engine.run("index", &json!({"finalize": false})).unwrap();

        let adv_tokens = [
            "NEAR(sample handler, 2)",
            "sample NEAR/0 handler",
            "{id name} : sample",
            "^sample*",
            "-sample +handler",
            "\"sample\"\"handler\"",
            "file_path:lib.rs",
            "signature:fn",
            "body:hello",
            "sample\u{200b}handler",
            "sample\u{202e}handler",
            "sample\u{feff}handler",
            "\x01\x02\x03\x1f\x7f",
            "()",
            "((sample) OR (NOT handler))",
        ];
        for tok in adv_tokens {
            for detail in ["fold", "preview", "full"] {
                if let Err(e) = engine.run(
                    "find",
                    &json!({"query": tok, "detail": detail, "limit": 5, "task_id": "fts_r10"}),
                ) {
                    findings.push(format!("FTS5_ADV_ERR({tok:?}, {detail}): {e:#}"));
                }
            }
        }

        // 4. Regression for leyline-wave3-r10-0001: whitespace/empty edge_kinds in deps marain/marain-v03
        for ek in [json!([""]), json!(["   "]), json!(["", "  "])] {
            match engine.run_marain_v03(
                "deps",
                &json!({"symbol_id": "lib.rs:sample_handler", "edge_kinds": ek, "task_id": "r10"}),
            ) {
                Ok((_, wire)) => {
                    if let Err(e) = marain_codec::decode_orth(&wire) {
                        findings.push(format!("DEPS_EMPTY_EDGE_KINDS_ORTH_ERR: {e} wire={wire:?}"));
                    }
                }
                Err(e) => findings.push(format!("DEPS_EMPTY_EDGE_KINDS_ERR: {e:#}")),
            }
        }
    }

    assert!(
        findings.is_empty(),
        "R10 LEYLINE FUZZ FINDINGS:\n{findings:#?}"
    );
}

#[test]
#[ignore]
fn bench_leyline_index_and_query() {
    use std::time::Instant;

    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("py")).unwrap();

    for i in 0..60 {
        let rs = format!(
            "use std::collections::HashMap;\n\
             /// Module {i} service docstring [with brackets] and extra details.\n\
             pub struct Service{i} {{ pub id: usize }}\n\
             impl Service{i} {{\n\
                 /// Validate token and dispatch request.\n\
                 pub fn verify_token_{i}(&self, input: &str) -> bool {{\n\
                     let ok = !input.is_empty() && helper_check_{i}(input.len());\n\
                     ok\n\
                 }}\n\
             }}\n\
             pub fn helper_check_{i}(n: usize) -> bool {{ n > 0 && n < 1024 }}\n"
        );
        fs::write(repo.join(format!("src/mod_{i:02}.rs")), rs).unwrap();

        let py = format!(
            "import os\n\
             class Handler{i}:\n\
                 \"\"\"Handler {i} docstring.\"\"\"\n\
                 def process_event_{i}(self, payload: str) -> bool:\n\
                     return validate_payload_{i}(payload)\n\
             def validate_payload_{i}(data: str) -> bool:\n\
                 return len(data) > 0\n"
        );
        fs::write(repo.join(format!("py/mod_{i:02}.py")), py).unwrap();
    }

    let db = dir.path().join("bench.sqlite");
    let t_idx0 = Instant::now();
    let mut engine = Engine::open(&repo, &db).unwrap();
    let idx_res = engine.run("index", &json!({"finalize": false})).unwrap();
    let d_index = t_idx0.elapsed();

    let t_q0 = Instant::now();
    let mut total_bytes = 0usize;
    for i in 0..200 {
        let q = if i % 2 == 0 {
            format!("verify_token_{}", i % 60)
        } else {
            format!("validate_payload_{}", i % 60)
        };
        let (_, wire) = engine
            .run_marain_v03(
                "find",
                &json!({"query": q, "detail": "preview", "limit": 10, "task_id": "bench"}),
            )
            .unwrap();
        total_bytes += wire.len();
    }
    let d_query = t_q0.elapsed();

    eprintln!(
        "LEYLINE_BENCH files={} nodes={} cold_index_ms={:.2} find_200_v03_ms={:.2} wire_bytes={total_bytes}",
        idx_res["files"],
        idx_res["nodes"],
        d_index.as_secs_f64() * 1000.0,
        d_query.as_secs_f64() * 1000.0,
    );
}
