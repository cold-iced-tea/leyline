use super::index::{
    Changed, OpenRegularOutcome, PendingFile, ProcessedFile, open_regular_nofollow,
    process_pending_file, validate_scry_endpoint,
};
use super::link::resolve_ref_target;
use super::*;

#[test]
fn validate_scry_endpoint_rejects_invisible_unicode_format_zwsp_and_bidi() {
    for bad in [
        "\u{200b}src/lib.rs",
        "src/\u{200b}lib.rs",
        "src/\u{200c}lib.rs",
        "src/\u{200d}lib.rs",
        "src/\u{200e}lib.rs",
        "src/\u{200f}lib.rs",
        "src/\u{202a}lib.rs",
        "src/\u{202e}lib.rs",
        "src/\u{2060}lib.rs",
        "src/\u{2066}lib.rs",
        "src/\u{2069}lib.rs",
        "src/\u{206f}lib.rs",
        "\u{feff}src/lib.rs",
        "src/\u{feff}lib.rs",
        "src/lib\u{00ad}.rs",
        "src/lib\u{061c}.rs",
        "src/lib\u{180e}.rs",
        "src/lib\u{fff9}.rs",
        "src/lib\u{fffb}.rs",
        "src/lib\u{e0000}.rs",
        "src/lib\u{e0041}.rs",
        "src/lib\u{e007f}.rs",
    ] {
        assert!(
            validate_scry_endpoint(bad).is_err(),
            "must reject invisible Unicode Cf/ZWSP/bidi endpoint: {bad:?}"
        );
    }
    assert_eq!(validate_scry_endpoint("src/lib.rs").unwrap(), "src/lib.rs");
    assert_eq!(validate_scry_endpoint("(root)").unwrap(), "(root)");
}

#[test]
fn db_open_root_guard_foreign_db_quarantine_and_scry_module_resolution() {
    let dir = tempfile::tempdir().unwrap();
    let other_dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("leyline.db");

    // Pre-existing foreign SQLite db without leyline schema fails closed (kills 26e9e419).
    let foreign_db = dir.path().join("foreign.db");
    {
        let conn = Connection::open(&foreign_db).unwrap();
        conn.execute("CREATE TABLE other(x INT)", []).unwrap();
    }
    assert!(Engine::open(dir.path(), &foreign_db).is_err());

    // Create files testing module entry resolution (src/lib.rs, mod.rs, main.rs preferred over aaa.rs)
    // and linking (same-file disambiguation, qualified ::, USES_TYPE vs CALLS, TESTS).
    fs::create_dir_all(dir.path().join("crate_a/src")).unwrap();
    fs::create_dir_all(dir.path().join("mod_b")).unwrap();
    fs::create_dir_all(dir.path().join("app_c")).unwrap();
    fs::write(
        dir.path().join("crate_a/src/aaa.rs"),
        "pub fn a_other() {}\n",
    )
    .unwrap();
    fs::write(dir.path().join("mod_b/aaa.rs"), "pub fn b_other() {}\n").unwrap();
    fs::write(dir.path().join("app_c/aaa.rs"), "pub fn c_other() {}\n").unwrap();
    fs::write(
        dir.path().join("crate_a/src/lib.rs"),
        "pub struct Widget;\nimpl Widget { pub fn build() -> Self { Self } }\npub fn dup() -> i32 { 1 }\npub fn caller() -> Widget {\n    let _ = dup();\n    Widget::build()\n}\n#[test]\nfn test_caller() {\n    let _ = caller();\n}\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("mod_b/mod.rs"),
        "pub fn dup() -> i32 { 2 }\npub fn helper() -> i32 { dup() }\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("app_c/main.rs"),
        "use crate_a::caller;\nfn main() { let _ = caller(); }\n",
    )
    .unwrap();

    // Fresh open (kills 349566b7) and reopen same root (kills 2e7f2aa2, 9456474b, 887f2d1b).
    let engine = Engine::open(dir.path(), &db_path).unwrap();
    drop(engine);
    assert!(Engine::open(other_dir.path(), &db_path).is_err());
    let mut engine = Engine::open(dir.path(), &db_path).unwrap();

    // Initial index + quarantined_count == 0 (kills 928fdc07).
    let idx1 = engine.run("index", &json!({"finalize": false})).unwrap();
    assert!(idx1["_meta"]["indexed_files_updated"].as_u64().unwrap() >= 6);
    assert_eq!(engine.quarantined_count().unwrap(), 0);
    let edges_before_scry = idx1["edges"].as_i64().unwrap();

    // Second index without edits hits mtime/ctime cache -> 0 updated (kills 94253f6a).
    let idx2 = engine.run("index", &json!({"finalize": false})).unwrap();
    assert_eq!(idx2["_meta"]["indexed_files_updated"].as_u64().unwrap(), 0);

    // Verify deps & read with include_imports=true vs false (kills 119fb215)
    // and verify TESTS edge created for #[test] calling caller (kills 0795bd69)
    // and qualified :: call + same-file disambiguation (kills cf15c62d, e2b83e70, 29cade34, b80f834a, 0bb0fea8, ec16177d).
    let deps_caller = engine
        .run("deps", &json!({"symbol_id": "crate_a/src/lib.rs:caller"}))
        .unwrap();
    let edges_str = deps_caller.to_string();
    assert!(edges_str.contains("crate_a/src/lib.rs:dup"));
    assert!(edges_str.contains("crate_a/src/lib.rs:Widget::build"));
    assert!(edges_str.contains("TESTS"));
    assert!(edges_str.contains("USES_TYPE"));

    let read_no_imp = engine
        .run(
            "read",
            &json!({"symbol_id": "app_c/main.rs:main", "include_imports": false}),
        )
        .unwrap();
    let read_with_imp = engine
        .run(
            "read",
            &json!({"symbol_id": "app_c/main.rs:main", "include_imports": true}),
        )
        .unwrap();
    assert!(!read_no_imp.to_string().contains("use crate_a::caller"));
    assert!(read_with_imp.to_string().contains("use crate_a::caller"));

    // Ingest Scry digest linking modules crate_a, mod_b, app_c (kills dc671ee1, 6d8cdec3, a09ebaa9, 2469fbfe, 075684eb, d8d19a3e).
    let scry_digest = json!({
        "co_change_ghost_arches": [
            {"a": "crate_a", "b": "mod_b", "co_commits": 5},
            {"a": "mod_b", "b": "app_c", "co_commits": 3}
        ]
    });
    let ing = engine.run("ingest-scry", &scry_digest).unwrap();
    assert!(
        ing["edges"].as_i64().unwrap() > edges_before_scry,
        "ingest-scry must link CO_CHANGES_WITH edges immediately even when updated==0"
    );
    let co_a = engine
        .run("deps", &json!({"symbol_id": "crate_a/src/lib.rs"}))
        .unwrap();
    assert!(co_a.to_string().contains("mod_b/mod.rs"));
    let co_b = engine
        .run("deps", &json!({"symbol_id": "mod_b/mod.rs"}))
        .unwrap();
    assert!(co_b.to_string().contains("app_c/main.rs"));

    // Anchor a claim on caller, edit crate_a/src/lib.rs to trigger quarantine,
    // then verify finalize=false keeps quarantined while finalize=true sweeps/invalidates (kills 62263913, d97e8e79).
    let found = engine
        .run("find", &json!({"query": "caller", "detail": "preview"}))
        .unwrap();
    let node = found["matches"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["symbol_id"] == "crate_a/src/lib.rs:caller")
        .unwrap();
    let _ = engine
        .run(
            "claim-check",
            &json!({
                "action": "anchor",
                "claims": [{
                    "claim_id": "c1",
                    "tier": "impl",
                    "status": "TRUE",
                    "symbol_id": node["symbol_id"],
                    "expected_sig_hash": node["signature_hash"],
                    "expected_body_hash": node["body_hash"],
                    "expected_doc_hash": node["doc_hash"]
                }]
            }),
        )
        .unwrap();
    // Force mtime mismatch with unchanged content -> content hash match keeps updated == 0 (kills d97e8e79).
    engine
        .db
        .execute(
            "UPDATE files SET mtime_ns = 0 WHERE file_path = 'crate_a/src/lib.rs'",
            [],
        )
        .unwrap();
    let same_hash = engine.run("index", &json!({"finalize": false})).unwrap();
    assert_eq!(
        same_hash["_meta"]["indexed_files_updated"]
            .as_u64()
            .unwrap(),
        0
    );

    // Write invalid syntax to trigger quarantine (DIRTY_SUSPENDED):
    // finalize=false keeps quarantined & not invalidated; finalize=true sweeps it (kills 62263913).
    fs::write(
        dir.path().join("crate_a/src/lib.rs"),
        "pub fn caller( { broken syntax\n",
    )
    .unwrap();
    engine
        .db
        .execute(
            "UPDATE files SET mtime_ns = 0 WHERE file_path = 'crate_a/src/lib.rs'",
            [],
        )
        .unwrap();
    let no_fin = engine.run("index", &json!({"finalize": false})).unwrap();
    assert_eq!(
        no_fin["_meta"]["indexed_files_updated"].as_u64().unwrap(),
        1
    );
    assert!(engine.quarantined_count().unwrap() >= 1);
    assert!(
        no_fin["_meta"]["invalidated_claims"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let with_fin = engine.run("index", &json!({"finalize": true})).unwrap();
    assert!(
        !with_fin["_meta"]["invalidated_claims"]
            .as_array()
            .unwrap()
            .is_empty(),
        "finalize=true must sweep quarantined claims: {with_fin}"
    );
}

#[test]
fn whet_r6_lib_survivor_kills_db() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::create_dir_all(dir.path().join("pkg")).unwrap();
    fs::create_dir_all(dir.path().join("crates/foo/src")).unwrap();
    fs::write(
        dir.path().join("src/a.rs"),
        "pub fn caller() -> i32 { foo::bar() }\n",
    )
    .unwrap();
    fs::write(dir.path().join("src/foo.rs"), "pub fn bar() -> i32 { 7 }\n").unwrap();
    fs::write(dir.path().join("pkg/mod.rs"), "pub fn pkg_root() {}\n").unwrap();
    fs::write(dir.path().join("pkg/zzz.rs"), "pub fn pkg_leaf() {}\n").unwrap();
    fs::write(
        dir.path().join("crates/foo/src/lib.rs"),
        "pub fn crate_root() {}\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("crates/foo/src/zzz.rs"),
        "pub fn crate_leaf() {}\n",
    )
    .unwrap();

    let db = dir.path().join("ley.sqlite");
    let mut engine = Engine::open(dir.path(), &db).unwrap();
    engine.run("index", &json!({})).unwrap();

    // Kills foil-leyline-6e0c046f (db.rs:507): qualified `foo::bar()` -> `src/foo.rs:bar`.
    let deps_caller = engine
        .run("deps", &json!({"symbol_id": "src/a.rs:caller"}))
        .unwrap();
    assert!(
        deps_caller["edges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "CALLS" && e["dst_id"] == "src/foo.rs:bar")
    );

    // Kills foil-leyline-075684eb, foil-leyline-2469fbfe, and foil-leyline-6d8cdec3:
    // ingest-scry with updated==0 links CO_CHANGES_WITH and prefers mod.rs / src/lib.rs over zzz.rs.
    engine
        .run(
            "ingest-scry",
            &json!({
                "data": {
                    "co_change_ghost_arches": [
                        {"a": "pkg", "b": "src/a.rs", "co_commits": 4},
                        {"a": "crates/foo", "b": "src/a.rs", "co_commits": 5}
                    ]
                }
            }),
        )
        .unwrap();
    let deps_a = engine
        .run("deps", &json!({"symbol_id": "src/a.rs"}))
        .unwrap();
    let edges = deps_a["edges"].as_array().unwrap();
    assert!(
        edges
            .iter()
            .any(|e| e["kind"] == "CO_CHANGES_WITH" && e["dst_id"] == "pkg/mod.rs")
    );
    assert!(
        edges
            .iter()
            .any(|e| e["kind"] == "CO_CHANGES_WITH" && e["dst_id"] == "crates/foo/src/lib.rs")
    );

    // Kills foil-leyline-94253f6a (db.rs:303): changed mtime_ns with matching ctime_ns must re-index.
    let foo_path = dir.path().join("src/foo.rs");
    fs::write(&foo_path, "pub fn bar_v2() -> i32 { 42 }\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::metadata(&foo_path).unwrap();
        let disk_ctime = meta
            .ctime()
            .saturating_mul(1_000_000_000)
            .saturating_add(meta.ctime_nsec());
        engine
            .db
            .execute(
                "UPDATE files SET mtime_ns = 1, ctime_ns = ?1 WHERE file_path = 'src/foo.rs'",
                [disk_ctime],
            )
            .unwrap();
    }
    let idx = engine.run("index", &json!({})).unwrap();
    assert_eq!(idx["_meta"]["indexed_files_updated"], 1);
}

#[test]
fn bandit_bob_r5_0001_nested_src_target_indexed_and_oversized_quarantined() {
    let dir = tempfile::tempdir().unwrap();
    // Legitimate nested source module under src/target/mod.rs must be indexed.
    fs::create_dir_all(dir.path().join("src/target")).unwrap();
    fs::write(
        dir.path().join("src/target/mod.rs"),
        "pub fn visible_target_fn() -> u32 { 7 }\n",
    )
    .unwrap();
    // Top-level Cargo build output target/ must still be skipped.
    fs::create_dir_all(dir.path().join("target/debug")).unwrap();
    fs::write(
        dir.path().join("target/debug/generated.rs"),
        "pub fn hidden_root_target_fn() {}\n",
    )
    .unwrap();
    // Nested Cargo crate target/ (sibling to Cargo.toml) must still be skipped.
    fs::create_dir_all(dir.path().join("subcrate/target")).unwrap();
    fs::write(
        dir.path().join("subcrate/Cargo.toml"),
        "[package]\nname = \"subcrate\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("subcrate/target/generated.rs"),
        "pub fn hidden_subcrate_target_fn() {}\n",
    )
    .unwrap();
    // Oversized .rs file (> MAX_INDEX_FILE_BYTES) must be quarantined cleanly without aborting indexing.
    let mut big = String::with_capacity(MAX_INDEX_FILE_BYTES + 128);
    big.push_str("// ");
    big.extend(std::iter::repeat_n('a', MAX_INDEX_FILE_BYTES + 32));
    big.push_str("\npub fn huge_fn() {}\n");
    fs::write(dir.path().join("src/huge.rs"), big).unwrap();

    let db = dir.path().join("ley.sqlite");
    let mut engine = Engine::open(dir.path(), &db).unwrap();
    let idx = engine.run("index", &json!({})).unwrap();
    assert_eq!(idx["status"], "ok");

    // src/target/mod.rs:visible_target_fn is indexed and searchable.
    let found = engine
        .run("find", &json!({"query": "visible_target_fn"}))
        .unwrap();
    assert!(
        found["matches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["symbol_id"] == "src/target/mod.rs:visible_target_fn"),
        "src/target/mod.rs must be indexed: {found}"
    );

    // Root target/ and subcrate/target/ remain skipped.
    let hidden_root = engine
        .run("find", &json!({"query": "hidden_root_target_fn"}))
        .unwrap();
    assert_eq!(hidden_root["status"], "not_found");
    let hidden_sub = engine
        .run("find", &json!({"query": "hidden_subcrate_target_fn"}))
        .unwrap();
    assert_eq!(hidden_sub["status"], "not_found");

    // Oversized file is quarantined cleanly.
    assert_eq!(engine.quarantined_count().unwrap(), 1);
    let q: i64 = engine
        .db
        .query_row(
            "SELECT quarantined FROM nodes WHERE id = 'src/huge.rs'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(q, 1);
}

/// Regression for leyline-wave3-bb-r10-0002:
/// `db::link` `matches_mod` must enforce `/` path-segment boundaries and handle
/// `/mod.rs:` and `.py:`/`/__init__.py:` without falsely linking suffix-colliding
/// filenames like `src/unauth.rs` for `auth::verify()`.
#[test]
fn r13_bb_r10_0002_matches_mod_segment_boundary_and_mod_rs_py() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src/auth")).unwrap();
    fs::write(dir.path().join("src/unauth.rs"), "pub fn verify() {}\n").unwrap();
    fs::write(dir.path().join("src/auth/mod.rs"), "pub fn check() {}\n").unwrap();
    fs::write(
        dir.path().join("src/main.rs"),
        "fn main() {\n    auth::verify();\n    auth::check();\n}\n",
    )
    .unwrap();

    let db = dir.path().join("ley.sqlite");
    let mut engine = Engine::open(dir.path(), &db).unwrap();
    let idx = engine.run("index", &json!({})).unwrap();
    assert_eq!(idx["status"], "ok");

    let deps = engine
        .run(
            "deps",
            &json!({
                "symbol_id": "src/main.rs:main",
                "direction": "out",
                "edge_kinds": ["CALLS"]
            }),
        )
        .unwrap();
    let edges = deps["edges"].as_array().unwrap();
    let targets: Vec<&str> = edges.iter().filter_map(|e| e["dst_id"].as_str()).collect();
    assert!(
        !targets.contains(&"src/unauth.rs:verify"),
        "auth::verify() must NOT falsely link to src/unauth.rs:verify; got {targets:?}"
    );
    assert!(
        targets.contains(&"src/auth/mod.rs:check"),
        "auth::check() must link to src/auth/mod.rs:check; got {targets:?}"
    );
}

/// Tycho Phase 18 Whet survivor kills in `db.rs`:
/// - foil-leyline-eec0e5ae (`node_modules` depth==1 vs depth>1 without package.json)
/// - foil-leyline-e15d5be9 (`venv` depth==1 vs depth>1 without pyvenv.cfg)
/// - foil-leyline-f614463e (exact `MAX_INDEX_FILE_BYTES` file parsed, not quarantined)
/// - foil-leyline-cc3938fb (oversized file unchanged-hash skip vs changed-hash update)
/// - foil-leyline-22f3765f (parallel indexing `>= 4` pending files loop bound `slot >= len`)
/// - foil-leyline-decc6bd9 (`id.len() > target.len()` guard against underflow when `target == id`)
#[test]
fn r15_whet_r18_db_survivor_kills() {
    let dir = tempfile::tempdir().unwrap();
    // 1. node_modules & venv depth==1 (ignored) vs depth==2 without marker (indexed)
    //    + 4+ total files to exercise parallel worker path (`pending.len() >= 4`).
    fs::create_dir_all(dir.path().join("node_modules")).unwrap();
    fs::create_dir_all(dir.path().join("pkg/node_modules")).unwrap();
    fs::create_dir_all(dir.path().join("venv")).unwrap();
    fs::create_dir_all(dir.path().join("pkg/venv")).unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();

    fs::write(
        dir.path().join("node_modules/top_nm.rs"),
        "pub fn top_nm_hidden() {}\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("pkg/node_modules/nested_nm.rs"),
        "pub fn nested_nm_visible() {}\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("venv/top_venv.py"),
        "def top_venv_hidden():\n    return 1\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("pkg/venv/nested_venv.py"),
        "def nested_venv_visible():\n    return 2\n",
    )
    .unwrap();
    fs::write(dir.path().join("src/a.rs"), "pub fn fa() {}\n").unwrap();
    fs::write(dir.path().join("src/b.rs"), "pub fn fb() {}\n").unwrap();

    // 2. Exact MAX_INDEX_FILE_BYTES file must be parsed (not quarantined).
    let header = "pub fn exact_limit_ok() {}\n// ";
    let mut exact = String::with_capacity(MAX_INDEX_FILE_BYTES);
    exact.push_str(header);
    exact.extend(std::iter::repeat_n(
        'x',
        MAX_INDEX_FILE_BYTES - header.len(),
    ));
    assert_eq!(exact.len(), MAX_INDEX_FILE_BYTES);
    fs::write(dir.path().join("src/exact.rs"), &exact).unwrap();

    // 3. Oversized file (> MAX_INDEX_FILE_BYTES) for hash-equality check on refresh.
    let mut over = String::with_capacity(MAX_INDEX_FILE_BYTES + 16);
    over.push_str("// ");
    over.extend(std::iter::repeat_n('a', MAX_INDEX_FILE_BYTES + 13));
    fs::write(dir.path().join("src/over.rs"), &over).unwrap();

    let db_path = dir.path().join("ley.sqlite");
    let mut engine = Engine::open(dir.path(), &db_path).unwrap();
    let idx = engine.run("index", &json!({})).unwrap();
    assert_eq!(idx["status"], "ok");

    // Verify node_modules and venv depth==1 vs depth==2.
    assert_eq!(
        engine
            .run("find", &json!({"query": "top_nm_hidden"}))
            .unwrap()["status"],
        "not_found"
    );
    assert_eq!(
        engine
            .run("find", &json!({"query": "nested_nm_visible"}))
            .unwrap()["status"],
        "ok"
    );
    assert_eq!(
        engine
            .run("find", &json!({"query": "top_venv_hidden"}))
            .unwrap()["status"],
        "not_found"
    );
    assert_eq!(
        engine
            .run("find", &json!({"query": "nested_venv_visible"}))
            .unwrap()["status"],
        "ok"
    );

    // Verify exact MAX_INDEX_FILE_BYTES file was indexed and NOT quarantined.
    assert_eq!(
        engine
            .run("find", &json!({"query": "exact_limit_ok"}))
            .unwrap()["status"],
        "ok"
    );
    assert_eq!(engine.quarantined_count().unwrap(), 1);

    // 4. Touch mtime_ns in DB so refresh re-reads `src/over.rs` with IDENTICAL content:
    //    `*h == hash` must take UnchangedContent (`indexed_files_updated == 0`).
    let old_sha: String = engine
        .db
        .query_row(
            "SELECT sha256 FROM files WHERE file_path = 'src/over.rs'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    engine
        .db
        .execute(
            "UPDATE files SET mtime_ns = mtime_ns - 1000 WHERE file_path = 'src/over.rs'",
            [],
        )
        .unwrap();
    let refresh_same = engine.run("index", &json!({})).unwrap();
    assert_eq!(
        refresh_same["_meta"]["indexed_files_updated"], 0,
        "unchanged oversized file must not be re-quarantined: {refresh_same}"
    );

    // Now modify `src/over.rs` content (different oversized hash) and bump mtime/ctime:
    // `*h == hash` is false -> must re-quarantine and update sha256.
    let mut over2 = String::with_capacity(MAX_INDEX_FILE_BYTES + 16);
    over2.push_str("// ");
    over2.extend(std::iter::repeat_n('b', MAX_INDEX_FILE_BYTES + 13));
    fs::write(dir.path().join("src/over.rs"), &over2).unwrap();
    engine
        .db
        .execute(
            "UPDATE files SET mtime_ns = mtime_ns - 2000 WHERE file_path = 'src/over.rs'",
            [],
        )
        .unwrap();
    let refresh_diff = engine.run("index", &json!({})).unwrap();
    assert_eq!(
        refresh_diff["_meta"]["indexed_files_updated"], 1,
        "changed oversized file must update quarantine record: {refresh_diff}"
    );
    let new_sha: String = engine
        .db
        .query_row(
            "SELECT sha256 FROM files WHERE file_path = 'src/over.rs'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_ne!(old_sha, new_sha);

    // 5. Direct `link()` test where `raw_refs.target == nodes.id` (contains `::`):
    //    `id.len() > target.len()` must prevent usize underflow in `id.len() - target.len() - 1`.
    let tx = engine.db.transaction().unwrap();
    tx.execute(
        "INSERT INTO nodes (id, file_path, kind, name, signature_hash, body_hash, doc_hash, start_line, end_line, is_test, quarantined, start_byte, end_byte) \
         VALUES ('src/a.rs:M::f', 'src/a.rs', 'function', 'f', 's', 'b', 'd', 1, 1, 0, 0, 0, 1)",
        [],
    )
    .unwrap();
    tx.execute(
        "INSERT INTO refs (src, target, kind, line) \
         VALUES ('src/a.rs:fa', 'src/a.rs:M::f', 'CALLS', 1)",
        [],
    )
    .unwrap();
    let mut changed = Changed::default();
    changed.files.insert("src/a.rs".to_owned());
    changed.names.insert("f".to_owned());
    link(&tx, &changed, false).unwrap();
    tx.rollback().unwrap();
}

/// Tycho Phase 22 surgical kill for `foil-leyline-22f3765f`:
/// Indexes >= 5 files simultaneously through the parallel worker path (`pending.len() >= 4`)
/// so mutating `if slot >= order_ref.len()` to `>` panics OOB and unwinds through `h.join()`.
#[test]
fn tycho_p22_kill_22f3765f_parallel_slot_bound() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    for i in 0..5 {
        fs::write(
            dir.path().join(format!("src/f{i}.rs")),
            format!("pub fn func_{i}(x: i32) -> i32 {{ x + {i} }}\n"),
        )
        .unwrap();
    }
    let db_path = dir.path().join("ley.sqlite");
    let mut engine = Engine::open(dir.path(), &db_path).unwrap();
    let res = engine.run("index", &json!({})).unwrap();
    assert_eq!(res["status"], "ok");
    assert_eq!(res["_meta"]["indexed_files_updated"], 5);
}

/// Tycho Phase 22 surgical kill for `foil-leyline-decc6bd9`:
/// Directly exercises `resolve_ref_target` with `has_sep == true` and `id == target`,
/// so mutating `id.len() > target.len()` to `>=` triggers usize underflow panic in
/// `id.len() - target.len() - 1`.
#[test]
fn tycho_p22_kill_decc6bd9_ref_target_equal_id_len() {
    let rust_reexports = HashMap::new();
    let opts: [(&str, &str); 1] = [("src/a.rs:M::f", "function")];
    let mut candidates = Vec::new();
    let resolved = resolve_ref_target(
        "src/a.rs:caller",
        "src/a.rs",
        "src/a.rs:M::f",
        "CALLS",
        &rust_reexports,
        None,
        |name| (name == "f").then_some(opts.as_slice()),
        &mut candidates,
    );
    assert!(resolved.is_none());
}

#[test]
fn regression_bb_r20_0013_cold_bulk_fk_non_utf8_filename_toctou_and_quarantine_purge() {
    // 1. Non-UTF-8 filename is skipped cleanly instead of aborting repository indexing.
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("src/lib.rs"),
        "pub fn alpha() -> i32 { let unique_body_token_r20 = 42; unique_body_token_r20 }\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let bad_name = OsStr::from_bytes(b"bad_\xff.rs");
        fs::write(dir.path().join("src").join(bad_name), "pub fn nope() {}\n").unwrap();
    }
    let db_path = dir.path().join("ley.sqlite");
    let mut engine = Engine::open(dir.path(), &db_path).unwrap();
    let res = engine.run("index", &json!({})).unwrap();
    assert_eq!(res["status"], "ok");
    let fk_on: i64 = engine
        .db
        .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        fk_on, 1,
        "PRAGMA foreign_keys must remain ON after cold index"
    );

    // 2. Concurrent cold opens never leave foreign_keys=OFF or orphaned rows.
    let dir_conc = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir_conc.path().join("src")).unwrap();
    fs::write(dir_conc.path().join("src/a.rs"), "pub fn fa() {}\n").unwrap();
    fs::write(dir_conc.path().join("src/b.rs"), "pub fn fb() {}\n").unwrap();
    let conc_db = dir_conc.path().join("conc.sqlite");
    let root_c = dir_conc.path().to_path_buf();
    std::thread::scope(|s| {
        let h1 = s.spawn(|| {
            let mut e = Engine::open(&root_c, &conc_db).unwrap();
            e.run("index", &json!({})).unwrap()
        });
        let h2 = s.spawn(|| {
            let mut e = Engine::open(&root_c, &conc_db).unwrap();
            e.run("index", &json!({})).unwrap()
        });
        assert_eq!(h1.join().unwrap()["status"], "ok");
        assert_eq!(h2.join().unwrap()["status"], "ok");
    });
    let check_conn = Connection::open(&conc_db).unwrap();
    let fk_violations: Vec<String> = check_conn
        .prepare("PRAGMA foreign_key_check")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert!(fk_violations.is_empty(), "fk violations: {fk_violations:?}");

    // 3. process_pending_file refuses symlinks/non-regular files via O_NOFOLLOW + fstat.
    #[cfg(unix)]
    {
        let target = dir.path().join("secret.txt");
        fs::write(&target, "TOP_SECRET_DATA").unwrap();
        let link_path = dir.path().join("src/symlinked.rs");
        std::os::unix::fs::symlink(&target, &link_path).unwrap();
        assert!(matches!(
            open_regular_nofollow(&link_path).unwrap(),
            OpenRegularOutcome::NonRegular
        ));
        assert!(matches!(
            open_regular_nofollow(&dir.path().join("src")).unwrap(),
            OpenRegularOutcome::NonRegular
        ));
        let mut parsers = parse::Parsers::new();
        let pending = PendingFile {
            full_path: link_path,
            rel_path: "src/symlinked.rs".to_owned(),
            rust: true,
            time: 100,
            ctime: 100,
            meta_len: 15,
            prev: None,
        };
        let outcome = process_pending_file(&mut parsers, &pending).unwrap();
        assert!(matches!(outcome, ProcessedFile::Quarantined { .. }));
    }

    // 4. quarantine_indexed_file purges stale node_bodies, FTS, scope register, edges, and hashes.
    let body_before: i64 = engine
        .db
        .query_row(
            "SELECT count(*) FROM node_bodies WHERE node_id = 'src/lib.rs:alpha'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(body_before, 1);
    fs::write(dir.path().join("src/lib.rs"), [0xffu8, 0xfe, 0x00, 0xfd]).unwrap();
    engine
        .db
        .execute(
            "UPDATE files SET mtime_ns = mtime_ns - 5000 WHERE file_path = 'src/lib.rs'",
            [],
        )
        .unwrap();
    let q_res = engine.run("index", &json!({})).unwrap();
    assert_eq!(q_res["status"], "ok");
    let body_after: i64 = engine
        .db
        .query_row(
            "SELECT count(*) FROM node_bodies WHERE node_id IN (SELECT id FROM nodes WHERE file_path = 'src/lib.rs')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        body_after, 0,
        "stale node_bodies must be purged on quarantine"
    );
    let fts_after: i64 = engine
        .db
        .query_row(
            "SELECT count(*) FROM nodes_body_fts WHERE nodes_body_fts MATCH 'unique_body_token_r20'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        fts_after, 0,
        "stale nodes_body_fts must be purged on quarantine"
    );
    let scope_after: i64 = engine
        .db
        .query_row(
            "SELECT count(*) FROM identifier_scope_register WHERE symbol_id IN (SELECT id FROM nodes WHERE file_path = 'src/lib.rs')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        scope_after, 0,
        "stale scope register must be purged on quarantine"
    );
    let (sig_h, body_h, doc_h, quar): (String, String, String, i64) = engine
        .db
        .query_row(
            "SELECT signature_hash, body_hash, doc_hash, quarantined FROM nodes WHERE id = 'src/lib.rs:alpha'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(quar, 1);
    assert!(sig_h.is_empty() && body_h.is_empty() && doc_h.is_empty());
}

#[test]
fn regression_bb_r20_0014_rust_inherits_cfg_test_inner_any_and_unnamed_quarantine() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("src/lib.rs"),
        r#"
pub trait Super {}
pub trait Sub: Super {}
pub trait Alpha {
fn a(&self);
}
pub struct Beta;
impl Alpha for Beta {
fn a(&self) {}
}
#[cfg(test)]
impl Beta {
pub fn test_only_helper() {}
}
#[cfg(any(test, feature = "testing"))]
pub fn any_test_fn() {}
#[cfg(not(test))]
pub fn prod_only_fn() {}
"#,
    )
    .unwrap();
    fs::write(
        dir.path().join("src/inner_test.rs"),
        "#![cfg(test)]\npub fn inner_cfg_test_fn() {}\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("src/unnamed.rs"),
        "fn () {}\npub fn after_unnamed() {}\n",
    )
    .unwrap();

    let db_path = dir.path().join("ley.sqlite");
    let mut engine = Engine::open(dir.path(), &db_path).unwrap();
    let res = engine.run("index", &json!({})).unwrap();
    assert_eq!(res["status"], "ok");

    // 1. Rust INHERITS_OR_IMPLEMENTS edges for impl Trait for Type and trait supertraits.
    let inherits: Vec<(String, String)> = engine
        .db
        .prepare("SELECT src_id, dst_id FROM edges WHERE kind = 'INHERITS_OR_IMPLEMENTS' ORDER BY src_id, dst_id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert!(
        inherits.contains(&("src/lib.rs".to_owned(), "src/lib.rs:Alpha".to_owned())),
        "missing impl Alpha for Beta edge: {inherits:?}"
    );
    assert!(
        inherits.contains(&("src/lib.rs:Sub".to_owned(), "src/lib.rs:Super".to_owned())),
        "missing trait Sub: Super edge: {inherits:?}"
    );

    // 2. #[cfg(test)] impl, #![cfg(test)], #[cfg(any(test, ...))], and #[cfg(not(test))].
    let node_kind = |id: &str| -> (String, i64) {
        engine
            .db
            .query_row("SELECT kind, is_test FROM nodes WHERE id = ?", [id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap()
    };
    assert_eq!(
        node_kind("src/lib.rs:Beta::test_only_helper"),
        ("test".to_owned(), 1)
    );
    assert_eq!(
        node_kind("src/inner_test.rs:inner_cfg_test_fn"),
        ("test".to_owned(), 1)
    );
    assert_eq!(node_kind("src/lib.rs:any_test_fn"), ("test".to_owned(), 1));
    assert_eq!(
        node_kind("src/lib.rs:prod_only_fn"),
        ("function".to_owned(), 0)
    );

    // 3. Syntax-errored file with unnamed `fn () {}` is quarantined (not silently clean).
    let unnamed_rows: Vec<(String, i64)> = engine
        .db
        .prepare("SELECT id, quarantined FROM nodes WHERE file_path = 'src/unnamed.rs' ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert!(!unnamed_rows.is_empty());
    assert!(
        unnamed_rows.iter().all(|(_, q)| *q == 1),
        "all nodes in syntax-errored unnamed file must be quarantined, got {unnamed_rows:?}"
    );
}

#[test]
fn regression_bb_r20_0016_validate_scry_endpoint_rejects_hangul_braille_cgj_and_vs() {
    for bad in [
        "src/\u{3164}lib.rs",
        "src/\u{034F}lib.rs",
        "src/\u{FE00}lib.rs",
        "src/\u{FE0F}lib.rs",
        "src/\u{2800}lib.rs",
        "src/\u{115F}lib.rs",
        "src/\u{1160}lib.rs",
        "src/\u{FFA0}lib.rs",
        "src/\u{E0100}lib.rs",
        "src/\u{E01EF}lib.rs",
    ] {
        assert!(
            validate_scry_endpoint(bad).is_err(),
            "validate_scry_endpoint must reject invisible char in {bad:?}"
        );
    }
}

#[test]
fn bundled_sqlite_version_meets_minimum_and_reopens_existing_db_consistently() {
    // SQLite >= 3.54.0 is required for the WAL/page-size cache disclosure fix.
    assert!(
        rusqlite::version_number() >= 3_054_000,
        "bundled SQLite {} ({}) is older than 3.54.0",
        rusqlite::version(),
        rusqlite::version_number()
    );

    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"compat-check\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("src/lib.rs"),
        "pub mod helper;\npub fn entry(x: i32) -> i32 { helper::scale(x) + 1 }\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("src/helper.rs"),
        "pub fn scale(v: i32) -> i32 { v * 2 }\n",
    )
    .unwrap();

    let db_path = dir.path().join("leyline.sqlite");
    let (find_before, read_before, deps_before, graph_before, claim_payload) = {
        let mut engine = Engine::open(dir.path(), &db_path).unwrap();
        let idx = engine.run("index", &json!({"task_id": "t1"})).unwrap();
        assert_eq!(idx["status"], "ok");

        let find = engine
            .run("find", &json!({"task_id": "t1", "query": "entry"}))
            .unwrap();
        let read = engine
            .run(
                "read",
                &json!({"task_id": "t1", "symbol_id": "src/lib.rs:entry", "include_imports": true}),
            )
            .unwrap();
        let deps = engine
            .run(
                "deps",
                &json!({"task_id": "t1", "symbol_id": "src/lib.rs:entry"}),
            )
            .unwrap();
        let graph = engine
            .run("graph-check", &json!({"task_id": "t1", "cycles": true}))
            .unwrap();
        let claim = json!({
            "task_id": "t1",
            "action": "anchor",
            "claims": [{
                "claim_id": "c1",
                "tier": "impl",
                "status": "TRUE",
                "symbol_id": read["symbol_id"],
                "expected_sig_hash": read["signature_hash"],
                "expected_body_hash": read["body_hash"],
                "expected_doc_hash": read["doc_hash"],
            }]
        });
        let anchored = engine.run("claim-check", &claim).unwrap();
        assert_eq!(anchored["status"], "ok");
        (find, read, deps, graph, claim)
    };

    // Reopen existing DB and verify identical answers without re-indexing.
    let mut reopened = Engine::open(dir.path(), &db_path).unwrap();
    let find_after = reopened
        .run("find", &json!({"task_id": "t2", "query": "entry"}))
        .unwrap();
    assert_eq!(find_after["matches"], find_before["matches"]);
    assert_eq!(find_after["_meta"]["indexed_files_updated"], 0);

    let read_after = reopened
        .run(
            "read",
            &json!({"task_id": "t2", "symbol_id": "src/lib.rs:entry", "include_imports": true}),
        )
        .unwrap();
    assert_eq!(read_after["source"], read_before["source"]);
    assert_eq!(read_after["signature_hash"], read_before["signature_hash"]);
    assert_eq!(read_after["body_hash"], read_before["body_hash"]);
    assert_eq!(read_after["_meta"]["indexed_files_updated"], 0);

    let deps_after = reopened
        .run(
            "deps",
            &json!({"task_id": "t2", "symbol_id": "src/lib.rs:entry"}),
        )
        .unwrap();
    assert_eq!(deps_after["edges"], deps_before["edges"]);

    let graph_after = reopened
        .run("graph-check", &json!({"task_id": "t2", "cycles": true}))
        .unwrap();
    assert_eq!(graph_after["ok"], graph_before["ok"]);
    assert_eq!(
        graph_after["resolved_import_edges"],
        graph_before["resolved_import_edges"]
    );

    let verify = reopened
        .run(
            "claim-check",
            &json!({
                "task_id": "t2",
                "action": "verify",
                "claims": claim_payload["claims"]
            }),
        )
        .unwrap();
    assert_eq!(verify["status"], "ok");
    assert_eq!(verify["nodes"][0]["id"], "c1");
    assert_eq!(verify["nodes"][0]["status"], "TRUE");
}
