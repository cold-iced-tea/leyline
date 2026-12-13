//! Round 4 `whet` mutation-killing regression tests for `leyline-core`
//! covering `lib.rs`, `foil.rs`, `marain.rs`, `db.rs`, and `aspect.rs`.

use leyline_core::{Engine, MAX_DIFF_BYTES, MAX_FOIL_FILE_BYTES, strip_docstrings_from_signature};
use serde_json::json;
use std::fs;
use tempfile::tempdir;

#[test]
fn whet_r4_lib_and_foil_guards() {
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    let sample_src = "\
pub fn check_guard(x: i32) -> bool {
    // if x == 999 { return false; }
    /* if x == 888 { return false; } */
    if x == 1 {
        return true;
    }
    false
}
";
    fs::write(dir.path().join("src/a.rs"), sample_src).unwrap();
    let py_sample_src = "\
def py_guard(x):
    # if x == 999: return False
    if x == 1:
        return True
    return False
";
    fs::write(dir.path().join("src/b.py"), py_sample_src).unwrap();
    let db = dir.path().join("ley.sqlite");
    let mut engine = Engine::open(dir.path(), &db).unwrap();
    engine.run("index", &json!({})).unwrap();

    // Kills foil-leyline-19b3707d (lib.rs:45): required() rejects empty string and accepts non-empty
    assert!(engine.run("read", &json!({"symbol_id": ""})).is_err());
    let read_ok = engine
        .run("read", &json!({"symbol_id": "src/a.rs:check_guard"}))
        .unwrap();
    assert_eq!(read_ok["symbol_id"], "src/a.rs:check_guard");

    // Kills foil-leyline-6b7461d5 (foil.rs:239): empty/whitespace target rejected
    let empty_err = engine.foil("   ", 2).unwrap_err().to_string();
    assert!(
        empty_err.contains("foil target cannot be empty"),
        "unexpected error: {empty_err}"
    );

    // Kills foil-leyline-dbbd749d (foil.rs:114): missing file reports specific NotFound error
    let missing_err = engine.foil("src/missing.rs", 2).unwrap_err().to_string();
    assert!(
        missing_err.contains("does not exist under repository root"),
        "unexpected error: {missing_err}"
    );

    // Kills foil-leyline-e032e927 (foil.rs:127): MAX_FOIL_FILE_BYTES + 1 rejected
    let oversized = format!(
        "pub fn big() -> i32 {{ 1 }}\n// {}\n",
        "a".repeat(MAX_FOIL_FILE_BYTES + 16)
    );
    fs::write(dir.path().join("src/huge.rs"), oversized).unwrap();
    let huge_err = engine.foil("src/huge.rs", 2).unwrap_err().to_string();
    assert!(
        huge_err.contains("exceeds"),
        "oversized foil target must fail with exceeds error, got: {huge_err}"
    );

    // Kills foil-leyline-a9708ffd (foil.rs:261), foil-leyline-34ea12b1 (foil.rs:138),
    // foil-leyline-beb0c2bb (foil.rs:300), foil-leyline-83f2c490 (foil.rs:313):
    // exact symbol lookup, comment skip, 1-based start_line & exact mutated line_no.
    let sym_report = engine.foil("src/a.rs:check_guard", 2).unwrap();
    assert_eq!(sym_report.foils.len(), 1);
    assert_eq!(
        sym_report.foils[0].foil.target_symbol,
        "src/a.rs:check_guard"
    );
    assert_eq!(
        sym_report.foils[0].line, 4,
        "must skip comment lines 2-3 and report exact 1-based line 4"
    );
    assert!(
        sym_report.foils[0].original_snippet.contains("if x == 1"),
        "must mutate code line, not comment: {:?}",
        sym_report.foils[0]
    );

    // Kills foil-leyline-0432f906 (foil.rs:279): file-level foil targets non-file symbols
    let file_report = engine.foil("src/a.rs", 2).unwrap();
    assert_eq!(file_report.foils.len(), 1);
    assert_eq!(
        file_report.foils[0].foil.target_symbol,
        "src/a.rs:check_guard"
    );

    // Python `#` comment line skipped (keeps foil-leyline-34ea12b1 killed on `#` comments).
    let py_report = engine.foil("src/b.py:py_guard", 1).unwrap();
    assert_eq!(py_report.foils.len(), 1);
    assert_eq!(py_report.foils[0].line, 3);
    assert!(py_report.foils[0].original_snippet.contains("if x == 1:"));

    // Also test a 1-line function on line 1 so start_line.saturating_sub(1) vs saturating_add(1) is lethal
    fs::write(
        dir.path().join("src/one.rs"),
        "pub fn one(x: i32) -> bool { x == 1 }\n",
    )
    .unwrap();
    let one_report = engine.foil("src/one.rs:one", 1).unwrap();
    assert_eq!(one_report.foils.len(), 1);
    assert_eq!(one_report.foils[0].line, 1);
    assert!(one_report.foils[0].mutated_snippet.contains("!="));
}

#[test]
fn whet_r4_marain_docstrings_and_fold() {
    // Kills foil-leyline-ade1a23b (marain.rs:28): #[doc = "..."] strips cleanly past closing `]`
    assert_eq!(
        strip_docstrings_from_signature("#[doc = \"hello\"] pub fn alpha() -> i32"),
        "pub fn alpha() -> i32"
    );

    // Kills foil-leyline-045839c8 (marain.rs:35): #![doc = "..."] strips cleanly past closing `]`
    assert_eq!(
        strip_docstrings_from_signature("#![doc = \"inner\"] pub fn beta() -> i32"),
        "pub fn beta() -> i32"
    );

    // Kills foil-leyline-1bf8fee7 (marain.rs:84) & foil-leyline-1085a9e2 (marain.rs:86):
    // escaped quote inside string literal with `]` does not prematurely close string or bracket
    assert_eq!(
        strip_docstrings_from_signature("#[doc = \"escaped \\\" ] quote\"] pub fn gamma() -> i32"),
        "pub fn gamma() -> i32"
    );

    // Kills foil-leyline-29fa16ef (marain.rs:94) & foil-leyline-944ea6d0 (marain.rs:95):
    // nested brackets inside #[doc...] decrement depth properly and stop only at depth == 0
    assert_eq!(
        strip_docstrings_from_signature("#[doc = \"a\", cfg[nested]] pub fn delta() -> i32"),
        "pub fn delta() -> i32"
    );

    // Kills foil-leyline-82dc9856 (marain.rs:268): find with detail=fold retains folded JSON keys
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("src/a.rs"),
        "pub fn alpha_fold() -> i32 { 42 }\n",
    )
    .unwrap();
    let db = dir.path().join("ley.sqlite");
    let mut engine = Engine::open(dir.path(), &db).unwrap();
    let (res, wire) = engine
        .run_marain_v03("find", &json!({"query": "alpha_fold", "detail": "fold"}))
        .unwrap();
    let first = res["matches"][0].as_object().unwrap();
    assert!(first.contains_key("symbol_id"));
    assert!(
        !first.contains_key("kind"),
        "folded JSON match must omit `kind`, got: {first:?}"
    );
    assert!(
        wire.contains("function"),
        "Marain fold projection must still fetch and render symbol kind: {wire}"
    );
}

#[test]
fn whet_r4_db_schema_wal_incremental_and_graph_linking() {
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("src/a.rs"),
        "\
use crate::b::only_b;

pub type MyType = i32;

pub fn helper() -> i32 { 1 }

pub fn caller() -> i32 {
    let _ = MyType();
    helper() + only_b() + ambig()
}

#[test]
fn test_caller() {
    let _ = caller();
}
",
    )
    .unwrap();
    fs::write(
        dir.path().join("src/b.rs"),
        "\
pub fn helper() -> i32 { 2 }
pub fn only_b() -> i32 { 3 }
pub fn ambig() -> i32 { 4 }
",
    )
    .unwrap();
    fs::write(dir.path().join("src/c.rs"), "pub fn ambig() -> i32 { 5 }\n").unwrap();

    // Kills foil-leyline-26e9e419 (db.rs:113): non-empty foreign DB at user_version=0 fails closed
    {
        let foreign_db = dir.path().join("foreign.sqlite");
        let conn = rusqlite::Connection::open(&foreign_db).unwrap();
        conn.execute("CREATE TABLE other(x INTEGER)", []).unwrap();
        drop(conn);
        let err = Engine::open(dir.path(), &foreign_db)
            .err()
            .expect("foreign DB must be rejected")
            .to_string();
        assert!(err.contains("non-empty foreign database"), "got: {err}");
    }

    // Kills foil-leyline-349566b7 (db.rs:106): fresh empty DB initializes cleanly
    let db = dir.path().join("ley.sqlite");
    let mut engine = Engine::open(dir.path(), &db).unwrap();
    let idx1 = engine.run("index", &json!({})).unwrap();
    assert_eq!(idx1["status"], "ok");
    assert_eq!(idx1["_meta"]["indexed_files_updated"], 3);

    // Kills foil-leyline-94253f6a (db.rs:303): unchanged mtime+ctime skips re-indexing
    let idx2 = engine.run("index", &json!({})).unwrap();
    assert_eq!(idx2["_meta"]["indexed_files_updated"], 0);

    // Kills foil-leyline-d97e8e79 (db.rs:309): touched mtime with identical content skips re-parse
    let c_path = dir.path().join("src/c.rs");
    let status = std::process::Command::new("touch")
        .args(["-d", "2025-01-01T00:00:00Z"])
        .arg(&c_path)
        .status()
        .unwrap();
    assert!(status.success());
    let idx3 = engine.run("index", &json!({})).unwrap();
    assert_eq!(
        idx3["_meta"]["indexed_files_updated"], 0,
        "identical hash after touch must not trigger file re-index"
    );

    // Kills foil-leyline-119fb215 (db.rs:218): include_imports true vs false
    let r_no_imp = engine
        .run(
            "read",
            &json!({"symbol_id": "src/a.rs:caller", "include_imports": false}),
        )
        .unwrap();
    let r_with_imp = engine
        .run(
            "read",
            &json!({"symbol_id": "src/a.rs:caller", "include_imports": true}),
        )
        .unwrap();
    assert!(r_no_imp.get("imports").is_none() || r_no_imp["imports"].is_null());
    assert!(
        r_with_imp["imports"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "include_imports=true must return imports: {r_with_imp}"
    );

    // Kills foil-leyline-cf15c62d (db.rs:507), foil-leyline-e2b83e70 (db.rs:509),
    // foil-leyline-0795bd69 (db.rs:517), foil-leyline-29cade34 (db.rs:493):
    // same-file disambiguation (src/a.rs:helper), cross-file ambiguity dropped (ambig),
    // TESTS edge emitted from #[test], and CALLS excludes type nodes.
    let deps_caller = engine
        .run("deps", &json!({"symbol_id": "src/a.rs:caller"}))
        .unwrap();
    let edges = deps_caller["edges"].as_array().unwrap();
    assert!(
        edges.iter().any(|e| e["src_id"] == "src/a.rs:caller"
            && e["kind"] == "CALLS"
            && e["dst_id"] == "src/a.rs:helper"),
        "same-file helper must be chosen over src/b.rs:helper: {edges:?}"
    );
    assert!(
        !edges
            .iter()
            .any(|e| e["dst_id"].as_str().is_some_and(|t| t.ends_with(":ambig"))),
        "ambiguous cross-file ambig() must not emit a CALLS edge: {edges:?}"
    );
    assert!(
        !edges
            .iter()
            .any(|e| e["kind"] == "CALLS" && e["dst_id"] == "src/a.rs:MyType"),
        "CALLS must not target type nodes: {edges:?}"
    );
    assert!(
        edges.iter().any(|e| e["src_id"] == "src/a.rs:test_caller"
            && e["kind"] == "TESTS"
            && e["dst_id"] == "src/a.rs:caller"),
        "#[test] caller must emit TESTS edge: {edges:?}"
    );

    // Kills foil-leyline-dc671ee1 (db.rs:193) & foil-leyline-6d8cdec3 (db.rs:196):
    // ingest-scry with updated==0 still links CO_CHANGES_WITH edges
    let scry = engine
        .run(
            "ingest-scry",
            &json!({
                "data": {
                    "co_change_ghost_arches": [
                        {"a": "src/a.rs", "b": "src/b.rs", "co_commits": 7}
                    ]
                }
            }),
        )
        .unwrap();
    assert_eq!(scry["status"], "ok");
    let deps_file = engine
        .run("deps", &json!({"symbol_id": "src/a.rs"}))
        .unwrap();
    let co_edges = deps_file["edges"].as_array().unwrap();
    assert!(
        co_edges
            .iter()
            .any(|e| e["kind"] == "CO_CHANGES_WITH" && e["dst_id"] == "src/b.rs"),
        "ingest-scry must link CO_CHANGES_WITH even when updated==0: {co_edges:?}"
    );

    // Kills foil-leyline-62263913 (db.rs:199): finalize=true vs finalize=false on quarantined symbol claim
    let helper_read = engine
        .run("read", &json!({"symbol_id": "src/a.rs:helper"}))
        .unwrap();
    let claim_fresh = engine
        .run(
            "claim-check",
            &json!({
                "action": "anchor",
                "task_id": "t_fin",
                "claims": [{
                    "claim_id": "c_fin_1",
                    "symbol_id": "src/a.rs:helper",
                    "tier": "impl",
                    "status": "TRUE",
                    "expected_sig_hash": helper_read["signature_hash"],
                    "expected_body_hash": helper_read["body_hash"]
                }]
            }),
        )
        .unwrap();
    assert_eq!(claim_fresh["status"], "ok", "claim_fresh: {claim_fresh}");
    // Introduce a syntax error in src/a.rs so `helper` is quarantined!
    let a_orig = fs::read_to_string(dir.path().join("src/a.rs")).unwrap();
    fs::write(dir.path().join("src/a.rs"), "pub fn broken( {\n").unwrap();
    let non_fin = engine.run("index", &json!({"finalize": false})).unwrap();
    let inv_non_fin = non_fin["_meta"]["invalidated_claims"].as_array().unwrap();
    assert!(
        inv_non_fin.is_empty(),
        "finalize=false on quarantined symbol must suspend (DIRTY_SUSPENDED), not invalidate: {inv_non_fin:?}"
    );
    let fin = engine.run("index", &json!({"finalize": true})).unwrap();
    let inv_fin = fin["_meta"]["invalidated_claims"].as_array().unwrap();
    assert!(
        !inv_fin.is_empty(),
        "finalize=true on quarantined symbol must invalidate claim to UNKNOWN: {fin}"
    );
    fs::write(dir.path().join("src/a.rs"), a_orig).unwrap();
    drop(engine);

    // Kills foil-leyline-9456474b (db.rs:157): opening valid DB from another root fails closed
    let other_dir = tempdir().unwrap();
    assert!(
        Engine::open(other_dir.path(), &db).is_err(),
        "DB from another root must fail closed"
    );

    // Kills foil-leyline-2e7f2aa2 (db.rs:137): schema mismatch (user_version=99) rejects wrong root
    // and rebuilds cleanly for matching root
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch("PRAGMA user_version = 99;").unwrap();
    }
    assert!(
        Engine::open(other_dir.path(), &db).is_err(),
        "schema mismatch rebuild must still reject wrong root"
    );
    let rebuilt = Engine::open(dir.path(), &db).unwrap();
    assert_eq!(rebuilt.rebuilt_from_schema(), Some(99));
    drop(rebuilt);

    // Kills foil-leyline-887f2d1b (db.rs:160): user_version == 1 triggers v2.sql migration
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "DROP TRIGGER IF EXISTS add_body_fts;
             DROP TRIGGER IF EXISTS del_body_fts;
             DROP TRIGGER IF EXISTS upd_body_fts;
             DROP TABLE IF EXISTS nodes_body_fts;
             DROP TABLE IF EXISTS node_bodies;
             ALTER TABLE files DROP COLUMN ctime_ns;
             DROP INDEX IF EXISTS idx_refs_src;
             DROP TABLE IF EXISTS visited;
             PRAGMA user_version = 1;",
        )
        .unwrap();
    }
    let upgraded = Engine::open(dir.path(), &db).unwrap();
    assert_eq!(upgraded.rebuilt_from_schema(), None);
    drop(upgraded);
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        let ver: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ver, 3);
        let visited_exists: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='visited'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            visited_exists, 1,
            "v1 -> v2 migration must create visited table"
        );
    }
}

#[test]
fn whet_r4_aspect_diff_parser_bounds_and_ranges() {
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("src/a.rs"),
        "\
pub fn top_fn() -> i32 {
    1
}

pub fn mid_fn() -> i32 {
    2
}

pub fn bot_fn() -> i32 {
    3
}
",
    )
    .unwrap();
    let db = dir.path().join("ley.sqlite");
    let mut engine = Engine::open(dir.path(), &db).unwrap();
    engine.run("index", &json!({})).unwrap();

    // Kills foil-leyline-8e112d1e (aspect.rs:434), foil-leyline-9ad81ba1 (aspect.rs:437),
    // foil-leyline-831b3be5 (aspect.rs:438): file-only aspect excludes `kind == "file"` nodes
    // and includes all function symbols when ranges is empty.
    let whole = engine.aspect(&["./src/./a.rs".to_owned()], None).unwrap();
    assert!(
        whole.digest.sigils.iter().any(|s| s.contains("top_fn")),
        "normalized ./src/./a.rs must include top_fn: {:?}",
        whole.digest.sigils
    );
    assert!(
        !whole.digest.sigils.iter().any(|s| s.starts_with("file:")),
        "file nodes must be excluded from aspect sigils: {:?}",
        whole.digest.sigils
    );

    // Kills foil-leyline-c3ca6582 (aspect.rs:181), foil-leyline-45bd463c (aspect.rs:184),
    // foil-leyline-212c7729 (aspect.rs:189)
    assert!(
        engine
            .aspect(&["src/../secret.rs".to_owned()], None)
            .is_err()
    );
    let dot_err = engine
        .aspect(&["./.".to_owned()], None)
        .unwrap_err()
        .to_string();
    assert!(
        dot_err.contains("outside repository root"),
        "empty normalized path `./.` must be rejected by normalize_rel_path, got: {dot_err}"
    );

    // Kills foil-leyline-7f5bccfd (aspect.rs:157), foil-leyline-fd08110e (aspect.rs:440),
    // foil-leyline-e1b669d2 (aspect.rs:115):
    // hunk @@ -5,3 +5,3 @@ selects mid_fn (lines 5..7) and excludes top_fn (1..3) and bot_fn (9..11).
    let diff = "\
--- a/src/a.rs
+++ b/src/a.rs
@@ -5,3 +5,3 @@
 pub fn mid_fn() -> i32 {
-    2
+    20
 }
";
    let ranged = engine.aspect(&[], Some(diff)).unwrap();
    assert!(
        ranged.digest.sigils.iter().any(|s| s.contains("mid_fn")),
        "mid_fn must match hunk lines 5..7: {:?}",
        ranged.digest.sigils
    );
    assert!(
        !ranged.digest.sigils.iter().any(|s| s.contains("top_fn")),
        "top_fn (lines 1..3) must NOT match hunk lines 5..7: {:?}",
        ranged.digest.sigils
    );
    assert!(
        !ranged.digest.sigils.iter().any(|s| s.contains("bot_fn")),
        "bot_fn (lines 9..11) must NOT match hunk lines 5..7: {:?}",
        ranged.digest.sigils
    );

    // Kills foil-leyline-d808550e (aspect.rs:102): pure deletion diff (+++ /dev/null) resolves old file
    let del_diff = "\
--- a/src/a.rs
+++ /dev/null
@@ -1,3 +0,0 @@
-pub fn top_fn() -> i32 {
-    1
-}
";
    let del_rep = engine.aspect(&[], Some(del_diff)).unwrap();
    assert!(
        del_rep.digest.sigils.iter().any(|s| s.contains("top_fn")),
        "deleted file diff (+++ /dev/null) must resolve old file: {:?}",
        del_rep.digest.sigils
    );
    assert!(
        !del_rep.digest.sigils.iter().any(|s| s.contains("bot_fn")),
        "deleted file hunk @@ -1,3 +0,0 @@ must filter out bot_fn: {:?}",
        del_rep.digest.sigils
    );

    // Kills foil-leyline-a1c11244 (aspect.rs:332): diff file exceeding MAX_DIFF_BYTES rejected
    let big_diff_path = dir.path().join("big.diff");
    fs::write(
        &big_diff_path,
        format!(
            "--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1,1 +1,1 @@\n+{}\n",
            "x".repeat(MAX_DIFF_BYTES + 16)
        ),
    )
    .unwrap();
    assert!(
        engine
            .aspect(&[big_diff_path.to_str().unwrap().to_owned()], None)
            .is_err(),
        "diff file > MAX_DIFF_BYTES must fail closed"
    );
}

#[test]
fn whet_r6_tycho_survivor_kills() {
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::create_dir_all(dir.path().join("pkg")).unwrap();
    fs::create_dir_all(dir.path().join("crates/foo/src")).unwrap();

    fs::write(
        dir.path().join("src/a.rs"),
        "pub fn caller() -> i32 {\n    foo::bar()\n}\n",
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

    // Kills foil-leyline-6e0c046f (db.rs:507): qualified module call `foo::bar()`
    // resolves to `src/foo.rs:bar` via the `rsplit_once("::")` branch.
    let deps_caller = engine
        .run("deps", &json!({"symbol_id": "src/a.rs:caller"}))
        .unwrap();
    let call_edges = deps_caller["edges"].as_array().unwrap();
    assert!(
        call_edges.iter().any(|e| e["src_id"] == "src/a.rs:caller"
            && e["kind"] == "CALLS"
            && e["dst_id"] == "src/foo.rs:bar"),
        "foo::bar() must resolve to src/foo.rs:bar: {call_edges:?}"
    );

    // Kills foil-leyline-075684eb (db.rs:460) and foil-leyline-2469fbfe (db.rs:459):
    // module resolution must prefer `{module}/mod.rs` and `{module}/src/lib.rs` over
    // alphabetically later siblings (`zzz.rs`).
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
    let co_edges = deps_a["edges"].as_array().unwrap();
    assert!(
        co_edges
            .iter()
            .any(|e| e["kind"] == "CO_CHANGES_WITH" && e["dst_id"] == "pkg/mod.rs"),
        "module `pkg` must resolve to pkg/mod.rs (not pkg/zzz.rs): {co_edges:?}"
    );
    assert!(
        co_edges
            .iter()
            .any(|e| e["kind"] == "CO_CHANGES_WITH" && e["dst_id"] == "crates/foo/src/lib.rs"),
        "module `crates/foo` must resolve to crates/foo/src/lib.rs (not zzz.rs): {co_edges:?}"
    );

    // Kills foil-leyline-8e2f83e1 (aspect.rs:589): when indexed symbols already populate
    // motif_set, fallback_hunks must NOT append an extra diff-motif hash.
    let diff = "\
--- a/src/foo.rs
+++ b/src/foo.rs
@@ -1,1 +1,1 @@
-pub fn bar() -> i32 { 7 }
+pub fn bar() -> i32 { 8 }
";
    let rep = engine.aspect(&[], Some(diff)).unwrap();
    assert_eq!(
        rep.digest.motifs.len(),
        1,
        "indexed symbol diff must emit exactly 1 symbol motif (no fallback diff motif): {:?}",
        rep.digest.motifs
    );

    // Kills foil-leyline-9c21150a (aspect.rs:325): merging two diffs for the same file
    // totaling > MAX_HUNKS_PER_FILE (256) must truncate and set `digest.truncated = true`.
    let make_many_hunks = |start: u32, count: u32| {
        let mut s = String::from("--- a/src/foo.rs\n+++ b/src/foo.rs\n");
        for i in 0..count {
            let ln = start + i;
            s.push_str(&format!("@@ -{ln},1 +{ln},1 @@\n-old\n+new\n"));
        }
        s
    };
    let diff1 = make_many_hunks(1, 200);
    let diff2 = make_many_hunks(300, 100);
    let merged = engine.aspect(&[diff2], Some(&diff1)).unwrap();
    assert!(
        merged.digest.truncated,
        "merging 200 + 100 hunks (> 256) for one file must set digest.truncated = true"
    );

    // Kills foil-leyline-94253f6a (db.rs:303): if a file's mtime changes while its stored
    // ctime_ns matches the on-disk ctime, refresh() must NOT skip re-indexing the changed file.
    let foo_path = dir.path().join("src/foo.rs");
    fs::write(&foo_path, "pub fn bar_updated() -> i32 { 42 }\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::metadata(&foo_path).unwrap();
        let disk_ctime = meta
            .ctime()
            .saturating_mul(1_000_000_000)
            .saturating_add(meta.ctime_nsec());
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute(
            "UPDATE files SET mtime_ns = 1, ctime_ns = ?1 WHERE file_path = 'src/foo.rs'",
            [disk_ctime],
        )
        .unwrap();
    }
    let idx_after = engine.run("index", &json!({})).unwrap();
    assert_eq!(
        idx_after["_meta"]["indexed_files_updated"], 1,
        "file with changed mtime_ns must be re-indexed even when ctime_ns matches"
    );
    let read_new = engine
        .run("read", &json!({"symbol_id": "src/foo.rs:bar_updated"}))
        .unwrap();
    assert_eq!(read_new["status"], "ok");
}
