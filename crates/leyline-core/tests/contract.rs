use leyline_core::Engine;
use serde_json::{Value as V, json};
use std::fs;
use tempfile::{TempDir, tempdir};
struct Repo(TempDir, Engine);
impl Repo {
    fn new() -> Self {
        let dir = tempdir().unwrap();
        let e = Engine::open(dir.path(), &dir.path().join("db")).unwrap();
        Self(dir, e)
    }
    fn write(&self, path: &str, s: &str) {
        fs::write(self.0.path().join(path), s).unwrap();
    }
    fn run(&mut self, t: &str, v: V) -> V {
        self.1.run(t, &v).unwrap()
    }
    fn read(&mut self, id: &str) -> V {
        self.run("read", json!({"symbol_id":id}))
    }
    fn anchor(&mut self, n: &V, tier: &str, status: &str) -> V {
        let mut claim = json!({
            "claim_id": tier,
            "tier": tier,
            "status": status,
            "symbol_id": n["symbol_id"],
            "expected_sig_hash": n["signature_hash"],
            "expected_body_hash": n["body_hash"],
            "expected_doc_hash": n["doc_hash"]
        });
        if tier == "ident" {
            claim["bound_ident"] = json!("temp");
        }
        self.run("claim-check", json!({"action":"anchor","claims":[claim]}))
    }
    fn verify(&mut self, id: &str) -> V {
        self.run(
            "claim-check",
            json!({"action":"verify","claims":[{"claim_id":id}]}),
        )
    }
}
fn case(label: &str, before: &str, after: &str, change: &str) {
    let path = if before.contains("def f") {
        "a.py"
    } else {
        "a.rs"
    };
    let id = format!("{path}:f");
    let mut repo = Repo::new();
    repo.write(path, before);
    let a = repo.read(&id);
    assert_eq!(a["status"], "ok", "{label} {a}");
    for tier in ["impl", "doc", "interface"] {
        assert_eq!(repo.anchor(&a, tier, "TRUE")["status"], "ok");
    }
    if label == "C-10" {
        assert_eq!(repo.anchor(&a, "ident", "TRUE")["status"], "ok");
    }
    repo.write(path, after);
    let b = repo.read(&id);
    assert_eq!(b["status"], "ok", "{label} {b}");
    for field in ["signature_hash", "body_hash", "doc_hash"] {
        assert_eq!(a[field] != b[field], field == change, "{label} {field} {b}");
    }
    for (tier, broken) in [
        ("impl", matches!(change, "signature_hash" | "body_hash")),
        ("interface", change == "signature_hash"),
        ("doc", change == "doc_hash"),
        ("ident", label == "C-10"),
    ] {
        if tier == "ident" && label != "C-10" {
            continue;
        }
        assert_eq!(
            repo.verify(tier)["nodes"][0]["status"],
            if broken { "UNKNOWN" } else { "TRUE" },
            "{label} {tier}"
        );
        assert_eq!(
            b["_meta"]["invalidated_claims"]
                .as_array()
                .unwrap()
                .contains(&json!(tier)),
            broken
        );
    }
}
macro_rules! matrix{($(($test:ident,$id:literal,$a:literal,$b:literal,$c:literal)),*)=>{$(#[test]fn $test(){case($id,$a,$b,$c);})*}}
matrix!(
    (
        c01,
        "C-01",
        "def f():\n return 1+2",
        "def f():\n # Add two numbers\n return 1+2",
        ""
    ),
    (
        c02,
        "C-02",
        "def f():\n return [1,\n 2,]",
        "def f():\n return [1,2]",
        ""
    ),
    (
        c03,
        "C-03",
        "def f():\n \"\"\"Old doc.\"\"\"\n pass",
        "def f():\n \"\"\"New doc.\"\"\"\n pass",
        "doc_hash"
    ),
    (
        c04,
        "C-04",
        "def f(): return 'hello world'",
        "def f(): return \"hello world\"",
        ""
    ),
    (
        c05,
        "C-05",
        "def f():\n x=1\n return x",
        "def f():\n x=1\n\n return x",
        ""
    ),
    (c06, "C-06", "fn f(){inc();}", "fn f(){// inc\ninc();}", ""),
    (
        c07,
        "C-07",
        "fn f(a:u8,b:u8){}",
        "fn f(\n a:u8,\n b:u8,\n){}",
        ""
    ),
    (
        c08,
        "C-08",
        "/// Computes result\nfn f(){}",
        "/// New result\nfn f(){}",
        "doc_hash"
    ),
    (
        c09,
        "C-09",
        "fn f(){let x=10;let y=20;}",
        "fn f(){let y=20;let x=10;}",
        "body_hash"
    ),
    (
        c10,
        "C-10",
        "fn f(){let temp=2;g(temp);}",
        "fn f(){let alpha=2;g(alpha);}",
        ""
    ),
    (
        s01,
        "S-01",
        "def f():\n if cond:\n  stmt1()\n  stmt2()",
        "def f():\n if cond:\n  stmt1()\n stmt2()",
        "body_hash"
    ),
    (
        s02,
        "S-02",
        "def f(port=80): pass",
        "def f(port=8080): pass",
        "signature_hash"
    ),
    (
        s03,
        "S-03",
        "def f(uid:int): pass",
        "def f(uid:str): pass",
        "signature_hash"
    ),
    (
        s04,
        "S-04",
        "def f(): return f'{x+1}'",
        "def f(): return f'{x+2}'",
        "body_hash"
    ),
    (
        s05,
        "S-05",
        "def f(): pass",
        "@cache\ndef f(): pass",
        "signature_hash"
    ),
    (
        s06,
        "S-06",
        "fn f()->u32{0}",
        "fn f()->u64{0}",
        "signature_hash"
    ),
    (
        s07,
        "S-07",
        "fn f<T>(){}",
        "fn f<T: Send>(){}",
        "signature_hash"
    ),
    (s08, "S-08", "fn f(){a+b}", "fn f(){a-b}", "body_hash"),
    (
        s09,
        "S-09",
        "#[cfg(feature=\"std\")] fn f(){}",
        "#[cfg(feature=\"alloc\")] fn f(){}",
        "signature_hash"
    ),
    (s10, "S-10", "fn f(){}", "pub fn f(){}", "signature_hash")
);
#[test]
fn quarantine() {
    let mut r = Repo::new();
    let id = "a.rs:f";
    r.write("a.rs", "fn f(){1}");
    let n = r.read(id);
    r.anchor(&n, "impl", "FALSE");
    r.write("a.rs", "fn f(){");
    let q = r.read(id);
    assert_eq!(q["body_hash"], n["body_hash"]);
    assert_eq!(r.verify("impl")["status"], "quarantined");
    r.write("a.rs", "fn f(){1}");
    assert_eq!(r.verify("impl")["nodes"][0]["status"], "FALSE");
    r.write("a.rs", "fn f(){");
    r.read(id);
    r.write("a.rs", "fn f(){2}");
    assert_eq!(
        r.verify("impl")["_meta"]["invalidated_claims"],
        json!(["impl"])
    );
    assert_eq!(r.verify("impl")["status"], "stale_detected");
    r.anchor(&n, "interface", "TRUE");
    fs::remove_file(r.0.path().join("a.rs")).unwrap();
    assert_eq!(r.verify("interface")["status"], "stale_detected");
}
#[test]
fn hedge() {
    let mut r = Repo::new();
    r.write("a.py", "def foo_bar(): pass");
    for (query, action, exact) in [
        ("foo_bar", "ok", false),
        ("foo_bar", "warn", true),
        ("FOO_BAR", "halt", false),
    ] {
        let v = r.run("find", json!({"query":query}));
        assert_eq!(v["matches"][0]["symbol_id"], "a.py:foo_bar");
        let signal = &v["_meta"]["loop_signal"];
        assert_eq!(signal["action"], action);
        assert_eq!(signal["repeated_exact"], exact);
    }
    assert_eq!(r.read("missing")["do_not_infer"], true);
}
#[test]
fn graph() {
    let mut r = Repo::new();
    r.write("a.py", "import math\ndef test_x(): x()");
    let args = json!({"symbol_id":"b.py:x","edge_kinds":["TESTS"],"direction":"in"});
    assert_eq!(r.run("deps", args.clone())["status"], "not_found");
    r.write("b.py", "def x(): pass");
    assert_eq!(
        r.run("deps", args.clone())["edges"][0]["src_id"],
        "a.py:test_x"
    );
    r.write("c.py", "def x(): pass");
    let empty_deps = r.run("deps", args);
    assert_eq!(empty_deps["status"], "ok");
    assert_eq!(empty_deps["edges"], json!([]));
    r.run(
        "ingest-scry",
        json!({"co_change_ghost_arches":[{"a":"a","b":"b","co_commits":7}]}),
    );
    r.write("b.py", "def y(): pass");
    assert_eq!(
        r.run(
            "deps",
            json!({"symbol_id":"a.py","edge_kinds":["CO_CHANGES_WITH"]})
        )["edges"][0]["metadata"]["co_commits"],
        7
    );
}

#[test]
fn hedge_expansion_resets_streak() {
    let mut r = Repo::new();
    r.write("a.py", "def x(): pass\ndef y(): pass");
    // Unrelated expansion on `y` must NOT wipe `x`'s loop history.
    for (q, expected) in [
        ("x", "ok"),
        ("please show me the function X", "warn"),
        ("y", "ok"),
        ("x", "halt"),
    ] {
        let v = r.run("find", json!({"query":q,"limit":1}));
        assert_eq!(v["_meta"]["loop_signal"]["action"], expected, "{v}");
    }
    // When `x` itself discovers a new graph node, its own streak resets to `ok`.
    r.write("a.py", "def x(): pass\ndef x_new(): pass\ndef y(): pass");
    let v = r.run("find", json!({"query":"x","limit":2}));
    assert_eq!(v["_meta"]["loop_signal"]["action"], "ok", "{v}");
}

#[test]
fn same_mtime_and_persistent_syntax_fault() {
    let mut r = Repo::new();
    r.write("a.rs", "fn f(){1}");
    let file = fs::File::options()
        .write(true)
        .open(r.0.path().join("a.rs"))
        .unwrap();
    let time = file.metadata().unwrap().modified().unwrap();
    let a = r.read("a.rs:f");
    r.anchor(&a, "impl", "TRUE");
    r.write("a.rs", "fn f(){2}");
    file.set_modified(time).unwrap();
    let b = r.read("a.rs:f");
    assert_ne!(a["body_hash"], b["body_hash"]);
    assert_eq!(r.anchor(&b, "impl", "TRUE")["status"], "stale_detected");
    r.anchor(&b, "interface", "TRUE");
    r.write("a.rs", "fn f(){");
    assert_eq!(r.verify("interface")["status"], "quarantined");
    assert_eq!(
        r.run("index", json!({"finalize":true}))["_meta"]["invalidated_claims"],
        json!(["interface"])
    );
    r.write("a.rs", "fn f(){2}");
    assert_eq!(r.verify("interface")["status"], "stale_detected");
}

#[test]
fn qualified_names_and_bounded_read() {
    let mut r = Repo::new();
    r.write("a.py","import math\nclass A:\n @staticmethod\n def f(): return 2\ndef f(): pass\ndef foo(): pass\ndef foos(): pass");
    let n = r.run(
        "read",
        json!({"symbol_id":"a.py:A::f","include_imports":true}),
    );
    assert_eq!(n["imports"], json!(["import math"]));
    assert_eq!(n["source"], "@staticmethod\n def f(): return 2");
    assert_eq!(
        r.run("find", json!({"query":"f","detail":"full","limit":10}))["matches"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    r.write("b.rs","struct Bar; impl Bar { pub fn baz(){} } #[cfg(test)] mod tests { #[test] fn check(){Bar::baz();} }");
    let v = r.run(
        "deps",
        json!({"symbol_id":"b.rs:Bar::baz","edge_kinds":["TESTS"]}),
    );
    assert_eq!(v["edges"][0]["src_id"], "b.rs:tests::check", "{v}");
}
#[test]
fn additional_canonical_cases() {
    case("float", "def f(): return 1.0000", "def f(): return 1.0", "");
    case(
        "local",
        "def f():\n t=1\n return t",
        "def f():\n temp=1\n return temp",
        "",
    );
    case(
        "attr",
        "#[doc=\"old\"] fn f(){}",
        "#[doc=\"new\"] fn f(){}",
        "doc_hash",
    );
    case(
        "shadow",
        "fn f(){let x=1; {let x=x+1;} g(x);}",
        "fn f(){let a=1; {let b=a+1;} g(a);}",
        "",
    );
}

#[test]
fn body_fts_fallback_ranking_and_incremental_refresh() {
    let mut r = Repo::new();
    r.write(
        "buf.rs",
        "fn reserve(n: usize) -> usize { usize::next_power_of_two(n) }\nfn next_power_of_two(x: usize) -> usize { x }\nfn helper() -> usize { unique_internal_token() }\n",
    );
    // Header match strictly outranks body match, and only body matches carry match_kind="body".
    let both = r.run("find", json!({"query":"next_power_of_two"}));
    assert_eq!(both["status"], "ok");
    let hits = both["matches"].as_array().unwrap();
    assert_eq!(hits.len(), 2, "{both}");
    assert_eq!(hits[0]["symbol_id"], "buf.rs:next_power_of_two");
    assert!(hits[0].get("match_kind").is_none());
    assert_eq!(hits[1]["symbol_id"], "buf.rs:reserve");
    assert_eq!(hits[1]["match_kind"], "body");

    // Body-only token returns the enclosing symbol instead of not_found across detail modes.
    for detail in ["fold", "preview", "full"] {
        let res = r.run(
            "find",
            json!({"query":"unique_internal_token","detail":detail}),
        );
        assert_eq!(res["status"], "ok", "{detail}: {res}");
        let m = &res["matches"][0];
        assert_eq!(m["symbol_id"], "buf.rs:helper");
        assert_eq!(m["match_kind"], "body");
        if detail == "full" {
            assert!(
                m["source"]
                    .as_str()
                    .unwrap()
                    .contains("unique_internal_token")
            );
        }
    }

    // Marain projection tags body matches concisely and keeps fold structuredContent clean.
    let (val, text) =
        r.1.run_marain(
            "find",
            &json!({"query":"unique_internal_token","detail":"fold"}),
        )
        .unwrap();
    assert!(text.contains("buf.rs:helper [function L3-3]"), "{text}");
    assert!(text.contains(" match=body"), "{text}");
    assert_eq!(val["matches"][0]["match_kind"], "body");

    // Incremental edit updating a body token refreshes FTS cleanly.
    r.write(
        "buf.rs",
        "fn reserve(n: usize) -> usize { usize::next_power_of_two(n) }\nfn next_power_of_two(x: usize) -> usize { x }\nfn helper() -> usize { replacement_body_token() }\n",
    );
    assert_eq!(
        r.run("find", json!({"query":"unique_internal_token"}))["status"],
        "not_found"
    );
    let updated = r.run("find", json!({"query":"replacement_body_token"}));
    assert_eq!(updated["status"], "ok");
    assert_eq!(updated["matches"][0]["symbol_id"], "buf.rs:helper");
    assert_eq!(updated["matches"][0]["match_kind"], "body");

    // Quarantine excludes stale body text from body-FTS fallback until the file parses cleanly again.
    r.write("buf.rs", "fn helper() -> usize {");
    assert_eq!(
        r.run("find", json!({"query":"replacement_body_token"}))["status"],
        "not_found"
    );
    r.write(
        "buf.rs",
        "fn reserve(n: usize) -> usize { usize::next_power_of_two(n) }\nfn next_power_of_two(x: usize) -> usize { x }\nfn helper() -> usize { replacement_body_token() }\n",
    );
    let restored = r.run("find", json!({"query":"replacement_body_token"}));
    assert_eq!(restored["status"], "ok");
    assert_eq!(restored["matches"][0]["symbol_id"], "buf.rs:helper");
    assert_eq!(restored["matches"][0]["match_kind"], "body");

    // File deletion removes body FTS cleanly.
    fs::remove_file(r.0.path().join("buf.rs")).unwrap();
    assert_eq!(
        r.run("find", json!({"query":"replacement_body_token"}))["status"],
        "not_found"
    );

    // FTS5 integrity check on nodes_body_fts after edits, quarantine, and cascade delete.
    let conn = rusqlite::Connection::open(r.0.path().join("db")).unwrap();
    conn.execute(
        "INSERT INTO nodes_body_fts(nodes_body_fts,rank) VALUES('integrity-check',1)",
        [],
    )
    .unwrap();
}

#[test]
fn body_fts_skips_qualified_short_and_prefix_false_positives() {
    let mut r = Repo::new();
    r.write(
        "a.rs",
        "struct Engine;\nimpl Engine {\n    pub fn open() {}\n}\nfn caller() {\n    let self_ref = 1;\n    let meth_val = 2;\n    let foo = Engine;\n    let bar = open_other();\n    let ab = unique_internal_token(self_ref, meth_val, foo, bar);\n}\n",
    );
    // Qualified symbol lookups must stay header/symbol-scoped and never fall back to body FTS.
    assert_eq!(
        r.run("find", json!({"query":"S::m"}))["status"],
        "not_found"
    );
    assert_eq!(
        r.run("find", json!({"query":"Foo::bar"}))["status"],
        "not_found"
    );
    assert_eq!(
        r.run("find", json!({"query":"Engine::open","limit":10}))["status"],
        "not_found"
    );
    let open = r.run("find", json!({"query":"a.rs:Engine::open","limit":10}));
    assert_eq!(open["status"], "ok");
    let open_hits = open["matches"].as_array().unwrap();
    assert_eq!(open_hits.len(), 1, "{open}");
    assert_eq!(open_hits[0]["symbol_id"], "a.rs:Engine::open");
    assert!(open_hits[0].get("match_kind").is_none());

    // Short (<3 char) and prefix-only tokens must not trigger body-FTS false positives.
    assert_eq!(r.run("find", json!({"query":"ab"}))["status"], "not_found");
    assert_eq!(
        r.run("find", json!({"query":"unique_intern"}))["status"],
        "not_found"
    );
    let exact = r.run("find", json!({"query":"unique_internal_token"}));
    assert_eq!(exact["status"], "ok");
    assert_eq!(exact["matches"][0]["symbol_id"], "a.rs:caller");
    assert_eq!(exact["matches"][0]["match_kind"], "body");

    // Verify AFTER UPDATE trigger keeps nodes_body_fts in sync.
    let conn = rusqlite::Connection::open(r.0.path().join("db")).unwrap();
    conn.execute(
        "UPDATE node_bodies SET body='updated_body_token()' WHERE node_id='a.rs:caller'",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO nodes_body_fts(nodes_body_fts,rank) VALUES('integrity-check',1)",
        [],
    )
    .unwrap();
}

#[test]
fn tier3_relaxed_or_fallback_for_prose_queries() {
    let mut r = Repo::new();
    r.write(
        "bytes_mut.rs",
        "pub struct BytesMut;\nimpl BytesMut {\n    pub fn reserve(&mut self, additional: usize) -> usize {\n        additional.saturating_add(16)\n    }\n}\nfn unrelated() -> usize { let foo = 1; let bar = 2; foo + bar }\n",
    );

    // Multi-word prose query with extra English words not in code triggers Tier 3 (header hit before body hit).
    let prose = r.run(
        "find",
        json!({"query":"BytesMut::reserve integer overflow"}),
    );
    assert_eq!(prose["status"], "ok", "{prose}");
    let prose_hits = prose["matches"].as_array().unwrap();
    assert!(
        prose_hits
            .iter()
            .any(|m| m["symbol_id"] == "bytes_mut.rs:BytesMut::reserve"),
        "{prose}"
    );
    for m in prose_hits {
        assert_eq!(m["match_kind"], "relaxed", "{prose}");
        assert_ne!(m["kind"], "file", "{prose}");
    }

    // Body-only prose query with an extra English word matches via Tier 3 in both JSON and Marain.
    let (body_prose, marain) =
        r.1.run_marain(
            "find",
            &json!({"query":"saturating_add unexpected overflow"}),
        )
        .unwrap();
    assert_eq!(body_prose["status"], "ok", "{body_prose}");
    assert_eq!(
        body_prose["matches"][0]["symbol_id"],
        "bytes_mut.rs:BytesMut::reserve"
    );
    assert_eq!(body_prose["matches"][0]["match_kind"], "relaxed");
    assert!(
        marain.contains("bytes_mut.rs:BytesMut::reserve [method L3-5]")
            && marain.contains(" match=relaxed :: "),
        "{marain}"
    );

    // Strict qualified lookups with no whitespace STILL return not_found.
    assert_eq!(
        r.run("find", json!({"query":"S::m"}))["status"],
        "not_found"
    );
    assert_eq!(
        r.run("find", json!({"query":"Foo::bar"}))["status"],
        "not_found"
    );

    // When Tier 1 or Tier 2 matches, Tier 3 does NOT fire even if limit > matches.len().
    let tier1 = r.run("find", json!({"query":"reserve","limit":10}));
    assert_eq!(tier1["status"], "ok");
    assert!(
        tier1["matches"]
            .as_array()
            .unwrap()
            .iter()
            .all(|m| m.get("match_kind") != Some(&json!("relaxed"))),
        "{tier1}"
    );
    let tier2 = r.run("find", json!({"query":"saturating_add","limit":10}));
    assert_eq!(tier2["status"], "ok");
    assert_eq!(tier2["matches"].as_array().unwrap().len(), 1);
    assert_eq!(tier2["matches"][0]["match_kind"], "body");

    // Quarantined symbols are excluded from Tier 3.
    r.write(
        "bytes_mut.rs",
        "pub struct BytesMut;\nimpl BytesMut {\n    pub fn reserve(&mut self, additional: usize) -> usize {\n",
    );
    assert_eq!(
        r.run(
            "find",
            json!({"query":"saturating_add unexpected overflow"})
        )["status"],
        "not_found"
    );
}

#[test]
fn threat5_sqlite_schema_version_mismatch_rebuilds_cleanly() {
    let dir = tempdir().unwrap();
    let src_dir = dir.path().join("repo");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("lib.rs"), "pub fn alpha() -> u32 { 42 }\n").unwrap();
    let db_path = dir.path().join("cache.sqlite");
    let canonical_root = src_dir.canonicalize().unwrap();

    // Seed a mismatched-version SQLite DB (user_version=99) belonging to this repo.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE project(root TEXT PRIMARY KEY);
             CREATE TABLE future_only_table(x INT);
             PRAGMA user_version=99;",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO project VALUES(?)",
            [canonical_root.to_str().unwrap()],
        )
        .unwrap();
    }

    // Engine::open must rebuild cleanly instead of failing with `unsupported schema version`.
    let mut engine = Engine::open(&src_dir, &db_path).expect("schema mismatch should rebuild");
    let found = engine.run("find", &json!({"query": "alpha"})).unwrap();
    assert_eq!(found["status"], "ok");
    assert_eq!(found["matches"][0]["symbol_id"], "lib.rs:alpha");

    // Verify the rebuilt DB has CURRENT_SCHEMA_VERSION.
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let ver: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ver, leyline_core::CURRENT_SCHEMA_VERSION);
    drop(conn);

    // Cross-project safety: a mismatched DB belonging to ANOTHER root must still be rejected.
    let other_dir = dir.path().join("other_repo");
    fs::create_dir_all(&other_dir).unwrap();
    let foreign_db = dir.path().join("foreign.sqlite");
    {
        let conn = rusqlite::Connection::open(&foreign_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE project(root TEXT PRIMARY KEY);
             INSERT INTO project VALUES('/nonexistent/other/project');
             PRAGMA user_version=99;",
        )
        .unwrap();
    }
    let err = Engine::open(&other_dir, &foreign_db).err().unwrap();
    assert!(
        err.to_string()
            .contains("database belongs to another project"),
        "unexpected error: {err}"
    );
}

#[test]
fn stage4_foreign_db_and_symlink_guards_fail_closed() {
    let dir = tempdir().unwrap();
    let src_dir = dir.path().join("repo");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("lib.rs"), "pub fn alpha() -> u32 { 1 }\n").unwrap();

    // 1. Foreign SQLite DB with user_version=20 and no `project` table must error and remain intact.
    let foreign_v20 = dir.path().join("foreign_v20.sqlite");
    {
        let conn = rusqlite::Connection::open(&foreign_v20).unwrap();
        conn.execute_batch(
            "CREATE TABLE secrets(k TEXT PRIMARY KEY, v TEXT);
             INSERT INTO secrets VALUES('token', 'keep_me');
             PRAGMA user_version=20;",
        )
        .unwrap();
    }
    assert!(
        Engine::open(&src_dir, &foreign_v20).is_err(),
        "foreign user_version=20 DB without project table must fail closed"
    );
    {
        let conn = rusqlite::Connection::open(&foreign_v20).unwrap();
        let val: String = conn
            .query_row("SELECT v FROM secrets WHERE k='token'", [], |r| r.get(0))
            .expect("foreign DB table must remain intact");
        assert_eq!(val, "keep_me");
    }

    // 2. Non-empty user_version=0 foreign DB must error and remain intact.
    let foreign_v0 = dir.path().join("foreign_v0.sqlite");
    {
        let conn = rusqlite::Connection::open(&foreign_v0).unwrap();
        conn.execute_batch(
            "CREATE TABLE notes(body TEXT);
             INSERT INTO notes VALUES('do_not_clobber');",
        )
        .unwrap();
    }
    assert!(
        Engine::open(&src_dir, &foreign_v0).is_err(),
        "non-empty user_version=0 foreign DB must fail closed"
    );
    {
        let conn = rusqlite::Connection::open(&foreign_v0).unwrap();
        let val: String = conn
            .query_row("SELECT body FROM notes", [], |r| r.get(0))
            .expect("non-empty v0 foreign DB must remain intact");
        assert_eq!(val, "do_not_clobber");
    }

    // 3. Symlinked --db and -wal must error without modifying or unlinking the target.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let target_file = dir.path().join("victim.txt");
        fs::write(&target_file, "precious-data").unwrap();

        let symlink_db = dir.path().join("link.sqlite");
        symlink(&target_file, &symlink_db).unwrap();
        assert!(
            Engine::open(&src_dir, &symlink_db).is_err(),
            "symlinked --db must be rejected"
        );
        assert_eq!(fs::read_to_string(&target_file).unwrap(), "precious-data");

        let real_db = dir.path().join("real.sqlite");
        let wal_target = dir.path().join("wal_victim.txt");
        fs::write(&wal_target, "precious-wal").unwrap();
        let symlink_wal = dir.path().join("real.sqlite-wal");
        symlink(&wal_target, &symlink_wal).unwrap();
        assert!(
            Engine::open(&src_dir, &real_db).is_err(),
            "symlinked -wal must be rejected"
        );
        assert_eq!(fs::read_to_string(&wal_target).unwrap(), "precious-wal");
    }
}

#[test]
fn db_open_refuses_journal_symlink_nonregular_sidecars_and_uri_bypass() {
    let dir = tempdir().unwrap();
    let src_dir = dir.path().join("repo");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("lib.rs"), "pub fn alpha() -> u32 { 1 }\n").unwrap();

    // 1. A `file:` URI string must never be interpreted as a SQLite URI that bypasses
    //    ancestor/symlink checks or foreign-DB preflight.
    let foreign_db = dir.path().join("foreign_uri.sqlite");
    {
        let conn = rusqlite::Connection::open(&foreign_db).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=DELETE; CREATE TABLE external(k TEXT); INSERT INTO external VALUES('keep');",
        )
        .unwrap();
    }
    let before_bytes = fs::read(&foreign_db).unwrap();
    let uri_path = std::path::PathBuf::from(format!("file://{}?mode=rw", foreign_db.display()));
    assert!(
        Engine::open(&src_dir, &uri_path).is_err(),
        "file: URI path must not bypass preflight or open foreign DB"
    );
    assert_eq!(
        fs::read(&foreign_db).unwrap(),
        before_bytes,
        "foreign DB must remain bitwise untouched when passed via file: URI"
    );

    // 2. Symlinked and non-regular `-journal` sidecars must be refused before opening SQLite.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let db_with_j = dir.path().join("with_journal.sqlite");
        let journal_target = dir.path().join("journal_victim.txt");
        fs::write(&journal_target, "precious-journal").unwrap();
        let symlink_journal = dir.path().join("with_journal.sqlite-journal");
        symlink(&journal_target, &symlink_journal).unwrap();
        assert!(
            Engine::open(&src_dir, &db_with_j).is_err(),
            "symlinked -journal must be rejected"
        );
        assert_eq!(
            fs::read_to_string(&journal_target).unwrap(),
            "precious-journal"
        );

        let db_with_dangling_j = dir.path().join("dangling_journal.sqlite");
        symlink(
            dir.path().join("missing_journal_target"),
            dir.path().join("dangling_journal.sqlite-journal"),
        )
        .unwrap();
        assert!(
            Engine::open(&src_dir, &db_with_dangling_j).is_err(),
            "dangling symlink -journal must be rejected"
        );

        // 3. FIFO at main DB or sidecar must be rejected immediately without blocking.
        let fifo_db = dir.path().join("fifo.sqlite");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_db)
            .status()
            .expect("mkfifo should run on unix");
        assert!(status.success(), "mkfifo failed");
        assert!(
            Engine::open(&src_dir, &fifo_db).is_err(),
            "FIFO main DB path must be rejected without blocking"
        );

        let db_with_fifo_j = dir.path().join("fifo_journal.sqlite");
        let fifo_j = dir.path().join("fifo_journal.sqlite-journal");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_j)
            .status()
            .expect("mkfifo should run on unix");
        assert!(status.success(), "mkfifo failed");
        assert!(
            Engine::open(&src_dir, &db_with_fifo_j).is_err(),
            "FIFO -journal sidecar must be rejected without blocking"
        );
    }
}

#[test]
fn lock_probe_child_helper() {
    let Ok(db_path) = std::env::var("LEYLINE_TEST_LOCK_PROBE_DB") else {
        return;
    };
    let conn = rusqlite::Connection::open(&db_path).expect("child open db");
    conn.busy_timeout(std::time::Duration::from_millis(0))
        .expect("child busy_timeout");
    match conn.execute_batch("BEGIN IMMEDIATE; ROLLBACK;") {
        Ok(()) => println!("LOCK_PROBE:ACQUIRED"),
        Err(rusqlite::Error::SqliteFailure(e, _))
            if matches!(
                e.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            ) =>
        {
            println!("LOCK_PROBE:BUSY");
        }
        Err(e) => panic!("unexpected child SQLite error: {e}"),
    }
}

#[cfg(unix)]
#[test]
fn opening_second_engine_preserves_sqlite_locks_in_process_and_blocks_other_process() {
    use std::os::unix::fs::MetadataExt;

    #[cfg(target_os = "linux")]
    fn count_process_locks(path: &std::path::Path) -> usize {
        let ino = fs::metadata(path).unwrap().ino();
        let my_pid = std::process::id().to_string();
        let suffix = format!(":{ino}");
        fs::read_to_string("/proc/locks")
            .unwrap()
            .lines()
            .filter(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                fields.get(4) == Some(&my_pid.as_str())
                    && fields.get(5).is_some_and(|f| f.ends_with(&suffix))
            })
            .count()
    }

    fn run_child_lock_probe(db_path: &std::path::Path) -> String {
        let exe = std::env::current_exe().expect("current_exe");
        let out = std::process::Command::new(exe)
            .args(["--exact", "lock_probe_child_helper", "--nocapture"])
            .env("LEYLINE_TEST_LOCK_PROBE_DB", db_path)
            .output()
            .expect("spawn child lock probe");
        assert!(
            out.status.success(),
            "child probe failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("lib.rs"), "pub fn f() -> u32 { 1 }\n").unwrap();

    let db = dir.path().join("cache.sqlite");
    let shm = dir.path().join("cache.sqlite-shm");

    let first = Engine::open(&root, &db).unwrap();
    #[cfg(target_os = "linux")]
    let locks_after_first = (count_process_locks(&db), count_process_locks(&shm));
    #[cfg(target_os = "linux")]
    assert!(
        locks_after_first.0 >= 1 && locks_after_first.1 >= 1,
        "expected SQLite locks on main db and shm after first open, got {locks_after_first:?}"
    );

    // Hold an active write lock in this process, then open a second Engine on the same cache.
    let writer = rusqlite::Connection::open(&db).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE;").unwrap();

    let second = Engine::open(&root, &db).unwrap();

    #[cfg(target_os = "linux")]
    {
        let locks_after_second = (count_process_locks(&db), count_process_locks(&shm));
        assert!(
            locks_after_second.0 >= locks_after_first.0
                && locks_after_second.1 >= locks_after_first.1,
            "opening second Engine dropped POSIX locks: before={locks_after_first:?} after={locks_after_second:?}"
        );
    }

    // A separate OS process must still be refused the write lock while our lock is held.
    let during = run_child_lock_probe(&db);
    assert!(
        during.contains("LOCK_PROBE:BUSY"),
        "second process should be refused write lock while first process holds lock, got: {during}"
    );

    // Once released, the second OS process can acquire the lock cleanly.
    writer.execute_batch("ROLLBACK;").unwrap();
    drop((second, writer, first));
    let after_release = run_child_lock_probe(&db);
    assert!(
        after_release.contains("LOCK_PROBE:ACQUIRED"),
        "second process should acquire lock after release, got: {after_release}"
    );
}

#[test]
fn db_open_supports_in_memory_and_traverse_only_ancestors() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn ping() -> u32 { 7 }\n").unwrap();

    // 1. `:memory:` SQLite convention remains supported.
    let mut mem = Engine::open(&root, std::path::Path::new(":memory:")).unwrap();
    let idx = mem.run("index", &json!({})).unwrap();
    assert_eq!(idx["status"], "ok", "{idx}");
    let found = mem.run("find", &json!({"query": "ping"})).unwrap();
    assert_eq!(found["status"], "ok", "{found}");
    assert!(
        found["matches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["symbol_id"] == "src/lib.rs:ping"),
        "{found}"
    );

    // 2. Execute-only (0111) ancestor directory allows traversal without read permission.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let priv_dir = dir.path().join("private");
        let cache_dir = priv_dir.join("cache");
        fs::create_dir_all(&cache_dir).unwrap();
        fs::set_permissions(&priv_dir, fs::Permissions::from_mode(0o111)).unwrap();

        let db_path = cache_dir.join("index.sqlite");
        let open_res = Engine::open(&root, &db_path).and_then(|mut e| e.run("index", &json!({})));

        // Restore permissions before asserting so tempdir cleanup always succeeds.
        fs::set_permissions(&priv_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let res = open_res.expect("Engine::open must succeed beneath 0111 traverse-only ancestor");
        assert_eq!(res["status"], "ok", "{res}");
    }
}

#[test]
fn stage4_deps_empty_filtered_edges_vs_missing_symbol_and_clean_notes() {
    let mut r = Repo::new();
    r.write("lib.rs", "pub fn isolated() -> u32 { 7 }\n");

    // Existing symbol with 0 matching filtered edges returns status=ok and @none (not @not_found).
    let args = json!({
        "symbol_id": "lib.rs:isolated",
        "direction": "in",
        "edge_kinds": ["CALLS", "TESTS"]
    });
    let (res, wire) = r.1.run_marain("deps", &args).unwrap();
    assert_eq!(res["status"], "ok", "{res}");
    assert_eq!(res["edges"], json!([]), "{res}");
    assert!(
        wire.contains("@none scope=lib.rs:isolated dir=in kind=\"CALLS,TESTS\""),
        "expected @none marker, got:\n{wire}"
    );
    assert!(!wire.contains("@not_found"), "{wire}");
    assert!(marain::decode(&wire).is_ok());

    let (_, wire_v03) = r.1.run_marain_v03("deps", &args).unwrap();
    assert!(
        wire_v03.contains("@none scope=lib.rs:isolated dir=in kind=\"CALLS,TESTS\""),
        "{wire_v03}"
    );
    assert!(marain::decode(&wire_v03).is_ok());

    // Genuinely missing symbol still returns not_found with clean user-facing note (no "True Name").
    let missing = r.run(
        "deps",
        json!({
            "symbol_id": "lib.rs:does_not_exist",
            "direction": "in",
            "edge_kinds": ["CALLS", "TESTS"]
        }),
    );
    assert_eq!(missing["status"], "not_found", "{missing}");
    assert_eq!(missing["do_not_infer"], true, "{missing}");
    let note = missing["note"].as_str().unwrap_or_default();
    assert!(
        !note.contains("True Name"),
        "note must not contain unexplained jargon: {note}"
    );
}

#[test]
fn stage4_rust_err_constructor_does_not_emit_false_calls_to_fromstr_err() {
    let mut r = Repo::new();
    r.write(
        "lib.rs",
        r#"use std::str::FromStr;

pub struct Token;

impl FromStr for Token {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            return Err("empty".to_owned());
        }
        if s == "a" {
            return Err("a".to_owned());
        }
        if s == "b" {
            return Err("b".to_owned());
        }
        Ok(Token)
    }
}

pub fn parse_many(s: &str) -> Result<Option<Token>, String> {
    if s.is_empty() {
        return Err("bad".to_owned());
    }
    Ok(Some(Token))
}
"#,
    );

    let deps = r.run(
        "deps",
        json!({
            "symbol_id": "lib.rs:Token as FromStr::from_str",
            "direction": "out",
            "edge_kinds": ["CALLS"]
        }),
    );
    assert_eq!(deps["status"], "ok", "{deps}");
    let edges = deps["edges"].as_array().unwrap();
    assert!(
        !edges
            .iter()
            .any(|e| e["dst_id"].as_str().unwrap_or_default().ends_with("::Err")),
        "Err(...) must not emit false-positive CALLS edges to FromStr::Err: {edges:?}"
    );

    let parse_deps = r.run(
        "deps",
        json!({
            "symbol_id": "lib.rs:parse_many",
            "direction": "out",
            "edge_kinds": ["CALLS"]
        }),
    );
    assert_eq!(parse_deps["status"], "ok", "{parse_deps}");
    assert!(
        parse_deps["edges"].as_array().unwrap().is_empty(),
        "Ok/Err/Some constructors must not emit false-positive CALLS edges: {parse_deps}"
    );
}

#[test]
fn graph_check_python_cycles_and_acyclic() {
    let mut r = Repo::new();
    fs::create_dir_all(r.0.path().join("pkg/sub")).unwrap();
    r.write("pkg/__init__.py", "");
    r.write(
        "pkg/a.py",
        "from . import b\ndef helper(): return b.val()\n",
    );
    r.write("pkg/b.py", "import os\ndef val(): return os.name\n");
    r.write("pkg/sub/__init__.py", "");
    r.write(
        "pkg/sub/c.py",
        "from .. import a\ndef run(): return a.helper()\n",
    );

    let clean = r.run("graph-check", json!({"cycles": true}));
    assert_eq!(clean["ok"], true, "{clean}");
    assert_eq!(clean["status"], "ok", "{clean}");
    assert_eq!(clean["cycles"], json!([]), "{clean}");
    assert!(
        clean["resolved_import_edges"].as_u64().unwrap() >= 2,
        "{clean}"
    );

    // Uncommitted working-tree edit introducing a relative Python circular import.
    r.write(
        "pkg/b.py",
        "from .a import (\n    helper,\n)\ndef val(): return helper()\n",
    );
    let cyclic = r.run("graph-check", json!({"cycles": true}));
    assert_eq!(cyclic["ok"], false, "{cyclic}");
    assert_eq!(cyclic["status"], "cycles_detected", "{cyclic}");
    let cycles = cyclic["cycles"].as_array().unwrap();
    assert_eq!(cycles.len(), 1, "{cyclic}");
    assert_eq!(cycles[0]["language"], "python");
    assert_eq!(
        cycles[0]["nodes"],
        json!(["pkg/a.py", "pkg/b.py", "pkg/a.py"])
    );
    assert_eq!(cycles[0]["path"], "pkg/a.py -> pkg/b.py -> pkg/a.py");

    // Removing the cycle restores ok=true on the next check.
    r.write("pkg/b.py", "import os\ndef val(): return os.name\n");
    let fixed = r.run("graph-check", json!({"cycles": true}));
    assert_eq!(fixed["ok"], true, "{fixed}");
    assert_eq!(fixed["cycles"], json!([]), "{fixed}");

    // Direct top-level `import` cycle is also caught.
    r.write("alpha.py", "import beta\n");
    r.write("beta.py", "import alpha\n");
    let flat = r.run("graph-check", json!({"cycles": true}));
    assert_eq!(flat["ok"], false, "{flat}");
    assert_eq!(
        flat["cycles"][0]["nodes"],
        json!(["alpha.py", "beta.py", "alpha.py"])
    );
}

#[test]
fn graph_check_rust_module_cycles_and_facade_reexports() {
    let mut r = Repo::new();
    fs::create_dir_all(r.0.path().join("src")).unwrap();
    r.write("src/lib.rs", "mod a;\nmod b;\npub use a::Foo;\n");
    r.write(
        "src/a.rs",
        "use super::*;\npub struct Foo;\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn smoke() { let _ = Foo; }\n}\n",
    );
    r.write("src/b.rs", "use crate::a::Foo;\npub struct Bar(pub Foo);\n");

    let (clean, clean_marain) =
        r.1.run_marain("graph-check", &json!({"cycles": true}))
            .unwrap();
    assert_eq!(clean["ok"], true, "{clean}");
    assert_eq!(clean["cycles"], json!([]), "{clean}");
    assert!(
        clean_marain.contains("@graph_check ok=true cycles=0"),
        "{clean_marain}"
    );

    // Introduce a directed Rust module cycle between src/a.rs and src/b.rs.
    r.write("src/a.rs", "use crate::b::Bar;\npub struct Foo;\n");
    let (cyclic, cyclic_marain) =
        r.1.run_marain("graph-check", &json!({"cycles": true}))
            .unwrap();
    assert_eq!(cyclic["ok"], false, "{cyclic}");
    assert_eq!(cyclic["status"], "cycles_detected", "{cyclic}");
    assert_eq!(
        cyclic["cycles"][0]["nodes"],
        json!(["src/a.rs", "src/b.rs", "src/a.rs"])
    );
    assert_eq!(cyclic["cycles"][0]["language"], "rust");
    assert!(
        cyclic_marain.contains("@graph_check ok=false cycles=1")
            && cyclic_marain.contains("@cycle [rust] src/a.rs -> src/b.rs -> src/a.rs"),
        "{cyclic_marain}"
    );
}

#[test]
fn graph_check_fails_closed_on_quarantined_syntax_error_files() {
    let mut r = Repo::new();
    r.write("a.py", "def ok():\n    return 1\n");
    r.write("broken.py", "def broken(:\n    pass\n");

    let (res, marain) =
        r.1.run_marain("graph-check", &json!({"cycles": true}))
            .unwrap();
    assert_eq!(res["ok"], false, "{res}");
    assert_eq!(res["status"], "quarantined_files", "{res}");
    assert_eq!(res["quarantined_files"], json!(["broken.py"]), "{res}");
    assert!(
        marain.contains("@graph_check ok=false cycles=0")
            && marain.contains("quarantined=1")
            && marain.contains("@quarantined_file broken.py"),
        "{marain}"
    );
}

#[test]
fn graph_check_catches_python_import_evasions_and_ancestor_init() {
    // 1. `from .a import(helper)` (no space before paren)
    {
        let mut r = Repo::new();
        fs::create_dir_all(r.0.path().join("pkg")).unwrap();
        r.write("pkg/__init__.py", "");
        r.write("pkg/a.py", "from . import b\ndef helper(): return b.v()\n");
        r.write(
            "pkg/b.py",
            "from .a import(helper)\ndef v(): return helper()\n",
        );
        let res = r.run("graph-check", json!({"cycles": true}));
        assert_eq!(res["ok"], false, "import( evasion missed: {res}");
        assert_eq!(
            res["cycles"][0]["nodes"],
            json!(["pkg/a.py", "pkg/b.py", "pkg/a.py"])
        );
    }

    // 2. `from .a import*` (no space before star)
    {
        let mut r = Repo::new();
        fs::create_dir_all(r.0.path().join("pkg")).unwrap();
        r.write("pkg/__init__.py", "");
        r.write("pkg/a.py", "from . import b\n");
        r.write("pkg/b.py", "from .a import*\n");
        let res = r.run("graph-check", json!({"cycles": true}));
        assert_eq!(res["ok"], false, "import* evasion missed: {res}");
        assert_eq!(
            res["cycles"][0]["nodes"],
            json!(["pkg/a.py", "pkg/b.py", "pkg/a.py"])
        );
    }

    // 3. `import\tb` and `from . import a\tas b` (tabs instead of spaces)
    {
        let mut r = Repo::new();
        fs::create_dir_all(r.0.path().join("pkg")).unwrap();
        r.write("pkg/__init__.py", "");
        r.write("pkg/a.py", "import\tb\n");
        r.write("pkg/b.py", "from . import a\tas alias_a\n");
        let res = r.run("graph-check", json!({"cycles": true}));
        assert_eq!(res["ok"], false, "tab import evasion missed: {res}");
        assert_eq!(
            res["cycles"][0]["nodes"],
            json!(["pkg/a.py", "pkg/b.py", "pkg/a.py"])
        );
    }

    // 4. Ancestor package `__init__.py` edge on dotted import
    {
        let mut r = Repo::new();
        fs::create_dir_all(r.0.path().join("pkg")).unwrap();
        r.write("pkg/__init__.py", "from . import sub\n");
        r.write("pkg/other.py", "X = 1\n");
        r.write("pkg/sub.py", "import pkg.other\n");
        let res = r.run("graph-check", json!({"cycles": true}));
        assert_eq!(res["ok"], false, "ancestor __init__.py cycle missed: {res}");
        assert_eq!(
            res["cycles"][0]["nodes"],
            json!(["pkg/__init__.py", "pkg/sub.py", "pkg/__init__.py"])
        );
    }
}

#[test]
fn graph_check_catches_rust_import_evasions_and_depth_overflow() {
    // 1. Nested block comment + Unicode + tab `as` + `r#` raw identifier
    {
        let mut r = Repo::new();
        fs::create_dir_all(r.0.path().join("src")).unwrap();
        r.write("src/lib.rs", "mod a;\nmod b;\n");
        r.write(
            "src/a.rs",
            "use /* outer /* nested café */ end */ crate::r#b\tas\tB;\npub struct Foo;\n",
        );
        r.write("src/b.rs", "use crate::r#a::Foo;\npub struct Bar;\n");
        let res = r.run("graph-check", json!({"cycles": true}));
        assert_eq!(res["ok"], false, "Rust evasion missed: {res}");
        assert_eq!(
            res["cycles"][0]["nodes"],
            json!(["src/a.rs", "src/b.rs", "src/a.rs"])
        );
    }

    // 2. Deeply nested `use` tree (>64 braces) fails closed.
    {
        let mut r = Repo::new();
        fs::create_dir_all(r.0.path().join("src")).unwrap();
        let mut deep = String::from("use crate::");
        for _ in 0..70 {
            deep.push_str("{a::");
        }
        deep.push('X');
        for _ in 0..70 {
            deep.push('}');
        }
        deep.push_str(";\n");
        r.write("src/lib.rs", &deep);
        let res = r.run("graph-check", json!({"cycles": true}));
        assert_eq!(
            res["ok"], false,
            "expected depth overflow to fail closed: {res}"
        );
        // The indexer's visit-depth guard trips before the use-tree limit and
        // quarantines the whole file, so the gate reports the quarantine. The
        // use-tree limit itself is covered by the graph.rs unit test.
        assert_eq!(res["status"], "quarantined_files", "{res}");
        assert_eq!(res["quarantined_files"], json!(["src/lib.rs"]), "{res}");
    }
}

#[test]
fn graph_check_rust_facade_scope_cargo_toml_and_main_vs_lib_roots() {
    // 1. Grandchild `pub use` from lib.rs is NOT exempted if grandchild imports lib.rs.
    {
        let mut r = Repo::new();
        fs::create_dir_all(r.0.path().join("src/a")).unwrap();
        r.write(
            "src/lib.rs",
            "pub struct Root;\nmod a;\npub use a::b::Leaf;\n",
        );
        r.write("src/a/mod.rs", "pub mod b;\n");
        r.write(
            "src/a/b.rs",
            "use crate::Root;\npub struct Leaf(pub Root);\n",
        );
        let res = r.run("graph-check", json!({"cycles": true}));
        assert_eq!(res["ok"], false, "grandchild facade cycle missed: {res}");
        assert_eq!(
            res["cycles"][0]["nodes"],
            json!(["src/a/b.rs", "src/lib.rs", "src/a/b.rs"])
        );
    }

    // 2. Root Cargo.toml crate name + main.rs vs lib.rs ownership.
    {
        let mut r = Repo::new();
        fs::create_dir_all(r.0.path().join("src")).unwrap();
        fs::create_dir_all(r.0.path().join("crates/my-dir/src")).unwrap();
        r.write(
            "Cargo.toml",
            "[package]\nname = \"root-pkg\"\nversion = \"0.1.0\"\n",
        );
        r.write(
            "crates/my-dir/Cargo.toml",
            "[package]\nname = \"ignored-pkg\"\n[lib]\nname = \"custom_lib\"\n",
        );
        // main.rs references `crate::Local` (its own root) and `root_pkg::Api` (lib.rs) — acyclic.
        r.write(
            "src/lib.rs",
            "use custom_lib::Helper;\npub struct Api(pub Helper);\n",
        );
        r.write(
            "src/main.rs",
            "struct Local;\nuse crate::Local as L;\nuse root_pkg::Api;\nfn main() {}\n",
        );
        r.write("crates/my-dir/src/lib.rs", "pub struct Helper;\n");

        let clean = r.run("graph-check", json!({"cycles": true}));
        assert_eq!(clean["ok"], true, "{clean}");
        // Expect edges: src/main.rs -> src/lib.rs (via root_pkg) and src/lib.rs -> crates/my-dir/src/lib.rs (via custom_lib)
        assert_eq!(clean["resolved_import_edges"], 2, "{clean}");

        // Now create a cross-crate cycle via Cargo.toml `[lib] name` and root `Cargo.toml` package name.
        r.write(
            "crates/my-dir/src/lib.rs",
            "use root_pkg::Api;\npub struct Helper(pub Api);\n",
        );
        let cyclic = r.run("graph-check", json!({"cycles": true}));
        assert_eq!(
            cyclic["ok"], false,
            "Cargo.toml crate cycle missed: {cyclic}"
        );
        assert_eq!(
            cyclic["cycles"][0]["nodes"],
            json!([
                "crates/my-dir/src/lib.rs",
                "src/lib.rs",
                "crates/my-dir/src/lib.rs"
            ])
        );
    }
}

#[cfg(unix)]
#[test]
fn graph_check_fails_closed_on_symlinked_source_files() {
    let mut r = Repo::new();
    r.write("a.py", "def f(): return 1\n");
    std::os::unix::fs::symlink(r.0.path().join("a.py"), r.0.path().join("link.py")).unwrap();

    let (res, marain) =
        r.1.run_marain("graph-check", &json!({"cycles": true}))
            .unwrap();
    assert_eq!(res["ok"], false, "{res}");
    assert_eq!(res["status"], "symlinked_files", "{res}");
    assert_eq!(res["symlinked_files"], json!(["link.py"]), "{res}");
    assert!(
        marain.contains("@graph_check ok=false cycles=0")
            && marain.contains("symlinks=1")
            && marain.contains("@symlinked_file link.py"),
        "{marain}"
    );
}

#[test]
fn graph_check_refuses_symlinked_nonregular_and_oversized_cargo_toml() {
    // 1. Symlinked Cargo.toml pointing outside the repository must not be followed.
    #[cfg(unix)]
    {
        let outside = tempdir().unwrap();
        let outside_toml = outside.path().join("Cargo.toml");
        fs::write(
            &outside_toml,
            "[package]\nname = \"outside-secret\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();

        let mut r = Repo::new();
        fs::create_dir_all(r.0.path().join("src")).unwrap();
        r.write("src/lib.rs", "pub struct Api;\n");
        r.write("src/main.rs", "use outside_secret::Api;\nfn main() {}\n");
        std::os::unix::fs::symlink(&outside_toml, r.0.path().join("Cargo.toml")).unwrap();

        let res = r.run("graph-check", json!({"cycles": true}));
        assert_eq!(
            res["ok"], false,
            "symlinked Cargo.toml must fail closed: {res}"
        );
        assert_eq!(res["status"], "manifest_error", "{res}");
        assert_eq!(
            res["resolved_import_edges"], 0,
            "symlinked outside Cargo.toml must not resolve crate name: {res}"
        );
        assert!(
            !res["errors"].as_array().unwrap().is_empty(),
            "expected manifest error in graph-check output: {res}"
        );

        // 1b. Symlinked subcrate Cargo.toml must also fail closed without following links.
        let mut sub_repo = Repo::new();
        fs::create_dir_all(sub_repo.0.path().join("src")).unwrap();
        fs::create_dir_all(sub_repo.0.path().join("crates/sub/src")).unwrap();
        sub_repo.write("crates/sub/src/lib.rs", "pub struct SubApi;\n");
        sub_repo.write(
            "src/lib.rs",
            "use outside_secret::SubApi;\npub struct Use(pub SubApi);\n",
        );
        std::os::unix::fs::symlink(
            &outside_toml,
            sub_repo.0.path().join("crates/sub/Cargo.toml"),
        )
        .unwrap();

        let sub_res = sub_repo.run("graph-check", json!({"cycles": true}));
        assert_eq!(
            sub_res["ok"], false,
            "symlinked subcrate Cargo.toml must fail closed: {sub_res}"
        );
        assert_eq!(
            sub_res["resolved_import_edges"], 0,
            "symlinked subcrate Cargo.toml must not resolve outside crate name: {sub_res}"
        );
        assert!(
            !sub_res["errors"].as_array().unwrap().is_empty(),
            "expected subcrate manifest error in graph-check output: {sub_res}"
        );
    }

    // 2. Oversized Cargo.toml (> 1 MiB) must be refused without unbounded reading.
    {
        let mut r = Repo::new();
        fs::create_dir_all(r.0.path().join("src")).unwrap();
        r.write("src/lib.rs", "pub struct BigApi;\n");
        r.write("src/main.rs", "use huge_crate::BigApi;\nfn main() {}\n");
        let mut big = "# ".to_owned();
        big.push_str(&"a".repeat(1024 * 1024 + 64));
        big.push_str("\n[package]\nname = \"huge-crate\"\nversion = \"0.1.0\"\n");
        r.write("Cargo.toml", &big);

        let res = r.run("graph-check", json!({"cycles": true}));
        assert_eq!(
            res["ok"], false,
            "oversized Cargo.toml must fail closed: {res}"
        );
        assert_eq!(
            res["resolved_import_edges"], 0,
            "oversized Cargo.toml must not be parsed past size cap: {res}"
        );
        assert!(
            !res["errors"].as_array().unwrap().is_empty(),
            "expected manifest size error in graph-check output: {res}"
        );
    }

    // 3. Non-regular Cargo.toml (FIFO on Unix, directory everywhere) must fail closed without blocking.
    {
        let mut r = Repo::new();
        fs::create_dir_all(r.0.path().join("src")).unwrap();
        r.write("src/lib.rs", "pub struct Api;\n");
        fs::create_dir(r.0.path().join("Cargo.toml")).unwrap();

        let res = r.run("graph-check", json!({"cycles": true}));
        assert_eq!(
            res["ok"], false,
            "directory Cargo.toml must fail closed: {res}"
        );
        assert!(!res["errors"].as_array().unwrap().is_empty(), "{res}");
    }

    #[cfg(unix)]
    {
        let mut r = Repo::new();
        fs::create_dir_all(r.0.path().join("src")).unwrap();
        r.write("src/lib.rs", "pub struct Api;\n");
        let fifo = r.0.path().join("Cargo.toml");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo should run on unix");
        assert!(status.success(), "mkfifo failed");

        let res = r.run("graph-check", json!({"cycles": true}));
        assert_eq!(
            res["ok"], false,
            "FIFO Cargo.toml must fail closed without blocking: {res}"
        );
        assert_eq!(res["status"], "manifest_error", "{res}");
        assert!(!res["errors"].as_array().unwrap().is_empty(), "{res}");
    }

    // 4. Member directory with leading space preserves literal name when discovering Cargo.toml.
    {
        let mut r = Repo::new();
        fs::create_dir_all(r.0.path().join("src")).unwrap();
        fs::create_dir_all(r.0.path().join(" member/src")).unwrap();
        r.write(" member/src/lib.rs", "pub struct Api;\n");
        r.write(
            " member/Cargo.toml",
            "[package]\nname = \"example_crate\"\nversion = \"0.1.0\"\n",
        );
        r.write(
            "src/lib.rs",
            "use example_crate::Api;\npub struct A(pub Api);\n",
        );

        let res = r.run("graph-check", json!({"cycles": true}));
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!(
            res["resolved_import_edges"], 1,
            "leading-space member directory Cargo.toml must still resolve crate name: {res}"
        );
    }
}

#[test]
fn r9_bb_r7_deps_quarantined_k3_and_self_recursive_in_arrow() {
    let mut r = Repo::new();
    fs::create_dir_all(r.0.path().join("src")).unwrap();
    r.write(
        "src/lib.rs",
        "pub fn helper() {}\npub fn rec(n: u32) -> u32 { if n == 0 { 0 } else { rec(n - 1) } }\npub fn broken_fn() { helper(); }\n",
    );

    // 1. Self-recursive edge with direction=in must label tree arrow as "<-" (not "->").
    let rec_in = r.run(
        "deps",
        json!({"symbol_id": "src/lib.rs:rec", "direction": "in", "edge_kinds": ["CALLS"]}),
    );
    assert_eq!(rec_in["status"], "ok", "{rec_in}");
    let tree_in = rec_in["tree"].as_str().unwrap();
    assert!(
        tree_in.contains("<- CALLS src/lib.rs:rec"),
        "self-recursive direction=in must use <- arrow: {tree_in}"
    );
    assert!(
        !tree_in.contains("-> CALLS src/lib.rs:rec"),
        "self-recursive direction=in must not use -> arrow: {tree_in}"
    );

    let rec_out = r.run(
        "deps",
        json!({"symbol_id": "src/lib.rs:rec", "direction": "out", "edge_kinds": ["CALLS"]}),
    );
    assert_eq!(rec_out["status"], "ok", "{rec_out}");
    assert!(
        rec_out["tree"]
            .as_str()
            .unwrap()
            .contains("-> CALLS src/lib.rs:rec")
    );

    // 2. Introduce syntax error in broken_fn -> query::deps must fail closed (K3 quarantined/unknown, never ok/@none).
    r.write(
        "src/lib.rs",
        "pub fn helper() {}\npub fn rec(n: u32) -> u32 { if n == 0 { 0 } else { rec(n - 1) } }\npub fn broken_fn() { helper(\n}\n",
    );
    let args = json!({"symbol_id": "src/lib.rs:broken_fn", "direction": "out"});
    let json_res = r.run("deps", args.clone());
    assert_eq!(
        json_res["status"], "quarantined",
        "deps on quarantined symbol must return status=quarantined: {json_res}"
    );
    assert_eq!(json_res["quarantined"], true);

    let (_, wire_v021) = r.1.run_marain("deps", &args).unwrap();
    assert!(
        wire_v021.contains("@quarantined sym=src/lib.rs:broken_fn"),
        "Marain deps on quarantined symbol must emit @quarantined: {wire_v021}"
    );
    assert!(
        wire_v021.contains("@unknown scope=src/lib.rs:broken_fn dir=out"),
        "Marain deps on quarantined symbol must emit @unknown: {wire_v021}"
    );
    assert!(
        !wire_v021.contains("@none"),
        "Marain deps on quarantined symbol must never assert @none: {wire_v021}"
    );
    let decoded = leyline_core::marain_codec::decode(&wire_v021).unwrap();
    assert!(decoded.is_unknown_abstain());

    let (_, wire_v03) = r.1.run_marain_v03("deps", &args).unwrap();
    assert!(wire_v03.contains("act=PETITION"), "{wire_v03}");
    assert!(wire_v03.contains("@quarantined sym=src/lib.rs:broken_fn"));
    assert!(wire_v03.contains("@unknown scope=src/lib.rs:broken_fn dir=out"));
    assert!(!wire_v03.contains("@none"));
    leyline_core::marain_codec::decode(&wire_v03).unwrap();
}

#[test]
fn r9_bb_r7_parse_error_preserves_quarantine_purges_deleted_and_drops_refs() {
    let mut r = Repo::new();
    fs::create_dir_all(r.0.path().join("src")).unwrap();
    r.write("src/target.rs", "pub fn target() {}\n");
    r.write(
        "src/lib.rs",
        "pub fn helper() {}\npub fn deleted_fn() { helper(); }\npub fn broken_fn() { target(); }\npub fn sibling_fn() { target(); }\n",
    );
    assert_eq!(r.read("src/lib.rs:deleted_fn")["status"], "ok");
    assert_eq!(r.read("src/lib.rs:sibling_fn")["status"], "ok");
    assert_eq!(r.read("src/lib.rs:broken_fn")["status"], "ok");
    let before_in = r.run(
        "deps",
        json!({"symbol_id": "src/target.rs:target", "direction": "in", "edge_kinds": ["CALLS"]}),
    );
    assert_eq!(before_in["edges"].as_array().unwrap().len(), 2);

    // Delete deleted_fn and introduce a syntax error inside broken_fn.
    r.write(
        "src/lib.rs",
        "pub fn helper() {}\npub fn broken_fn() { target(); let x = ; }\npub fn sibling_fn() { target(); }\n",
    );

    // 1. Deleted symbol must NOT remain as a quarantined ghost.
    let del_read = r.read("src/lib.rs:deleted_fn");
    assert_eq!(
        del_read["status"], "not_found",
        "deleted symbol must not remain as a quarantined ghost: {del_read}"
    );
    let q_syms = del_read["_meta"]["quarantined_symbols"].as_array().unwrap();
    assert!(
        !q_syms.iter().any(|s| s == "src/lib.rs:deleted_fn"),
        "deleted_fn must not appear in quarantined_symbols: {q_syms:?}"
    );

    // 2. Sibling symbol in the syntax-broken file must remain quarantined (not cleared to ok).
    let sib_read = r.read("src/lib.rs:sibling_fn");
    assert_eq!(
        sib_read["status"], "quarantined",
        "sibling_fn in syntax-broken file must stay quarantined: {sib_read}"
    );

    // 3. Corrupted partial refs must NOT be re-inserted into SQLite (clean target sees 0 callers from broken file).
    let after_in = r.run(
        "deps",
        json!({"symbol_id": "src/target.rs:target", "direction": "in", "edge_kinds": ["CALLS"]}),
    );
    assert_eq!(after_in["status"], "ok", "{after_in}");
    assert!(
        after_in["edges"].as_array().unwrap().is_empty(),
        "syntax-broken file must not re-insert partial refs: {after_in}"
    );

    // 4. Fixing syntax restores sibling_fn, broken_fn, and refs cleanly without deleted_fn.
    r.write(
        "src/lib.rs",
        "pub fn helper() {}\npub fn broken_fn() { target(); }\npub fn sibling_fn() { target(); }\n",
    );
    assert_eq!(r.read("src/lib.rs:sibling_fn")["status"], "ok");
    assert_eq!(r.read("src/lib.rs:broken_fn")["status"], "ok");
    assert_eq!(r.read("src/lib.rs:deleted_fn")["status"], "not_found");
    let restored_in = r.run(
        "deps",
        json!({"symbol_id": "src/target.rs:target", "direction": "in", "edge_kinds": ["CALLS"]}),
    );
    assert_eq!(restored_in["edges"].as_array().unwrap().len(), 2);
}

#[test]
fn r11_bb_r8_find_excludes_quarantined_and_fold_preserves_quarantined_flag() {
    let mut r = Repo::new();
    fs::create_dir_all(r.0.path().join("src")).unwrap();
    r.write("src/healthy.rs", "pub fn healthy_fn() -> i32 { 1 }\n");
    r.write("src/broken.rs", "pub fn ghost_fn() -> i32 { 2 }\n");

    // 1. Healthy symbol in fold mode explicitly preserves quarantined=false (JSON + Marain structuredContent).
    let healthy_fold = r.run("find", json!({"query": "healthy_fn", "detail": "fold"}));
    assert_eq!(healthy_fold["status"], "ok");
    assert_eq!(
        healthy_fold["matches"][0]["symbol_id"],
        "src/healthy.rs:healthy_fn"
    );
    assert_eq!(
        healthy_fold["matches"][0]["quarantined"],
        json!(false),
        "fold detail must preserve quarantined boolean: {healthy_fold}"
    );
    let (marain_fold_json, _wire) =
        r.1.run_marain_v03("find", &json!({"query": "healthy_fn", "detail": "fold"}))
            .unwrap();
    assert_eq!(
        marain_fold_json["matches"][0]["quarantined"],
        json!(false),
        "Marain fold structuredContent must preserve quarantined boolean: {marain_fold_json}"
    );

    // 2. Corrupt src/broken.rs so ghost_fn is quarantined.
    r.write("src/broken.rs", "pub fn ghost_fn() -> i32 { let x = ; }\n");
    assert_eq!(r.read("src/broken.rs:ghost_fn")["status"], "quarantined");

    // 3. find must report status=quarantined across every detail level (no K3 collapse to ok or not_found).
    for detail in ["fold", "preview", "full"] {
        let res = r.run("find", json!({"query": "ghost_fn", "detail": detail}));
        assert_eq!(
            res["status"], "quarantined",
            "find({detail}) must return status=quarantined for quarantined ghost_fn: {res}"
        );
        assert_eq!(res["quarantined"], json!(true));
        assert_eq!(res["do_not_infer"], json!(true));
    }
}

#[test]
fn r11_bb_r8_max_visit_depth_quarantines_file_fail_closed() {
    let mut r = Repo::new();
    fs::create_dir_all(r.0.path().join("src")).unwrap();
    let opens = "{ ".repeat(135);
    let closes = " }".repeat(135);
    let deep_src = format!(
        "pub fn target_fn() {{}}\npub fn deep_caller() {{\n{opens}\nfn hidden_deep_fn() {{ target_fn(); }}\ntarget_fn();\n{closes}\n}}\n"
    );
    r.write("src/lib.rs", &deep_src);

    // 1. Indexing a file that exceeds MAX_VISIT_DEPTH must quarantine the file/symbols fail-closed.
    let idx = r.run("index", json!({}));
    let q_syms = idx["_meta"]["quarantined_symbols"]
        .as_array()
        .expect("quarantined_symbols array");
    assert!(
        q_syms.iter().any(|s| s == "src/lib.rs:deep_caller"),
        "deep_caller exceeding MAX_VISIT_DEPTH must be quarantined: {idx}"
    );

    // 2. deps on deep_caller must report quarantined/UNKNOWN (never ok / quarantined=0 / @none).
    let deps_json = r.run("deps", json!({"symbol_id": "src/lib.rs:deep_caller"}));
    assert_eq!(
        deps_json["status"], "quarantined",
        "deps on depth-truncated symbol must fail closed as quarantined: {deps_json}"
    );
    assert_eq!(deps_json["quarantined"], json!(true));

    let (_v, wire_v03) =
        r.1.run_marain_v03("deps", &json!({"symbol_id": "src/lib.rs:deep_caller"}))
            .unwrap();
    assert!(
        !wire_v03.contains("quarantined=0"),
        "Marain header must not claim quarantined=0 on depth-truncated file: {wire_v03}"
    );
    assert!(
        wire_v03.contains("@quarantined sym=src/lib.rs:deep_caller"),
        "Marain deps must emit @quarantined: {wire_v03}"
    );
    assert!(
        wire_v03.contains("@unknown"),
        "Marain deps must emit @unknown: {wire_v03}"
    );
    assert!(
        !wire_v03.contains("@none"),
        "Marain deps must never assert @none for depth-truncated symbol: {wire_v03}"
    );

    // 3. Reducing nesting depth below MAX_VISIT_DEPTH clears quarantine cleanly.
    r.write(
        "src/lib.rs",
        "pub fn target_fn() {}\npub fn deep_caller() { target_fn(); }\n",
    );
    let restored = r.run(
        "deps",
        json!({"symbol_id": "src/lib.rs:deep_caller", "direction": "out", "edge_kinds": ["CALLS"]}),
    );
    assert_eq!(restored["status"], "ok", "{restored}");
    assert_eq!(restored["edges"].as_array().unwrap().len(), 1);
}

#[test]
fn r14_db_link_rust_relative_anchors_reexports_py_rel_imports_and_find_limit_zero() {
    let mut r = Repo::new();
    fs::create_dir_all(r.0.path().join("src/a")).unwrap();
    fs::create_dir_all(r.0.path().join("py/pkg")).unwrap();
    r.write("src/lib.rs", "pub mod a;\npub fn root_helper() {}\n");
    r.write(
        "src/a/mod.rs",
        "pub mod child;\npub use child::reexported_fn;\npub fn parent_fn() {}\n",
    );
    r.write(
        "src/a/child.rs",
        "pub fn reexported_fn() {}\nfn local_fn() {}\npub fn caller() {\n    crate::root_helper();\n    super::parent_fn();\n    self::local_fn();\n}\n",
    );
    r.write("src/main.rs", "fn main() {\n    a::reexported_fn();\n}\n");
    r.write("py/pkg/__init__.py", "");
    r.write("py/pkg/sib.py", "def dup_helper():\n    return 1\n");
    r.write("py/pkg/other.py", "def dup_helper():\n    return 2\n");
    r.write(
        "py/pkg/user.py",
        "from .sib import dup_helper\ndef use_it():\n    return dup_helper()\n",
    );

    r.run("index", json!({}));

    let caller_deps = r.run(
        "deps",
        json!({"symbol_id": "src/a/child.rs:caller", "direction": "out", "edge_kinds": ["CALLS"]}),
    );
    let mut dsts: Vec<String> = caller_deps["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["dst_id"].as_str().unwrap().to_owned())
        .collect();
    dsts.sort();
    assert_eq!(
        dsts,
        vec![
            "src/a/child.rs:local_fn",
            "src/a/mod.rs:parent_fn",
            "src/lib.rs:root_helper",
        ],
        "crate::, super::, and self:: calls must resolve cleanly"
    );

    let main_deps = r.run(
        "deps",
        json!({"symbol_id": "src/main.rs:main", "direction": "out", "edge_kinds": ["CALLS"]}),
    );
    let main_dsts: Vec<&str> = main_deps["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["dst_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        main_dsts,
        vec!["src/a/child.rs:reexported_fn"],
        "mod.rs pub use re-export must resolve a::reexported_fn"
    );

    let py_deps = r.run(
        "deps",
        json!({"symbol_id": "py/pkg/user.py:use_it", "direction": "out", "edge_kinds": ["CALLS"]}),
    );
    let py_dsts: Vec<&str> = py_deps["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["dst_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        py_dsts,
        vec!["py/pkg/sib.py:dup_helper"],
        "Python relative import `from .sib import dup_helper` must disambiguate duplicate names"
    );

    // leyline-wave3-r14-0003: limit=0 must error instead of falsely returning not_found
    let err =
        r.1.run("find", &json!({"query": "root_helper", "limit": 0}))
            .unwrap_err();
    assert!(
        err.to_string().contains("limit must be >= 1"),
        "expected limit >= 1 error, got: {err}"
    );
}
