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
        self.run("claim-check",json!({"action":"anchor","claims":[{"claim_id":tier,"tier":tier,"status":status,"symbol_id":n["symbol_id"],"expected_sig_hash":n["signature_hash"],"expected_body_hash":n["body_hash"],"expected_doc_hash":n["doc_hash"],"bound_ident":"temp"}]}))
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
    for (q, expected) in [
        ("x", "ok"),
        ("please show me the function X", "warn"),
        ("y", "ok"),
        ("x", "ok"),
    ] {
        let v = r.run("find", json!({"query":q,"limit":1}));
        assert_eq!(v["_meta"]["loop_signal"]["action"], expected, "{v}");
    }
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
        assert_eq!(res["status"], "parse_limit_exceeded", "{res}");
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
