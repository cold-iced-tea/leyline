//! Exact-grade honesty for `find` hits and graph edges (Exp 70 priority 1).
//!
//! A `find` hit without a `match_kind` reads as exact, and an edge graded `static_exact`
//! reads as proven. These tests build fixtures with the usual ways a name-only lookup goes
//! wrong (same-name symbols in different modules, prefix hits, impl/trait methods, glob
//! imports, re-exports, Python dynamic attributes) and check that nothing graded exact is
//! wrong.
use leyline_core::Engine;
use serde_json::{Value as V, json};
use std::fs;
use tempfile::{TempDir, tempdir};

struct Repo(TempDir, Engine);
impl Repo {
    fn new(files: &[(&str, &str)]) -> Self {
        let dir = tempdir().unwrap();
        for (path, src) in files {
            let p = dir.path().join(path);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, src).unwrap();
        }
        let e = Engine::open(dir.path(), &dir.path().join("db")).unwrap();
        Self(dir, e)
    }
    fn run(&mut self, t: &str, v: V) -> V {
        self.1.run(t, &v).unwrap()
    }
}

const FIXTURE: &[(&str, &str)] = &[
    (
        "src/a.rs",
        "pub fn parse_config() -> u8 { 1 }\npub fn open() -> u8 { 2 }\npub struct Pool;\nimpl Pool {\n    pub fn open(&self) -> u8 { open() }\n}\npub trait Store { fn open_store(&self) -> u8; }\nimpl Store for Pool { fn open_store(&self) -> u8 { 3 } }\n",
    ),
    (
        "src/b.rs",
        "use crate::a::*;\npub use crate::a::Pool as Shared;\npub fn open() -> u8 { 4 }\npub fn parse_config_file() -> u8 { parse_config() }\npub fn run(p: &dyn crate::a::Store) -> u8 { p.open_store() + open() }\n",
    ),
    (
        "pkg/loader.py",
        "import importlib\n\nclass Loader:\n    def load(self):\n        return getattr(self, 'open')()\n\n    def open(self):\n        return 1\n\ndef open():\n    mod = importlib.import_module('pkg.other')\n    return mod.open()\n",
    ),
    (
        "pkg/other.py",
        "from pkg.loader import *\n\ndef open():\n    return 2\n\ndef use_it(x):\n    return x.open()\n",
    ),
];

/// Every unmarked (exact) hit of `query` must be `expected`; every other hit must be graded.
fn assert_exact_only(r: &mut Repo, query: &str, kind: Option<&str>, expected: Option<&str>) {
    for detail in ["fold", "preview", "full"] {
        let res = r.run(
            "find",
            json!({"query": query, "kind": kind, "detail": detail, "limit": 10}),
        );
        assert_eq!(res["status"], "ok", "{query} {res}");
        let hits = res["matches"].as_array().unwrap();
        let exact: Vec<&str> = hits
            .iter()
            .filter(|m| m.get("match_kind").is_none())
            .map(|m| m["symbol_id"].as_str().unwrap())
            .collect();
        match expected {
            Some(id) => assert_eq!(exact, vec![id], "{query} {detail} {res}"),
            None => assert!(exact.is_empty(), "{query} {detail} {res}"),
        }
    }
}

#[test]
fn find_marks_exact_only_proven_identity() {
    let mut r = Repo::new(FIXTURE);
    // A name that one symbol carries is exact; the prefix hit `parse_config_file` is not.
    assert_exact_only(&mut r, "parse_config", None, Some("src/a.rs:parse_config"));
    let hits = r.run("find", json!({"query":"parse_config"}));
    assert_eq!(hits["matches"][0]["symbol_id"], "src/a.rs:parse_config");
    assert_eq!(
        hits["matches"][1]["symbol_id"],
        "src/b.rs:parse_config_file"
    );
    assert_eq!(hits["matches"][1]["match_kind"], "relaxed");

    // `open` is defined in two Rust modules, as a Rust method and Python method, and twice as a
    // Python function: no hit is proven, so none is exact, but all stay returned.
    assert_exact_only(&mut r, "open", None, None);
    let open = r.run("find", json!({"query":"open","limit":10}));
    let ids: Vec<&str> = open["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["symbol_id"].as_str().unwrap())
        .collect();
    for id in ["src/a.rs:open", "src/b.rs:open", "pkg/other.py:open"] {
        assert!(ids.contains(&id), "{open}");
    }

    // A full symbol ID is proven even when its bare name is ambiguous.
    assert_exact_only(&mut r, "src/b.rs:open", None, Some("src/b.rs:open"));
    // A kind filter can make an ambiguous name unique.
    assert_exact_only(&mut r, "open_store", Some("method"), None);
    assert_exact_only(&mut r, "Loader", None, Some("pkg/loader.py:Loader"));
    assert_exact_only(&mut r, "load", None, Some("pkg/loader.py:Loader::load"));
    // A file-path fragment is a candidate, not an identity.
    assert_exact_only(&mut r, "loader", None, None);
}

#[test]
fn find_grades_survive_marain_round_trip() {
    let mut r = Repo::new(FIXTURE);
    let (json_reply, marain) = r.1.run_marain("find", &json!({"query":"open"})).unwrap();
    assert_eq!(json_reply["status"], "ok");
    let n = json_reply["matches"].as_array().unwrap().len();
    let graded = marain
        .lines()
        .filter(|l| l.contains(" match=relaxed ") || l.contains(" match=body "))
        .count();
    assert_eq!(graded, n, "{marain}");

    let (_, unique) =
        r.1.run_marain("find", &json!({"query":"parse_config"}))
            .unwrap();
    let first = unique
        .lines()
        .find(|l| l.contains("src/a.rs:parse_config "))
        .unwrap_or_else(|| panic!("{unique}"));
    assert!(!first.contains("match="), "{unique}");
}

#[test]
fn only_syntactic_edges_are_static_exact() {
    let mut r = Repo::new(FIXTURE);
    // Index, then read every edge back.
    assert_eq!(
        r.run("find", json!({"query":"parse_config"}))["status"],
        "ok"
    );
    let conn = rusqlite::Connection::open(r.0.path().join("db")).unwrap();
    let mut stmt = conn
        .prepare("SELECT src_id,dst_id,kind,src_file,confidence FROM edges")
        .unwrap();
    let edges: Vec<(String, String, String, String, String)> = stmt
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(edges.iter().any(|e| e.2 == "CALLS"), "{edges:?}");
    let node_file = |id: &str| -> Option<String> {
        conn.query_row("SELECT file_path FROM nodes WHERE id=?", [id], |row| {
            row.get(0)
        })
        .ok()
    };
    for (src, dst, kind, file, conf) in &edges {
        if conf != "static_exact" {
            continue;
        }
        match kind.as_str() {
            // Containment comes straight from the syntax tree of one file.
            "CONTAINS" => {
                assert_eq!(node_file(src).as_deref(), Some(file.as_str()), "{src}");
                assert_eq!(node_file(dst).as_deref(), Some(file.as_str()), "{dst}");
            }
            // An import edge records the import statement's own text, never a resolved guess.
            "IMPORTS" => {
                let text = fs::read_to_string(r.0.path().join(file)).unwrap();
                assert!(text.contains(dst.as_str()), "{dst} not in {file}");
            }
            other => panic!("{other} edge {src} -> {dst} is static_exact without proof"),
        }
    }

    // Callers of a same-name, glob-imported, trait-dispatched or dynamic target are heuristic.
    for id in [
        "src/a.rs:open",
        "src/b.rs:open",
        "src/a.rs:parse_config",
        "src/a.rs:Pool as Store::open_store",
        "pkg/other.py:open",
        "pkg/loader.py:Loader::open",
    ] {
        let deps = r.run("deps", json!({"symbol_id": id, "direction": "in"}));
        for e in deps["edges"].as_array().into_iter().flatten() {
            if e["kind"] != "CONTAINS" {
                assert_ne!(e["confidence"], "static_exact", "{id} {e}");
            }
        }
    }
}

#[test]
fn quarantined_fallback_grades_all_hits() {
    let mut r = Repo::new(&[(
        "src/config.rs",
        "pub fn parse_config(config_seed: u8) -> u8 { config_seed }\npub fn parse_config_file() -> u8 { parse_config(1) }\npub fn save() { parse_config(1); }\n",
    )]);
    // Healthy: `parse_config` is proven exact, prefix hit `parse_config_file` is relaxed.
    assert_exact_only(
        &mut r,
        "parse_config",
        None,
        Some("src/config.rs:parse_config"),
    );
    let healthy = r.run("find", json!({"query": "parse_config", "limit": 10}));
    assert_eq!(
        healthy["matches"][0]["symbol_id"],
        "src/config.rs:parse_config"
    );
    assert!(
        healthy["matches"][0].get("match_kind").is_none(),
        "{healthy}"
    );
    assert_eq!(
        healthy["matches"][1]["symbol_id"],
        "src/config.rs:parse_config_file"
    );
    assert_eq!(healthy["matches"][1]["match_kind"], "relaxed", "{healthy}");

    // Break only `save`, quarantining `src/config.rs`.
    fs::write(
        r.0.path().join("src/config.rs"),
        "pub fn parse_config(config_seed: u8) -> u8 { config_seed }\npub fn parse_config_file() -> u8 { parse_config(1) }\npub fn save() { let path = ; }\n",
    )
    .unwrap();

    // Every quarantined fallback hit (name, prefix, signature, path) must carry a grade.
    for detail in ["fold", "preview", "full"] {
        let res = r.run(
            "find",
            json!({"query": "parse_config", "detail": detail, "limit": 10}),
        );
        assert_eq!(res["status"], "quarantined", "{detail} {res}");
        assert_eq!(res["quarantined"], true, "{detail} {res}");
        assert_eq!(res["do_not_infer"], true, "{detail} {res}");
        let hits = res["matches"].as_array().unwrap();
        assert!(hits.len() >= 2, "{detail} {res}");
        assert_eq!(hits[0]["symbol_id"], "src/config.rs:parse_config");
        assert_eq!(hits[1]["symbol_id"], "src/config.rs:parse_config_file");
        for hit in hits {
            assert_eq!(hit["quarantined"], true, "{detail} {hit}");
            assert_eq!(hit["match_kind"], "relaxed", "{detail} {hit}");
        }
    }

    for q in ["config_seed", "config"] {
        let res = r.run("find", json!({"query": q, "limit": 10}));
        assert_eq!(res["status"], "quarantined", "{q} {res}");
        let hits = res["matches"].as_array().unwrap();
        assert!(!hits.is_empty(), "{q} {res}");
        for hit in hits {
            assert_eq!(hit["quarantined"], true, "{q} {hit}");
            assert_eq!(hit["match_kind"], "relaxed", "{q} {hit}");
        }
    }

    // Separate full-ID lookup of a quarantined symbol stays intact and unmarked.
    let exact_q = r.run("find", json!({"query": "src/config.rs:parse_config"}));
    assert_eq!(exact_q["status"], "quarantined", "{exact_q}");
    assert_eq!(exact_q["quarantined"], true, "{exact_q}");
    assert_eq!(exact_q["do_not_infer"], true, "{exact_q}");
    let q_hits = exact_q["matches"].as_array().unwrap();
    assert_eq!(q_hits.len(), 1, "{exact_q}");
    assert_eq!(q_hits[0]["symbol_id"], "src/config.rs:parse_config");
    assert!(q_hits[0].get("match_kind").is_none(), "{exact_q}");
}

#[test]
fn kind_filter_disambiguates_exact_name() {
    let mut r = Repo::new(&[(
        "src/render.rs",
        "pub fn render() -> u8 { 1 }\npub struct View;\nimpl View {\n    pub fn render(&self) -> u8 { 2 }\n}\n",
    )]);
    // Together, function + method named `render` give no exact match.
    assert_exact_only(&mut r, "render", None, None);
    let both = r.run("find", json!({"query": "render", "limit": 10}));
    let ids: Vec<&str> = both["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["symbol_id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"src/render.rs:render"), "{both}");
    assert!(ids.contains(&"src/render.rs:View::render"), "{both}");

    // Filtering by kind makes each one a unique proven identity.
    assert_exact_only(
        &mut r,
        "render",
        Some("function"),
        Some("src/render.rs:render"),
    );
    assert_exact_only(
        &mut r,
        "render",
        Some("method"),
        Some("src/render.rs:View::render"),
    );
}

#[test]
fn incremental_refresh_keeps_resolved_calls_heuristic() {
    let mut r = Repo::new(&[
        ("src/a.rs", "pub fn parse_config() -> u8 { 1 }\n"),
        ("src/b.rs", "pub fn save() -> u8 { 0 }\n"),
    ]);
    assert_eq!(r.run("index", json!({}))["status"], "ok");

    let before = r.run(
        "deps",
        json!({"symbol_id": "src/a.rs:parse_config", "direction": "in"}),
    );
    let has_call_before = before["edges"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|e| e["kind"] == "CALLS" && e["src_id"] == "src/b.rs:save");
    assert!(!has_call_before, "{before}");

    // Edit `src/b.rs` after indexing to add a call into `parse_config`, then refresh.
    fs::write(
        r.0.path().join("src/b.rs"),
        "use crate::a::parse_config;\npub fn save() -> u8 { parse_config() }\n",
    )
    .unwrap();
    assert_eq!(r.run("index", json!({}))["status"], "ok");

    let conn = rusqlite::Connection::open(r.0.path().join("db")).unwrap();
    let conf: String = conn
        .query_row(
            "SELECT confidence FROM edges WHERE src_id='src/b.rs:save' AND dst_id='src/a.rs:parse_config' AND kind='CALLS'",
            [],
            |row| row.get(0),
        )
        .expect("newly added CALLS edge must exist after incremental refresh");
    assert_eq!(conf, "static_heuristic");

    let after = r.run(
        "deps",
        json!({"symbol_id": "src/a.rs:parse_config", "direction": "in"}),
    );
    let call_edges: Vec<&V> = after["edges"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| e["kind"] == "CALLS" && e["src_id"] == "src/b.rs:save")
        .collect();
    assert_eq!(call_edges.len(), 1, "{after}");
    assert_eq!(call_edges[0]["confidence"], "static_heuristic", "{after}");
}
