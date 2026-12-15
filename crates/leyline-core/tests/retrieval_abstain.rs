//! Honest abstain in `find` (Exp 70 priority 2).
//!
//! The relaxed (any-word) fallback used to answer every prose query with the owners of its
//! most common word. These tests pin every rule of the evidence gate independently with fresh
//! fixtures (not reused from the dev set):
//! - off-topic prose abstains in JSON, Marain v0.3, and Marain-1;
//! - strong name evidence (multiword name, body operation, arithmetic operator) stays answered
//!   while weak partial overlaps and negative controls abstain;
//! - final-`e` stemming, acronym/digit splitting, and NFC/NFD/diacritic/case-folding parity;
//! - standalone case-preserving verbatim code-token escape (no fragments, no case-folding);
//! - non-executable comments, docstrings, strings, and filenames alone never supply evidence;
//! - post-stem deduplication prevents variant double-counting;
//! - expanded candidate pool finds covered matches beyond `limit`.
use leyline_core::Engine;
use serde_json::{Value as V, json};
use std::fs;
use tempfile::{TempDir, tempdir};

/// The `TempDir` is held only to keep the fixture alive.
struct Repo(#[allow(dead_code)] TempDir, Engine);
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
    fn find(&mut self, q: &str) -> V {
        self.1
            .run("find", &json!({"query": q, "limit": 5}))
            .unwrap()
    }
}

const FIXTURE: &[(&str, &str)] = &[
    (
        "src/canvas.rs",
        "/// Draw one tile onto the viewport canvas.\npub fn draw_tile(tile: &mut Vec<u8>) -> usize { tile.len() }\npub fn reconcile(x: u32) -> u32 { x + 1 }\n",
    ),
    (
        "src/settings.rs",
        "use std::fs;\n/// Read the settings manifest from disk and return its text.\npub fn load_settings_file(path: &str) -> String {\n    fs::read_to_string(path).unwrap_or_default()\n}\n",
    ),
    (
        "app/certs.py",
        "def renew_certs(vault):\n    \"\"\"Renew the TLS certificates stored in the vault.\"\"\"\n    return vault.renew()\n",
    ),
];

fn ids(v: &V) -> Vec<String> {
    v["matches"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|m| m["symbol_id"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn off_topic_descriptions_abstain() {
    let mut r = Repo::new(FIXTURE);
    // Independent negatives sharing one common word (`draw`, `reconcile`, `tile`, `vault`)
    // that the unguarded any-word fallback would answer with a wrong hit.
    for q in [
        "draw the topographic contour lines for an alpine glacier",
        "reconcile quarterly brokerage dividends across margin accounts",
        "grout a ceramic kitchen tile backsplash with waterproof mortar",
        "choreograph a gymnastics vault landing routine for finals",
    ] {
        let res = r.find(q);
        assert_eq!(res["status"], "not_found", "{q}: {res}");
        assert_eq!(res["do_not_infer"], true, "{q}: {res}");
        let (_, marain) = r.1.run_marain("find", &json!({"query": q})).unwrap();
        assert!(marain.contains("@not_found"), "{q}: {marain}");
        let (_, v1) = r.1.run_marain_v1("find", &json!({"query": q})).unwrap();
        assert!(v1.contains("not_found"), "{q}: {v1}");
    }
}

#[test]
fn covered_descriptions_are_still_answered() {
    let mut r = Repo::new(FIXTURE);
    for (q, want) in [
        (
            "the function that reads the settings file from disk",
            "src/settings.rs:load_settings_file",
        ),
        (
            "helper to renew certificates in a vault",
            "app/certs.py:renew_certs",
        ),
        ("draw one viewport tile", "src/canvas.rs:draw_tile"),
    ] {
        let res = r.find(q);
        assert_eq!(res["status"], "ok", "{q}: {res}");
        assert_eq!(ids(&res)[0], want, "{q}: {res}");
        assert!(res["matches"][0].get("match_kind").is_some(), "{q}: {res}");
    }
}

#[test]
fn strong_name_evidence_and_negative_controls() {
    let mut r = Repo::new(&[
        (
            "src/workspace.rs",
            "pub fn discover_rust_crates(root: &str) -> Vec<String> { vec![root.to_owned()] }\n",
        ),
        (
            "app/math.py",
            "def add(x, y):\n    return x + y\n\ndef multiply(a, b):\n    return a * b\n\ndef summarize(readings):\n    return median(readings)\n\ndef verify(token):\n    return ':' in token\n\ndef decode_multiframe_zstd_payload(raw):\n    header = raw[:4]\n    sample = header[0]\n    return sample\n",
        ),
    ]);
    // Strong multiword name match at 50% (`rust`, `crates` cover 2/3 of `discover_rust_crates`).
    let crates = r.find("locate the rust crates in a workspace");
    assert_eq!(crates["status"], "ok", "{crates}");
    assert_eq!(
        ids(&crates)[0],
        "src/workspace.rs:discover_rust_crates",
        "{crates}"
    );
    assert_eq!(crates["matches"][0]["match_kind"], "relaxed");

    // Strong name match backed by an executable body operation (`median`) at 50%.
    let med = r.find("summarize the median of a stream of readings");
    assert_eq!(med["status"], "ok", "{med}");
    assert_eq!(ids(&med)[0], "app/math.py:summarize", "{med}");

    // Strong arithmetic name matches backed by `+` / `*` in executable body code.
    for (q, want) in [
        ("add two numbers", "app/math.py:add"),
        ("add + operands", "app/math.py:add"),
        ("multiply two factors", "app/math.py:multiply"),
    ] {
        let res = r.find(q);
        assert_eq!(res["status"], "ok", "{q}: {res}");
        assert_eq!(ids(&res)[0], want, "{q}: {res}");
        assert_eq!(res["matches"][0]["match_kind"], "relaxed");
    }

    // Negative controls: no body op, parameter-only tie, or weak 1-of-4 name overlap must abstain.
    for q in [
        "summarize invoice",
        "verify token issuer authority",
        "decode an audio frame header and its sample rate",
    ] {
        let res = r.find(q);
        assert_eq!(res["status"], "not_found", "{q}: {res}");
        assert_eq!(res["do_not_infer"], true, "{q}: {res}");
    }
}

#[test]
fn final_e_stemming_and_acronym_splitting() {
    let mut r = Repo::new(&[(
        "app.py",
        "def parse(text):\n    return int(text)\n\ndef save(file):\n    return file.flush()\n\ndef parseHTTPResponse(data):\n    return data.decode()\n\ndef sha256(data):\n    return digest(data)\n",
    )]);
    for (q, want) in [
        ("function that parses text", "app.py:parse"),
        ("parsed text", "app.py:parse"),
        ("parsing text", "app.py:parse"),
        ("save files", "app.py:save"),
        ("saves file", "app.py:save"),
        ("saving file", "app.py:save"),
        ("saved file", "app.py:save"),
        ("parse HTTP response data", "app.py:parseHTTPResponse"),
        ("HTTP response data", "app.py:parseHTTPResponse"),
        ("http response decode", "app.py:parseHTTPResponse"),
        ("sha 256 data", "app.py:sha256"),
    ] {
        let res = r.find(q);
        assert_eq!(res["status"], "ok", "{q}: {res}");
        assert_eq!(ids(&res)[0], want, "{q}: {res}");
        assert_eq!(res["matches"][0]["match_kind"], "relaxed", "{q}: {res}");
    }
}

#[test]
fn unicode_nfc_nfd_turkish_and_german_parity() {
    let mut r = Repo::new(&[(
        "i18n.py",
        "def café(menu):\n    return menu\n\ndef straße(haus):\n    return haus\n\ndef isim(liste):\n    return liste\n",
    )]);
    // NFC, NFD (`e` + U+0301), and plain ASCII all answer identically.
    for q in [
        "café menu lookup",
        "cafe\u{0301} menu lookup",
        "cafe menu lookup",
        "CAFÉ menu lookup",
    ] {
        let res = r.find(q);
        assert_eq!(res["status"], "ok", "{q}: {res}");
        assert_eq!(ids(&res)[0], "i18n.py:café", "{q}: {res}");
    }
    // Turkish dotted `İ` folds to `i`, matching `isim`; dotless `ı` remains distinct.
    for q in ["İSİM liste ara", "ISIM liste ara"] {
        let res = r.find(q);
        assert_eq!(res["status"], "ok", "{q}: {res}");
        assert_eq!(ids(&res)[0], "i18n.py:isim", "{q}: {res}");
    }
    assert_eq!(r.find("ısım liste ara")["status"], "not_found");

    // German `ß`, `ẞ`, and `SS` fold together in prose evidence.
    for q in [
        "STRASSE haus suchen",
        "STRAẞE haus suchen",
        "Straße haus suchen",
    ] {
        let res = r.find(q);
        assert_eq!(res["status"], "ok", "{q}: {res}");
        assert_eq!(ids(&res)[0], "i18n.py:straße", "{q}: {res}");
    }
}

#[test]
fn verbatim_code_escape_requires_standalone_case_preserving_identifier() {
    let mut neg = Repo::new(&[(
        "app.py",
        "def inspect(value):\n    return value.sha256_digest\n\ndef hashmap():\n    return {}\n\ndef filesystem():\n    return None\n",
    )]);
    // Fragments (`sha256` inside `sha256_digest`) and case-mismatched names (`hashMap` vs `hashmap`,
    // `fileSystem` vs `filesystem`) must NOT trigger the verbatim escape.
    for q in [
        "inspect sha256 verify remote package signature",
        "hashMap resolves collisions with chaining",
        "fileSystem handles distributed mount recovery",
    ] {
        let res = neg.find(q);
        assert_eq!(res["status"], "not_found", "{q}: {res}");
        assert_eq!(res["do_not_infer"], true, "{q}: {res}");
    }
    // Verbatim standalone `sha256_digest` in executable code DOES pass on the same repo.
    let verbatim_attr = neg.find("inspect sha256_digest verify remote package signature");
    assert_eq!(verbatim_attr["status"], "ok", "{verbatim_attr}");
    assert_eq!(ids(&verbatim_attr)[0], "app.py:inspect", "{verbatim_attr}");
    assert_eq!(verbatim_attr["matches"][0]["match_kind"], "relaxed");

    // Genuine standalone verbatim identifiers (snake_case, CamelCase, embedded digits) pass.
    let mut pos = Repo::new(&[(
        "app.py",
        "def load_settings_file(path):\n    return path\n\ndef readValue():\n    return 1\n\ndef sha256():\n    return 2\n",
    )]);
    for (q, want) in [
        (
            "load_settings_file crashes on malformed unicode bytes",
            "app.py:load_settings_file",
        ),
        ("readValue fails under heavy contention", "app.py:readValue"),
        ("sha256 fails under heavy contention", "app.py:sha256"),
    ] {
        let res = pos.find(q);
        assert_eq!(res["status"], "ok", "{q}: {res}");
        assert_eq!(ids(&res)[0], want, "{q}: {res}");
        assert_eq!(res["matches"][0]["match_kind"], "relaxed", "{q}: {res}");
    }
}

#[test]
fn non_executable_comments_docstrings_strings_and_paths_alone_abstain() {
    let padding = "unimportant ".repeat(12_000);
    let long_py =
        format!("def unrelated():\n    x = 0\n    # {padding}nebula prism palette\n    return 0\n");
    let mut r = Repo::new(&[
        (
            "comment.py",
            "def ping():\n    x = 0\n    # TODO implement customs tariff audit\n    return 1\n",
        ),
        (
            "doc.py",
            "def noop():\n    \"\"\"We do not support hardware token provisioning.\"\"\"\n    pass\n",
        ),
        (
            "gen.py",
            "def emit():\n    return \"orbital telemetry ephemeris\"\n",
        ),
        ("long.py", &long_py),
        (
            "todo_ident.py",
            "def stub():\n    x = 0\n    # TODO add rotate_certs someday\n    pass\n",
        ),
        (
            "doc_ident.py",
            "def preview():\n    \"\"\"Example output: compress_archive()\"\"\"\n    return 0\n",
        ),
        ("customer_order_ledger.py", "def sync():\n    pass\n"),
    ]);
    for q in [
        "compute customs tariff audit",
        "perform hardware token provisioning",
        "calculate orbital telemetry ephemeris",
        "render nebula prism palette",
        "rotate_certs encrypts vault private data",
        "compress_archive unpacks zip contents",
        "sync ledger order customer invoices",
    ] {
        let res = r.find(q);
        assert_eq!(res["status"], "not_found", "{q}: {res}");
        assert_eq!(res["do_not_infer"], true, "{q}: {res}");
    }
}

#[test]
fn post_stem_dedup_and_all_rule_boundaries() {
    let mut r = Repo::new(&[(
        "sample.py",
        "def render(frame):\n    return pixels(frame)\n\ndef load_settings_file(path):\n    return path\n\ndef readValue():\n    pass\n\ndef sha256():\n    pass\n",
    )]);
    // Variant duplicates count as one concept (M2), body-only off-topic abstains, 50% tie abstains.
    for q in [
        "render renders ledger",
        "render rendering ledger",
        "render render ledger",
        "pixels customs tariff",
        "render ledger",
    ] {
        let res = r.find(q);
        assert_eq!(res["status"], "not_found", "{q}: {res}");
    }
    // Each isolated positive rule: meta filtering, stemming, splitting, body evidence, camel/digit.
    for q in [
        "helper render",
        "rendering frame",
        "load settings file path",
        "render pixels",
        "render renders",
        "readValue breaks under load",
        "sha256 breaks under load",
    ] {
        let res = r.find(q);
        assert_eq!(res["status"], "ok", "{q}: {res}");
        assert_eq!(res["matches"][0]["match_kind"], "relaxed", "{q}: {res}");
    }
}

#[test]
fn expanded_pool_finds_covered_candidate_past_limit() {
    let mut r = Repo::new(&[
        ("a.py", "def render():\n    pass\n"),
        (
            "z.py",
            "def render(extra_long_pixels, first, second, third, fourth):\n    pass\n",
        ),
    ]);
    let v =
        r.1.run("find", &json!({"query": "render pixels", "limit": 1}))
            .unwrap();
    assert_eq!(v["status"], "ok", "{v}");
    assert_eq!(v["matches"][0]["symbol_id"], "z.py:render", "{v}");
    assert_eq!(v["matches"][0]["match_kind"], "relaxed", "{v}");
}
