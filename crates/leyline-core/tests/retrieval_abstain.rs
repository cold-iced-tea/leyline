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

    // Negative controls: arithmetic operator cannot support domain objects (PR #11 H1),
    // missing operator abstains, no body op, parameter-only tie, or weak 1-of-4 name overlap abstain.
    for q in [
        "add a user",
        "add payroll deductions",
        "add invoice",
        "multiply invoice",
        "summarize invoice",
        "verify token issuer authority",
        "decode an audio frame header and its sample rate",
    ] {
        let res = r.find(q);
        assert_eq!(res["status"], "not_found", "{q}: {res}");
        assert_eq!(res["do_not_infer"], true, "{q}: {res}");
    }

    // Without the `+` operator in body code, `add two numbers` must abstain.
    let mut no_op = Repo::new(&[("noop.py", "def add(x, y):\n    pass\n")]);
    let res_no_op = no_op.find("add two numbers");
    assert_eq!(res_no_op["status"], "not_found", "{res_no_op}");
    assert_eq!(res_no_op["do_not_infer"], true, "{res_no_op}");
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

    // Conservative inflection: bare roots never drop final `e` (PR #11 M2: `rate` != `rat`, `write` != `writ`).
    let mut bare = Repo::new(&[(
        "roots.py",
        "def rate(data):\n    return data\n\ndef write(data):\n    return data\n",
    )]);
    for q in ["rat data ledger", "writ data ledger"] {
        let res = bare.find(q);
        assert_eq!(res["status"], "not_found", "{q}: {res}");
        assert_eq!(res["do_not_infer"], true, "{q}: {res}");
    }
    // Inflected positive controls on the same repo still pass.
    for (q, want) in [
        ("rating data", "roots.py:rate"),
        ("writing data", "roots.py:write"),
    ] {
        let res = bare.find(q);
        assert_eq!(res["status"], "ok", "{q}: {res}");
        assert_eq!(ids(&res)[0], want, "{q}: {res}");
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

    // Stacked interior accents (PR #11 M1 Vietnamese `ế` = `e` + U+0302 + U+0301) and interior
    // combining mark (`re\u{0301}sumer` kills dropping U+0300..036F from combining-mark detection).
    let mut vn = Repo::new(&[(
        "vn.py",
        "def tiếng(menu):\n    return menu\n\ndef résumer(menu):\n    return menu\n",
    )]);
    for (q, want) in [
        ("tiếng menu lookup", "vn.py:tiếng"),
        ("tie\u{0302}\u{0301}ng menu lookup", "vn.py:tiếng"),
        ("résumer menu lookup", "vn.py:résumer"),
        ("re\u{0301}sumer menu lookup", "vn.py:résumer"),
    ] {
        let res = vn.find(q);
        assert_eq!(res["status"], "ok", "{q}: {res}");
        assert_eq!(ids(&res)[0], want, "{q}: {res}");
        assert_eq!(res["matches"][0]["match_kind"], "relaxed", "{q}: {res}");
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

    // Genuine standalone verbatim identifiers (snake_case, CamelCase, acronym UPPER-UPPER-lower,
    // and embedded digits) pass on their own; acronym-only kills disabling the 3-byte window.
    let mut pos = Repo::new(&[(
        "app.py",
        "def load_settings_file(path):\n    return path\n\ndef readValue():\n    return 1\n\ndef sha256():\n    return 2\n\ndef handle(x):\n    return HTTPResponse(x)\n",
    )]);
    for (q, want) in [
        (
            "load_settings_file crashes on malformed unicode bytes",
            "app.py:load_settings_file",
        ),
        ("readValue fails under heavy contention", "app.py:readValue"),
        ("sha256 fails under heavy contention", "app.py:sha256"),
        (
            "HTTPResponse drops frames during upstream partition",
            "app.py:handle",
        ),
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
        // PR #11 H2: one executable code match (`process` / `os.walk`) MUST NOT unlock
        // TODO comments or string literals (`"module"`) to qualify missing distinguishing concepts.
        (
            "payroll_todo.py",
            "def process(data):\n    # TODO implement payroll tax withholding\n    return data\n",
        ),
        (
            "startproject_test.py",
            "def test_startproject_permissions(root):\n    os.walk(root)\n    label = \"module\"\n    return label\n",
        ),
        // Path segment in FTS5 (`charge/`, `retry/`) MUST NOT qualify missing actions on a class.
        ("charge/models.py", "class CreditCard:\n    pass\n"),
        ("retry/policy.py", "class HTTPClient:\n    pass\n"),
    ]);
    for q in [
        "compute customs tariff audit",
        "perform hardware token provisioning",
        "calculate orbital telemetry ephemeris",
        "render nebula prism palette",
        "rotate_certs encrypts vault private data",
        "compress_archive unpacks zip contents",
        "sync ledger order customer invoices",
        "process payroll tax withholding now",
        "walk modules",
        "charge credit card",
        "http client retry",
    ] {
        let res = r.find(q);
        assert_eq!(res["status"], "not_found", "{q}: {res}");
        assert_eq!(res["do_not_infer"], true, "{q}: {res}");
    }

    // Positive control: executable body code alone (distinct from name/signature/comments)
    // qualifies when it covers the distinguishing concepts.
    let mut body_pos = Repo::new(&[(
        "exec.py",
        "def run(blob):\n    return verify(checksum(blob))\n",
    )]);
    let res = body_pos.find("verify checksum extra");
    assert_eq!(res["status"], "ok", "{res}");
    assert_eq!(ids(&res)[0], "exec.py:run", "{res}");
    assert_eq!(res["matches"][0]["match_kind"], "relaxed", "{res}");
}

#[test]
fn opposite_polarity_candidates_abstain_in_both_directions() {
    // 1. with <-> without (uses body/parameter evidence so relaxed FTS OR retrieves the symbol)
    let mut with_only = Repo::new(&[(
        "zip.py",
        "def export_with_compression(export, compression):\n    return compress(export, compression)\n",
    )]);
    let neg_without = with_only.find("export without compression");
    assert_eq!(neg_without["status"], "not_found", "{neg_without}");
    let pos_with = with_only.find("export with compression");
    assert_eq!(pos_with["status"], "ok", "{pos_with}");
    assert_eq!(ids(&pos_with)[0], "zip.py:export_with_compression");

    let mut without_only = Repo::new(&[(
        "raw.py",
        "def export_without_compression(export, compression):\n    return export\n",
    )]);
    let neg_with = without_only.find("export with compression");
    assert_eq!(neg_with["status"], "not_found", "{neg_with}");
    let pos_without = without_only.find("export without compression");
    assert_eq!(pos_without["status"], "ok", "{pos_without}");
    assert_eq!(ids(&pos_without)[0], "raw.py:export_without_compression");

    // 2. enable <-> disable
    let mut dis_only = Repo::new(&[(
        "cache.py",
        "def disable_cache(cache):\n    return cache.clear()\n",
    )]);
    assert_eq!(dis_only.find("enable cache")["status"], "not_found");
    assert_eq!(dis_only.find("disable cache")["status"], "ok");

    let mut en_only = Repo::new(&[(
        "cache.py",
        "def enable_cache(cache):\n    return cache.init()\n",
    )]);
    assert_eq!(en_only.find("disable cache")["status"], "not_found");
    assert_eq!(en_only.find("enable cache")["status"], "ok");

    // 3. state predicate (`is_closed`) <-> mutating action (`close`)
    let mut close_only = Repo::new(&[("conn.py", "def close(conn):\n    conn.fd = -1\n")]);
    assert_eq!(close_only.find("conn is closed")["status"], "not_found");
    assert_eq!(close_only.find("close conn")["status"], "ok");

    let mut pred_only = Repo::new(&[("conn.py", "def is_closed(conn):\n    return conn.fd < 0\n")]);
    assert_eq!(pred_only.find("close conn")["status"], "not_found");
    assert_eq!(pred_only.find("conn is closed")["status"], "ok");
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

#[test]
fn rust_signature_comments_and_attribute_literals_do_not_qualify() {
    // High 1 witnesses: inline `/* */`, `#[deprecated(note = "...")]`, and inline `//` comments
    // in Rust signatures must never qualify an unrelated function.
    for (label, src) in [
        (
            "inline block comment",
            "pub fn process(/* payroll tax withholding */ data: i32) -> i32 { data }\n",
        ),
        (
            "deprecated note literal",
            "#[deprecated(note = \"payroll tax withholding\")]\npub fn process(data: i32) -> i32 { data }\n",
        ),
        (
            "inline line comment",
            "pub fn process(\n    // payroll tax withholding\n    data: i32,\n) -> i32 { 0 }\n",
        ),
    ] {
        let mut r = Repo::new(&[("lib.rs", src)]);
        for q in [
            "calculate payroll tax withholding",
            "process payroll tax withholding now",
        ] {
            let res = r.find(q);
            assert_eq!(res["status"], "not_found", "{label} / {q}: {res}");
            assert_eq!(res["do_not_infer"], true, "{label} / {q}: {res}");
        }
        // Real parameter `data` after the stripped comment/attribute is still preserved in relaxed
        // IdentSig evaluation (kills skipping unflattened signature recovery for inline `//`).
        let keep = r.find("process data extra");
        assert_eq!(keep["status"], "ok", "{label}: {keep}");
        assert_eq!(ids(&keep)[0], "lib.rs:process", "{label}: {keep}");
    }

    // Positive control: `calculate payroll tax withholding` still finds a real payroll function.
    let mut pos = Repo::new(&[(
        "lib.rs",
        "pub fn calculate_payroll(tax: i64, withholding: i64) -> i64 { tax + withholding }\n",
    )]);
    let found = pos.find("calculate payroll tax withholding");
    assert_eq!(found["status"], "ok", "{found}");
    assert_eq!(ids(&found)[0], "lib.rs:calculate_payroll", "{found}");
    assert_eq!(found["matches"][0]["match_kind"], "relaxed", "{found}");
}

#[test]
fn polarity_action_requires_code_evidence_and_prefers_setter_over_consumer() {
    // High 3 witness (reqwest shape): Builder::no_budget (`self.budget = None`) must rank first
    // for `disable retry budget`, not Policy::retry (a consumer that spends the budget) and not
    // a consumer that mentions `disable` only in documentation.
    let retry_rs = r#"
pub struct Builder {
    budget: Option<f32>,
}
impl Builder {
    /// Set no retry budget.
    pub fn no_budget(mut self) -> Self {
        self.budget = None;
        self
    }
}
pub struct Policy {
    budget: Option<f32>,
}
impl Policy {
    /// Check retry budget while spending it (does not disable retry budget).
    pub fn retry(&mut self) -> bool {
        if let Some(ref b) = self.budget {
            return *b > 0.0;
        }
        false
    }
}
"#;
    let mut r = Repo::new(&[("src/retry.rs", retry_rs)]);
    let res = r.find("disable retry budget");
    assert_eq!(res["status"], "ok", "{res}");
    assert_eq!(ids(&res)[0], "src/retry.rs:Builder::no_budget", "{res}");
    assert!(
        !ids(&res)
            .iter()
            .any(|id| id == "src/retry.rs:Policy::retry"),
        "consumer without disable code evidence must not qualify: {res}"
    );

    // Negative control: consumer alone (even with `disable` in doc comment and a local `let`
    // binding) must abstain because documentation cannot back the requested action.
    let consumer_only = r#"
pub struct Policy {
    budget: Option<f32>,
}
impl Policy {
    /// Does not disable retry budget.
    pub fn retry(&mut self) -> bool {
        let budget: Option<f32> = None;
        let _ = budget;
        if let Some(ref b) = self.budget {
            return *b > 0.0;
        }
        false
    }
}
"#;
    let mut neg = Repo::new(&[("src/retry.rs", consumer_only)]);
    let miss = neg.find("disable retry budget");
    assert_eq!(miss["status"], "not_found", "{miss}");
    assert_eq!(miss["do_not_infer"], true, "{miss}");

    // Positive control: executable negative assignment alone (`self.budget = None`) backs `disable`
    // even when the setter name does not contain `no_`.
    let mut body_setter = Repo::new(&[(
        "src/retry.rs",
        "pub struct Builder { budget: Option<f32> }\nimpl Builder {\n    pub fn unlimited(mut self) -> Self { self.budget = None; self }\n}\n",
    )]);
    let ok = body_setter.find("disable budget");
    assert_eq!(ok["status"], "ok", "{ok}");
    assert_eq!(ids(&ok)[0], "src/retry.rs:Builder::unlimited", "{ok}");

    // Positive control: negative setter name (`no_budget`) backs `disable` even when its body
    // delegates without a direct `= None` assignment.
    let mut name_setter = Repo::new(&[(
        "src/retry.rs",
        "pub struct Builder;\nimpl Builder {\n    /// Set no budget.\n    pub fn no_budget(self) -> Self { self.inner() }\n}\n",
    )]);
    let ok_name = name_setter.find("disable budget");
    assert_eq!(ok_name["status"], "ok", "{ok_name}");
    assert_eq!(
        ids(&ok_name)[0],
        "src/retry.rs:Builder::no_budget",
        "{ok_name}"
    );
}

#[test]
fn opposite_polarity_header_and_body_hits_are_vetoed() {
    // High 4 witnesses: all query terms appear in the header signature, so header AND matches
    // before the relaxed OR gate; the polarity veto must still reject them.
    for (src, q) in [
        (
            "def disable_cache(enable, cache):\n    return cache.clear()\n",
            "enable cache",
        ),
        (
            "def deny_access(allow, access):\n    return False\n",
            "allow access",
        ),
        (
            "def export_without_compression(export, compression, with_options):\n    return export\n",
            "export with compression",
        ),
        (
            "def disable_cache(x):\n    \"\"\"enable cache\"\"\"\n    return x\n",
            "enable cache",
        ),
    ] {
        let mut r = Repo::new(&[("app.py", src)]);
        let res = r.find(q);
        assert_eq!(res["status"], "not_found", "{q}: {res}");
        assert_eq!(res["do_not_infer"], true, "{q}: {res}");
    }

    // Positive control: `enable cache` still finds `enable_cache` (both alone and alongside a
    // vetoed opposite-polarity header hit even at limit=1).
    let mut pos = Repo::new(&[(
        "app.py",
        "def enable_cache(cache):\n    return cache.init()\n",
    )]);
    let found = pos.find("enable cache");
    assert_eq!(found["status"], "ok", "{found}");
    assert_eq!(ids(&found)[0], "app.py:enable_cache", "{found}");

    let mut paired = Repo::new(&[
        (
            "a.py",
            "def disable_cache(enable, cache, enable_mode, cache_mode):\n    return 0\n",
        ),
        ("b.py", "def enable_cache(enable, cache):\n    return 1\n"),
        ("c.py", "def enable_cache(enable, cache):\n    return 2\n"),
    ]);
    let two = paired
        .1
        .run("find", &json!({"query": "enable cache", "limit": 2}))
        .unwrap();
    assert_eq!(two["status"], "ok", "{two}");
    assert_eq!(
        ids(&two),
        vec!["b.py:enable_cache", "c.py:enable_cache"],
        "{two}"
    );

    // Proven identity preservation: querying the exact bare name or spaced symbol ID is not vetoed.
    let exact_bare = paired.find("disable_cache");
    assert_eq!(exact_bare["status"], "ok", "{exact_bare}");
    assert_eq!(ids(&exact_bare)[0], "a.py:disable_cache", "{exact_bare}");
    assert!(exact_bare["matches"][0].get("match_kind").is_none());

    let mut spaced = Repo::new(&[(
        "enable cache/app.py",
        "def disable_cache(enable, cache):\n    return cache.clear()\n",
    )]);
    let exact_id = spaced.find("enable cache/app.py:disable_cache");
    assert_eq!(exact_id["status"], "ok", "{exact_id}");
    assert_eq!(
        ids(&exact_id)[0],
        "enable cache/app.py:disable_cache",
        "{exact_id}"
    );
    assert!(exact_id["matches"][0].get("match_kind").is_none());
}
