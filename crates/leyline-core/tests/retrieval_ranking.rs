//! Top-1 retrieval ranking for `find` (Exp 70 priority 3).
//!
//! Pins every ranking rule and PR #12 Stage 3 finding independently:
//! - identifier-word, acronym, digit-split, owner-context, and file-stem ranking;
//! - empty-result name recovery requires full content coverage (no partial noun recovery on
//!   unsupported actions like `charge credit card` / `http client retry`);
//! - substantive implementations and existing match evidence outrank empty/unimplemented stubs;
//! - polarity/negation words (`without`, `not`, `no`) prevent opposite-polarity names from
//!   displacing a full doc/body match (paired with/without check);
//! - exact full symbol IDs containing spaces (both spaced file paths and Rust trait impls)
//!   keep rank 1 and their unmarked exact grade;
//! - production-over-test preference across header, body, relaxed, and name-word tiers (with
//!   reversed alphabetical order so natural ID ordering cannot mask a missing sort), plus
//!   `is_test` node flag, enlarged pools, and explicit test-intent opt-out.
use leyline_core::Engine;
use serde_json::{Value as V, json};
use std::fs;
use tempfile::{TempDir, tempdir};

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
    fn find(&mut self, query: &str, detail: &str) -> V {
        self.find_limit(query, detail, 5)
    }
    fn find_limit(&mut self, query: &str, detail: &str, limit: u64) -> V {
        self.1
            .run(
                "find",
                &json!({"query": query, "detail": detail, "limit": limit}),
            )
            .unwrap()
    }
}

const FIXTURE: &[(&str, &str)] = &[
    (
        "src/sheaf.rs",
        "pub struct CellularSheaf;\nimpl CellularSheaf {\n    pub fn detect_obstructions(&self) -> usize { 0 }\n}\npub fn summary_notes() -> &'static str {\n    // This comment mentions detect obstructions in cellular sheaf and load config file.\n    \"detect obstructions cellular sheaf connected udp socket\"\n}\n",
    ),
    (
        "src/config.rs",
        "pub fn load_config_file(path: &str) -> String { path.to_owned() }\n",
    ),
    (
        "src/sockets.py",
        "class ConnectedUDPSocket:\n    \"\"\"Represents a connected UDP socket.\"\"\"\n    pass\n\ndef wrap_connected_udp_socket(raw):\n    return raw\n",
    ),
    (
        "src/worker.py",
        "class DirtyWorker:\n    def handle_request(self, msg):\n        \"\"\"Handle a single request message.\"\"\"\n        return msg\n",
    ),
    (
        "src/message.py",
        "class Request:\n    def _handle_proxy_protocol(self):\n        return None\n",
    ),
    (
        "src/engine.rs",
        "pub struct Pool;\npub trait Store { fn open_store(&self) -> u8; }\nimpl Store for Pool { fn open_store(&self) -> u8 { 1 } }\n",
    ),
    (
        "tests/adversarial.rs",
        "#[test]\nfn test_detect_obstructions_in_cellular_sheaf_edge_case() {}\n#[test]\nfn test_handle_single_request_message() {}\n",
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
fn identifier_word_and_agent_queries_rank_named_symbol_first() {
    let mut r = Repo::new(FIXTURE);
    for (q, want) in [
        (
            "detect obstructions in cellular sheaf",
            "src/sheaf.rs:CellularSheaf::detect_obstructions",
        ),
        (
            "the function that does load config file",
            "src/config.rs:load_config_file",
        ),
        ("connected udp socket", "src/sockets.py:ConnectedUDPSocket"),
    ] {
        for detail in ["fold", "preview", "full"] {
            let res = r.find(q, detail);
            assert_eq!(res["status"], "ok", "{q} {detail} {res}");
            assert_eq!(ids(&res)[0], want, "{q} {detail} {res}");
            assert_eq!(
                res["matches"][0]["match_kind"], "relaxed",
                "prose ranking must stay graded relaxed: {q} {detail} {res}"
            );
        }
    }
}

#[test]
fn doc_sentence_body_and_match_not_displaced_by_partial_name_overlap() {
    let mut r = Repo::new(FIXTURE);
    for detail in ["fold", "preview", "full"] {
        let res = r.find("Handle a single request message", detail);
        assert_eq!(res["status"], "ok", "{detail} {res}");
        assert_eq!(
            ids(&res)[0],
            "src/worker.py:DirtyWorker::handle_request",
            "{detail} {res}"
        );
        assert_eq!(res["matches"][0]["match_kind"], "body", "{detail} {res}");
    }

    let udp = r.find("Represents a connected UDP socket", "preview");
    assert_eq!(udp["status"], "ok", "{udp}");
    assert_eq!(ids(&udp)[0], "src/sockets.py:ConnectedUDPSocket", "{udp}");
}

#[test]
fn empty_result_does_not_recover_unsupported_actions_from_partial_nouns_or_paths() {
    // PR #12 H1: neither bare models nor filename stems (`charge_models.py`, `retry_policy.py`)
    // may supply a missing action on empty-result recovery.
    let mut r = Repo::new(&[
        ("charge_models.py", "class CreditCard:\n    pass\n"),
        ("retry_policy.py", "class HTTPClient:\n    pass\n"),
    ]);
    for q in ["charge credit card", "http client retry"] {
        let res = r.find(q, "preview");
        assert_eq!(res["status"], "not_found", "{q}: {res}");
        assert_eq!(res["do_not_infer"], true, "{q}: {res}");
    }
    // Full code-backed name coverage on an empty FTS result still recovers the named symbol.
    let mut r2 = Repo::new(&[(
        "cfg.py",
        "def load_config_file(path):\n    return open(path).read()\n",
    )]);
    let hit = r2.find("load config file", "preview");
    assert_eq!(hit["status"], "ok", "{hit}");
    assert_eq!(ids(&hit)[0], "cfg.py:load_config_file", "{hit}");
    assert_eq!(hit["matches"][0]["match_kind"], "relaxed", "{hit}");
}

#[test]
fn substantive_implementations_and_existing_evidence_beat_stubs() {
    // 1. Mock stub vs real service (`'m' < 's'`).
    let mut mail = Repo::new(&[
        (
            "services/mail.py",
            "def send_welcome_email(user):\n    \"\"\"Send welcome email.\"\"\"\n    smtp.send(user)\n",
        ),
        ("mocks/mail.py", "def send_welcome_email(user):\n    pass\n"),
        ("tests/mail.py", "def send_welcome_email(user):\n    pass\n"),
    ]);
    let res = mail.find("send welcome email", "preview");
    assert_eq!(res["status"], "ok", "{res}");
    assert_eq!(ids(&res)[0], "services/mail.py:send_welcome_email", "{res}");

    // 2. Unimplemented stubs (bare, with args, with chaining, `return None`, ellipsis)
    // never displace a substantive documented implementation (PR #12 H2).
    for stub_body in [
        "raise NotImplementedError",
        "raise NotImplementedError(\"Abstract API\") from None",
        "raise NotImplementedError(user)",
        "return None",
        "...",
    ] {
        let client_src = format!(
            "# Generated by API tools. Do not edit.\ndef reset_user_password(user, new):\n    {stub_body}\n"
        );
        let mut pwd = Repo::new(&[
            (
                "users.py",
                "def rotate_credentials(user, new):\n    \"\"\"Reset user password.\"\"\"\n    user.password = new\n",
            ),
            ("generated/client.py", &client_src),
        ]);
        let res2 = pwd.find("reset user password", "preview");
        assert_eq!(res2["status"], "ok", "{stub_body}: {res2}");
        assert_eq!(
            ids(&res2)[0],
            "users.py:rotate_credentials",
            "{stub_body}: {res2}"
        );
    }

    // 2b. Literal return is NOT a stub and beats `pass` / `todo!()` even when lexically later (PR #12 H3).
    let mut lit_py = Repo::new(&[
        ("a.py", "def default_region():\n    pass\n"),
        ("z.py", "def default_region():\n    return \"us-east-1\"\n"),
    ]);
    let r_lit = lit_py.find("default region", "preview");
    assert_eq!(r_lit["status"], "ok", "{r_lit}");
    assert_eq!(ids(&r_lit)[0], "z.py:default_region", "{r_lit}");

    let mut lit_rs = Repo::new(&[
        (
            "a.rs",
            "pub fn default_region() -> &'static str { todo!() }\n",
        ),
        (
            "z.rs",
            "pub fn default_region() -> &'static str { \"us-east-1\" }\n",
        ),
    ]);
    let r_lit_rs = lit_rs.find("default region", "preview");
    assert_eq!(r_lit_rs["status"], "ok", "{r_lit_rs}");
    assert_eq!(ids(&r_lit_rs)[0], "z.rs:default_region", "{r_lit_rs}");

    // 3. Five generated stubs cannot evict the real implementation.
    let mut cfg = Repo::new(&[
        (
            "services/config.py",
            "def load_config_file(path):\n    \"\"\"Load config file.\"\"\"\n    return open(path).read()\n",
        ),
        ("generated/v0.py", "def load_config_file(path):\n    pass\n"),
        ("generated/v1.py", "def load_config_file(path):\n    pass\n"),
        ("generated/v2.py", "def load_config_file(path):\n    pass\n"),
        ("generated/v3.py", "def load_config_file(path):\n    pass\n"),
        ("generated/v4.py", "def load_config_file(path):\n    pass\n"),
    ]);
    let res3 = cfg.find("load config file", "preview");
    assert_eq!(res3["status"], "ok", "{res3}");
    assert_eq!(
        ids(&res3)[0],
        "services/config.py:load_config_file",
        "{res3}"
    );

    // 4. Between two substantive implementations with equal FTS membership, higher docstring
    // corroboration (`doc_cov`: 2 vs 1) beats lexical ID (`'a' < 'z'`).
    let mut doc_tie = Repo::new(&[
        (
            "a/mail.py",
            "def send_welcome_email(user):\n    \"\"\"Send.\"\"\"\n    return queue.push(user)\n",
        ),
        (
            "z/mail.py",
            "def send_welcome_email(user):\n    \"\"\"Send welcome.\"\"\"\n    return smtp.send(user)\n",
        ),
    ]);
    let res4 = doc_tie.find("send welcome email", "preview");
    assert_eq!(res4["status"], "ok", "{res4}");
    assert_eq!(ids(&res4)[0], "z/mail.py:send_welcome_email", "{res4}");

    // 4b. When all tiered evidence counts are tied, preexisting FTS evidence (`not_existing`)
    // beats lexical ID (`'a' < 'z'`).
    let mut exist_tie = Repo::new(&[
        ("a/run.py", "def dispatch_job():\n    return 1\n"),
        (
            "z/run.py",
            "def dispatch_job():\n    return run(dispatch, job)\n",
        ),
    ]);
    let res4b = exist_tie.find("dispatch job", "preview");
    assert_eq!(res4b["status"], "ok", "{res4b}");
    assert_eq!(ids(&res4b)[0], "z/run.py:dispatch_job", "{res4b}");

    // 5. Even with no prior doc/body match (empty FTS), a substantive implementation beats a stub (`'a' < 'z'`).
    let mut empty_stub = Repo::new(&[
        ("a/stub.py", "def dispatch_welcome_email(u):\n    pass\n"),
        (
            "z/real.py",
            "def dispatch_welcome_email(u):\n    return smtp.send(u)\n",
        ),
    ]);
    let res5 = empty_stub.find("dispatch welcome email", "preview");
    assert_eq!(res5["status"], "ok", "{res5}");
    assert_eq!(ids(&res5)[0], "z/real.py:dispatch_welcome_email", "{res5}");
}

#[test]
fn polarity_words_prevent_opposite_name_from_displacing_full_match() {
    // 1. Forward pair: negative query (`without` / `no` / `excluding`) blocks positive `with` name.
    for (doc, q) in [
        ("Export without compression.", "export without compression"),
        ("Export with no compression.", "export no compression"),
        (
            "Export excluding compression.",
            "export excluding compression",
        ),
    ] {
        let arch = format!("def write_raw(data):\n    \"\"\"{doc}\"\"\"\n    return data\n");
        let mut r = Repo::new(&[
            ("archive.py", &arch),
            (
                "zip.py",
                "def export_with_compression(data):\n    return compress(data)\n",
            ),
        ]);
        let res = r.find(q, "preview");
        assert_eq!(res["status"], "ok", "{q}: {res}");
        assert_eq!(ids(&res)[0], "archive.py:write_raw", "{q}: {res}");
        assert_eq!(res["matches"][0]["match_kind"], "body", "{q}: {res}");

        let with = r.find("export with compression", "preview");
        assert_eq!(with["status"], "ok", "{q} -> with: {with}");
        assert_eq!(ids(&with)[0], "zip.py:export_with_compression", "{with}");
        assert_eq!(with["matches"][0]["match_kind"], "relaxed", "{with}");
    }

    // 2. Reverse pair (PR #12 H4): positive query (`with`) blocks negative `without` name.
    let mut rev = Repo::new(&[
        (
            "archive.py",
            "def write_zip(data):\n    \"\"\"Export with compression.\"\"\"\n    return compress(data)\n",
        ),
        (
            "raw.py",
            "def export_without_compression(data):\n    return data\n",
        ),
    ]);
    let rev_with = rev.find("export with compression", "preview");
    assert_eq!(rev_with["status"], "ok", "{rev_with}");
    assert_eq!(ids(&rev_with)[0], "archive.py:write_zip", "{rev_with}");
    assert_eq!(rev_with["matches"][0]["match_kind"], "body", "{rev_with}");

    // 3. enable <-> disable checked in both directions.
    let mut toggle_en = Repo::new(&[
        ("a.py", "def disable_cache(enable=False):\n    return 0\n"),
        (
            "z.py",
            "def set_cache(cache):\n    \"\"\"Enable cache.\"\"\"\n    return cache.on()\n",
        ),
    ]);
    assert_eq!(
        ids(&toggle_en.find("enable cache", "preview"))[0],
        "z.py:set_cache"
    );

    let mut toggle_dis = Repo::new(&[
        ("a.py", "def enable_cache(disable=False):\n    return 0\n"),
        (
            "z.py",
            "def set_cache(cache):\n    \"\"\"Disable cache.\"\"\"\n    return cache.off()\n",
        ),
    ]);
    assert_eq!(
        ids(&toggle_dis.find("disable cache", "preview"))[0],
        "z.py:set_cache"
    );

    // 4. State predicate (`is_closed`) vs action (`close`) in reverse direction:
    // imperative action query `"close connection"` is not displaced by `is_closed`.
    let mut act = Repo::new(&[
        (
            "a.py",
            "def is_closed(connection):\n    return connection.fd < 0\n",
        ),
        (
            "z.py",
            "def shutdown(connection):\n    \"\"\"Close connection.\"\"\"\n    connection.fd = -1\n",
        ),
    ]);
    assert_eq!(
        ids(&act.find("close connection", "preview"))[0],
        "z.py:shutdown"
    );
}

#[test]
fn full_symbol_ids_with_spaces_stay_first_and_exact() {
    // 1. Spaced file path (`my app.py:load_config` alongside `app.py:load_config(app)` whose
    // parameter matches `app`, so dropping `!exact_full_id` would wrongly promote `app.py`).
    let mut spaced = Repo::new(&[
        ("my app.py", "def load_config():\n    return read()\n"),
        ("app.py", "def load_config(app):\n    return app\n"),
    ]);
    for detail in ["fold", "preview", "full"] {
        let res = spaced.find("my app.py:load_config", detail);
        assert_eq!(res["status"], "ok", "{detail} {res}");
        assert_eq!(ids(&res)[0], "my app.py:load_config", "{detail} {res}");
        assert!(
            res["matches"][0].get("match_kind").is_none(),
            "proven spaced full ID must stay unmarked: {detail} {res}"
        );
    }

    // 2. Rust trait-impl full ID with ` as `.
    let mut trait_repo = Repo::new(FIXTURE);
    for detail in ["fold", "preview", "full"] {
        let res = trait_repo.find("src/engine.rs:Pool as Store::open_store", detail);
        assert_eq!(res["status"], "ok", "{detail} {res}");
        assert_eq!(
            ids(&res)[0],
            "src/engine.rs:Pool as Store::open_store",
            "{detail} {res}"
        );
        assert!(
            res["matches"][0].get("match_kind").is_none(),
            "exact trait-impl ID must stay unmarked: {detail} {res}"
        );
    }
}

#[test]
fn production_over_test_preference_decides_header_body_relaxed_and_pools() {
    // 1. Header sort & enlarged header pool: `'a' < 'b' < 't' < 'z'`.
    let mut hdr = Repo::new(&[
        ("tests/a_chart.py", "def render_chart():\n    pass\n"),
        ("tests/b_chart.py", "def render_chart():\n    pass\n"),
        ("z/chart.py", "def render_chart():\n    return draw()\n"),
    ]);
    for detail in ["fold", "preview", "full"] {
        let res = hdr.find_limit("render_chart", detail, 1);
        assert_eq!(res["status"], "ok", "{detail} {res}");
        assert_eq!(ids(&res)[0], "z/chart.py:render_chart", "{detail} {res}");
        assert_eq!(res["matches"][0]["match_kind"], "relaxed", "{detail} {res}");
    }

    // 2. `n.is_test` node flag in a non-test path (`src/a.rs` vs `src/z.rs`).
    let mut node_flag = Repo::new(&[
        ("src/a.rs", "#[test]\nfn alpha_calc() {}\n"),
        ("src/z.rs", "pub fn alpha_calc() -> u32 { 1 }\n"),
    ]);
    let nf = node_flag.find("alpha_calc", "preview");
    assert_eq!(nf["status"], "ok", "{nf}");
    assert_eq!(ids(&nf)[0], "src/z.rs:alpha_calc", "{nf}");

    // 3. Body sort & enlarged body pool (`'t' < 'z'`).
    let mut body = Repo::new(&[
        (
            "tests/a_body.py",
            "def helper_a():\n    return body_pool_sentinel()\n",
        ),
        (
            "tests/b_body.py",
            "def helper_b():\n    return body_pool_sentinel()\n",
        ),
        (
            "z/real.py",
            "def helper_z():\n    return body_pool_sentinel()\n",
        ),
    ]);
    let b = body.find_limit("body_pool_sentinel", "preview", 1);
    assert_eq!(b["status"], "ok", "{b}");
    assert_eq!(ids(&b)[0], "z/real.py:helper_z", "{b}");
    assert_eq!(b["matches"][0]["match_kind"], "body", "{b}");

    // 4. Relaxed OR sort (`'t' < 'z'`, no name-word match because `gamma` is in body only).
    let mut rel = Repo::new(&[
        (
            "tests/a_rel.py",
            "def alpha_task(ledger):\n    return sync_gamma(ledger)\n",
        ),
        (
            "z/rel.py",
            "def zeta_task(ledger):\n    return sync_gamma(ledger)\n",
        ),
    ]);
    let rl = rel.find("ledger gamma extra", "preview");
    assert_eq!(rl["status"], "ok", "{rl}");
    assert_eq!(ids(&rl)[0], "z/rel.py:zeta_task", "{rl}");
    assert_eq!(rl["matches"][0]["match_kind"], "relaxed", "{rl}");

    // 5. Explicit test intent does NOT demote test code behind `z/prod.py`.
    let mut explicit = Repo::new(&[
        ("tests/alpha.py", "def run_test_budget():\n    return 1\n"),
        ("z/prod.py", "def run_test_budget():\n    return 2\n"),
    ]);
    let ex = explicit.find("run_test_budget", "preview");
    assert_eq!(ex["status"], "ok", "{ex}");
    assert_eq!(ids(&ex)[0], "tests/alpha.py:run_test_budget", "{ex}");

    // 6. Exact full ID of a test symbol stays rank 1 and exact.
    let exact_test = hdr.find("tests/a_chart.py:render_chart", "preview");
    assert_eq!(exact_test["status"], "ok", "{exact_test}");
    assert_eq!(
        ids(&exact_test)[0],
        "tests/a_chart.py:render_chart",
        "{exact_test}"
    );
    assert!(
        exact_test["matches"][0].get("match_kind").is_none(),
        "{exact_test}"
    );
}

#[test]
fn name_word_tie_breakers_and_splitting_rules_each_decide_winners() {
    // 1. Test penalty inside `rank_by_name_words` on empty FTS result (`'t' < 'z'`).
    let mut t_rank = Repo::new(&[
        ("tests/a.py", "def load_yaml_cfg():\n    return 1\n"),
        ("z/b.py", "def load_yaml_cfg():\n    return 2\n"),
    ]);
    assert_eq!(
        ids(&t_rank.find("load yaml cfg", "preview"))[0],
        "z/b.py:load_yaml_cfg"
    );

    // 2. Path corroboration orders candidates that ALREADY qualify via code (`'a' < 'z'`).
    let mut stem = Repo::new(&[
        (
            "src/a_other.rs",
            "pub fn reconcile_entry(ledger: &mut u32) -> u32 { *ledger }\n",
        ),
        (
            "src/z_ledger.rs",
            "pub fn reconcile_entry(ledger: &mut u32) -> u32 { *ledger }\n",
        ),
    ]);
    assert_eq!(
        ids(&stem.find("reconcile entry ledger", "preview"))[0],
        "src/z_ledger.rs:reconcile_entry"
    );

    // 2b. IdentSig > ExecCode tier ordering when code_cov is tied (`'a' < 'z'`).
    let mut tier_ord = Repo::new(&[
        (
            "src/a.rs",
            "pub fn parse_task(raw: &str) -> usize { config(raw) }\n",
        ),
        (
            "src/z.rs",
            "pub fn parse(config: &str) -> usize { config.len() }\n",
        ),
    ]);
    assert_eq!(
        ids(&tier_ord.find("parse config", "preview"))[0],
        "src/z.rs:parse"
    );

    // 3. Fewer unrequested extra name pieces (`z.rs:parse_config` beats `a.rs:parse_config_extra`).
    let mut extra = Repo::new(&[
        (
            "src/a.rs",
            "pub fn parse_config_extended_extra() -> u32 { 1 }\n",
        ),
        ("src/z.rs", "pub fn parse_config() -> u32 { 2 }\n"),
    ]);
    assert_eq!(
        ids(&extra.find("parse config", "preview"))[0],
        "src/z.rs:parse_config"
    );

    // 4. Higher name coverage beats signature-assisted coverage when exact_name_word_cov is tied (`'a' < 'z'`).
    let mut name_cov = Repo::new(&[
        (
            "src/a.rs",
            "pub fn parse(config: &str) -> usize { config.len() }\n",
        ),
        (
            "src/z.rs",
            "pub fn parse_configs(raw: &str) -> usize { raw.len() }\n",
        ),
    ]);
    assert_eq!(
        ids(&name_cov.find("parse config", "preview"))[0],
        "src/z.rs:parse_configs"
    );

    // 5. Higher code coverage beats lower coverage when ident_sig_cov is tied (`z.rs` covers `yaml` in body).
    let mut total_cov = Repo::new(&[
        (
            "src/a.rs",
            "pub fn parse_config_doc(extra: &str) -> usize { extra.len() }\n",
        ),
        (
            "src/z.rs",
            "pub fn parse_config_doc(extra: &str) -> usize { yaml(extra) }\n",
        ),
    ]);
    assert_eq!(
        ids(&total_cov.find("parse config doc yaml extra", "preview"))[0],
        "src/z.rs:parse_config_doc"
    );

    // 6. Meta-word filtering lets `load_config_file` reach 3/3 on a query containing `helper`
    // and outrank a body-AND decoy that mentions every word literally.
    let mut meta = Repo::new(&[
        (
            "src/a_notes.rs",
            "pub fn a_notes() -> &'static str { \"helper load config file\" }\n",
        ),
        (
            "src/z_cfg.rs",
            "pub fn load_config_file(path: &str) -> String { path.to_owned() }\n",
        ),
    ]);
    assert_eq!(
        ids(&meta.find("helper load config file", "preview"))[0],
        "src/z_cfg.rs:load_config_file"
    );

    // 7. Digit splitting (`parse_sha256` matches `parse sha 256` over `parse_sha`).
    let mut digit = Repo::new(&[
        ("src/a.rs", "pub fn parse_sha() -> u32 { 1 }\n"),
        ("src/z.rs", "pub fn parse_sha256() -> u32 { 2 }\n"),
    ]);
    assert_eq!(
        ids(&digit.find("parse sha 256", "preview"))[0],
        "src/z.rs:parse_sha256"
    );

    // 8. Consistent prefix match on unmatched concept beats preexisting FTS status & lexical ID (PR #12 H5).
    // `parse_tsp_header` has param `header` (giving it an existing FTS hit) and `'a' < 'z'`,
    // yet `parse_coord_header` wins `"parse coordinate header"` via `coord` -> `coordinate`.
    let mut prefix = Repo::new(&[
        (
            "src/a_parser.rs",
            "pub fn parse_tsp_header(header: &str) -> bool { header.contains(':') }\n",
        ),
        (
            "src/z_parser.rs",
            "pub fn parse_coord_header(line: &str) -> bool { line.contains(\"NODE_COORD_SECTION\") }\n",
        ),
    ]);
    assert_eq!(
        ids(&prefix.find("parse coordinate header", "preview"))[0],
        "src/z_parser.rs:parse_coord_header"
    );
    assert_eq!(
        ids(&prefix.find("parse tsp header", "preview"))[0],
        "src/a_parser.rs:parse_tsp_header"
    );

    // 9. Exact predicate wording (`is_closed` over `close` and over `has_closed`, PR #12 H6).
    let mut pred = Repo::new(&[(
        "src/connection.py",
        "class EmscriptenHTTPConnection:\n    def close(self):\n        self._closed = True\n\n    def is_closed(self):\n        return self._closed\n",
    )]);
    assert_eq!(
        ids(&pred.find(
            "method on emscripten http connection to is closed",
            "preview"
        ))[0],
        "src/connection.py:EmscriptenHTTPConnection::is_closed"
    );
    assert_eq!(
        ids(&pred.find("method on emscripten http connection to close", "preview"))[0],
        "src/connection.py:EmscriptenHTTPConnection::close"
    );
    // Isolated exact_predicate_match tie-breaker (both non-opposite predicates, identical extra=1, `'a' < 'z'`).
    let mut pred_tie = Repo::new(&[
        ("a.py", "def has_closed(conn):\n    return conn.flag\n"),
        ("z.py", "def is_closed_now(conn):\n    return conn.flag\n"),
    ]);
    assert_eq!(
        ids(&pred_tie.find("conn is closed", "preview"))[0],
        "z.py:is_closed_now"
    );

    // 10. Requested kind affinity (`StaticFile` type vs `static_files` module, PR #12 H6).
    let mut kind_aff = Repo::new(&[
        ("src/a_mod.rs", "pub mod static_files {}\n"),
        ("src/z_static_files.rs", "pub enum StaticFile { Css, Js }\n"),
        (
            "src/notes.rs",
            "pub fn check(static_ok: bool, file: &str) -> bool { static_ok && !file.is_empty() }\n",
        ),
    ]);
    assert_eq!(
        ids(&kind_aff.find("where is the static file type defined", "preview"))[0],
        "src/z_static_files.rs:StaticFile"
    );
    // Reversed path order (`a_type.rs` < `z_mod.rs`) with full 2/2 coverage on both candidates
    // isolates `kind_mismatch` in `CandidateRankKey::cmp` over exact word and lexical ID.
    let mut kind_rev = Repo::new(&[
        ("src/a_type.rs", "pub enum StaticFile { Css, Js }\n"),
        ("src/z_mod.rs", "pub mod static_files {}\n"),
    ]);
    assert_eq!(
        ids(&kind_rev.find("static file module", "preview"))[0],
        "src/z_mod.rs:static_files"
    );

    // 10b. Isolated exact word tie-breaker (identical path/code/name/extra, `'a' < 'z'`).
    let mut exact_word = Repo::new(&[
        ("src/a.rs", "pub fn save_files() -> u32 { 1 }\n"),
        ("src/z.rs", "pub fn save_file() -> u32 { 2 }\n"),
    ]);
    assert_eq!(
        ids(&exact_word.find("save file", "preview"))[0],
        "src/z.rs:save_file"
    );

    // 11. Deterministic lexical ID tie-break with REVERSED insertion order so removal bites (PR #12 M1).
    let mut lex = Repo::new(&[("z.py", "def build_index():\n    return 2\n")]);
    assert_eq!(lex.1.run("index", &json!({})).unwrap()["status"], "ok");
    fs::write(
        lex.0.path().join("a.py"),
        "def build_index():\n    return 1\n",
    )
    .unwrap();
    assert_eq!(
        ids(&lex.find("build index", "preview"))[0],
        "a.py:build_index"
    );
}

#[test]
fn off_topic_queries_still_abstain_with_name_ranking() {
    let mut r = Repo::new(FIXTURE);
    for q in [
        "reconcile quarterly brokerage dividends across margin accounts",
        "grout a ceramic kitchen tile backsplash with waterproof mortar",
        "choreograph a gymnastics vault landing routine for finals",
    ] {
        let res = r.find(q, "preview");
        assert_eq!(res["status"], "not_found", "{q} {res}");
        assert_eq!(res["do_not_infer"], true, "{q} {res}");
    }
}

#[test]
fn rust_struct_field_comments_do_not_outrank_getter() {
    // High 1 (PR 12 rayon shape): field comment `/// The number of threads...` on
    // ThreadPoolBuilder must not supply IdentSig credit for `number` and displace
    // ThreadPool::current_num_threads.
    let mut r = Repo::new(&[
        (
            "src/lib.rs",
            r#"
pub struct ThreadPoolBuilder {
    /// The number of threads in the thread pool.
    num_threads: usize,
    /// The thread we're building from will also be part of the pool.
    use_current_thread: bool,
    stack_size: Option<usize>,
}
"#,
        ),
        (
            "src/thread_pool/mod.rs",
            r#"
pub struct ThreadPool;
impl ThreadPool {
    /// Returns the current number of threads in the pool.
    pub fn current_num_threads(&self) -> usize {
        4
    }
}
"#,
        ),
    ]);
    let res = r.find("current number of threads", "preview");
    assert_eq!(res["status"], "ok", "{res}");
    assert_eq!(
        ids(&res)[0],
        "src/thread_pool/mod.rs:ThreadPool::current_num_threads",
        "{res}"
    );
    // Positive control: real field names after stripped field comments remain searchable
    // (`builder` alone is 1/3; preserving `stack_size` after `///` comments reaches 3/3).
    let field_hit = r.find("builder stack size", "preview");
    assert_eq!(field_hit["status"], "ok", "{field_hit}");
    assert_eq!(
        ids(&field_hit)[0],
        "src/lib.rs:ThreadPoolBuilder",
        "{field_hit}"
    );
}

#[test]
fn defining_routine_outranks_caller_that_only_uses_it() {
    // High 7 witness 1 (Rich shape): Console::is_dumb_terminal must rank ahead of
    // Console::_detect_color_system, both when the definition has a matching docstring
    // (`body` AND hit) and when neither has a docstring (relaxed ranking).
    let rich_with_doc = r#"
class Console:
    def _detect_color_system(self):
        """Detect color system from env vars."""
        if not self.is_terminal or self.is_dumb_terminal:
            return None
        return "standard"

    @property
    def is_dumb_terminal(self):
        """Detect dumb terminal."""
        term = self._environ.get("TERM", "")
        return self.is_terminal and term in ("dumb", "unknown")
"#;
    let mut rich_doc = Repo::new(&[("rich/console.py", rich_with_doc)]);
    let res_doc = rich_doc.find("detect dumb terminal", "preview");
    assert_eq!(res_doc["status"], "ok", "{res_doc}");
    assert_eq!(
        ids(&res_doc)[0],
        "rich/console.py:Console::is_dumb_terminal",
        "{res_doc}"
    );

    let rich_no_doc = r#"
class Console:
    def _detect_color_system(self):
        if not self.is_terminal or self.is_dumb_terminal:
            return None
        return "standard"

    @property
    def is_dumb_terminal(self):
        term = self._environ.get("TERM", "")
        return self.is_terminal and term in ("dumb", "unknown")
"#;
    let mut rich_plain = Repo::new(&[("rich/console.py", rich_no_doc)]);
    let res_plain = rich_plain.find("detect dumb terminal", "preview");
    assert_eq!(res_plain["status"], "ok", "{res_plain}");
    assert_eq!(
        ids(&res_plain)[0],
        "rich/console.py:Console::is_dumb_terminal",
        "{res_plain}"
    );

    // High 7 witness 2 (Leyline shape): expand_use_tree must rank ahead of its caller
    // parse_rust_use_declaration even though the caller also has a local `paths` variable.
    let graph_rs = r#"
pub fn parse_rust_use_declaration(raw: &str) -> Vec<Vec<String>> {
    let mut paths = Vec::new();
    expand_use_tree(raw, &mut paths);
    paths
}

pub fn expand_use_tree(root_tree: &str, out: &mut Vec<Vec<String>>) {
    let cleaned = clean_rust_segment(root_tree);
    out.push(vec![cleaned.to_owned()]);
}

fn clean_rust_segment(seg: &str) -> &str {
    seg.trim()
}
"#;
    let mut ley = Repo::new(&[("src/graph.rs", graph_rs)]);
    let res_ley = ley.find("expand a nested rust use tree into flat paths", "preview");
    assert_eq!(res_ley["status"], "ok", "{res_ley}");
    assert_eq!(
        ids(&res_ley)[0],
        "src/graph.rs:expand_use_tree",
        "{res_ley}"
    );

    // Cross-file CALLS-edge discounting (1-concept callee name with stronger IdentSig):
    // `a_caller.rs:handle` reaches 4/4 only by calling `z_helper.rs:verify`; the `CALLS` edge
    // discounts `verify`, tying at 3/4 so `verify` (`ident_sig_cov = 3 > 2`) wins.
    let mut cross = Repo::new(&[
        (
            "src/a_caller.rs",
            "use crate::z_helper::verify;\npub fn handle(schema: &str) -> bool { let rule = schema; verify(schema, rule) }\n",
        ),
        (
            "src/z_helper.rs",
            "pub fn verify(schema: &str, rule: &str) -> bool { !schema.is_empty() && !rule.is_empty() }\n",
        ),
    ]);
    let res_cross = cross.find("handle verify schema rule", "preview");
    assert_eq!(res_cross["status"], "ok", "{res_cross}");
    assert_eq!(ids(&res_cross)[0], "src/z_helper.rs:verify", "{res_cross}");

    // Positive control: calling a weaker qualifying helper (`read_file`, 1 name concept, 2/3 code)
    // must NOT discount a stronger caller (`z_cfg.rs:load_config`, 2 name concepts, 3/3 code)
    // below an earlier rival (`a_cfg.rs:load_config`, 2/3 code).
    let mut pos = Repo::new(&[
        (
            "src/a_cfg.rs",
            "pub fn load_config(data: &str) -> String { data.to_owned() }\n",
        ),
        (
            "src/z_cfg.rs",
            "pub fn load_config(data: &str) -> String { read_file(data) }\npub fn read_file(config: &str) -> String { config.to_owned() }\n",
        ),
    ]);
    let res_pos = pos.find("load config file", "preview");
    assert_eq!(res_pos["status"], "ok", "{res_pos}");
    assert_eq!(ids(&res_pos)[0], "src/z_cfg.rs:load_config", "{res_pos}");

    // Empty-recovery prefix match must still enforce code-backed polarity action (`disable`):
    // a 4-char prefix (`disa`) in an unrelated identifier must not recover a consumer.
    let mut prefix_neg = Repo::new(&[(
        "src/retry.rs",
        "pub fn disa_retry_budget() -> bool { true }\n",
    )]);
    let miss = prefix_neg.find("disable retry budget", "preview");
    assert_eq!(miss["status"], "not_found", "{miss}");
    assert_eq!(miss["do_not_infer"], true, "{miss}");
}
