use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};
#[test]
fn stdio_contract() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("demo.py"),
        "def f(): pass\ndef test_x(): f()",
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .arg("--root")
        .arg(dir.path())
        .arg("--db")
        .arg(dir.path().join("db"))
        .args(["mcp", "--verify-only"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut send = |id: u32, method: &str, params: Value| {
        writeln!(
            input,
            "{}",
            json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
        )
        .unwrap();
    };
    send(1, "initialize", json!({"protocolVersion":"2025-06-18"}));
    send(2, "tools/list", json!({}));
    for (ix, (name, args)) in [
        ("leyline_find", json!({"task_id":"t","query":"f"})),
        (
            "leyline_read",
            json!({"task_id":"t","symbol_id":"demo.py:f"}),
        ),
        (
            "leyline_deps",
            json!({"task_id":"t","symbol_id":"demo.py:f","edge_kinds":["TESTS"]}),
        ),
        (
            "leyline_claim_check",
            json!({"task_id":"t","action":"verify","claims":[{"claim_id":"x"}]}),
        ),
        (
            "leyline_claim_check",
            json!({"task_id":"t","action":"anchor","claims":[]}),
        ),
        ("leyline_index", json!({"task_id":"t"})),
    ]
    .into_iter()
    .enumerate()
    {
        send(
            3 + ix as u32,
            "tools/call",
            json!({"name":name,"arguments":args}),
        );
    }
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let results: Vec<_> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str::<Value>(s).unwrap()["result"].clone())
        .collect();
    assert_eq!(results[1]["tools"].as_array().unwrap().len(), 4);
    for result in &results[2..6] {
        assert_eq!(result["_meta"]["task_id"], "t", "{result}");
    }
    assert_eq!(results[3]["structuredContent"]["source"], "def f(): pass");
    assert_eq!(results[4]["structuredContent"]["edges"][0]["kind"], "TESTS");
    assert_eq!(results[5]["structuredContent"]["status"], "stale_detected");
    assert_eq!(results[6]["isError"], true);
    assert_eq!(results[7]["isError"], true);
}

#[test]
fn marain_stdio_and_cli() {
    use std::io::{BufRead, BufReader};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lib.rs");
    std::fs::write(&path, "use std::fs;\nfn f(){ g(); }\nfn g(){}").unwrap();
    let cli = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_leyline"));
        cmd.arg("--root")
            .arg(dir.path())
            .arg("--db")
            .arg(dir.path().join("db"));
        cmd
    };
    let default = cli().args(["read", "lib.rs:f"]).output().unwrap();
    let baseline: Value = serde_json::from_slice(&default.stdout).unwrap();
    let sig = &baseline["signature_hash"].as_str().unwrap()[..8];
    let body = &baseline["body_hash"].as_str().unwrap()[..8];
    for (tool, key) in [("read", "lib.rs:f"), ("deps", "lib.rs:f"), ("find", "f")] {
        for format in ["json", "marain"] {
            let response = cli()
                .args([tool, key, "--format", format])
                .output()
                .unwrap();
            assert!(response.status.success());
            if format == "json" {
                let v: Value = serde_json::from_slice(&response.stdout).unwrap();
                assert_eq!(v["status"], "ok");
            } else {
                assert!(response.stdout.starts_with(b"@ok task=cli "));
            }
        }
    }
    let mut child = cli()
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut id = 0;
    let mut call = |name: &str, mut args: Value| {
        id += 1;
        args["task_id"] = json!("m");
        let request = json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":format!("leyline_{name}"),"arguments":args}});
        writeln!(input, "{request}").unwrap();
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        serde_json::from_str::<Value>(&line).unwrap()["result"].clone()
    };
    let text = |v: &Value| v["content"][0]["text"].as_str().unwrap().to_owned();
    let fold = call(
        "find",
        json!({"format":"marain","detail":"fold","query":"lib.rs:f","limit":1}),
    );
    assert!(text(&fold).ends_with(&format!("lib.rs:f [function L2-2] sig={sig} body={body}")));
    assert_eq!(
        fold["structuredContent"]["matches"][0],
        json!({"symbol_id":"lib.rs:f","start_line":2,"end_line":2})
    );
    let full = call(
        "find",
        json!({"query":"lib.rs:f","detail":"full","limit":1}),
    );
    assert!(
        text(&full).ends_with(" :: fn f()\n@src 14\nfn f(){ g(); }"),
        "{}",
        text(&full)
    );
    let deps = call(
        "deps",
        json!({"format":"marain","symbol_id":"lib.rs:f","edge_kinds":["CALLS"]}),
    );
    assert!(
        text(&deps).ends_with("@ lib.rs:f\n  heuristic out CALLS 1 sites=1\n    lib.rs:g"),
        "{}",
        text(&deps)
    );
    let deps_v03 = call(
        "deps",
        json!({"format":"marain-v03","symbol_id":"lib.rs:f","edge_kinds":["CALLS"],"ego":true}),
    );
    assert!(text(&deps_v03).starts_with("@ok/0.3 task=m "));
    assert!(text(&deps_v03).contains(" act=ASSERT dur=durable\n@ego focus=lib.rs:f "));
    assert!(text(&deps_v03).contains("  current-attention lib.rs:g "));
    let read = call(
        "read",
        json!({"format":"marain","symbol_id":"lib.rs:f","include_imports":true}),
    );
    assert!(text(&read).contains("\n@sym lib.rs:f "));
    assert!(
        text(&read).ends_with("@imports 1\n  use std::fs;\n@src 14\nfn f(){ g(); }"),
        "{}",
        text(&read)
    );
    // Track D3: every MCP marain/marain-v03 response must decode cleanly via marain::decode
    for wire in [
        text(&fold),
        text(&full),
        text(&deps),
        text(&deps_v03),
        text(&read),
    ] {
        leyline_core::marain_codec::decode(&wire)
            .unwrap_or_else(|e| panic!("marain::decode failed: {e}\nwire:\n{wire}"));
    }
    let json_read = call(
        "read",
        json!({"format":"json","symbol_id":"lib.rs:f","include_imports":true}),
    );
    assert_eq!(json_read["_meta"]["loop_signal"]["repeated_exact"], true);
    assert_eq!(
        serde_json::from_str::<Value>(&text(&json_read)).unwrap(),
        json_read["structuredContent"]
    );
    let missing = call("find", json!({"query":"absent","format":"marain"}));
    assert!(
        text(&missing).ends_with("@not_found do_not_infer=true query=absent"),
        "{}",
        text(&missing)
    );
    leyline_core::marain_codec::decode(&text(&missing)).unwrap();
    assert_eq!(
        call("read", json!({"symbol_id":"lib.rs:f","format":"yaml"}))["isError"],
        true
    );
    let claims = json!({"action":"verify","claims":[{"claim_id":"c"}]});
    let trace = call("claim_check", claims.clone());
    assert_eq!(
        serde_json::from_str::<Value>(&text(&trace)).unwrap()["format"],
        "scry-trace/1"
    );
    let mut invalid = claims;
    invalid["format"] = json!("marain");
    assert_eq!(call("claim_check", invalid)["isError"], true);
    std::fs::write(path, "fn f(){").unwrap();
    let dirty = call("read", json!({"symbol_id":"lib.rs:f","format":"marain"}));
    assert!(text(&dirty).ends_with(&format!("@quarantined sym=lib.rs:f sig={sig} body={body}")));
    assert_eq!(
        dirty["structuredContent"]["body_hash"],
        baseline["body_hash"]
    );
    drop(input);
    assert!(child.wait().unwrap().success());
}

#[test]
fn body_fts_cli_and_mcp_formats() {
    use std::io::{BufRead, BufReader};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("alloc.rs");
    std::fs::write(
        &path,
        "fn grow(cap: usize) -> usize { cap.next_power_of_two() }\nfn next_power_of_two() -> usize { 1 }\nfn compute() -> usize { secret_body_helper() }\n",
    )
    .unwrap();
    let cli = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_leyline"));
        cmd.arg("--root")
            .arg(dir.path())
            .arg("--db")
            .arg(dir.path().join("db"));
        cmd
    };

    // CLI JSON & Marain for body-only token query.
    let json_out = cli()
        .args(["find", "secret_body_helper", "--format", "json"])
        .output()
        .unwrap();
    assert!(json_out.status.success());
    let v: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(v["status"], "ok");
    assert_eq!(v["matches"][0]["symbol_id"], "alloc.rs:compute");
    assert_eq!(v["matches"][0]["match_kind"], "body");

    let marain_out = cli()
        .args(["find", "secret_body_helper", "--format", "marain"])
        .output()
        .unwrap();
    assert!(marain_out.status.success());
    let marain_text = String::from_utf8(marain_out.stdout).unwrap();
    assert!(marain_text.starts_with("@ok task=cli "), "{marain_text}");
    assert!(
        marain_text.contains("alloc.rs:compute [function L3-3]")
            && marain_text.contains(" match=body :: fn compute() -> usize"),
        "{marain_text}"
    );

    // MCP stdio: header outranks body, body-only query works in Marain & JSON, and incremental edit refreshes.
    let mut child = cli()
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut id = 0;
    let mut call = |args: Value| {
        id += 1;
        let mut a = args;
        a["task_id"] = json!("body-test");
        let request = json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":"leyline_find","arguments":a}});
        writeln!(input, "{request}").unwrap();
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        serde_json::from_str::<Value>(&line).unwrap()["result"].clone()
    };

    let ranked = call(json!({"query":"next_power_of_two","format":"marain"}));
    let ranked_text = ranked["content"][0]["text"].as_str().unwrap();
    let lines: Vec<_> = ranked_text.lines().collect();
    assert_eq!(lines.len(), 3, "{ranked_text}");
    assert!(lines[1].starts_with("alloc.rs:next_power_of_two "));
    assert!(!lines[1].contains("match=body"));
    assert!(lines[2].starts_with("alloc.rs:grow "));
    assert!(lines[2].contains("match=body"));

    std::fs::write(
        &path,
        "fn grow(cap: usize) -> usize { cap.next_power_of_two() }\nfn next_power_of_two() -> usize { 1 }\nfn compute() -> usize { fresh_body_helper() }\n",
    )
    .unwrap();
    let stale = call(json!({"query":"secret_body_helper","format":"marain"}));
    assert!(
        stale["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("@not_found")
    );
    let fresh = call(json!({"query":"fresh_body_helper","format":"json"}));
    assert_eq!(
        fresh["structuredContent"]["matches"][0]["symbol_id"],
        "alloc.rs:compute"
    );
    assert_eq!(
        fresh["structuredContent"]["matches"][0]["match_kind"],
        "body"
    );

    drop(input);
    assert!(child.wait().unwrap().success());
}

#[test]
fn d3_cli_version_flag() {
    for flag in ["--version", "-V"] {
        let out = Command::new(env!("CARGO_BIN_EXE_leyline"))
            .arg(flag)
            .output()
            .unwrap();
        assert!(out.status.success(), "{flag} failed: {:?}", out.status);
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(
            stdout.contains(env!("CARGO_PKG_VERSION")),
            "{flag} stdout `{stdout}` missing version {}",
            env!("CARGO_PKG_VERSION")
        );
    }
}

#[test]
fn d3_wal_rebuild_diagnostic_and_fail_closed_claim_check() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("lib.rs"), "pub fn verify() -> bool { true }\n").unwrap();
    let db = dir.path().join("cache.sqlite");
    let canonical = repo.canonicalize().unwrap();

    // Seed a valid DB first, anchor a claim, then bump user_version to simulate schema mismatch.
    let read_out = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .arg("--root")
        .arg(&repo)
        .arg("--db")
        .arg(&db)
        .args(["read", "lib.rs:verify"])
        .output()
        .unwrap();
    assert!(read_out.status.success());
    let read_json: Value = serde_json::from_slice(&read_out.stdout).unwrap();
    let anchor_claims = json!([{
        "claim_id": "c1",
        "symbol_id": "lib.rs:verify",
        "tier": "impl",
        "expected_sig_hash": read_json["signature_hash"],
        "expected_body_hash": read_json["body_hash"]
    }]);
    let anchor_out = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .arg("--root")
        .arg(&repo)
        .arg("--db")
        .arg(&db)
        .args([
            "claim-check",
            "--action",
            "anchor",
            "--claims",
            &anchor_claims.to_string(),
        ])
        .output()
        .unwrap();
    assert!(anchor_out.status.success());

    // Corrupt user_version to 99 (unsupported schema version) while preserving project root.
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch("PRAGMA user_version=99;").unwrap();
        let stored: String = conn
            .query_row("SELECT root FROM project", [], |r| r.get(0))
            .unwrap();
        assert_eq!(std::path::Path::new(&stored), canonical.as_path());
    }

    // 1. Opening via `find` auto-rebuilds cleanly and emits explicit rebuild diagnostic on stderr.
    let find_out = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .arg("--root")
        .arg(&repo)
        .arg("--db")
        .arg(&db)
        .args(["find", "verify", "--format", "marain"])
        .output()
        .unwrap();
    assert!(
        find_out.status.success(),
        "find failed after schema mismatch: {}",
        String::from_utf8_lossy(&find_out.stderr)
    );
    let stderr = String::from_utf8_lossy(&find_out.stderr);
    assert!(
        stderr.contains("schema version mismatch") && stderr.contains("rebuilding cache"),
        "expected rebuild diagnostic on stderr, got: {stderr}"
    );
    let find_wire = String::from_utf8(find_out.stdout).unwrap();
    leyline_core::marain_codec::decode(find_wire.trim_end()).unwrap();

    // 2. Subsequent `claim-check --action verify` MUST fail closed with exit code 5 (never TRUE).
    let verify_out = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .arg("--root")
        .arg(&repo)
        .arg("--db")
        .arg(&db)
        .args([
            "claim-check",
            "--action",
            "verify",
            "--claims",
            r#"[{"claim_id":"c1"}]"#,
        ])
        .output()
        .unwrap();
    assert_eq!(
        verify_out.status.code(),
        Some(5),
        "claim-check must fail closed with exit 5 after rebuild; stdout={}",
        String::from_utf8_lossy(&verify_out.stdout)
    );
    let verify_json: Value = serde_json::from_slice(&verify_out.stdout).unwrap();
    assert_eq!(verify_json["status"], "stale_detected");
}

#[test]
fn d3_cli_marain_stdout_roundtrips_through_marain_decode() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("lib.rs"),
        "use std::fmt;\npub fn alpha() -> &'static str { beta(); \"⚙é\" }\npub fn beta() {}\n",
    )
    .unwrap();
    let db = dir.path().join("db");

    for format in ["marain", "marain-v03"] {
        for args in [
            vec!["find", "alpha", "--format", format],
            vec!["find", "alpha", "--detail", "fold", "--format", format],
            vec!["find", "alpha", "--detail", "full", "--format", format],
            vec!["find", "nonexistent_xyz", "--format", format],
            vec![
                "read",
                "lib.rs:alpha",
                "--include-imports",
                "--format",
                format,
            ],
            vec!["deps", "lib.rs:alpha", "--format", format],
        ] {
            let out = Command::new(env!("CARGO_BIN_EXE_leyline"))
                .arg("--root")
                .arg(dir.path())
                .arg("--db")
                .arg(&db)
                .args(&args)
                .output()
                .unwrap();
            assert!(out.status.success(), "args={args:?} failed");
            let stdout = String::from_utf8(out.stdout).unwrap();
            let trimmed = stdout.strip_suffix('\n').unwrap_or(&stdout);
            let frame = leyline_core::marain_codec::decode(trimmed)
                .unwrap_or_else(|e| panic!("args={args:?}: marain::decode failed: {e}\n{trimmed}"));
            let reencoded = leyline_core::marain_codec::try_encode(&frame)
                .unwrap_or_else(|e| panic!("args={args:?}: try_encode failed: {e}"));
            assert_eq!(
                leyline_core::marain_codec::decode(&reencoded).unwrap(),
                frame,
                "args={args:?}: roundtrip mismatch"
            );
        }
    }
}

#[test]
fn graph_check_cli_exit_codes_and_formats() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.py"), "import b\ndef f(): return b.g()\n").unwrap();
    std::fs::write(dir.path().join("b.py"), "def g(): return 1\n").unwrap();

    let cli = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_leyline"));
        cmd.arg("--root")
            .arg(dir.path())
            .arg("--db")
            .arg(dir.path().join("db"));
        cmd
    };

    // Acyclic fixture exits 0 in both JSON and Marain formats.
    let ok_json = cli().args(["graph-check", "--cycles"]).output().unwrap();
    assert_eq!(ok_json.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&ok_json.stdout).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["cycles"], json!([]));

    let ok_marain = cli()
        .args(["graph-check", "--cycles", "--format", "marain"])
        .output()
        .unwrap();
    assert_eq!(ok_marain.status.code(), Some(0));
    let ok_text = String::from_utf8(ok_marain.stdout).unwrap();
    assert!(ok_text.starts_with("@ok task=cli "), "{ok_text}");
    assert!(
        ok_text.contains("@graph_check ok=true cycles=0"),
        "{ok_text}"
    );

    // Introducing a Python circular import fails closed with exit 1.
    std::fs::write(dir.path().join("b.py"), "import a\ndef g(): return a.f()\n").unwrap();
    let fail_json = cli().args(["graph-check", "--cycles"]).output().unwrap();
    assert_eq!(fail_json.status.code(), Some(1));
    let fv: Value = serde_json::from_slice(&fail_json.stdout).unwrap();
    assert_eq!(fv["ok"], false);
    assert_eq!(fv["cycles"][0]["nodes"], json!(["a.py", "b.py", "a.py"]));

    let fail_marain = cli()
        .args(["graph-check", "--cycles", "--format", "marain"])
        .output()
        .unwrap();
    assert_eq!(fail_marain.status.code(), Some(1));
    let fail_text = String::from_utf8(fail_marain.stdout).unwrap();
    assert!(
        fail_text.contains("@graph_check ok=false cycles=1")
            && fail_text.contains("@cycle [python] a.py -> b.py -> a.py"),
        "{fail_text}"
    );

    // A syntax-error (quarantined) file fails closed with exit 1, ok=false, and quarantined_files.
    std::fs::write(dir.path().join("b.py"), "def g(): return 1\n").unwrap();
    std::fs::write(dir.path().join("broken.py"), "def nope(:\n    pass\n").unwrap();
    let q_json = cli().args(["graph-check", "--cycles"]).output().unwrap();
    assert_eq!(q_json.status.code(), Some(1));
    let qv: Value = serde_json::from_slice(&q_json.stdout).unwrap();
    assert_eq!(qv["ok"], false, "{qv}");
    assert_eq!(qv["quarantined_files"], json!(["broken.py"]), "{qv}");

    let q_marain = cli()
        .args(["graph-check", "--cycles", "--format", "marain"])
        .output()
        .unwrap();
    assert_eq!(q_marain.status.code(), Some(1));
    let q_text = String::from_utf8(q_marain.stdout).unwrap();
    assert!(
        q_text.contains("@graph_check ok=false") && q_text.contains("@quarantined_file broken.py"),
        "{q_text}"
    );
}

#[test]
fn tier1_oracle_runner_fails_closed() {
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let script = repo_root.join("scripts/tier1_oracle.py");
    assert!(script.is_file(), "missing {}", script.display());

    let tmp = tempfile::tempdir().unwrap();
    let missing_marain = tmp.path().join("does-not-exist-marain");

    // 1. Missing marain repo fails closed with non-zero exit and ok=false receipt.
    let out = Command::new("python3")
        .arg(&script)
        .arg("--marain-dir")
        .arg(&missing_marain)
        .arg("--leyline-dir")
        .arg(repo_root)
        .arg("--parity-target")
        .arg(repo_root)
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "expected non-zero exit when marain dir is missing"
    );
    let receipt: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(receipt["format"], "leyline-tier1-oracle/1");
    assert_eq!(receipt["ok"], false);
    assert_eq!(receipt["oracles"]["marain_roundtrip"]["ok"], false);

    // 2. Tampered / weakened marain roundtrip oracle (lowered case count) fails closed
    //    specifically on `unexpected roundtrip spec` (with valid preflight & parity target).
    let fake_leyline = tmp.path().join("fake-leyline");
    std::fs::create_dir_all(fake_leyline.join("scripts")).unwrap();
    std::fs::create_dir_all(fake_leyline.join("crates/leyline-core/tests")).unwrap();
    std::fs::write(
        fake_leyline.join("Cargo.toml"),
        "[package]\nname = \"fake-leyline\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(fake_leyline.join("scripts/parity.py"), "").unwrap();
    std::fs::write(
        fake_leyline.join("crates/leyline-core/tests/contract.rs"),
        "",
    )
    .unwrap();

    let fake_marain = tmp.path().join("fake-marain");
    std::fs::create_dir_all(fake_marain.join("tests")).unwrap();
    std::fs::write(
        fake_marain.join("Cargo.toml"),
        "[package]\nname = \"fake-marain\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(
        fake_marain.join("tests/roundtrip.rs"),
        "fn seeded_10000_case_generative_roundtrip() { let _ = Rng::new(0x0213_CAFE_BABE_1337); for case in 0..10 {} }\n",
    )
    .unwrap();
    std::fs::write(fake_marain.join("tests/grammar.rs"), "#[test] fn t() {}\n").unwrap();

    let out_tampered = Command::new("python3")
        .arg(&script)
        .arg("--marain-dir")
        .arg(&fake_marain)
        .arg("--leyline-dir")
        .arg(&fake_leyline)
        .arg("--parity-target")
        .arg(&fake_leyline)
        .output()
        .unwrap();
    assert!(
        !out_tampered.status.success(),
        "expected non-zero exit when roundtrip spec is weakened"
    );
    let receipt2: Value = serde_json::from_slice(&out_tampered.stdout).unwrap();
    assert_eq!(receipt2["ok"], false, "{receipt2}");
    let rt_err = receipt2["oracles"]["marain_roundtrip"]["error"]
        .as_str()
        .unwrap_or("");
    assert!(
        rt_err.contains("unexpected roundtrip spec"),
        "expected unexpected roundtrip spec error, got: {receipt2}"
    );

    // 2b. Comment-spoofed and decoy-function-spoofed roundtrip specs are also rejected.
    for spoofed in [
        "// Rng::new(0x0213_CAFE_BABE_1337) for case in 0..10_000\nfn seeded_10000_case_generative_roundtrip() { let _ = Rng::new(0x0213_CAFE_BABE_1337); for case in 0..1 {} }\n",
        "fn decoy() { let _ = Rng::new(0x0213_CAFE_BABE_1337); for case in 0..10_000 {} }\nfn seeded_10000_case_generative_roundtrip() {}\n",
    ] {
        std::fs::write(fake_marain.join("tests/roundtrip.rs"), spoofed).unwrap();
        let out_spoof = Command::new("python3")
            .arg(&script)
            .arg("--marain-dir")
            .arg(&fake_marain)
            .arg("--leyline-dir")
            .arg(&fake_leyline)
            .arg("--parity-target")
            .arg(&fake_leyline)
            .output()
            .unwrap();
        assert!(!out_spoof.status.success());
        let r: Value = serde_json::from_slice(&out_spoof.stdout).unwrap();
        let err = r["oracles"]["marain_roundtrip"]["error"]
            .as_str()
            .unwrap_or("");
        assert!(
            err.contains("unexpected roundtrip spec"),
            "spoofed spec was not rejected: {r}"
        );
    }

    // 2c. Verify ignored-test parsing and CARGO_TARGET_DIR resolution in tier1_oracle.py & parity.py.
    let py_check = Command::new("python3")
        .env("CARGO_TARGET_DIR", "custom-target")
        .args([
            "-B",
            "-c",
            &format!(
                "import sys; from pathlib import Path; sys.path.insert(0, {:?}); \
                 import tier1_oracle as t, parity as p; \
                 assert t.parse_cargo_test_counts('test result: ok. 1 passed; 0 failed; 2 ignored; 0 measured') == (1, 0, 2, True); \
                 root = Path({:?}); \
                 assert t.resolve_leyline_bin(root) == root / 'custom-target/debug/leyline'; \
                 assert p.resolve_bin() == root / 'custom-target/debug/leyline'",
                repo_root.join("scripts").to_str().unwrap(),
                repo_root.to_str().unwrap(),
            ),
        ])
        .output()
        .unwrap();
    assert!(
        py_check.status.success(),
        "python helper check failed: {}",
        String::from_utf8_lossy(&py_check.stdout)
    );

    // 3. Missing cargo binary (empty PATH) fails closed with non-zero exit and error in receipt.
    let py_exe = String::from_utf8(
        Command::new("python3")
            .args(["-c", "import sys; print(sys.executable, end='')"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let out_no_cargo = Command::new(&py_exe)
        .env("PATH", "")
        .arg(&script)
        .arg("--marain-dir")
        .arg(&fake_marain)
        .arg("--leyline-dir")
        .arg(repo_root)
        .arg("--parity-target")
        .arg(repo_root)
        .output()
        .unwrap();
    assert!(
        !out_no_cargo.status.success(),
        "expected non-zero exit when cargo binary is missing"
    );
    let receipt3: Value = serde_json::from_slice(&out_no_cargo.stdout).unwrap();
    assert_eq!(receipt3["ok"], false);
    assert!(
        receipt3["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e.as_str().unwrap_or("").contains("cargo")),
        "{receipt3}"
    );
}
