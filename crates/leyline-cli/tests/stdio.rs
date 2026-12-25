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
        json!({"symbol_id":"lib.rs:f","start_line":2,"end_line":2,"quarantined":false})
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
        text(&deps).ends_with("@ lib.rs:f\n  ~ -> CALLS 1 sites=1\n    lib.rs:g"),
        "{}",
        text(&deps)
    );
    let deps_v03 = call(
        "deps",
        json!({"format":"marain-v03","symbol_id":"lib.rs:f","edge_kinds":["CALLS"],"ego":true}),
    );
    assert!(text(&deps_v03).starts_with("@ok/0.3 task=m "));
    assert!(text(&deps_v03).contains(" act=ASSERT\n@ego focus=lib.rs:f "));
    assert!(!text(&deps_v03).contains("dur=durable"));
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
    // Decode the whole frame (frames are decoded only whole, never split by line).
    let ranked_frame = leyline_core::marain_codec::decode(ranked_text)
        .unwrap_or_else(|e| panic!("ranked frame must decode: {e}\n{ranked_text}"));
    assert!(ranked_frame.markers.is_empty(), "{ranked_text}");
    let leyline_core::marain_codec::FrameBody::Symbols(syms) = &ranked_frame.body else {
        panic!("expected a symbol list body:\n{ranked_text}");
    };
    assert_eq!(syms.len(), 2, "{ranked_text}");
    assert_eq!(syms[0].file, "alloc.rs");
    assert_eq!(syms[0].symbol.as_deref(), Some("next_power_of_two"));
    assert_ne!(
        syms[0].match_kind,
        Some(leyline_core::marain_codec::MatchKind::Body)
    );
    assert_eq!(syms[1].file, "alloc.rs");
    assert_eq!(syms[1].symbol.as_deref(), Some("grow"));
    assert_eq!(
        syms[1].match_kind,
        Some(leyline_core::marain_codec::MatchKind::Body)
    );

    // MCP without `format` defaults to Marain-1 text; structuredContent stays JSON.
    let default_fmt = call(json!({"query":"next_power_of_two"}));
    let default_text = default_fmt["content"][0]["text"].as_str().unwrap();
    assert!(default_text.starts_with("@1.0 "), "{default_text}");
    let default_frame = leyline_core::marain_codec::decode(default_text).unwrap();
    assert_eq!(default_frame.header.version.as_deref(), Some("1.0"));
    assert_eq!(default_fmt["structuredContent"]["status"], "ok");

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

#[test]
fn wave3_cli_aspect_writ_match_and_help_glosses() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("lib.rs"),
        "pub fn verify_claim(x: u32) -> bool { x > 0 }\n",
    )
    .unwrap();
    let db = dir.path().join("graph.sqlite");
    let writs_path = dir.path().join("writs.json");

    // Verify --help carries Plain Engineering Twin glosses
    let help = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(help.status.success());
    let help_text = String::from_utf8(help.stdout).unwrap();
    assert!(help_text.contains("compact surface digest"), "{help_text}");
    assert!(
        help_text.contains("indexed prior owner ruling"),
        "{help_text}"
    );

    // Run `leyline aspect lib.rs` (compact <=150 B @aspect)
    let aspect_out = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["aspect", "lib.rs"])
        .output()
        .unwrap();
    assert!(aspect_out.status.success());
    let compact = String::from_utf8(aspect_out.stdout)
        .unwrap()
        .trim()
        .to_owned();
    assert!(compact.starts_with("@aspect "));
    assert!(compact.len() <= 150, "got {} B: {compact}", compact.len());
    leyline_core::marain_codec::decode_aspect_line(&compact).unwrap();

    // Run `leyline aspect --format marain-v03 lib.rs` and decode via marain::decode
    let aspect_v03 = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["aspect", "--format", "marain-v03", "lib.rs"])
        .output()
        .unwrap();
    assert!(aspect_v03.status.success());
    let v03_text = String::from_utf8(aspect_v03.stdout)
        .unwrap()
        .trim()
        .to_owned();
    leyline_core::marain_codec::decode(&v03_text).unwrap();

    // Seed a writ with a secret canary and verify `leyline writ-match` redacts and round-trips
    let canary = "sk_live_CLI_CANARY_99887766";
    std::fs::write(
        &writs_path,
        json!({
            "format": "leyline-writs/1",
            "writs": [{
                "writ_id": "w-cli-1",
                "ruling": "emend",
                "aspect_digest": compact,
                "threshold": "lib.rs",
                "rationale_summary": format!("Avoid leaking {canary}"),
                "petition_id": "pet-cli-1",
                "decided_at": "2026-12-13T00:00:00Z"
            }]
        })
        .to_string(),
    )
    .unwrap();

    let wm_json = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["writ-match", "--writs"])
        .arg(&writs_path)
        .arg("lib.rs")
        .output()
        .unwrap();
    assert!(wm_json.status.success());
    let wm_str = String::from_utf8(wm_json.stdout).unwrap();
    assert!(!wm_str.contains(canary));
    let parsed: Value = serde_json::from_str(&wm_str).unwrap();
    assert_eq!(parsed["format"], "leyline-writ-match/1");
    assert_eq!(parsed["matches"][0]["writ"]["writ_id"], "w-cli-1");

    let wm_v03 = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["writ-match", "--format", "marain-v03", "--writs"])
        .arg(&writs_path)
        .arg("lib.rs")
        .output()
        .unwrap();
    assert!(wm_v03.status.success());
    let wm_v03_str = String::from_utf8(wm_v03.stdout).unwrap().trim().to_owned();
    assert!(!wm_v03_str.contains(canary));
    leyline_core::marain_codec::decode(&wm_v03_str).unwrap();
}

#[test]
fn wave3_cli_strain_foil_and_orth_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("db.sqlite");
    let tremors_path = dir.path().join("tremors.json");
    std::fs::write(
        dir.path().join("auth.rs"),
        "pub fn verify_user(ok: bool) -> bool {\n    if !ok {\n        return false;\n    }\n    true\n}\n",
    )
    .unwrap();
    std::fs::write(
        &tremors_path,
        json!({
            "format": "leyline-tremors/1",
            "tremors": [
                {
                    "kind": "mana_near_ceiling",
                    "subject": "auth.rs:verify_user",
                    "value": 0.92,
                    "weight": 1.0,
                    "run_id": "r-1",
                    "observed_at": "2026-12-13T03:00:00Z",
                    "model": "m1",
                    "baseline": 0.10
                }
            ]
        })
        .to_string(),
    )
    .unwrap();

    // 1. leyline strain (JSON + --orth marain-v03)
    let strain_json = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["strain", "--tremors"])
        .arg(&tremors_path)
        .arg("auth.rs:verify_user")
        .output()
        .unwrap();
    assert!(strain_json.status.success());
    let sv: Value = serde_json::from_slice(&strain_json.stdout).unwrap();
    assert_eq!(sv["format"], "leyline-strain/1");
    assert_eq!(sv["trend"], "rising");
    assert!(sv.get("score").is_none());
    let sv_strain = sv["strain"].as_f64().expect("strain float required");
    assert!((0.0..=1.0).contains(&sv_strain));

    let strain_orth = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["--orth", "strain", "--format", "marain-v03", "--tremors"])
        .arg(&tremors_path)
        .arg("auth.rs:verify_user")
        .output()
        .unwrap();
    assert!(strain_orth.status.success());
    let strain_wire = String::from_utf8(strain_orth.stdout)
        .unwrap()
        .trim()
        .to_owned();
    leyline_core::marain_codec::decode_orth(&strain_wire).unwrap();

    // 2. --orth rejects JSON output fail-closed with E_ORTH_VIOLATION (exit 1)
    let bad_orth_json = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["--orth", "strain", "--format", "json", "--tremors"])
        .arg(&tremors_path)
        .arg("auth.rs:verify_user")
        .output()
        .unwrap();
    assert_eq!(bad_orth_json.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&bad_orth_json.stderr).contains("E_ORTH_VIOLATION"),
        "stderr must contain E_ORTH_VIOLATION"
    );

    // 3. leyline orth-check accepts valid orth wire and rejects loose prose / hearsay (exit 1)
    let mut good_child = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["orth-check", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    good_child
        .stdin
        .take()
        .unwrap()
        .write_all(strain_wire.as_bytes())
        .unwrap();
    let good_res = good_child.wait_with_output().unwrap();
    assert!(good_res.status.success());

    let mut bad_child = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["orth-check", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    bad_child
        .stdin
        .take()
        .unwrap()
        .write_all(b"loose prose smuggling attempt")
        .unwrap();
    let bad_res = bad_child.wait_with_output().unwrap();
    assert_eq!(bad_res.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_res.stderr).contains("E_ORTH_VIOLATION"));

    // 4. leyline foil (JSON + --orth marain-v03)
    let foil_json = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["foil", "--count", "4", "auth.rs"])
        .output()
        .unwrap();
    assert!(foil_json.status.success());
    let fv: Value = serde_json::from_slice(&foil_json.stdout).unwrap();
    assert_eq!(fv["format"], "leyline-foil/1");
    assert_eq!(fv["sim"], true);
    assert!(fv["count"].as_u64().unwrap() >= 1);

    let foil_orth = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args([
            "--orth",
            "foil",
            "--format",
            "marain-v03",
            "--count",
            "4",
            "auth.rs",
        ])
        .output()
        .unwrap();
    assert!(foil_orth.status.success());
    let foil_wire = String::from_utf8(foil_orth.stdout)
        .unwrap()
        .trim()
        .to_owned();
    assert!(foil_wire.contains("@foil ") && foil_wire.contains(" sim=true "));
    leyline_core::marain_codec::decode_orth(&foil_wire).unwrap();
}

#[test]
fn wave3_round1_diogenes_and_alcuin_cli_regressions() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("r1.sqlite");
    std::fs::write(
        dir.path().join("lib.rs"),
        "pub fn alpha(ok: bool) -> bool {\n    if !ok {\n        return false;\n    }\n    true\n}\n",
    )
    .unwrap();

    // Diogenes #3 / Bandit Bob Low #2: `leyline --orth aspect lib.rs` promotes default format to marain-v03
    let orth_aspect = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["--orth", "aspect", "lib.rs"])
        .output()
        .unwrap();
    assert!(
        orth_aspect.status.success(),
        "--orth aspect failed: {}",
        String::from_utf8_lossy(&orth_aspect.stderr)
    );
    let orth_wire = String::from_utf8(orth_aspect.stdout)
        .unwrap()
        .trim()
        .to_owned();
    leyline_core::marain_codec::decode_orth(&orth_wire).unwrap();

    // Explicit non-orth format on `--orth aspect --format json` and `--format marain` still fail closed
    for bad_fmt in ["json", "marain"] {
        let bad = Command::new(env!("CARGO_BIN_EXE_leyline"))
            .args(["--root"])
            .arg(dir.path())
            .args(["--db"])
            .arg(&db)
            .args(["--orth", "aspect", "--format", bad_fmt, "lib.rs"])
            .output()
            .unwrap();
        assert_eq!(bad.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&bad.stderr).contains("E_ORTH_VIOLATION"));
    }

    // Diogenes #4: `leyline aspect ../../etc/passwd` fails closed
    let trav = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["aspect", "../../etc/passwd"])
        .output()
        .unwrap();
    assert!(!trav.status.success(), "path traversal must fail closed");

    // Diogenes #5: `leyline foil --count 0` emits 0 foils cleanly
    let foil_zero = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["foil", "--count", "0", "lib.rs:alpha"])
        .output()
        .unwrap();
    assert!(foil_zero.status.success());
    let fz: Value = serde_json::from_slice(&foil_zero.stdout).unwrap();
    assert_eq!(fz["count"], 0);
    assert_eq!(fz["foils"].as_array().unwrap().len(), 0);

    // Bandit Bob Low #3: `leyline foil lib.rs:nonexistent` fails closed instead of mutating alpha
    let foil_missing = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["foil", "--count", "2", "lib.rs:nonexistent"])
        .output()
        .unwrap();
    assert!(
        !foil_missing.status.success(),
        "missing explicit symbol must fail closed"
    );

    // Diogenes R3 #6: `leyline ingest-scry` fails closed on path-traversal endpoints
    let bad_scry = dir.path().join("scry_trav.json");
    std::fs::write(
        &bad_scry,
        json!({
            "co_change_ghost_arches": [
                {"a": "../../etc/passwd", "b": "lib.rs", "co_commits": 5}
            ],
            "focused": {
                "file_co_changes": [
                    {"a": "../../etc/shadow", "b": "lib.rs", "co_commits": 3}
                ]
            }
        })
        .to_string(),
    )
    .unwrap();
    let ingest_trav = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["ingest-scry"])
        .arg(&bad_scry)
        .output()
        .unwrap();
    assert!(
        !ingest_trav.status.success(),
        "ingest-scry must fail closed on path-traversal endpoints"
    );

    // Diogenes R5 #7: `leyline mcp` rejects jsonrpc != "2.0" and missing jsonrpc with -32600
    let mut mcp_child = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["mcp", "--verify-only"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = mcp_child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"1.0\",\"id\":2,\"method\":\"tools/list\"}}"
        )
        .unwrap();
        writeln!(stdin, "{{\"id\":3,\"method\":\"tools/list\"}}").unwrap();
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"ping\"}}"
        )
        .unwrap();
    }
    let mcp_out = mcp_child.wait_with_output().unwrap();
    assert!(mcp_out.status.success());
    let mcp_lines: Vec<Value> = String::from_utf8(mcp_out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(mcp_lines.len(), 3);
    assert_eq!(mcp_lines[0]["id"], 2);
    assert_eq!(mcp_lines[0]["error"]["code"], -32600);
    assert_eq!(mcp_lines[1]["id"], 3);
    assert_eq!(mcp_lines[1]["error"]["code"], -32600);
    assert_eq!(mcp_lines[2]["id"], 4);
    assert_eq!(mcp_lines[2]["result"], json!({}));

    // Whet mutant foil-leyline-7067c7ed: `leyline orth-check <directory>` must fail at the regular-file guard
    let orth_dir = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["orth-check"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(!orth_dir.status.success());
    assert!(
        String::from_utf8_lossy(&orth_dir.stderr).contains("refusing symlink or non-regular file"),
        "expected non-regular file guard error, got: {}",
        String::from_utf8_lossy(&orth_dir.stderr)
    );

    // Whet mutant foil-leyline-7046356c: `leyline aspect lib.rs` uses file target (not stdin),
    // and `leyline aspect -` reads unified diff from stdin.
    let aspect_file = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["aspect", "lib.rs"])
        .output()
        .unwrap();
    assert!(aspect_file.status.success());
    let aspect_file_out = String::from_utf8(aspect_file.stdout).unwrap();
    assert!(
        aspect_file_out.contains("fn:alpha"),
        "aspect lib.rs must emit lib.rs sigils, got: {aspect_file_out}"
    );

    let mut aspect_stdin = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["aspect", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = aspect_stdin.stdin.as_mut().unwrap();
        write!(
            stdin,
            "--- a/lib.rs\n+++ b/lib.rs\n@@ -1,1 +1,1 @@\n-pub fn alpha() -> i32 {{ 1 }}\n+pub fn alpha() -> i32 {{ 2 }}\n"
        )
        .unwrap();
    }
    let aspect_stdin_out = aspect_stdin.wait_with_output().unwrap();
    assert!(aspect_stdin_out.status.success());
    let aspect_stdin_text = String::from_utf8(aspect_stdin_out.stdout).unwrap();
    assert!(
        aspect_stdin_text.contains("fn:alpha"),
        "aspect - must parse unified diff from stdin, got: {aspect_stdin_text}"
    );

    // Diogenes R7 #9: `leyline aspect -` rejects path-traversal headers in unified diff on stdin
    let mut aspect_trav_stdin = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["aspect", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = aspect_trav_stdin.stdin.as_mut().unwrap();
        write!(
            stdin,
            "diff --git a/../../etc/passwd b/../../etc/passwd\n--- a/../../etc/passwd\n+++ b/../../etc/passwd\n@@ -1 +1 @@\n+root:x:0:0\n"
        )
        .unwrap();
    }
    let aspect_trav_out = aspect_trav_stdin.wait_with_output().unwrap();
    assert!(
        !aspect_trav_out.status.success(),
        "aspect - must fail closed on path-traversal diff headers"
    );
}

#[test]
fn bandit_bob_r2_cli_regressions() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("db.sqlite");
    std::fs::write(
        dir.path().join("lib.rs"),
        "pub fn alpha(ok: bool) -> i32 {\n    if ok {\n        1\n    } else {\n        2\n    }\n}\n",
    )
    .unwrap();

    let idx = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .arg("index")
        .output()
        .unwrap();
    assert!(idx.status.success());

    // 1. leyline-wave3-bb-r2-0001: ingest-scry rejects FIFO, symlink, and oversized files;
    //    claim-check --claims - and mcp reject oversized stdin.
    let valid_scry = dir.path().join("scry.json");
    std::fs::write(&valid_scry, r#"{"co_change_ghost_arches":[]}"#).unwrap();

    #[cfg(unix)]
    {
        let fifo = dir.path().join("scry.fifo");
        let mkfifo_status = Command::new("mkfifo").arg(&fifo).status().unwrap();
        assert!(mkfifo_status.success());
        let fifo_out = Command::new(env!("CARGO_BIN_EXE_leyline"))
            .args(["--root"])
            .arg(dir.path())
            .args(["--db"])
            .arg(&db)
            .arg("ingest-scry")
            .arg(&fifo)
            .output()
            .unwrap();
        assert!(!fifo_out.status.success());
        assert!(
            String::from_utf8_lossy(&fifo_out.stderr)
                .contains("refusing symlink or non-regular file"),
            "expected non-regular file guard for FIFO, got: {}",
            String::from_utf8_lossy(&fifo_out.stderr)
        );

        let link = dir.path().join("scry_link.json");
        std::os::unix::fs::symlink(&valid_scry, &link).unwrap();
        let link_out = Command::new(env!("CARGO_BIN_EXE_leyline"))
            .args(["--root"])
            .arg(dir.path())
            .args(["--db"])
            .arg(&db)
            .arg("ingest-scry")
            .arg(&link)
            .output()
            .unwrap();
        assert!(!link_out.status.success());
        assert!(
            String::from_utf8_lossy(&link_out.stderr)
                .contains("refusing symlink or non-regular file"),
            "expected symlink guard for ingest-scry, got: {}",
            String::from_utf8_lossy(&link_out.stderr)
        );
    }

    let oversized_bytes = 4 * 1024 * 1024 + 64;
    let big_scry = dir.path().join("big_scry.json");
    std::fs::write(&big_scry, vec![b' '; oversized_bytes]).unwrap();
    let big_scry_out = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .arg("ingest-scry")
        .arg(&big_scry)
        .output()
        .unwrap();
    assert!(!big_scry_out.status.success());
    assert!(
        String::from_utf8_lossy(&big_scry_out.stderr).contains("exceeds"),
        "expected size cap error for ingest-scry, got: {}",
        String::from_utf8_lossy(&big_scry_out.stderr)
    );

    let mut big_claims = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["claim-check", "--action", "verify", "--claims", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = big_claims.stdin.take().unwrap();
        let _ = stdin.write_all(&vec![b' '; oversized_bytes]);
    }
    let big_claims_out = big_claims.wait_with_output().unwrap();
    assert!(!big_claims_out.status.success());
    assert!(
        String::from_utf8_lossy(&big_claims_out.stderr).contains("exceeds"),
        "expected size cap error for claim-check stdin, got: {}",
        String::from_utf8_lossy(&big_claims_out.stderr)
    );

    let mut big_mcp = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["mcp", "--verify-only"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = big_mcp.stdin.take().unwrap();
        let mut payload = vec![b'a'; oversized_bytes];
        payload.push(b'\n');
        payload.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n");
        let _ = stdin.write_all(&payload);
    }
    let big_mcp_out = big_mcp.wait_with_output().unwrap();
    assert!(
        big_mcp_out.status.success(),
        "persistent mcp must drain oversized line and continue serving; stderr: {}",
        String::from_utf8_lossy(&big_mcp_out.stderr)
    );
    let mcp_stdout = String::from_utf8(big_mcp_out.stdout).unwrap();
    let mcp_lines: Vec<Value> = mcp_stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(mcp_lines.len(), 2);
    assert_eq!(mcp_lines[0]["error"]["code"], -32700);
    assert!(
        mcp_lines[0]["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("exceeds"),
        "expected size cap error for mcp stdin, got: {}",
        mcp_lines[0]
    );
    assert_eq!(mcp_lines[1]["id"], 7);
    assert_eq!(mcp_lines[1]["result"], json!({}));

    // 2. leyline-wave3-bb-r2-0002: --orth auto-upgrades default format across
    //    find | read | deps | aspect | writ-match | strain | foil to marain-v03,
    //    while explicit --format json still fails closed with E_ORTH_VIOLATION.
    let writs_path = dir.path().join("writs.json");
    let tremors_path = dir.path().join("tremors.json");
    let orth_cmds: Vec<Vec<String>> = vec![
        vec!["find".into(), "alpha".into()],
        vec!["read".into(), "lib.rs:alpha".into()],
        vec!["deps".into(), "lib.rs:alpha".into()],
        vec!["aspect".into(), "lib.rs".into()],
        vec![
            "writ-match".into(),
            "--writs".into(),
            writs_path.to_string_lossy().into_owned(),
            "lib.rs".into(),
        ],
        vec![
            "strain".into(),
            "--tremors".into(),
            tremors_path.to_string_lossy().into_owned(),
            "lib.rs:alpha".into(),
        ],
        vec!["foil".into(), "lib.rs:alpha".into()],
    ];
    for subcmd in &orth_cmds {
        let out = Command::new(env!("CARGO_BIN_EXE_leyline"))
            .args(["--root"])
            .arg(dir.path())
            .args(["--db"])
            .arg(&db)
            .arg("--orth")
            .args(subcmd)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "--orth {subcmd:?} must succeed with default format promoted to marain-v03; stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let wire = String::from_utf8(out.stdout).unwrap();
        let trimmed = wire.trim_end_matches('\n');
        leyline_core::marain_codec::decode_orth(trimmed).unwrap_or_else(|e| {
            panic!("--orth {subcmd:?} output failed decode_orth: {e}\noutput: {trimmed}")
        });
    }

    let explicit_json = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["--orth", "find", "--format", "json", "alpha"])
        .output()
        .unwrap();
    assert_eq!(explicit_json.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&explicit_json.stderr).contains("E_ORTH_VIOLATION"));

    // Confirm leyline-strain/1 JSON keeps canonical "subject" and "strain" keys intact.
    let strain_json = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["strain", "--format", "json", "--tremors"])
        .arg(&tremors_path)
        .arg("lib.rs:alpha")
        .output()
        .unwrap();
    assert!(strain_json.status.success());
    let sj: Value = serde_json::from_slice(&strain_json.stdout).unwrap();
    assert_eq!(sj["format"], "leyline-strain/1");
    assert_eq!(sj["subject"], "lib.rs:alpha");
    assert!(sj["strain"].is_f64());

    // 3. leyline-wave3-bb-r2-0002 + leyline-wave3-bb-r10-0001:
    // Non-orth claim-check preserves stale-claim exit 5, while `--orth claim-check`
    // rejects fail-closed with E_ORTH_VIOLATION (exit 1) BEFORE mutating SQLite.
    let stale_claims = json!([{
        "claim_id": "bb-r2-stale",
        "symbol_id": "lib.rs:alpha",
        "tier": "interface",
        "expected_sig_hash": "00000000",
        "expected_body_hash": "00000000",
        "status": "TRUE"
    }])
    .to_string();
    let stale_orth = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args([
            "--orth",
            "claim-check",
            "--action",
            "anchor",
            "--claims",
            &stale_claims,
        ])
        .output()
        .unwrap();
    assert_eq!(
        stale_orth.status.code(),
        Some(1),
        "--orth claim-check must fail closed before SQLite mutation with exit 1, stderr: {}",
        String::from_utf8_lossy(&stale_orth.stderr)
    );
    assert!(
        String::from_utf8_lossy(&stale_orth.stderr).contains("E_ORTH_VIOLATION"),
        "expected E_ORTH_VIOLATION on --orth claim-check"
    );
    let stale_out = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args([
            "claim-check",
            "--action",
            "anchor",
            "--claims",
            &stale_claims,
        ])
        .output()
        .unwrap();
    assert_eq!(
        stale_out.status.code(),
        Some(5),
        "claim-check must preserve stale-claim exit 5, stderr: {}",
        String::from_utf8_lossy(&stale_out.stderr)
    );
}

#[test]
fn bandit_bob_r4_cli_strain_traversal_and_mcp_resilience() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("db.sqlite");
    std::fs::write(dir.path().join("lib.rs"), "pub fn alpha() -> i32 { 1 }\n").unwrap();

    // 1. leyline-wave3-bb-r4-0002: `leyline strain ../escape --format json` exits non-zero.
    let strain_trav = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["strain", "../escape", "--format", "json"])
        .output()
        .unwrap();
    assert!(
        !strain_trav.status.success(),
        "strain ../escape must exit non-zero; stdout: {}",
        String::from_utf8_lossy(&strain_trav.stdout)
    );

    // 2. leyline-wave3-bb-r4-0003: persistent `leyline mcp` emits JSON-RPC -32700 on
    //    invalid UTF-8 AND on >4 MiB oversized lines, drains them, and serves subsequent
    //    valid JSON-RPC requests cleanly with exit 0.
    let mut mcp = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["mcp", "--verify-only"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = mcp.stdin.take().unwrap();
        // Line 1: invalid UTF-8
        stdin.write_all(b"\xff\xfe\n").unwrap();
        // Line 2: valid initialize request
        stdin
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n")
            .unwrap();
        // Line 3: oversized (> 4 MiB) line with extra trailing bytes
        let mut oversized = vec![b'x'; 4 * 1024 * 1024 + 8192];
        oversized.push(b'\n');
        stdin.write_all(&oversized).unwrap();
        // Line 4: valid ping request after oversized line
        stdin
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n")
            .unwrap();
    }
    let out = mcp.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "mcp must exit 0 after recovering from bad UTF-8 and oversized lines; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let replies: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(replies.len(), 4, "expected 4 JSON-RPC replies: {replies:?}");
    assert_eq!(replies[0]["id"], Value::Null);
    assert_eq!(replies[0]["error"]["code"], -32700);
    assert_eq!(replies[1]["id"], 1);
    assert_eq!(replies[1]["result"]["serverInfo"]["name"], "leyline");
    assert_eq!(replies[2]["id"], Value::Null);
    assert_eq!(replies[2]["error"]["code"], -32700);
    assert_eq!(replies[3]["id"], 2);
    assert_eq!(replies[3]["result"], json!({}));
}

#[cfg(unix)]
#[test]
fn diogenes_0014_broken_pipe_exits_cleanly_without_panic() {
    use std::io::Read;

    let dir = tempfile::tempdir().unwrap();
    let src_dir = dir.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    // Generate >128 KiB of indexed symbols so `find` output exceeds the OS pipe buffer (64 KiB)
    // and reliably triggers EPIPE when the reader closes stdout early.
    let mut big_rs = String::new();
    for i in 0..800 {
        big_rs.push_str(&format!(
            "pub fn alpha_symbol_{i:04}(param_value: u64) -> u64 {{ if param_value == {i} {{ return 1; }} param_value }}\n"
        ));
    }
    std::fs::write(src_dir.join("big.rs"), &big_rs).unwrap();
    let db = dir.path().join("db.sqlite");

    // Pre-index cleanly.
    let idx = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .arg("index")
        .output()
        .unwrap();
    assert!(idx.status.success());

    // Close stdout immediately before child finishes writing across json, marain, marain-v03, and foil.
    let cases: &[&[&str]] = &[
        &[
            "find",
            "alpha_symbol",
            "--limit",
            "1000",
            "--format",
            "json",
        ],
        &[
            "find",
            "alpha_symbol",
            "--limit",
            "1000",
            "--format",
            "marain-v03",
        ],
        &["foil", "src/big.rs", "--count", "16", "--format", "json"],
    ];

    for args in cases {
        let mut child = Command::new(env!("CARGO_BIN_EXE_leyline"))
            .args(["--root"])
            .arg(dir.path())
            .args(["--db"])
            .arg(&db)
            .args(*args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Drop the read end of stdout immediately to induce BrokenPipe.
        drop(child.stdout.take());
        let mut stderr = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        let status = child.wait().unwrap();
        assert!(
            status.success(),
            "leyline {:?} must exit 0 on BrokenPipe, got {:?}; stderr: {stderr}",
            args,
            status
        );
        assert!(
            stderr.is_empty(),
            "leyline {:?} must emit empty stderr on BrokenPipe, got: {stderr}",
            args
        );
    }
}

#[test]
fn r8_mcp_adversarial_validation() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("mcp_r8.sqlite");
    std::fs::write(dir.path().join("lib.rs"), "pub fn alpha() -> u32 { 1 }\n").unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["mcp", "--verify-only"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        // 1. Non-string method -> -32600 Invalid Request
        writeln!(stdin, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":123}}").unwrap();
        // 2. Missing method -> -32600 Invalid Request
        writeln!(stdin, "{{\"jsonrpc\":\"2.0\",\"id\":2}}").unwrap();
        // 3. Non-primitive id (object) -> -32600 with id: null
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":{{\"bad\":1}},\"method\":\"ping\"}}"
        )
        .unwrap();
        // 4. Non-object params -> -32602 Invalid params
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":\"bad\"}}"
        )
        .unwrap();
        // 5. Wrong-type optional tool arg (limit: "bad") -> isError: true
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{{\"name\":\"leyline_find\",\"arguments\":{{\"task_id\":\"t\",\"query\":\"alpha\",\"limit\":\"bad\"}}}}}}"
        )
        .unwrap();
        // 6. Out-of-range tool arg (limit: 0) -> isError: true
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{{\"name\":\"leyline_find\",\"arguments\":{{\"task_id\":\"t\",\"query\":\"alpha\",\"limit\":0}}}}}}"
        )
        .unwrap();
        // 7. Wrong-type boolean arg (with_docs: "yes") -> isError: true
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{{\"name\":\"leyline_find\",\"arguments\":{{\"task_id\":\"t\",\"query\":\"alpha\",\"with_docs\":\"yes\"}}}}}}"
        )
        .unwrap();
        // 8. Valid call still works
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"tools/call\",\"params\":{{\"name\":\"leyline_find\",\"arguments\":{{\"task_id\":\"t\",\"query\":\"alpha\",\"limit\":5}}}}}}"
        )
        .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 8);
    assert_eq!(lines[0]["error"]["code"], -32600);
    assert_eq!(lines[0]["id"], 1);
    assert_eq!(lines[1]["error"]["code"], -32600);
    assert_eq!(lines[1]["id"], 2);
    assert_eq!(lines[2]["error"]["code"], -32600);
    assert_eq!(lines[2]["id"], Value::Null);
    assert_eq!(lines[3]["error"]["code"], -32602);
    assert_eq!(lines[3]["id"], 4);
    assert_eq!(lines[4]["result"]["isError"], true);
    assert_eq!(lines[5]["result"]["isError"], true);
    assert_eq!(lines[6]["result"]["isError"], true);
    assert!(lines[7]["result"]["isError"].is_null());
}

#[test]
fn r10_mcp_jsonrpc_error_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("mcp_r10.sqlite");
    std::fs::write(dir.path().join("lib.rs"), "pub fn alpha() -> u32 { 1 }\n").unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["mcp", "--verify-only"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        // 1. Oversized line > 4MB -> -32700 Parse error, server stays alive
        let big = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"pad\":\"{}\"}}\n",
            "a".repeat(4 * 1024 * 1024 + 64)
        );
        stdin.write_all(big.as_bytes()).unwrap();
        // 2. Invalid UTF-8 bytes -> -32700 Parse error
        stdin.write_all(&[0xff, 0xfe, b'\n']).unwrap();
        // 3. Batch array (non-object) -> -32600 Invalid Request
        writeln!(stdin, "[]").unwrap();
        // 4. Unknown method -> -32601 Method not found
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"no/such\"}}"
        )
        .unwrap();
        // 5. deps with whitespace-only edge_kinds via MCP -> fails closed (R23-0014)
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{{\"name\":\"leyline_deps\",\"arguments\":{{\"task_id\":\"r10\",\"symbol_id\":\"lib.rs:alpha\",\"edge_kinds\":[\"   \"],\"format\":\"marain-v03\"}}}}}}"
        )
        .unwrap();
        // 6. Server still alive on ping
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"ping\"}}"
        )
        .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 6);
    assert_eq!(lines[0]["error"]["code"], -32700);
    assert_eq!(lines[1]["error"]["code"], -32700);
    assert_eq!(lines[2]["error"]["code"], -32600);
    assert_eq!(lines[3]["error"]["code"], -32601);
    assert_eq!(lines[3]["id"], 4);
    assert_eq!(lines[4]["result"]["isError"], true, "got: {}", lines[4]);
    assert_eq!(lines[5]["id"], 6);
    assert_eq!(lines[5]["result"], json!({}));
}

/// Regression for leyline-wave3-bb-r10-0001:
/// `--orth` must fail closed BEFORE opening/mutating SQLite for JSON-only mutating
/// subcommands (`index`, `claim-check`, `ingest-scry`) and must enforce `orth` framing
/// inside `leyline --orth mcp` (rejecting `format: "json"`, `format: "marain"`, and
/// `leyline_claim_check`, while validating `decode_orth` on allowed MCP calls).
#[test]
fn r13_bb_r10_0001_orth_rejects_before_db_mutation_and_enforces_mcp_orth() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("src/lib.rs"),
        "pub fn alpha() -> i32 { 42 }\n",
    )
    .unwrap();
    let db = dir.path().join("orth.sqlite");

    // 1. `--orth index` must fail closed BEFORE creating/mutating SQLite.
    let idx_orth = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["--orth", "index"])
        .output()
        .unwrap();
    assert!(!idx_orth.status.success());
    let stderr = String::from_utf8_lossy(&idx_orth.stderr);
    assert!(
        stderr.contains("E_ORTH_VIOLATION"),
        "expected E_ORTH_VIOLATION, got: {stderr}"
    );
    assert!(
        !db.exists(),
        "--orth index must not create or mutate SQLite before rejecting"
    );

    // Index normally so we can test claim-check, ingest-scry, and MCP.
    let idx_ok = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .arg("index")
        .output()
        .unwrap();
    assert!(idx_ok.status.success());

    // 2. `--orth claim-check --action anchor` must fail BEFORE writing claims.
    let cc_orth = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args([
            "--orth",
            "claim-check",
            "--action",
            "anchor",
            "--claims",
            r#"[{"claim_id":"c1","symbol_id":"src/lib.rs:alpha","tier":"interface"}]"#,
        ])
        .output()
        .unwrap();
    assert!(!cc_orth.status.success());
    assert!(String::from_utf8_lossy(&cc_orth.stderr).contains("E_ORTH_VIOLATION"));

    // Verify zero claims were anchored in SQLite.
    let verify_cc = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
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
    let vjson: Value = serde_json::from_slice(&verify_cc.stdout).unwrap();
    assert_eq!(
        vjson["nodes"][0]["status"], "UNKNOWN",
        "claim c1 must not have been anchored under --orth: {vjson}"
    );

    // 3. `--orth ingest-scry` must fail BEFORE mutating SQLite.
    let scry_file = dir.path().join("scry.json");
    std::fs::write(&scry_file, r#"{"co_change_ghost_arches":[]}"#).unwrap();
    let scry_orth = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["--orth", "ingest-scry"])
        .arg(&scry_file)
        .output()
        .unwrap();
    assert!(!scry_orth.status.success());
    assert!(String::from_utf8_lossy(&scry_orth.stderr).contains("E_ORTH_VIOLATION"));

    // 4. `leyline --orth mcp` enforces orth framing on MCP tool calls.
    let mut child = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["--orth", "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        // Reject explicit format="json"
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"leyline_find\",\"arguments\":{{\"task_id\":\"r13\",\"query\":\"alpha\",\"format\":\"json\"}}}}}}"
        )
        .unwrap();
        // Reject explicit format="marain" (v0.2.1)
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{{\"name\":\"leyline_find\",\"arguments\":{{\"task_id\":\"r13\",\"query\":\"alpha\",\"format\":\"marain\"}}}}}}"
        )
        .unwrap();
        // Reject JSON-only leyline_claim_check
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{{\"name\":\"leyline_claim_check\",\"arguments\":{{\"task_id\":\"r13\",\"action\":\"anchor\",\"claims\":[{{\"claim_id\":\"c2\",\"symbol_id\":\"src/lib.rs:alpha\",\"tier\":\"interface\"}}]}}}}}}"
        )
        .unwrap();
        // Default format (omitted) under --orth emits valid marain-v03 orth wire
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{{\"name\":\"leyline_find\",\"arguments\":{{\"task_id\":\"r13\",\"query\":\"alpha\"}}}}}}"
        )
        .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let replies: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(replies.len(), 4);
    for (i, r) in replies[..3].iter().enumerate() {
        assert_eq!(
            r["result"]["isError"],
            true,
            "MCP call {} must fail under --orth: {r}",
            i + 1
        );
        let msg = r["result"]["content"][0]["text"].as_str().unwrap_or("");
        assert!(
            msg.contains("E_ORTH_VIOLATION"),
            "MCP call {} must report E_ORTH_VIOLATION: {r}",
            i + 1
        );
    }
    assert!(
        replies[3]["result"]["isError"].is_null(),
        "MCP default format under --orth must succeed: {}",
        replies[3]
    );
    let orth_text = replies[3]["result"]["content"][0]["text"].as_str().unwrap();
    leyline_core::marain_codec::decode_orth(orth_text)
        .expect("MCP --orth output must pass decode_orth");
}

#[test]
fn r14_orth_uniformity_mcp_tools_list_and_whitespace_task_id() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join("src/lib.rs"), "pub fn alpha() -> i32 { 1 }\n").unwrap();
    let db = dir.path().join("cache.sqlite");

    // 1. `--orth` uniformly rejects `--format marain` on writ-match, strain, and foil before DB open.
    for subcmd in [
        vec!["writ-match", "--format", "marain", "src/lib.rs"],
        vec!["strain", "--format", "marain", "src/lib.rs"],
        vec!["foil", "--format", "marain", "src/lib.rs:alpha"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_leyline"))
            .arg("--root")
            .arg(&root)
            .arg("--db")
            .arg(&db)
            .arg("--orth")
            .args(&subcmd)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "`--orth {:?}` must exit 1 with E_ORTH_VIOLATION",
            subcmd
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("E_ORTH_VIOLATION"),
            "`--orth {:?}` stderr must mention E_ORTH_VIOLATION: {stderr}",
            subcmd
        );
        assert!(
            !db.exists(),
            "`--orth {:?}` must fail before creating SQLite DB",
            subcmd
        );
    }

    // 2. `--orth --task-id "   "` rejects whitespace task_id before opening SQLite.
    let ws_out = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .arg("--root")
        .arg(&root)
        .arg("--db")
        .arg(&db)
        .arg("--orth")
        .args(["--task-id", "   ", "find", "alpha"])
        .output()
        .unwrap();
    assert_eq!(ws_out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&ws_out.stderr).contains("E_ORTH_VIOLATION"),
        "stderr: {}",
        String::from_utf8_lossy(&ws_out.stderr)
    );
    assert!(
        !db.exists(),
        "whitespace task_id under --orth must not create DB"
    );

    // 3. `leyline --orth mcp` tools/list hides leyline_claim_check and restricts format to marain-v03,
    //    and rejects whitespace-only task_id before running queries.
    let mut child = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .arg("--root")
        .arg(&root)
        .arg("--db")
        .arg(&db)
        .args(["--orth", "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"leyline_find","arguments":{"query":"alpha","task_id":"   "}}})
        )
        .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let replies: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(replies.len(), 2);
    let tools = replies[0]["result"]["tools"].as_array().unwrap();
    assert!(
        !tools.iter().any(|t| t["name"] == "leyline_claim_check"),
        "tools/list under --orth must omit leyline_claim_check: {tools:?}"
    );
    for t in tools {
        let fmt = &t["inputSchema"]["properties"]["format"];
        assert_eq!(fmt["enum"], json!(["marain-v03", "marain-1"]), "tool {t}");
        assert_eq!(fmt["default"], json!("marain-1"), "tool {t}");
    }
    assert_eq!(replies[1]["result"]["isError"], true);
    assert!(
        replies[1]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("task_id required")
    );
}

#[test]
fn regression_r21_0005_mcp_validates_nested_claim_object_and_required_args() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("lib.rs"), "pub fn f() -> i32 { 1 }\n").unwrap();
    let db = dir.path().join("idx.sqlite");

    let mut child = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        // 1. Unknown nested field inside claims[0]
        writeln!(
            stdin,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "leyline_claim_check",
                    "arguments": {
                        "task_id": "t1",
                        "action": "verify",
                        "claims": [{"claim_id": "c1", "bogus_field": 123}]
                    }
                }
            })
        )
        .unwrap();
        // 2. Invalid nested enum inside claims[0]
        writeln!(
            stdin,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "leyline_claim_check",
                    "arguments": {
                        "task_id": "t1",
                        "action": "verify",
                        "claims": [{"claim_id": "c1", "tier": "invalid_tier"}]
                    }
                }
            })
        )
        .unwrap();
        // 3. Missing required nested claim_id
        writeln!(
            stdin,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "leyline_claim_check",
                    "arguments": {
                        "task_id": "t1",
                        "action": "verify",
                        "claims": [{}]
                    }
                }
            })
        )
        .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let replies: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(replies.len(), 3);
    assert_eq!(replies[0]["result"]["isError"], true);
    assert!(
        replies[0]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("unknown field bogus_field")
    );
    assert_eq!(replies[1]["result"]["isError"], true);
    assert!(
        replies[1]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("invalid enum value for tier")
    );
    assert_eq!(replies[2]["result"]["isError"], true);
    assert!(
        replies[2]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("missing required field claim_id")
    );
}

#[test]
fn regression_diogenes_r78_0017_ingest_scry_rejects_shy_alm_and_unicode_tags() {
    use std::fs;
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(dir.path().join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    let db = dir.path().join("ley.db");

    for (label, bad_endpoint) in [
        ("shy", "src/lib\u{00ad}.rs"),
        ("alm", "src/lib\u{061c}.rs"),
        ("tag", "src/lib\u{e0041}.rs"),
    ] {
        let scry_file = dir.path().join(format!("scry_{label}.json"));
        let payload = json!({
            "co_change_ghost_arches": [
                {"a": bad_endpoint, "b": "src/lib.rs", "co_commits": 5}
            ]
        });
        fs::write(&scry_file, serde_json::to_string(&payload).unwrap()).unwrap();

        let out = Command::new(env!("CARGO_BIN_EXE_leyline"))
            .args(["ingest-scry", "--root"])
            .arg(dir.path())
            .args(["--db"])
            .arg(&db)
            .arg(&scry_file)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "leyline ingest-scry must reject {label} endpoint with rc=1; stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn regression_r26_0012_orth_and_mcp_reject_invisible_task_id() {
    use std::fs;
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("lib.rs"), "pub fn alpha() {}\n").unwrap();
    let db = dir.path().join("ley.db");

    let out = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["--orth", "--task-id", "\u{200B}", "find", "alpha"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("E_ORTH_VIOLATION"));

    let mut child = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "leyline_find",
                "arguments": {"query": "alpha", "task_id": "\u{200B}"}
            }
        });
        writeln!(stdin, "{req}").unwrap();
    }
    let output = child.wait_with_output().unwrap();
    let resp: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(resp["result"]["isError"], true);
}

#[test]
fn regression_r26_0013_cli_read_bounded_regular_file_nofollow_and_nonblock() {
    use std::fs;
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("lib.rs"), "pub fn alpha() {}\n").unwrap();
    let db = dir.path().join("ley.db");
    let real_scry = dir.path().join("real.json");
    fs::write(&real_scry, r#"{"co_change_ghost_arches":[]}"#).unwrap();

    #[cfg(unix)]
    {
        let sym_scry = dir.path().join("link.json");
        std::os::unix::fs::symlink(&real_scry, &sym_scry).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_leyline"))
            .args(["--root"])
            .arg(dir.path())
            .args(["--db"])
            .arg(&db)
            .args(["ingest-scry"])
            .arg(&sym_scry)
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("symlink"));

        let out_orth = Command::new(env!("CARGO_BIN_EXE_leyline"))
            .args(["orth-check"])
            .arg(&sym_scry)
            .output()
            .unwrap();
        assert!(!out_orth.status.success());
        assert!(String::from_utf8_lossy(&out_orth.stderr).contains("symlink"));
    }
}

#[test]
fn regression_bb_r21_0013_orth_mcp_no_json_leak_trailing_lf_cache_key_and_symlink() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("lib.rs"), "pub fn alpha() -> i32 { 1 }\n").unwrap();
    let db = dir.path().join("index.db");

    // 1. `--orth mcp` must emit ONLY `content[0].text` (no raw JSON `structuredContent`/`_meta`).
    let mut child = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["--orth", "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "leyline_find",
            "arguments": { "query": "alpha", "task_id": "t1" }
        }
    });
    writeln!(child.stdin.as_mut().unwrap(), "{req}").unwrap();
    drop(child.stdin.take());
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let resp: Value = serde_json::from_slice(&output.stdout).unwrap();
    let result = resp["result"].as_object().unwrap();
    assert!(
        !result.contains_key("structuredContent"),
        "--orth mcp must omit structuredContent: {resp}"
    );
    assert!(
        !result.contains_key("_meta"),
        "--orth mcp must omit _meta: {resp}"
    );
    let orth_text = result["content"][0]["text"].as_str().unwrap();
    leyline_core::marain_codec::decode_orth(orth_text).expect("must be valid orth");

    // 2. `orth-check` strips exactly one trailing LF (so CLI stdout pipes cleanly into `orth-check -`),
    //    while rejecting two trailing LFs (`\n\n`).
    let valid_frame = "@ok/0.3 task=t updated=0 inv=[] quarantined=0 loop=ok(0)";
    let mut ok_child = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["orth-check", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    ok_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(valid_frame.as_bytes())
        .unwrap();
    drop(ok_child.stdin.take());
    let ok_out = ok_child.wait_with_output().unwrap();
    assert!(
        ok_out.status.success(),
        "canonical frame without LF must pass"
    );

    let mut lf_child = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["orth-check", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    lf_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(format!("{valid_frame}\n").as_bytes())
        .unwrap();
    drop(lf_child.stdin.take());
    let lf_out = lf_child.wait_with_output().unwrap();
    assert!(
        lf_out.status.success(),
        "orth-check - must strip a single trailing LF so CLI stdout pipes cleanly"
    );

    let mut lf2_child = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["orth-check", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    lf2_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(format!("{valid_frame}\n\n").as_bytes())
        .unwrap();
    drop(lf2_child.stdin.take());
    let lf2_out = lf2_child.wait_with_output().unwrap();
    assert!(
        !lf2_out.status.success(),
        "orth-check - must reject double trailing LF"
    );

    // 3. Deterministic cache key (32 lowercase hex chars, stable across calls).
    let h1 = leyline_core::stable_path_hash(dir.path());
    let h2 = leyline_core::stable_path_hash(dir.path());
    assert_eq!(h1, h2);
    assert_eq!(h1.len(), 32);
    assert!(h1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

    // 4. Missing HOME refused for default --db / --writs / --tremors (no CWD fallback).
    let no_home_db = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .env_remove("HOME")
        .args(["--root"])
        .arg(dir.path())
        .args(["find", "alpha"])
        .output()
        .unwrap();
    assert!(!no_home_db.status.success());

    let no_home_writs = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .env_remove("HOME")
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["writ-match", "lib.rs"])
        .output()
        .unwrap();
    assert!(!no_home_writs.status.success());
    assert!(!dir.path().join("writs.json").exists());

    let no_home_tremors = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .env_remove("HOME")
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["strain", "lib.rs"])
        .output()
        .unwrap();
    assert!(!no_home_tremors.status.success());
    assert!(!dir.path().join("tremors.json").exists());

    // 5. Symlinked cache dir rejected.
    #[cfg(unix)]
    {
        let fake_home = tempfile::tempdir().unwrap();
        let target_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(fake_home.path().join(".cache")).unwrap();
        std::os::unix::fs::symlink(target_dir.path(), fake_home.path().join(".cache/leyline"))
            .unwrap();
        let sym_cache = Command::new(env!("CARGO_BIN_EXE_leyline"))
            .env("HOME", fake_home.path())
            .args(["--root"])
            .arg(dir.path())
            .args(["find", "alpha"])
            .output()
            .unwrap();
        assert!(!sym_cache.status.success());
        assert!(
            String::from_utf8_lossy(&sym_cache.stderr).contains("symlink"),
            "symlinked cache dir must fail closed: {}",
            String::from_utf8_lossy(&sym_cache.stderr)
        );

        // Non-regular file (directory) rejected by read_bounded_regular_file.
        let dir_orth = Command::new(env!("CARGO_BIN_EXE_leyline"))
            .args(["orth-check"])
            .arg(dir.path())
            .output()
            .unwrap();
        assert!(!dir_orth.status.success());
    }
}

#[test]
fn regression_bb_r23_0014_mcp_blank_invisible_u64_ancestor_symlink_and_early_task_id() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("lib.rs"), "pub fn alpha() -> i32 { 1 }\n").unwrap();
    let db = dir.path().join("index.db");

    // 1. CLI rejects blank/invisible --task-id BEFORE opening/creating SQLite DB.
    let early_db = dir.path().join("should_not_exist.db");
    let blank_task = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&early_db)
        .args([
            "--task-id",
            "   ",
            "aspect",
            "lib.rs",
            "--format",
            "marain-v03",
        ])
        .output()
        .unwrap();
    assert!(!blank_task.status.success());
    assert!(
        !early_db.exists(),
        "blank --task-id must fail before opening/refreshing SQLite"
    );

    // Index once so read/claim-check have real hashes.
    let idx = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["index"])
        .output()
        .unwrap();
    assert!(idx.status.success());
    let read_out = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["read", "lib.rs:alpha"])
        .output()
        .unwrap();
    assert!(read_out.status.success());
    let sym: Value = serde_json::from_slice(&read_out.stdout).unwrap();
    let sig_hash = sym["signature_hash"].as_str().unwrap();
    let body_hash = sym["body_hash"].as_str().unwrap();

    // 2. MCP validate_mcp_arg_value rejects blank claim_id, invisible U+200B query,
    //    negative limit, and accepts large u64 limit without i64 truncation.
    let mut mcp = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = mcp.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "leyline_claim_check",
                    "arguments": {
                        "task_id": "t1",
                        "action": "anchor",
                        "claims": [{
                            "claim_id": "   ",
                            "symbol_id": "lib.rs:alpha",
                            "tier": "impl",
                            "expected_sig_hash": sig_hash,
                            "expected_body_hash": body_hash,
                            "status": "TRUE"
                        }]
                    }
                }
            })
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "leyline_find",
                    "arguments": {
                        "task_id": "t1",
                        "query": "alpha",
                        "limit": u64::MAX
                    }
                }
            })
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "leyline_find",
                    "arguments": {
                        "task_id": "t1",
                        "query": "alpha",
                        "limit": -1
                    }
                }
            })
        )
        .unwrap();
    }
    let mcp_out = mcp.wait_with_output().unwrap();
    assert!(mcp_out.status.success());
    let replies: Vec<Value> = String::from_utf8(mcp_out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(replies.len(), 3);
    assert_eq!(
        replies[0]["result"]["isError"], true,
        "blank claim_id must be rejected by MCP validator"
    );
    assert!(
        replies[1]["result"]["isError"].is_null(),
        "u64::MAX limit must be accepted as a valid integer >= 1, got: {}",
        replies[1]
    );
    assert_eq!(
        replies[2]["result"]["isError"], true,
        "negative limit must be rejected"
    );

    // 3. --orth MCP rejects invisible U+200B query (must not emit act=ASSERT @not_found).
    let mut orth_mcp = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args(["--orth", "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = orth_mcp.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "leyline_find",
                    "arguments": {
                        "task_id": "t1",
                        "query": "\u{200b}",
                        "format": "marain-v03"
                    }
                }
            })
        )
        .unwrap();
    }
    let orth_out = orth_mcp.wait_with_output().unwrap();
    assert!(orth_out.status.success());
    let orth_reply: Value =
        serde_json::from_str(String::from_utf8(orth_out.stdout).unwrap().trim()).unwrap();
    assert_eq!(
        orth_reply["result"]["isError"], true,
        "U+200B query under --orth MCP must fail closed, got: {orth_reply}"
    );

    // 4. Symlinked ancestor directory rejected by read_bounded_regular_file (orth-check & ingest-scry).
    #[cfg(unix)]
    {
        let real_dir = tempfile::tempdir().unwrap();
        let payload = real_dir.path().join("payload.json");
        std::fs::write(&payload, "{}").unwrap();
        let sym_parent = dir.path().join("sym_parent");
        std::os::unix::fs::symlink(real_dir.path(), &sym_parent).unwrap();
        let through_sym = sym_parent.join("payload.json");

        let orth_sym = Command::new(env!("CARGO_BIN_EXE_leyline"))
            .args(["orth-check"])
            .arg(&through_sym)
            .output()
            .unwrap();
        assert!(!orth_sym.status.success());
        assert!(
            String::from_utf8_lossy(&orth_sym.stderr).contains("symlink"),
            "orth-check via symlinked ancestor must fail closed: {}",
            String::from_utf8_lossy(&orth_sym.stderr)
        );

        let ingest_sym = Command::new(env!("CARGO_BIN_EXE_leyline"))
            .args(["--root"])
            .arg(dir.path())
            .args(["--db"])
            .arg(&db)
            .args(["ingest-scry"])
            .arg(&through_sym)
            .output()
            .unwrap();
        assert!(!ingest_sym.status.success());
        assert!(
            String::from_utf8_lossy(&ingest_sym.stderr).contains("symlink"),
            "ingest-scry via symlinked ancestor must fail closed: {}",
            String::from_utf8_lossy(&ingest_sym.stderr)
        );
    }
}

#[test]
fn regression_tycho_exp53_0001_cli_deps_ego_orth_max_peers_caps_50_symbol_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    let mut src = String::new();
    for i in 0..50 {
        src.push_str(&format!("pub fn sym_{i:02}(x: i32) -> i32 {{ x + {i} }}\n"));
    }
    std::fs::write(dir.path().join("src/big.rs"), &src).unwrap();
    let db = dir.path().join("ley.db");

    let idx = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .arg("index")
        .output()
        .unwrap();
    assert!(
        idx.status.success(),
        "index failed: {}",
        String::from_utf8_lossy(&idx.stderr)
    );

    let out = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .args(["--root"])
        .arg(dir.path())
        .args(["--db"])
        .arg(&db)
        .args([
            "--orth",
            "deps",
            "src/big.rs",
            "--format",
            "marain-v03",
            "--ego",
            "--max-peers",
            "4",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "deps --orth --ego --max-peers 4 failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let wire = String::from_utf8(out.stdout).unwrap();
    let trimmed = wire.trim_end_matches('\n');
    assert!(
        trimmed.len() < 800,
        "CLI --ego --orth --max-peers 4 on 50-symbol file must stay O(1) bounded (< 800 B), got {} B:\n{trimmed}",
        trimmed.len()
    );
    assert!(
        trimmed.contains(
            "@ego focus=src/big.rs hops=1 nodes=5 edges=4 attention=4 omitted_peers=46\n"
        ),
        "expected accurate omitted_peers=46 in CLI @ego output:\n{trimmed}"
    );
    let decoded = leyline_core::marain_codec::decode_orth(trimmed)
        .expect("CLI @ego --orth output must round-trip cleanly through decode_orth");
    match &decoded.body {
        leyline_core::marain_codec::FrameBody::EgoMap(ego) => {
            assert_eq!(ego.nodes.len(), 5);
            assert_eq!(ego.edges.len(), 4);
            assert_eq!(ego.next_hops.len(), 4);
            assert_eq!(ego.omitted_peers, 46);
        }
        other => panic!("expected EgoMap, got {other:?}"),
    }
    assert_eq!(
        leyline_core::marain_codec::encode_orth(&decoded).unwrap(),
        trimmed
    );
}

#[test]
fn marain1_cli_and_mcp_opt_in_parity() {
    use std::fs;
    use std::io::{BufRead, BufReader};
    use tempfile::TempDir;

    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("lib.rs"),
        "pub fn alpha(x: i32) -> i32 { beta(x) }\npub fn beta(y: i32) -> i32 { y + 1 }\n",
    )
    .unwrap();
    let db = dir.path().join("leyline.sqlite");
    let tremors_path = dir.path().join("tremors.json");
    let writs_path = dir.path().join("writs.json");
    fs::write(&tremors_path, "[]").unwrap();
    fs::write(&writs_path, "[]").unwrap();

    let run_cli = |args: &[&str]| -> String {
        let out = Command::new(env!("CARGO_BIN_EXE_leyline"))
            .arg("--root")
            .arg(dir.path())
            .arg("--db")
            .arg(&db)
            .arg("--task-id")
            .arg("m1-cli")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "args={args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout)
            .unwrap()
            .trim_end_matches('\n')
            .to_owned()
    };

    // 1. Default --orth format is Marain-1 (@1.0); LEYLINE_MARAIN_FORMAT=marain-v03 selects v0.3
    let default_orth = run_cli(&["--orth", "find", "alpha"]);
    assert!(
        default_orth.starts_with("@1.0 "),
        "default --orth must be Marain-1, got:\n{default_orth}"
    );
    leyline_core::marain_codec::decode_orth(&default_orth).unwrap();
    let run_cli_env = |env: &str, args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_leyline"))
            .env("LEYLINE_MARAIN_FORMAT", env)
            .arg("--root")
            .arg(dir.path())
            .arg("--db")
            .arg(&db)
            .arg("--task-id")
            .arg("m1-cli")
            .args(args)
            .output()
            .unwrap()
    };
    for args in [
        vec!["--orth", "find", "alpha"],
        vec!["--orth", "read", "lib.rs:alpha"],
        vec!["--orth", "deps", "lib.rs:alpha"],
        vec!["--orth", "aspect", "lib.rs"],
        vec!["--orth", "foil", "lib.rs"],
    ] {
        let out = run_cli_env("marain-v03", &args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(
            text.starts_with("@ok/0.3 "),
            "LEYLINE_MARAIN_FORMAT=marain-v03 {args:?} must emit v0.3, got:\n{text}"
        );
        let explicit = run_cli(&[&args[..2], &["--format", "marain-v03"][..], &args[2..]].concat());
        // Repeated queries advance loop tracking, so compare the decoded frames with the
        // loop signal normalized.
        let env_frame = leyline_core::marain_codec::decode(text.trim_end_matches('\n')).unwrap();
        let mut flag_frame = leyline_core::marain_codec::decode(&explicit).unwrap();
        flag_frame.header.loop_signal = env_frame.header.loop_signal.clone();
        assert_eq!(env_frame, flag_frame, "{args:?}: env vs flag v0.3 mismatch");
        let v1 = run_cli_env("marain-1", &args);
        assert!(
            String::from_utf8(v1.stdout).unwrap().starts_with("@1.0 "),
            "{args:?}"
        );
    }
    let bad = run_cli_env("marain-2", &["--orth", "find", "alpha"]);
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("LEYLINE_MARAIN_FORMAT"));

    // 2. Opt-in --format marain-1 across all CLI read tools and reports
    let tremors_str = tremors_path.to_str().unwrap();
    let writs_str = writs_path.to_str().unwrap();
    let cli_cases: Vec<(&str, Vec<&str>, Vec<&str>)> = vec![
        (
            "find",
            vec!["--orth", "find", "--format", "marain-v03", "alpha"],
            vec!["--orth", "find", "--format", "marain-1", "alpha"],
        ),
        (
            "read",
            vec!["--orth", "read", "--format", "marain-v03", "lib.rs:alpha"],
            vec!["--orth", "read", "--format", "marain-1", "lib.rs:alpha"],
        ),
        (
            "deps",
            vec!["--orth", "deps", "--format", "marain-v03", "lib.rs:alpha"],
            vec!["--orth", "deps", "--format", "marain-1", "lib.rs:alpha"],
        ),
        (
            "deps --ego",
            vec![
                "--orth",
                "deps",
                "--ego",
                "--format",
                "marain-v03",
                "lib.rs:alpha",
            ],
            vec![
                "--orth",
                "deps",
                "--ego",
                "--format",
                "marain-1",
                "lib.rs:alpha",
            ],
        ),
        (
            "aspect",
            vec!["--orth", "aspect", "--format", "marain-v03", "lib.rs"],
            vec!["--orth", "aspect", "--format", "marain-1", "lib.rs"],
        ),
        (
            "writ-match",
            vec![
                "--orth",
                "writ-match",
                "--format",
                "marain-v03",
                "--writs",
                writs_str,
                "lib.rs",
            ],
            vec![
                "--orth",
                "writ-match",
                "--format",
                "marain-1",
                "--writs",
                writs_str,
                "lib.rs",
            ],
        ),
        (
            "strain",
            vec![
                "--orth",
                "strain",
                "--format",
                "marain-v03",
                "--tremors",
                tremors_str,
                "lib.rs",
            ],
            vec![
                "--orth",
                "strain",
                "--format",
                "marain-1",
                "--tremors",
                tremors_str,
                "lib.rs",
            ],
        ),
        (
            "foil",
            vec!["--orth", "foil", "--format", "marain-v03", "lib.rs"],
            vec!["--orth", "foil", "--format", "marain-1", "lib.rs"],
        ),
    ];

    for (label, v03_args, v1_args) in cli_cases {
        let w03 = run_cli(&v03_args);
        let w1 = run_cli(&v1_args);
        assert!(w03.starts_with("@ok/0.3 "), "{label}: expected @ok/0.3");
        assert!(w1.starts_with("@1.0 "), "{label}: expected @1.0");
        let f03 = leyline_core::marain_codec::decode_orth(&w03).unwrap();
        let f1 = leyline_core::marain_codec::decode_orth(&w1).unwrap();
        assert_eq!(
            leyline_core::marain_codec::classify_frame_integrity(&f03).integrity,
            leyline_core::marain_codec::classify_frame_integrity(&f1).integrity,
            "{label}: integrity mismatch"
        );
    }

    // 3. MCP --orth carrier framing: whole @1.0 frame in one JSON string; omitted format defaults to Marain-1
    let mut child = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .arg("--root")
        .arg(dir.path())
        .arg("--db")
        .arg(&db)
        .args(["--orth", "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut call_mcp = |req: Value| -> Value {
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };

    let def_resp = call_mcp(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "leyline_deps",
            "arguments": {"task_id": "m1-mcp", "symbol_id": "lib.rs:alpha", "ego": true}
        }
    }));
    let def_text = def_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(def_text.starts_with("@1.0 "), "{def_text}");
    leyline_core::marain_codec::decode_orth(def_text).unwrap();

    let v1_resp = call_mcp(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "leyline_deps",
            "arguments": {
                "task_id": "m1-mcp",
                "symbol_id": "lib.rs:alpha",
                "ego": true,
                "format": "marain-1"
            }
        }
    }));
    let v1_content = v1_resp["result"]["content"].as_array().unwrap();
    assert_eq!(
        v1_content.len(),
        1,
        "Marain-1 frame must travel as one complete carrier string"
    );
    let v1_text = v1_content[0]["text"].as_str().unwrap();
    assert!(v1_text.starts_with("@1.0 "));
    assert!(v1_text.contains("\n  %1 "));
    leyline_core::marain_codec::decode_orth(v1_text).unwrap();

    drop(stdin);
    let _ = child.wait();

    // 4. MEDIUM L1: graph-check --format marain-1 must be refused; v0.3 graph-check stays unchanged
    let gc_v1 = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .arg("--root")
        .arg(dir.path())
        .arg("--db")
        .arg(&db)
        .args(["graph-check", "--format", "marain-1"])
        .output()
        .unwrap();
    assert!(
        !gc_v1.status.success(),
        "graph-check --format marain-1 must be refused"
    );
    let gc_v1_err = String::from_utf8_lossy(&gc_v1.stderr);
    assert!(
        gc_v1_err.contains("graph-check does not emit canonical Marain-1 frames"),
        "unexpected stderr: {gc_v1_err}"
    );
    let gc_v03 = run_cli(&["graph-check", "--format", "marain-v03"]);
    assert!(gc_v03.starts_with("@ok/0.3 "));
    assert!(gc_v03.contains("\n@graph_check "));

    // 5. LOW L2: raw CLI stdout (with trailing LF) pipes directly into `leyline orth-check -`
    for fmt in ["marain-1", "marain-v03"] {
        let deps_out = Command::new(env!("CARGO_BIN_EXE_leyline"))
            .arg("--root")
            .arg(dir.path())
            .arg("--db")
            .arg(&db)
            .arg("--task-id")
            .arg(format!("pipe-{fmt}"))
            .args(["deps", "--format", fmt, "lib.rs:alpha"])
            .output()
            .unwrap();
        assert!(deps_out.status.success());
        assert!(
            deps_out.stdout.ends_with(b"\n"),
            "CLI stdout must retain trailing LF"
        );
        let mut oc = Command::new(env!("CARGO_BIN_EXE_leyline"))
            .args(["orth-check", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        oc.stdin
            .as_mut()
            .unwrap()
            .write_all(&deps_out.stdout)
            .unwrap();
        drop(oc.stdin.take());
        let oc_out = oc.wait_with_output().unwrap();
        assert!(
            oc_out.status.success(),
            "piping `deps --format {fmt}` into `orth-check -` must succeed; stderr: {}",
            String::from_utf8_lossy(&oc_out.stderr)
        );
    }

    // 6. LOW L3: help text lists marain-1 on deps/aspect and does not restrict --ego to marain-v03 only
    for sub in ["deps", "aspect", "orth-check"] {
        let help = Command::new(env!("CARGO_BIN_EXE_leyline"))
            .args([sub, "--help"])
            .output()
            .unwrap();
        assert!(help.status.success());
        let text = String::from_utf8(help.stdout).unwrap();
        if sub == "orth-check" {
            assert!(
                text.contains("trailing LF"),
                "orth-check --help must document trailing LF stripping: {text}"
            );
        } else {
            assert!(
                text.contains("marain-1"),
                "{sub} --help must list marain-1: {text}"
            );
        }
        if sub == "deps" {
            assert!(
                text.contains("marain-v03 or marain-1"),
                "deps --help --ego must mention marain-1: {text}"
            );
        }
    }
}

/// Run the CLI against `dir` with `LEYLINE_MARAIN_FORMAT` set to `env` (or unset).
fn run_leyline_env(
    dir: &std::path::Path,
    env: Option<&str>,
    args: &[&str],
) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_leyline"));
    cmd.env_remove("LEYLINE_MARAIN_FORMAT");
    if let Some(v) = env {
        cmd.env("LEYLINE_MARAIN_FORMAT", v);
    }
    cmd.arg("--root")
        .arg(dir)
        .arg("--db")
        .arg(dir.join("graph.sqlite"))
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap()
}

fn aspect_fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("lib.rs"),
        "pub fn alpha(x: i32) -> i32 { beta(x) }\npub fn beta(y: i32) -> i32 { y + 1 }\n",
    )
    .unwrap();
    dir
}

/// Bandit Bob Stage 3 M1: the non-orth `aspect` default stays the v0.3 compact line,
/// byte-identical to `--format marain`, whatever LEYLINE_MARAIN_FORMAT says. Summonr and Scry
/// store this line and compare it as a raw string, and it decodes as a headerless frame; the
/// Marain-1 compact line is not a frame. `--orth aspect` stays a whole frame.
#[test]
fn aspect_cli_default_stays_v03_compact_line_and_stores_match_across_versions() {
    let dir = aspect_fixture();
    let run = |env: Option<&str>, args: &[&str]| -> String {
        let out = run_leyline_env(dir.path(), env, args);
        assert!(
            out.status.success(),
            "{env:?} {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout)
            .unwrap()
            .trim_end_matches('\n')
            .to_owned()
    };

    let v03 = run(None, &["aspect", "lib.rs"]);
    assert!(v03.starts_with("@aspect sig=["), "{v03}");
    assert!(v03.len() <= 150, "{v03}");
    for env in [None, Some("marain-1"), Some("marain-v03")] {
        assert_eq!(run(env, &["aspect", "lib.rs"]), v03, "env={env:?}");
        assert_eq!(
            run(env, &["aspect", "--format", "marain", "lib.rs"]),
            v03,
            "env={env:?}"
        );
    }
    // The default still decodes as a headerless frame; the Marain-1 compact line does not.
    let frame = leyline_core::marain_codec::decode(&v03).expect("v0.3 line decodes as a frame");
    let d_v03 = leyline_core::marain_codec::decode_aspect_line(&v03).unwrap();
    assert_eq!(
        frame.body,
        leyline_core::marain_codec::FrameBody::Aspect(d_v03.clone())
    );
    let v1 = leyline_core::marain_codec::encode_aspect_compact_v1(&d_v03).unwrap();
    assert!(v1.starts_with("@aspect ["), "{v1}");
    assert!(leyline_core::marain_codec::decode(&v1).is_err());
    assert_eq!(
        leyline_core::marain_codec::decode_aspect_line(&v1).unwrap(),
        d_v03
    );

    // `--orth aspect` is a whole frame in the default Marain format.
    assert!(run(None, &["--orth", "aspect", "lib.rs"]).starts_with("@1.0 "));
    assert!(run(Some("marain-v03"), &["--orth", "aspect", "lib.rs"]).starts_with("@ok/0.3 "));

    // JSON keeps the v0.3 compact line in its `aspect` field.
    let json_out: Value =
        serde_json::from_str(&run(None, &["aspect", "--format", "json", "lib.rs"])).unwrap();
    assert_eq!(json_out["aspect"], json!(v03));

    // Writ store holding both line forms: both are exact matches, in either env.
    let writs_path = dir.path().join("writs.json");
    let writ = |id: &str, digest: &str| {
        json!({"writ_id": id, "ruling": "permit", "aspect_digest": digest, "threshold": "",
               "rationale_summary": "checked", "petition_id": format!("p-{id}"),
               "decided_at": "2026-12-14T00:00:00Z"})
    };
    std::fs::write(
        &writs_path,
        json!({"format": "leyline-writs/1", "writs": [writ("w-v1", &v1), writ("w-v03", &v03)]})
            .to_string(),
    )
    .unwrap();
    for env in [None, Some("marain-v03")] {
        let wm: Value = serde_json::from_str(&run(
            env,
            &[
                "writ-match",
                "--format",
                "json",
                "--writs",
                writs_path.to_str().unwrap(),
                "lib.rs",
            ],
        ))
        .unwrap();
        let mut exact: Vec<String> = wm["matches"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|m| {
                m["match_reasons"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r == "exact_aspect")
            })
            .map(|m| m["writ"]["writ_id"].as_str().unwrap().to_owned())
            .collect();
        exact.sort();
        assert_eq!(exact, ["w-v03", "w-v1"], "env={env:?}: {wm}");
    }

    // Tremor store holding both line forms on unrelated subjects: both hit via the digest.
    let tremors_path = dir.path().join("tremors.json");
    let tremor = |run_id: &str, digest: &str| {
        json!({"kind": "retry_pressure", "subject": "elsewhere.rs:x", "value": 2.0, "weight": 1.0,
               "aspect_digest": digest, "run_id": run_id, "observed_at": "2026-12-14T00:00:00Z",
               "model": "m", "baseline": 1.0})
    };
    std::fs::write(
        &tremors_path,
        json!({"format": "leyline-tremors/1", "tremors": [tremor("t-v1", &v1), tremor("t-v03", &v03)]})
            .to_string(),
    )
    .unwrap();
    let st: Value = serde_json::from_str(&run(
        None,
        &[
            "strain",
            "--format",
            "json",
            "--tremors",
            tremors_path.to_str().unwrap(),
            "lib.rs",
        ],
    ))
    .unwrap();
    let mut runs: Vec<String> = st["recent_tremors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["run_id"].as_str().unwrap().to_owned())
        .collect();
    runs.sort();
    assert_eq!(runs, ["t-v03", "t-v1"], "{st}");
}

/// Bandit Bob Stage 3 L1: a bad LEYLINE_MARAIN_FORMAT used to make every command exit 1, even
/// JSON-only ones. It is now read only where a Marain default is needed, and still fails closed
/// there.
#[test]
fn bad_marain_format_env_only_fails_where_a_marain_default_is_needed() {
    let dir = aspect_fixture();
    let bad = Some("x");
    let ok_cases: &[&[&str]] = &[
        &["index"],
        &["find", "alpha", "--format", "json"],
        &["find", "alpha"],
        &[
            "claim-check",
            "--action",
            "verify",
            "--claims",
            r#"[{"claim_id":"c1"}]"#,
        ],
        &["aspect", "lib.rs"],
        &["aspect", "--format", "json", "lib.rs"],
        &["--orth", "find", "alpha", "--format", "marain-v03"],
        &["--orth", "aspect", "--format", "marain-1", "lib.rs"],
    ];
    for args in ok_cases {
        let out = run_leyline_env(dir.path(), bad, args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("LEYLINE_MARAIN_FORMAT"),
            "{args:?} must not read the env var: {stderr}"
        );
        if args[0] == "claim-check" {
            // claim-check reports through its exit code (5 = stale_detected) and JSON body.
            let body: Value = serde_json::from_slice(&out.stdout).expect("claim-check JSON");
            assert_eq!(body["format"], "scry-trace/1", "{stderr}");
        } else {
            assert!(out.status.success(), "{args:?}: {stderr}");
        }
    }
    let fail_cases: &[&[&str]] = &[
        &["--orth", "find", "alpha"],
        &["--orth", "aspect", "lib.rs"],
        &["--orth", "strain", "lib.rs"],
        &["mcp"],
    ];
    for args in fail_cases {
        let out = run_leyline_env(dir.path(), bad, args);
        assert!(!out.status.success(), "{args:?} must fail closed");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("LEYLINE_MARAIN_FORMAT must be marain-1 or marain-v03"),
            "{args:?}: {stderr}"
        );
    }
}

#[test]
fn cli_db_in_memory_and_literal_file_uri_disabled() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("src/lib.rs"), "pub fn ping() -> u32 { 1 }\n").unwrap();

    // 1. `--db :memory:` succeeds cleanly without creating a `:memory:` file on disk.
    let mem_out = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .current_dir(dir.path())
        .args(["--root", "repo", "--db", ":memory:", "index"])
        .output()
        .unwrap();
    assert!(
        mem_out.status.success(),
        "--db :memory: failed: {}",
        String::from_utf8_lossy(&mem_out.stderr)
    );
    assert!(
        !dir.path().join(":memory:").exists(),
        ":memory: must not create an on-disk file"
    );

    // 2. With an existing parent directory (CWD), a `file:` URI query string is NOT interpreted
    //    as SQLite URI mode=memory; instead SQLite opens the literal path on disk (proving
    //    SQLITE_OPEN_URI is disabled).
    let literal_name = "file:uri_literal.sqlite?mode=memory";
    let lit_out = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .current_dir(dir.path())
        .args(["--root", "repo", "--db", literal_name, "index"])
        .output()
        .unwrap();
    assert!(
        lit_out.status.success(),
        "literal file: name failed: {}",
        String::from_utf8_lossy(&lit_out.stderr)
    );
    assert!(
        dir.path().join(literal_name).is_file(),
        "SQLITE_OPEN_URI must be disabled so `{literal_name}` opens as a literal file, not memory"
    );
}
