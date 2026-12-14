use super::*;

fn setup_db(root: &Path) -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(include_str!("schema.sql")).unwrap();
    conn.execute("CREATE TABLE project(root TEXT PRIMARY KEY)", [])
        .unwrap();
    conn.execute("INSERT INTO project VALUES(?)", [root.to_str().unwrap()])
        .unwrap();
    conn.execute_batch(include_str!("v2.sql")).unwrap();
    conn.execute_batch(include_str!("v3.sql")).unwrap();
    conn
}

fn insert_node(conn: &Connection, id: &str, file_path: &str, sha: &str) {
    conn.execute(
        "INSERT OR REPLACE INTO files(file_path,language,mtime_ns,sha256,line_count,last_indexed_at,ctime_ns) VALUES(?1,'rust',0,?2,1,0,0)",
        params![file_path, sha],
    )
    .unwrap();
    conn.execute(
        "INSERT OR REPLACE INTO nodes(id,file_path,name,kind,start_line,end_line,start_byte,end_byte,signature,signature_hash,body_hash,doc_hash,quarantined)
         VALUES(?1,?2,'sym','function',1,1,0,10,'fn sym()','s','b','d',0)",
        params![id, file_path],
    )
    .unwrap();
}

#[test]
fn query_read_rejects_root_escape_symlink_and_oversized_file() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("secret.rs");
    fs::write(&secret, "pub fn secret() {}\n").unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();

    let conn = setup_db(dir.path());

    // 1. Root-escaping path in SQLite cache
    insert_node(&conn, "esc:secret", "../secret.rs", "deadbeef");
    let esc_err = read(&conn, dir.path(), "esc:secret", false)
        .unwrap_err()
        .to_string();
    assert!(
        esc_err.contains("root-escaping") || esc_err.contains("invalid"),
        "expected root-escape error, got: {esc_err}"
    );

    // 2. Direct symlink file and intermediate symlink directory
    #[cfg(unix)]
    {
        let link_file = dir.path().join("src/linked.rs");
        std::os::unix::fs::symlink(&secret, &link_file).unwrap();
        insert_node(&conn, "sym:link", "src/linked.rs", "deadbeef");
        let sym_err = read(&conn, dir.path(), "sym:link", false)
            .unwrap_err()
            .to_string();
        assert!(
            sym_err.contains("refusing symlink"),
            "expected symlink error, got: {sym_err}"
        );

        let link_dir = dir.path().join("src/linkdir");
        std::os::unix::fs::symlink(outside.path(), &link_dir).unwrap();
        insert_node(&conn, "sym:dir", "src/linkdir/secret.rs", "deadbeef");
        let dir_err = read(&conn, dir.path(), "sym:dir", false)
            .unwrap_err()
            .to_string();
        assert!(
            dir_err.contains("refusing symlink"),
            "expected intermediate symlink error, got: {dir_err}"
        );
    }

    // 3. Oversized regular file (> MAX_READ_FILE_BYTES)
    let huge = dir.path().join("src/huge.rs");
    fs::write(
        &huge,
        format!(
            "pub fn big() {{}}\n// {}\n",
            "a".repeat(MAX_READ_FILE_BYTES + 64)
        ),
    )
    .unwrap();
    insert_node(&conn, "sym:huge", "src/huge.rs", "deadbeef");
    let huge_err = read(&conn, dir.path(), "sym:huge", false)
        .unwrap_err()
        .to_string();
    assert!(
        huge_err.contains("exceeds"),
        "expected size-cap error, got: {huge_err}"
    );
}

#[test]
fn regression_bb_r18_0013_frontier_distinct_queries_strict_types_and_confined_open() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("src/lib.rs"),
        "pub fn alpha() { beta(); }\npub fn beta() {}\n",
    )
    .unwrap();

    let mut engine = Engine::open(dir.path(), &dir.path().join("db.sqlite")).unwrap();
    // Visit beta once first so subsequent deps calls do not expand the visited set.
    let _ = engine
        .run(
            "read",
            &json!({"symbol_id": "src/lib.rs:beta", "task_id": "t1"}),
        )
        .unwrap();

    // 1. Distinct deps directions on the same symbol must NOT trigger false-positive warn/halt.
    for dir_arg in ["in", "out", "both"] {
        let res = engine
            .run(
                "deps",
                &json!({"symbol_id": "src/lib.rs:alpha", "direction": dir_arg, "task_id": "t1"}),
            )
            .unwrap();
        assert_eq!(
            res["_meta"]["loop_signal"]["action"], "ok",
            "distinct deps direction={dir_arg} must not warn/halt: {res}"
        );
        assert_eq!(res["_meta"]["loop_signal"]["hit_count"], 1);
    }

    // Repeating the exact same deps query MUST warn then halt.
    let repeat2 = engine
        .run(
            "deps",
            &json!({"symbol_id": "src/lib.rs:alpha", "direction": "in", "task_id": "t1"}),
        )
        .unwrap();
    assert_eq!(repeat2["_meta"]["loop_signal"]["action"], "warn");
    assert_eq!(repeat2["_meta"]["loop_signal"]["repeated_exact"], true);

    // Visiting an unrelated new node must NOT wipe alpha's loop streak.
    fs::write(dir.path().join("src/extra.rs"), "pub fn gamma() {}\n").unwrap();
    let novel = engine
        .run(
            "read",
            &json!({"symbol_id": "src/extra.rs:gamma", "task_id": "t1"}),
        )
        .unwrap();
    assert_eq!(novel["_meta"]["loop_signal"]["action"], "ok");

    let repeat3 = engine
        .run(
            "deps",
            &json!({"symbol_id": "src/lib.rs:alpha", "direction": "in", "task_id": "t1"}),
        )
        .unwrap();
    assert_eq!(
        repeat3["_meta"]["loop_signal"]["action"], "halt",
        "unrelated node discovery must not wipe existing loop streak: {repeat3}"
    );

    // 2. Wrong-type JSON params in find and deps must fail closed, not silently coerce.
    let conn = setup_db(dir.path());
    assert!(find(&conn, dir.path(), &json!({"query": "alpha", "detail": 123})).is_err());
    assert!(find(&conn, dir.path(), &json!({"query": "alpha", "kind": 42})).is_err());
    assert!(find(&conn, dir.path(), &json!({"query": "alpha", "limit": "5"})).is_err());
    assert!(
        deps(
            &conn,
            &json!({"symbol_id": "src/lib.rs:alpha", "direction": 1})
        )
        .is_err()
    );
    assert!(
        deps(
            &conn,
            &json!({"symbol_id": "src/lib.rs:alpha", "hops": "2"})
        )
        .is_err()
    );
    assert!(
        deps(
            &conn,
            &json!({"symbol_id": "src/lib.rs:alpha", "edge_kinds": "CALLS"})
        )
        .is_err()
    );
    assert!(
        deps(
            &conn,
            &json!({"symbol_id": "src/lib.rs:alpha", "edge_kinds": [123]})
        )
        .is_err()
    );

    // 3. Regular file read through openat/O_NOFOLLOW succeeds for regular file and rejects directory.
    let ok_src = read_confined_regular_file(dir.path(), "src/lib.rs").unwrap();
    assert!(ok_src.contains("pub fn alpha"));
    assert!(read_confined_regular_file(dir.path(), "src").is_err());

    // Kills foil-leyline-290f233c: exact MAX_READ_FILE_BYTES regular file must succeed (`<=`, not `<`).
    let exact_bytes = vec![b'a'; MAX_READ_FILE_BYTES];
    fs::write(dir.path().join("src/exact.rs"), &exact_bytes).unwrap();
    let exact_src = read_confined_regular_file(dir.path(), "src/exact.rs")
        .expect("exact MAX_READ_FILE_BYTES file must be accepted");
    assert_eq!(exact_src.len(), MAX_READ_FILE_BYTES);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn whet_r30_openat_accepts_fd_zero_for_nested_dir() {
    // Kills foil-leyline-4c47d88a (`if fd < 0` -> `if fd <= 0` in open_repo_file_nofollow).
    // Spawn a single-threaded child of this test binary so closing fd 0 cannot race with
    // other tests in the parent process.
    if std::env::var_os("LEYLINE_WHET_FD0_CHILD").is_some() {
        unsafe extern "C" {
            fn close(fd: i32) -> i32;
        }
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("a/b");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("leaf.rs"), "pub fn ok() {}\n").unwrap();
        // Free fd 0: File::open(root) gets fd 0, openat("a") gets fd >= 1 and drops root (freeing fd 0),
        // so openat("b") receives fd == 0.
        // SAFETY: Single-threaded dedicated child process; closing stdin is intentional here.
        unsafe {
            let _ = close(0);
        }
        let src = read_confined_regular_file(dir.path(), "a/b/leaf.rs")
            .expect("openat returning fd == 0 must succeed");
        assert_eq!(src, "pub fn ok() {}\n");
        return;
    }

    let exe = std::env::current_exe().expect("current_exe");
    let output = std::process::Command::new(exe)
        .env("LEYLINE_WHET_FD0_CHILD", "1")
        .args([
            "--exact",
            "query::tests::whet_r30_openat_accepts_fd_zero_for_nested_dir",
            "--test-threads=1",
            "--nocapture",
        ])
        .output()
        .expect("spawn fd0 child test");
    assert!(
        output.status.success(),
        "fd0 child test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
#[test]
fn regression_bb_r22_0013_open_confined_regular_file_rejects_symlink_root() {
    let dir = tempfile::tempdir().unwrap();
    let real_root = dir.path().join("real_root");
    fs::create_dir_all(real_root.join("src")).unwrap();
    fs::write(real_root.join("src/a.rs"), "pub fn a() {}\n").unwrap();
    let link_root = dir.path().join("link_root");
    std::os::unix::fs::symlink(&real_root, &link_root).unwrap();

    let err = open_confined_regular_file(&link_root, "src/a.rs").unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("refusing symlink or non-directory repo root"),
        "symlinked repo root must fail closed with O_NOFOLLOW, got: {msg}"
    );
    // Real non-symlink root still succeeds.
    assert!(open_confined_regular_file(&real_root, "src/a.rs").is_ok());
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn whet_r32_openat_accepts_fd_zero_for_leaf_file() {
    // Kills foil-leyline-f8502657 (`if fd < 0` -> `if fd <= 0` on leaf openat in open_repo_file_nofollow).
    if std::env::var_os("LEYLINE_WHET_R32_LEAF_FD0_CHILD").is_some() {
        unsafe extern "C" {
            fn close(fd: i32) -> i32;
        }
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("a");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("leaf.rs"), "pub fn leaf() {}\n").unwrap();
        // Free fd 0: File::open(root) gets fd 0, openat("a") gets fd >= 1 and drops root (freeing fd 0),
        // so the leaf openat("leaf.rs") receives fd == 0.
        // SAFETY: Single-threaded dedicated child process; closing stdin is intentional here.
        unsafe {
            let _ = close(0);
        }
        let src = read_confined_regular_file(dir.path(), "a/leaf.rs")
            .expect("leaf openat returning fd == 0 must succeed");
        assert_eq!(src, "pub fn leaf() {}\n");
        return;
    }

    let exe = std::env::current_exe().expect("current_exe");
    let output = std::process::Command::new(exe)
        .env("LEYLINE_WHET_R32_LEAF_FD0_CHILD", "1")
        .args([
            "--exact",
            "query::tests::whet_r32_openat_accepts_fd_zero_for_leaf_file",
            "--test-threads=1",
            "--nocapture",
        ])
        .output()
        .expect("spawn leaf fd0 child test");
    assert!(
        output.status.success(),
        "leaf fd0 child test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn bb_r24_0002_ident_claim_invalidates_on_body_rewrite_and_validates_claim_ids_and_types() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("lib.rs");
    fs::write(&file, "pub fn check() -> i32 { let token = 1; token }\n").unwrap();
    let mut engine = Engine::open(dir.path(), &dir.path().join("idx.db")).unwrap();

    let sym = engine
        .run("read", &json!({"symbol_id": "lib.rs:check"}))
        .unwrap();
    assert_eq!(sym["status"], "ok");

    // 1. Anchor tier=ident claim on lib.rs:check with bound_ident=token.
    let anchored = engine
        .run(
            "claim-check",
            &json!({
                "action": "anchor",
                "claims": [{
                    "claim_id": " c_ident ",
                    "symbol_id": sym["symbol_id"],
                    "tier": "ident",
                    "bound_ident": "token",
                    "expected_sig_hash": sym["signature_hash"],
                    "expected_body_hash": sym["body_hash"],
                    "expected_doc_hash": sym["doc_hash"],
                    "status": "TRUE"
                }]
            }),
        )
        .unwrap();
    assert_eq!(anchored["status"], "ok");
    assert_eq!(
        anchored["nodes"][0]["id"], "c_ident",
        "claim_id must be trimmed on anchor"
    );

    // 2. Duplicate trimmed claim_id in same batch must fail closed.
    assert!(
        engine
            .run(
                "claim-check",
                &json!({
                    "action": "verify",
                    "claims": [
                        {"claim_id": "c_ident"},
                        {"claim_id": " c_ident "}
                    ]
                }),
            )
            .is_err()
    );

    // 3. Invisible or control-char claim_ids must fail closed.
    for bad_id in ["\u{200b}", "c1\u{200b}", "c1\x1b", "\x00", "c1\n"] {
        assert!(
            engine
                .run(
                    "claim-check",
                    &json!({
                        "action": "verify",
                        "claims": [{"claim_id": bad_id}]
                    }),
                )
                .is_err(),
            "bad claim_id {bad_id:?} must fail closed"
        );
    }

    // 4. Wrong-typed JSON fields in verify must fail closed (never silently coerced).
    for bad_item in [
        json!({"claim_id": "c_ident", "symbol_id": 123}),
        json!({"claim_id": "c_ident", "tier": true}),
        json!({"claim_id": "c_ident", "bound_ident": 42}),
        json!({"claim_id": "c_ident", "expected_sig_hash": []}),
        json!({"claim_id": "c_ident", "expected_body_hash": {}}),
        json!({"claim_id": "c_ident", "expected_doc_hash": 0}),
        json!({"claim_id": "c_ident", "status": false}),
    ] {
        assert!(
            engine
                .run(
                    "claim-check",
                    &json!({
                        "action": "verify",
                        "claims": [bad_item]
                    }),
                )
                .is_err(),
            "wrong-typed field must fail closed"
        );
    }

    // 5. Completely rewrite body while keeping local `token` (shifting de Bruijn slot $0 -> $2).
    fs::write(
        &file,
        "pub fn check() -> i32 { let a = 100; let b = 200; let token = 99999; a - b - token }\n",
    )
    .unwrap();
    let idx = engine.run("index", &json!({})).unwrap();
    let inv = idx["_meta"]["invalidated_claims"].as_array().unwrap();
    assert!(
        inv.contains(&json!("c_ident")),
        "body rewrite must invalidate tier=ident claim, got: {idx}"
    );
    let verified = engine
        .run(
            "claim-check",
            &json!({
                "action": "verify",
                "claims": [{"claim_id": "c_ident"}]
            }),
        )
        .unwrap();
    assert_eq!(
        verified["nodes"][0]["status"], "UNKNOWN",
        "tier=ident claim must verify as UNKNOWN after body rewrite"
    );
}

#[test]
fn regression_bb_r25_0013_find_quarantined_k3_consistent_with_read_and_deps() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("src/broken.rs"),
        "pub fn secret_check() -> i32 { let x = ; 42 }\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("src/healthy.rs"),
        "pub fn healthy_fn() -> i32 { 7 }\n",
    )
    .unwrap();

    let db = dir.path().join("index.db");
    let mut engine = Engine::open(dir.path(), &db).unwrap();
    engine.run("index", &json!({})).unwrap();

    // Confirm read and deps report quarantined.
    let read_res = engine
        .run("read", &json!({"symbol_id": "src/broken.rs:secret_check"}))
        .unwrap();
    assert_eq!(read_res["status"], "quarantined");
    let deps_res = engine
        .run("deps", &json!({"symbol_id": "src/broken.rs:secret_check"}))
        .unwrap();
    assert_eq!(deps_res["status"], "quarantined");

    // Exact symbol_id and bare symbol name must report status=quarantined across all detail levels.
    for q in ["src/broken.rs:secret_check", "secret_check"] {
        for detail in ["fold", "preview", "full"] {
            let res = engine
                .run("find", &json!({"query": q, "detail": detail}))
                .unwrap();
            assert_eq!(
                res["status"], "quarantined",
                "find({q}, {detail}) must return status=quarantined, not not_found: {res}"
            );
            assert_eq!(res["quarantined"], json!(true));
            let matches = res["matches"].as_array().unwrap();
            assert!(
                matches
                    .iter()
                    .any(|m| m["symbol_id"] == "src/broken.rs:secret_check"
                        && m["quarantined"] == json!(true)),
                "find({q}, {detail}) must list quarantined match: {res}"
            );

            // Marain v0.3 projection must emit PETITION and @quarantined (never @not_found).
            let (_json_v03, wire_v03) = engine
                .run_marain_v03("find", &json!({"query": q, "detail": detail}))
                .unwrap();
            assert_eq!(
                crate::marain::parse_v03_illocution(&wire_v03).unwrap(),
                "PETITION",
                "Marain find({q}, {detail}) must emit act=PETITION: {wire_v03}"
            );
            assert!(
                wire_v03.contains("@quarantined sym=src/broken.rs:secret_check"),
                "Marain find({q}, {detail}) must emit @quarantined: {wire_v03}"
            );
            assert!(
                !wire_v03.contains("@not_found"),
                "Marain find({q}, {detail}) must never emit @not_found: {wire_v03}"
            );
        }
    }

    // Genuinely missing symbol still returns not_found.
    let missing = engine
        .run("find", &json!({"query": "totally_absent_symbol_xyz"}))
        .unwrap();
    assert_eq!(missing["status"], "not_found");
    assert_eq!(missing["do_not_infer"], json!(true));
}

#[test]
fn whet_r37_fold_node_quarantined_flag_matches_db() {
    // Kills foil-leyline-53f6963e (`"quarantined": i(8)? != 0` -> `== 0` in fold branch).
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("ok.rs"), "pub fn clean_alpha() -> i32 { 1 }\n").unwrap();

    let mut engine = crate::Engine::open(dir.path(), &dir.path().join("idx.db")).unwrap();
    engine.run("index", &json!({})).unwrap();

    let res = engine
        .run("find", &json!({"query": "clean_alpha", "detail": "fold"}))
        .unwrap();
    let matches = res["matches"].as_array().unwrap();
    let item = matches
        .iter()
        .find(|m| m["symbol_id"] == "src/ok.rs:clean_alpha")
        .expect("clean_alpha must appear in fold results");
    assert_eq!(
        item["quarantined"],
        json!(false),
        "non-quarantined fold node must report quarantined=false"
    );
}

#[test]
fn regression_bb_r26_0013_frontier_refinement_near_dup_reset_and_stable_key() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(
        src.join("lib.rs"),
        "pub fn alpha_calc() -> i32 { 1 }\npub struct AlphaStruct;\n",
    )
    .unwrap();

    let mut engine = crate::Engine::open(dir.path(), &dir.path().join("idx.db")).unwrap();
    engine.run("index", &json!({})).unwrap();

    // 1. Progressive refinement (fold -> preview -> full) must NOT trigger warn/halt.
    for detail in ["fold", "preview", "full"] {
        let res = engine
            .run(
                "find",
                &json!({"query": "alpha_calc", "detail": detail, "task_id": "t_refine"}),
            )
            .unwrap();
        assert_eq!(
            res["_meta"]["loop_signal"]["action"], "ok",
            "progressive detail={detail} refinement must stay ok: {res}"
        );
        assert_eq!(res["_meta"]["loop_signal"]["hit_count"], 1);
    }

    // Distinct kind and limit parameters must also remain independent scopes.
    let k_fn = engine
        .run(
            "find",
            &json!({"query": "alpha_calc", "kind": "function", "task_id": "t_refine"}),
        )
        .unwrap();
    assert_eq!(k_fn["_meta"]["loop_signal"]["action"], "ok");
    let l_25 = engine
        .run(
            "find",
            &json!({"query": "alpha_calc", "limit": 25, "task_id": "t_refine"}),
        )
        .unwrap();
    assert_eq!(l_25["_meta"]["loop_signal"]["action"], "ok");

    // Repeating the exact same (detail, kind, limit, query) still warns then halts.
    let r2 = engine
        .run(
            "find",
            &json!({"query": "alpha_calc", "detail": "full", "task_id": "t_refine"}),
        )
        .unwrap();
    assert_eq!(r2["_meta"]["loop_signal"]["action"], "warn");
    let r3 = engine
        .run(
            "find",
            &json!({"query": "alpha_calc", "detail": "full", "task_id": "t_refine"}),
        )
        .unwrap();
    assert_eq!(r3["_meta"]["loop_signal"]["action"], "halt");

    // 2. When a near-duplicate text query expands visited nodes, prior near-duplicate rows
    //    must be cleared so the next call does not immediately sum stale hit_counts to halt.
    let conn = setup_db(dir.path());
    let q1 = json!({"query": "one two three four five", "detail": "preview"});
    let q2 = json!({"query": "one two three four five six", "detail": "preview"});
    let res_a = json!({"matches": [{"symbol_id": "src/lib.rs:sym_a"}]});
    let res_b = json!({"matches": [{"symbol_id": "src/lib.rs:sym_b"}]});

    let f1 = frontier(&conn, "t_nd", "find", &q1, &res_a).unwrap();
    assert_eq!(f1["action"], "ok");
    // q2 is >0.8 similar (5/6 = 0.833) AND discovers a new node sym_b (expanded == true).
    let f2 = frontier(&conn, "t_nd", "find", &q2, &res_b).unwrap();
    assert_eq!(f2["action"], "ok");
    // Repeating q2 with no new nodes must warn (hit_count == 2), NOT halt (hit_count == 3)
    // from a stale pre-expansion q1 row.
    let f3 = frontier(&conn, "t_nd", "find", &q2, &res_b).unwrap();
    assert_eq!(f3["action"], "warn");
    assert_eq!(f3["hit_count"], 2);

    // 3. History must not split when matches[0] ordering flips between identical queries.
    let q_order = json!({"query": "alpha_calc", "detail": "preview"});
    let res_ab = json!({"matches": [{"symbol_id": "src/a.rs:x"}, {"symbol_id": "src/b.rs:y"}]});
    let res_ba = json!({"matches": [{"symbol_id": "src/b.rs:y"}, {"symbol_id": "src/a.rs:x"}]});
    let o1 = frontier(&conn, "t_order", "find", &q_order, &res_ab).unwrap();
    assert_eq!(o1["action"], "ok");
    let o2 = frontier(&conn, "t_order", "find", &q_order, &res_ba).unwrap();
    assert_eq!(o2["action"], "warn");
    assert_eq!(o2["hit_count"], 2);
    let o3 = frontier(&conn, "t_order", "find", &q_order, &res_ab).unwrap();
    assert_eq!(o3["action"], "halt");
    assert_eq!(o3["hit_count"], 3);
}
