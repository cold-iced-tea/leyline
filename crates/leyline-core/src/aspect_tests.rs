use super::*;

#[test]
fn normalize_rel_path_rejects_empty_dots_absolute_and_traversal() {
    assert_eq!(normalize_rel_path(""), None);
    assert_eq!(normalize_rel_path("   "), None);
    assert_eq!(normalize_rel_path("."), None);
    assert_eq!(normalize_rel_path("./."), None);
    assert_eq!(normalize_rel_path("././"), None);
    assert_eq!(normalize_rel_path("/dev/null"), None);
    assert_eq!(normalize_rel_path("/etc/passwd"), None);
    assert_eq!(normalize_rel_path("../secret.rs"), None);
    assert_eq!(normalize_rel_path("src/../../secret.rs"), None);
    assert_eq!(
        normalize_rel_path("./src/lib.rs"),
        Some("src/lib.rs".into())
    );
    assert_eq!(normalize_rel_path("./../secret.rs"), None);
    assert_eq!(normalize_rel_path(".//etc/passwd"), None);
    #[cfg(unix)]
    assert_eq!(
        normalize_rel_path("src/weird 'q' \"d\" \\b.rs"),
        Some("src/weird 'q' \"d\" \\b.rs".into())
    );
}

#[cfg(unix)]
#[test]
fn diogenes_0013_aspect_preserves_literal_backslash_filenames_and_rejects_traversal() {
    let dir = tempfile::tempdir().unwrap();
    let src_dir = dir.path().join("src");
    fs::create_dir_all(&src_dir).unwrap();
    let weird_name = "weird 'q' \"d\" \\b.rs";
    fs::write(
        src_dir.join(weird_name),
        "pub fn long_fn(x: i32) -> bool { if x == 1 { return true; } false }\n",
    )
    .unwrap();
    let db = dir.path().join("index.db");
    let mut engine = Engine::open(dir.path(), &db).unwrap();
    engine.run("index", &json!({})).unwrap();

    let rel = format!("src/{weird_name}");
    let report = engine.aspect(std::slice::from_ref(&rel), None).unwrap();
    assert_eq!(report.files, vec![rel]);
    assert!(
        report.digest.sigils.iter().any(|s| s == "fn:long_fn"),
        "aspect must resolve indexed symbol in literal-backslash file, got: {:?}",
        report.digest.sigils
    );
    assert!(
        !report.digest.sigils.iter().any(|s| s == "fl:b.rs"),
        "aspect must not mangle literal backslash into fl:b.rs: {:?}",
        report.digest.sigils
    );

    // Traversal and absolute paths remain strictly rejected.
    assert!(engine.aspect(&["../secret.rs".into()], None).is_err());
    assert!(engine.aspect(&["/etc/passwd".into()], None).is_err());
}

#[test]
fn parse_unified_diff_filters_context_lines_and_enforces_fallback_cap() {
    let mut diff = String::from(
        "diff --git a/src/new.rs b/src/new.rs\n\
         --- /dev/null\n\
         +++ b/src/new.rs\n\
         @@ -0,0 +1,3 @@\n\
         context line that must never enter raw_hunk_lines\n\
         +fn added_one() {}\n\
         -fn removed_one() {}\n\
         --- \n\
         +++ /dev/null\n",
    );
    for i in 0..(MAX_FALLBACK_HUNKS + 32) {
        diff.push_str(&format!("+let x_{i} = {i};\n"));
    }
    let parsed = parse_unified_diff(&diff).unwrap();
    assert!(parsed.files.contains_key("src/new.rs"));
    assert!(!parsed.files.contains_key("/dev/null"));
    assert_eq!(parsed.raw_hunk_lines.len(), MAX_FALLBACK_HUNKS);
    assert!(
        parsed
            .raw_hunk_lines
            .iter()
            .all(|l| (l.starts_with('+') && !l.starts_with("+++"))
                || (l.starts_with('-') && !l.starts_with("---"))),
        "only +/- hunk lines should be recorded in raw_hunk_lines"
    );
}

#[test]
fn parse_unified_diff_rejects_path_traversal_and_absolute_headers() {
    for bad_diff in [
        "--- a/../../etc/passwd\n+++ b/../../etc/passwd\n@@ -1 +1 @@\n+x\n",
        "--- /dev/null\n+++ b/../../etc/passwd\n@@ -0,0 +1 @@\n+x\n",
        "--- /etc/passwd\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n",
        "--- a/src/lib.rs\n+++ /etc/shadow\n@@ -1 +1 @@\n+x\n",
    ] {
        assert!(
            parse_unified_diff(bad_diff).is_err(),
            "must reject traversal/absolute diff header: {bad_diff}"
        );
    }
}

#[test]
fn parse_unified_diff_ignores_plus_plus_and_minus_minus_lines_inside_hunk() {
    // Added line `++ ../escape` renders as `+++ ../escape` inside the hunk;
    // must NOT trigger path-escape DoS or inject a file header.
    let dos_diff = "--- a/src/lib.rs\n\
                    +++ b/src/lib.rs\n\
                    @@ -1 +1,2 @@\n \
                    pub fn f() {}\n\
                    +++ ../escape\n";
    let parsed = parse_unified_diff(dos_diff).expect("hunk line +++ must not DoS parser");
    assert_eq!(
        parsed.files.keys().cloned().collect::<Vec<_>>(),
        vec!["src/lib.rs"]
    );
    assert!(parsed.raw_hunk_lines.iter().any(|l| l == "+++ ../escape"));

    // Added line `++ crates/injected/secret.rs` inside hunk must NOT inject touched_files.
    let inject_diff = "--- a/src/lib.rs\n\
                       +++ b/src/lib.rs\n\
                       @@ -1 +1,2 @@\n \
                       pub fn f() {}\n\
                       +++ crates/injected/secret.rs\n\
                       --- a/src/next.rs\n\
                       +++ b/src/next.rs\n\
                       @@ -1 +1 @@\n\
                       -old\n\
                       +new\n";
    let parsed2 = parse_unified_diff(inject_diff).unwrap();
    let keys: Vec<String> = parsed2.files.keys().cloned().collect();
    assert_eq!(keys, vec!["src/lib.rs", "src/next.rs"]);
    assert!(!parsed2.files.contains_key("crates/injected/secret.rs"));

    // Removed line `-- ../escape` renders as `--- ../escape` inside the hunk;
    // must NOT trigger path-escape DoS.
    let del_diff = "--- a/src/lib.rs\n\
                    +++ b/src/lib.rs\n\
                    @@ -1,2 +1 @@\n \
                    pub fn f() {}\n\
                    --- ../escape\n";
    let parsed3 = parse_unified_diff(del_diff).expect("hunk line --- must not DoS parser");
    assert_eq!(
        parsed3.files.keys().cloned().collect::<Vec<_>>(),
        vec!["src/lib.rs"]
    );
}

#[cfg(unix)]
#[test]
fn aspect_rejects_intermediate_symlink_directory_for_diff_and_patch() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let outside_diff = outside.path().join("attack.diff");
    let outside_patch = outside.path().join("attack.patch");
    let valid_diff = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-a\n+b\n";
    fs::write(&outside_diff, valid_diff).unwrap();
    fs::write(&outside_patch, valid_diff).unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(dir.path().join("src/lib.rs"), "pub fn f() {}\n").unwrap();

    let link_dir = dir.path().join("linked_dir");
    symlink(outside.path(), &link_dir).unwrap();

    let db = dir.path().join("index.db");
    let mut engine = Engine::open(dir.path(), &db).unwrap();

    // Relative path through intermediate symlink dir must fail closed.
    assert!(
        engine
            .aspect(&["linked_dir/attack.diff".to_owned()], None)
            .is_err()
    );
    assert!(
        engine
            .aspect(&["linked_dir/attack.patch".to_owned()], None)
            .is_err()
    );

    // Absolute path through intermediate symlink dir must also fail closed.
    let abs_diff = link_dir.join("attack.diff");
    assert!(
        engine
            .aspect(&[abs_diff.to_str().unwrap().to_owned()], None)
            .is_err()
    );
}

#[test]
fn looks_like_unified_diff_and_sink_guard_name_heuristics() {
    // Each OR branch in looks_like_unified_diff tested in isolation.
    assert!(looks_like_unified_diff("diff --git a/x b/x"));
    assert!(looks_like_unified_diff("--- a/x"));
    assert!(looks_like_unified_diff("hdr\n+++ b/x"));
    assert!(looks_like_unified_diff("hdr\n@@ -1 +1 @@"));
    assert!(!looks_like_unified_diff("src/lib.rs"));

    // Each OR branch in infer_sink_or_guard_from_name tested in isolation.
    for kw in ["exec", "write", "apply", "delete", "send"] {
        assert_eq!(
            infer_sink_or_guard_from_name(&format!("do_{kw}_op")),
            Some("sink"),
            "expected sink for {kw}"
        );
    }
    for kw in ["verify", "check", "validate", "guard", "redact", "auth"] {
        assert_eq!(
            infer_sink_or_guard_from_name(&format!("do_{kw}_op")),
            Some("guard"),
            "expected guard for {kw}"
        );
    }
    assert_eq!(infer_sink_or_guard_from_name("checkInput"), Some("guard"));
    assert_eq!(
        infer_sink_or_guard_from_name("verifySignature"),
        Some("guard")
    );
    // Negated / unchecked methods must never be treated as guards.
    for non_guard in [
        "unreachable_unchecked",
        "std::hint::unreachable_unchecked",
        "get_unchecked",
        "from_utf8_unchecked",
        "getUnchecked",
        "unverified_read",
        "unguarded_call",
        "unvalidated",
        "unauthenticated",
        "skip_check",
        "bypass_auth",
        "compute_sum",
    ] {
        assert_eq!(
            infer_sink_or_guard_from_name(non_guard),
            None,
            "must not classify {non_guard} as guard or sink"
        );
    }
}

#[test]
fn aspect_engine_hunk_filtering_deleted_file_caps_and_fallback_motif() {
    let dir = tempfile::tempdir().unwrap();
    let src_dir = dir.path().join("src");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(
        src_dir.join("a.rs"),
        "pub fn top_fn() -> i32 {\n    bot_fn()\n}\n\npub fn bot_fn() -> i32 {\n    2\n}\n",
    )
    .unwrap();
    let db = dir.path().join("index.db");
    let mut engine = Engine::open(dir.path(), &db).unwrap();

    // Direct file target (ranges empty): includes both non-file functions, excludes kind=="file",
    // and populates graph edges/taint/motifs via `!symbol_ids.is_empty()` (kills a6e9b8fc).
    let whole = engine.aspect(&["src/a.rs".to_owned()], None).unwrap();
    assert!(whole.digest.sigils.iter().any(|s| s.contains("top_fn")));
    assert!(whole.digest.sigils.iter().any(|s| s.contains("bot_fn")));
    assert!(!whole.digest.sigils.iter().any(|s| s.starts_with("fl:")));
    assert!(!whole.digest.taint.is_empty());
    assert!(!whole.digest.motifs.is_empty());

    // Inline diff targeting only top_fn (lines 1..=3): excludes bot_fn,
    // and does NOT append fallback motif when graph motif already exists (kills 8e2f83e1).
    let top_diff = "--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1,2 +1,2 @@\n pub fn top_fn() -> i32 {\n-    bot_fn()\n+    bot_fn() + 1\n";
    let top_rep = engine.aspect(&[], Some(top_diff)).unwrap();
    assert!(top_rep.digest.sigils.iter().any(|s| s.contains("top_fn")));
    assert!(!top_rep.digest.sigils.iter().any(|s| s.contains("bot_fn")));
    assert_eq!(top_rep.digest.motifs.len(), 1);

    // Pure deletion diff (`+++ /dev/null`, `@@ -1,3 +0,0 @@`): resolves old file and filters to top_fn.
    let del_diff =
        "--- a/src/a.rs\n+++ /dev/null\n@@ -1,3 +0,0 @@\n-pub fn top_fn() -> i32 {\n-    1\n-}\n";
    let del_rep = engine.aspect(&[], Some(del_diff)).unwrap();
    assert_eq!(del_rep.files, vec!["src/a.rs"]);
    assert!(del_rep.digest.sigils.iter().any(|s| s.contains("top_fn")));
    assert!(!del_rep.digest.sigils.iter().any(|s| s.contains("bot_fn")));

    // Diff for missing/unindexed file produces fallback motif from raw hunk lines.
    let ghost_diff = "--- a/src/ghost.rs\n+++ b/src/ghost.rs\n@@ -1 +1 @@\n-old\n+new\n";
    let ghost_rep = engine.aspect(&[], Some(ghost_diff)).unwrap();
    assert!(!ghost_rep.digest.motifs.is_empty());

    // Non-existent .diff file and non-existent repo file handle NotFound cleanly.
    let missing_diff_rep = engine.aspect(&["missing.diff".to_owned()], None).unwrap();
    assert_eq!(missing_diff_rep.files, vec!["missing.diff"]);

    // Oversized .diff file > MAX_DIFF_BYTES fails closed.
    let big_diff = dir.path().join("big.diff");
    fs::write(
        &big_diff,
        format!(
            "--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1 +1 @@\n+{}\n",
            "x".repeat(MAX_DIFF_BYTES + 16)
        ),
    )
    .unwrap();
    assert!(
        engine
            .aspect(&[big_diff.to_str().unwrap().to_owned()], None)
            .is_err()
    );

    // Scan file cap: MAX_ASPECT_SCAN_FILES + 2 files caps files and still allows re-touching first file.
    let mut many_diff = String::new();
    for i in 0..(MAX_ASPECT_SCAN_FILES + 2) {
        many_diff.push_str(&format!(
            "--- a/src/f{i}.rs\n+++ b/src/f{i}.rs\n@@ -1 +1 @@\n+let v = {i};\n"
        ));
    }
    many_diff.push_str("--- a/src/f0.rs\n+++ b/src/f0.rs\n@@ -5 +5 @@\n+let w = 0;\n");
    let parsed_many = parse_unified_diff(&many_diff).unwrap();
    assert_eq!(parsed_many.files.len(), MAX_ASPECT_SCAN_FILES);
    assert_eq!(parsed_many.files["src/f0.rs"].len(), 2);

    // Kills foil-leyline-9c21150a (aspect.rs:325): merging two diffs for the same file
    // totaling > MAX_HUNKS_PER_FILE (256) must truncate and set `digest.truncated = true`.
    let make_many_hunks = |start: u32, count: u32| {
        let mut s = String::from("--- a/src/a.rs\n+++ b/src/a.rs\n");
        for i in 0..count {
            let ln = start + i;
            s.push_str(&format!("@@ -{ln},1 +{ln},1 @@\n-old\n+new\n"));
        }
        s
    };
    let merged = engine
        .aspect(&[make_many_hunks(300, 100)], Some(&make_many_hunks(1, 200)))
        .unwrap();
    assert!(merged.digest.truncated);
}

#[test]
fn regression_diogenes_0016_mnemonic_prefix_ascii_unicode_and_quarantined() {
    // 1. Unit parser: mnemonic prefixes (i/w, c/i, c/w, o/w), C-quoted Unicode, and literal `w/` dir.
    let ascii_diff = "diff --git i/src/lib.rs w/src/lib.rs\n\
                      --- i/src/lib.rs\n\
                      +++ w/src/lib.rs\n\
                      @@ -1,1 +1,1 @@\n\
                      -pub fn a() {}\n\
                      +pub fn a() { let _ = 1; }\n";
    let parsed = parse_unified_diff(ascii_diff).unwrap();
    assert!(
        parsed.files.contains_key("src/lib.rs"),
        "{:?}",
        parsed.files
    );

    let commit_diff = "diff --git c/src/c.rs o/src/c.rs\n\
                       --- c/src/c.rs\n\
                       +++ o/src/c.rs\n\
                       @@ -1 +1 @@\n-x\n+y\n";
    let parsed_c = parse_unified_diff(commit_diff).unwrap();
    assert!(parsed_c.files.contains_key("src/c.rs"));

    let unicode_diff = "diff --git \"i/src/caf\\303\\251_\\316\\261.rs\" \"w/src/caf\\303\\251_\\316\\261.rs\"\n\
                        --- \"i/src/caf\\303\\251_\\316\\261.rs\"\n\
                        +++ \"w/src/caf\\303\\251_\\316\\261.rs\"\n\
                        @@ -1,1 +1,1 @@\n\
                        -pub fn greet_α() {}\n\
                        +pub fn greet_α() { let _ = 1; }\n";
    let parsed_u = parse_unified_diff(unicode_diff).unwrap();
    assert!(
        parsed_u.files.contains_key("src/café_α.rs"),
        "C-quoted Unicode mnemonic path must normalize to src/café_α.rs: {:?}",
        parsed_u.files
    );

    // Literal top-level `w/` directory with `--no-prefix` must NOT be stripped.
    let literal_w_nopfx = "diff --git w/foo.rs w/foo.rs\n\
                           --- w/foo.rs\n\
                           +++ w/foo.rs\n\
                           @@ -1 +1 @@\n-a\n+b\n";
    let parsed_w = parse_unified_diff(literal_w_nopfx).unwrap();
    assert!(
        parsed_w.files.contains_key("w/foo.rs"),
        "literal w/ folder with --no-prefix must remain w/foo.rs: {:?}",
        parsed_w.files
    );

    // Literal top-level `w/` directory with mnemonicPrefix (`i/w/foo.rs` -> `w/w/foo.rs`) strips once.
    let literal_w_mnemonic = "diff --git i/w/foo.rs w/w/foo.rs\n\
                              --- i/w/foo.rs\n\
                              +++ w/w/foo.rs\n\
                              @@ -1 +1 @@\n-a\n+b\n";
    let parsed_wm = parse_unified_diff(literal_w_mnemonic).unwrap();
    assert!(
        parsed_wm.files.contains_key("w/foo.rs"),
        "literal w/ folder under mnemonicPrefix must strip once to w/foo.rs: {:?}",
        parsed_wm.files
    );

    // 2. End-to-end Engine::aspect with C-quoted Unicode mnemonic diff + indexed symbol + quarantined file.
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("src/café_α.rs"),
        "pub fn greet_α() -> i32 { 42 }\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("src/broken.rs"),
        "pub fn broken( { syntax error\n",
    )
    .unwrap();
    let db = dir.path().join("index.db");
    let mut engine = Engine::open(dir.path(), &db).unwrap();
    engine.run("index", &json!({})).unwrap();

    let rep_ok = engine.aspect(&[], Some(unicode_diff)).unwrap();
    assert_eq!(rep_ok.files, vec!["src/café_α.rs"]);
    assert!(
        rep_ok.digest.sigils.iter().any(|s| s.contains("greet_α")),
        "mnemonicPrefix Unicode diff must resolve indexed symbol sigil: {:?}",
        rep_ok.digest.sigils
    );

    let broken_diff = "diff --git i/src/broken.rs w/src/broken.rs\n\
                       --- i/src/broken.rs\n\
                       +++ w/src/broken.rs\n\
                       @@ -1,1 +1,1 @@\n\
                       -pub fn broken() {}\n\
                       +pub fn broken( { syntax error\n";
    let rep_q = engine.aspect(&[], Some(broken_diff)).unwrap();
    assert_eq!(rep_q.files, vec!["src/broken.rs"]);
    assert!(
        !rep_q.quarantined_symbols.is_empty(),
        "mnemonicPrefix diff touching quarantined file must populate quarantined_symbols"
    );
}

#[test]
fn tycho_p27_kill_aspect_exact_diff_cap_and_deletion_hunk_plus() {
    // Kills foil-leyline-821ead34: diff.len() == MAX_DIFF_BYTES must be accepted (`<=`, not `<`).
    let header =
        "diff --git a/src/a.rs b/src/a.rs\n--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1,1 +1,1 @@\n-x\n+";
    let pad_len = MAX_DIFF_BYTES - header.len();
    let mut exact_diff = String::with_capacity(MAX_DIFF_BYTES);
    exact_diff.push_str(header);
    exact_diff.extend(std::iter::repeat_n('y', pad_len));
    assert_eq!(exact_diff.len(), MAX_DIFF_BYTES);
    let parsed = parse_unified_diff(&exact_diff).expect("exact MAX_DIFF_BYTES diff must succeed");
    assert!(parsed.files.contains_key("src/a.rs"));

    // Kills foil-leyline-82563ef2: pure-deletion hunk (`hunk_new_rem == 0`, `hunk_old_rem > 0`)
    // followed by a `+++ b/src/next.rs` header must NOT decrement `hunk_new_rem` (underflow)
    // and must parse `src/next.rs` as a file header.
    let del_then_next = "diff --git a/src/old.rs b/src/old.rs\n\
                         --- a/src/old.rs\n\
                         +++ b/src/old.rs\n\
                         @@ -1,2 +1,0 @@\n\
                         -line1\n\
                         +++ b/src/next.rs\n\
                         @@ -1,1 +1,1 @@\n\
                         -a\n\
                         +b\n";
    let parsed2 = parse_unified_diff(del_then_next).unwrap();
    assert!(
        parsed2.files.contains_key("src/next.rs"),
        "+++ header after truncated deletion hunk must be parsed as file header, got: {:?}",
        parsed2.files
    );
}

#[test]
fn whet_r32_aspect_to_marain_preserves_higher_quarantined_count() {
    // Kills foil-leyline-7fe6c247 (`Some(n) if has_q && n < total_q => Some(total_q)` -> `||`).
    use ::marain::decode_orth;

    let report = AspectReport {
        files: vec!["src/a.rs".into()],
        thresholds: vec!["src/a.rs".into()],
        digest: AspectDigest {
            sigils: vec!["fn:a".into()],
            taint: vec![],
            motifs: vec![],
            truncated: false,
        },
        compact_wire: "@aspect sig=[fn:a] taint=[] motif=[]".into(),
        quarantined_count: Some(5),
        quarantined_symbols: vec!["src/a.rs:f".into()],
    };
    let wire = report.to_marain_v03("r32-q5").unwrap();
    let frame = decode_orth(&wire).unwrap();
    assert_eq!(
        frame.header.quarantined,
        Some(5),
        "quarantined_count > quarantined_symbols.len() must not be clamped down to total_q"
    );
}

#[test]
fn whet_r34_git_diff_token_remainder_and_spaced_path_rhs() {
    // Kills foil-leyline-b7b174c8 (`&trimmed[idx + 1..]` -> `&trimmed[idx + 0..]`):
    let (tok, rem) = parse_git_diff_token("a/src/a.rs b/src/a.rs")
        .unwrap()
        .expect("expected token");
    assert_eq!(tok, "a/src/a.rs");
    assert_eq!(
        rem, "b/src/a.rs",
        "remainder after unquoted token must advance past the delimiting space"
    );

    // Kills foil-leyline-32c1f2fb (`let rhs = &rest[pos + 1..];` -> `+ 0`):
    let (p1, p2, paths) = parse_diff_git_header("a/dir with space/foo.rs b/dir with space/foo.rs");
    assert_eq!(p1, Some("a/"));
    assert_eq!(p2, Some("b/"));
    assert_eq!(
        paths,
        Some((
            "dir with space/foo.rs".to_owned(),
            "dir with space/foo.rs".to_owned(),
        )),
        "spaced diff --git header must strip leading space before b/ prefix"
    );

    // Kills foil-leyline-a2bdfd5c (`&& p1 != p2` -> `&& p1 == p2`):
    let (p1, p2, paths) = parse_diff_git_header("a/foo a/bar.rs b/foo a/bar.rs");
    assert_eq!(p1, Some("a/"));
    assert_eq!(p2, Some("b/"));
    assert_eq!(
        paths,
        Some(("foo a/bar.rs".to_owned(), "foo a/bar.rs".to_owned())),
        "spaced diff --git header with embedded ` a/` must still match distinct b/ prefix"
    );
}

#[test]
fn bb_r24_0001_diff_path_confinement_nofollow_and_aggregate_cap() {
    let repo = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::write(repo.path().join("ok.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
    let patch_body = "diff --git a/ok.rs b/ok.rs\n--- a/ok.rs\n+++ b/ok.rs\n@@ -1,1 +1,1 @@\n-pub fn ok() -> i32 { 1 }\n+pub fn ok() -> i32 { 2 }\n";
    let ext_patch = outside.path().join("outside.patch");
    fs::write(&ext_patch, patch_body).unwrap();

    let mut engine = Engine::open(repo.path(), &repo.path().join("idx.db")).unwrap();

    // 1. Absolute external .patch/.diff path must fail closed (never read outside --root).
    let err = engine
        .aspect(&[ext_patch.to_string_lossy().into_owned()], None)
        .unwrap_err();
    assert!(
        err.to_string().contains("outside repository root"),
        "expected outside-root error, got: {err}"
    );

    // 2. Relative traversal ../*.diff must fail closed.
    let err = engine
        .aspect(&["../outside.patch".to_owned()], None)
        .unwrap_err();
    assert!(
        err.to_string().contains("outside repository root"),
        "expected outside-root error on traversal, got: {err}"
    );

    // 3. Aggregate multi-diff byte cap across multiple valid in-repo diff files.
    let half_plus = MAX_DIFF_BYTES / 2 + 1024;
    let pad = "a".repeat(half_plus);
    let d1 = format!("{patch_body}# {pad}\n");
    assert!(d1.len() <= MAX_DIFF_BYTES);
    assert!(d1.len() * 2 > MAX_DIFF_BYTES);
    fs::write(repo.path().join("d1.diff"), &d1).unwrap();
    fs::write(repo.path().join("d2.diff"), &d1).unwrap();
    let err = engine
        .aspect(&["d1.diff".to_owned(), "d2.diff".to_owned()], None)
        .unwrap_err();
    assert!(
        err.to_string().contains("aggregate") || err.to_string().contains("exceeds"),
        "expected aggregate diff cap error, got: {err}"
    );

    // 4. Symlink diff file and symlink unindexed file fail closed via O_NOFOLLOW.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&ext_patch, repo.path().join("link.patch")).unwrap();
        assert!(engine.aspect(&["link.patch".to_owned()], None).is_err());

        let ext_txt = outside.path().join("secret.txt");
        fs::write(&ext_txt, "secret\n").unwrap();
        std::os::unix::fs::symlink(&ext_txt, repo.path().join("link.txt")).unwrap();
        assert!(engine.aspect(&["link.txt".to_owned()], None).is_err());
    }
}

#[test]
fn regression_bb_r26_0014_diff_git_binary_and_undercounted_hunk_reset() {
    // 1. `diff --git` with path containing ` b/` + Binary files must NOT mangle the path.
    let diff_b_space = "\
diff --git a/dir b/file.rs b/dir b/file.rs
index 1111111..2222222 100644
Binary files a/dir b/file.rs and b/dir b/file.rs differ
";
    let parsed = parse_unified_diff(diff_b_space).unwrap();
    let files: Vec<&str> = parsed.files.keys().map(String::as_str).collect();
    assert_eq!(files, vec!["dir b/file.rs"]);

    // 2. Fallback `Binary files` without `diff --git` containing ` and ` must NOT mangle path.
    let diff_and = "Binary files a/lock and key.rs and b/lock and key.rs differ\n";
    let parsed = parse_unified_diff(diff_and).unwrap();
    let files: Vec<&str> = parsed.files.keys().map(String::as_str).collect();
    assert_eq!(files, vec!["lock and key.rs"]);

    // Real top-level `a/` or `c/` directory under diff.noprefix=true must NOT be stripped.
    let diff_real_c = "Binary files c/asset.bin and c/asset.bin differ\n";
    let parsed = parse_unified_diff(diff_real_c).unwrap();
    let files: Vec<&str> = parsed.files.keys().map(String::as_str).collect();
    assert_eq!(files, vec!["c/asset.bin"]);

    let diff_real_a = "Binary files a/asset.bin and a/asset.bin differ\n";
    let parsed = parse_unified_diff(diff_real_a).unwrap();
    let files: Vec<&str> = parsed.files.keys().map(String::as_str).collect();
    assert_eq!(files, vec!["a/asset.bin"]);

    // 3. `diff.noprefix=true` spaced path with `GIT binary patch` must NOT be dropped.
    let diff_noprefix_bin = "\
diff --git src/my file.rs src/my file.rs
index 1111111..2222222 100644
GIT binary patch
literal 4
LcmZQzU|<0R002M$

";
    let parsed = parse_unified_diff(diff_noprefix_bin).unwrap();
    let files: Vec<&str> = parsed.files.keys().map(String::as_str).collect();
    assert_eq!(files, vec!["src/my file.rs"]);

    // 4. Under-counted hunk immediately followed by rename/copy/Binary files/GIT binary patch
    //    must terminate the hunk so subsequent headers are not swallowed as hunk body.
    let diff_undercount_rename = "\
--- a/src/first.rs
+++ b/src/first.rs
@@ -1,5 +1,5 @@
+let a = 1;
rename from src/old.rs
rename to src/new.rs
--- a/src/after.rs
+++ b/src/after.rs
@@ -1,1 +1,1 @@
+let b = 2;
";
    let parsed = parse_unified_diff(diff_undercount_rename).unwrap();
    let files: Vec<&str> = parsed.files.keys().map(String::as_str).collect();
    assert_eq!(
        files,
        vec!["src/after.rs", "src/first.rs", "src/new.rs", "src/old.rs"]
    );

    let diff_undercount_bin = "\
--- a/src/first.rs
+++ b/src/first.rs
@@ -1,5 +1,5 @@
+let a = 1;
Binary files a/img.png and b/img.png differ
--- a/src/third.rs
+++ b/src/third.rs
@@ -1,1 +1,1 @@
+let c = 3;
";
    let parsed = parse_unified_diff(diff_undercount_bin).unwrap();
    let files: Vec<&str> = parsed.files.keys().map(String::as_str).collect();
    assert_eq!(files, vec!["img.png", "src/first.rs", "src/third.rs"]);
}
