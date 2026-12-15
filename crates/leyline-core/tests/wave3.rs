//! Wave 3 integration & threat-closure tests for `leyline aspect`, `writ`, `leyline writ-match`,
//! and Marain v0.3 `@aspect` / `@tally` / `@hearsay` invariants.

use leyline_core::{
    DEFAULT_STRAIN_WINDOW, Engine, MAX_DIFF_BYTES, MAX_FOIL_COUNT, MAX_RATIONALE_BYTES,
    MAX_WRIT_FIELD_BYTES, MAX_WRIT_STORE_BYTES, TremorRecord, Writ, WritRuling, compute_strain,
    load_tremors, load_writs, marain_codec, match_writs, redact_secrets, save_tremors, save_writs,
    strip_docstrings_from_signature,
};
use marain_codec::{
    E_ORTH_VIOLATION, Frame, FrameBody, Header, Hearsay, Marker, StrainTrend, Tally, TallyKind,
    TremorKind, decode, decode_aspect_line, decode_foil_line, decode_orth, encode_binary,
    limits::MAX_ASPECT_COMPACT_BYTES, try_encode,
};
use std::fs;
use tempfile::tempdir;

fn make_sample_repo() -> (tempfile::TempDir, Engine) {
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("src/auth.rs"),
        r#"
/// Verify an incoming session token and return whether it is valid.
pub fn verify_token(token: &str) -> bool {
    check_signature(token)
}

fn check_signature(raw: &str) -> bool {
    !raw.is_empty()
}

pub fn apply_write(path: &str) -> usize {
    path.len()
}

#[test]
fn test_verify_token() {
    assert!(verify_token("abc"));
}
"#,
    )
    .unwrap();
    let db = dir.path().join("graph.sqlite");
    let engine = Engine::open(dir.path(), &db).unwrap();
    (dir, engine)
}

#[test]
fn pitch2_aspect_compact_roundtrip_and_deterministic() {
    let (_dir, mut engine) = make_sample_repo();
    let r1 = engine.aspect(&["src/auth.rs".to_owned()], None).unwrap();
    let r2 = engine.aspect(&["src/auth.rs".to_owned()], None).unwrap();

    assert_eq!(r1.compact_wire, r2.compact_wire);
    assert!(
        r1.compact_wire.len() <= MAX_ASPECT_COMPACT_BYTES,
        "compact @aspect exceeded 150 B: {} B: {}",
        r1.compact_wire.len(),
        r1.compact_wire
    );
    assert!(r1.compact_wire.starts_with("@aspect "));
    assert_eq!(decode_aspect_line(&r1.compact_wire).unwrap(), r1.digest);

    // Full marain-v03 frame round-trips cleanly via marain::decode and omits default dur=durable.
    let v03 = r1.to_marain_v03("aspect-test").unwrap();
    assert!(!v03.contains("dur=durable"));
    let decoded = decode(&v03).unwrap();
    assert_eq!(decoded.body, FrameBody::Aspect(r1.digest.clone()));
    assert_eq!(try_encode(&decoded).unwrap(), v03);

    // Unified diff input produces a deterministic compact @aspect.
    let diff = "\
--- a/src/auth.rs
+++ b/src/auth.rs
@@ -2,4 +2,4 @@
 pub fn verify_token(token: &str) -> bool {
     check_signature(token)
 }
";
    let from_diff = engine.aspect(&[], Some(diff)).unwrap();
    assert!(from_diff.compact_wire.len() <= MAX_ASPECT_COMPACT_BYTES);
    assert!(
        from_diff
            .digest
            .sigils
            .iter()
            .any(|s| s.contains("verify_token"))
    );
    assert_eq!(
        decode_aspect_line(&from_diff.compact_wire).unwrap(),
        from_diff.digest
    );
}

#[test]
fn pitch2_threat5_aspect_huge_diff_bloat_and_delimiter_injection() {
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();

    // Generate a large file with 60 distinct functions to force >150 B truncation.
    let mut big_src = String::new();
    for i in 0..60 {
        big_src.push_str(&format!(
            "pub fn very_long_function_identifier_number_{i}(x: u64) -> u64 {{ x + {i} }}\n"
        ));
    }
    fs::write(dir.path().join("src/huge.rs"), &big_src).unwrap();

    // Also craft a file whose name contains delimiter characters.
    let weird_rel = "src/weird,a]b[c.rs";
    fs::write(
        dir.path().join(weird_rel),
        "pub fn normal_fn() -> u32 { 1 }\n",
    )
    .unwrap();

    let db = dir.path().join("graph.sqlite");
    let mut engine = Engine::open(dir.path(), &db).unwrap();

    let huge = engine
        .aspect(&["src/huge.rs".to_owned(), weird_rel.to_owned()], None)
        .unwrap();
    assert!(
        huge.compact_wire.len() <= MAX_ASPECT_COMPACT_BYTES,
        "huge diff @aspect must be <= 150 B, got {} B: {}",
        huge.compact_wire.len(),
        huge.compact_wire
    );
    assert!(huge.digest.truncated, "huge diff must set truncated=true");
    assert_eq!(decode_aspect_line(&huge.compact_wire).unwrap(), huge.digest);

    // Crafted unified diff with injected newline/delimiter payload in file header must not break framing.
    let crafted_diff = "--- a/src/evil\n+++ b/src/evil]taint=[forged\n@@ -1,1 +1,1 @@\n+fn x(){}\n";
    let crafted = engine.aspect(&[], Some(crafted_diff)).unwrap();
    assert!(crafted.compact_wire.len() <= MAX_ASPECT_COMPACT_BYTES);
    assert_eq!(crafted.compact_wire.lines().count(), 1);
    assert_eq!(
        decode_aspect_line(&crafted.compact_wire).unwrap(),
        crafted.digest
    );
    let v03 = crafted.to_marain_v03("inj").unwrap();
    assert_eq!(
        decode(&v03).unwrap().body,
        FrameBody::Aspect(crafted.digest)
    );

    // Oversized diff input (> MAX_DIFF_BYTES) fails closed before allocation.
    let oversized = "a".repeat(MAX_DIFF_BYTES + 1);
    assert!(engine.aspect(&[], Some(&oversized)).is_err());
}

#[test]
fn pitch3_threat4_writ_s7_secret_redaction_and_writ_match_roundtrip() {
    let (dir, mut engine) = make_sample_repo();
    let aspect = engine.aspect(&["src/auth.rs".to_owned()], None).unwrap();

    let canary_sk = concat!("sk_live", "_CANARY998877665544332211");
    let canary_ghp = concat!("ghp", "_CANARYTOKEN1234567890abcdef");
    let canary_kv = "api_key=CANARY_KV_SECRET_VALUE";

    let writs = vec![
        Writ {
            writ_id: "writ-deny-1".into(),
            ruling: WritRuling::Deny,
            aspect_digest: aspect.compact_wire.clone(),
            threshold: "src/auth.rs".into(),
            rationale_summary: format!(
                "Denied due to leaked {canary_sk} and {canary_ghp} and {canary_kv}"
            ),
            petition_id: "pet-101".into(),
            decided_at: "2026-12-13T00:00:00Z".into(),
        },
        Writ {
            writ_id: "writ-permit-2".into(),
            ruling: WritRuling::Permit,
            aspect_digest: "@aspect sig=[fn:unrelated] taint=[] motif=[deadbeef]".into(),
            threshold: "src/other.rs".into(),
            rationale_summary: "Unrelated file".into(),
            petition_id: "pet-102".into(),
            decided_at: "2026-12-13T00:01:00Z".into(),
        },
    ];

    let store_path = dir.path().join("writs.json");
    save_writs(&store_path, &writs).unwrap();

    // 1. Assert secret canaries NEVER appear in the written writ store on disk (redaction on write).
    let raw_on_disk = fs::read_to_string(&store_path).unwrap();
    for canary in [canary_sk, canary_ghp, "CANARY_KV_SECRET_VALUE"] {
        assert!(
            !raw_on_disk.contains(canary),
            "secret canary `{canary}` leaked to writ store on disk!"
        );
    }
    assert!(raw_on_disk.contains("[REDACTED]"));

    // 2. Also simulate a pre-existing unredacted store on disk and verify read-path redaction!
    let unredacted_json = serde_json::json!({
        "format": "leyline-writs/1",
        "writs": [{
            "writ_id": "writ-deny-1",
            "ruling": "deny",
            "aspect_digest": aspect.compact_wire,
            "threshold": "src/auth.rs",
            "rationale_summary": format!("Raw disk secret {canary_sk} token={canary_ghp}"),
            "petition_id": "pet-101",
            "decided_at": "2026-12-13T00:00:00Z"
        }]
    });
    fs::write(&store_path, unredacted_json.to_string()).unwrap();

    let loaded = load_writs(&store_path).unwrap();
    assert_eq!(loaded.len(), 1);
    assert!(!loaded[0].rationale_summary.contains(canary_sk));
    assert!(!loaded[0].rationale_summary.contains(canary_ghp));

    // 3. Run writ-match and verify JSON + Marain v0.3 outputs are redacted & round-trippable.
    let report = engine
        .writ_match(&["src/auth.rs".to_owned()], None, &[], &store_path, 10)
        .unwrap();
    assert_eq!(report.matches.len(), 1);
    assert_eq!(report.matches[0].writ.writ_id, "writ-deny-1");
    assert_eq!(report.matches[0].writ.ruling, WritRuling::Deny);
    assert!(report.matches[0].score >= 140);

    let json_str = report.to_json().to_string();
    assert!(json_str.contains("\"format\":\"leyline-writ-match/1\""));
    assert!(!json_str.contains(canary_sk));
    assert!(!json_str.contains(canary_ghp));

    let v03 = report.to_marain_v03("chancery-match").unwrap();
    assert!(!v03.contains(canary_sk));
    assert!(!v03.contains(canary_ghp));
    assert!(v03.contains("act=PETITION dur=volatile"));
    assert!(v03.contains("@tally id=writ-deny-1 kind=tool_receipt"));
    assert!(!v03.contains("kind=signed_epitaph"));
    let decoded = decode(&v03).unwrap();
    assert_eq!(try_encode(&decoded).unwrap(), v03);

    // Direct redactor check for PEM key blocks.
    let pem = "prefix -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY----- suffix";
    let clean = redact_secrets(pem);
    assert!(!clean.contains("MIIEowIBAAKCAQEA"));
    assert!(clean.contains("[REDACTED]"));
}

#[test]
fn pitch3_threat1_and_threat5_forged_tally_hearsay_laundering_and_bounded_store() {
    // Forged empty-digest tally rejected by marain_codec.
    let forged = Frame {
        header: Header::v03("t1"),
        body: FrameBody::Empty,
        markers: vec![Marker::Tally(Tally {
            tally_id: "t-fake".into(),
            kind: TallyKind::ToolReceipt,
            subject: "src/auth.rs:verify_token".into(),
            digest: "".into(),
            tool: None,
            run_id: None,
        })],
    };
    assert!(try_encode(&forged).is_err());
    assert!(encode_binary(&forged).is_err());

    // Hearsay laundering rejected on wire decode.
    let laundered = "@ok/0.3 task=t1 updated=0 inv=[] quarantined=0 loop=ok(1)\n@hearsay epistemic=tally subject=a.rs:f claim=safe";
    assert!(decode(laundered).is_err());

    // Valid Hearsay stays strictly epistemic=hearsay.
    let valid_hearsay = Frame {
        header: Header::v03("t1"),
        body: FrameBody::Empty,
        markers: vec![Marker::Hearsay(Hearsay {
            subject: "src/auth.rs:verify_token".into(),
            claim: "unverified_prose".into(),
            source: Some("agent-b".into()),
        })],
    };
    let wire = try_encode(&valid_hearsay).unwrap();
    assert!(wire.contains("@hearsay epistemic=hearsay "));
    assert_eq!(decode(&wire).unwrap(), valid_hearsay);

    // Bounded allocation cap: oversized writ store (> MAX_WRIT_STORE_BYTES) fails closed.
    let dir = tempdir().unwrap();
    let big_store = dir.path().join("huge-writs.json");
    fs::write(&big_store, vec![b' '; MAX_WRIT_STORE_BYTES + 1]).unwrap();
    assert!(load_writs(&big_store).is_err());
}

#[test]
fn stage4_high1_redaction_auth_schemes_spaced_kv_url_userinfo_inline_and_bounds() {
    let cases = [
        (
            "Authorization: Bearer SECRET_BEARER_999",
            "SECRET_BEARER_999",
        ),
        ("Authorization: Basic dXNlcjpzZWNyZXQ=", "dXNlcjpzZWNyZXQ="),
        ("Basic RAW_BASIC_CRED_123", "RAW_BASIC_CRED_123"),
        ("api_key = SPACED_EQ_SECRET", "SPACED_EQ_SECRET"),
        ("password : SPACED_COLON_SECRET", "SPACED_COLON_SECRET"),
        (
            "Authorization : Bearer SPACED_AUTH_TOKEN",
            "SPACED_AUTH_TOKEN",
        ),
        (
            "postgres://alice:SUPER_DB_PASS@db.internal:5432/prod",
            "SUPER_DB_PASS",
        ),
        (
            "https://example.com/cb?k=sk_live_INLINE99887766&x=1",
            "sk_live_INLINE99887766",
        ),
        ("prefix_ghp_INLINETOKEN123456", "ghp_INLINETOKEN123456"),
    ];
    for (raw, secret) in cases {
        let out = redact_secrets(raw);
        assert!(
            !out.contains(secret),
            "secret `{secret}` leaked in redacted output: `{out}` (from `{raw}`)"
        );
        assert!(
            out.contains("[REDACTED]"),
            "expected [REDACTED] in `{out}` (from `{raw}`)"
        );
    }

    // decided_at must be redacted and all Writ string fields must be length-bounded.
    let huge = "a".repeat(2048);
    let writ = Writ {
        writ_id: huge.clone(),
        ruling: WritRuling::Deny,
        aspect_digest: huge.clone(),
        threshold: huge.clone(),
        rationale_summary: huge.clone(),
        petition_id: huge,
        decided_at: "2026-12-13T00:00:00Z Bearer DECIDED_AT_SECRET".into(),
    };
    let safe = writ.redacted();
    assert!(!safe.decided_at.contains("DECIDED_AT_SECRET"));
    assert!(safe.decided_at.contains("[REDACTED]"));
    assert!(safe.writ_id.len() <= MAX_WRIT_FIELD_BYTES);
    assert!(safe.aspect_digest.len() <= MAX_WRIT_FIELD_BYTES);
    assert!(safe.threshold.len() <= MAX_WRIT_FIELD_BYTES);
    assert!(safe.petition_id.len() <= MAX_WRIT_FIELD_BYTES);
    assert!(safe.decided_at.len() <= MAX_WRIT_FIELD_BYTES);
    assert!(safe.rationale_summary.len() <= MAX_RATIONALE_BYTES);
}

#[cfg(unix)]
#[test]
fn stage4_high2_writ_store_symlink_and_permissions_safety() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = tempdir().unwrap();
    let real_target = dir.path().join("real.json");
    fs::write(&real_target, "[]").unwrap();

    // Live symlink must fail closed on both load_writs and save_writs.
    let live_link = dir.path().join("live-link.json");
    symlink(&real_target, &live_link).unwrap();
    assert!(load_writs(&live_link).is_err());
    assert!(save_writs(&live_link, &[]).is_err());

    // Dangling symlink must fail closed on both load_writs and save_writs.
    let dangling_link = dir.path().join("dangling-link.json");
    symlink(dir.path().join("nonexistent.json"), &dangling_link).unwrap();
    assert!(load_writs(&dangling_link).is_err());
    assert!(save_writs(&dangling_link, &[]).is_err());

    // Created parent directory is 0o700 and saved file is 0o600.
    let private_store = dir.path().join("nested_private/writs.json");
    save_writs(&private_store, &[]).unwrap();
    let dir_mode = fs::metadata(private_store.parent().unwrap())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let file_mode = fs::metadata(&private_store).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700, "parent dir must be 0o700");
    assert_eq!(file_mode, 0o600, "writ store file must be 0o600");
}

#[cfg(unix)]
#[test]
fn stage4_high3_aspect_symlink_and_bounded_unindexed_read() {
    use std::os::unix::fs::symlink;

    let (dir, mut engine) = make_sample_repo();
    let outside = tempdir().unwrap();
    let secret_file = outside.path().join("outside.txt");
    fs::write(&secret_file, "top secret").unwrap();

    // Symlinked repo file must fail closed.
    let repo_link = dir.path().join("src/linked.txt");
    symlink(&secret_file, &repo_link).unwrap();
    assert!(engine.aspect(&["src/linked.txt".to_owned()], None).is_err());

    // Symlinked .diff file must fail closed.
    let diff_link = dir.path().join("evil.diff");
    symlink(&secret_file, &diff_link).unwrap();
    assert!(engine.aspect(&["evil.diff".to_owned()], None).is_err());

    // Unindexed repo file > 64 KiB is read with bounded Read::take(65536).
    let big_file = dir.path().join("src/unindexed.dat");
    let mut payload = vec![b'A'; 70_000];
    fs::write(&big_file, &payload).unwrap();
    let r1 = engine
        .aspect(&["src/unindexed.dat".to_owned()], None)
        .unwrap();
    // Mutating only bytes past the 64 KiB cap must produce the identical bounded motif hash.
    payload[66_000] = b'Z';
    fs::write(&big_file, &payload).unwrap();
    let r2 = engine
        .aspect(&["src/unindexed.dat".to_owned()], None)
        .unwrap();
    assert_eq!(r1.compact_wire, r2.compact_wire);
}

#[test]
fn stage4_med5_med6_low7_deletions_threshold_boundary_and_docstring_brackets() {
    let (_dir, mut engine) = make_sample_repo();

    // Medium #5: unified diff deletion (`+++ /dev/null`) captures preceding `--- a/...` path.
    let del_diff = "\
--- a/src/auth.rs
+++ /dev/null
@@ -1,5 +0,0 @@
-pub fn verify_token(token: &str) -> bool {
";
    let del_report = engine.aspect(&[], Some(del_diff)).unwrap();
    assert!(
        del_report.files.iter().any(|f| f == "src/auth.rs"),
        "expected deleted path src/auth.rs in {:?}",
        del_report.files
    );

    // Medium #6: match_writs requires exact equality or `/`/`:` boundary (no src/auth2.rs matching src/auth).
    let aspect = engine.aspect(&["src/auth.rs".to_owned()], None).unwrap();
    let mut fake_aspect = aspect.clone();
    fake_aspect.thresholds = vec!["src/auth2.rs".to_owned()];
    fake_aspect.compact_wire = "@aspect sig=[] taint=[] motif=[]".to_owned();
    fake_aspect.digest.sigils.clear();
    fake_aspect.digest.taint.clear();
    fake_aspect.digest.motifs.clear();

    let writs = vec![Writ {
        writ_id: "w-boundary".into(),
        ruling: WritRuling::Deny,
        aspect_digest: "@aspect sig=[fn:other] taint=[] motif=[ffffffff]".into(),
        threshold: "src/auth".into(),
        rationale_summary: "boundary test".into(),
        petition_id: "p-1".into(),
        decided_at: "2026-12-13T00:00:00Z".into(),
    }];
    let no_hit = match_writs(fake_aspect.clone(), &[], &writs, 10);
    assert!(
        no_hit.matches.is_empty(),
        "src/auth2.rs must NOT match threshold src/auth"
    );

    fake_aspect.thresholds = vec!["src/auth/verify.rs".to_owned()];
    let hit = match_writs(fake_aspect, &[], &writs, 10);
    assert_eq!(hit.matches.len(), 1);

    // Low #7: strip_docstrings_from_signature tracks quote/bracket state inside #[doc = "..."].
    assert_eq!(
        strip_docstrings_from_signature(r#"#[doc = "array [0] and \"quote]\""] pub fn foo() {}"#),
        "pub fn foo() {}"
    );
}

#[test]
fn pitch4_threat3_and_exp20_baseline_centered_rolling_strain() {
    let (dir, mut engine) = make_sample_repo();
    let aspect = engine.aspect(&["src/auth.rs".to_owned()], None).unwrap();

    // 1. Exp 20 guard: clean-control baseline offset (value == baseline mu_0) must NOT inflate strain!
    let clean_control = vec![
        TremorRecord {
            kind: TremorKind::RetryPressure,
            subject: "src/auth.rs:verify_token".into(),
            aspect_digest: Some(aspect.compact_wire.clone()),
            value: 0.85,
            weight: 1.0,
            run_id: Some("ctrl-1".into()),
            observed_at: "2026-12-13T01:00:00Z".into(),
            model: Some("markdown-json-model".into()),
            baseline: Some(0.85),
        },
        TremorRecord {
            kind: TremorKind::RetryPressure,
            subject: "src/auth.rs:verify_token".into(),
            aspect_digest: Some(aspect.compact_wire.clone()),
            value: 0.80,
            weight: 1.0,
            run_id: Some("ctrl-2".into()),
            observed_at: "2026-12-13T01:01:00Z".into(),
            model: Some("markdown-json-model".into()),
            baseline: Some(0.85),
        },
    ];
    let ctrl_report = compute_strain(
        "src/auth.rs:verify_token",
        Some(aspect.clone()),
        &clean_control,
        DEFAULT_STRAIN_WINDOW,
    )
    .unwrap();
    assert_eq!(
        ctrl_report.strain.score, 0.0,
        "clean-control baseline offset must not inflate strain"
    );
    assert_eq!(ctrl_report.strain.trend, StrainTrend::Steady);

    // 2. Genuine rising excursions above baseline raise strain in (0.0, 1.0] with trend=rising,
    //    and S7 secrets in tremor fields are redacted on write & read.
    let tremors_path = dir.path().join("tremors/store.json");
    let rising = vec![
        TremorRecord {
            kind: TremorKind::ManaNearCeiling,
            subject: "src/auth.rs:verify_token".into(),
            aspect_digest: Some(aspect.compact_wire.clone()),
            value: 0.30,
            weight: 1.0,
            run_id: Some("run-1 sk_live_TREMORSECRET99".into()),
            observed_at: "2026-12-13T02:00:00Z".into(),
            model: Some("m1".into()),
            baseline: Some(0.10),
        },
        TremorRecord {
            kind: TremorKind::ManaNearCeiling,
            subject: "src/auth.rs:verify_token".into(),
            aspect_digest: Some(aspect.compact_wire.clone()),
            value: 0.95,
            weight: 2.0,
            run_id: Some("run-2".into()),
            observed_at: "2026-12-13T02:01:00Z".into(),
            model: Some("m1".into()),
            baseline: Some(0.10),
        },
    ];
    save_tremors(&tremors_path, &rising).unwrap();
    let raw_disk = fs::read_to_string(&tremors_path).unwrap();
    assert!(!raw_disk.contains("sk_live_TREMORSECRET99"));

    let loaded = load_tremors(&tremors_path).unwrap();
    assert_eq!(loaded.len(), 2);

    let report = engine
        .strain(
            "src/auth.rs:verify_token",
            &tremors_path,
            DEFAULT_STRAIN_WINDOW,
        )
        .unwrap();
    assert!(report.strain.score > 0.0 && report.strain.score <= 1.0);
    assert_eq!(report.strain.trend, StrainTrend::Rising);
    assert_eq!(report.strain.top_kind, Some(TremorKind::ManaNearCeiling));
    assert_eq!(report.to_json().unwrap()["format"], "leyline-strain/1");

    let v03 = report.to_marain_v03("strain-dogfood").unwrap();
    assert_eq!(
        decode_orth(&v03).unwrap().body,
        FrameBody::Strain(report.strain)
    );

    // 3. Pitch #4 Threat 3: NaN / Inf tremor values fail closed.
    for bad_val in [f64::NAN, f64::INFINITY, -0.5] {
        let bad = vec![TremorRecord {
            kind: TremorKind::SurprisalVariance,
            subject: "src/auth.rs".into(),
            aspect_digest: None,
            value: bad_val,
            weight: 1.0,
            run_id: None,
            observed_at: "2026-12-13T02:02:00Z".into(),
            model: None,
            baseline: None,
        }];
        assert!(save_tremors(&dir.path().join("bad.json"), &bad).is_err());
        // Ingest-time rejection lives in from_json/save_tremors; a stored invalid record is
        // skipped and counted by compute_strain instead of aborting strain (Bandit Bob N1).
        let rep = compute_strain("src/auth.rs", None, &bad, 10).unwrap();
        assert_eq!((rep.skipped_invalid, rep.strain.tremor_count), (1, 0));
    }
}

#[test]
fn pitch6_threat4_and_pitch7_threat4_orth_and_foil_generator() {
    let (_dir, mut engine) = make_sample_repo();

    // Pitch #7: deterministic AST-guided foil generator capped at MAX_FOIL_COUNT (16),
    // every mutant tagged with unforgeable @foil sim=true + foil_digest.
    let report = engine.foil("src/auth.rs", 999).unwrap();
    assert!(!report.foils.is_empty());
    assert!(report.foils.len() <= MAX_FOIL_COUNT);
    assert_eq!(report.to_json()["format"], "leyline-foil/1");
    assert_eq!(report.to_json()["sim"], true);
    for m in &report.foils {
        assert!(m.foil.sim, "every foil must have sim=true");
        assert!(m.wire.contains(" sim=true "));
        assert_eq!(decode_foil_line(&m.wire).unwrap(), m.foil);
    }

    // Marain v0.3 output passes strict orth boundary round-trip.
    let orth_wire = report.to_marain_v03("foil-test").unwrap();
    let decoded = decode_orth(&orth_wire).unwrap();
    assert_eq!(decoded.markers.len(), report.foils.len());

    // Pitch #6 Threat 4: loose prose / hearsay rejected with E_ORTH_VIOLATION.
    let err = decode_orth("not a valid orth payload").unwrap_err();
    assert!(err.to_string().contains(E_ORTH_VIOLATION));
}

#[test]
fn diogenes_r4_leyline_strain_v1_schema_lock() {
    let (dir, mut engine) = make_sample_repo();
    let tremors_path = dir.path().join("tremors_schema_lock.json");
    let tremors = vec![TremorRecord {
        kind: TremorKind::ManaNearCeiling,
        subject: "src/auth.rs:verify_token".into(),
        aspect_digest: None,
        value: 0.75,
        weight: 1.0,
        run_id: Some("run-schema".into()),
        observed_at: "2026-12-13T07:00:00Z".into(),
        model: None,
        baseline: Some(0.10),
    }];
    save_tremors(&tremors_path, &tremors).unwrap();
    let report = engine
        .strain(
            "src/auth.rs:verify_token",
            &tremors_path,
            DEFAULT_STRAIN_WINDOW,
        )
        .unwrap();
    let j = report.to_json().unwrap();
    assert_eq!(j["format"], "leyline-strain/1");
    assert_eq!(j["status"], "ok");
    assert_eq!(j["subject"], "src/auth.rs:verify_token");
    assert!(
        j.get("score").is_none(),
        "leyline-strain/1 must emit `strain`, never legacy `score`"
    );
    let strain_val = j["strain"]
        .as_f64()
        .expect("leyline-strain/1 must emit float `strain`");
    assert!((0.0..=1.0).contains(&strain_val));
    assert_eq!(strain_val, report.strain.score);
    assert_eq!(j["trend"], "rising");
    assert_eq!(j["window"], DEFAULT_STRAIN_WINDOW as u64);
    assert_eq!(j["tremor_count"], 1);
    assert_eq!(j["top_kind"], "mana_near_ceiling");
    assert!(j["recent_tremors"].is_array());
}

#[test]
fn diogenes_r3_ingest_scry_rejects_path_traversal_and_absolute_endpoints() {
    let (dir, mut engine) = make_sample_repo();
    let db_path = dir.path().join("graph.sqlite");

    // Seed a valid co-change arch first to prove failed ingest rolls back / does not corrupt state.
    let ok_res = engine
        .run(
            "ingest-scry",
            &serde_json::json!({
                "co_change_ghost_arches": [
                    {"a": "src/auth.rs", "b": "src/lib.rs", "co_commits": 2},
                    {"a": "(root)", "b": "src/auth.rs", "co_commits": 1}
                ]
            }),
        )
        .unwrap();
    assert_eq!(ok_res["status"], "ok");

    let bad_payloads = [
        serde_json::json!({
            "co_change_ghost_arches": [
                {"a": "../../etc/passwd", "b": "src/auth.rs", "co_commits": 5}
            ]
        }),
        serde_json::json!({
            "co_change_ghost_arches": [],
            "focused": {
                "file_co_changes": [
                    {"a": "../../etc/shadow", "b": "src/auth.rs", "co_commits": 3}
                ]
            }
        }),
        serde_json::json!({
            "co_change_ghost_arches": [
                {"a": "/etc/passwd", "b": "src/auth.rs", "co_commits": 4}
            ]
        }),
        serde_json::json!({
            "co_change_ghost_arches": [
                {"a": "src/auth.rs", "b": "src/../../etc/hosts", "co_commits": 2}
            ]
        }),
    ];

    for payload in &bad_payloads {
        assert!(
            engine.run("ingest-scry", payload).is_err(),
            "ingest-scry must reject traversal/absolute payload: {payload}"
        );
    }

    // Verify no traversal or absolute endpoint was persisted in SQLite.
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let bad_count: i64 = conn
        .query_row(
            "SELECT count(*) FROM arches WHERE a LIKE '%..%' OR b LIKE '%..%' OR a LIKE '/%' OR b LIKE '/%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(bad_count, 0, "no traversal/absolute endpoints may persist");
}

#[test]
fn bandit_bob_r1_leyline_regressions() {
    // 1. leyline-wave3-bb-r1-0001: doc-tier claim-check without expected_doc_hash fails closed (UNKNOWN)
    let (dir, mut engine) = make_sample_repo();
    let res = engine
        .run(
            "claim-check",
            &serde_json::json!({
                "action": "anchor",
                "claims": [{
                    "claim_id": "bb-doc-missing",
                    "symbol_id": "src/auth.rs:verify_token",
                    "tier": "doc",
                    "expected_sig_hash": "BOGUS",
                    "expected_body_hash": "BOGUS",
                    "status": "TRUE"
                }]
            }),
        )
        .unwrap();
    assert_eq!(res["nodes"][0]["status"], "UNKNOWN");
    assert_eq!(res["status"], "stale_detected");

    // 2. leyline-wave3-bb-r1-0002: concurrent WAL schema-version rebuild serializes cleanly
    {
        let conc_dir = tempdir().unwrap();
        let src_dir = conc_dir.path().join("repo");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(src_dir.join("lib.rs"), "pub fn alpha() -> i32 { 1 }\n").unwrap();
        let db_path = conc_dir.path().join("conc.sqlite");
        let canonical_root = src_dir.canonicalize().unwrap();
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode=WAL;
                 CREATE TABLE project(root TEXT PRIMARY KEY);
                 CREATE TABLE future_only(x INT);
                 PRAGMA user_version=99;",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO project VALUES(?)",
                [canonical_root.to_str().unwrap()],
            )
            .unwrap();
        }
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let b = barrier.clone();
            let s = src_dir.clone();
            let d = db_path.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                let mut eng = Engine::open(&s, &d).expect("concurrent rebuild must succeed");
                let idx = eng.run("index", &serde_json::json!({})).unwrap();
                assert_eq!(idx["status"], "ok");
                eng.rebuilt_from_schema().is_some()
            }));
        }
        let rebuilt_count: usize = handles
            .into_iter()
            .map(|h| usize::from(h.join().unwrap()))
            .sum();
        assert_eq!(
            rebuilt_count, 1,
            "exactly one concurrent opener should perform the schema rebuild"
        );
    }

    // 3. leyline-wave3-bb-r1-0003: strip_docstrings_from_signature ignores inner ` fn ` and string literals
    assert_eq!(
        strip_docstrings_from_signature("/// Wrapper around fn foo()\npub fn real() -> i32"),
        "pub fn real() -> i32"
    );
    assert_eq!(
        strip_docstrings_from_signature("/// Wrapper around fn foo() pub fn real() -> i32"),
        "pub fn real() -> i32"
    );
    assert_eq!(
        strip_docstrings_from_signature("/// Calls \"pub fn fake()\" pub fn real() -> i32"),
        "pub fn real() -> i32"
    );

    // 4. leyline-wave3-bb-r1-0004: pre-1970 mtime indexes cleanly without SystemTimeError
    {
        let pre_dir = tempdir().unwrap();
        let old_rs = pre_dir.path().join("old.rs");
        fs::write(&old_rs, "pub fn ancient() -> i32 { 1969 }\n").unwrap();
        let status = std::process::Command::new("touch")
            .args(["-d", "1969-12-31T00:00:00Z"])
            .arg(&old_rs)
            .status()
            .unwrap();
        assert!(status.success());
        let db = pre_dir.path().join("old.sqlite");
        let mut eng = Engine::open(pre_dir.path(), &db).unwrap();
        let idx = eng.run("index", &serde_json::json!({})).unwrap();
        assert_eq!(idx["status"], "ok");
        assert_eq!(idx["files"], 1);
    }

    // 5. leyline-wave3-bb-r1-0005: foil explicit missing symbol fails closed
    assert!(
        engine.foil("src/auth.rs:does_not_exist", 2).is_err(),
        "foil must fail closed for missing explicit file:symbol"
    );
    let _ = dir;
}

#[test]
fn bandit_bob_r2_scry_endpoint_validation() {
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(dir.path().join("src/a.rs"), "pub fn a() -> i32 { 1 }\n").unwrap();
    fs::write(dir.path().join("src/b.rs"), "pub fn b() -> i32 { 2 }\n").unwrap();
    let db = dir.path().join("db.sqlite");
    let mut engine = Engine::open(dir.path(), &db).unwrap();
    engine.run("index", &serde_json::json!({})).unwrap();

    // Reject newlines, control characters, and Unicode line separators in Scry endpoints.
    for bad in [
        "  src/a.rs\n@ok/0.3  ",
        "src/a.rs\rfoo",
        "src/a.rs\tfoo",
        "src/a.rs\u{2028}x",
        "src/a.rs\u{2029}x",
        "src/a.rs\0x",
    ] {
        let res = engine.run(
            "ingest-scry",
            &serde_json::json!({
                "data": {
                    "co_change_ghost_arches": [
                        { "a": bad, "b": "src/b.rs", "co_commits": 5 }
                    ]
                }
            }),
        );
        assert!(
            res.is_err(),
            "ingest-scry must reject control/newline endpoint {bad:?}"
        );
    }

    // Reject leading/trailing whitespace as well (leyline-wave3-diogenes-0010).
    for bad_ws in [" src/a.rs", "src/a.rs ", "  src\\a.rs  "] {
        let res = engine.run(
            "ingest-scry",
            &serde_json::json!({
                "data": {
                    "co_change_ghost_arches": [
                        { "a": bad_ws, "b": "src/b.rs", "co_commits": 5 }
                    ]
                }
            }),
        );
        assert!(
            res.is_err(),
            "ingest-scry must reject leading/trailing whitespace endpoint {bad_ws:?}"
        );
    }

    // Forward-slash-normalized endpoints are persisted cleanly into `arches`.
    let ok = engine
        .run(
            "ingest-scry",
            &serde_json::json!({
                "data": {
                    "co_change_ghost_arches": [
                        { "a": "src\\a.rs", "b": "src\\b.rs", "co_commits": 5 }
                    ]
                }
            }),
        )
        .unwrap();
    assert_eq!(ok["status"], "ok");

    let conn = rusqlite::Connection::open(&db).unwrap();
    let row: (String, String, i64) = conn
        .query_row("SELECT a, b, weight FROM arches", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap();
    assert_eq!(row, ("src/a.rs".to_owned(), "src/b.rs".to_owned(), 5));
}

#[test]
fn bandit_bob_r4_query_read_confinement_symlink_and_size_cap() {
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    let lib_path = dir.path().join("src/lib.rs");
    fs::write(&lib_path, "pub fn alpha() -> i32 { 1 }\n").unwrap();
    let db = dir.path().join("ley.sqlite");
    let mut engine = Engine::open(dir.path(), &db).unwrap();
    engine.run("index", &serde_json::json!({})).unwrap();

    // Sanity: normal read succeeds.
    let ok = engine
        .run(
            "read",
            &serde_json::json!({"symbol_id": "src/lib.rs:alpha"}),
        )
        .unwrap();
    assert_eq!(ok["status"], "ok");

    // Oversized indexed `.rs` file (> MAX_READ_FILE_BYTES) fails closed in `read`.
    let huge_path = dir.path().join("src/huge.rs");
    let huge_content = format!(
        "pub fn big() -> i32 {{ 1 }}\n// {}\n",
        "x".repeat(leyline_core::MAX_READ_FILE_BYTES + 64)
    );
    fs::write(&huge_path, &huge_content).unwrap();
    engine.run("index", &serde_json::json!({})).unwrap();
    let big_err = engine
        .run("read", &serde_json::json!({"symbol_id": "src/huge.rs:big"}))
        .unwrap_err()
        .to_string();
    assert!(
        big_err.contains("exceeds"),
        "oversized file must fail closed with exceeds error, got: {big_err}"
    );
}

#[test]
fn bandit_bob_r4_strain_traversal_and_zero_weight_trend() {
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("src/lib.rs"),
        "pub fn alpha() -> i32 { 1 }\n",
    )
    .unwrap();
    let db = dir.path().join("ley.sqlite");
    let tremors_path = dir.path().join("tremors.json");
    let mut engine = Engine::open(dir.path(), &db).unwrap();

    // 1. Path traversal in Engine::strain must fail closed (never swallowed by .ok()).
    let err = engine
        .strain("../escape", &tremors_path, 20)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("outside repository root"),
        "strain ../escape must fail closed, got: {err}"
    );

    // 2. Zero-weight tremors must never report trend='rising' when strain=0.0.
    let zero_weight_pair = vec![
        TremorRecord {
            kind: TremorKind::ManaNearCeiling,
            subject: "src/lib.rs".to_owned(),
            aspect_digest: None,
            value: 0.0,
            weight: 0.0,
            run_id: Some("r1".to_owned()),
            observed_at: "2026-12-13T00:00:00Z".to_owned(),
            model: None,
            baseline: None,
        },
        TremorRecord {
            kind: TremorKind::ManaNearCeiling,
            subject: "src/lib.rs".to_owned(),
            aspect_digest: None,
            value: 1.0,
            weight: 0.0,
            run_id: Some("r2".to_owned()),
            observed_at: "2026-12-13T00:01:00Z".to_owned(),
            model: None,
            baseline: None,
        },
    ];
    let rep_pair = compute_strain("src/lib.rs", None, &zero_weight_pair, 20).unwrap();
    assert_eq!(rep_pair.strain.score, 0.0);
    assert_eq!(rep_pair.strain.top_kind, None);
    assert_eq!(rep_pair.strain.trend, StrainTrend::Steady);

    let rep_single = compute_strain("src/lib.rs", None, &zero_weight_pair[1..], 20).unwrap();
    assert_eq!(rep_single.strain.score, 0.0);
    assert_eq!(rep_single.strain.trend, StrainTrend::Steady);
}

/// Regression for leyline-wave3-diogenes-0015:
/// 4 concurrent writers (`index`) + 4 concurrent readers (`find`/`deps`/`aspect`) hitting
/// the same cold and warm SQLite DB simultaneously must serialize cleanly with zero
/// `SQLITE_BUSY` (code 5) or `UNIQUE constraint failed: node_bodies.node_id` (code 1555).
#[test]
fn r12_diogenes_0015_concurrent_four_writers_and_readers_no_busy_or_unique_error() {
    use serde_json::json;
    use std::sync::{Arc, Barrier};

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let db_path = tmp.path().join("shared.db");
    fs::create_dir_all(root.join("src")).unwrap();
    for i in 0..8 {
        fs::write(
            root.join(format!("src/mod_{i}.rs")),
            format!("pub fn helper_{i}(x: i32) -> i32 {{ x + {i} }}\n"),
        )
        .unwrap();
    }
    fs::write(
        root.join("src/lib.rs"),
        "pub fn entry() -> i32 { helper_0(1) + helper_1(2) }\n",
    )
    .unwrap();

    // Round 1: Cold-start race with 4 concurrent writers + 4 concurrent readers hitting the brand-new DB simultaneously.
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for w in 0..4 {
        let b = Arc::clone(&barrier);
        let r = root.clone();
        let d = db_path.clone();
        handles.push(std::thread::spawn(move || -> anyhow::Result<()> {
            b.wait();
            for iter in 0..3 {
                let mut eng = Engine::open(&r, &d)?;
                let out = eng.run("index", &json!({"task_id": format!("w{w}-{iter}")}))?;
                assert_eq!(out["status"], "ok");
                // Modify a distinct file on iter 1 to force concurrent DELETE+INSERT on node_bodies.
                if iter == 1 {
                    let p = r.join(format!("src/mod_{w}.rs"));
                    fs::write(
                        &p,
                        format!("pub fn helper_{w}(x: i32) -> i32 {{ x + {} }}\n", w + 100),
                    )?;
                }
            }
            Ok(())
        }));
    }
    for rd in 0..4 {
        let b = Arc::clone(&barrier);
        let r = root.clone();
        let d = db_path.clone();
        handles.push(std::thread::spawn(move || -> anyhow::Result<()> {
            b.wait();
            for iter in 0..3 {
                let mut eng = Engine::open(&r, &d)?;
                let _ = eng.run(
                    "find",
                    &json!({"query": "entry", "task_id": format!("r{rd}-{iter}")}),
                )?;
                let _ = eng.run(
                    "deps",
                    &json!({"symbol_id": "src/lib.rs:entry", "task_id": format!("r{rd}-d-{iter}")}),
                )?;
                let _ = eng.aspect(&["src/lib.rs".to_owned()], None)?;
            }
            Ok(())
        }));
    }
    for h in handles {
        h.join()
            .expect("worker thread panicked")
            .expect("concurrent writer/reader must succeed without SQLITE_BUSY or UNIQUE error");
    }

    // Verify final DB integrity and expected symbol visibility.
    let mut eng = Engine::open(&root, &db_path).unwrap();
    let idx = eng.run("index", &json!({})).unwrap();
    assert_eq!(idx["status"], "ok");
    assert_eq!(idx["files"], 9);
}

/// Regression for leyline-wave3-bb-r9-0001:
/// - Rust `self.method()` and Python `self.helper()` / `obj.method()` emit `CALLS` edges.
/// - Python qualified base classes (`class Child(pkg.Base):`) emit `INHERITS_OR_IMPLEMENTS`.
/// - Parameterized `#[tokio::test(...)]` and `#[cfg(all(test, ...))]` classify as `test`
///   without misclassifying `#[cfg(not(test))]` or `#[cfg(feature = "test")]`.
#[test]
fn r12_bb_r9_0001_method_calls_qualified_bases_and_parameterized_test_attrs() {
    use serde_json::json;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let db = tmp.path().join("ley.db");
    fs::create_dir_all(root.join("src")).unwrap();

    fs::write(
        root.join("src/lib.rs"),
        r#"
pub struct Auth;
impl Auth {
    pub fn check_perm(&self) -> bool { true }
    pub fn run(&self) -> bool { self.check_perm() }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn async_param_test() {
    let a = Auth;
    assert!(a.run());
}

#[cfg(all(test, unix))]
mod gated_tests {
    pub fn helper_in_cfg_all_test() {}
}

#[cfg(not(test))]
pub fn prod_not_test() {}

#[cfg(feature = "test")]
pub fn prod_feature_test() {}
"#,
    )
    .unwrap();

    fs::write(
        root.join("src/pkg.py"),
        "class Base:\n    def base_op(self):\n        return 42\n",
    )
    .unwrap();
    fs::write(
        root.join("src/app.py"),
        r#"
import pkg

class Child(pkg.Base):
    def helper(self):
        return 1
    def main(self, obj):
        return self.helper() + obj.base_op()
"#,
    )
    .unwrap();

    let mut eng = Engine::open(&root, &db).unwrap();
    eng.run("index", &json!({})).unwrap();

    // 1. Rust self.check_perm() emits CALLS edge.
    let rust_deps = eng
        .run(
            "deps",
            &json!({"symbol_id": "src/lib.rs:Auth::run", "direction": "out", "edge_kinds": ["CALLS"]}),
        )
        .unwrap();
    let rust_targets: Vec<&str> = rust_deps["edges"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["dst_id"].as_str())
        .collect();
    assert!(
        rust_targets.contains(&"src/lib.rs:Auth::check_perm"),
        "Auth::run must emit CALLS to Auth::check_perm, got: {rust_deps}"
    );

    // 2. Python self.helper() and obj.base_op() emit CALLS edges.
    let py_deps = eng
        .run(
            "deps",
            &json!({"symbol_id": "src/app.py:Child::main", "direction": "out", "edge_kinds": ["CALLS"]}),
        )
        .unwrap();
    let py_targets: Vec<&str> = py_deps["edges"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["dst_id"].as_str())
        .collect();
    assert!(
        py_targets.contains(&"src/app.py:Child::helper"),
        "Child::main must emit CALLS to Child::helper, got: {py_deps}"
    );
    assert!(
        py_targets.contains(&"src/pkg.py:Base::base_op"),
        "Child::main must emit CALLS to Base::base_op, got: {py_deps}"
    );

    // 3. Python qualified base class `class Child(pkg.Base):` emits INHERITS_OR_IMPLEMENTS.
    let py_inh = eng
        .run(
            "deps",
            &json!({"symbol_id": "src/app.py:Child", "direction": "out", "edge_kinds": ["INHERITS_OR_IMPLEMENTS"]}),
        )
        .unwrap();
    let inh_targets: Vec<&str> = py_inh["edges"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["dst_id"].as_str())
        .collect();
    assert!(
        inh_targets.contains(&"src/pkg.py:Base"),
        "Child must emit INHERITS_OR_IMPLEMENTS to pkg.py:Base, got: {py_inh}"
    );

    // 4. Parameterized #[tokio::test(...)] and #[cfg(all(test, ...))] classify as test;
    //    #[cfg(not(test))] and #[cfg(feature = "test")] remain non-test functions.
    let read_kind = |eng: &mut Engine, sym: &str| -> String {
        eng.run("read", &json!({"symbol_id": sym})).unwrap()["kind"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(read_kind(&mut eng, "src/lib.rs:async_param_test"), "test");
    assert_eq!(
        read_kind(&mut eng, "src/lib.rs:gated_tests::helper_in_cfg_all_test"),
        "test"
    );
    assert_eq!(read_kind(&mut eng, "src/lib.rs:prod_not_test"), "function");
    assert_eq!(
        read_kind(&mut eng, "src/lib.rs:prod_feature_test"),
        "function"
    );
}

/// Regression for leyline-wave3-bb-r9-0002:
/// `find_rust_decl_start` must preserve visibility/name/params of documented `-> impl Trait` functions
/// in `marain-v03` output.
#[test]
fn r12_bb_r9_0002_documented_impl_trait_preserves_full_signature_in_marain_v03() {
    use serde_json::json;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let db = tmp.path().join("ley.db");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "/// Returns an iterator over items.\npub fn make_items() -> impl Iterator<Item = i32> {\n    std::iter::empty()\n}\n",
    )
    .unwrap();

    let mut eng = Engine::open(&root, &db).unwrap();
    eng.run("index", &json!({})).unwrap();
    let (_, wire) = eng
        .run_marain_v03("find", &json!({"query": "make_items"}))
        .unwrap();
    assert!(
        wire.contains(":: pub fn make_items() -> impl Iterator<Item = i32>"),
        "documented `-> impl Trait` function must retain full signature in marain-v03, got:\n{wire}"
    );
    assert!(
        !wire.contains("Returns an iterator"),
        "doc comment prose must still be stripped from marain-v03 signature, got:\n{wire}"
    );
}

/// Regression for leyline-wave3-bb-r11-0001:
/// `query::verify` must fail closed (`UNKNOWN` / `stale_detected`) when caller-supplied
/// `status` contradicts the anchored claim's stored status (`TRUE` vs `FALSE`).
#[test]
fn r15_bb_r11_0001_claim_verify_detects_status_mismatch() {
    use serde_json::json;
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("repo");
    let db = tmp.path().join("ley.sqlite");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn alpha() -> i32 { 1 }\n").unwrap();

    let mut eng = Engine::open(&root, &db).unwrap();
    eng.run("index", &json!({})).unwrap();
    let node = eng
        .run("read", &json!({"symbol_id": "src/lib.rs:alpha"}))
        .unwrap();

    let anchored = eng
        .run(
            "claim-check",
            &json!({
                "action": "anchor",
                "claims": [{
                    "claim_id": "c1",
                    "symbol_id": "src/lib.rs:alpha",
                    "tier": "impl",
                    "status": "FALSE",
                    "expected_sig_hash": node["signature_hash"],
                    "expected_body_hash": node["body_hash"],
                }]
            }),
        )
        .unwrap();
    assert_eq!(anchored["status"], "ok");
    assert_eq!(anchored["nodes"][0]["status"], "FALSE");

    // Verifying with contradicting status TRUE must fail closed (UNKNOWN / stale_detected).
    let mismatch = eng
        .run(
            "claim-check",
            &json!({
                "action": "verify",
                "claims": [{"claim_id": "c1", "status": "TRUE"}]
            }),
        )
        .unwrap();
    assert_eq!(mismatch["status"], "stale_detected");
    assert_eq!(mismatch["nodes"][0]["status"], "UNKNOWN");

    // Verifying with matching status FALSE succeeds.
    let matched = eng
        .run(
            "claim-check",
            &json!({
                "action": "verify",
                "claims": [{"claim_id": "c1", "status": "FALSE"}]
            }),
        )
        .unwrap();
    assert_eq!(matched["status"], "ok");
    assert_eq!(matched["nodes"][0]["status"], "FALSE");

    // Verifying without specifying status still reports the anchored FALSE verdict.
    let omitted = eng
        .run(
            "claim-check",
            &json!({
                "action": "verify",
                "claims": [{"claim_id": "c1"}]
            }),
        )
        .unwrap();
    assert_eq!(omitted["status"], "ok");
    assert_eq!(omitted["nodes"][0]["status"], "FALSE");
}

/// Regression for leyline-wave3-bb-r11-0002:
/// `Engine::strain` accepts valid in-repo directory prefixes (while still rejecting symlinks and
/// root-escaping paths fail-closed), and `compute_strain` S7-redacts and caps `subject` to
/// `MAX_TREMOR_FIELD_BYTES`.
#[test]
fn r15_bb_r11_0002_strain_dir_prefix_symlink_reject_and_subject_redaction_cap() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("repo");
    let outside = tmp.path().join("outside");
    let db = tmp.path().join("ley.sqlite");
    let tremors_path = tmp.path().join("tremors.json");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn alpha() -> i32 { 1 }\n").unwrap();

    let records = vec![TremorRecord {
        kind: TremorKind::RetryPressure,
        subject: "src/lib.rs:alpha".to_owned(),
        aspect_digest: None,
        value: 2.0,
        weight: 1.0,
        run_id: Some("r1".to_owned()),
        observed_at: "2026-12-13T00:00:00Z".to_owned(),
        model: None,
        baseline: None,
    }];
    save_tremors(&tremors_path, &records).unwrap();

    let mut eng = Engine::open(&root, &db).unwrap();

    // 1. Valid in-repo directory prefix target succeeds and matches tremors under `src/`.
    let dir_rep = eng.strain("src", &tremors_path, 20).unwrap();
    assert_eq!(dir_rep.subject, "src");
    assert_eq!(dir_rep.strain.tremor_count, 1);
    assert!(dir_rep.strain.score > 0.0);
    assert!(dir_rep.quarantined_count.is_some());
    let dir_wire = dir_rep.to_marain_v03("t1").unwrap();
    assert!(dir_wire.contains("@strain"));

    // 2. Symlink directory inside repo must still be rejected fail-closed.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, root.join("link_dir")).unwrap();
        let sym_err = eng
            .strain("link_dir", &tremors_path, 20)
            .unwrap_err()
            .to_string();
        assert!(
            sym_err.contains("symlink"),
            "symlink dir must fail closed, got: {sym_err}"
        );
    }

    // 3. Root-escaping path must still be rejected fail-closed.
    let esc_err = eng
        .strain("../outside", &tremors_path, 20)
        .unwrap_err()
        .to_string();
    assert!(
        esc_err.contains("outside repository root"),
        "escaping path must fail closed, got: {esc_err}"
    );

    // 4. Secret redaction (S7) on caller subject in both JSON and marain-v03.
    let secret_subject = "src/lib.rs:sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let red_rep = eng.strain(secret_subject, &tremors_path, 20).unwrap();
    assert!(
        !red_rep.subject.contains("sk-ant-api03-"),
        "subject must be S7-redacted, got: {}",
        red_rep.subject
    );
    assert!(
        !red_rep.strain.subject.contains("sk-ant-api03-"),
        "strain.subject must be S7-redacted, got: {}",
        red_rep.strain.subject
    );
    assert!(
        red_rep.subject.contains("[REDACTED]"),
        "expected [REDACTED] marker in subject, got: {}",
        red_rep.subject
    );

    // 5. Oversized subject is capped to MAX_TREMOR_FIELD_BYTES and encodes cleanly in marain-v03.
    let long_subject = format!("src/lib.rs:{}", "a".repeat(600));
    let long_rep = eng.strain(&long_subject, &tremors_path, 20).unwrap();
    assert!(
        long_rep.subject.len() <= leyline_core::MAX_TREMOR_FIELD_BYTES,
        "subject len {} must be <= {}",
        long_rep.subject.len(),
        leyline_core::MAX_TREMOR_FIELD_BYTES
    );
    assert_eq!(long_rep.strain.subject, long_rep.subject);
    let long_wire = long_rep.to_marain_v03("t1").unwrap();
    assert!(long_wire.contains("@strain"));
}

/// Regression for leyline-wave3-bb-r12-0001:
/// `Sigil::hash` must NOT alpha-rename Rust `scoped_identifier` callee/path segments
/// (`policy::deny()` vs `policy::allow()`) or Python `keyword_argument` names
/// (`verify(allow=True)` vs `verify(bypass=True)`), so `claim-check --action verify`
/// detects semantic callee/kwarg rewrites.
#[test]
fn r16_bb_r12_0001_sigil_does_not_alpha_rename_scoped_callee_or_py_kwarg() {
    use serde_json::json;
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("repo");
    let db = tmp.path().join("ley.sqlite");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub fn gate() { let deny = 1; policy::deny(); }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/gate.py"),
        "def py_gate():\n    allow = 1\n    return verify(allow=True)\n\ndef py_ok():\n    x = 1\n    return verify(allow=x)\n",
    )
    .unwrap();

    let mut eng = Engine::open(&root, &db).unwrap();
    eng.run("index", &json!({})).unwrap();

    let rs_before = eng
        .run("read", &json!({"symbol_id": "src/lib.rs:gate"}))
        .unwrap();
    let py_before = eng
        .run("read", &json!({"symbol_id": "src/gate.py:py_gate"}))
        .unwrap();
    let py_ok_before = eng
        .run("read", &json!({"symbol_id": "src/gate.py:py_ok"}))
        .unwrap();

    let anchored = eng
        .run(
            "claim-check",
            &json!({
                "action": "anchor",
                "claims": [
                    {
                        "claim_id": "c_rs",
                        "symbol_id": "src/lib.rs:gate",
                        "tier": "impl",
                        "expected_sig_hash": rs_before["signature_hash"],
                        "expected_body_hash": rs_before["body_hash"],
                    },
                    {
                        "claim_id": "c_py",
                        "symbol_id": "src/gate.py:py_gate",
                        "tier": "impl",
                        "expected_sig_hash": py_before["signature_hash"],
                        "expected_body_hash": py_before["body_hash"],
                    }
                ]
            }),
        )
        .unwrap();
    assert_eq!(anchored["status"], "ok");

    // Rewrite Rust scoped callee and Python kwarg name (plus pure local rename in py_ok).
    fs::write(
        root.join("src/lib.rs"),
        "pub fn gate() { let allow = 1; policy::allow(); }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/gate.py"),
        "def py_gate():\n    bypass = 1\n    return verify(bypass=True)\n\ndef py_ok():\n    y = 1\n    return verify(allow=y)\n",
    )
    .unwrap();
    eng.run("index", &json!({})).unwrap();

    let rs_after = eng
        .run("read", &json!({"symbol_id": "src/lib.rs:gate"}))
        .unwrap();
    let py_after = eng
        .run("read", &json!({"symbol_id": "src/gate.py:py_gate"}))
        .unwrap();
    let py_ok_after = eng
        .run("read", &json!({"symbol_id": "src/gate.py:py_ok"}))
        .unwrap();

    assert_ne!(
        rs_before["body_hash"], rs_after["body_hash"],
        "policy::deny() and policy::allow() must produce distinct body_hashes"
    );
    assert_ne!(
        py_before["body_hash"], py_after["body_hash"],
        "verify(allow=True) and verify(bypass=True) must produce distinct body_hashes"
    );
    assert_eq!(
        py_ok_before["body_hash"], py_ok_after["body_hash"],
        "pure local variable rename in kwarg value position must preserve body_hash"
    );

    let rs_verify = eng
        .run(
            "claim-check",
            &json!({"action": "verify", "claims": [{"claim_id": "c_rs"}]}),
        )
        .unwrap();
    assert_eq!(rs_verify["status"], "stale_detected");
    assert_eq!(rs_verify["nodes"][0]["status"], "UNKNOWN");

    let py_verify = eng
        .run(
            "claim-check",
            &json!({"action": "verify", "claims": [{"claim_id": "c_py"}]}),
        )
        .unwrap();
    assert_eq!(py_verify["status"], "stale_detected");
    assert_eq!(py_verify["nodes"][0]["status"], "UNKNOWN");
}

/// Regression for leyline-wave3-bb-r12-0002:
/// `db::link` (both cold and incremental paths) must resolve Rust `Self::*` associated calls
/// within the enclosing `impl` type and emit `CALLS` and `TESTS` edges.
#[test]
fn r16_bb_r12_0002_rust_self_associated_calls_linked_in_cold_and_incremental() {
    use serde_json::json;
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("repo");
    let db = tmp.path().join("ley.sqlite");
    fs::create_dir_all(root.join("src")).unwrap();
    let src = r#"pub struct S;
impl S {
    pub fn init() {}
    pub fn run() {
        Self::init();
    }
    #[test]
    fn test_init() {
        Self::init();
    }
}
pub trait T {
    fn go();
}
impl T for S {
    fn go() {
        Self::init();
    }
}
"#;
    fs::write(root.join("src/lib.rs"), src).unwrap();

    let mut eng = Engine::open(&root, &db).unwrap();
    eng.run("index", &json!({})).unwrap();

    let assert_self_edges = |eng: &mut Engine, phase: &str| {
        let run_deps = eng
            .run(
                "deps",
                &json!({"symbol_id": "src/lib.rs:S::run", "direction": "out", "edge_kinds": ["CALLS"]}),
            )
            .unwrap();
        let run_dsts: Vec<&str> = run_deps["edges"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["dst_id"].as_str())
            .collect();
        assert!(
            run_dsts.contains(&"src/lib.rs:S::init"),
            "{phase}: S::run must have CALLS edge to S::init, got {run_dsts:?}"
        );

        let trait_deps = eng
            .run(
                "deps",
                &json!({"symbol_id": "src/lib.rs:S as T::go", "direction": "out", "edge_kinds": ["CALLS"]}),
            )
            .unwrap();
        let trait_dsts: Vec<&str> = trait_deps["edges"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["dst_id"].as_str())
            .collect();
        assert!(
            trait_dsts.contains(&"src/lib.rs:S::init"),
            "{phase}: S as T::go must have CALLS edge to S::init, got {trait_dsts:?}"
        );

        let test_deps = eng
            .run(
                "deps",
                &json!({"symbol_id": "src/lib.rs:S::test_init", "direction": "out", "edge_kinds": ["TESTS"]}),
            )
            .unwrap();
        let test_dsts: Vec<&str> = test_deps["edges"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["dst_id"].as_str())
            .collect();
        assert!(
            test_dsts.contains(&"src/lib.rs:S::init"),
            "{phase}: S::test_init must have TESTS edge to S::init, got {test_dsts:?}"
        );
    };

    assert_self_edges(&mut eng, "cold");

    // Incremental re-index after editing the file must produce identical Self::* edges.
    fs::write(root.join("src/lib.rs"), format!("// edited\n{src}")).unwrap();
    eng.run("index", &json!({})).unwrap();
    assert_self_edges(&mut eng, "incremental");
}

#[test]
fn regression_bb_r13_0001_multiline_generic_trait_impl_node_id() {
    use serde_json::json;
    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    let db = dir.path().join("index.db");
    fs::create_dir_all(root.join("src")).unwrap();

    let src = r#"pub struct Foo<T>(pub T);
pub trait MyTrait<X> {
    fn run(&self);
}

impl<T> MyTrait<
    Vec<T>
> for Foo<
    T
> {
    fn run(&self) {}
}

impl std::fmt::
    Display for Foo<i32>
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
"#;
    fs::write(root.join("src/lib.rs"), src).unwrap();

    let mut eng = Engine::open(&root, &db).unwrap();
    eng.run("index", &json!({})).unwrap();

    let find = eng.run("find", &json!({"query": "run"})).unwrap();
    let matches = find["matches"].as_array().unwrap();
    let ids: Vec<&str> = matches
        .iter()
        .filter_map(|m| m["symbol_id"].as_str())
        .collect();
    assert!(
        ids.contains(&"src/lib.rs:Foo as MyTrait::run"),
        "expected canonical single-line id src/lib.rs:Foo as MyTrait::run, got {ids:?}"
    );
    for id in &ids {
        assert!(
            !id.contains('\n') && !id.contains('\r') && !id.contains('<'),
            "node id must be single-line and free of generics: {id:?}"
        );
    }

    let fmt_find = eng.run("find", &json!({"query": "fmt"})).unwrap();
    let fmt_ids: Vec<&str> = fmt_find["matches"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["symbol_id"].as_str())
        .collect();
    assert!(
        fmt_ids.contains(&"src/lib.rs:Foo as std::fmt::Display::fmt"),
        "expected normalized multiline trait path id, got {fmt_ids:?}"
    );

    let aspect = eng.aspect(&["src/lib.rs".to_owned()], None).unwrap();
    for t in &aspect.thresholds {
        assert!(
            !t.contains('\n') && !t.contains('\r'),
            "aspect threshold must not contain raw newlines: {t:?}"
        );
    }

    let (_val, wire) = eng
        .run_marain_v03("find", &json!({"query": "run"}))
        .unwrap();
    assert!(
        wire.contains("Foo as MyTrait::run"),
        "marain-v03 find output must contain canonical single-line symbol: {wire}"
    );
    assert!(
        !wire.contains("\\n") && !wire.contains("Vec<T>"),
        "marain-v03 find output must not contain escaped newlines or unstripped impl generics: {wire}"
    );
}

#[test]
fn regression_bb_r13_0002_aliased_reexports_py_imports_and_multiseg_paths() {
    use serde_json::json;
    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    let db = dir.path().join("index.db");
    fs::create_dir_all(root.join("src/sub")).unwrap();
    fs::create_dir_all(root.join("src/a")).unwrap();
    fs::create_dir_all(root.join("crates/other/src/sub")).unwrap();
    fs::create_dir_all(root.join("pkg")).unwrap();
    fs::create_dir_all(root.join("other")).unwrap();

    fs::write(
        root.join("src/sub/inner.rs"),
        "pub fn real_fn() -> i32 { 1 }\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/other/src/sub/inner.rs"),
        "pub fn real_fn() -> i32 { 2 }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/sub/mod.rs"),
        "pub mod inner;\npub use inner::real_fn as aliased_fn;\n",
    )
    .unwrap();
    fs::write(
        root.join("src/facade.rs"),
        "pub use super::sub::inner::real_fn as facade_alias;\n",
    )
    .unwrap();
    fs::write(
        root.join("src/a/sibling.rs"),
        "pub fn sib_fn() -> i32 { 3 }\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/other/src/sibling.rs"),
        "pub fn sib_fn() -> i32 { 4 }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/a/child.rs"),
        "pub fn call_super_sib() -> i32 { super::sibling::sib_fn() }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/caller.rs"),
        "pub fn call_crate_top() -> i32 { crate::top_alias() }\npub fn call_crate_deep() -> i32 { crate::sub::inner::real_fn() }\n",
    )
    .unwrap();
    let lib_src = r#"pub mod a;
pub mod caller;
pub mod facade;
pub mod sub;
pub use sub::inner::real_fn as top_alias;

pub fn caller_rs() -> i32 {
    sub::aliased_fn() + facade::facade_alias()
}
"#;
    fs::write(root.join("src/lib.rs"), lib_src).unwrap();

    fs::write(root.join("pkg/inner.py"), "def py_real():\n    return 1\n").unwrap();
    fs::write(
        root.join("other/decoy.py"),
        "def py_alias():\n    return 99\n",
    )
    .unwrap();
    let py_caller_src =
        "from .inner import py_real as py_alias\n\ndef caller_py():\n    return py_alias()\n";
    fs::write(root.join("pkg/caller.py"), py_caller_src).unwrap();

    let mut eng = Engine::open(&root, &db).unwrap();
    eng.run("index", &json!({})).unwrap();

    let assert_edges = |eng: &mut Engine, phase: &str| {
        let deps_dsts = |eng: &mut Engine, sym: &str| -> Vec<String> {
            eng.run(
                "deps",
                &json!({"symbol_id": sym, "direction": "out", "edge_kinds": ["CALLS"]}),
            )
            .unwrap()["edges"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|e| e["dst_id"].as_str().map(str::to_owned))
                .collect()
        };

        let rs_dsts = deps_dsts(eng, "src/lib.rs:caller_rs");
        assert_eq!(
            rs_dsts
                .iter()
                .filter(|d| d.as_str() == "src/sub/inner.rs:real_fn")
                .count(),
            2,
            "{phase}: caller_rs must resolve both sub::aliased_fn and facade::facade_alias to src/sub/inner.rs:real_fn, got {rs_dsts:?}"
        );

        let top_dsts = deps_dsts(eng, "src/caller.rs:call_crate_top");
        assert!(
            top_dsts.iter().any(|d| d == "src/sub/inner.rs:real_fn"),
            "{phase}: crate::top_alias (lib.rs pub use) must resolve to src/sub/inner.rs:real_fn, got {top_dsts:?}"
        );

        let deep_dsts = deps_dsts(eng, "src/caller.rs:call_crate_deep");
        assert!(
            deep_dsts.iter().any(|d| d == "src/sub/inner.rs:real_fn"),
            "{phase}: multi-segment crate::sub::inner::real_fn must resolve to src/sub/inner.rs:real_fn, got {deep_dsts:?}"
        );

        let super_dsts = deps_dsts(eng, "src/a/child.rs:call_super_sib");
        assert!(
            super_dsts.iter().any(|d| d == "src/a/sibling.rs:sib_fn"),
            "{phase}: multi-segment super::sibling::sib_fn must resolve to src/a/sibling.rs:sib_fn, got {super_dsts:?}"
        );

        let py_dsts = deps_dsts(eng, "pkg/caller.py:caller_py");
        assert_eq!(
            py_dsts,
            vec!["pkg/inner.py:py_real".to_owned()],
            "{phase}: Python aliased relative import must resolve to pkg/inner.py:py_real (not decoy)"
        );
    };

    assert_edges(&mut eng, "cold");

    // Incremental re-index after touching a target file must preserve all edges identically.
    fs::write(
        root.join("src/sub/inner.rs"),
        "// touched\npub fn real_fn() -> i32 { 1 }\n",
    )
    .unwrap();
    fs::write(
        root.join("pkg/inner.py"),
        "# touched\ndef py_real():\n    return 1\n",
    )
    .unwrap();
    eng.run("index", &json!({})).unwrap();
    assert_edges(&mut eng, "incremental");
}

/// Regression for leyline-wave3-bb-r15-0001:
/// When an existing file becomes syntax-errored, `apply_extracted` must update surviving
/// recovered symbols' line spans, signatures, and hashes (with `quarantined=1`), and purge
/// stale `node_bodies`, `identifier_scope_register`, `refs`, and `edges` rows for the file.
#[test]
fn regression_bb_r15_0001_syntax_error_refreshes_spans_hashes_and_purges_stale_tables() {
    use rusqlite::Connection;
    use serde_json::json;

    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    let db_path = dir.path().join("index.db");
    fs::create_dir_all(root.join("src")).unwrap();

    fs::write(
        root.join("src/helper.rs"),
        "pub fn helper() -> bool { true }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/a.rs"),
        "use crate::helper::helper;\npub fn auth_check(x: i32) -> bool {\n    let local_var = x;\n    helper() && local_var > 0\n}\n",
    )
    .unwrap();

    let mut eng = Engine::open(&root, &db_path).unwrap();
    eng.run("index", &json!({})).unwrap();

    let before = eng
        .run("read", &json!({"symbol_id": "src/a.rs:auth_check"}))
        .unwrap();
    assert_eq!(before["status"], "ok");
    assert_eq!(before["start_line"], 2);
    let old_sig_hash = before["signature_hash"].as_str().unwrap().to_owned();

    // Edit src/a.rs: shift auth_check to line 7, change signature, and add a syntax error.
    fs::write(
        root.join("src/a.rs"),
        "// line 1\n// line 2\n// line 3\n// line 4\n// line 5\n// line 6\npub fn auth_check(x: i32, y: i32) -> bool {\n    x + y > 0\n}\npub fn broken() { let = ; }\n",
    )
    .unwrap();
    eng.run("index", &json!({})).unwrap();

    let after = eng
        .run("read", &json!({"symbol_id": "src/a.rs:auth_check"}))
        .unwrap();
    assert_eq!(after["status"], "quarantined");
    assert_eq!(
        after["start_line"], 7,
        "recovered symbol span must be refreshed, not stale line 2: {after}"
    );
    assert_ne!(
        after["signature_hash"].as_str().unwrap(),
        old_sig_hash,
        "recovered symbol signature_hash must be refreshed: {after}"
    );
    assert!(
        after["signature"].as_str().unwrap_or("").contains("y: i32"),
        "recovered symbol signature must be refreshed: {after}"
    );

    // Verify stale node_bodies, identifier_scope_register, refs, and edges were purged.
    let conn = Connection::open(&db_path).unwrap();
    let stale_bodies: i64 = conn
        .query_row(
            "SELECT count(*) FROM node_bodies WHERE node_id IN (SELECT id FROM nodes WHERE file_path='src/a.rs')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let stale_scopes: i64 = conn
        .query_row(
            "SELECT count(*) FROM identifier_scope_register WHERE symbol_id IN (SELECT id FROM nodes WHERE file_path='src/a.rs')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let stale_edges: i64 = conn
        .query_row(
            "SELECT count(*) FROM edges WHERE src_file='src/a.rs'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let stale_refs: i64 = conn
        .query_row(
            "SELECT count(*) FROM refs WHERE src IN (SELECT id FROM nodes WHERE file_path='src/a.rs')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stale_bodies, 0, "stale node_bodies must be purged");
    assert_eq!(
        stale_scopes, 0,
        "stale identifier_scope_register must be purged"
    );
    assert_eq!(stale_edges, 0, "stale edges must be purged");
    assert_eq!(stale_refs, 0, "stale refs must be purged");
}

/// Regression for leyline-wave3-bb-r15-0002:
/// 1. `Engine::aspect` must NOT assert quarantined symbols (excludes `quarantined != 0` from
///    sigils, downgrades Marain v0.3 illocution to `PETITION`, and emits `@quarantined` markers).
/// 2. `Engine::aspect` must unquote git C-quoted diff paths (spaces, `\t`, octal UTF-8, `\"`)
///    before stripping `a/`/`b/`.
/// 3. `Engine::aspect` must reject intermediate directory symlinks fail-closed.
#[test]
fn regression_bb_r15_0002_aspect_quarantine_git_cquote_and_intermediate_symlinks() {
    use serde_json::json;

    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    let db_path = dir.path().join("index.db");
    fs::create_dir_all(root.join("src")).unwrap();

    // 1. Quarantined file must NOT be asserted by Engine::aspect.
    fs::write(
        root.join("src/broken.rs"),
        "pub fn auth_check(x: i32) -> bool { x > 0 }\npub fn bad_fn() { let = ; }\n",
    )
    .unwrap();
    let mut eng = Engine::open(&root, &db_path).unwrap();
    eng.run("index", &json!({})).unwrap();

    let rep = eng.aspect(&["src/broken.rs".to_owned()], None).unwrap();
    assert!(
        !rep.digest
            .sigils
            .iter()
            .any(|s| s.contains("auth_check") || s.contains("bad_fn")),
        "aspect must exclude quarantined symbols from sigils: {:?}",
        rep.digest.sigils
    );
    assert!(
        !rep.quarantined_symbols.is_empty(),
        "aspect must record quarantined symbols for touched broken file"
    );
    let rep_json = rep.to_json();
    assert_eq!(rep_json["status"], "quarantined");
    let wire = rep.to_marain_v03("bb-r15-0002").unwrap();
    assert!(
        wire.contains("act=PETITION"),
        "marain v0.3 aspect on quarantined file must downgrade to PETITION: {wire}"
    );
    assert!(
        !wire.contains("act=ASSERT"),
        "marain v0.3 aspect on quarantined file must not ASSERT: {wire}"
    );
    assert!(
        wire.contains("@quarantined "),
        "marain v0.3 aspect on quarantined file must emit @quarantined marker: {wire}"
    );
    // Must decode cleanly in strict marain (no quarantined=0 contradiction).
    let decoded = marain_codec::decode(&wire).expect("aspect marain wire must decode cleanly");
    assert_ne!(decoded.header.quarantined, Some(0));

    // 2. Git C-quoted diff paths (spaces, \t, octal UTF-8, escaped quotes) unquoted cleanly.
    let quoted_diff = "\
diff --git \"a/src/hello world.rs\" \"b/src/hello world.rs\"
--- \"a/src/hello world.rs\"
+++ \"b/src/hello world.rs\"
@@ -1,1 +1,1 @@
-fn a() {}
+fn b() {}
diff --git \"a/src/foo\\tbar.rs\" \"b/src/foo\\tbar.rs\"
--- \"a/src/foo\\tbar.rs\"
+++ \"b/src/foo\\tbar.rs\"
@@ -1,1 +1,1 @@
-fn c() {}
+fn d() {}
diff --git \"a/src/caf\\303\\251.rs\" \"b/src/caf\\303\\251.rs\"
--- \"a/src/caf\\303\\251.rs\"
+++ \"b/src/caf\\303\\251.rs\"
@@ -1,1 +1,1 @@
-fn e() {}
+fn f() {}
";
    let rep_diff = eng.aspect(&[], Some(quoted_diff)).unwrap();
    assert!(
        rep_diff.files.contains(&"src/hello world.rs".to_owned()),
        "expected unquoted space path without b/ or quotes: {:?}",
        rep_diff.files
    );
    assert!(
        rep_diff.files.contains(&"src/foo\tbar.rs".to_owned()),
        "expected unquoted tab path: {:?}",
        rep_diff.files
    );
    assert!(
        rep_diff.files.contains(&"src/café.rs".to_owned()),
        "expected unquoted octal UTF-8 path: {:?}",
        rep_diff.files
    );
    assert!(
        !rep_diff.compact_wire.contains("\\\""),
        "compact_wire must not contain leaked trailing quote: {}",
        rep_diff.compact_wire
    );
    // Malformed C-quoted diff path must fail closed.
    let bad_quote_diff =
        "--- \"a/src/unterminated.rs\n+++ \"b/src/unterminated.rs\n@@ -1 +1 @@\n+x\n";
    assert!(eng.aspect(&[], Some(bad_quote_diff)).is_err());

    // 3. Intermediate directory symlink inside repo root must be rejected fail-closed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = dir.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.rs"), "pub fn secret() {}\n").unwrap();
        symlink(&outside, root.join("src/linked_dir")).unwrap();

        let err = eng
            .aspect(&["src/linked_dir/secret.rs".to_owned()], None)
            .expect_err("direct target beneath intermediate symlink dir must fail closed");
        assert!(
            err.to_string().contains("symlink"),
            "expected symlink rejection error, got: {err}"
        );

        let sym_diff = "--- a/src/linked_dir/secret.rs\n+++ b/src/linked_dir/secret.rs\n@@ -1 +1 @@\n+pub fn x() {}\n";
        let err_diff = eng
            .aspect(&[], Some(sym_diff))
            .expect_err("diff touching file beneath intermediate symlink dir must fail closed");
        assert!(
            err_diff.to_string().contains("symlink"),
            "expected symlink rejection error for diff, got: {err_diff}"
        );
    }
}

/// Regression for leyline-wave3-r19-0001:
/// `TremorRecord::validate` rejects non-`@aspect` `aspect_digest` strings fail-closed
/// (`compute_strain` skips and counts such stored records), and
/// `TremorRecord::to_marain_tremor` checks `aspect_digest` via `decode_aspect_line` so
/// `StrainReport::to_marain_v03` never fails with `E_ORTH_VIOLATION`. Since Bandit Bob Stage 3
/// L2 it returns an error for an invalid digest instead of silently dropping it.
#[test]
fn regression_r19_0001_tremor_aspect_digest_validation_and_marain_projection() {
    let bad = TremorRecord {
        kind: marain_codec::TremorKind::ManaNearCeiling,
        subject: "src/auth.rs".into(),
        aspect_digest: Some("free-form prose not an aspect".into()),
        value: 0.9,
        weight: 1.0,
        run_id: Some("run-1".into()),
        observed_at: "2026-01-01T00:00:00Z".into(),
        model: None,
        baseline: None,
    };
    assert!(
        bad.validate().is_err(),
        "TremorRecord::validate must reject non-@aspect aspect_digest"
    );
    // compute_strain skips and counts it rather than aborting (Bandit Bob N1).
    let skipped = compute_strain("src/auth.rs", None, std::slice::from_ref(&bad), 20).unwrap();
    assert_eq!(
        skipped.skipped_invalid, 1,
        "compute_strain must not use the invalid record"
    );
    assert_eq!(skipped.strain.tremor_count, 0);
    // Even if to_marain_tremor is invoked directly on an unvalidated/redacted record, an
    // invalid aspect_digest is a clear error, never a silent drop or an encode_orth failure.
    assert!(bad.to_marain_tremor().is_err());

    let good = TremorRecord {
        aspect_digest: Some("@aspect sig=[fn:auth] taint=[] motif=[deadbeef]".into()),
        ..bad
    };
    let report = compute_strain("src/auth.rs", None, &[good], 20).unwrap();
    let wire = report.to_marain_v03("r19-0001").unwrap();
    let decoded = marain_codec::decode_orth(&wire).expect("strain marain-v03 must decode in orth");
    assert_eq!(decoded.header.task, "r19-0001");
}

/// Regression for leyline-wave3-r19-0002:
/// `WritMatchReport::to_marain_v03` must downgrade quarantined files to `PETITION` with
/// `@quarantined` markers, omit `run_id` when `petition_id` is empty, and clamp `tally.subject`
/// to `MAX_TREMOR_FIELD_BYTES` when `threshold` is 512 bytes.
#[test]
fn regression_r19_0002_writ_match_marain_quarantine_empty_petition_and_long_threshold() {
    use serde_json::json;

    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    let db_path = dir.path().join("index.db");
    let writs_path = dir.path().join("writs.json");
    fs::create_dir_all(root.join("src")).unwrap();

    // 1. Quarantined file with no blocking writs must NOT emit act=ASSERT; must emit PETITION + @quarantined.
    fs::write(root.join("src/broken.rs"), "pub fn broken() { let = ; }\n").unwrap();
    let mut eng = Engine::open(&root, &db_path).unwrap();
    eng.run("index", &json!({})).unwrap();

    let rep_q = eng
        .writ_match(&["src/broken.rs".to_owned()], None, &[], &writs_path, 10)
        .unwrap();
    let wire_q = rep_q.to_marain_v03("r19-0002-q").unwrap();
    assert!(
        wire_q.contains("act=PETITION"),
        "writ-match on quarantined file must emit PETITION: {wire_q}"
    );
    assert!(
        wire_q.contains("@quarantined "),
        "writ-match on quarantined file must emit @quarantined marker: {wire_q}"
    );
    marain_codec::decode(&wire_q).expect("writ-match quarantined wire must decode cleanly");

    // 2. Direct match_writs with empty petition_id and long threshold must encode cleanly.
    fs::write(root.join("src/ok.rs"), "pub fn check() -> bool { true }\n").unwrap();
    eng.run("index", &json!({})).unwrap();
    let aspect_ok = eng.aspect(&["src/ok.rs".to_owned()], None).unwrap();
    let long_threshold = format!("src/ok.rs:{}", "a".repeat(246));
    assert_eq!(long_threshold.len(), 256);
    let writ = Writ {
        writ_id: "writ-r19-long".into(),
        petition_id: String::new(),
        ruling: WritRuling::Permit,
        threshold: long_threshold.clone(),
        aspect_digest: String::new(),
        rationale_summary: "ok".into(),
        decided_at: "2026-01-01T00:00:00Z".into(),
    };
    let rep_ok = match_writs(aspect_ok, &[long_threshold], &[writ], 10);
    assert_eq!(rep_ok.matches.len(), 1);
    let wire_ok = rep_ok
        .to_marain_v03("r19-0002-ok")
        .expect("empty petition_id and max-length threshold must encode cleanly");
    marain_codec::decode(&wire_ok).expect("writ-match marain wire must decode cleanly");
}

#[test]
fn regression_bb_r16_0001_writ_match_redacts_dummy_prefix_case_jwt_and_pgp() {
    use serde_json::json;

    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    let db_path = dir.path().join("index.db");
    let writs_path = dir.path().join("writs.json");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn check() -> bool { true }\n").unwrap();

    let mut eng = Engine::open(&root, &db_path).unwrap();
    eng.run("index", &json!({})).unwrap();

    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    let raw_writs = json!({
        "format": "leyline-writs/1",
        "writs": [
            {
                "writ_id": "writ-r16-1",
                "petition_id": "pet-1",
                "ruling": "permit",
                "threshold": "src/lib.rs",
                "aspect_digest": "",
                "rationale_summary": format!(
                    "foo(sk-1)sk-CANARY_REAL_KEY_999 foo(eyJ0){jwt} SK-CANARY_UPPER_888 -----BEGIN PGP PRIVATE KEY BLOCK-----\nCANARY_PGP_777\n-----END PGP PRIVATE KEY BLOCK-----"
                ),
                "decided_at": "2026-01-01T00:00:00Z"
            }
        ]
    });
    fs::write(
        &writs_path,
        serde_json::to_string_pretty(&raw_writs).unwrap(),
    )
    .unwrap();

    let rep = eng
        .writ_match(&["src/lib.rs".to_owned()], None, &[], &writs_path, 10)
        .unwrap();
    assert_eq!(rep.matches.len(), 1);
    let json_out = serde_json::to_string(&rep.to_json()).unwrap();
    let wire_out = rep.to_marain_v03("bb-r16-0001").unwrap();

    for canary in [
        "CANARY_REAL_KEY_999",
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        "CANARY_UPPER_888",
        "CANARY_PGP_777",
    ] {
        assert!(
            !json_out.contains(canary),
            "canary `{canary}` leaked in writ-match JSON: {json_out}"
        );
        assert!(
            !wire_out.contains(canary),
            "canary `{canary}` leaked in writ-match Marain wire: {wire_out}"
        );
    }
    assert!(json_out.contains("[REDACTED]"));
}

#[test]
fn regression_bb_r16_0002_engine_open_preserves_foreign_db_bytes_and_rejects_symlink_ancestors() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();

    // 1. Foreign rollback-journal SQLite database (header bytes 18..20 == [1, 1]).
    let foreign_db = dir.path().join("foreign.db");
    {
        let conn = rusqlite::Connection::open(&foreign_db).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=DELETE; CREATE TABLE external_data(id INTEGER PRIMARY KEY, val TEXT); INSERT INTO external_data VALUES (1, 'keep');",
        )
        .unwrap();
    }
    let before_bytes = fs::read(&foreign_db).unwrap();
    assert_eq!(
        &before_bytes[18..20],
        &[1, 1],
        "precondition: rollback-journal SQLite header bytes 18..20 must be [1, 1]"
    );

    let err = Engine::open(&root, &foreign_db)
        .err()
        .expect("Engine::open must refuse foreign database");
    assert!(
        err.to_string().contains("foreign database"),
        "unexpected error: {err}"
    );
    let after_bytes = fs::read(&foreign_db).unwrap();
    assert_eq!(
        before_bytes, after_bytes,
        "foreign SQLite database must remain bitwise untouched on disk"
    );
    assert!(
        !dir.path().join("foreign.db-wal").exists(),
        "foreign DB must not gain a -wal sidecar"
    );
    assert!(
        !dir.path().join("foreign.db-shm").exists(),
        "foreign DB must not gain a -shm sidecar"
    );

    // 2. Other-project rollback-journal SQLite database (user_version=3, different project root).
    let other_root = dir.path().join("other_repo");
    fs::create_dir_all(&other_root).unwrap();
    let other_db = dir.path().join("other_project.db");
    {
        let conn = rusqlite::Connection::open(&other_db).unwrap();
        conn.execute_batch(&format!(
            "PRAGMA journal_mode=DELETE; PRAGMA user_version=3; CREATE TABLE project(root TEXT PRIMARY KEY); INSERT INTO project VALUES ('{}');",
            other_root.canonicalize().unwrap().display()
        ))
        .unwrap();
    }
    let other_before = fs::read(&other_db).unwrap();
    assert_eq!(&other_before[18..20], &[1, 1]);
    let err2 = Engine::open(&root, &other_db)
        .err()
        .expect("Engine::open must refuse other-project database");
    assert!(
        err2.to_string().contains("another project"),
        "unexpected error: {err2}"
    );
    let other_after = fs::read(&other_db).unwrap();
    assert_eq!(
        other_before, other_after,
        "other-project SQLite database must remain bitwise untouched on disk"
    );

    // 3. Symlinked ancestor directory must be rejected fail-closed.
    #[cfg(unix)]
    {
        let real_parent = dir.path().join("real_parent");
        fs::create_dir_all(&real_parent).unwrap();
        let sym_parent = dir.path().join("sym_parent");
        std::os::unix::fs::symlink(&real_parent, &sym_parent).unwrap();
        let db_under_sym = sym_parent.join("leyline.db");
        let err3 = Engine::open(&root, &db_under_sym)
            .err()
            .expect("Engine::open must reject symlinked ancestor directory");
        assert!(
            err3.to_string().contains("symlinked directory"),
            "unexpected error: {err3}"
        );
        assert!(
            !real_parent.join("leyline.db").exists(),
            "no DB file may be created through symlinked ancestor"
        );
    }
}

#[test]
fn regression_r21_0001_sigil_mut_pattern_alpha_equivalence_and_ident_claim() {
    use serde_json::json;
    let dir1 = tempfile::tempdir().unwrap();
    let dir2 = tempfile::tempdir().unwrap();
    fs::write(
        dir1.path().join("lib.rs"),
        "pub fn acc(n: i32) -> i32 {\n    let mut total = n;\n    total += 1;\n    total\n}\n",
    )
    .unwrap();
    fs::write(
        dir2.path().join("lib.rs"),
        "pub fn acc(n: i32) -> i32 {\n    let mut sum = n;\n    sum += 1;\n    sum\n}\n",
    )
    .unwrap();

    let mut eng1 = Engine::open(dir1.path(), &dir1.path().join("db.sqlite")).unwrap();
    let mut eng2 = Engine::open(dir2.path(), &dir2.path().join("db.sqlite")).unwrap();
    let r1 = eng1
        .run("read", &json!({"symbol_id": "lib.rs:acc", "task_id": "t"}))
        .unwrap();
    let r2 = eng2
        .run("read", &json!({"symbol_id": "lib.rs:acc", "task_id": "t"}))
        .unwrap();
    assert_eq!(
        r1["body_hash"], r2["body_hash"],
        "renaming `let mut total` -> `let mut sum` must preserve body_hash"
    );

    // Anchoring a tier=ident claim on mutable local `total` must succeed with TRUE.
    let anchored = eng1
        .run(
            "claim-check",
            &json!({
                "task_id": "t",
                "action": "anchor",
                "claims": [{
                    "claim_id": "c_mut",
                    "symbol_id": "lib.rs:acc",
                    "tier": "ident",
                    "bound_ident": "total",
                    "expected_sig_hash": r1["signature_hash"],
                    "expected_body_hash": r1["body_hash"],
                    "status": "TRUE"
                }]
            }),
        )
        .unwrap();
    assert_eq!(
        anchored["status"], "ok",
        "mut local ident claim failed: {anchored}"
    );
    assert_eq!(anchored["nodes"][0]["status"], "TRUE");
}

#[test]
fn regression_r21_0002_strain_marain_quarantine_and_non_canonical_tremor_aspect() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(dir.path().join("src/broken.rs"), "pub fn bad( { \n").unwrap();
    let tremors_path = dir.path().join("tremors.json");
    let rec = TremorRecord {
        kind: TremorKind::RetryPressure,
        subject: "src/broken.rs".to_owned(),
        aspect_digest: Some("@aspect motif=[] taint=[] sig=[] trunc=false".to_owned()),
        value: 1.5,
        weight: 1.0,
        run_id: Some("r1".to_owned()),
        observed_at: "2026-01-01T00:00:00Z".to_owned(),
        model: None,
        baseline: None,
    };
    leyline_core::save_tremors(&tremors_path, &[rec]).unwrap();

    let mut eng = Engine::open(dir.path(), &dir.path().join("db.sqlite")).unwrap();
    let report = eng.strain("src/broken.rs", &tremors_path, 20).unwrap();
    let wire = report.to_marain_v03("t").expect(
        "StrainReport::to_marain_v03 must canonicalize tremor aspect_digest and emit valid orth",
    );
    let frame = leyline_core::marain_codec::decode_orth(&wire)
        .expect("StrainReport::to_marain_v03 output must pass strict orth");
    assert_eq!(
        frame.header.illocution,
        Some(leyline_core::marain_codec::Illocution::Petition),
        "quarantined file strain report must emit PETITION"
    );
    assert!(
        frame.markers.iter().any(|m| matches!(
            m,
            leyline_core::marain_codec::Marker::Quarantined { sym, .. } if sym == "src/broken.rs"
        )),
        "quarantined file strain report must emit @quarantined marker: {wire}"
    );
}

#[test]
fn regression_r21_0003_aspect_writ_foil_marker_caps_and_quarantine_consistency() {
    use leyline_core::marain_codec::{AspectDigest, Illocution, Marker, decode_orth};
    use leyline_core::{AspectReport, FoilReport, Writ, WritMatch, WritMatchReport, WritRuling};

    // 1. AspectReport with >MAX_MARKERS quarantined symbols and quarantined_count=Some(0)
    let max_m = leyline_core::marain_codec::limits::MAX_MARKERS;
    let many_q: Vec<String> = (0..max_m + 10)
        .map(|i| format!("src/f{i}.rs:bad"))
        .collect();
    let aspect = AspectReport {
        digest: AspectDigest {
            sigils: vec![],
            taint: vec![],
            motifs: vec![],
            truncated: false,
        },
        compact_wire: "@aspect sig=[] taint=[] motif=[]".to_owned(),
        files: vec![],
        thresholds: vec![],
        quarantined_count: Some(0),
        quarantined_symbols: many_q,
    };
    let wire_a = aspect
        .to_marain_v03("t")
        .expect("AspectReport clamps markers <= MAX_MARKERS");
    let fa = decode_orth(&wire_a).unwrap();
    assert_eq!(fa.markers.len(), max_m);
    assert_eq!(fa.header.illocution, Some(Illocution::Petition));
    assert_eq!(fa.header.quarantined, Some((max_m + 10) as u64));

    // 2. WritMatchReport with MAX_MARKERS matches + 2 quarantined symbols must not exceed MAX_MARKERS
    let matches: Vec<WritMatch> = (0..max_m)
        .map(|i| WritMatch {
            score: 10,
            match_reasons: vec!["threshold".to_owned()],
            writ: Writ {
                writ_id: format!("w{i}"),
                ruling: WritRuling::Permit,
                aspect_digest: "@aspect sig=[] taint=[] motif=[]".to_owned(),
                threshold: "src/a.rs".to_owned(),
                rationale_summary: "ok".to_owned(),
                petition_id: format!("p{i}"),
                decided_at: "2026-01-01T00:00:00Z".to_owned(),
            },
        })
        .collect();
    let mut wm_aspect = aspect.clone();
    wm_aspect.quarantined_symbols = vec!["src/q1.rs".to_owned(), "src/q2.rs".to_owned()];
    let wm = WritMatchReport {
        aspect: wm_aspect.clone(),
        total_writs_scanned: max_m,
        matches,
    };
    let wire_w = wm
        .to_marain_v03("t")
        .expect("WritMatchReport must cap total markers at MAX_MARKERS");
    let fw = decode_orth(&wire_w).unwrap();
    assert_eq!(fw.markers.len(), max_m);
    assert!(
        fw.markers
            .iter()
            .any(|m| matches!(m, Marker::Quarantined { sym, .. } if sym == "src/q1.rs"))
    );
    assert!(
        fw.markers
            .iter()
            .any(|m| matches!(m, Marker::Quarantined { sym, .. } if sym == "src/q2.rs"))
    );

    // 3. FoilReport with quarantined aspect must downgrade to PETITION and emit @quarantined
    let foil_report = FoilReport {
        target: "src/q1.rs".to_owned(),
        aspect: Some(wm_aspect),
        foils: vec![],
        quarantined_count: Some(0),
    };
    let wire_f = foil_report
        .to_marain_v03("t")
        .expect("FoilReport with quarantined aspect must encode cleanly");
    let ff = decode_orth(&wire_f).unwrap();
    assert_eq!(ff.header.illocution, Some(Illocution::Petition));
    assert_eq!(ff.header.quarantined, Some(2));
    assert!(
        ff.markers
            .iter()
            .any(|m| matches!(m, Marker::Quarantined { sym, .. } if sym == "src/q1.rs"))
    );
}

#[test]
fn regression_r21_0004_and_0005_verify_explicit_pins_and_find_deps_int_validation() {
    use serde_json::json;
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("lib.rs"),
        "/// doc\npub fn alpha() -> i32 { 1 }\n",
    )
    .unwrap();
    let mut eng = Engine::open(dir.path(), &dir.path().join("db.sqlite")).unwrap();
    let sym = eng
        .run(
            "read",
            &json!({"symbol_id": "lib.rs:alpha", "task_id": "t"}),
        )
        .unwrap();

    // Anchor an interface claim
    let anc = eng
        .run(
            "claim-check",
            &json!({
                "task_id": "t",
                "action": "anchor",
                "claims": [{
                    "claim_id": "c_iface",
                    "symbol_id": "lib.rs:alpha",
                    "tier": "interface",
                    "expected_sig_hash": sym["signature_hash"],
                    "expected_body_hash": sym["body_hash"],
                    "status": "TRUE"
                }]
            }),
        )
        .unwrap();
    assert_eq!(anc["status"], "ok");

    // Verifying with wrong expected_body_hash or bogus bound_ident must fail closed (UNKNOWN)
    let bad_body = eng
        .run(
            "claim-check",
            &json!({
                "task_id": "t",
                "action": "verify",
                "claims": [{
                    "claim_id": "c_iface",
                    "expected_body_hash": "deadbeef"
                }]
            }),
        )
        .unwrap();
    assert_eq!(bad_body["status"], "stale_detected");
    assert_eq!(bad_body["nodes"][0]["status"], "UNKNOWN");

    let bad_ident = eng
        .run(
            "claim-check",
            &json!({
                "task_id": "t",
                "action": "verify",
                "claims": [{
                    "claim_id": "c_iface",
                    "bound_ident": "nonexistent"
                }]
            }),
        )
        .unwrap();
    assert_eq!(bad_ident["status"], "stale_detected");
    assert_eq!(bad_ident["nodes"][0]["status"], "UNKNOWN");

    // Negative / non-integer limit and hops must fail closed instead of silently falling back
    assert!(
        eng.run(
            "find",
            &json!({"query": "alpha", "limit": -5, "task_id": "t"})
        )
        .is_err()
    );
    assert!(
        eng.run(
            "find",
            &json!({"query": "alpha", "limit": "5", "task_id": "t"})
        )
        .is_err()
    );
    assert!(
        eng.run(
            "deps",
            &json!({"symbol_id": "lib.rs:alpha", "hops": -1, "task_id": "t"})
        )
        .is_err()
    );
    assert!(
        eng.run(
            "deps",
            &json!({"symbol_id": "lib.rs:alpha", "hops": "2", "task_id": "t"})
        )
        .is_err()
    );
}

#[test]
fn regression_bb_r19_0013_writ_ancestor_symlinks_quarantine_json_and_strict_types() {
    use serde_json::json;
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("src/bad.rs"),
        "pub fn broken( { syntax error\n",
    )
    .unwrap();
    let db = dir.path().join("ley.db");
    let mut eng = Engine::open(dir.path(), &db).unwrap();

    // 1. Symlinked ancestor directory must be rejected by load_writs, save_writs, and writ_match.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let real_outside_file = outside.path().join("writs.json");
        fs::write(
            &real_outside_file,
            r#"{"format":"leyline-writs/1","writs":[]}"#,
        )
        .unwrap();
        let sym_parent = dir.path().join("sym_parent");
        symlink(outside.path(), &sym_parent).unwrap();
        let sym_writs = sym_parent.join("writs.json");
        assert!(
            load_writs(&sym_writs).is_err(),
            "load_writs must reject symlinked ancestor directory"
        );
        assert!(
            save_writs(&sym_writs, &[]).is_err(),
            "save_writs must reject symlinked ancestor directory"
        );
        assert!(
            eng.writ_match(&["src/bad.rs".into()], None, &[], &sym_writs, 5)
                .is_err(),
            "writ_match must reject symlinked ancestor directory"
        );
    }

    // 2. WritMatchReport::to_json must emit status="quarantined" and quarantined_symbols on syntax-errored files.
    let valid_writs = dir.path().join("writs_ok.json");
    save_writs(&valid_writs, &[]).unwrap();
    let report = eng
        .writ_match(&["src/bad.rs".into()], None, &[], &valid_writs, 5)
        .unwrap();
    let j = report.to_json();
    assert_eq!(
        j["status"], "quarantined",
        "WritMatchReport::to_json must not hardcode status='ok' on quarantined file: {j}"
    );
    let q_syms = j["quarantined_symbols"]
        .as_array()
        .expect("WritMatchReport::to_json must include quarantined_symbols");
    assert!(
        !q_syms.is_empty(),
        "quarantined_symbols must be non-empty for syntax-errored src/bad.rs"
    );

    // 3. load_writs must reject bogus format strings, and Writ::from_json must reject non-string fields.
    let bogus_fmt = dir.path().join("bogus_fmt.json");
    fs::write(
        &bogus_fmt,
        r#"{"format":"bogus/999","writs":[{"writ_id":"w1","ruling":"permit","aspect_digest":"","threshold":"src/a.rs","rationale_summary":"ok","petition_id":"p1","decided_at":"2026-01-01T00:00:00Z"}]}"#,
    )
    .unwrap();
    assert!(
        load_writs(&bogus_fmt).is_err(),
        "load_writs must reject format='bogus/999'"
    );

    for bad_field in [
        json!({"writ_id":"w1","ruling":"permit","aspect_digest":123,"threshold":"src/a.rs","rationale_summary":"ok","petition_id":"p1","decided_at":"2026-01-01T00:00:00Z"}),
        json!({"writ_id":"w1","ruling":"permit","aspect_digest":"","threshold":true,"rationale_summary":"ok","petition_id":"p1","decided_at":"2026-01-01T00:00:00Z"}),
        json!({"writ_id":"w1","ruling":"permit","aspect_digest":"","threshold":"src/a.rs","rationale_summary":["bad"],"petition_id":"p1","decided_at":"2026-01-01T00:00:00Z"}),
        json!({"writ_id":"w1","ruling":"permit","aspect_digest":null,"threshold":"src/a.rs","rationale_summary":"ok","petition_id":"p1","decided_at":"2026-01-01T00:00:00Z"}),
    ] {
        assert!(
            Writ::from_json(&bad_field).is_err(),
            "Writ::from_json must reject wrong JSON type: {bad_field}"
        );
    }
}

#[test]
fn regression_bb_r19_0014_aspect_truncation_honesty_and_rename_binary_diffs() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::create_dir_all(dir.path().join("assets")).unwrap();
    let db = dir.path().join("ley.db");
    let mut eng = Engine::open(dir.path(), &db).unwrap();

    // 1. >64 KiB unindexed file must set truncated=true honestly.
    let mut big_cfg = "a".repeat(65_536);
    big_cfg.push_str("\nallow=false\n");
    fs::write(dir.path().join("config.toml"), &big_cfg).unwrap();
    let rep_big = eng.aspect(&["config.toml".into()], None).unwrap();
    assert!(
        rep_big.digest.truncated,
        ">64 KiB unindexed file must set truncated=true: {:?}",
        rep_big.to_json()
    );
    assert_eq!(rep_big.to_json()["truncated"], true);

    // Missing vs 0-byte empty unindexed file must produce distinct motif hashes.
    fs::write(dir.path().join("empty.toml"), "").unwrap();
    let rep_empty = eng.aspect(&["empty.toml".into()], None).unwrap();
    let rep_missing = eng.aspect(&["missing.toml".into()], None).unwrap();
    assert!(!rep_empty.digest.truncated);
    assert!(!rep_missing.digest.truncated);
    assert_ne!(
        rep_empty.digest.motifs, rep_missing.digest.motifs,
        "missing vs 0-byte file must not collide"
    );

    // 2. Single unified diff with 257 hunks must set truncated=true.
    let mut diff_257_hunks =
        String::from("diff --git a/src/h.rs b/src/h.rs\n--- a/src/h.rs\n+++ b/src/h.rs\n");
    for i in 1..=257 {
        diff_257_hunks.push_str(&format!(
            "@@ -{i},1 +{i},1 @@\n-let x = {i};\n+let x = {};\n",
            i + 1
        ));
    }
    let rep_hunks = eng.aspect(&[], Some(&diff_257_hunks)).unwrap();
    assert!(
        rep_hunks.digest.truncated,
        "257-hunk single diff must set truncated=true"
    );

    // 3. Single unified diff with 257 files must set truncated=true.
    let mut diff_257_files = String::new();
    for i in 0..257 {
        diff_257_files.push_str(&format!(
            "diff --git a/src/f{i}.rs b/src/f{i}.rs\n--- a/src/f{i}.rs\n+++ b/src/f{i}.rs\n@@ -1,1 +1,1 @@\n-a\n+b\n"
        ));
    }
    let rep_files = eng.aspect(&[], Some(&diff_257_files)).unwrap();
    assert!(
        rep_files.digest.truncated,
        "257-file single diff must set truncated=true"
    );

    // 4. File with >2048 indexed symbols must set truncated=true.
    let mut many_syms = String::new();
    for i in 0..2050 {
        many_syms.push_str(&format!("pub fn f_{i}() {{}}\n"));
    }
    fs::write(dir.path().join("src/many.rs"), &many_syms).unwrap();
    let rep_many = eng.aspect(&["src/many.rs".into()], None).unwrap();
    assert!(
        rep_many.digest.truncated,
        ">2048 symbols in a file must set truncated=true"
    );

    // 5. Rename-only and binary diffs must surface files and motifs cleanly.
    fs::write(dir.path().join("src/new_name.rs"), "pub fn renamed() {}\n").unwrap();
    let rename_diff = "diff --git a/src/old_name.rs b/src/new_name.rs\nsimilarity index 100%\nrename from src/old_name.rs\nrename to src/new_name.rs\n";
    let rep_rename = eng.aspect(&[], Some(rename_diff)).unwrap();
    assert!(
        rep_rename.files.contains(&"src/new_name.rs".to_owned()),
        "rename-only diff must surface renamed file: {:?}",
        rep_rename.files
    );
    assert!(
        !rep_rename.digest.motifs.is_empty(),
        "rename-only diff must produce non-empty motifs"
    );

    fs::write(
        dir.path().join("assets/logo.png"),
        [0x89u8, 0x50, 0x4e, 0x47],
    )
    .unwrap();
    let binary_diff = "diff --git a/assets/logo.png b/assets/logo.png\nindex 1234567..89abcdef 100644\nBinary files a/assets/logo.png and b/assets/logo.png differ\n";
    let rep_bin = eng.aspect(&[], Some(binary_diff)).unwrap();
    assert!(
        rep_bin.files.contains(&"assets/logo.png".to_owned()),
        "binary diff must surface binary file: {:?}",
        rep_bin.files
    );
    assert!(
        !rep_bin.digest.motifs.is_empty(),
        "binary diff must produce non-empty motifs"
    );
}

#[test]
fn regression_r26_0001_sigil_suffixed_float_literal_normalization() {
    use serde_json::json;
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("src/lib.rs"),
        "pub fn f_a() -> f32 { 1.00f32 }\n\
         pub fn f_b() -> f32 { 1.0f32 }\n\
         pub fn d_a() -> f64 { 1.50f64 }\n\
         pub fn d_b() -> f64 { 1.5f64 }\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("src/mod.py"),
        "def p_a():\n    return 1.50j\n\ndef p_b():\n    return 1.5j\n",
    )
    .unwrap();
    let db = dir.path().join("index.db");
    let mut eng = Engine::open(dir.path(), &db).unwrap();
    eng.run("index", &json!({})).unwrap();
    let fa = eng
        .run("read", &json!({"symbol_id": "src/lib.rs:f_a"}))
        .unwrap();
    let fb = eng
        .run("read", &json!({"symbol_id": "src/lib.rs:f_b"}))
        .unwrap();
    assert_eq!(fa["body_hash"], fb["body_hash"]);
    let da = eng
        .run("read", &json!({"symbol_id": "src/lib.rs:d_a"}))
        .unwrap();
    let db_sym = eng
        .run("read", &json!({"symbol_id": "src/lib.rs:d_b"}))
        .unwrap();
    assert_eq!(da["body_hash"], db_sym["body_hash"]);
    let pa = eng
        .run("read", &json!({"symbol_id": "src/mod.py:p_a"}))
        .unwrap();
    let pb = eng
        .run("read", &json!({"symbol_id": "src/mod.py:p_b"}))
        .unwrap();
    assert_eq!(pa["body_hash"], pb["body_hash"]);
}

#[test]
fn regression_r26_0002_foil_strain_writ_quarantined_count_undercount() {
    use leyline_core::{
        AspectReport, FoilReport, StrainReport, WritMatch, WritMatchReport,
        marain_codec::{AspectDigest, Illocution, Strain, StrainTrend, decode_orth},
    };
    let aspect = AspectReport {
        digest: AspectDigest {
            sigils: vec!["fn:a".to_owned()],
            taint: vec![],
            motifs: vec!["abcd1234".to_owned()],
            truncated: false,
        },
        compact_wire: "@aspect sig=[fn:a] taint=[] motif=[abcd1234]".to_owned(),
        files: vec!["src/a.rs".to_owned()],
        thresholds: vec!["src/a.rs:a".to_owned()],
        quarantined_symbols: vec!["src/a.rs:f1".to_owned(), "src/a.rs:f2".to_owned()],
        quarantined_count: Some(1),
    };

    // FoilReport with Some(1) < 2 quarantined markers (leyline-wave3-r26-0002)
    let foil_rep = FoilReport {
        target: "src/a.rs".to_owned(),
        aspect: Some(aspect.clone()),
        foils: vec![],
        quarantined_count: Some(1),
    };
    let wf = foil_rep.to_marain_v03("t").unwrap();
    let ff = decode_orth(&wf).unwrap();
    assert_eq!(ff.header.quarantined, Some(2));
    assert_eq!(ff.header.illocution, Some(Illocution::Petition));

    // StrainReport with Some(1) < 2 quarantined markers (leyline-wave3-r26-0006)
    let strain_rep = StrainReport {
        subject: "src/a.rs".to_owned(),
        aspect: Some(aspect.clone()),
        strain: Strain {
            subject: "src/a.rs".to_owned(),
            score: 0.0,
            trend: StrainTrend::Steady,
            window: 20,
            tremor_count: 0,
            top_kind: None,
        },
        total_tremors_scanned: 0,
        recent_tremors: vec![],
        quarantined_count: Some(1),
        skipped_invalid: 0,
    };
    let ws = strain_rep.to_marain_v03("t").unwrap();
    let fs_frame = decode_orth(&ws).unwrap();
    assert_eq!(fs_frame.header.quarantined, Some(2));
    assert_eq!(fs_frame.header.illocution, Some(Illocution::Petition));

    // WritMatchReport with Some(1) < 2 AND invisible writ_id/petition_id (leyline-wave3-r26-0008)
    let wm_rep = WritMatchReport {
        aspect,
        total_writs_scanned: 1,
        matches: vec![WritMatch {
            score: 10,
            match_reasons: vec!["threshold".to_owned()],
            writ: Writ {
                writ_id: "\u{200B}".to_owned(),
                ruling: WritRuling::Deny,
                aspect_digest: String::new(),
                threshold: "src/a.rs".to_owned(),
                rationale_summary: "ok".to_owned(),
                petition_id: "\u{200B}".to_owned(),
                decided_at: "2026-01-01T00:00:00Z".to_owned(),
            },
        }],
    };
    let ww = wm_rep.to_marain_v03("t").unwrap();
    let fw = decode_orth(&ww).unwrap();
    assert_eq!(fw.header.quarantined, Some(2));
}

#[test]
fn regression_r26_0003_foil_operator_and_word_boundary_safety() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("src/ops.rs"),
        "pub fn bit_ops(mut x: u32, false_alarm: bool) -> bool {\n\
             x <<= 1;\n\
             x >>= 1;\n\
             let _ = x;\n\
             return false_alarm;\n\
         }\n",
    )
    .unwrap();
    let db = dir.path().join("index.db");
    let mut eng = Engine::open(dir.path(), &db).unwrap();
    let rep = eng.foil("src/ops.rs", 8).unwrap();
    for m in &rep.foils {
        assert!(
            !m.mutated_snippet.contains("<>")
                && !m.mutated_snippet.contains("><")
                && !m.mutated_snippet.contains("true_alarm"),
            "foil must never corrupt <<= / >>= / false_alarm: {:?}",
            m
        );
    }
}

#[test]
fn regression_r26_0004_foil_confined_openat_nofollow() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::write(
        outside.path().join("secret.rs"),
        "pub fn s() -> bool { if 1 == 1 { return true; } false }\n",
    )
    .unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            outside.path().join("secret.rs"),
            dir.path().join("src/link.rs"),
        )
        .unwrap();
        let db = dir.path().join("index.db");
        let mut eng = Engine::open(dir.path(), &db).unwrap();
        let err = eng.foil("src/link.rs", 4).unwrap_err();
        assert!(
            err.to_string().contains("symlink"),
            "expected symlink refusal, got: {err}"
        );
    }
}

#[test]
fn regression_r26_0005_tremor_rejects_neg_zero_and_invisible_fields() {
    use leyline_core::marain_codec::TremorKind;
    let base = TremorRecord {
        kind: TremorKind::RetryPressure,
        subject: "src/lib.rs:f".to_owned(),
        aspect_digest: None,
        value: 0.5,
        weight: 1.0,
        run_id: Some("r1".to_owned()),
        observed_at: "2026-01-01T00:00:00Z".to_owned(),
        model: Some("m1".to_owned()),
        baseline: Some(0.0),
    };

    let mut neg_val = base.clone();
    neg_val.value = -0.0;
    assert!(neg_val.validate().is_err(), "-0.0 value must be rejected");

    let mut neg_weight = base.clone();
    neg_weight.weight = -0.0;
    assert!(
        neg_weight.validate().is_err(),
        "-0.0 weight must be rejected"
    );

    let mut neg_base = base.clone();
    neg_base.baseline = Some(-0.0);
    assert!(
        neg_base.validate().is_err(),
        "-0.0 baseline must be rejected"
    );

    let mut inv_subj = base.clone();
    inv_subj.subject = "\u{200B}".to_owned();
    assert!(
        inv_subj.validate().is_err(),
        "invisible subject must be rejected"
    );

    let mut inv_opt = base;
    inv_opt.run_id = Some("\u{200B}".to_owned());
    inv_opt.model = Some("\u{00AD}".to_owned());
    let red = inv_opt.redacted();
    assert_eq!(red.run_id, None);
    assert_eq!(red.model, None);
}

#[test]
fn regression_r26_0007_compute_strain_rejects_invisible_subject() {
    assert!(
        compute_strain("\u{200B}", None, &[], 20).is_err(),
        "compute_strain must reject invisible-only subject"
    );
}

#[test]
fn regression_r26_0009_anchor_rejects_non_string_status() {
    use serde_json::json;
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("lib.rs"), "pub fn f() -> i32 { 1 }\n").unwrap();
    let db = dir.path().join("index.db");
    let mut eng = Engine::open(dir.path(), &db).unwrap();
    let sym = eng.run("read", &json!({"symbol_id": "lib.rs:f"})).unwrap();
    let err = eng
        .run(
            "claim-check",
            &json!({
                "action": "anchor",
                "task_id": "t",
                "claims": [{
                    "claim_id": "c_bool",
                    "symbol_id": "lib.rs:f",
                    "tier": "interface",
                    "expected_sig_hash": sym["signature_hash"],
                    "expected_body_hash": sym["body_hash"],
                    "status": false
                }]
            }),
        )
        .unwrap_err();
    assert!(
        err.to_string().contains("status must be a string"),
        "non-string status must fail closed, got: {err}"
    );
}

#[test]
fn regression_r26_0010_marain_not_found_blank_query_fallback() {
    use leyline_core::marain_codec::decode_orth;
    use serde_json::json;
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("lib.rs"), "pub fn f() {}\n").unwrap();
    let db = dir.path().join("index.db");
    let mut eng = Engine::open(dir.path(), &db).unwrap();
    for bad_q in ["   ", "\u{200B}"] {
        let (_, wire) = eng
            .run_marain_v03("find", &json!({"query": bad_q, "task_id": "t"}))
            .expect("blank/invisible find query must encode as valid @not_found frame");
        decode_orth(&wire).expect("emitted @not_found frame must be orth-valid");
    }
}

#[test]
fn regression_r26_0011_render_ego_clears_stale_none_and_filters_invisible_edge_kinds() {
    use leyline_core::marain_codec::{FrameBody, Marker, decode_orth};
    use serde_json::json;
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("lib.rs"), "pub fn isolated() {}\n").unwrap();
    let db = dir.path().join("index.db");
    let mut eng = Engine::open(dir.path(), &db).unwrap();
    let args = json!({"symbol_id": "lib.rs:isolated", "task_id": "t", "edge_kinds": ["\u{200B}"]});
    let res = eng.run("deps", &args).unwrap();
    let wire = leyline_core::render_ego_v03(&json!("lib.rs:isolated"), &args, &res).unwrap();
    let frame = decode_orth(&wire).unwrap();
    assert!(matches!(frame.body, FrameBody::EgoMap(_)));
    assert!(
        !frame
            .markers
            .iter()
            .any(|m| matches!(m, Marker::None { .. })),
        "render_ego_v03 must not leave stale @none markers on EgoMap: {:?}",
        frame.markers
    );
    let (_, deps_wire) = eng.run_marain_v03("deps", &args).unwrap();
    decode_orth(&deps_wire).expect("deps with invisible edge_kinds must still encode cleanly");
}

#[test]
fn regression_r26_0014_py_relative_import_with_inline_comments() {
    use serde_json::json;
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("pkg")).unwrap();
    fs::write(dir.path().join("pkg/__init__.py"), "").unwrap();
    fs::write(
        dir.path().join("pkg/helper.py"),
        "def foo():\n    return 1\n\ndef bar():\n    return 2\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("pkg/caller.py"),
        "from .helper import (\n    foo,  # first helper\n    bar as baz,  # second helper\n)\n\ndef run():\n    return foo() + baz()\n",
    )
    .unwrap();
    let db = dir.path().join("index.db");
    let mut eng = Engine::open(dir.path(), &db).unwrap();
    let deps = eng
        .run(
            "deps",
            &json!({"symbol_id": "pkg/caller.py:run", "direction": "out"}),
        )
        .unwrap();
    let targets: Vec<&str> = deps["edges"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["dst_id"].as_str())
        .collect();
    assert!(
        targets.contains(&"pkg/helper.py:bar"),
        "expected CALLS edge to pkg/helper.py:bar despite inline comments, got: {targets:?}"
    );
}

#[test]
fn regression_r26_0015_rust_pub_use_reexport_with_inline_comments() {
    use serde_json::json;
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src/api")).unwrap();
    fs::write(
        dir.path().join("src/api/inner.rs"),
        "pub fn alpha() -> i32 { 1 }\npub fn beta() -> i32 { 2 }\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("src/api/mod.rs"),
        "mod inner;\npub use inner::{\n    alpha, // first\n    /* second */ beta as gamma,\n};\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("src/lib.rs"),
        "mod api;\npub fn caller() -> i32 { api::gamma() }\n",
    )
    .unwrap();
    let db = dir.path().join("index.db");
    let mut eng = Engine::open(dir.path(), &db).unwrap();
    let deps = eng
        .run(
            "deps",
            &json!({"symbol_id": "src/lib.rs:caller", "direction": "out"}),
        )
        .unwrap();
    let targets: Vec<&str> = deps["edges"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["dst_id"].as_str())
        .collect();
    assert!(
        targets.contains(&"src/api/inner.rs:beta"),
        "expected CALLS edge to src/api/inner.rs:beta despite comments in pub use, got: {targets:?}"
    );
}

#[test]
fn regression_bb_r21_0014_cold_link_preserves_arches_matches_warm_and_rejects_non_string_status() {
    use serde_json::json;

    // 1. ingest-scry on a cold DB (no source files yet), then add src/a.rs & src/b.rs
    //    and run deps (which dispatches to link_cold). Must emit bidirectional CO_CHANGES_WITH.
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("cold.db");
    let mut eng = Engine::open(dir.path(), &db).unwrap();
    let digest = json!({
        "co_change_ghost_arches": [
            {"a": "src/a.rs", "b": "src/b.rs", "co_commits": 7}
        ]
    });
    eng.run("ingest-scry", &digest).unwrap();

    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(dir.path().join("src/a.rs"), "pub fn fa() -> i32 { 1 }\n").unwrap();
    fs::write(dir.path().join("src/b.rs"), "pub fn fb() -> i32 { fa() }\n").unwrap();
    fs::write(
        dir.path().join("src/broken.rs"),
        "pub fn ok_sym() {} fn broken( {\n",
    )
    .unwrap();

    let cold_deps = eng
        .run(
            "deps",
            &json!({"symbol_id": "src/a.rs", "direction": "both"}),
        )
        .unwrap();
    let cold_cochanges: Vec<_> = cold_deps["edges"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "CO_CHANGES_WITH")
        .collect();
    assert_eq!(
        cold_cochanges.len(),
        2,
        "link_cold must preserve bidirectional CO_CHANGES_WITH edges from SQLite arches: {cold_deps}"
    );

    // 2. Compare full edge set of cold-indexed DB against warm-linked DB (including errored file).
    let warm_db = dir.path().join("warm.db");
    let mut warm_eng = Engine::open(dir.path(), &warm_db).unwrap();
    warm_eng.run("index", &json!({})).unwrap();
    warm_eng.run("ingest-scry", &digest).unwrap();

    let query_edges = |path: &std::path::Path| -> Vec<(String, String, String, String)> {
        let conn = rusqlite::Connection::open(path).unwrap();
        let mut stmt = conn
            .prepare("SELECT src_id, dst_id, kind, confidence FROM edges ORDER BY src_id, dst_id, kind, confidence")
            .unwrap();
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    };
    assert_eq!(
        query_edges(&db),
        query_edges(&warm_db),
        "cold and warm linkers must produce identical edges across arches and errored files"
    );

    // 3. query::anchor rejects non-string status values (bool, int, array, object).
    let sym = eng
        .run("read", &json!({"symbol_id": "src/a.rs:fa"}))
        .unwrap();
    for bad_status in [json!(false), json!(0), json!([]), json!({})] {
        let err = eng
            .run(
                "claim-check",
                &json!({
                    "action": "anchor",
                    "task_id": "t",
                    "claims": [{
                        "claim_id": "c_bad",
                        "symbol_id": "src/a.rs:fa",
                        "tier": "interface",
                        "expected_sig_hash": sym["signature_hash"],
                        "expected_body_hash": sym["body_hash"],
                        "status": bad_status
                    }]
                }),
            )
            .unwrap_err();
        assert!(
            err.to_string().contains("status must be a string"),
            "non-string status {bad_status} must fail closed, got: {err}"
        );
    }
}

#[test]
fn regression_bb_r22_0013_ingest_scry_validation_and_normalization() {
    use serde_json::json;
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(dir.path().join("src/a.rs"), "pub fn fa() {}\n").unwrap();
    fs::write(dir.path().join("src/b.rs"), "pub fn fb() {}\n").unwrap();
    let db = dir.path().join("leyline.db");
    let mut eng = Engine::open(dir.path(), &db).unwrap();
    eng.run("index", &json!({})).unwrap();

    // 1. Reject co_commits == 0
    let err = eng
        .run(
            "ingest-scry",
            &json!({"file_co_changes": [{"a": "src/a.rs", "b": "src/b.rs", "co_commits": 0}]}),
        )
        .unwrap_err();
    assert!(
        err.to_string().contains("co_commits must be >= 1"),
        "co_commits=0 must fail closed, got: {err}"
    );

    // 2. Reject self-loop (including after './' normalization)
    let err = eng
        .run(
            "ingest-scry",
            &json!({"file_co_changes": [{"a": "./src/a.rs", "b": "src/a.rs", "co_commits": 2}]}),
        )
        .unwrap_err();
    assert!(
        err.to_string().contains("self-loop"),
        "self-loop must fail closed, got: {err}"
    );

    // 3. Reject empty segments, trailing slash, and bare '.'
    for bad in [".", "./.", "src//a.rs", "src/a.rs/"] {
        let err = eng
            .run(
                "ingest-scry",
                &json!({"file_co_changes": [{"a": bad, "b": "src/b.rs", "co_commits": 1}]}),
            )
            .unwrap_err();
        assert!(
            err.to_string().contains("invalid scry endpoint"),
            "malformed endpoint {bad:?} must fail closed, got: {err}"
        );
    }

    // 4. Reject unbounded arches (> MAX_SCRY_ARCHES = 65_536)
    let oversized: Vec<serde_json::Value> = (0..=65_536)
        .map(|i| json!({"a": format!("src/f{i}.rs"), "b": "src/b.rs", "co_commits": 1}))
        .collect();
    let err = eng
        .run("ingest-scry", &json!({"file_co_changes": oversized}))
        .unwrap_err();
    assert!(
        err.to_string().contains("exceeds maximum arch count"),
        "oversized arches array must fail closed, got: {err}"
    );

    // 5. Normalize './'-prefixed arches and canonicalize/deduplicate reversed pairs
    eng.run(
        "ingest-scry",
        &json!({
            "file_co_changes": [
                {"a": "./src/a.rs", "b": "src/b.rs", "co_commits": 5},
                {"a": "src/b.rs", "b": "src/./a.rs", "co_commits": 3},
                {"a": "src/a.rs", "b": "src/b.rs", "co_commits": 2}
            ]
        }),
    )
    .unwrap();
    let deps = eng
        .run(
            "deps",
            &json!({"symbol_id": "src/a.rs", "direction": "both"}),
        )
        .unwrap();
    let co_edges: Vec<&serde_json::Value> = deps["edges"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "CO_CHANGES_WITH")
        .collect();
    assert_eq!(
        co_edges.len(),
        2,
        "canonicalized pair must emit exactly 2 bidirectional edges (a->b and b->a), got: {co_edges:?}"
    );
    assert!(
        co_edges
            .iter()
            .all(|e| e["metadata"]["co_commits"] == 5 && e["src_id"] != e["dst_id"]),
        "normalized ./src/a.rs weight=5 must be preserved without duplicates: {co_edges:?}"
    );
}

#[test]
fn regression_bb_r22_0014_anchor_verify_consistency_and_query_tokens_frontier() {
    use serde_json::json;
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("src/a.rs"),
        "/// Alpha doc\npub fn alpha() -> i32 { let x = 1; x }\npub fn find() {}\n",
    )
    .unwrap();
    let db = dir.path().join("leyline.db");
    let mut eng = Engine::open(dir.path(), &db).unwrap();
    eng.run("index", &json!({})).unwrap();
    let alpha = eng
        .run("read", &json!({"symbol_id": "src/a.rs:alpha"}))
        .unwrap();

    // 1. Unexpected bound_ident on non-ident tier must be rejected by anchor.
    let err = eng
        .run(
            "claim-check",
            &json!({
                "action": "anchor",
                "task_id": "t",
                "claims": [{
                    "claim_id": "c_bad_ident",
                    "symbol_id": "src/a.rs:alpha",
                    "tier": "impl",
                    "bound_ident": "x",
                    "expected_sig_hash": alpha["signature_hash"],
                    "expected_body_hash": alpha["body_hash"],
                    "status": "TRUE"
                }]
            }),
        )
        .unwrap_err();
    assert!(
        err.to_string().contains("bound_ident is only allowed"),
        "non-ident bound_ident must fail closed, got: {err}"
    );

    // 2. Interface tier with bogus expected_body_hash must fail closed (UNKNOWN) instead of anchoring TRUE.
    let bad_body_claim = json!({
        "claim_id": "c_bad_body",
        "symbol_id": "src/a.rs:alpha",
        "tier": "interface",
        "expected_sig_hash": alpha["signature_hash"],
        "expected_body_hash": "COMPLETELY_BOGUS_HASH",
        "status": "TRUE"
    });
    let anchor_bad_body = eng
        .run(
            "claim-check",
            &json!({"action": "anchor", "task_id": "t", "claims": [bad_body_claim]}),
        )
        .unwrap();
    assert_eq!(anchor_bad_body["nodes"][0]["status"], "UNKNOWN");
    assert_eq!(anchor_bad_body["status"], "stale_detected");

    // 3. Doc tier with bogus expected_sig_hash or interface tier with bogus expected_doc_hash must fail closed (UNKNOWN).
    let anchor_bad_doc_sig = eng
        .run(
            "claim-check",
            &json!({
                "action": "anchor",
                "task_id": "t",
                "claims": [{
                    "claim_id": "c_bad_doc_sig",
                    "symbol_id": "src/a.rs:alpha",
                    "tier": "doc",
                    "expected_sig_hash": "BOGUS_SIG",
                    "expected_body_hash": alpha["body_hash"],
                    "expected_doc_hash": alpha["doc_hash"],
                    "status": "TRUE"
                }]
            }),
        )
        .unwrap();
    assert_eq!(anchor_bad_doc_sig["nodes"][0]["status"], "UNKNOWN");

    let anchor_bad_iface_doc = eng
        .run(
            "claim-check",
            &json!({
                "action": "anchor",
                "task_id": "t",
                "claims": [{
                    "claim_id": "c_bad_iface_doc",
                    "symbol_id": "src/a.rs:alpha",
                    "tier": "interface",
                    "expected_sig_hash": alpha["signature_hash"],
                    "expected_body_hash": alpha["body_hash"],
                    "expected_doc_hash": "BOGUS_DOC",
                    "status": "TRUE"
                }]
            }),
        )
        .unwrap();
    assert_eq!(anchor_bad_iface_doc["nodes"][0]["status"], "UNKNOWN");

    // 4. Valid anchor followed by verify with identical payload must succeed (TRUE).
    let valid_claim = json!({
        "claim_id": "c_valid",
        "symbol_id": "src/a.rs:alpha",
        "tier": "interface",
        "expected_sig_hash": alpha["signature_hash"],
        "expected_body_hash": alpha["body_hash"],
        "expected_doc_hash": alpha["doc_hash"],
        "status": "TRUE"
    });
    let anchored = eng
        .run(
            "claim-check",
            &json!({"action": "anchor", "task_id": "t", "claims": [valid_claim.clone()]}),
        )
        .unwrap();
    assert_eq!(anchored["nodes"][0]["status"], "TRUE");
    let verified = eng
        .run(
            "claim-check",
            &json!({"action": "verify", "task_id": "t", "claims": [valid_claim]}),
        )
        .unwrap();
    assert_eq!(verified["nodes"][0]["status"], "TRUE");
    assert_eq!(verified["status"], "ok");

    // 5. Blank claim_id and oversized claims batch must fail closed.
    assert!(
        eng.run(
            "claim-check",
            &json!({"action": "verify", "task_id": "t", "claims": [{"claim_id": "   "}]})
        )
        .is_err()
    );
    let too_many: Vec<serde_json::Value> = (0..=1024)
        .map(|i| json!({"claim_id": format!("c{i}")}))
        .collect();
    let err = eng
        .run(
            "claim-check",
            &json!({"action": "verify", "task_id": "t", "claims": too_many}),
        )
        .unwrap_err();
    assert!(
        err.to_string().contains("exceeds maximum size"),
        "oversized claims batch must fail closed, got: {err}"
    );

    // 6. query::find("find function") must find `pub fn find()` instead of returning not_found.
    let found = eng
        .run(
            "find",
            &json!({"query": "find function", "task_id": "t_find"}),
        )
        .unwrap();
    assert_eq!(
        found["status"], "ok",
        "find('find function') must locate pub fn find(): {found}"
    );
    assert!(
        found["matches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["symbol_id"] == "src/a.rs:find"),
        "expected src/a.rs:find in matches: {found}"
    );

    // 7. Frontier must not collide unrelated punctuation/stopword queries ('::' then 'find function' or '???').
    let q1 = eng
        .run("find", &json!({"query": "::", "task_id": "t_front"}))
        .unwrap();
    assert_eq!(q1["_meta"]["loop_signal"]["action"], "ok");
    let q2 = eng
        .run("find", &json!({"query": "???", "task_id": "t_front"}))
        .unwrap();
    assert_eq!(
        q2["_meta"]["loop_signal"]["action"], "ok",
        "unrelated punctuation queries must not collide on empty norm: {q2}"
    );
    assert_eq!(q2["_meta"]["loop_signal"]["hit_count"], 1);
    let q3 = eng
        .run(
            "find",
            &json!({"query": "find function", "task_id": "t_front"}),
        )
        .unwrap();
    assert_eq!(
        q3["_meta"]["loop_signal"]["action"], "ok",
        "stopword query after punctuation query must not collide: {q3}"
    );
    assert_eq!(q3["_meta"]["loop_signal"]["hit_count"], 1);
}
