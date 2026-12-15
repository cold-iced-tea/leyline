//! Opt-in Marain-1 (`@1.0`, A6 "sigil rings") parity tests across every
//! Leyline read tool (`find`, `read`, `deps`, `deps --ego`) and every report
//! (`aspect`, `foil`, `strain` + `tremor`, `writ-match`).

use leyline_core::marain_codec::{
    HEADERLESS_UID_VERSION, IntegritySink, MARAIN1_VERSION, TremorKind, V03_VERSION,
    check_frame_integrity, classify_frame_integrity, decode, decode_orth, encode_uid,
};
use leyline_core::{
    Engine, TremorRecord, Writ, WritRuling, parse_v1_illocution, parse_v03_illocution,
    render_ego_v1, render_ego_v03, save_tremors, save_writs,
};
use serde_json::json;
use std::fs;
use tempfile::TempDir;

const ALL_SINKS: [IntegritySink; 5] = [
    IntegritySink::AssertClaim,
    IntegritySink::OrthBoundary,
    IntegritySink::VowVerdict,
    IntegritySink::ToolDispatchArgs,
    IntegritySink::CutoverAction,
];

fn assert_v1_v03_parity(label: &str, v03_wire: &str, v1_wire: &str) {
    assert!(
        v03_wire.starts_with("@ok/0.3 "),
        "{label}: v0.3 wire must start with `@ok/0.3 `, got:\n{v03_wire}"
    );
    assert!(
        v1_wire.starts_with("@1.0 "),
        "{label}: Marain-1 wire must start with `@1.0 `, got:\n{v1_wire}"
    );

    let f03 =
        decode(v03_wire).unwrap_or_else(|e| panic!("{label}: v0.3 decode failed: {e}\n{v03_wire}"));
    let f1 = decode(v1_wire)
        .unwrap_or_else(|e| panic!("{label}: Marain-1 decode failed: {e}\n{v1_wire}"));

    assert_eq!(f03.header.version.as_deref(), Some(V03_VERSION));
    assert_eq!(f1.header.version.as_deref(), Some(MARAIN1_VERSION));

    // Semantic IR equality (ignoring version token and task_id used to isolate loop detection)
    let mut f03_as_v1 = f03.clone();
    f03_as_v1.header.version = Some(MARAIN1_VERSION.to_owned());
    f03_as_v1.header.task = f1.header.task.clone();
    assert_eq!(f1, f03_as_v1, "{label}: decoded Frame IR mismatch");

    // decode_orth parity
    let o03 = decode_orth(v03_wire);
    let o1 = decode_orth(v1_wire);
    assert_eq!(
        o03.is_ok(),
        o1.is_ok(),
        "{label}: decode_orth parity mismatch (v0.3={o03:?}, v1={o1:?})"
    );
    assert!(
        o1.is_ok(),
        "{label}: Marain-1 output must pass strict decode_orth: {o1:?}\n{v1_wire}"
    );

    // Biba integrity & EpistemicGrade parity
    let env03 = classify_frame_integrity(&f03);
    let env1 = classify_frame_integrity(&f1);
    assert_eq!(
        env03.integrity, env1.integrity,
        "{label}: Biba integrity mismatch"
    );
    assert_eq!(env03.grade, env1.grade, "{label}: EpistemicGrade mismatch");
    assert_eq!(
        env03.effective_integrity(),
        env1.effective_integrity(),
        "{label}: effective_integrity mismatch"
    );

    for sink in ALL_SINKS {
        assert_eq!(
            check_frame_integrity(&f03, sink).is_ok(),
            check_frame_integrity(&f1, sink).is_ok(),
            "{label}: sink {sink:?} parity mismatch"
        );
    }

    assert_eq!(
        f03.is_unknown_abstain(),
        f1.is_unknown_abstain(),
        "{label}: is_unknown_abstain mismatch"
    );
    assert_eq!(
        f03.effective_wager().to_bits(),
        f1.effective_wager().to_bits(),
        "{label}: effective_wager mismatch"
    );
    assert_eq!(
        parse_v03_illocution(v03_wire).unwrap(),
        parse_v1_illocution(v1_wire).unwrap(),
        "{label}: illocution parity mismatch"
    );
}

fn setup_repo() -> (TempDir, Engine) {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(
        src.join("lib.rs"),
        r#"use std::collections::HashMap;

pub fn alpha(x: i32) -> i32 {
    beta(x) + 1
}

pub fn beta(y: i32) -> i32 {
    if y > 0 { y * 2 } else { 0 }
}

pub fn caller(z: i32) -> i32 {
    alpha(z)
}
"#,
    )
    .unwrap();
    let db = dir.path().join("leyline.sqlite");
    let mut engine = Engine::open(dir.path(), &db).unwrap();
    engine.run("index", &json!({"finalize": true})).unwrap();
    (dir, engine)
}

#[test]
fn marain1_read_tools_match_v03_verdicts() {
    let (_dir, mut engine) = setup_repo();

    // 1. find (fold, preview, full, not_found)
    for (idx, (label, args)) in [
        ("find:preview", json!({"query": "alpha"})),
        ("find:fold", json!({"query": "alpha", "detail": "fold"})),
        ("find:full", json!({"query": "alpha", "detail": "full"})),
        ("find:not_found", json!({"query": "nonexistent_symbol_xyz"})),
    ]
    .into_iter()
    .enumerate()
    {
        let mut a03 = args.clone();
        a03["task_id"] = json!(format!("t-find-v03-{idx}"));
        let mut a1 = args;
        a1["task_id"] = json!(format!("t-find-v1-{idx}"));
        let (_, v03) = engine.run_marain_v03("find", &a03).unwrap();
        let (_, v1) = engine.run_marain_v1("find", &a1).unwrap();
        assert_v1_v03_parity(label, &v03, &v1);
    }

    // 2. read (with imports)
    let (_, read_v03) = engine
        .run_marain_v03(
            "read",
            &json!({"symbol_id": "src/lib.rs:alpha", "include_imports": true, "task_id": "t-read-v03"}),
        )
        .unwrap();
    let (_, read_v1) = engine
        .run_marain_v1(
            "read",
            &json!({"symbol_id": "src/lib.rs:alpha", "include_imports": true, "task_id": "t-read-v1"}),
        )
        .unwrap();
    assert_v1_v03_parity("read", &read_v03, &read_v1);

    // 3. deps (nav)
    let (_, deps_v03) = engine
        .run_marain_v03(
            "deps",
            &json!({"symbol_id": "src/lib.rs:alpha", "task_id": "t-deps-v03"}),
        )
        .unwrap();
    let (_, deps_v1) = engine
        .run_marain_v1(
            "deps",
            &json!({"symbol_id": "src/lib.rs:alpha", "task_id": "t-deps-v1"}),
        )
        .unwrap();
    assert_v1_v03_parity("deps:nav", &deps_v03, &deps_v1);

    // 4. deps --ego (both via run_marain_v1 and direct render_ego_v1)
    let ego_args03 = json!({"symbol_id": "src/lib.rs:alpha", "ego": true, "task_id": "t-ego-v03"});
    let ego_args1 = json!({"symbol_id": "src/lib.rs:alpha", "ego": true, "task_id": "t-ego-v1"});
    let (ego_res, ego_v03) = engine.run_marain_v03("deps", &ego_args03).unwrap();
    let (_, ego_v1) = engine.run_marain_v1("deps", &ego_args1).unwrap();
    assert!(
        ego_v1.contains("\n  %1 "),
        "Marain-1 @ego must emit ring labels:\n{ego_v1}"
    );
    assert_v1_v03_parity("deps:ego", &ego_v03, &ego_v1);

    let direct_v03 = render_ego_v03(&ego_args03["symbol_id"], &ego_args03, &ego_res).unwrap();
    let direct_v1 = render_ego_v1(&ego_args03["symbol_id"], &ego_args03, &ego_res).unwrap();
    assert_v1_v03_parity("render_ego", &direct_v03, &direct_v1);

    // 5. MEDIUM L1: graph-check must be refused under marain-1 while v0.3 stays intact
    let gc_err = engine
        .run_marain_v1("graph-check", &json!({"task_id": "t-gc-v1"}))
        .expect_err("graph-check must be refused under marain-1");
    assert!(
        gc_err
            .to_string()
            .contains("graph-check does not emit canonical Marain-1 frames"),
        "unexpected error: {gc_err}"
    );
    let (_, gc_v03) = engine
        .run_marain_v03("graph-check", &json!({"task_id": "t-gc-v03"}))
        .unwrap();
    assert!(gc_v03.starts_with("@ok/0.3 "));
    assert!(gc_v03.contains("\n@graph_check "));
}

#[test]
fn marain1_reports_match_v03_verdicts() {
    let (dir, mut engine) = setup_repo();
    let targets = vec!["src/lib.rs".to_owned()];

    // 1. aspect
    let aspect = engine.aspect(&targets, None).unwrap();
    assert_v1_v03_parity(
        "aspect",
        &aspect.to_marain_v03("t-aspect").unwrap(),
        &aspect.to_marain_v1("t-aspect").unwrap(),
    );

    // 2. foil
    let foil = engine.foil("src/lib.rs", 2).unwrap();
    assert_v1_v03_parity(
        "foil",
        &foil.to_marain_v03("t-foil").unwrap(),
        &foil.to_marain_v1("t-foil").unwrap(),
    );

    // 3. strain + tremor
    let tremors_path = dir.path().join("tremors.json");
    let tremors = vec![
        TremorRecord {
            kind: TremorKind::RetryPressure,
            subject: "src/lib.rs:alpha".to_owned(),
            value: 3.0,
            weight: 1.0,
            aspect_digest: Some(aspect.compact_wire.clone()),
            run_id: Some("r1".to_owned()),
            observed_at: "2026-12-14T00:00:00Z".to_owned(),
            model: Some("test-model".to_owned()),
            baseline: Some(1.0),
        },
        TremorRecord {
            kind: TremorKind::RetryPressure,
            subject: "src/lib.rs:alpha".to_owned(),
            value: 4.5,
            weight: 1.0,
            aspect_digest: None,
            run_id: Some("r2".to_owned()),
            observed_at: "2026-12-14T00:01:00Z".to_owned(),
            model: Some("test-model".to_owned()),
            baseline: Some(1.0),
        },
    ];
    save_tremors(&tremors_path, &tremors).unwrap();
    let strain = engine.strain("src/lib.rs", &tremors_path, 10).unwrap();
    let strain_v03 = strain.to_marain_v03("t-strain").unwrap();
    let strain_v1 = strain.to_marain_v1("t-strain").unwrap();
    assert!(
        strain_v1.contains("\n@tremor "),
        "strain v1 should include @tremor markers:\n{strain_v1}"
    );
    assert_v1_v03_parity("strain+tremor", &strain_v03, &strain_v1);

    // 4. writ-match
    let writs_path = dir.path().join("writs.json");
    let writs = vec![Writ {
        writ_id: "w-1".to_owned(),
        petition_id: "p-1".to_owned(),
        ruling: WritRuling::Permit,
        threshold: "review".to_owned(),
        rationale_summary: "checked".to_owned(),
        aspect_digest: aspect.compact_wire.clone(),
        decided_at: "2026-12-14T00:00:00Z".to_owned(),
    }];
    save_writs(&writs_path, &writs).unwrap();
    let thresholds = vec!["review".to_owned()];
    let wm = engine
        .writ_match(&targets, None, &thresholds, &writs_path, 10)
        .unwrap();
    assert_v1_v03_parity(
        "writ-match",
        &wm.to_marain_v03("t-writ").unwrap(),
        &wm.to_marain_v1("t-writ").unwrap(),
    );
}

#[test]
fn headerless_uid_frames_stay_pinned_to_v03_default() {
    assert_eq!(
        HEADERLESS_UID_VERSION, V03_VERSION,
        "headerless UID decode must remain pinned to v0.3"
    );
    let headerless_cases = [
        "src/a.rs:f1 [function L1-2]\nsrc/b.rs:f2 [function L3-4]",
        "@ src/auth.rs:verify\n  exact in CALLS 2 sites=3\n    src/api.rs:login x2\n    src/api.rs:refresh",
        "@not_found do_not_infer=true query=missing_fn",
        "@aspect sig=[fn:alpha] taint=[] motif=[]",
    ];
    for wire in headerless_cases {
        let frame = decode(wire)
            .unwrap_or_else(|e| panic!("headerless UID frame must decode as v0.3: {e}\n{wire}"));
        assert_eq!(
            frame.header.version.as_deref(),
            Some(V03_VERSION),
            "headerless UID frame must decode with version 0.3:\n{wire}"
        );
        assert_eq!(
            encode_uid(&frame).unwrap(),
            wire,
            "headerless UID frame must round-trip byte-for-byte through encode_uid"
        );
    }
}
