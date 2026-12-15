//! Writ and tremor stores compare `@aspect` digests by decoded value, never by raw string, so a
//! store written with v0.3 line forms (`@aspect sig=[..] taint=[..] motif=[..]`) still matches a
//! fresh Marain-1 digest (`@aspect [..] [..] [..]`), and the reverse.

use leyline_core::marain_codec::{
    AspectDigest, Frame, FrameBody, Header, TremorKind, decode_aspect_line, encode_aspect_compact,
    try_encode,
};
use leyline_core::{
    AspectReport, TremorRecord, Writ, WritRuling, compute_strain, load_tremors, match_writs,
};

fn digest(sigil: &str) -> AspectDigest {
    AspectDigest {
        sigils: vec![sigil.to_owned()],
        taint: vec![],
        motifs: vec![],
        truncated: false,
    }
}

fn v03_line(d: &AspectDigest) -> String {
    let line = encode_aspect_compact(d).unwrap();
    assert!(line.starts_with("@aspect sig="), "{line}");
    line
}

/// The `@aspect` body line of a fresh Marain-1 frame (the frame has no markers, so the body is
/// the only line after the header).
fn v1_line(d: &AspectDigest) -> String {
    let frame = Frame {
        header: Header::v1("t"),
        body: FrameBody::Aspect(d.clone()),
        markers: vec![],
    };
    let wire = try_encode(&frame).unwrap();
    let line = wire.strip_prefix("@1.0 t\n").unwrap().to_owned();
    assert!(
        line.starts_with("@aspect [") && !line.contains("sig="),
        "{line}"
    );
    assert_eq!(&decode_aspect_line(&line).unwrap(), d);
    line
}

fn report(d: &AspectDigest, compact_wire: String) -> AspectReport {
    AspectReport {
        digest: d.clone(),
        compact_wire,
        files: vec![],
        thresholds: vec![],
        quarantined_count: Some(0),
        quarantined_symbols: vec![],
    }
}

fn writ(id: &str, aspect_digest: String) -> Writ {
    Writ {
        writ_id: id.to_owned(),
        petition_id: format!("p-{id}"),
        ruling: WritRuling::Permit,
        threshold: String::new(),
        rationale_summary: "checked".to_owned(),
        aspect_digest,
        decided_at: "2026-12-14T00:00:00Z".to_owned(),
    }
}

fn exact_ids(fresh: &AspectReport, writs: &[Writ]) -> Vec<String> {
    let mut ids: Vec<String> = match_writs(fresh.clone(), &[], writs, 16)
        .matches
        .into_iter()
        .filter(|m| m.match_reasons.iter().any(|r| r == "exact_aspect"))
        .map(|m| m.writ.writ_id)
        .collect();
    ids.sort();
    ids
}

#[test]
fn writ_exact_aspect_matches_across_wire_versions() {
    let d = digest("fn:alpha");
    let other = digest("fn:omega");
    let writs = vec![
        writ("w-v03", v03_line(&d)),
        writ("w-v1", v1_line(&d)),
        writ("w-other-v03", v03_line(&other)),
        writ("w-other-v1", v1_line(&other)),
    ];

    // Fresh digest in the shipped compact (v0.3 line) form.
    let fresh_v03 = report(&d, v03_line(&d));
    assert_eq!(exact_ids(&fresh_v03, &writs), ["w-v03", "w-v1"]);

    // Reverse: fresh digest in Marain-1 line form against the same mixed store.
    let fresh_v1 = report(&d, v1_line(&d));
    assert_eq!(exact_ids(&fresh_v1, &writs), ["w-v03", "w-v1"]);
}

fn tremor(subject: &str, aspect_digest: String, run: &str) -> TremorRecord {
    TremorRecord {
        kind: TremorKind::RetryPressure,
        subject: subject.to_owned(),
        value: 2.0,
        weight: 1.0,
        aspect_digest: Some(aspect_digest),
        run_id: Some(run.to_owned()),
        observed_at: "2026-12-14T00:00:00Z".to_owned(),
        model: Some("m".to_owned()),
        baseline: Some(1.0),
    }
}

fn matched_runs(fresh: AspectReport, tremors: &[TremorRecord]) -> Vec<String> {
    // Subjects never match "src/target.rs", so only the aspect comparison can select a tremor.
    let mut runs: Vec<String> = compute_strain("src/target.rs", Some(fresh), tremors, 16)
        .unwrap()
        .recent_tremors
        .into_iter()
        .filter_map(|t| t.run_id)
        .collect();
    runs.sort();
    runs
}

#[test]
fn tremor_aspect_hit_matches_across_wire_versions() {
    // Empty motifs: the motif-overlap fallback cannot fire, so a hit proves digest equality.
    let d = digest("fn:alpha");
    let other = digest("fn:omega");
    let tremors = vec![
        tremor("elsewhere.rs:x", v03_line(&d), "t-v03"),
        tremor("elsewhere.rs:y", v1_line(&d), "t-v1"),
        tremor("elsewhere.rs:z", v03_line(&other), "t-other-v03"),
        tremor("elsewhere.rs:w", v1_line(&other), "t-other-v1"),
    ];
    assert_eq!(
        matched_runs(report(&d, v03_line(&d)), &tremors),
        ["t-v03", "t-v1"]
    );
    assert_eq!(
        matched_runs(report(&d, v1_line(&d)), &tremors),
        ["t-v03", "t-v1"]
    );
}

/// Bandit Bob Stage 3 L2: `to_marain_tremor` used to `.ok()`-drop a stored tremor aspect it
/// could not project to the v0.3 compact form, while ingest validated only the raw line. Every
/// stored digest that does not project (over the 150 B v0.3 cap, or corrupted by the secret
/// redaction applied before projection) is now rejected on ingest, and the projection itself
/// returns an error instead of dropping it.
#[test]
fn tremor_aspect_that_cannot_be_projected_is_rejected_not_dropped() {
    let max = leyline_core::marain_codec::limits::MAX_ASPECT_COMPACT_BYTES;
    let rec = |aspect: String| TremorRecord {
        kind: TremorKind::ManaNearCeiling,
        subject: "src/lib.rs".into(),
        aspect_digest: Some(aspect),
        value: 0.9,
        weight: 1.0,
        run_id: Some("run-l2".into()),
        observed_at: "2026-01-01T00:00:00Z".into(),
        model: None,
        baseline: None,
    };
    let assert_rejected = |r: &TremorRecord| {
        assert!(
            r.validate().is_err(),
            "ingest must reject {:?}",
            r.aspect_digest
        );
        let json = serde_json::json!({
            "kind": "mana_near_ceiling",
            "subject": "src/lib.rs",
            "value": 0.9,
            "observed_at": "2026-01-01T00:00:00Z",
            "aspect_digest": r.aspect_digest,
        });
        assert!(TremorRecord::from_json(&json).is_err());
        // A stored record that slips past ingest is skipped and counted, never fatal (N1).
        let rep = compute_strain("src/lib.rs", None, std::slice::from_ref(r), 20).unwrap();
        assert_eq!(rep.skipped_invalid, 1);
        assert_eq!(rep.strain.tremor_count, 0);
        assert!(
            r.to_marain_tremor().is_err(),
            "projection must not drop {:?} silently",
            r.aspect_digest
        );
    };

    // Near the cap: grow one sigil until the v0.3 form no longer fits.
    let mut d = digest("fn:a");
    while encode_aspect_compact(&d).is_ok() {
        d.sigils[0].push('a');
    }
    // The Marain-1 line is 16 B shorter (no `sig=`/`taint=`/`motif=`) and fits on its own...
    let long_v1 = format!("@aspect [{}] [] []", d.sigils[0]);
    assert!(long_v1.len() <= max, "{} B", long_v1.len());
    // ...but has no v0.3 form, so it is rejected on ingest, never accepted and later dropped.
    assert_rejected(&rec(long_v1));

    // One byte shorter fits both forms and is carried intact, in v0.3 form.
    d.sigils[0].pop();
    let fit = rec(leyline_core::marain_codec::encode_aspect_compact_v1(&d).unwrap());
    fit.validate().unwrap();
    assert_eq!(
        fit.to_marain_tremor().unwrap().aspect_digest,
        Some(encode_aspect_compact(&d).unwrap())
    );

    // A secret-shaped sigil decodes raw, but the redacted copy (`[fn:[REDACTED]]`) that is
    // stored and projected does not: rejected on ingest in both line forms.
    let secret = digest("fn:ghp_0123456789abcdefghijABCDEFGHIJ012345");
    for line in [
        v03_line(&secret),
        leyline_core::marain_codec::encode_aspect_compact_v1(&secret).unwrap(),
    ] {
        decode_aspect_line(&line).expect("raw line decodes");
        assert_rejected(&rec(line));
    }
}

/// Bandit Bob round 2 N1: one stored tremor that fails validation (here an aspect_digest whose
/// redacted copy no longer decodes) used to abort `strain` for every target. `load_tremors`
/// still rejects structurally malformed stores, but `compute_strain` now skips the invalid
/// record and reports `skipped_invalid`; the other records and the JSON are unchanged.
#[test]
fn strain_skips_invalid_stored_tremor_and_reports_it() {
    let dir = tempfile::tempdir().unwrap();
    let record = |run: &str, value: f64, aspect: Option<&str>| {
        serde_json::json!({"kind": "retry_pressure", "subject": "src/lib.rs", "value": value,
            "weight": 1.0, "aspect_digest": aspect, "run_id": run,
            "observed_at": format!("2026-12-14T00:0{}:00Z", &run[1..]), "model": "m",
            "baseline": 1.0})
    };
    let good = [
        record("r1", 1.5, None),
        record("r2", 2.5, None),
        record("r3", 4.0, None),
    ];
    let bad_line = v03_line(&digest("fn:ghp_0123456789abcdefghijABCDEFGHIJ012345"));
    let bad = record("r4", 3.0, Some(&bad_line));
    assert!(
        TremorRecord::from_json(&bad).is_err(),
        "ingest still rejects it"
    );
    let blank = record("r5", 3.0, Some("   "));
    assert!(
        TremorRecord::from_json(&blank).is_err(),
        "ingest still rejects it"
    );

    let write = |name: &str, recs: &[serde_json::Value]| {
        let path = dir.path().join(name);
        std::fs::write(
            &path,
            serde_json::json!({"format": "leyline-tremors/1", "tremors": recs}).to_string(),
        )
        .unwrap();
        load_tremors(&path).expect("sidecar with an invalid record still loads")
    };
    let clean = write("clean.json", &good);
    let mut mixed_recs = good.to_vec();
    mixed_recs.insert(1, bad);
    mixed_recs.push(blank);
    let mixed = write("mixed.json", &mixed_recs);

    let clean_rep = compute_strain("src/lib.rs", None, &clean, 20).unwrap();
    let mixed_rep = compute_strain("src/lib.rs", None, &mixed, 20).expect("strain succeeds");
    assert_eq!(clean_rep.skipped_invalid, 0);
    assert_eq!(mixed_rep.skipped_invalid, 2);
    assert_eq!(mixed_rep.recent_tremors, clean_rep.recent_tremors);
    assert_eq!(mixed_rep.strain, clean_rep.strain);
    assert_eq!(mixed_rep.total_tremors_scanned, 5);

    let clean_json = clean_rep.to_json().unwrap();
    assert!(
        clean_json.get("skipped_invalid").is_none(),
        "absent when zero"
    );
    let mut mixed_json = mixed_rep.to_json().unwrap();
    assert_eq!(mixed_json["skipped_invalid"], 2);
    let obj = mixed_json.as_object_mut().unwrap();
    obj.remove("skipped_invalid");
    obj.insert("total_tremors_scanned".into(), serde_json::json!(3));
    assert_eq!(mixed_json, clean_json, "everything else is unchanged");
    // The strain frames still encode.
    mixed_rep.to_marain_v03("n1").unwrap();
    mixed_rep.to_marain_v1("n1").unwrap();
}
