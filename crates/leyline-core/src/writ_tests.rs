use super::*;

#[test]
fn redact_secrets_handles_compact_json_url_query_and_semicolon_pairs() {
    let cases = [
        (
            r#"{"user":"alice","password":"CANARY_SECRET_999"}"#,
            "CANARY_SECRET_999",
        ),
        (
            r#"{"token":"CANARY_JSON_TOK","api_key":"CANARY_JSON_KEY"}"#,
            "CANARY_JSON_TOK",
        ),
        (
            r#"{"token":"CANARY_JSON_TOK","api_key":"CANARY_JSON_KEY"}"#,
            "CANARY_JSON_KEY",
        ),
        (
            r#"{"nested":{"api_key":"CANARY_NESTED_KEY"}}"#,
            "CANARY_NESTED_KEY",
        ),
        (
            r#"{"password":"CANARY_WITH,COMMA;SEMI"}"#,
            "CANARY_WITH,COMMA;SEMI",
        ),
        (
            "https://example.com/api?token=CANARY_URL_TOK&api_key=CANARY_URL_KEY",
            "CANARY_URL_TOK",
        ),
        (
            "https://example.com/api?token=CANARY_URL_TOK&api_key=CANARY_URL_KEY",
            "CANARY_URL_KEY",
        ),
        (
            "https://alice:CANARY_USERINFO@example.com/api?token=CANARY_BOTH_TOK",
            "CANARY_USERINFO",
        ),
        (
            "https://alice:CANARY_USERINFO@example.com/api?token=CANARY_BOTH_TOK",
            "CANARY_BOTH_TOK",
        ),
        ("foo=1&token=CANARY_TOK_888", "CANARY_TOK_888"),
        ("a=1;api_key=CANARY_KEY_777", "CANARY_KEY_777"),
        (
            "token=CANARY_SEMI_1;password=CANARY_SEMI_2",
            "CANARY_SEMI_1",
        ),
        (
            "token=CANARY_SEMI_1;password=CANARY_SEMI_2",
            "CANARY_SEMI_2",
        ),
        (
            r#"{"user":"alice","password":"CANARY_SECRET_999"} foo=1&token=CANARY_TOK_888 a=1;api_key=CANARY_KEY_777"#,
            "CANARY_SECRET_999",
        ),
        (
            r#"{"user":"alice","password":"CANARY_SECRET_999"} foo=1&token=CANARY_TOK_888 a=1;api_key=CANARY_KEY_777"#,
            "CANARY_TOK_888",
        ),
        (
            r#"{"user":"alice","password":"CANARY_SECRET_999"} foo=1&token=CANARY_TOK_888 a=1;api_key=CANARY_KEY_777"#,
            "CANARY_KEY_777",
        ),
    ];

    for (raw, canary) in cases {
        let out = redact_secrets(raw);
        assert!(
            !out.contains(canary),
            "canary `{canary}` leaked in `{out}` (from `{raw}`)"
        );
        assert!(
            out.contains("[REDACTED]"),
            "expected [REDACTED] in `{out}` (from `{raw}`)"
        );
    }

    // Non-secret fields remain intact.
    let benign = r#"{"user":"alice","role":"reviewer"} foo=1&bar=2 a=1;b=2"#;
    assert_eq!(redact_secrets(benign), benign);
}

#[test]
fn regression_bb_r16_0001_redact_secrets_dummy_prefix_case_jwt_and_pgp_putty() {
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    let cases = [
        // 1. Short dummy prefix followed by `)` and real API-key-prefixed token
        ("foo(sk-1)bar(sk-CANARY_REAL_9999)", "CANARY_REAL_9999"),
        ("foo(sk-1)sk-CANARY_ADJACENT_8888", "CANARY_ADJACENT_8888"),
        // 2. Short dummy `eyJ0)` followed by 3-segment JWT (and adjacent dots)
        (
            &format!("foo(eyJ0){jwt}"),
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        ),
        (
            &format!("prefix.{jwt}.trailing"),
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        ),
        // 3. Uppercase / mixed-case API-key prefixes (standalone and inline)
        ("SK-CANARY_UPPER_12345", "CANARY_UPPER_12345"),
        ("wrap(Ghp_CANARY_MIXED_67890)", "CANARY_MIXED_67890"),
        ("note=Sk_Live_CANARY_STRIPE_4321", "CANARY_STRIPE_4321"),
        ("akiaCANARY_AWS_55555", "CANARY_AWS_55555"),
        // 4. PGP armored private key blocks (uppercase, mixed-case, inline) and PuTTY keys
        (
            "before\n-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG\nCANARY_PGP_BODY_111\n-----END PGP PRIVATE KEY BLOCK-----\nafter",
            "CANARY_PGP_BODY_111",
        ),
        (
            "-----Begin PGP Private Key Block----- CANARY_PGP_MIXED_222 -----End PGP Private Key Block-----",
            "CANARY_PGP_MIXED_222",
        ),
        (
            "PuTTY-User-Key-File-2: ssh-rsa\nEncryption: none\nPrivate-Lines: 1\nCANARY_PUTTY_333\nPrivate-MAC: deadbeef\ntrailing",
            "CANARY_PUTTY_333",
        ),
    ];

    for (raw, canary) in cases {
        let out = redact_secrets(raw);
        assert!(
            !out.contains(canary),
            "canary `{canary}` leaked in `{out}` (from `{raw}`)"
        );
        assert!(
            out.contains("[REDACTED]"),
            "expected [REDACTED] in `{out}` (from `{raw}`)"
        );
    }

    // Surrounding text after PGP/PuTTY blocks is preserved.
    let pgp_out = redact_secrets(
        "before\n-----BEGIN PGP PRIVATE KEY BLOCK-----\nSECRET_BODY\n-----END PGP PRIVATE KEY BLOCK-----\nafter",
    );
    assert!(pgp_out.starts_with("before\n[REDACTED]"));
    assert!(pgp_out.ends_with("\nafter"));
}

#[test]
fn tycho_p27_kill_3339b9db_writ_match_quarantined_count_override() {
    use ::marain::{AspectDigest, decode_orth};

    let make_report = |q_count: Option<u64>| WritMatchReport {
        aspect: AspectReport {
            files: vec!["src/a.rs".into()],
            thresholds: vec!["src/a.rs".into()],
            digest: AspectDigest {
                sigils: vec!["fn:a".into()],
                taint: vec![],
                motifs: vec![],
                truncated: false,
            },
            compact_wire: "@aspect sig=[fn:a] taint=[] motif=[]".into(),
            quarantined_count: q_count,
            quarantined_symbols: vec!["src/a.rs:f".into()],
        },
        matches: vec![],
        total_writs_scanned: 0,
    };

    // When quarantined_count == Some(0) with 1 quarantined symbol, header.quarantined upgrades to Some(1).
    let wire_zero = make_report(Some(0)).to_marain_v03("p27-q0").unwrap();
    let frame_zero = decode_orth(&wire_zero).unwrap();
    assert_eq!(frame_zero.header.quarantined, Some(1));

    // When quarantined_count == Some(5) with 1 quarantined symbol, header.quarantined preserves Some(5).
    let wire_five = make_report(Some(5)).to_marain_v03("p27-q5").unwrap();
    let frame_five = decode_orth(&wire_five).unwrap();
    assert_eq!(frame_five.header.quarantined, Some(5));

    // Kills foil-leyline-a879adbb (`has_quarantined && quarantined_count == Some(0)` -> `||`):
    // when quarantined_count == None with 1 quarantined symbol, header.quarantined preserves None.
    let wire_none = make_report(None).to_marain_v03("r30-qnone").unwrap();
    let frame_none = decode_orth(&wire_none).unwrap();
    assert_eq!(frame_none.header.quarantined, None);
}

#[test]
fn whet_r32_writ_match_petition_and_volatile_on_blocking_or_quarantined() {
    // Kills foil-leyline-b9f7b5b0 (`has_blocking || has_quarantined` -> `&&` for illocution)
    // and foil-leyline-55444bae (`has_blocking || has_quarantined` -> `&&` for durability).
    use ::marain::{AspectDigest, decode_orth};

    let base_aspect = |q_syms: Vec<String>| AspectReport {
        files: vec!["src/a.rs".into()],
        thresholds: vec!["src/a.rs".into()],
        digest: AspectDigest {
            sigils: vec!["fn:a".into()],
            taint: vec![],
            motifs: vec![],
            truncated: false,
        },
        compact_wire: "@aspect sig=[fn:a] taint=[] motif=[]".into(),
        quarantined_count: if q_syms.is_empty() {
            None
        } else {
            Some(q_syms.len() as u64)
        },
        quarantined_symbols: q_syms,
    };

    let deny_match = WritMatch {
        score: 100,
        match_reasons: vec!["threshold".into()],
        writ: Writ {
            writ_id: "w-deny-1".into(),
            ruling: WritRuling::Deny,
            aspect_digest: "@aspect sig=[fn:a] taint=[] motif=[]".into(),
            threshold: "src/a.rs".into(),
            rationale_summary: "blocking precedent".into(),
            petition_id: "pet-1".into(),
            decided_at: "2026-01-01T00:00:00Z".into(),
        },
    };

    // Case 1: has_blocking = true, has_quarantined = false
    let blocking_only = WritMatchReport {
        aspect: base_aspect(vec![]),
        total_writs_scanned: 1,
        matches: vec![deny_match],
    };
    let frame_blocking = decode_orth(&blocking_only.to_marain_v03("r32-block").unwrap()).unwrap();
    assert_eq!(frame_blocking.header.illocution, Some(Illocution::Petition));
    assert_eq!(frame_blocking.header.durability, Some(Durability::Volatile));

    // Case 2: has_blocking = false, has_quarantined = true
    let quarantined_only = WritMatchReport {
        aspect: base_aspect(vec!["src/a.rs:q".into()]),
        total_writs_scanned: 0,
        matches: vec![],
    };
    let frame_q = decode_orth(&quarantined_only.to_marain_v03("r32-q").unwrap()).unwrap();
    assert_eq!(frame_q.header.illocution, Some(Illocution::Petition));
    assert_eq!(frame_q.header.durability, Some(Durability::Volatile));

    // Case 3: neither blocking nor quarantined
    let clean = WritMatchReport {
        aspect: base_aspect(vec![]),
        total_writs_scanned: 0,
        matches: vec![],
    };
    let frame_clean = decode_orth(&clean.to_marain_v03("r32-clean").unwrap()).unwrap();
    assert_eq!(frame_clean.header.illocution, Some(Illocution::Assert));
    assert_eq!(frame_clean.header.durability, None);
}

#[test]
fn whet_r35_redact_secrets_pending_sep_only_triggers_on_eq_or_colon() {
    // Kills foil-leyline-f45885dc (`if token == "=" || token == ":"` -> `if token != "=" || token == ":"`).
    assert_eq!(
        redact_secrets("token count 42"),
        "token count 42",
        "non-separator word after secret key must not trigger redaction of the following token"
    );
    assert_eq!(
        redact_secrets("token = supersecret"),
        "token = [REDACTED]",
        "`=` separator after secret key must redact the following value"
    );
    assert_eq!(
        redact_secrets("token : supersecret"),
        "token : [REDACTED]",
        "`:` separator after secret key must redact the following value"
    );
}

#[test]
fn whet_r37_redact_secrets_prefix_or_jwt_standalone_and_kv() {
    // Kills foil-leyline-7f5e0130 (`is_secret_token_prefix || looks_like_jwt` -> `&&` standalone):
    // quoted standalone token hits the L318 whole-token `[REDACTED]` path rather than falling
    // through to `redact_inline_secret_tokens` (which preserves surrounding quotes).
    assert_eq!(redact_secrets("\"sk-fake1234\""), "[REDACTED]");
    assert_eq!(
        redact_secrets("\"eyJaaaaaaa.bbbbbbbb.cccccccc\""),
        "[REDACTED]"
    );

    // Kills foil-leyline-51292cb9 (`is_secret_token_prefix || looks_like_jwt` -> `&&` in k=v):
    // quoted value in non-secret k=v hits the L357 `k=[REDACTED]` path rather than preserving quotes.
    assert_eq!(redact_secrets("note=\"sk-fake1234\""), "note=[REDACTED]");
    assert_eq!(
        redact_secrets("note=\"eyJaaaaaaa.bbbbbbbb.cccccccc\""),
        "note=[REDACTED]"
    );
}

#[test]
fn whet_r38_find_closing_quote_starts_after_open_idx() {
    // Kills foil-leyline-f30a8cfc (`let mut i = open_idx + 1;` -> `open_idx + 0`).
    assert_eq!(find_closing_quote(b"\"abc\"", 0, b'"'), Some(4));
    assert_eq!(find_closing_quote(b"x'hi'", 1, b'\''), Some(4));
    assert_eq!(find_closing_quote(b"\"unclosed", 0, b'"'), None);
}
