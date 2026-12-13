//! Chancery of Precedent: `Writ` records, S7 secret redaction, and `leyline writ-match` (Pitch #3).
//!
//! Provides deterministic `<10 ms` lookup matching a diff's `@aspect` and touched
//! thresholds against indexed prior owner `permit` / `deny` / `emend` rulings,
//! with mandatory S7-style secret redaction on both write and read (Threat 4)
//! and hard bounded allocation caps (Threat 5).

use super::*;
use crate::aspect::AspectReport;
use ::marain::{
    Durability, Frame, FrameBody, Header, Illocution, LoopSignal, Marker, Tally, TallyKind,
    decode_aspect_line, try_encode,
};
use std::collections::BTreeSet;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::sync::atomic::{AtomicU64, Ordering};

/// Maximum byte size of a writ precedent JSON store file (Threat 5).
pub const MAX_WRIT_STORE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of `Writ` records loaded from a store (Threat 5).
pub const MAX_WRIT_RECORDS: usize = 4096;
/// Maximum number of matches returned by `writ-match` (Threat 5).
pub const MAX_WRIT_MATCHES: usize = 64;
/// Maximum length of a stored `rationale_summary` in bytes.
pub const MAX_RATIONALE_BYTES: usize = 512;
/// Maximum length of individual writ metadata fields in bytes.
pub const MAX_WRIT_FIELD_BYTES: usize = 256;

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Owner ruling recorded in a Chancery `Writ` precedent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WritRuling {
    Permit,
    Deny,
    Emend,
}

impl WritRuling {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Permit => "permit",
            Self::Deny => "deny",
            Self::Emend => "emend",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "permit" => Some(Self::Permit),
            "deny" => Some(Self::Deny),
            "emend" => Some(Self::Emend),
            _ => None,
        }
    }
}

/// Structured Chancery precedent record of a prior owner ruling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Writ {
    pub writ_id: String,
    pub ruling: WritRuling,
    pub aspect_digest: String,
    pub threshold: String,
    pub rationale_summary: String,
    pub petition_id: String,
    pub decided_at: String,
}

impl Writ {
    /// Return a copy with S7 secret redaction and length bounds applied to all text fields.
    pub fn redacted(&self) -> Self {
        Self {
            writ_id: truncate_utf8(&redact_secrets(&self.writ_id), MAX_WRIT_FIELD_BYTES),
            ruling: self.ruling,
            aspect_digest: truncate_utf8(
                &redact_secrets(&self.aspect_digest),
                MAX_WRIT_FIELD_BYTES,
            ),
            threshold: truncate_utf8(&redact_secrets(&self.threshold), MAX_WRIT_FIELD_BYTES),
            rationale_summary: truncate_utf8(
                &redact_secrets(&self.rationale_summary),
                MAX_RATIONALE_BYTES,
            ),
            petition_id: truncate_utf8(&redact_secrets(&self.petition_id), MAX_WRIT_FIELD_BYTES),
            decided_at: truncate_utf8(&redact_secrets(&self.decided_at), MAX_WRIT_FIELD_BYTES),
        }
    }

    pub fn to_json(&self) -> V {
        let safe = self.redacted();
        json!({
            "writ_id": safe.writ_id,
            "ruling": safe.ruling.as_str(),
            "aspect_digest": safe.aspect_digest,
            "threshold": safe.threshold,
            "rationale_summary": safe.rationale_summary,
            "petition_id": safe.petition_id,
            "decided_at": safe.decided_at,
        })
    }

    pub fn from_json(v: &V) -> Result<Self> {
        ensure!(v.is_object(), "writ record must be a JSON object");
        let writ_id = required(v, "writ_id")?.to_owned();
        let ruling_str = required(v, "ruling")?;
        let ruling = WritRuling::parse(ruling_str)
            .with_context(|| format!("invalid writ ruling `{ruling_str}`"))?;
        let aspect_digest = optional_str(v, "aspect_digest")?;
        let threshold = optional_str(v, "threshold")?;
        let rationale_summary = optional_str(v, "rationale_summary")?;
        let petition_id = required(v, "petition_id")?.to_owned();
        let decided_at = required(v, "decided_at")?.to_owned();
        Ok(Self {
            writ_id,
            ruling,
            aspect_digest,
            threshold,
            rationale_summary,
            petition_id,
            decided_at,
        }
        .redacted())
    }

    /// Compute a deterministic BLAKE3 digest over the redacted writ record for `@tally` pinning.
    pub fn content_digest(&self) -> String {
        let safe = self.redacted();
        let mut h = blake3::Hasher::new();
        h.update(b"leyline-writ-v1\0");
        h.update(safe.writ_id.as_bytes());
        h.update(b"\0");
        h.update(safe.ruling.as_str().as_bytes());
        h.update(b"\0");
        h.update(safe.aspect_digest.as_bytes());
        h.update(b"\0");
        h.update(safe.threshold.as_bytes());
        h.update(b"\0");
        h.update(safe.rationale_summary.as_bytes());
        h.update(b"\0");
        h.update(safe.petition_id.as_bytes());
        h.update(b"\0");
        h.update(safe.decided_at.as_bytes());
        format!("blake3:{}", &h.finalize().to_hex()[..16])
    }
}

/// Ranked match of a prior [`Writ`] against a diff's `@aspect` and touched thresholds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WritMatch {
    pub score: u32,
    pub match_reasons: Vec<String>,
    pub writ: Writ,
}

/// Result of `Engine::writ_match`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WritMatchReport {
    pub aspect: AspectReport,
    pub total_writs_scanned: usize,
    pub matches: Vec<WritMatch>,
}

impl WritMatchReport {
    pub fn to_json(&self) -> V {
        let matches_json: Vec<V> = self
            .matches
            .iter()
            .map(|m| {
                json!({
                    "score": m.score,
                    "match_reasons": m.match_reasons,
                    "writ": m.writ.to_json(),
                })
            })
            .collect();
        let mut out = json!({
            "format": "leyline-writ-match/1",
            "status": if self.aspect.quarantined_symbols.is_empty() { "ok" } else { "quarantined" },
            "aspect": self.aspect.compact_wire,
            "thresholds": self.aspect.thresholds,
            "total_writs_scanned": self.total_writs_scanned,
            "matches": matches_json,
        });
        if !self.aspect.quarantined_symbols.is_empty() {
            out["quarantined_symbols"] = json!(self.aspect.quarantined_symbols);
        }
        out
    }

    /// Project the `writ-match` report into a strictly bijective Marain v0.3 frame
    /// (`@ok/0.3` + `@aspect` body + hash-pinned `@tally` markers for each matched writ).
    pub fn to_marain_v03(&self, task_id: &str) -> Result<String> {
        let has_blocking = self
            .matches
            .iter()
            .any(|m| matches!(m.writ.ruling, WritRuling::Deny | WritRuling::Emend));
        let has_quarantined = !self.aspect.quarantined_symbols.is_empty();
        let mut header = Header::new(task_id);
        let total_q = self.aspect.quarantined_symbols.len() as u64;
        header.quarantined = match self.aspect.quarantined_count {
            Some(n) if has_quarantined && n < total_q => Some(total_q),
            other => other,
        };
        header.loop_signal = LoopSignal::new("ok", 1);
        header.illocution = Some(if has_blocking || has_quarantined {
            Illocution::Petition
        } else {
            Illocution::Assert
        });
        // Omit default `dur=durable` (Exp 18b compact defaults).
        header.durability = (has_blocking || has_quarantined).then_some(Durability::Volatile);

        let max_markers = ::marain::limits::MAX_MARKERS;
        let q_cap = self.aspect.quarantined_symbols.len().min(max_markers);
        let tally_cap = max_markers.saturating_sub(q_cap);
        let mut markers: Vec<Marker> = self
            .matches
            .iter()
            .take(tally_cap)
            .map(|m| {
                let safe = m.writ.redacted();
                let raw_subject = if safe.threshold.is_empty() {
                    safe.ruling.as_str().to_owned()
                } else {
                    format!("{}:{}", safe.ruling.as_str(), safe.threshold)
                };
                let subject = truncate_utf8(&raw_subject, ::marain::limits::MAX_TREMOR_FIELD_BYTES);
                let tally_id = if ::marain::atom::is_blank_or_invisible(&safe.writ_id) {
                    "writ-unnamed".to_owned()
                } else {
                    truncate_utf8(&safe.writ_id, ::marain::limits::MAX_TREMOR_FIELD_BYTES)
                };
                let run_id =
                    (!::marain::atom::is_blank_or_invisible(&safe.petition_id)).then(|| {
                        truncate_utf8(&safe.petition_id, ::marain::limits::MAX_TREMOR_FIELD_BYTES)
                    });
                Marker::Tally(Tally {
                    tally_id,
                    // Unsigned local writs.json digests emit ToolReceipt;
                    // SignedEpitaph is reserved strictly for cryptographically verified epitaphs.
                    kind: TallyKind::ToolReceipt,
                    subject,
                    digest: safe.content_digest(),
                    tool: Some("leyline-writ-match".to_owned()),
                    run_id,
                })
            })
            .collect();

        for sym in self.aspect.quarantined_symbols.iter().take(q_cap) {
            markers.push(Marker::Quarantined {
                sym: sym.clone(),
                sig_hash: None,
                body_hash: None,
            });
        }

        let frame = Frame {
            header,
            body: FrameBody::Aspect(self.aspect.digest.clone()),
            markers,
        };
        try_encode(&frame).map_err(|e| anyhow::anyhow!("marain v0.3 writ-match encode failed: {e}"))
    }
}

/// S7-style deterministic secret redactor applied on both write and read (Pitch #3 Threat 4).
pub fn redact_secrets(input: &str) -> String {
    // 1. Strip PEM private key blocks wholesale.
    let text = strip_pem_blocks(input);

    // 2. Redact known token prefixes, URL userinfo, and key=value / key : value secret patterns.
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0;
    let mut redact_next_value = false;
    let mut pending_sep_for_secret_key = false;

    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            out.push(bytes[i] as char);
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let token = &text[start..i];
        let trimmed_punct =
            token.trim_matches(|c: char| matches!(c, ',' | ';' | ')' | '(' | '"' | '\'' | '.'));
        let lower = trimmed_punct.to_ascii_lowercase();

        if redact_next_value {
            if matches!(lower.as_str(), "bearer" | "basic") {
                out.push_str(token);
                // Keep redact_next_value = true so the following credential token is redacted.
                continue;
            }
            out.push_str("[REDACTED]");
            redact_next_value = false;
            pending_sep_for_secret_key = false;
            continue;
        }

        if pending_sep_for_secret_key {
            pending_sep_for_secret_key = false;
            if token == "=" || token == ":" {
                out.push_str(token);
                redact_next_value = true;
                continue;
            }
        }

        if is_secret_token_prefix(trimmed_punct) || looks_like_jwt(trimmed_punct) {
            out.push_str("[REDACTED]");
            continue;
        }

        let working = if let Some(redacted_url) = redact_url_userinfo(token) {
            std::borrow::Cow::Owned(redacted_url)
        } else {
            std::borrow::Cow::Borrowed(token)
        };

        if has_structured_delimiters(&working) {
            let (redacted_seg, next_val, next_sep) = redact_delimited_token(&working, 0);
            out.push_str(&redacted_seg);
            redact_next_value = next_val;
            pending_sep_for_secret_key = next_sep;
            continue;
        }

        if let Some((k, sep, v)) = split_kv(&working) {
            if is_secret_key(k) {
                out.push_str(k);
                out.push(sep);
                if v.is_empty() {
                    redact_next_value = true;
                } else {
                    let v_lower = v
                        .trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';'))
                        .to_ascii_lowercase();
                    if matches!(v_lower.as_str(), "bearer" | "basic") {
                        out.push_str(v);
                        redact_next_value = true;
                    } else {
                        out.push_str("[REDACTED]");
                    }
                }
                continue;
            }
            let v_trimmed = v.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';'));
            if is_secret_token_prefix(v_trimmed) || looks_like_jwt(v_trimmed) {
                out.push_str(k);
                out.push(sep);
                out.push_str("[REDACTED]");
                continue;
            }
        }

        if matches!(
            lower.as_str(),
            "bearer"
                | "basic"
                | "authorization:"
                | "token:"
                | "secret:"
                | "password:"
                | "api_key:"
                | "apikey:"
        ) {
            out.push_str(&working);
            redact_next_value = true;
            continue;
        }

        if is_secret_key(trimmed_punct) {
            out.push_str(&redact_inline_secret_tokens(&working));
            pending_sep_for_secret_key = true;
            continue;
        }

        out.push_str(&redact_inline_secret_tokens(&working));
    }

    out
}

fn is_segment_delimiter(b: u8) -> bool {
    matches!(
        b,
        b',' | b';' | b'&' | b'?' | b'#' | b'{' | b'}' | b'[' | b']'
    )
}

fn has_structured_delimiters(token: &str) -> bool {
    token.bytes().any(is_segment_delimiter)
}

/// Find the byte index of a matching closing quote (`"` or `'`) starting after `open_idx`.
/// Respects `\` escapes inside double quotes. Returns `None` if unclosed.
fn find_closing_quote(bytes: &[u8], open_idx: usize, quote: u8) -> Option<usize> {
    let mut i = open_idx + 1;
    while i < bytes.len() {
        if quote == b'"' && bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == quote {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Redact secrets within a single non-whitespace token that contains structural
/// delimiters (compact JSON, URL query strings, semicolon/comma-delimited pairs).
/// Returns `(redacted_token, redact_next_value, pending_sep_for_secret_key)`.
fn redact_delimited_token(token: &str, depth: u8) -> (String, bool, bool) {
    let mut out = String::with_capacity(token.len());
    let bytes = token.as_bytes();
    let mut i = 0;
    let mut seg_start = 0;
    let mut redact_next_value = false;
    let mut pending_sep_for_secret_key = false;

    while i < bytes.len() {
        let b = bytes[i];
        if (b == b'"' || b == b'\'')
            && let Some(close_idx) = find_closing_quote(bytes, i, b)
        {
            i = close_idx + 1;
            continue;
        }
        if is_segment_delimiter(b) {
            let seg = &token[seg_start..i];
            if !seg.is_empty() {
                let (r_seg, nv, ps) = redact_single_segment(seg, depth);
                out.push_str(&r_seg);
                redact_next_value = nv;
                pending_sep_for_secret_key = ps;
            }
            out.push(b as char);
            // A structural delimiter resets cross-token carry unless it's trailing `{`/`[`
            // after a non-secret key, which is already false.
            if matches!(b, b',' | b';' | b'&' | b'?' | b'#' | b'}' | b']') {
                redact_next_value = false;
                pending_sep_for_secret_key = false;
            }
            i += 1;
            seg_start = i;
            continue;
        }
        i += 1;
    }

    if seg_start < bytes.len() {
        let seg = &token[seg_start..];
        let (r_seg, nv, ps) = redact_single_segment(seg, depth);
        out.push_str(&r_seg);
        redact_next_value = nv;
        pending_sep_for_secret_key = ps;
    }

    (out, redact_next_value, pending_sep_for_secret_key)
}

fn redact_single_segment(seg: &str, depth: u8) -> (String, bool, bool) {
    let working = if let Some(redacted_url) = redact_url_userinfo(seg) {
        std::borrow::Cow::Owned(redacted_url)
    } else {
        std::borrow::Cow::Borrowed(seg)
    };
    let seg = working.as_ref();

    let trimmed = seg.trim_matches(|c: char| matches!(c, ')' | '(' | '"' | '\'' | '.'));
    if is_secret_token_prefix(trimmed) || looks_like_jwt(trimmed) {
        return ("[REDACTED]".to_owned(), false, false);
    }

    if let Some((k, sep, v)) = split_kv(seg) {
        if is_secret_key(k) {
            let mut out = String::with_capacity(k.len() + 12);
            out.push_str(k);
            out.push(sep);
            if v.is_empty() {
                return (out, true, false);
            }
            let v_lower = v
                .trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';'))
                .to_ascii_lowercase();
            if matches!(v_lower.as_str(), "bearer" | "basic") {
                out.push_str(v);
                return (out, true, false);
            }
            out.push_str("[REDACTED]");
            return (out, false, false);
        }
        let v_trimmed = v.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';'));
        if is_secret_token_prefix(v_trimmed) || looks_like_jwt(v_trimmed) {
            let mut out = String::with_capacity(k.len() + 12);
            out.push_str(k);
            out.push(sep);
            out.push_str("[REDACTED]");
            return (out, false, false);
        }
        // Recursively redact secrets embedded inside quoted non-secret values
        // (e.g. `"note":"token=SECRET"` or `"note":"a=1,password=SECRET"`).
        if depth < 4
            && v.len() >= 2
            && ((v.starts_with('"') && v.ends_with('"'))
                || (v.starts_with('\'') && v.ends_with('\'')))
        {
            let quote = v.as_bytes()[0] as char;
            let inner = &v[1..v.len() - 1];
            let redacted_inner = if has_structured_delimiters(inner) {
                redact_delimited_token(inner, depth + 1).0
            } else {
                redact_single_segment(inner, depth + 1).0
            };
            if redacted_inner != inner {
                let mut out = String::with_capacity(k.len() + 1 + redacted_inner.len() + 2);
                out.push_str(k);
                out.push(sep);
                out.push(quote);
                out.push_str(&redacted_inner);
                out.push(quote);
                return (out, false, false);
            }
        }
    }

    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "bearer"
            | "basic"
            | "authorization:"
            | "token:"
            | "secret:"
            | "password:"
            | "api_key:"
            | "apikey:"
    ) {
        return (seg.to_owned(), true, false);
    }

    if is_secret_key(trimmed) {
        return (redact_inline_secret_tokens(seg), false, true);
    }

    (redact_inline_secret_tokens(seg), false, false)
}

fn redact_url_userinfo(token: &str) -> Option<String> {
    let scheme_idx = token.find("://")?;
    let after_scheme = &token[scheme_idx + 3..];
    let at_rel = after_scheme.find('@')?;
    let authority_prefix = &after_scheme[..at_rel];
    // Must be in the authority section before any path/query/fragment delimiter.
    if authority_prefix.contains('/') || authority_prefix.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(token.len());
    out.push_str(&token[..scheme_idx + 3]);
    out.push_str("[REDACTED]");
    out.push_str(&after_scheme[at_rel..]);
    Some(out)
}

fn redact_inline_secret_tokens(token: &str) -> String {
    if token.len() < 7
        || !token
            .bytes()
            .any(|b| matches!(b, b'_' | b'-' | b'.' | b'A' | b'a'))
    {
        return token.to_owned();
    }
    // ASCII-lowercase prefixes matched case-insensitively.
    const CI_PREFIXES: &[&str] = &[
        "sk_live_",
        "sk_test_",
        "pk_live_",
        "pk_test_",
        "github_pat_",
        "glpat-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "akia",
        "asia",
        "aiza",
        "ya29.",
        "sk-",
    ];

    let mut out = String::with_capacity(token.len());
    let mut rest = token;
    let mut changed = false;

    while !rest.is_empty() {
        // ASCII lowercasing preserves UTF-8 byte offsets 1:1.
        let rest_lower = rest.to_ascii_lowercase();
        let mut earliest: Option<(usize, usize)> = None; // (start_idx, match_len)

        for &p in CI_PREFIXES {
            let mut search_from = 0;
            while let Some(rel) = rest_lower[search_from..].find(p) {
                let idx = search_from + rel;
                if let Some((best_idx, _)) = earliest
                    && idx >= best_idx
                {
                    break;
                }
                let candidate = &rest[idx..];
                let end = candidate
                    .find(['&', ',', ';', '"', '\'', ')', ']', '}'])
                    .unwrap_or(candidate.len());
                if end > p.len() + 3 {
                    earliest = Some((idx, end));
                    break;
                }
                search_from = idx + p.len();
            }
        }

        // Scan all occurrences of JWT prefix `eyJ` (base64url of `{"...`).
        let mut jwt_from = 0;
        while let Some(rel) = rest[jwt_from..].find("eyJ") {
            let idx = jwt_from + rel;
            if let Some((best_idx, _)) = earliest
                && idx >= best_idx
            {
                break;
            }
            if let Some(jwt_len) = jwt_prefix_len(&rest[idx..]) {
                earliest = Some((idx, jwt_len));
                break;
            }
            jwt_from = idx + 3;
        }

        if let Some((idx, match_len)) = earliest {
            changed = true;
            out.push_str(&rest[..idx]);
            out.push_str("[REDACTED]");
            rest = &rest[idx + match_len..];
        } else {
            out.push_str(rest);
            break;
        }
    }

    if changed { out } else { token.to_owned() }
}

fn strip_pem_blocks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    loop {
        // ASCII lowercasing preserves UTF-8 byte offsets 1:1.
        let rest_lower = rest.to_ascii_lowercase();
        let pem_pos = rest_lower.find("-----begin ");
        let putty_pos = rest_lower.find("putty-user-key-file-");

        match (pem_pos, putty_pos) {
            (None, None) => {
                out.push_str(rest);
                return out;
            }
            (Some(begin), Some(putty)) if putty < begin => {
                out.push_str(&rest[..putty]);
                let after_putty_lower = &rest_lower[putty..];
                if let Some(mac_pos) = after_putty_lower.find("private-mac:") {
                    let after_mac = &rest[putty + mac_pos..];
                    let end_of_line = after_mac.find('\n').unwrap_or(after_mac.len());
                    out.push_str("[REDACTED]");
                    rest = &after_mac[end_of_line..];
                } else {
                    out.push_str("[REDACTED]");
                    return out;
                }
            }
            (None, Some(putty)) => {
                out.push_str(&rest[..putty]);
                let after_putty_lower = &rest_lower[putty..];
                if let Some(mac_pos) = after_putty_lower.find("private-mac:") {
                    let after_mac = &rest[putty + mac_pos..];
                    let end_of_line = after_mac.find('\n').unwrap_or(after_mac.len());
                    out.push_str("[REDACTED]");
                    rest = &after_mac[end_of_line..];
                } else {
                    out.push_str("[REDACTED]");
                    return out;
                }
            }
            (Some(begin), _) => {
                out.push_str(&rest[..begin]);
                let after_begin_lower = &rest_lower[begin + "-----begin ".len()..];
                let header_close = after_begin_lower
                    .find("-----")
                    .filter(|&pos| pos <= 128 && !after_begin_lower[..pos].contains(['\n', '\r']));
                if let Some(close_rel) = header_close {
                    let label = &after_begin_lower[..close_rel];
                    if label.contains("private") || label.contains("secret") {
                        let body_start = begin + "-----begin ".len() + close_rel + "-----".len();
                        let after_hdr_lower = &rest_lower[body_start..];
                        if let Some(end_pos) = after_hdr_lower.find("-----end ") {
                            let end_tail_lower = &after_hdr_lower[end_pos + "-----end ".len()..];
                            if let Some(end_close) = end_tail_lower.find("-----").filter(|&pos| {
                                pos <= 128 && !end_tail_lower[..pos].contains(['\n', '\r'])
                            }) {
                                out.push_str("[REDACTED]");
                                rest = &rest[body_start
                                    + end_pos
                                    + "-----end ".len()
                                    + end_close
                                    + "-----".len()..];
                                continue;
                            }
                        }
                        // Unterminated private/secret armored block: fail closed to end of input.
                        out.push_str("[REDACTED]");
                        return out;
                    }
                }
                out.push_str(&rest[begin..begin + "-----begin ".len()]);
                rest = &rest[begin + "-----begin ".len()..];
            }
        }
    }
}

fn split_kv(token: &str) -> Option<(&str, char, &str)> {
    let eq = token.find('=');
    let col = token.find(':');
    let (idx, sep) = match (eq, col) {
        (Some(e), Some(c)) if e < c => (e, '='),
        (Some(_), Some(c)) => (c, ':'),
        (Some(e), None) => (e, '='),
        (None, Some(c)) => (c, ':'),
        (None, None) => return None,
    };
    Some((&token[..idx], sep, &token[idx + 1..]))
}

fn is_secret_key(k: &str) -> bool {
    let lower = k
        .trim_matches(|c: char| matches!(c, '"' | '\'' | '(' | '{' | '['))
        .to_ascii_lowercase();
    lower.contains("secret")
        || lower.contains("token")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("private_key")
        || lower.contains("auth_key")
        || lower.contains("credential")
        || lower.contains("authorization")
        || lower == "bearer"
        || lower == "basic"
}

fn is_secret_token_prefix(s: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "sk-",
        "sk_live_",
        "sk_test_",
        "pk_live_",
        "pk_test_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "akia",
        "asia",
        "aiza",
        "ya29.",
    ];
    PREFIXES.iter().any(|p| {
        s.len() > p.len() + 3
            && s.as_bytes()
                .get(..p.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(p.as_bytes()))
    })
}

fn is_jwt_b64_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'=')
}

fn jwt_prefix_len(s: &str) -> Option<usize> {
    if !s.starts_with("eyJ") {
        return None;
    }
    let bytes = s.as_bytes();
    let mut i = 3;
    while i < bytes.len() && is_jwt_b64_byte(bytes[i]) {
        i += 1;
    }
    if i <= 3 || i >= bytes.len() || bytes[i] != b'.' {
        return None;
    }
    i += 1;
    let p2_start = i;
    while i < bytes.len() && is_jwt_b64_byte(bytes[i]) {
        i += 1;
    }
    if i == p2_start || i >= bytes.len() || bytes[i] != b'.' {
        return None;
    }
    i += 1;
    let p3_start = i;
    while i < bytes.len() && is_jwt_b64_byte(bytes[i]) {
        i += 1;
    }
    if i == p3_start || i < 24 {
        return None;
    }
    Some(i)
}

fn looks_like_jwt(s: &str) -> bool {
    jwt_prefix_len(s).is_some()
}

pub(crate) fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn optional_str(v: &V, key: &str) -> Result<String> {
    match v.get(key) {
        None => Ok(String::new()),
        Some(V::String(s)) => Ok(s.clone()),
        Some(_) => anyhow::bail!("writ field `{key}` must be a string"),
    }
}

#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;

#[cfg(target_os = "linux")]
const UNIX_O_NONBLOCK: i32 = 0o4000;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;

/// Walk every existing ancestor component of `path`, rejecting symlinked or non-directory parents.
fn check_no_symlink_ancestors(path: &Path) -> Result<()> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    let mut acc = PathBuf::new();
    for comp in parent.components() {
        match comp {
            std::path::Component::Prefix(p) => acc.push(p.as_os_str()),
            std::path::Component::RootDir => acc.push(comp.as_os_str()),
            std::path::Component::CurDir => {
                if acc.as_os_str().is_empty() {
                    acc.push(".");
                }
            }
            std::path::Component::ParentDir | std::path::Component::Normal(_) => {
                acc.push(comp.as_os_str());
                match fs::symlink_metadata(&acc) {
                    Ok(meta) => {
                        ensure!(
                            !meta.file_type().is_symlink(),
                            "refusing symlink ancestor directory `{}` for `{}`",
                            acc.display(),
                            path.display()
                        );
                        ensure!(
                            meta.file_type().is_dir(),
                            "refusing non-directory ancestor `{}` for `{}`",
                            acc.display(),
                            path.display()
                        );
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                    Err(e) => return Err(e.into()),
                }
            }
        }
    }
    Ok(())
}

/// Verify `path` has no symlinked ancestor directories, is not a symlink itself, and (if it exists) is a regular file.
/// Returns `Ok(true)` if the regular file exists, `Ok(false)` if `NotFound`, and `Err` otherwise.
pub(crate) fn check_regular_file_no_symlink(path: &Path) -> Result<bool> {
    check_no_symlink_ancestors(path)?;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink(),
                "refusing symlink path `{}`",
                path.display()
            );
            ensure!(
                meta.file_type().is_file(),
                "refusing non-regular file `{}`",
                path.display()
            );
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Read a bounded regular (non-symlink) file, failing closed if it exceeds `max_bytes`.
pub(crate) fn read_bounded_regular_file(path: &Path, max_bytes: usize) -> Result<Option<String>> {
    if !check_regular_file_no_symlink(path)? {
        return Ok(None);
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    ensure!(
        meta.file_type().is_file(),
        "refusing non-regular file `{}`",
        path.display()
    );
    let mut buf = Vec::new();
    file.take(max_bytes as u64 + 1).read_to_end(&mut buf)?;
    ensure!(
        buf.len() <= max_bytes,
        "file `{}` exceeds {max_bytes} bytes",
        path.display()
    );
    let text =
        String::from_utf8(buf).with_context(|| format!("invalid UTF-8 in `{}`", path.display()))?;
    Ok(Some(text))
}

/// Atomically write a regular file with `0o700` parent directory and `0o600` file permissions,
/// rejecting symlinks (including ancestor directories) and non-regular targets before and after writing the temp file.
pub(crate) fn atomic_write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let _ = check_regular_file_no_symlink(path)?;

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !parent.exists() {
        #[cfg(unix)]
        {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(parent)?;
        }
    }
    check_no_symlink_ancestors(path)?;

    let pid = std::process::id();
    let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("store");
    let tmp_path = parent.join(format!(".{fname}.tmp.{pid}.{seq}"));

    let write_result = (|| -> Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            opts.mode(0o600).custom_flags(UNIX_O_NOFOLLOW);
        }
        let mut file = opts
            .open(&tmp_path)
            .with_context(|| format!("creating temp file `{}`", tmp_path.display()))?;
        let meta = file.metadata()?;
        ensure!(
            meta.file_type().is_file(),
            "refusing non-regular temp file `{}`",
            tmp_path.display()
        );
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    // Re-verify target and ancestors are not symlinks right before rename.
    if let Err(e) = check_regular_file_no_symlink(path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    Ok(())
}

/// Save a list of `Writ` precedents to a JSON store file, S7-redacting every record on write.
pub fn save_writs(path: &Path, writs: &[Writ]) -> Result<()> {
    ensure!(
        writs.len() <= MAX_WRIT_RECORDS,
        "writ count {} exceeds limit {MAX_WRIT_RECORDS}",
        writs.len()
    );
    let items: Vec<V> = writs.iter().map(Writ::to_json).collect();
    let payload = json!({
        "format": "leyline-writs/1",
        "writs": items,
    });
    let encoded = serde_json::to_string_pretty(&payload)?;
    ensure!(
        encoded.len() <= MAX_WRIT_STORE_BYTES,
        "writ store payload exceeds {MAX_WRIT_STORE_BYTES} bytes"
    );
    atomic_write_private_file(path, encoded.as_bytes())
}

/// Load `Writ` precedents from a JSON store file (bounded + symlink-safe + S7-redacted on read).
///
/// Accepts either `{ "writs": [...] }` or a top-level JSON array `[...]`.
/// Returns an empty vector if `path` does not exist; fails closed on symlinks or non-regular files.
pub fn load_writs(path: &Path) -> Result<Vec<Writ>> {
    let Some(raw) = read_bounded_regular_file(path, MAX_WRIT_STORE_BYTES)? else {
        return Ok(Vec::new());
    };
    let parsed: V = serde_json::from_str(&raw)?;
    let arr = if let Some(list) = parsed.as_array() {
        list
    } else if let Some(obj) = parsed.as_object() {
        if let Some(fmt) = obj.get("format") {
            ensure!(
                fmt.as_str() == Some("leyline-writs/1"),
                "unsupported writ store format `{fmt}` (expected `leyline-writs/1`)"
            );
        }
        obj.get("writs").and_then(|w| w.as_array()).ok_or_else(|| {
            anyhow::anyhow!("writ store must be a JSON array or object with `writs` array")
        })?
    } else {
        anyhow::bail!("writ store must be a JSON array or object with `writs` array");
    };
    ensure!(
        arr.len() <= MAX_WRIT_RECORDS,
        "writ store contains {} records (max {MAX_WRIT_RECORDS})",
        arr.len()
    );
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(Writ::from_json(item)?);
    }
    Ok(out)
}

pub(crate) fn threshold_matches(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let boundary_prefix = |longer: &str, shorter: &str| {
        longer.strip_prefix(shorter).is_some_and(|rest| {
            shorter.ends_with('/')
                || shorter.ends_with(':')
                || rest.starts_with('/')
                || rest.starts_with(':')
        })
    };
    boundary_prefix(a, b) || boundary_prefix(b, a)
}

/// Deterministically match a computed [`AspectReport`] and optional extra thresholds
/// against a slice of prior [`Writ`] precedents.
pub fn match_writs(
    aspect: AspectReport,
    extra_thresholds: &[String],
    writs: &[Writ],
    limit: usize,
) -> WritMatchReport {
    let capped_limit = limit.clamp(1, MAX_WRIT_MATCHES);
    let capped_writs = &writs[..writs.len().min(MAX_WRIT_RECORDS)];

    let mut all_thresholds: BTreeSet<String> = aspect.thresholds.iter().cloned().collect();
    for t in extra_thresholds {
        if !t.trim().is_empty() {
            all_thresholds.insert(t.trim().to_owned());
        }
    }
    let sigil_set: BTreeSet<&str> = aspect.digest.sigils.iter().map(String::as_str).collect();
    let taint_set: BTreeSet<&str> = aspect.digest.taint.iter().map(String::as_str).collect();
    let motif_set: BTreeSet<&str> = aspect.digest.motifs.iter().map(String::as_str).collect();

    let mut ranked: Vec<WritMatch> = Vec::new();
    for raw_writ in capped_writs {
        let writ = raw_writ.redacted();
        let mut score: u32 = 0;
        let mut reasons: Vec<String> = Vec::new();

        if !writ.aspect_digest.is_empty() && writ.aspect_digest == aspect.compact_wire {
            score = score.saturating_add(100);
            reasons.push("exact_aspect".to_owned());
        } else if let Ok(parsed_aspect) = decode_aspect_line(&writ.aspect_digest) {
            let motif_hits = parsed_aspect
                .motifs
                .iter()
                .map(String::as_str)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .filter(|m| motif_set.contains(m))
                .count();
            if motif_hits > 0 {
                score = score.saturating_add((motif_hits as u32).saturating_mul(30));
                reasons.push(format!("motif_overlap:{motif_hits}"));
            }
            let sigil_hits = parsed_aspect
                .sigils
                .iter()
                .map(String::as_str)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .filter(|s| sigil_set.contains(s))
                .count();
            if sigil_hits > 0 {
                score = score.saturating_add((sigil_hits as u32).saturating_mul(20));
                reasons.push(format!("sigil_overlap:{sigil_hits}"));
            }
            let taint_hits = parsed_aspect
                .taint
                .iter()
                .map(String::as_str)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .filter(|t| taint_set.contains(t))
                .count();
            if taint_hits > 0 {
                score = score.saturating_add((taint_hits as u32).saturating_mul(10));
                reasons.push(format!("taint_overlap:{taint_hits}"));
            }
        }

        if !writ.threshold.is_empty() {
            let threshold_hit = all_thresholds
                .iter()
                .any(|t| threshold_matches(t, &writ.threshold));
            if threshold_hit {
                score = score.saturating_add(40);
                reasons.push("threshold".to_owned());
            }
        }

        if score > 0 {
            ranked.push(WritMatch {
                score,
                match_reasons: reasons,
                writ,
            });
        }
    }

    ranked.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.writ.writ_id.cmp(&b.writ.writ_id))
    });
    ranked.truncate(capped_limit);

    let mut report_aspect = aspect;
    report_aspect.thresholds = all_thresholds.into_iter().collect();

    WritMatchReport {
        aspect: report_aspect,
        total_writs_scanned: capped_writs.len(),
        matches: ranked,
    }
}

impl Engine {
    /// Compute the diff/paths' `@aspect` and match it against prior owner `Writ`
    /// precedents stored at `writs_path`.
    pub fn writ_match(
        &mut self,
        targets: &[String],
        inline_diff: Option<&str>,
        extra_thresholds: &[String],
        writs_path: &Path,
        limit: usize,
    ) -> Result<WritMatchReport> {
        let aspect = self.aspect(targets, inline_diff)?;
        let writs = load_writs(writs_path)?;
        Ok(match_writs(aspect, extra_thresholds, &writs, limit))
    }
}

#[cfg(test)]
mod tests {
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
        let frame_blocking =
            decode_orth(&blocking_only.to_marain_v03("r32-block").unwrap()).unwrap();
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
}
